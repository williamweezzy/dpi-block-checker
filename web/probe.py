#!/usr/bin/env python3
"""Measure IP routes and endpoint replies from a Linux probe host."""
import argparse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import suppress
from datetime import datetime, timezone
import errno
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import struct
import sys
import subprocess
import tempfile
import time


DPI_HELPER = Path("/usr/local/libexec/ip-observatory/calibrate_dpi.py")
DPI_ICMP_HELPER = DPI_HELPER.with_name("dpi_icmp.py")
DPI_RAW_HELPER = DPI_HELPER.with_name("calibrate_raw")
DPI_CACHE_FORMAT = 7
DPI_CONTROLS = (
    ("www.wikipedia.org", "rutracker.org"),
    ("www.kernel.org", "rutracker.org"),
    ("www.google.com", "www.youtube.com"),
)
ROUTE_UNREACHABLE = "Маршрут недоступен"
TCP_ROUTE_ERRORS = {
    errno.EHOSTUNREACH: "TCP: путь до IP недоступен",
    errno.ENETUNREACH: "TCP: путь до сети недоступен",
}
TRACE_ROUTE_ERRORS = {"!H": "адрес недостижим", "!N": "сеть недостижима"}
DPI_CALIBRATION_REASONS = {
    "both_sni_reply": "на контрольном маршруте получен TLS-ответ и для обычного, и для тестового SNI",
    "control_tls_unstable": "контрольный сервер не дал устойчивого TLS-ответа",
    "test_tls_unstable": "реакция на тестовый SNI оказалась непостоянной",
    "no_control_icmp": "видно различие TLS по SNI. Зонд не получил ICMP-ответы, необходимые для определения перехода DPI",
    "no_differential_drop": "для локализации фильтра недостаточно ответов промежуточных маршрутизаторов",
    "missing_witness": "ответов на контрольном маршруте недостаточно, чтобы определить переход DPI",
    "unstable_boundary": "повторные пробы дали разные результаты на предполагаемой границе DPI",
    "unstable_witness": "ответ за предполагаемой границей DPI не подтвердился при повторе",
}


def tcp_probe(ip, port):
    started = time.monotonic()
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as connection:
            connection.settimeout(4)
            connection.connect((str(ip), port))
        return round((time.monotonic() - started) * 1000), ""
    except TimeoutError:
        return None, "TCP: тайм-аут"
    except ConnectionRefusedError:
        return round((time.monotonic() - started) * 1000), "TCP: соединение отклонено"
    except OSError as error:
        return None, TCP_ROUTE_ERRORS.get(error.errno, f"TCP: системная ошибка ({error.errno})")


def icmp_socket_probe(ip):
    family, protocol, request, reply = (
        (socket.AF_INET, socket.IPPROTO_ICMP, 8, 0) if ip.version == 4 else
        (socket.AF_INET6, socket.IPPROTO_ICMPV6, 128, 129)
    )
    payload = os.urandom(16)
    started = time.monotonic()
    try:
        with socket.socket(family, socket.SOCK_DGRAM, protocol) as connection:
            connection.settimeout(3)
            connection.connect((str(ip), 0))
            connection.send(struct.pack("!BBHHH", request, 0, 0, 0, 1) + payload)
            while True:
                packet = connection.recv(256)
                if packet[:2] == bytes((reply, 0)) and packet[6:] == b"\x00\x01" + payload:
                    return True, round((time.monotonic() - started) * 1000), ""
                remaining = 3 - (time.monotonic() - started)
                if remaining <= 0:
                    break
                connection.settimeout(remaining)
    except TimeoutError:
        pass
    except OSError as error:
        return False, None, f"ICMP: ping недоступен, ошибка сокета ({error.errno})"
    return False, None, "ICMP: нет эхо-ответа"


def icmp_probe(ip):
    try:
        result = subprocess.run(
            ["ping", f"-{ip.version}", "-n", "-c", "1", "-W", "3", str(ip)],
            capture_output=True, text=True, timeout=5, check=False,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
    except FileNotFoundError:
        return icmp_socket_probe(ip)
    except subprocess.TimeoutExpired:
        return False, None, "ICMP: время ожидания истекло"
    except OSError:
        return False, None, "ICMP: не удалось запустить ping"
    if result.returncode == 0:
        match = re.search(r"time[=<]([\d.]+)\s*ms", result.stdout)
        return True, round(float(match[1])) if match else None, ""
    if result.returncode == 1:
        return False, None, "ICMP: нет эхо-ответа"
    return icmp_socket_probe(ip)


def probe(ip, port, pool=None, prefer_tcp=False):
    icmp_future = pool.submit(icmp_probe, ip) if pool else None
    tcp_ms, tcp_error = tcp_probe(ip, port)
    if prefer_tcp and tcp_ms is not None and (icmp_future is None or not icmp_future.done()):
        if icmp_future is not None:
            icmp_future.cancel()
        icmp_ok, icmp_ms, icmp_error = False, None, ""
    else:
        icmp_ok, icmp_ms, icmp_error = icmp_future.result() if icmp_future else icmp_probe(ip)
    if tcp_ms is not None and not tcp_error:
        state = "TCP доступен"
    elif tcp_ms is not None:
        state = "TCP отклонён"
    elif icmp_ok:
        state = "Ответ ICMP"
    elif tcp_error in TCP_ROUTE_ERRORS.values():
        state = ROUTE_UNREACHABLE
    elif tcp_error == "TCP: тайм-аут" and icmp_error in {
        "ICMP: нет эхо-ответа", "ICMP: время ожидания истекло",
    }:
        state = "Нет ответа"
    else:
        state = "Ошибка"
    summary = f"TCP/{port}: " + (tcp_error.removeprefix("TCP: ") or "соединение установлено") + "."
    if icmp_ok:
        latency = f" {icmp_ms} мс" if icmp_ms is not None else ""
        summary += f" ICMP: ответ{latency}."
    elif icmp_error:
        summary += f" {icmp_error}."
    ms = tcp_ms if tcp_ms is not None else icmp_ms
    return {
        "ip": str(ip), "state": state, "ms": ms,
        "metric": "TCP" if tcp_ms is not None else "ICMP" if icmp_ms is not None else "",
        "error": " · ".join(filter(None, (tcp_error, icmp_error))) if state == "Ошибка" else "",
        "summary": summary,
    }


def tcp_route_probe(ip, port, start=None, require_complete=False):
    command = str(Path.home() / ".local/share/ip-observatory/traceroute")
    if not os.path.isfile(command):
        command = "/usr/sbin/traceroute"
    args = [command, f"-{ip.version}", "-T", "-n", "-q", "3" if start else "1",
            "-N", "3" if start else "8", "-m", str(start + 2 if start else 30),
            "-w", "1", "-p", str(port), str(ip)]
    if start:
        args[1:1] = ["-f", str(start)]
    use_policy = ip.version == 4 and port == 443 and DPI_ICMP_HELPER.is_file()
    if use_policy:
        args = ["sudo", "-n", "/usr/bin/python3", "-I", "-B", str(DPI_ICMP_HELPER), str(ip), str(start or 0)]
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
    try:
        result = subprocess.run(args, capture_output=True, timeout=17 if use_policy else 9, check=False, env=env)
        privilege_errors = (b"not enough privileges", b"not have enough privileges", b"operation not permitted")
        if not use_policy and result.returncode and any(message in result.stderr.lower() for message in privilege_errors):
            result = subprocess.run(["sudo", "-n", *args], capture_output=True,
                                    timeout=9, check=False, env=env)
        if result.returncode:
            return None
        output = result.stdout
    except subprocess.TimeoutExpired as error:
        if start or require_complete:
            return None
        output = error.stdout or b""
    except OSError:
        return None
    hops = re.findall(r"^[ \t]*(\d+)[ \t]+([^\r\n]+)", output.decode(errors="replace"), re.MULTILINE)
    if not hops:
        return None
    replies = []
    for hop, line in hops:
        fields = line.split()
        responder = None
        for index, field in enumerate(fields):
            if field == "ms" and responder is not None:
                following = fields[index + 1:index + 2]
                annotation = following[0] if following and following[0].startswith("!") else ""
                replies.append((int(hop), responder, annotation))
            elif ":" in field or "." in field:
                try:
                    responder = ipaddress.ip_address(field)
                except ValueError:
                    continue
    if (start or require_complete) and not any(address == ip or code for _, address, code in replies):
        expected = range(start, start + 3) if start else range(1, 31)
        miss = ["*", "*", "*"] if start else ["*"]
        complete = {int(hop) for hop, line in hops if line.split() == miss}
        complete.update(ttl for ttl, _, _ in replies)
        if not set(expected).issubset(complete):
            return None
    return replies


def measure_dpi(target, host, test_sni, verify_only=False, control_ttl=None):
    if not DPI_HELPER.is_file():
        return {"reason": "на узле отсутствует калибратор DPI"}
    command = ["/usr/bin/python3", "-I", "-B", str(DPI_HELPER), str(target),
               host, test_sni, "--max-ttl", "12", "--timeout", "0.6"]
    if verify_only:
        command.append("--check-only")
        if control_ttl is not None:
            command.extend(["--control-ttl", str(control_ttl)])
    # The local zapret policy requires SO_MARK even for TLS-only validation.
    use_policy = target.version == 4 and DPI_ICMP_HELPER.is_file()
    use_raw = not use_policy and not verify_only and target.version == 4 and DPI_RAW_HELPER.is_file()
    if use_policy:
        command = ["sudo", "-n", *command]
    elif use_raw:
        command = ["sudo", "-n", str(DPI_RAW_HELPER), str(target), host, test_sni]
    try:
        result = subprocess.run(command, capture_output=True, timeout=10 if verify_only else 45, check=False)
        if not use_policy and not use_raw and not verify_only and result.returncode and b"PermissionError" in result.stderr:
            result = subprocess.run(["sudo", "-n", *command], capture_output=True, timeout=45, check=False)
        if not use_policy and not verify_only and result.returncode and result.stderr.startswith(b"sudo:"):
            return {"reason": "узлу недоступны сырые ICMP-сокеты",
                    "needs_icmp": True}
        if not result.returncode:
            data = json.loads(result.stdout.splitlines()[-1])
            if verify_only and data.get("control") == "verified":
                return {"verified": True}
            boundary = data.get("first_drop_ttl")
            lower = data.get("last_clear_ttl")
            witness = data.get("control_witness_ttl")
            if (not verify_only and data.get("calibration") == "measured" and type(boundary) is int and
                    type(lower) is int and type(witness) is int and 1 <= lower < boundary < witness <= 12):
                return {"hop": boundary, "last_clear": lower}
            reason = DPI_CALIBRATION_REASONS.get(data.get("reason"))
            if reason:
                return {"reason": reason}
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
        pass
    return {"reason": "на контрольном маршруте граница DPI не подтвердилась"}


def remember_calibration(cache, result):
    data = {"format": DPI_CACHE_FORMAT, **result}
    temporary = None
    try:
        cache.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=cache.parent, delete=False) as file:
            temporary = Path(file.name)
            json.dump(data, file, ensure_ascii=False)
        temporary.replace(cache)
    except OSError:
        if temporary is not None:
            with suppress(OSError):
                temporary.unlink(missing_ok=True)


def find_controls(pair, version, preferred):
    host, test_sni = pair
    family = socket.AF_INET if version == 4 else socket.AF_INET6
    try:
        candidates = socket.getaddrinfo(host, 443, family, socket.SOCK_STREAM)
    except socket.gaierror:
        return [], False
    resolved = dict.fromkeys(ipaddress.ip_address(candidate[4][0]) for candidate in candidates)
    addresses = [ip for ip in resolved if public_unicast(ip)]
    if preferred in addresses:
        addresses.remove(preferred)
        addresses.insert(0, preferred)
    controls = []
    for target in addresses[:2]:
        control = (target, host, test_sni)
        if measure_dpi(*control, verify_only=True).get("verified"):
            controls.append(control)
    return controls, bool(addresses)


def has_control_reply(target, hop):
    replies = tcp_route_probe(target, 443, hop + 1)
    return any(ttl > hop and not annotation for ttl, _, annotation in replies or ())


def verify_tcp_control(target, host, test_sni):
    # The endpoint TTL checks reachability. It cannot locate an intermediate filter.
    replies = tcp_route_probe(target, 443)
    ttl = next((hop for hop, address, code in replies or () if address == target and not code), None)
    if ttl and measure_dpi(target, host, test_sni, verify_only=True, control_ttl=ttl).get("verified"):
        return {"control_ttl": ttl, "target": str(target), "host": host, "test_sni": test_sni}
    return None


def calibrate_dpi(version):
    cache = Path.home() / ".cache" / "ip-observatory" / f"dpi-v{version}.json"
    data, age = {}, None
    try:
        with cache.open(encoding="utf-8") as file:
            saved = json.load(file)
            if isinstance(saved, dict) and saved.get("format") == DPI_CACHE_FORMAT:
                data = saved
                age = time.time() - os.fstat(file.fileno()).st_mtime
    except (OSError, ValueError):
        pass
    hop = data.get("hop")
    if age is not None and 0 <= age < 90 and isinstance(data.get("reason"), str):
        return {"reason": data["reason"]}
    cached_pair = (data.get("host"), data.get("test_sni"))
    try:
        target = ipaddress.ip_address(data.get("target"))
    except ValueError:
        target = None
    if target and (target.version != version or not public_unicast(target)):
        target = None
    if target and age is not None and 0 <= age < 900 and cached_pair in DPI_CONTROLS:
        if type(hop) is int and 1 <= hop <= 11:
            verified = measure_dpi(target, *cached_pair, verify_only=True)
            if verified.get("verified") and has_control_reply(target, hop):
                return data
        elif age < 90 and "control_ttl" in data:
            control = verify_tcp_control(target, *cached_pair)
            if control:
                return control

    with ThreadPoolExecutor(max_workers=len(DPI_CONTROLS)) as pool:
        checks = [pool.submit(find_controls, pair, version, target if pair == cached_pair else None)
                  for pair in DPI_CONTROLS]
        candidates = [check.result() for check in checks]
    failures = []
    verified_controls = [control for controls, _ in candidates for control in controls]
    for control in verified_controls:
        target, host, test_sni = control
        result = measure_dpi(*control)
        if "hop" in result and has_control_reply(target, result["hop"]):
            result.update(target=str(target), host=host, test_sni=test_sni)
            remember_calibration(cache, result)
            return result
        reason = result.get("reason", "контрольный IP не ответил за границей DPI")
        failures.append(reason)
        if result.get("needs_icmp"):
            break
    for control in verified_controls:
        result = verify_tcp_control(*control)
        if result:
            remember_calibration(cache, result)
            return result
    if failures:
        reason = failures[0]
    elif any(has_public_ip for _, has_public_ip in candidates):
        reason = "ни одна контрольная пара не показала устойчивого различия TLS по SNI"
    else:
        reason = f"для IPv{version} не найден публичный адрес контрольного сервера"
    result = {"reason": reason}
    remember_calibration(cache, result)
    return result


def assess_tcp_control(ip, calibration):
    ttl = calibration["control_ttl"]
    details = (f"TCP-контроль {calibration['host']}: TLS подтверждён на TTL {ttl} и {ttl + 1}. "
               "Тестовый SNI не ответил. Место фильтрации не установлено.")
    full = tcp_route_probe(ip, 443, require_complete=True)
    state, summary = describe_route(ip, full)
    row = {"ip": str(ip), "state": state, "ms": None, "metric": "TCP-маршрут",
           "error": "", "summary": summary, "details": details}
    if state == "Ошибка":
        row["state"] = "Не определено"
    if state != "Не определено" or any(code or hop >= ttl for hop, _, code in full):
        return row
    repeat = tcp_route_probe(ip, 443, ttl)
    if repeat:
        row["state"], row["summary"] = describe_route(ip, repeat)
    elif repeat == []:
        row["details"] += f" Девять повторных проб на TTL {ttl}–{ttl + 2} остались без ответа."
        row["silent_with_control"] = True
    return row


def assess_dpi(ip, calibration):
    state = "Не определено"
    hop = calibration.get("hop")
    if hop is None:
        if "control_ttl" in calibration:
            return assess_tcp_control(ip, calibration)
        route = assess_route(ip, 443, None, None)
        if route["state"] == "Ошибка":
            route["state"] = state
        reason = calibration["reason"]
        route["details"] = f"{reason[:1].upper()}{reason[1:]}."
        return route
    replies = tcp_route_probe(ip, 443, hop + 1)
    lower = calibration.get("last_clear", hop - 1)
    boundary = f"на переходе {hop}" if lower + 1 == hop else f"между переходами {lower} и {hop}"
    prefix = f"Граница DPI {boundary}. Проверены переходы {hop + 1}–{hop + 3}. "
    if calibration.get("host"):
        prefix += f"Контрольный сервер {calibration['host']}. "
    evidence = next(((ttl, address) for ttl, address, code in replies or () if ttl > hop and not code), None)
    if evidence:
        ttl, responder = evidence
        state = "Ответ за DPI"
        summary = f"Ответ за границей DPI от {responder} на переходе {ttl}."
    else:
        full = tcp_route_probe(ip, 443, require_complete=True)
        route_state, route_summary = describe_route(ip, full)
        short_state, short_summary = describe_route(ip, replies)
        farther = next(((ttl, address) for ttl, address, code in full or ()
                        if ttl > hop and not code), None)
        if route_state in {"Ответ с IP", "Запрет на маршруте", ROUTE_UNREACHABLE}:
            state = route_state
        elif farther:
            ttl, responder = farther
            state = "Ответ за DPI"
            route_summary += f" За границей DPI ответил {responder}, переход {ttl}."
        elif short_state in {"Запрет на маршруте", ROUTE_UNREACHABLE}:
            state, route_summary = short_state, short_summary
        elif replies == [] and full is not None and not any(code for _, _, code in full):
            state = "Вероятная блокировка ТСПУ"
        summary = route_summary
        if state == "Вероятная блокировка ТСПУ":
            summary += " Возможен молчащий маршрут."
    return {"ip": str(ip), "state": state, "ms": None, "metric": "TCP-маршрут",
            "error": "", "summary": summary, "details": prefix.strip()}


def describe_route(ip, replies, prefix=None):
    if replies is None:
        state, summary = "Ошибка", "TCP-маршрут: измерение недоступно."
    elif not replies:
        state, summary = "Не определено", "Ни цель, ни маршрутизаторы не ответили на TCP-трассировку."
    else:
        hop, responder, annotation = replies[-1]
        if annotation in TRACE_ROUTE_ERRORS:
            return (ROUTE_UNREACHABLE,
                    f"Маршрутизатор {responder} на переходе {hop} сообщил, что {TRACE_ROUTE_ERRORS[annotation]} ({annotation}).")
        if annotation == "!X":
            return "Запрет на маршруте", f"Маршрутизатор {responder} на переходе {hop} отклонил пробу по сетевым правилам (!X)."
        elif responder == ip and not annotation:
            state = "Ответ с IP"
        elif any(prefix and address in prefix for _, address, _ in replies):
            state = "Ответ из префикса"
        else:
            state = "Не определено"
        origin = "от цели" if responder == ip else "от маршрутизатора"
        code = f" ({annotation})" if annotation else ""
        summary = f"Ответ {origin} {responder} на переходе {hop}{code}."
        if state == "Ответ из префикса":
            witness = next(address for _, address, _ in reversed(replies) if address in prefix)
            summary += f" В префиксе {prefix} ответил {witness}."
    return state, summary


def assess_route(ip, port, prefix, reference):
    state, summary = describe_route(ip, tcp_route_probe(ip, port), prefix)
    if reference:
        address, response = reference.result()
        summary += f" Тестовый {address}, TCP/{port}: {response}."
    return {"ip": str(ip), "state": state, "ms": None, "metric": "TCP-маршрут",
            "error": "", "summary": summary}


def public_unicast(ip):
    return (ip.is_global and not ip.is_multicast and not getattr(ip, "scope_id", None)
            and getattr(ip, "ipv4_mapped", None) is None)


def make_report(task, country, label, extended=False):
    port = task["port"]
    if not isinstance(task["ips"], list) or not 1 <= len(task["ips"]) <= 1000:
        raise ValueError("Invalid list size")
    if any(not isinstance(ip, str) or len(ip) > 45 for ip in task["ips"]):
        raise ValueError("Invalid IP address")
    ips = list(dict.fromkeys(ipaddress.ip_address(ip) for ip in task["ips"]))
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    if any(not public_unicast(ip) for ip in ips):
        raise ValueError("Only public unicast IP addresses are accepted")
    date = datetime.now(timezone.utc).isoformat()
    trace = task.get("trace", extended)
    if type(trace) is not bool:
        raise ValueError("Invalid trace option")
    method = task.get("method", "tcp-icmp")
    if method not in ("dpi", "route", "tcp-icmp"):
        raise ValueError("Invalid measurement method")
    if method == "dpi" and port != 443:
        raise ValueError("DPI measurements require TCP port 443")
    prefix = ipaddress.ip_network(task["prefix"], strict=False) if task.get("prefix") else None
    reference_ip = ipaddress.ip_address(task["reference"]) if task.get("reference") else None
    if reference_ip and (not public_unicast(reference_ip) or not prefix or reference_ip not in prefix):
        raise ValueError("Reference must be a public unicast IP in the supplied prefix")

    def measure_reference():
        _, error = tcp_probe(reference_ip, port)
        return reference_ip, error.removeprefix("TCP: ") or "соединение установлено"

    workers = 12 if method == "route" or trace else 32
    with (ThreadPoolExecutor(max_workers=workers) as pool,
          ThreadPoolExecutor(max_workers=32) as auxiliary,
          ThreadPoolExecutor(max_workers=6) as routes,
          ThreadPoolExecutor(max_workers=2) as calibrators):
        reference = (auxiliary.submit(measure_reference)
                     if method == "route" and reference_ip and any(ip in prefix for ip in ips) else None)

        def measure(ip):
            if method == "route":
                in_prefix = prefix is not None and ip in prefix
                return assess_route(ip, port, prefix if in_prefix else None, reference if in_prefix else None)
            row = probe(ip, port, auxiliary, prefer_tcp=method == "dpi")
            if trace and method == "tcp-icmp" and row["state"] in {"Нет ответа", "Ошибка", ROUTE_UNREACHABLE}:
                row["summary"] += " " + assess_route(ip, port, None, None)["summary"]
            return row

        def finish_dpi(ip, direct, calibration):
            route = assess_dpi(ip, calibration.result())
            if direct["state"] != "Нет ответа":
                route.pop("silent_with_control", None)
            details = [direct["summary"], route.get("details", "")]
            if direct["state"] == ROUTE_UNREACHABLE and route["state"] in {"Не определено", "Вероятная блокировка ТСПУ"}:
                details.append(route["summary"])
                route["state"] = ROUTE_UNREACHABLE
                route["summary"] = "TCP-пакеты не удалось доставить до адреса."
            elif direct["state"] == "Ошибка" and route["state"] == "Вероятная блокировка ТСПУ":
                route["state"] = "Не определено"
            route["details"] = " ".join(filter(None, details))
            return route

        calibration = {}
        pending = {pool.submit(measure, ip): (index, False) for index, ip in enumerate(ips)}
        rows = [None] * len(ips)
        while pending:
            for future in wait(pending, return_when=FIRST_COMPLETED).done:
                index, routed = pending.pop(future)
                row = future.result()
                if method == "dpi" and not routed and row["state"] in {"Нет ответа", "Ошибка", ROUTE_UNREACHABLE}:
                    ip = ips[index]
                    if ip.version not in calibration:
                        calibration[ip.version] = calibrators.submit(calibrate_dpi, ip.version)
                    route = routes.submit(finish_dpi, ip, row, calibration[ip.version])
                    pending[route] = (index, True)
                    continue
                rows[index] = row
                if task.get("stream") is True:
                    print(json.dumps({"row": row}, ensure_ascii=False), flush=True)
    return {
        "schema": "ip-observatory-probe-v1", "country": country, "label": label,
        "date": date, "port": port, "rows": rows, "method": method, "trace": trace,
        **({"prefix": str(prefix)} if prefix else {}),
        **({"reference": str(reference_ip)} if reference_ip else {}),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("job", help="job.json downloaded from the site, or - for stdin")
    parser.add_argument("country", help="two-letter country code of probe egress")
    parser.add_argument("label", help="stable probe location or provider label")
    parser.add_argument("--extended", action="store_true", help="trace the TCP route when the target is silent")
    args = parser.parse_args()
    country = args.country.upper()
    if not re.fullmatch(r"[A-Z]{2}", country) or not 1 <= len(args.label.strip()) <= 80:
        parser.error("Provide a country code and a probe label (1–80 characters).")
    try:
        if args.job == "-":
            raw = sys.stdin.buffer.read(65_537)
            if len(raw) > 65_536:
                raise ValueError("Job is too large")
            task = json.loads(raw.decode("utf-8-sig"))
        else:
            with open(args.job, encoding="utf-8-sig") as file:
                task = json.load(file)
        report = make_report(task, country, args.label.strip(), args.extended)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))
    print(json.dumps(report, ensure_ascii=False))


if __name__ == "__main__":
    main()
