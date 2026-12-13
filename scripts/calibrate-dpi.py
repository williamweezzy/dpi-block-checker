#!/usr/bin/env python3
"""Diagnose the DPI boundary with TTL-limited TLS traffic."""

import argparse
from contextlib import nullcontext
import json
import ipaddress
import re
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import time


ICMP_POLICY = Path("/usr/local/libexec/ip-observatory/dpi_icmp.py")
ZAPRET_MARK = 0x40000000
if ICMP_POLICY.is_file():
    sys.path.insert(0, str(ICMP_POLICY.parent))
    from dpi_icmp import allow_icmp
else:
    allow_icmp = None


def client_hello(name):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    connection = context.wrap_bio(incoming, outgoing, server_hostname=name)
    try:
        connection.do_handshake()
    except ssl.SSLWantReadError:
        pass
    result = outgoing.read()
    if not result:
        raise RuntimeError("TLS ClientHello was empty")
    return result


def prepare_control(connection, ttl=None):
    # The optional local policy uses this mark to leave the calibration ClientHello intact.
    # Set it after connect, on the two TLS controls only.
    if allow_icmp is not None and connection.family == socket.AF_INET:
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, ZAPRET_MARK)
    if ttl is None:
        return
    if connection.family == socket.AF_INET6:
        connection.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, ttl)
    else:
        connection.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)


def tls_reply(target, name, timeout, ttl=None):
    try:
        connection = socket.create_connection((target, 443), timeout=timeout)
    except OSError:
        return "connect_error"
    with connection:
        prepare_control(connection, ttl)
        try:
            connection.sendall(client_hello(name))
            with connection.makefile("rb") as stream:
                header = stream.read(5)
        except socket.timeout:
            return "no_reply"
        except OSError:
            return "socket_error"
    if (len(header) == 5 and header[0] in (21, 22) and header[1] == 3
            and 0 < int.from_bytes(header[3:5], "big") <= 18_432):
        return "tls_reply"
    return "unexpected_reply"


def check_control(target, control_sni, test_sni, timeout, control_ttl=None):
    context = ssl.create_default_context()
    observations = []
    for attempt in range(2):
        ttl = control_ttl + attempt if control_ttl is not None else None
        try:
            with socket.create_connection((target, 443), timeout=timeout) as connection:
                prepare_control(connection, ttl)
                with context.wrap_socket(connection, server_hostname=control_sni):
                    pass
        except OSError:
            return "control_tls_unstable"
        observations.append(tls_reply(target, test_sni, timeout, ttl))
    if all(test == "tls_reply" for test in observations):
        return "both_sni_reply"
    if any(test != "no_reply" for test in observations):
        return "test_tls_unstable"
    return None


def drain(receiver):
    receiver.setblocking(False)
    try:
        while True:
            receiver.recv(65535)
    except BlockingIOError:
        pass
    finally:
        receiver.setblocking(True)


def matched_icmp(packet, source, destination, source_port, destination_port):
    if ":" in destination:
        # Linux raw ICMPv6 sockets start at the ICMP header.
        if len(packet) < 52 or packet[:2] != b"\x03\x00":
            return False
        quoted = packet[8:]
        return (quoted[0] >> 4 == 6 and quoted[6] == socket.IPPROTO_TCP
                and quoted[8:24] == socket.inet_pton(socket.AF_INET6, source)
                and quoted[24:40] == socket.inet_pton(socket.AF_INET6, destination)
                and quoted[40:44] == struct.pack("!HH", source_port, destination_port))
    if len(packet) < 56 or packet[0] >> 4 != 4:
        return False
    outer = (packet[0] & 15) * 4
    if packet[outer:outer + 2] != b"\x0b\x00":
        return False
    quoted = outer + 8
    if len(packet) < quoted + 20 or packet[quoted] >> 4 != 4:
        return False
    inner = (packet[quoted] & 15) * 4
    tcp = quoted + inner
    return (len(packet) >= tcp + 4 and packet[quoted + 9] == 6
            and packet[quoted + 12:quoted + 16] == socket.inet_aton(source)
            and packet[quoted + 16:quoted + 20] == socket.inet_aton(destination)
            and packet[tcp:tcp + 4] == struct.pack("!HH", source_port, destination_port))


def quotes_client_hello(packet, hello):
    quoted = (packet[0] & 15) * 4 + 8
    tcp = quoted + (packet[quoted] & 15) * 4
    if len(packet) < tcp + 20:
        return False
    payload = tcp + (packet[tcp + 12] >> 4) * 4
    if payload < tcp + 20:
        return False
    quote = packet[payload:payload + 19]
    # Some routers quote 16 payload bytes, and nfqws can split off the first byte.
    # Require at least five bytes of this probe's ClientHello.random in either form.
    return len(quote) >= 16 and (hello.startswith(quote) or hello[1:].startswith(quote))


def peer_closed(connection):
    connection.setblocking(False)
    try:
        return connection.recv(1, socket.MSG_PEEK) == b""
    except BlockingIOError:
        return False
    except (ConnectionResetError, BrokenPipeError):
        return True
    finally:
        connection.setblocking(True)


def probe(receiver, target, port, name, ttl, timeout):
    hello = client_hello(name)
    with socket.create_connection((target, port), timeout=3) as connection:
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        source, source_port, *_ = connection.getsockname()
        drain(receiver)
        prepare_control(connection, ttl)
        use_policy = allow_icmp is not None and ":" not in target
        policy = allow_icmp(source, target, source_port) if use_policy else nullcontext()
        with policy:
            connection.sendall(hello)
            deadline = time.monotonic() + timeout
            router = None
            while time.monotonic() < deadline:
                receiver.settimeout(deadline - time.monotonic())
                try:
                    packet, address = receiver.recvfrom(65535)
                except socket.timeout:
                    break
                if (matched_icmp(packet, source, target, source_port, port)
                        and (not use_policy or quotes_client_hello(packet, hello))):
                    router = address[0]
                    break
        if router:
            return "icmp_time_exceeded", router
        if peer_closed(connection):
            return "tcp_closed", None
        info = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
        if struct.unpack_from("I", info, 24)[0] == 0:
            return "tcp_acknowledged", None
        return "timeout", None


def tcp_route(target, start, count=3):
    result = subprocess.run(
        ["/usr/sbin/traceroute", "-T", "-n", "-f", str(start), "-m",
         str(start + count - 1), "-q", "3", "-w", "1", "-p", "443", target],
        capture_output=True, text=True, timeout=12, check=False,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "traceroute failed")
    for line in result.stdout.splitlines()[1:]:
        match = re.match(r"^\s*(\d+)\s+(.+)$", line)
        if not match:
            continue
        addresses = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", match[2])
        if addresses:
            return {"outcome": "passed", "ttl": int(match[1]), "router": addresses[0]}
    return {"outcome": "timeout", "ttl": None, "router": None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target")
    parser.add_argument("control_sni")
    parser.add_argument("test_sni")
    parser.add_argument("--max-ttl", type=int, default=15)
    parser.add_argument("--timeout", type=float, default=0.7)
    parser.add_argument("--check-only", action="store_true", help="only validate the TLS control pair")
    parser.add_argument("--control-ttl", type=int, help="verify TLS at the observed endpoint TTL and the next hop")
    parser.add_argument("--scan", nargs="*", default=[])
    args = parser.parse_args()
    target = ipaddress.ip_address(args.target)
    if not 1 <= args.max_ttl <= 64 or not 0.1 <= args.timeout <= 3:
        parser.error("Invalid TTL or timeout")
    if args.control_ttl is not None and (not args.check_only or not 1 <= args.control_ttl <= 30):
        parser.error("Control TTL requires --check-only and a value between 1 and 30")
    reason = check_control(args.target, args.control_sni, args.test_sni, max(args.timeout, 1.5), args.control_ttl)
    if reason:
        print(json.dumps({"calibration": "unavailable", "reason": reason}))
        return
    if args.check_only:
        print(json.dumps({"control": "verified"}))
        return
    family, protocol = ((socket.AF_INET6, socket.IPPROTO_ICMPV6) if target.version == 6
                        else (socket.AF_INET, socket.IPPROTO_ICMP))
    with socket.socket(family, socket.SOCK_RAW, protocol) as receiver:
        def sample(ttl):
            return tuple(probe(receiver, args.target, 443, name, ttl, args.timeout)
                         for name in (args.control_sni, args.test_sni))

        observations = {}
        for ttl in range(1, args.max_ttl + 1):
            try:
                pair = sample(ttl)
            except OSError as error:
                print(json.dumps({"calibration": "unavailable", "reason": "probe_error",
                                  "ttl": ttl, "error": str(error)}))
                return
            observations[ttl] = [tuple(outcome for outcome, _ in pair)]
            for name, (outcome, router) in zip((args.control_sni, args.test_sni), pair):
                print(json.dumps({"ttl": ttl, "sni": name, "outcome": outcome, "router": router}), flush=True)

        expiry = "icmp_time_exceeded"
        positive = {expiry, "tcp_acknowledged"}
        if allow_icmp and target.version == 4:
            last_shared = max((ttl for ttl, pairs in observations.items() if (expiry, expiry) in pairs), default=0)
            first_ack = next((ttl for ttl, pairs in observations.items() if pairs[0][0] == "tcp_acknowledged"),
                             args.max_ttl)
            # Repeat a few silent hops in the gap where the original payload may have been split.
            for ttl in range(last_shared + 1, min(last_shared + 5, first_ack)):
                if observations[ttl] != [("timeout", "timeout")]:
                    continue
                for _ in range(2):
                    observations[ttl].append(tuple(outcome for outcome, _ in sample(ttl)))

        last_test_reply = max((ttl for ttl, pairs in observations.items()
                               if any(test in positive for _, test in pairs)), default=0)
        candidates = [ttl for ttl in range(last_test_reply + 1, args.max_ttl)
                      if (expiry, "timeout") in observations[ttl]
                      and all(test == "timeout" for _, test in observations[ttl])]
        if not candidates:
            reason = ("no_differential_drop" if any(control == expiry for pairs in observations.values()
                                                    for control, _ in pairs)
                      else "no_control_icmp")
            print(json.dumps({"calibration": "unavailable", "reason": reason}))
            return

        def confirmed(ttl, controls, expected_test):
            pairs = observations[ttl]
            for _ in range(3):
                if expected_test == "timeout" and any(test != expected_test for _, test in pairs):
                    return False
                if len(pairs) >= 3 and sum(control in controls and test == expected_test for control, test in pairs) >= 2:
                    return True
                (control, _), (test, _) = sample(ttl)
                pairs.append((control, test))
            return (sum(control in controls and test == expected_test for control, test in pairs) >= 2
                    and (expected_test != "timeout" or all(test == expected_test for _, test in pairs)))

        boundary = lower = witness = None
        for ttl in candidates:
            if not confirmed(ttl, {expiry}, "timeout"):
                continue
            earlier = [n for n in range(ttl - 1, 0, -1) if (expiry, expiry) in observations[n]]
            lower = next((n for n in earlier if confirmed(n, {expiry}, expiry)), None)
            if lower is None:
                continue
            later = [n for n in range(ttl + 1, args.max_ttl + 1)
                     if any(control in positive and test == "timeout" for control, test in observations[n])]
            witness = next((n for n in later if confirmed(n, positive, "timeout")), None)
            if witness is not None:
                boundary = ttl
                break
        if boundary is None:
            print(json.dumps({"calibration": "unavailable", "reason": "unstable_boundary"}))
            return
        print(json.dumps({"calibration": "measured", "first_drop_ttl": boundary,
                          "last_clear_ttl": lower, "control_witness_ttl": witness,
                          "post_filter_start_ttl": witness + 1}))
        if args.scan:
            control_route = tcp_route(args.target, witness + 1)
            print(json.dumps({"control_route": control_route}), flush=True)
            if control_route["outcome"] != "passed":
                print(json.dumps({"scan": "unavailable", "reason": "control_not_reached"}))
                return
            for target in args.scan:
                address = ipaddress.ip_address(target)
                if address.version != 4 or not address.is_global:
                    parser.error("Scan accepts public IPv4 addresses only")
                attempts = []
                for _ in range(3):
                    result = tcp_route(target, witness + 1)
                    attempts.append(result)
                    if result["outcome"] == "passed":
                        break
                print(json.dumps({"ip": target, "route": attempts[-1],
                                  "attempts": len(attempts)}), flush=True)


if __name__ == "__main__":
    main()
