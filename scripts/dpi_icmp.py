#!/usr/bin/env python3
"""Temporarily accept ICMP TTL errors matching the VPS probe's TCP/443 flows."""

import argparse
from contextlib import contextmanager, suppress
import fcntl
import ipaddress
import json
import socket
import subprocess


NFT = "/usr/sbin/nft"
SET = "ip_observatory_probes"
TAG = "ip-observatory exact TCP probes"
CHAIN = ["inet", "zapret", "prerouting"]
RULE = (
    f'insert rule {" ".join(CHAIN)} icmp type time-exceeded icmp code 0 '
    "@th,64,8 0x45 @th,136,8 6 @th,240,16 443 "
    f'@th,160,32 . @th,192,32 . @th,224,16 @{SET} counter accept comment "{TAG}"'
)


def nft(args, script=None, check=True):
    return subprocess.run([NFT, *args], input=script, text=True,
                          capture_output=True, timeout=4, check=check)


def own_rule():
    entries = json.loads(nft(["-j", "list", "chain", *CHAIN]).stdout)["nftables"]
    return next((entry["rule"] for entry in entries
                 if entry.get("rule", {}).get("comment") == TAG), None)


def ensure_rule():
    with open("/run/ip-observatory-icmp.lock", "a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if own_rule():
            return
        commands = []
        if nft(["list", "set", "inet", "zapret", SET], check=False).returncode:
            commands.append(f"add set inet zapret {SET} "
                            "{ typeof @th,160,32 . @th,192,32 . @th,224,16; flags timeout; }")
        # This chain runs before the two zapret drops for ICMP type 11.
        commands.append(RULE)
        script = "\n".join(commands) + "\n"
        nft(["-c", "-f", "-"], script)
        nft(["-f", "-"], script)


@contextmanager
def allow_icmp(source, target, port):
    ensure_rule()
    entry = f"{int(ipaddress.IPv4Address(source)):#x} . {int(ipaddress.IPv4Address(target)):#x} . {int(port)}"
    nft(["-f", "-"], f"add element inet zapret {SET} {{ {entry} timeout 18s }}\n")
    try:
        yield
    finally:
        with suppress(subprocess.SubprocessError):
            nft(["-f", "-"], f"delete element inet zapret {SET} {{ {entry} }}\n", check=False)


def trace(target, start):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
        route.connect((str(target), 443))
        source = route.getsockname()[0]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserve:
        reserve.bind((source, 0))
        port = reserve.getsockname()[1]
    args = ["/usr/sbin/traceroute", "-4", "-T", "-n", "-N", "1",
            "-w", "0.45", "-p", "443", f"--sport={port}", "-s", source]
    if start:
        args += ["-f", str(start), "-m", str(start + 2), "-q", "3"]
    else:
        args += ["-m", "30", "-q", "1"]
    with allow_icmp(source, target, port):
        return subprocess.run([*args, str(target)], timeout=15, check=False).returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=ipaddress.IPv4Address)
    parser.add_argument("start", type=int)
    args = parser.parse_args()
    if not args.target.is_global or args.target.is_multicast or not 0 <= args.start <= 63:
        parser.error("Public unicast IPv4 address and hop limit required")
    try:
        return trace(args.target, args.start)
    except (OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"DPI block checker ICMP exception failed: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
