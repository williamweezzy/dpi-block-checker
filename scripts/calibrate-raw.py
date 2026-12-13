#!/usr/bin/python3 -I
"""Run the home IPv4 calibrator with CAP_NET_RAW and no other capabilities."""
import ipaddress
import os
import sys


CONTROLS = {
    ("www.wikipedia.org", "rutracker.org"),
    ("www.kernel.org", "rutracker.org"),
    ("www.google.com", "www.youtube.com"),
}


def main():
    if len(sys.argv) != 4 or tuple(sys.argv[2:]) not in CONTROLS:
        sys.exit("Invalid control pair")
    try:
        target = ipaddress.IPv4Address(sys.argv[1])
    except ValueError:
        sys.exit("Invalid IPv4 address")
    if not target.is_global or target.is_multicast or target.is_reserved:
        sys.exit("Public unicast IPv4 address required")

    os.chdir("/")
    command = [
        "/usr/bin/setpriv", "--reuid=nobody", "--regid=nogroup", "--clear-groups",
        "--bounding-set=-all,+net_raw", "--inh-caps=-all,+net_raw",
        "--ambient-caps=+net_raw", "--no-new-privs", "--",
        "/usr/bin/python3", "-I", "-B", "/usr/local/libexec/ip-observatory/calibrate_dpi.py",
        str(target), *sys.argv[2:], "--max-ttl", "12", "--timeout", "0.6",
    ]
    os.execve(command[0], command, {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"})


if __name__ == "__main__":
    main()
