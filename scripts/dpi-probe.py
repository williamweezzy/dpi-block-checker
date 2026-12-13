#!/usr/bin/env python3
"""Run the IP probe from a restricted SSH command."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import probe


if __name__ == "__main__":
    sys.argv[1:] = ["-", "XX", "SSH"]
    probe.main()
