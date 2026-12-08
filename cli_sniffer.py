"""Command-line entry point for CodeAlpha Packet Analyzer."""

import sys

from codealpha_sniffer.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
