"""Replay command."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dns_tunnel.config import load_config
from dns_tunnel.errors import DefenseLabError
from dns_tunnel.run import inspect


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dns_tunnel")
    parser.add_argument("pcap")
    parser.add_argument("--config", default="configs/lab.json")
    parser.add_argument("--reader", default="auto", choices=["auto", "native", "scapy"])
    parser.add_argument("--out")
    parser.add_argument("--telemetry")
    parser.add_argument("--exercise-rollback", action="store_true")
    args = parser.parse_args(argv)
    try:
        report = inspect(args.pcap, load_config(args.config), reader=args.reader, exercise_rollback=args.exercise_rollback)
    except DefenseLabError as exc:
        sys.stderr.write(str(exc) + "\n")
        return 2
    report["tool"] = "dns_tunnel"
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    if args.telemetry:
        lines = []
        for decision in report["decisions"]:
            lines.append(json.dumps({"event": "decision", "action": decision["action"], "target": decision["target"], "accepted": decision["accepted"], "executed": False}, sort_keys=True))
        lines.append(json.dumps({"event": "simulation", "forwarded": report["simulation"]["forwarded"], "mitigated": report["simulation"]["mitigated"], "executed": False}, sort_keys=True))
        Path(args.telemetry).write_text("\n".join(lines) + "\n", encoding="utf-8")
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
