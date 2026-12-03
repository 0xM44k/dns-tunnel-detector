"""Single-detector replay."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from dns_tunnel.enforce import Journal, simulate
from dns_tunnel.pcap import read_pcap
from dns_tunnel.scapy_io import read_scapy_pcap, scapy_available
from dns_tunnel.types import proposal_to_dict

from dns_tunnel.dns import detect as DETECT


def inspect(path: str | Path, config: dict[str, Any], *, reader: str = "auto", exercise_rollback: bool = False) -> dict[str, Any]:
    started = time.perf_counter()
    if reader == "auto":
        reader = "scapy" if scapy_available() else "native"
    kwargs = {"max_packets": config["max_pcap_packets"], "max_frame": config["max_frame_bytes"]}
    if reader == "scapy":
        packets, warnings = read_scapy_pcap(path, **kwargs)
    elif reader == "native":
        packets, warnings = read_pcap(path, **kwargs)
    else:
        from dns_tunnel.errors import ConfigError
        raise ConfigError("reader must be auto, native, or scapy")
    proposals, details = DETECT(packets, config)
    journal = Journal(config["allowlist"], config["max_block_seconds"])
    decisions = [journal.apply(item) for item in proposals]
    snapshot = journal.snapshot()
    after = None
    if exercise_rollback:
        journal.rollback_all()
        after = journal.snapshot()
    return {
        "schema_version": 1,
        "reader": reader,
        "packet_count": len(packets),
        "warnings": warnings,
        "details": details,
        "decisions": [_decision(item) for item in decisions],
        "enforcement": snapshot,
        "after_rollback": after,
        "simulation": simulate(packets, decisions, journal.clock()),
        "elapsed_seconds": round(time.perf_counter() - started, 6),
        "alert_count": sum(1 for item in decisions if item.accepted and item.proposal.action != "pin_binding"),
    }


def _decision(decision) -> dict[str, object]:
    payload = proposal_to_dict(decision.proposal)
    payload.update({"id": decision.id, "accepted": decision.accepted, "detail": decision.detail, "rendered": decision.rendered, "inverse": decision.inverse})
    return payload
