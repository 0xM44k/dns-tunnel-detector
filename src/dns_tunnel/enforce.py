"""Simulated enforcement journal.

This is the only place that records blocks, rate limits, and pins. It renders
recovery text and never applies it to the host. Allowlisted addresses are
rejected before state changes. TTLs are clamped.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from dns_tunnel.errors import SafetyError
from dns_tunnel.types import Packet, Proposal
from dns_tunnel.safety import ip_in_allowlist, parse_ip, parse_mac


@dataclass
class Decision:
    id: str
    proposal: Proposal
    accepted: bool
    detail: str
    rendered: list[str] = field(default_factory=list)
    inverse: list[str] = field(default_factory=list)


class Journal:
    def __init__(
        self,
        allowlist: list[str],
        max_block_seconds: int,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.allowlist = list(allowlist)
        self.max_block_seconds = max_block_seconds
        self.clock = clock or time.time
        self.blocks: dict[str, dict[str, object]] = {}
        self.rates: dict[str, dict[str, object]] = {}
        self.pins: dict[str, dict[str, object]] = {}
        self.recommendations: list[dict[str, str]] = []
        self.history: list[dict[str, object]] = []
        self._next = 1

    def apply(self, proposal: Proposal) -> Decision:
        decision_id = f"d{self._next}"
        self._next += 1
        if proposal.action == "alert":
            return self._record(decision_id, proposal, True, "logged", [], [])
        if proposal.action == "recommend_port_disable":
            mac = parse_mac(proposal.target)
            self.recommendations.append({"id": decision_id, "mac": mac, "reason": proposal.reason})
            rendered = [f"# recommend disabling the switch port for MAC {mac}"]
            inverse = [f"# clear switch-port recommendation {decision_id}"]
            return self._record(decision_id, proposal, True, "recorded", rendered, inverse, mac=mac)
        if proposal.action == "pin_binding":
            ip = parse_ip(proposal.target)
            mac = parse_mac(str(proposal.evidence.get("mac", "")))
            previous = self.pins.get(ip)
            self.pins[ip] = {"id": decision_id, "mac": mac}
            rendered = [f"# pin {ip} to {mac}"]
            inverse = [f"# restore previous pin for {ip} id={decision_id}"]
            return self._record(
                decision_id, proposal, True, "pinned", rendered, inverse, previous_pin=previous, target=ip
            )
        if proposal.action not in {"block_ip", "rate_limit"}:
            raise SafetyError(f"unknown enforcement action: {proposal.action}")
        ip = parse_ip(proposal.target)
        if ip_in_allowlist(ip, self.allowlist):
            return self._record(decision_id, proposal, False, "allowlist", [], [], target=ip)
        ttl = min(float(proposal.ttl_seconds), float(self.max_block_seconds))
        if proposal.ttl_seconds > self.max_block_seconds:
            detail = "ttl_clamped"
        else:
            detail = "applied"
        if ttl <= 0:
            return self._record(decision_id, proposal, False, "ttl", [], [], target=ip)
        expires = self.clock() + ttl
        if proposal.action == "block_ip":
            previous = self.blocks.get(ip)
            self.blocks[ip] = {"id": decision_id, "expires": expires, "reason": proposal.reason}
            rendered = [f"iptables -A DEFENSE_LAB -s {ip} -j DROP -m comment --comment {decision_id}"]
            inverse = [f"iptables -D DEFENSE_LAB -s {ip} -j DROP -m comment --comment {decision_id}"]
            return self._record(
                decision_id,
                proposal,
                True,
                detail,
                rendered,
                inverse,
                previous_block=previous,
                target=ip,
            )
        pps = proposal.pps if proposal.pps is not None else 1
        if pps < 1:
            return self._record(decision_id, proposal, False, "pps", [], [], target=ip)
        previous = self.rates.get(ip)
        self.rates[ip] = {"id": decision_id, "expires": expires, "pps": float(pps)}
        rendered = [f"# rate-limit {ip} to {float(pps):.0f} pps id={decision_id}"]
        inverse = [f"# remove rate-limit {ip} id={decision_id}"]
        return self._record(
            decision_id,
            proposal,
            True,
            detail,
            rendered,
            inverse,
            previous_rate=previous,
            target=ip,
        )

    def rollback(self, decision_id: str) -> dict[str, object]:
        record = next((item for item in self.history if item["id"] == decision_id), None)
        if record is None:
            raise SafetyError(f"unknown decision {decision_id}")
        if record["rolled"]:
            return {"id": decision_id, "rolled_back": True, "detail": "already_rolled_back"}
        if not record["accepted"] or record["action"] in {"alert"}:
            record["rolled"] = True
            return {"id": decision_id, "rolled_back": True, "detail": "nothing_to_undo"}
        if not self._current(record):
            raise SafetyError("decision was superseded; roll back the newer decision first")
        self._restore(record)
        record["rolled"] = True
        return {
            "id": decision_id,
            "rolled_back": True,
            "detail": "restored",
            "inverse": list(record["inverse"]),
        }

    def rollback_all(self) -> list[dict[str, object]]:
        results = []
        for record in reversed(self.history):
            if record["accepted"] and not record["rolled"] and record["action"] != "alert":
                results.append(self.rollback(str(record["id"])))
        return results

    def active_blocks(self) -> dict[str, dict[str, object]]:
        now = self.clock()
        return {ip: item for ip, item in self.blocks.items() if float(item["expires"]) > now}

    def active_rates(self) -> dict[str, dict[str, object]]:
        now = self.clock()
        return {ip: item for ip, item in self.rates.items() if float(item["expires"]) > now}

    def snapshot(self) -> dict[str, object]:
        return {
            "executed": False,
            "active_blocks": sorted(self.active_blocks()),
            "active_rates": {ip: item["pps"] for ip, item in self.active_rates().items()},
            "pins": {ip: item["mac"] for ip, item in self.pins.items()},
            "recommendations": list(self.recommendations),
            "rendered_plan": [line for record in self.history for line in record["rendered"]],  # type: ignore[index]
            "rollback_plan": [
                line
                for record in reversed(self.history)
                if record["accepted"] and not record["rolled"]
                for line in record["inverse"]  # type: ignore[index]
            ],
        }

    def _record(
        self,
        decision_id: str,
        proposal: Proposal,
        accepted: bool,
        detail: str,
        rendered: list[str],
        inverse: list[str],
        **state: object,
    ) -> Decision:
        self.history.append(
            {
                "id": decision_id,
                "action": proposal.action,
                "accepted": accepted,
                "rolled": False,
                "rendered": rendered,
                "inverse": inverse,
                "target": state.get("target", proposal.target),
                "previous_block": state.get("previous_block"),
                "previous_rate": state.get("previous_rate"),
                "previous_pin": state.get("previous_pin"),
                "mac": state.get("mac"),
            }
        )
        return Decision(decision_id, proposal, accepted, detail, rendered, inverse)

    def _current(self, record: dict[str, object]) -> bool:
        action = record["action"]
        target = str(record["target"])
        if action == "block_ip":
            return target in self.blocks and self.blocks[target]["id"] == record["id"]
        if action == "rate_limit":
            return target in self.rates and self.rates[target]["id"] == record["id"]
        if action == "pin_binding":
            return target in self.pins and self.pins[target]["id"] == record["id"]
        if action == "recommend_port_disable":
            return any(item["id"] == record["id"] for item in self.recommendations)
        return False

    def _restore(self, record: dict[str, object]) -> None:
        action = record["action"]
        target = str(record["target"])
        if action == "block_ip":
            previous = record["previous_block"]
            if previous is None:
                self.blocks.pop(target, None)
            else:
                self.blocks[target] = previous  # type: ignore[assignment]
        elif action == "rate_limit":
            previous = record["previous_rate"]
            if previous is None:
                self.rates.pop(target, None)
            else:
                self.rates[target] = previous  # type: ignore[assignment]
        elif action == "pin_binding":
            previous = record["previous_pin"]
            if previous is None:
                self.pins.pop(target, None)
            else:
                self.pins[target] = previous  # type: ignore[assignment]
        elif action == "recommend_port_disable":
            self.recommendations = [item for item in self.recommendations if item["id"] != record["id"]]


def simulate(packets: list[Packet], decisions: list[Decision], now: float) -> dict[str, int]:
    blocked = set()
    rates: dict[str, float] = {}
    for decision in decisions:
        if not decision.accepted:
            continue
        if decision.proposal.action == "block_ip":
            blocked.add(decision.proposal.target)
        elif decision.proposal.action == "rate_limit" and decision.proposal.pps is not None:
            rates[decision.proposal.target] = float(decision.proposal.pps)
    buckets: dict[str, dict[str, float]] = {}
    forwarded = 0
    mitigated = 0
    for packet in packets:
        source = packet.src_ip
        if source is None or packet.ip_proto is None:
            forwarded += 1
            continue
        if source in blocked:
            mitigated += 1
            continue
        limit = rates.get(source)
        if limit is not None and not _token_allow(buckets, source, packet.timestamp, limit):
            mitigated += 1
            continue
        forwarded += 1
    return {"forwarded": forwarded, "mitigated": mitigated, "evaluated_at": int(now)}


def _token_allow(state: dict[str, dict[str, float]], ip: str, timestamp: float, pps: float) -> bool:
    bucket = state.get(ip)
    if bucket is None:
        state[ip] = {"tokens": pps - 1.0, "ts": timestamp}
        return True
    elapsed = max(0.0, timestamp - bucket["ts"])
    bucket["tokens"] = min(pps, bucket["tokens"] + elapsed * pps)
    bucket["ts"] = timestamp
    if bucket["tokens"] >= 1.0:
        bucket["tokens"] -= 1.0
        return True
    return False
