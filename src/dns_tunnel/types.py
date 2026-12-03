"""Packet and response records shared by the network track."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class DnsQuery:
    name: str
    qtype: int
    qclass: int


@dataclass
class ArpInfo:
    operation: int
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str


@dataclass
class Packet:
    timestamp: float
    length: int
    src_mac: str
    dst_mac: str
    ethertype: int
    src_ip: str | None = None
    dst_ip: str | None = None
    ip_proto: int | None = None
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: int | None = None
    icmp_type: int | None = None
    payload: bytes = b""
    dns_queries: tuple[DnsQuery, ...] = ()
    arp: ArpInfo | None = None
    warnings: tuple[str, ...] = ()


@dataclass
class Proposal:
    detector: str
    action: str
    target: str
    severity: str
    reason: str
    ttl_seconds: float = 0.0
    evidence: dict = field(default_factory=dict)
    pps: float | None = None


def proposal_to_dict(proposal: Proposal) -> dict[str, object]:
    return {
        "detector": proposal.detector,
        "action": proposal.action,
        "target": proposal.target,
        "severity": proposal.severity,
        "reason": proposal.reason,
        "ttl_seconds": proposal.ttl_seconds,
        "pps": proposal.pps,
        "evidence": proposal.evidence,
    }
