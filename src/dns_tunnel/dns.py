"""DNS tunneling heuristics for replayed queries.

A single long or high-entropy name is only an observation. An alert requires
that shape signal plus a behavioral signal: query rate, subdomain cardinality,
or a run of unusual query types. Allowlisted suffixes are suppressed.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from dns_tunnel.entropy import shannon_entropy
from dns_tunnel.types import Packet, Proposal

RARE_TYPES = {16, 10, 255}  # TXT, NULL, ANY


def detect(packets: list[Packet], config: dict[str, Any]) -> tuple[list[Proposal], dict[str, object]]:
    options = config["dns"]
    groups: dict[tuple[str, str], list[dict[str, object]]] = defaultdict(list)
    for packet in packets:
        source = packet.src_ip or "unknown"
        for query in packet.dns_queries:
            parent = registrable_domain(query.name, options["multi_suffixes"])
            groups[(source, parent)].append(
                {
                    "timestamp": packet.timestamp,
                    "name": query.name.lower().rstrip("."),
                    "qtype": query.qtype,
                }
            )
    proposals: list[Proposal] = []
    observations: list[dict[str, object]] = []
    for (source, parent), queries in groups.items():
        queries.sort(key=lambda item: float(item["timestamp"]))
        window = float(options["window_seconds"])
        end = float(queries[-1]["timestamp"])
        recent = [item for item in queries if float(item["timestamp"]) >= end - window]
        shape, shape_reasons = _shape(recent, options)
        behavior, behavior_reasons = _behavior(recent, options)
        allowed = _allowed(parent, options["allow_suffixes"])
        observation = {
            "source": source,
            "parent": parent,
            "queries": len(recent),
            "shape": shape_reasons,
            "behavior": behavior_reasons,
            "alert": bool(shape and behavior and not allowed),
            "suppressed": bool(shape and behavior and allowed),
            "example": _clip(str(recent[-1]["name"])),
        }
        if shape_reasons or behavior_reasons:
            observations.append(observation)
        if observation["alert"]:
            proposals.append(
                Proposal(
                    detector="dns",
                    action="alert",
                    target=source,
                    severity="high",
                    reason="query shape and query behavior both look like DNS tunneling",
                    evidence={
                        "parent": parent,
                        "shape": shape_reasons,
                        "behavior": behavior_reasons,
                        "example": observation["example"],
                    },
                )
            )
    observations.sort(key=lambda item: (str(item["source"]), str(item["parent"])))
    return proposals, {"observations": observations[:100], "alerts": len(proposals)}


def registrable_domain(name: str, multi_suffixes: list[str]) -> str:
    labels = [part for part in name.lower().rstrip(".").split(".") if part]
    if len(labels) < 2:
        return ".".join(labels)
    ordered = sorted(multi_suffixes, key=lambda item: len(item.split(".")), reverse=True)
    for suffix in ordered:
        parts = [part for part in suffix.lower().split(".") if part]
        if labels[-len(parts) :] == parts and len(labels) > len(parts):
            return ".".join(labels[-(len(parts) + 1) :])
    return ".".join(labels[-2:])


def _shape(queries: list[dict[str, object]], options: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    for query in queries:
        labels = str(query["name"]).split(".")
        if any(len(label) >= options["long_label"] for label in labels):
            reasons.append("long_label")
        if len(str(query["name"])) >= options["long_name"]:
            reasons.append("long_name")
        for label in labels:
            if len(label) < options["entropy_min_label"]:
                continue
            if shannon_entropy(label.encode("ascii", "replace")) >= options["entropy_threshold"]:
                reasons.append("label_entropy")
                break
        if _kl_divergence(str(query["name"])) >= float(options.get("kl_threshold", 2.0)) and any(
            len(label) >= options["entropy_min_label"] for label in labels
        ):
            reasons.append("kl_divergence")
    unique = list(dict.fromkeys(reasons))
    return bool(unique), unique


def _behavior(queries: list[dict[str, object]], options: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    names = {str(item["name"]) for item in queries}
    if len(queries) >= options["rate_threshold"]:
        reasons.append("query_rate")
    if len(names) >= options["cardinality_threshold"]:
        reasons.append("subdomain_cardinality")
    rare = sum(1 for item in queries if int(item["qtype"]) in RARE_TYPES)
    if len(queries) >= options["min_type_queries"] and rare / len(queries) >= options["rare_fraction"]:
        reasons.append("unusual_type_frequency")
    if _periodic(queries):
        reasons.append("periodic_beacon")
    return bool(reasons), reasons


def _allowed(parent: str, suffixes: list[str]) -> bool:
    for suffix in suffixes:
        item = suffix.lower().rstrip(".")
        if parent == item or parent.endswith("." + item):
            return True
    return False


def _clip(value: str) -> str:
    cleaned = value.replace("\n", "")
    return cleaned if len(cleaned) <= 180 else cleaned[:180] + "..."


_BENIGN_LETTERS = "etaoinshrdlcumwfgypbvkjxqz"


def _kl_divergence(name: str) -> float:
    import math

    letters = [char for char in name.lower() if "a" <= char <= "z"]
    if len(letters) < 8:
        return 0.0
    baseline = {char: 0.5 / 26 for char in _BENIGN_LETTERS}
    for index, char in enumerate(_BENIGN_LETTERS):
        baseline[char] += (26 - index) / 400
    total = sum(baseline.values())
    baseline = {char: value / total for char, value in baseline.items()}
    counts: dict[str, int] = {}
    for char in letters:
        counts[char] = counts.get(char, 0) + 1
    observed = len(letters)
    divergence = 0.0
    for char, count in counts.items():
        probability = count / observed
        divergence += probability * math.log2(probability / baseline.get(char, 0.5 / 26))
    return divergence


def _periodic(queries: list[dict[str, object]]) -> bool:
    if len(queries) < 8:
        return False
    times = sorted(float(item["timestamp"]) for item in queries)
    gaps = [times[index + 1] - times[index] for index in range(len(times) - 1)]
    gaps = [gap for gap in gaps if gap > 0]
    if len(gaps) < 7:
        return False
    mean = sum(gaps) / len(gaps)
    if mean <= 0:
        return False
    variance = sum((gap - mean) ** 2 for gap in gaps) / len(gaps)
    return (variance ** 0.5) / mean <= 0.2
