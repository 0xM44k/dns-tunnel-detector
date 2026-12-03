"""Strict configuration.

Unknown keys are errors. A typo must not silently disable an allowlist,
a size cap, or a threshold. Nested maps that are open by nature (ARP
bindings) are validated value-by-value.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from dns_tunnel.errors import ConfigError
from dns_tunnel.safety import parse_ip, parse_mac, parse_network

DEFAULTS: dict[str, Any] = {
    "schema_version": 1,
    "max_file_bytes": 32 * 1024 * 1024,
    "max_pcap_packets": 200_000,
    "max_frame_bytes": 262_144,
    "max_block_seconds": 600,
    "live_capture": False,
    "allowlist": ["127.0.0.1/32"],
    "triage": {
        "min_string_length": 4,
        "max_strings": 5000,
        "section_entropy_threshold": 7.2,
        "file_entropy_threshold": 7.5,
    },
    "yara": {"max_steps": 5_000_000, "max_jump": 16},
    "ml": {"target_fpr": 0.05, "seed": 7},
    "ids": {
        "window_seconds": 5.0,
        "port_scan_unique_ports": 15,
        "icmp_pps": 20,
        "scan_action": "block_ip",
        "signature_action": "alert",
        "block_ttl_seconds": 120,
        "signatures": [],
        "max_sources": 10000,
    },
    "ddos": {
        "window_seconds": 1.0,
        "source_pps": 50,
        "icmp_pps": 20,
        "aggregate_pps": 5000,
        "mode": "rate_limit",
        "block_ttl_seconds": 60,
        "max_sources": 10000,
    },
    "arp": {
        "flap_limit": 2,
        "bindings": {},
    },
    "dns": {
        "window_seconds": 60.0,
        "long_label": 40,
        "long_name": 80,
        "entropy_threshold": 3.8,
        "entropy_min_label": 20,
        "rate_threshold": 8,
        "cardinality_threshold": 6,
        "rare_fraction": 0.5,
        "min_type_queries": 5,
        "allow_suffixes": ["windowsupdate.com", "microsoft.com"],
        "multi_suffixes": ["co.uk", "com.au", "co.jp", "com.br", "co.za", "co.in"],
    },
}


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    config = copy.deepcopy(DEFAULTS)
    if path is not None:
        source = Path(path)
        try:
            raw = json.loads(source.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ConfigError(f"config file not found: {source}") from exc
        except json.JSONDecodeError as exc:
            raise ConfigError(f"config is not JSON: {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigError("config root must be an object")
        config = _merge(config, raw, ())
    _semantics(config)
    return config


def _merge(template: Any, value: Any, path: tuple[str, ...]) -> Any:
    if path == ("arp", "bindings"):
        if not isinstance(value, dict):
            raise ConfigError("arp.bindings must be an object of IP to MAC")
        cleaned = {}
        for key, item in value.items():
            if not isinstance(key, str) or not isinstance(item, str):
                raise ConfigError("arp.bindings entries must be strings")
            cleaned[parse_ip(key)] = parse_mac(item)
        return cleaned
    if isinstance(template, dict):
        if not isinstance(value, dict):
            raise ConfigError(f"{_where(path)} must be an object")
        unknown = set(value) - set(template)
        if unknown:
            names = ", ".join(sorted(unknown))
            raise ConfigError(f"unknown config keys at {_where(path)}: {names}")
        merged = copy.deepcopy(template)
        for key, item in value.items():
            merged[key] = _merge(template[key], item, path + (key,))
        return merged
    if isinstance(template, list):
        if not isinstance(value, list):
            raise ConfigError(f"{_where(path)} must be a list")
        if any(not isinstance(item, str) for item in value):
            raise ConfigError(f"{_where(path)} must be a list of strings")
        return list(value)
    if isinstance(template, bool):
        if not isinstance(value, bool):
            raise ConfigError(f"{_where(path)} must be a boolean")
        return value
    if isinstance(template, int) and not isinstance(template, bool):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError(f"{_where(path)} must be an integer")
        return value
    if isinstance(template, float):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConfigError(f"{_where(path)} must be a number")
        return float(value)
    if isinstance(template, str):
        if not isinstance(value, str):
            raise ConfigError(f"{_where(path)} must be a string")
        return value
    raise ConfigError(f"unsupported template at {_where(path)}")


def _semantics(config: dict[str, Any]) -> None:
    _positive("max_file_bytes", config["max_file_bytes"], minimum=1)
    _positive("max_pcap_packets", config["max_pcap_packets"], minimum=1)
    _positive("max_frame_bytes", config["max_frame_bytes"], minimum=64)
    if not 1 <= config["max_block_seconds"] <= 3600:
        raise ConfigError("max_block_seconds must be between 1 and 3600")
    if not isinstance(config["live_capture"], bool):
        raise ConfigError("live_capture must be a boolean")
    if config["live_capture"]:
        raise ConfigError("live_capture is not available in this build; pass a pcap")
    for item in config["allowlist"]:
        parse_network(item)
    triage = config["triage"]
    _positive("triage.min_string_length", triage["min_string_length"], minimum=4, maximum=64)
    _positive("triage.max_strings", triage["max_strings"], minimum=1, maximum=100_000)
    _unit_interval("triage.section_entropy_threshold", triage["section_entropy_threshold"], 0.0, 8.0)
    _unit_interval("triage.file_entropy_threshold", triage["file_entropy_threshold"], 0.0, 8.0)
    _positive("yara.max_steps", config["yara"]["max_steps"], minimum=100, maximum=50_000_000)
    _positive("yara.max_jump", config["yara"]["max_jump"], minimum=0, maximum=16)
    fpr = config["ml"]["target_fpr"]
    if not 0.001 <= fpr <= 0.2:
        raise ConfigError("ml.target_fpr must be between 0.001 and 0.2")
    for name in ("ids", "ddos"):
        _positive(f"{name}.window_seconds", config[name]["window_seconds"], minimum=0.001, maximum=3600)
        _positive(f"{name}.max_sources", config[name]["max_sources"], minimum=1, maximum=1_000_000)
        _positive(f"{name}.block_ttl_seconds", config[name]["block_ttl_seconds"], minimum=1, maximum=3600)
    if config["ids"]["port_scan_unique_ports"] < 3:
        raise ConfigError("ids.port_scan_unique_ports must be at least 3")
    if config["ids"]["scan_action"] not in {"alert", "block_ip"}:
        raise ConfigError("ids.scan_action must be 'alert' or 'block_ip'")
    if config["ids"]["signature_action"] not in {"alert", "block_ip"}:
        raise ConfigError("ids.signature_action must be 'alert' or 'block_ip'")
    if config["ddos"]["mode"] not in {"rate_limit", "block_ip"}:
        raise ConfigError("ddos.mode must be 'rate_limit' or 'block_ip'")
    if config["ddos"]["source_pps"] < 1:
        raise ConfigError("ddos.source_pps must be at least 1")
    if config["arp"]["flap_limit"] < 1:
        raise ConfigError("arp.flap_limit must be at least 1")
    dns = config["dns"]
    _positive("dns.window_seconds", dns["window_seconds"], minimum=0.001, maximum=3600)
    _positive("dns.long_label", dns["long_label"], minimum=10, maximum=63)
    _positive("dns.long_name", dns["long_name"], minimum=20, maximum=253)
    _positive("dns.entropy_min_label", dns["entropy_min_label"], minimum=8, maximum=63)
    _positive("dns.rate_threshold", dns["rate_threshold"], minimum=2, maximum=100_000)
    _positive("dns.cardinality_threshold", dns["cardinality_threshold"], minimum=2, maximum=100_000)
    _positive("dns.min_type_queries", dns["min_type_queries"], minimum=2, maximum=100_000)
    _unit_interval("dns.entropy_threshold", dns["entropy_threshold"], 0.0, 8.0)
    _unit_interval("dns.rare_fraction", dns["rare_fraction"], 0.0, 1.0)
    for suffix in dns["allow_suffixes"] + dns["multi_suffixes"]:
        if not suffix or "." not in suffix or suffix.startswith(".") or " " in suffix:
            raise ConfigError(f"invalid DNS suffix: {suffix!r}")


def _positive(name: str, value: int | float, minimum: int | float, maximum: int | float | None = None) -> None:
    if value < minimum or (maximum is not None and value > maximum):
        upper = "" if maximum is None else f" and at most {maximum}"
        raise ConfigError(f"{name} must be at least {minimum}{upper}")


def _unit_interval(name: str, value: float, low: float, high: float) -> None:
    if not low <= value <= high:
        raise ConfigError(f"{name} must be between {low} and {high}")


def _where(path: tuple[str, ...]) -> str:
    return ".".join(path) if path else "root"
