"""Path and value guards shared by the file lab and the network lab."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from dns_tunnel.errors import ContainmentError, SafetyError

_MAC = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")


def contain(root: Path, child: Path) -> Path:
    """Resolve child and require it to stay inside root."""
    root_resolved = root.resolve()
    candidate = child.resolve()
    if not candidate.is_relative_to(root_resolved):
        raise ContainmentError(f"path escapes the lab directory: {child}")
    return candidate


def require_directory(path: Path) -> Path:
    if path.is_symlink():
        raise ContainmentError(f"refusing to use a symlinked directory: {path}")
    if path.exists() and not path.is_dir():
        raise ContainmentError(f"output path is not a directory: {path}")
    path.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ContainmentError(f"refusing to use a symlinked directory: {path}")
    return path.resolve()


def parse_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise SafetyError(f"invalid IP address: {value!r}") from exc


def parse_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise SafetyError(f"invalid allowlist network: {value!r}") from exc


def parse_mac(value: str) -> str:
    normalized = value.strip().lower()
    if not _MAC.fullmatch(normalized):
        raise SafetyError(f"invalid MAC address: {value!r}")
    return normalized


def ip_in_allowlist(ip: str, networks: list[str]) -> bool:
    address = ipaddress.ip_address(parse_ip(ip))
    return any(address in parse_network(item) for item in networks)
