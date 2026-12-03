"""Ethernet frame builders for local PCAP fixtures.

These functions return bytes. They do not open sockets or transmit traffic.
"""

from __future__ import annotations

import ipaddress
import struct

from dns_tunnel.errors import SafetyError


def mac_bytes(value: str) -> bytes:
    parts = value.split(":")
    if len(parts) != 6 or any(len(part) != 2 for part in parts):
        raise SafetyError(f"invalid MAC address: {value!r}")
    try:
        return bytes(int(part, 16) for part in parts)
    except ValueError as exc:
        raise SafetyError(f"invalid MAC address: {value!r}") from exc


def ip_bytes(value: str) -> bytes:
    try:
        return ipaddress.ip_address(value).packed
    except ValueError as exc:
        raise SafetyError(f"invalid IP address: {value!r}") from exc


def ones_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) | data[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ethernet(dst_mac: str, src_mac: str, ethertype: int, payload: bytes) -> bytes:
    return mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!H", ethertype) + payload


def ipv4(src: str, dst: str, protocol: int, payload: bytes, identification: int = 1) -> bytes:
    header = bytearray(20)
    header[0] = 0x45
    struct.pack_into("!H", header, 2, 20 + len(payload))
    struct.pack_into("!H", header, 4, identification)
    header[8] = 64
    header[9] = protocol
    header[12:16] = ip_bytes(src)
    header[16:20] = ip_bytes(dst)
    struct.pack_into("!H", header, 10, ones_checksum(bytes(header)))
    return bytes(header) + payload


def tcp_frame(
    *,
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    flags: int,
    payload: bytes = b"",
    seq: int = 1,
) -> bytes:
    tcp = bytearray(20 + len(payload))
    struct.pack_into("!HHII", tcp, 0, src_port, dst_port, seq, 0)
    tcp[12] = 5 << 4
    tcp[13] = flags & 0xFF
    struct.pack_into("!H", tcp, 14, 65535)
    tcp[20:] = payload
    return ethernet(dst_mac, src_mac, 0x0800, ipv4(src_ip, dst_ip, 6, bytes(tcp)))


def udp_frame(
    *,
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    header = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0)
    return ethernet(dst_mac, src_mac, 0x0800, ipv4(src_ip, dst_ip, 17, header + payload))


def icmp_frame(
    *,
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    icmp_type: int = 8,
    payload: bytes = b"",
) -> bytes:
    body = struct.pack("!BBHHH", icmp_type, 0, 0, 1, 1) + payload
    checksum = ones_checksum(body)
    body = struct.pack("!BBHHH", icmp_type, 0, checksum, 1, 1) + payload
    return ethernet(dst_mac, src_mac, 0x0800, ipv4(src_ip, dst_ip, 1, body))


def arp_frame(
    *,
    src_mac: str,
    dst_mac: str,
    sender_mac: str,
    sender_ip: str,
    target_mac: str,
    target_ip: str,
    operation: int = 2,
) -> bytes:
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, operation)
    body += mac_bytes(sender_mac) + ip_bytes(sender_ip) + mac_bytes(target_mac) + ip_bytes(target_ip)
    return ethernet(dst_mac, src_mac, 0x0806, body)


def dns_query(name: str, qtype: int = 1, transaction_id: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0)
    labels = name.rstrip(".").split(".")
    encoded = bytearray()
    for label in labels:
        raw = label.encode("ascii")
        if not raw or len(raw) > 63:
            raise SafetyError("DNS fixture label must be 1 to 63 ASCII characters")
        encoded.append(len(raw))
        encoded.extend(raw)
    encoded.append(0)
    encoded.extend(struct.pack("!HH", qtype, 1))
    return header + bytes(encoded)


def dns_frame(
    *,
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    name: str,
    qtype: int = 1,
    src_port: int = 53000,
) -> bytes:
    return udp_frame(
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=53,
        payload=dns_query(name, qtype),
    )
