"""Classic PCAP reader and writer for Ethernet fixtures."""

from __future__ import annotations

import struct
from pathlib import Path

from dns_tunnel.errors import ParseError
from dns_tunnel.frames import ones_checksum
from dns_tunnel.types import ArpInfo, DnsQuery, Packet


def write_pcap_bytes(frames: list[tuple[float, bytes]]) -> bytes:
    output = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for timestamp, frame in frames:
        seconds = int(timestamp)
        micros = int(round((timestamp - seconds) * 1_000_000))
        if micros >= 1_000_000:
            seconds += 1
            micros = 0
        output.extend(struct.pack("<IIII", seconds, micros, len(frame), len(frame)))
        output.extend(frame)
    return bytes(output)


def write_pcap(path: str | Path, frames: list[tuple[float, bytes]]) -> None:
    Path(path).write_bytes(write_pcap_bytes(frames))


def read_pcap(path: str | Path, *, max_packets: int, max_frame: int) -> tuple[list[Packet], list[str]]:
    return read_pcap_bytes(Path(path).read_bytes(), max_packets=max_packets, max_frame=max_frame)


def read_pcap_bytes(data: bytes, *, max_packets: int, max_frame: int) -> tuple[list[Packet], list[str]]:
    if len(data) < 24:
        raise ParseError("pcap is shorter than a global header")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == 0xA1B2C3D4:
        endian, nanoseconds = "<", False
    elif magic == 0xD4C3B2A1:
        endian, nanoseconds = ">", False
    elif magic == 0xA1B23C4D:
        endian, nanoseconds = "<", True
    elif magic == 0x4D3CB2A1:
        endian, nanoseconds = ">", True
    else:
        raise ParseError("unsupported pcap magic")
    link_type = struct.unpack_from(endian + "I", data, 20)[0]
    if link_type != 1:
        raise ParseError(f"only Ethernet captures are supported (link type {link_type})")
    packets: list[Packet] = []
    warnings: list[str] = []
    offset = 24
    while offset < len(data):
        if len(packets) >= max_packets:
            warnings.append("packet_limit")
            break
        if offset + 16 > len(data):
            warnings.append("truncated_record_header")
            break
        seconds, fraction, included, _original = struct.unpack_from(endian + "IIII", data, offset)
        offset += 16
        if included > max_frame:
            raise ParseError("frame length exceeds max_frame_bytes")
        if offset + included > len(data):
            warnings.append("truncated_frame")
            break
        frame = data[offset : offset + included]
        offset += included
        timestamp = seconds + (fraction / (1_000_000_000 if nanoseconds else 1_000_000))
        packets.append(parse_frame(frame, timestamp))
    return packets, warnings


def parse_frame(frame: bytes, timestamp: float) -> Packet:
    warnings: list[str] = []
    if len(frame) < 14:
        return Packet(timestamp, len(frame), "", "", 0, warnings=("short_ethernet",))
    dst = _mac(frame[0:6])
    src = _mac(frame[6:12])
    ethertype = struct.unpack("!H", frame[12:14])[0]
    rest = frame[14:]
    if ethertype == 0x8100 and len(rest) >= 4:
        ethertype = struct.unpack("!H", rest[2:4])[0]
        rest = rest[4:]
        warnings.append("vlan_stripped")
    packet = Packet(timestamp, len(frame), src, dst, ethertype, warnings=tuple(warnings))
    if ethertype == 0x0806:
        arp, arp_warning = _parse_arp(rest)
        packet.arp = arp
        if arp_warning:
            packet.warnings += (arp_warning,)
        return packet
    if ethertype == 0x86DD:
        packet.warnings += ("ipv6_skipped",)
        return packet
    if ethertype != 0x0800:
        packet.warnings += ("non_ipv4",)
        return packet
    return _parse_ipv4(packet, rest)


def _parse_ipv4(packet: Packet, data: bytes) -> Packet:
    if len(data) < 20:
        packet.warnings += ("short_ipv4",)
        return packet
    version = data[0] >> 4
    header_len = (data[0] & 0x0F) * 4
    if version != 4 or header_len < 20 or header_len > len(data):
        packet.warnings += ("bad_ipv4_header",)
        return packet
    total_length = struct.unpack("!H", data[2:4])[0]
    protocol = data[9]
    checksum = struct.unpack("!H", data[10:12])[0]
    if checksum == 0:
        packet.warnings += ("checksum_absent",)
    else:
        check = bytearray(data[:header_len])
        check[10:12] = b"\x00\x00"
        if ones_checksum(bytes(check)) != checksum:
            packet.warnings += ("bad_checksum",)
    packet.src_ip = _ip(data[12:16])
    packet.dst_ip = _ip(data[16:20])
    packet.ip_proto = protocol
    if total_length < header_len or total_length > len(data):
        packet.warnings += ("truncated_ipv4",)
        body = data[header_len:]
    else:
        body = data[header_len:total_length]
    if protocol == 6:
        _parse_tcp(packet, body)
    elif protocol == 17:
        _parse_udp(packet, body)
    elif protocol == 1 and body:
        packet.icmp_type = body[0]
        packet.payload = body[8:] if len(body) > 8 else b""
    return packet


def _parse_tcp(packet: Packet, body: bytes) -> None:
    if len(body) < 20:
        packet.warnings += ("short_tcp",)
        return
    packet.src_port, packet.dst_port = struct.unpack("!HH", body[:4])
    offset = (body[12] >> 4) * 4
    packet.tcp_flags = body[13]
    if offset < 20 or offset > len(body):
        packet.warnings += ("bad_tcp_offset",)
        packet.payload = b""
        return
    packet.payload = body[offset:]


def _parse_udp(packet: Packet, body: bytes) -> None:
    if len(body) < 8:
        packet.warnings += ("short_udp",)
        return
    packet.src_port, packet.dst_port, length, _checksum = struct.unpack("!HHHH", body[:8])
    if length < 8 or length > len(body):
        packet.payload = body[8:]
        packet.warnings += ("truncated_udp",)
    else:
        packet.payload = body[8:length]
    if packet.src_port == 53 or packet.dst_port == 53:
        queries, warning = _parse_dns(packet.payload)
        packet.dns_queries = queries
        if warning:
            packet.warnings += (warning,)


def _parse_arp(data: bytes) -> tuple[ArpInfo | None, str | None]:
    if len(data) < 28:
        return None, "short_arp"
    hardware, protocol, hlen, plen, operation = struct.unpack("!HHBBH", data[:8])
    if hardware != 1 or protocol != 0x0800 or hlen != 6 or plen != 4:
        return None, "unsupported_arp"
    return (
        ArpInfo(
            operation=operation,
            sender_mac=_mac(data[8:14]),
            sender_ip=_ip(data[14:18]),
            target_mac=_mac(data[18:24]),
            target_ip=_ip(data[24:28]),
        ),
        None,
    )


def _parse_dns(data: bytes) -> tuple[tuple[DnsQuery, ...], str | None]:
    if len(data) < 12:
        return (), "short_dns"
    _tid, _flags, questions, _an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    offset = 12
    found: list[DnsQuery] = []
    for _ in range(min(questions, 16)):
        name, offset, error = _read_name(data, offset)
        if error:
            return tuple(found), error
        if offset + 4 > len(data):
            return tuple(found), "truncated_question"
        qtype, qclass = struct.unpack("!HH", data[offset : offset + 4])
        offset += 4
        found.append(DnsQuery(name=name, qtype=qtype, qclass=qclass))
    warning = "question_limit" if questions > 16 else None
    return tuple(found), warning


def _read_name(data: bytes, offset: int) -> tuple[str, int, str | None]:
    labels: list[str] = []
    position = offset
    end = offset
    jumped = False
    jumps = 0
    while True:
        if position >= len(data):
            return "", offset, "dns_name_truncated"
        length = data[position]
        if length == 0:
            if not jumped:
                end = position + 1
            break
        if length & 0xC0 == 0xC0:
            if position + 1 >= len(data):
                return "", offset, "dns_pointer_truncated"
            pointer = ((length & 0x3F) << 8) | data[position + 1]
            if pointer >= len(data):
                return "", offset, "dns_pointer_invalid"
            if not jumped:
                end = position + 2
            position = pointer
            jumped = True
            jumps += 1
            if jumps > 8:
                return "", offset, "dns_pointer_loop"
            continue
        if length > 63:
            return "", offset, "dns_label_invalid"
        position += 1
        if position + length > len(data):
            return "", offset, "dns_label_truncated"
        labels.append(data[position : position + length].decode("ascii", "replace"))
        position += length
        if not jumped:
            end = position
    return ".".join(labels), end, None


def _mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


def _ip(raw: bytes) -> str:
    return ".".join(str(byte) for byte in raw)
