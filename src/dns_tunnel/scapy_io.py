"""Read captures with Scapy. This path does not transmit packets."""

from __future__ import annotations

from pathlib import Path

from dns_tunnel.errors import ParseError, SafetyError
from dns_tunnel.types import ArpInfo, DnsQuery, Packet


def scapy_available() -> bool:
    try:
        import scapy  # noqa: F401
    except ImportError:
        return False
    return True


def read_scapy_pcap(path: str | Path, *, max_packets: int, max_frame: int) -> tuple[list[Packet], list[str]]:
    try:
        from scapy.all import ARP, DNS, Ether, ICMP, IP, TCP, UDP  # noqa: F401
        from scapy.utils import rdpcap
    except ImportError as exc:
        raise SafetyError("Scapy is not installed. Use the built-in PCAP reader.") from exc
    captured = rdpcap(str(path))
    packets: list[Packet] = []
    warnings: list[str] = []
    for packet in captured:
        if len(packets) >= max_packets:
            warnings.append("packet_limit")
            break
        raw = bytes(packet)
        if len(raw) > max_frame:
            raise ParseError("frame length exceeds max_frame_bytes")
        packets.append(packet_from_scapy(packet))
    return packets, warnings


def packet_from_scapy(packet: object) -> Packet:
    from scapy.all import ARP, DNS, Ether, ICMP, IP, TCP, UDP

    timestamp = float(getattr(packet, "time", 0.0))
    src_mac = dst_mac = ""
    ethertype = 0
    if packet.haslayer(Ether):  # type: ignore[attr-defined]
        ether = packet[Ether]
        src_mac = str(ether.src).lower()
        dst_mac = str(ether.dst).lower()
        ethertype = int(ether.type)
    converted = Packet(timestamp, len(bytes(packet)), src_mac, dst_mac, ethertype)  # type: ignore[arg-type]
    if packet.haslayer(ARP):  # type: ignore[attr-defined]
        arp = packet[ARP]
        converted.arp = ArpInfo(
            int(arp.op),
            str(arp.hwsrc).lower(),
            str(arp.psrc),
            str(arp.hwdst).lower(),
            str(arp.pdst),
        )
        return converted
    if not packet.haslayer(IP):  # type: ignore[attr-defined]
        converted.warnings = ("not_converted",)
        return converted
    ip = packet[IP]
    converted.src_ip = str(ip.src)
    converted.dst_ip = str(ip.dst)
    converted.ip_proto = int(ip.proto)
    if packet.haslayer(TCP):  # type: ignore[attr-defined]
        tcp = packet[TCP]
        converted.src_port = int(tcp.sport)
        converted.dst_port = int(tcp.dport)
        converted.tcp_flags = int(tcp.flags)
        converted.payload = bytes(tcp.payload)
    elif packet.haslayer(UDP):  # type: ignore[attr-defined]
        udp = packet[UDP]
        converted.src_port = int(udp.sport)
        converted.dst_port = int(udp.dport)
        converted.payload = bytes(udp.payload)
        if packet.haslayer(DNS):  # type: ignore[attr-defined]
            records = packet[DNS].qd
            record = records[0] if records else None
            if record is not None:
                raw_name = record.qname
                if isinstance(raw_name, bytes):
                    name = raw_name.decode("ascii", "replace")
                else:
                    name = str(raw_name)
                converted.dns_queries = (DnsQuery(name.rstrip("."), int(record.qtype), int(record.qclass)),)
    elif packet.haslayer(ICMP):  # type: ignore[attr-defined]
        converted.icmp_type = int(packet[ICMP].type)
    return converted
