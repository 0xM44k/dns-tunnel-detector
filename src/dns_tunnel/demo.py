"""A fixed lab capture used by tests and the demo-pcap command.

The frames stay on disk. Nothing here transmits a packet.
"""

from __future__ import annotations

from dns_tunnel.frames import arp_frame, dns_frame, tcp_frame, udp_frame

CLIENT = "198.51.100.10"
SERVER = "198.51.100.20"
SCANNER = "203.0.113.10"
BEACON = "203.0.113.11"
FLOOD = "203.0.113.20"
TUNNEL = "203.0.113.30"
LOCAL = "127.0.0.1"
GATEWAY = "192.0.2.1"
GATEWAY_MAC = "aa:bb:cc:dd:ee:01"
SPOOF_MAC = "11:22:33:44:55:66"
LONG_LABEL = "k3m9qx7v2p0a8z1c6n4r5t2w8e0u7h6j5l4d1f9s"


def demo_frames() -> list[tuple[float, bytes]]:
    frames: list[tuple[float, bytes]] = []
    for index in range(4):
        frames.append(
            (
                index * 0.1,
                tcp_frame(
                    src_mac="02:00:00:00:00:10",
                    dst_mac="02:00:00:00:00:20",
                    src_ip=CLIENT,
                    dst_ip=SERVER,
                    src_port=40000,
                    dst_port=443,
                    flags=0x10,
                ),
            )
        )
    for index, port in enumerate(range(2000, 2016)):
        frames.append(
            (
                1.0 + index * 0.01,
                tcp_frame(
                    src_mac="02:00:00:00:00:30",
                    dst_mac="02:00:00:00:00:20",
                    src_ip=SCANNER,
                    dst_ip=SERVER,
                    src_port=41000,
                    dst_port=port,
                    flags=0x02,
                ),
            )
        )
    frames.append(
        (
            3.0,
            tcp_frame(
                src_mac="02:00:00:00:00:31",
                dst_mac="02:00:00:00:00:20",
                src_ip=BEACON,
                dst_ip=SERVER,
                src_port=42000,
                dst_port=80,
                flags=0x10,
                payload=b"GET / CDS_LAB_BEACON HTTP/1.1\r\n",
            ),
        )
    )
    for index in range(80):
        frames.append(
            (
                10.0,
                udp_frame(
                    src_mac="02:00:00:00:00:40",
                    dst_mac="02:00:00:00:00:20",
                    src_ip=FLOOD,
                    dst_ip=SERVER,
                    src_port=43000,
                    dst_port=9,
                    payload=b"volume",
                ),
            )
        )
    for index in range(80):
        frames.append(
            (
                20.0,
                udp_frame(
                    src_mac="02:00:00:00:00:01",
                    dst_mac="02:00:00:00:00:20",
                    src_ip=LOCAL,
                    dst_ip=SERVER,
                    src_port=44000,
                    dst_port=9,
                    payload=b"local",
                ),
            )
        )
    frames.append(
        (
            30.0,
            arp_frame(
                src_mac=GATEWAY_MAC,
                dst_mac="ff:ff:ff:ff:ff:ff",
                sender_mac=GATEWAY_MAC,
                sender_ip=GATEWAY,
                target_mac="00:00:00:00:00:00",
                target_ip=GATEWAY,
            ),
        )
    )
    frames.append(
        (
            31.0,
            arp_frame(
                src_mac=SPOOF_MAC,
                dst_mac="ff:ff:ff:ff:ff:ff",
                sender_mac=SPOOF_MAC,
                sender_ip=GATEWAY,
                target_mac="00:00:00:00:00:00",
                target_ip=GATEWAY,
            ),
        )
    )
    frames.append(
        (
            40.0,
            dns_frame(
                src_mac="02:00:00:00:00:10",
                dst_mac="02:00:00:00:00:53",
                src_ip=CLIENT,
                dst_ip="192.0.2.53",
                name="www.example.com",
                qtype=1,
            ),
        )
    )
    for index in range(8):
        frames.append(
            (
                41.0 + index * 0.05,
                dns_frame(
                    src_mac="02:00:00:00:00:50",
                    dst_mac="02:00:00:00:00:53",
                    src_ip=TUNNEL,
                    dst_ip="192.0.2.53",
                    name=f"{LONG_LABEL}{index}.evil.test",
                    qtype=16,
                    src_port=45000 + index,
                ),
            )
        )
    return frames
