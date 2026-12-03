from dns_tunnel.dns import detect
from dns_tunnel.config import load_config
from dns_tunnel.types import DnsQuery, Packet


def test_regular_long_queries_are_a_beacon_only_with_shape():
    config = load_config()
    label = "k3m9qx7v2p0a8z1c6n4r5t2w8e0u7h6j5l4d1f9s"
    packets = []
    for index in range(8):
        packets.append(
            Packet(
                timestamp=float(index),
                length=80,
                src_mac="02:00:00:00:00:10",
                dst_mac="02:00:00:00:00:53",
                ethertype=0x0800,
                src_ip="203.0.113.30",
                dst_ip="192.0.2.53",
                ip_proto=17,
                dns_queries=(DnsQuery(name=f"{label}.beacon.test", qtype=1, qclass=1),),
            )
        )
    proposals, details = detect(packets, config)
    assert proposals
    assert any("periodic_beacon" in item.evidence.get("behavior", []) for item in proposals)
    assert details["alerts"] == 1
