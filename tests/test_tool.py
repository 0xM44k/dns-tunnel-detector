from pathlib import Path

from dns_tunnel.config import load_config
from dns_tunnel.demo import CLIENT, TUNNEL, demo_frames
from dns_tunnel.pcap import write_pcap
from dns_tunnel.run import inspect


ROOT = Path(__file__).resolve().parents[1]


def test_long_txt_run_alerts_and_a_normal_name_does_not(tmp_path):
    pcap = tmp_path / "demo.pcap"
    write_pcap(pcap, demo_frames())
    report = inspect(pcap, load_config(ROOT / "configs" / "lab.json"), reader="native")
    assert report["reader"] == "native"
    assert any(item["target"] == TUNNEL and item["accepted"] for item in report["decisions"])
    assert not any(item["target"] == CLIENT for item in report["decisions"])
