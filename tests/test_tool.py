from pathlib import Path

from dns_tunnel.config import load_config
from dns_tunnel.dns import registrable_domain
from dns_tunnel.errors import ConfigError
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


def test_multi_part_suffixes_stay_with_the_registered_name():
    suffixes = load_config()["dns"]["multi_suffixes"]
    assert registrable_domain("a.b.example.co.jp", suffixes) == "example.co.jp"
    assert registrable_domain("cdn.example.com.br", suffixes) == "example.com.br"
    assert registrable_domain("www.example.com", suffixes) == "example.com"


def test_live_capture_is_refused(tmp_path):
    path = tmp_path / "live.json"
    path.write_text('{"live_capture": true}\n', encoding="utf-8")
    try:
        load_config(path)
    except ConfigError as exc:
        assert "not available" in str(exc)
    else:
        raise AssertionError("live capture was accepted")
