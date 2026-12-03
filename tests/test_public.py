from pathlib import Path

from dns_tunnel.public_score import score_feature_table
from dns_tunnel.config import load_config
from dns_tunnel.run import inspect

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ROOT / "data" / "wireshark-dns.cap"


def test_published_lookup_capture_is_not_alerted():
    report = inspect(PUBLIC, load_config(ROOT / "configs" / "lab.json"), reader="native")
    assert report["packet_count"] == 38
    assert report["decisions"] == []
    assert report["elapsed_seconds"] >= 0


def test_feature_table_holdout_reports_a_false_positive_rate(tmp_path):
    path = tmp_path / "sample.csv"
    columns = "FQDN_count,subdomain_length,numeric,special,labels_max,entropy,rr_name_length,rr_name_entropy,label\n"
    benign = "".join("10,2,0,0,4,1.2,12,1.0,benign\n" for _ in range(30))
    attack = "".join("40,18,12,4,20,3.5,48,3.8,heavy_attack\n" for _ in range(30))
    path.write_text(columns + benign + attack, encoding="utf-8")
    report = score_feature_table(path, per_class=30)
    assert report["calibration_rows"] > 0
    assert report["test_rows"] > 0
    assert report["calibration"]["selection_fpr"] <= 0.05
    assert report["test"]["fpr"] <= 0.05
    assert report["test"]["recall"] >= 0.9
