# DNS tunnel detector

Reads DNS queries from a PCAP. An alert needs a name-shape signal and a second signal (rate, many distinct names, an unusual record type, or evenly spaced queries). One long name is not enough.

Wireshark `dns.cap` (https://wiki.wireshark.org/SampleCaptures): 38 packets, no alerts.

CIC-Bell-DNS-EXF-2021 (https://zenodo.org/records/18139853), heavy-benign and heavy-attack, 8,000 rows each. The CSV has no timestamp and is grouped by class, so the split is a fixed shuffle: 60% fit, 20% threshold, 20% test. The threshold was held near a 5% false-positive rate. Test result: precision 0.90, recall 0.36, F1 0.51, false-positive rate 0.041. The full table is about 47 MB and is not stored in this repo. Figures are in `validation/cic-dns-score.json`. The University of New Brunswick paper reports much higher accuracy for a random forest on all 30 features, without this false-positive cap (https://dl.acm.org/doi/10.1145/3507509.3507520).

```text
python -m dns_tunnel data/wireshark-dns.cap --config configs/lab.json --reader native --out report.json
python -m pytest
```

Set `PYTHONPATH=src` if the package is not installed. `--reader scapy` works when Scapy is installed.
