# DNS tunnel detector

This reads DNS queries from a capture and groups them by the registered domain. `co.uk`, `com.au`, `co.jp`, `com.br`, `co.za`, and `co.in` stay with the name in front of them, so `a.example.co.jp` is grouped as `example.co.jp` rather than as `co.jp`.

An alert needs two different kinds of evidence. The name has to look unusual: a label of 40 characters or more, a name of 80 characters or more, high entropy on a long label, or a letter distribution far from ordinary text. That alone is not enough. There also has to be a behavior signal: queries faster than the rate threshold (8 in a 60 second window), many distinct names under one parent, a rare record type, or evenly spaced queries. One long name does not alert.

The tool does not send queries and does not change a resolver. A config with `live_capture` set to true is rejected.

Wireshark `dns.cap` (https://wiki.wireshark.org/SampleCaptures) is 38 packets of ordinary lookups, and it produces no alerts. The file in `data/` is that capture. See `data/SOURCES.md`.

The CIC-Bell-DNS-EXF-2021 table (https://zenodo.org/records/18139853) was scored separately, 8,000 heavy-benign rows and 8,000 heavy-attack rows. The CSV has no timestamp and is grouped by class, so the split is a fixed shuffle: 60% to fit, 20% to choose the threshold, 20% held out. The threshold was held near a 5% false-positive rate. On the held-out slice the eight name features gave precision 0.90, recall 0.36, F1 0.51, and a false-positive rate of 0.041. The figures are in `validation/cic-dns-score.json`. The full table is about 47 MB and is not stored here. A random forest on all 30 features in the University of New Brunswick paper is much more accurate, and that result is not held to this false-positive cap (https://dl.acm.org/doi/10.1145/3507509.3507520).

```text
python -m dns_tunnel data/wireshark-dns.cap --config configs/lab.json --reader native --out report.json
python -m pytest
```

Set `PYTHONPATH=src` if the package is not installed. `--reader scapy` works when Scapy is installed. The tests use the native reader, so they do not need it.
