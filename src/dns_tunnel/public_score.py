"""Score the published CIC-Bell DNS table.

The University of New Brunswick table is grouped by class and has no
timestamp, so rows are shuffled with a fixed seed. A logistic model is fit
on the first 60 percent. The decision threshold is chosen on the next 20
percent so the false-positive rate stays within 5 percent. The last 20
percent is scored once and is not used to pick the threshold.

Features are the stateless name fields from the paper (FQDN length,
subdomain length, digits, special characters, longest label, entropy) plus
the response-name length and entropy. This is not the paper's random forest.
"""

from __future__ import annotations

import csv
import math
import random
from pathlib import Path

FEATURE_KEYS = (
    "FQDN_count",
    "subdomain_length",
    "numeric",
    "special",
    "labels_max",
    "entropy",
    "rr_name_length",
    "rr_name_entropy",
)


def score_feature_table(path: str | Path, *, per_class: int = 10000) -> dict[str, object]:
    rows = _load(Path(path), per_class)
    if len(rows) < 50 or len({row[-1] for row in rows}) < 2:
        raise ValueError("need both benign and attack rows")
    random.Random(1).shuffle(rows)
    train_end = int(len(rows) * 0.6)
    cal_end = int(len(rows) * 0.8)
    train, calibration, test = rows[:train_end], rows[train_end:cal_end], rows[cal_end:]
    mean, std = _fit_scale(train)
    weights, bias = _fit_logistic(_scale(train, mean, std), [row[-1] for row in train])
    calibration_scores = _scores(calibration, mean, std, weights, bias)
    chosen = _calibrate([row[-1] for row in calibration], calibration_scores, 0.05)
    threshold = chosen["threshold"]
    return {
        "schema_version": 2,
        "source": Path(path).name,
        "rows": len(rows),
        "train_rows": len(train),
        "calibration_rows": len(calibration),
        "test_rows": len(test),
        "features": list(FEATURE_KEYS),
        "threshold": threshold,
        "calibration": {**_metrics([row[-1] for row in calibration], [1 if s >= threshold else 0 for s in calibration_scores]), "selection_fpr": chosen["fpr"]},
        "test": _metrics(
            [row[-1] for row in test],
            [1 if score >= threshold else 0 for score in _scores(test, mean, std, weights, bias)],
        ),
        "note": "Threshold chosen on the calibration slice only. The published CSV has no timestamp, so the split is a seeded shuffle.",
    }


def _load(path: Path, per_class: int) -> list[tuple[float, ...]]:
    kept: dict[int, list[tuple[float, ...]]] = {0: [], 1: []}
    with path.open(newline="", encoding="utf-8", errors="replace") as handle:
        reader = csv.DictReader(handle)
        for raw in reader:
            label = _label(raw.get("label", ""))
            if label is None or len(kept[label]) >= per_class:
                if len(kept[0]) >= per_class and len(kept[1]) >= per_class:
                    break
                continue
            try:
                values = tuple(float(raw.get(key) or 0) for key in FEATURE_KEYS) + (label,)
            except (TypeError, ValueError):
                continue
            kept[label].append(values)
    return kept[0] + kept[1]


def _label(value: str) -> int | None:
    text = value.strip().lower()
    if "benign" in text or text in {"normal", "0"}:
        return 0
    if "attack" in text or text in {"1", "malicious"}:
        return 1
    return None


def _fit_scale(rows: list[tuple[float, ...]]) -> tuple[list[float], list[float]]:
    width = len(FEATURE_KEYS)
    count = float(len(rows))
    mean = [sum(row[index] for row in rows) / count for index in range(width)]
    std = []
    for index in range(width):
        variance = sum((row[index] - mean[index]) ** 2 for row in rows) / count
        std.append(math.sqrt(variance) if variance > 1e-12 else 1.0)
    return mean, std


def _scale(rows: list[tuple[float, ...]], mean: list[float], std: list[float]) -> list[list[float]]:
    width = len(FEATURE_KEYS)
    return [[(row[index] - mean[index]) / std[index] for index in range(width)] for row in rows]


def _sigmoid(value: float) -> float:
    value = max(-30.0, min(30.0, value))
    if value >= 0:
        return 1.0 / (1.0 + math.exp(-value))
    exponent = math.exp(value)
    return exponent / (1.0 + exponent)


def _fit_logistic(rows: list[list[float]], labels: list[int]) -> tuple[list[float], float]:
    width = len(FEATURE_KEYS)
    weights = [0.0] * width
    bias = 0.0
    positives = sum(labels) or 1
    negatives = (len(labels) - sum(labels)) or 1
    positive_weight = len(labels) / (2 * positives)
    negative_weight = len(labels) / (2 * negatives)
    for _ in range(250):
        grad_w = [0.0] * width
        grad_b = 0.0
        for row, label in zip(rows, labels):
            score = bias + sum(weight * feature for weight, feature in zip(weights, row))
            error = (_sigmoid(score) - label) * (positive_weight if label else negative_weight)
            for index, feature in enumerate(row):
                grad_w[index] += error * feature
            grad_b += error
        scale = float(len(rows))
        for index in range(width):
            weights[index] -= 0.2 * ((grad_w[index] / scale) + (0.01 * weights[index]))
        bias -= 0.2 * (grad_b / scale)
    return weights, bias


def _scores(rows: list[tuple[float, ...]], mean: list[float], std: list[float], weights: list[float], bias: float) -> list[float]:
    scaled = _scale(rows, mean, std)
    return [_sigmoid(bias + sum(weight * feature for weight, feature in zip(weights, row))) for row in scaled]


def _calibrate(labels: list[int], scores: list[float], target_fpr: float) -> dict[str, float]:
    best: tuple[float, float, float] | None = None
    for threshold in sorted(set(scores)):
        predicted = [1 if score >= threshold else 0 for score in scores]
        metrics = _metrics(labels, predicted)
        if metrics["fpr"] <= target_fpr + 1e-12:
            rank = (metrics["recall"], threshold, metrics["fpr"])
            if best is None or rank[0] > best[0] + 1e-12 or (abs(rank[0] - best[0]) <= 1e-12 and rank[1] > best[1]):
                best = rank
    if best is None:
        return {"threshold": max(scores) + 1.0, "fpr": 0.0}
    return {"threshold": best[1], "fpr": best[2]}


def _metrics(labels: list[int], predicted: list[int]) -> dict[str, float]:
    tp = tn = fp = fn = 0
    for truth, guess in zip(labels, predicted):
        if truth == 1 and guess == 1:
            tp += 1
        elif truth == 0 and guess == 0:
            tn += 1
        elif truth == 0 and guess == 1:
            fp += 1
        else:
            fn += 1

    def ratio(num: int, den: int) -> float:
        return num / den if den else 0.0

    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    f1 = 0.0 if precision + recall == 0 else (2 * precision * recall) / (precision + recall)
    return {
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "support": tp + tn + fp + fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": ratio(fp, fp + tn),
    }
