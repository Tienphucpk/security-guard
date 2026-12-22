"""Paired offline ablation of the production risk scorer on synthetic HTTP logs."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "detection-engine"))
from analyzer.rule_engine import RuleEngine
from ml.feature_extractor import FeatureExtractor
from ml.isolation_forest_model import IsolationForestAnomalyDetector

DATASET = ROOT / "datasets" / "benchmark"
BRIDGE = Path(__file__).with_name("score-ablation.cjs")
SEED = 42
BENIGN_ML_BUDGET = 0.05
ALERT_FPR_BUDGET = 0.01


def bridge(action, records):
    result = subprocess.run(
        ["node", str(BRIDGE), action], input=json.dumps(records),
        capture_output=True, text=True, encoding="utf-8", check=True,
    )
    return json.loads(result.stdout)


def request_key(row):
    return row["method"], row["url"]


def route_family(row):
    path = row["url"].partition("?")[0].lower()
    return re.sub(r"[0-9a-f]{8}(?:-[0-9a-f]+){4}|[0-9]+", "*", path)


def load_data():
    rows, hashes = [], {}
    for path in sorted(DATASET.glob("*.jsonl")):
        content = path.read_bytes()
        hashes[path.name] = hashlib.sha256(content).hexdigest()
        rows.extend(json.loads(line) for line in content.decode("utf-8-sig").splitlines() if line.strip())
    for row, url in zip(rows, bridge("normalize", [row["url"] for row in rows]), strict=True):
        row["url"] = url
    return sorted(rows, key=lambda r: (datetime.fromisoformat(r["timestamp"]), r["id"])), hashes


def split_folds(rows):
    benign_by_route = defaultdict(list)
    attack_by_family = defaultdict(list)
    for row in rows:
        if row["label"] == 0:
            benign_by_route[route_family(row)].append(row)
        else:
            attack_by_family[row["attack_vector"]].append(row)

    families = sorted(attack_by_family)
    if len(families) < 3 or len(benign_by_route) < len(families):
        raise ValueError("The protocol requires multiple attack families and benign routes")
    benign_buckets = [[] for _ in families]
    for route in sorted(benign_by_route, key=lambda key: (-len(benign_by_route[key]), key)):
        smallest = min(benign_buckets, key=len)
        smallest.extend(benign_by_route[route])
    for i, family in enumerate(families):
        j = (i + 1) % len(families)
        train = [row for k, bucket in enumerate(benign_buckets) if k not in (i, j) for row in bucket]
        validation = benign_buckets[j] + attack_by_family[families[j]]
        test = benign_buckets[i] + attack_by_family[family]
        partitions = [{request_key(r) for r in part} for part in (train, validation, test)]
        if any(partitions[a] & partitions[b] for a, b in ((0, 1), (0, 2), (1, 2))):
            raise ValueError("Normalized method/URL occurs in multiple partitions")
        yield family, families[j], tuple(
            sorted(part, key=lambda r: (datetime.fromisoformat(r["timestamp"]), r["id"]))
            for part in (train, validation, test)
        )


def features(rows):
    extractor = FeatureExtractor(track_history=True)
    return [extractor.extract_vector(row) for row in rows]


def model_evidence(detector, vectors):
    return [dict(detector.predict_vector(vector), mode="shadow") for vector in vectors]


def evaluate(rows, evidence):
    engine = RuleEngine()
    inputs = [
        {"rules": engine.analyze(row)["detections"], "ml": ml}
        for row, ml in zip(rows, evidence, strict=True)
    ]
    return bridge("score", inputs)


def metrics(labels, predicted):
    counts = Counter(zip(labels, predicted, strict=True))
    tp, fp, tn, fn = (counts[pair] for pair in ((1, True), (0, True), (0, False), (1, False)))
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(tp / max(tp + fp, 1), 6),
        "recall": round(tp / max(tp + fn, 1), 6),
        "fpr": round(fp / max(fp + tn, 1), 6),
        "f1": round(2 * tp / max(2 * tp + fp + fn, 1), 6),
    }


def calibrate_alerts(labels, risks):
    negatives = labels.count(0)
    best = (-1, 0, 101)
    for threshold in {*risks, 101}:
        counts = metrics(labels, [risk >= threshold for risk in risks])
        if counts["fp"] / negatives <= ALERT_FPR_BUDGET:
            best = max(best, (counts["tp"], -counts["fp"], threshold))
    return best[-1]


def summarize(rows):
    labels = [row["label"] for row in rows]
    result = {}
    for name in ("rules_plus_normalization", "hybrid"):
        data = [row[name] for row in rows]
        risks = [item["risk"] for item in data]
        result[name] = {
            "production_alert": metrics(labels, [item["action"] != "ALLOW" for item in data]),
            "production_block": metrics(labels, [item["action"] == "BLOCK" for item in data]),
            "validation_calibrated_alert": metrics(labels, [item["calibrated_alert"] for item in data]),
            "average_precision": round(float(average_precision_score(labels, risks)), 6),
        }

    changes = Counter()
    for row in rows:
        rule, hybrid = (row[name] for name in ("rules_plus_normalization", "hybrid"))
        for kind, before, after in (
            ("production_alert", rule["action"] != "ALLOW", hybrid["action"] != "ALLOW"),
            ("production_block", rule["action"] == "BLOCK", hybrid["action"] == "BLOCK"),
            ("validation_calibrated_alert", rule["calibrated_alert"], hybrid["calibrated_alert"]),
        ):
            if before != after:
                changes[kind, "added" if after else "removed", row["label"]] += 1
    result["paired_changes"] = {
        kind: {
            f"{direction}_{label}": changes[kind, direction, target]
            for direction in ("added", "removed")
            for label, target in (("attack", 1), ("benign", 0))
        }
        for kind in ("production_alert", "production_block", "validation_calibrated_alert")
    }
    return result


def run():
    rows, hashes = load_data()
    classes_by_request = defaultdict(set)
    for row in rows:
        classes_by_request[request_key(row)].add((row["label"], row["attack_vector"]))
    consistent = [row for row in rows if len(classes_by_request[request_key(row)]) == 1]
    folds, predictions = [], []
    names = ("rules_plus_normalization", "hybrid")
    for family, validation_family, (train, validation, test) in split_folds(consistent):
        detector = IsolationForestAnomalyDetector(auto_load=False)
        detector.model = IsolationForest(n_estimators=100, contamination=0.03, random_state=SEED)
        detector.model.fit(features(train))
        validation_vectors = features(validation)
        validation_raw = detector.model.decision_function(validation_vectors)
        validation_labels = [r["label"] for r in validation]
        benign_raw = [score for score, label in zip(validation_raw, validation_labels, strict=True) if label == 0]
        threshold = float(np.quantile(benign_raw, BENIGN_ML_BUDGET, method="lower"))
        detector.metadata = {"effective_threshold": threshold}
        validation_scores = evaluate(validation, model_evidence(detector, validation_vectors))
        alert_thresholds = [
            calibrate_alerts(validation_labels, [pair[i]["risk"] for pair in validation_scores])
            for i in range(len(names))
        ]

        test_scores = evaluate(test, model_evidence(detector, features(test)))
        fold_records = []
        for row, scores in zip(test, test_scores, strict=True):
            record = {"label": row["label"]}
            for name, score, limit in zip(names, scores, alert_thresholds, strict=True):
                record[name] = {**score, "calibrated_alert": score["risk"] >= limit}
            fold_records.append(record)
        folds.append({
            "test_attack_family": family,
            "validation_attack_family": validation_family,
            "train_benign": len(train),
            "validation_rows": len(validation),
            "test_rows": len(test),
            "ml_threshold": threshold,
            "calibrated_alert_thresholds": dict(zip(names, alert_thresholds, strict=True)),
            "results": summarize(fold_records),
        })
        predictions.extend(fold_records)

    if len(predictions) != len(consistent):
        raise RuntimeError("Every record must be evaluated exactly once")
    return {
        "dataset": "synthetic HTTP replay, not independent websites",
        "dataset_sha256": hashes,
        "protocol": "leave-one-attack-family-out with disjoint benign route templates",
        "overlap_normalized_method_url": 0,
        "input_rows": len(rows),
        "excluded_ambiguous_normalized_requests": len(rows) - len(consistent),
        "evaluation_rows": len(predictions),
        "validation_benign_ml_budget": BENIGN_ML_BUDGET,
        "validation_alert_fpr_budget": ALERT_FPR_BUDGET,
        "random_seed": SEED,
        "versions": {"python": sys.version.split()[0], "sklearn": sklearn.__version__, "numpy": np.__version__},
        "aggregate": summarize(predictions),
        "folds": folds,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Optional JSON output path")
    options = parser.parse_args()
    report = json.dumps(run(), indent=2, allow_nan=False) + "\n"
    if options.output:
        options.output.write_text(report, encoding="utf-8")
    else:
        print(report, end="")
