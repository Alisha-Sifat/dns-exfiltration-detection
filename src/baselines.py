"""
baselines.py
------------
Trains and evaluates the two existing (baseline) detectors on real
exfiltration traffic recovered from the CIC-Bell-DNS-EXF-2021 captures.

Baseline A - threshold rule
    Flag a query if its name is too long OR its subdomain looks too random.
    This is the classic rule used in practice. Thresholds are chosen on the
    training data only.

Baseline B - per-query Random Forest
    The first (stateless) layer of the hybrid method of Mahdavifar et al. (2021):
    a Random Forest that judges each DNS query on its own.

Train/test split
    We split by capture SESSION, not by shuffling rows. Rows from the same
    session are near-identical, so shuffling would put copies of the test data
    into training and inflate the scores.
        attack train: audio, compressed, exe     attack test: image, text, video
        benign train: light benign, benign_1     benign test: benign_2

Usage
    python src/baselines.py
"""

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from features import FEATURES, load_queries

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "processed"
RESULTS = ROOT / "results"

TRAIN_ATTACK = {"light_audio.pcap", "light_compressed.pcap", "light_exe.pcap"}
TRAIN_BENIGN = {"benign.pcap", "benign_1.pcap"}


def split(df):
    in_train = df["capture_file"].isin(TRAIN_ATTACK | TRAIN_BENIGN)
    # Attack sessions also contain some normal background queries; we keep them
    # (label 0) because a real network has them too.
    return df[in_train], df[~in_train]


class ThresholdRule:
    """Baseline A: alert if qname_len >= L or entropy >= E."""

    def fit(self, X, y):
        best = (-1, None, None)
        for L in range(20, 120, 2):
            for E in np.arange(2.0, 5.01, 0.1):
                pred = (X["qname_len"] >= L) | (X["entropy"] >= E)
                score = f1_score(y, pred)
                if score > best[0]:
                    best = (score, L, round(float(E), 1))
        _, self.len_threshold, self.entropy_threshold = best
        return self

    def predict(self, X):
        return ((X["qname_len"] >= self.len_threshold) |
                (X["entropy"] >= self.entropy_threshold)).astype(int).values


def metrics(y, pred, benign_hours):
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "precision": round(precision_score(y, pred, zero_division=0), 4),
        "recall": round(recall_score(y, pred, zero_division=0), 4),
        "f1": round(f1_score(y, pred, zero_division=0), 4),
        "false_positive_rate": round(fp / max(fp + tn, 1), 5),
        "false_alarms_per_hour": round(fp / benign_hours, 2),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def main():
    df = load_queries(DATA / "attack_light.csv", DATA / "benign.csv")
    train, test = split(df)
    Xtr, ytr = train[FEATURES], train["is_exfil"]
    Xte, yte = test[FEATURES], test["is_exfil"]

    # Hours of traffic in the test set, used for "false alarms per hour"
    hours = sum((g.timestamp.max() - g.timestamp.min()) / 3600
                for _, g in test.groupby("capture_file"))

    rule = ThresholdRule().fit(Xtr, ytr)
    forest = RandomForestClassifier(n_estimators=100, random_state=0, n_jobs=-1).fit(Xtr, ytr)

    results = {
        "data": {
            "train_queries": len(train), "train_exfil": int(ytr.sum()),
            "test_queries": len(test), "test_exfil": int(yte.sum()),
            "test_hours": round(hours, 2),
        },
        "baseline_A_rule": {
            "thresholds": {"qname_len": rule.len_threshold, "entropy": rule.entropy_threshold},
            **metrics(yte, rule.predict(Xte), hours),
        },
        "baseline_B_random_forest": {
            "feature_importance": dict(sorted(
                zip(FEATURES, forest.feature_importances_.round(4).tolist()),
                key=lambda kv: -kv[1])),
            **metrics(yte, forest.predict(Xte), hours),
        },
    }
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "baseline_results.json").write_text(json.dumps(results, indent=2))
    joblib.dump({"rule_thresholds": (rule.len_threshold, rule.entropy_threshold),
                 "forest": forest}, RESULTS / "baseline_models.joblib")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
