"""
risk_tests.py
-------------
Early-warning tests for the project's main assumption:
    "existing per-query detectors miss exfiltration that is both SLOW and SMALL."

Test 1 - small pieces
    We build DNSExfiltrator-style queries  <chunk no>.<data>.cicresearch.ca
    whose data chunk is k characters long (k = 4 ... 63), using real encoded
    data taken from the recovered attack queries. We then ask the trained
    baselines how many they catch.

    1a  baselines exactly as trained on the dataset (only full-size chunks seen)
    1b  Random Forest RE-TRAINED with small-piece examples too (fairness check),
        and its false alarms on the benign test traffic

Test 2 - slow AND small (the hybrid method's time-based check)
    The hybrid method of Mahdavifar et al. looks at windows of 100 queries:
        - any query with probability >= 0.7      -> attack detected
        - else if >= 40% of the window is "suspicious" (0.4-0.7) -> stateful re-check
        - else                                    -> window passes as benign
    We inject small-piece queries into real benign traffic at different speeds
    and count how often each attack window is caught or escalated.

Usage
    python src/risk_tests.py      (run baselines.py first)
"""

import json
import math
import random
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from baselines import ThresholdRule, split
from features import FEATURES, add_features, load_queries

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "processed"
RESULTS = ROOT / "results"

CHUNK_SIZES = [4, 8, 12, 16, 24, 32, 48, 63]
INTERVALS = [0.5, 2, 5, 15, 30, 60, 120, 300]   # seconds between attacker queries
WINDOW, SUSPICIOUS_SHARE = 100, 0.4
rng = random.Random(0)


def entropy(text):
    c = Counter(text)
    n = len(text)
    return -sum(v / n * math.log2(v / n) for v in c.values()) if n else 0.0


def encoded_pool(attack):
    """Real base64url data characters from recovered exfiltration queries."""
    parts = attack.loc[attack.is_exfil == 1, "visible_name"].str.split(".")
    data = [p[1] for p in parts if len(p) > 1 and len(p[1]) >= 20]
    return "".join(data)


def small_piece_queries(pool, k, n=2000):
    rows = []
    for i in range(n):
        start = rng.randrange(0, len(pool) - k)
        chunk, number = pool[start:start + k], str(i)
        name = f"{number}.{chunk}.cicresearch.ca"
        sub = number + chunk                      # subdomain without the dots
        rows.append({
            "qname_len": len(name),
            "longest_label_len": max(len(number), len(chunk), len("cicresearch")),
            "entropy": round(entropy(sub), 4),
            "digits": sum(c.isdigit() for c in sub),
            "uppercase": sum(c.isupper() for c in sub),
            "lowercase": sum(c.islower() for c in sub),
            "special": sum(not c.isalnum() for c in sub),
            "is_exfil": 1, "chunk_size": k,
        })
    return add_features(pd.DataFrame(rows))


def window_outcome(probs):
    if (probs >= 0.7).any():
        return "detected"
    if ((probs >= 0.4) & (probs < 0.7)).mean() >= SUSPICIOUS_SHARE:
        return "escalated"
    return "missed"


def main():
    models = joblib.load(RESULTS / "baseline_models.joblib")
    rule, forest = ThresholdRule(), models["forest"]
    rule.len_threshold, rule.entropy_threshold = models["rule_thresholds"]
    df = load_queries(DATA / "attack_light.csv", DATA / "benign.csv")
    train, test = split(df)
    pool = encoded_pool(df)
    out = {"test1a_dataset_trained": {}, "test1b_retrained": {}, "test2_slow_and_small": {}}

    # ---- Test 1a: baselines as trained on the dataset ----------------------
    small = {k: small_piece_queries(pool, k) for k in CHUNK_SIZES}
    for k, q in small.items():
        out["test1a_dataset_trained"][k] = {
            "rule_recall": round(rule.predict(q[FEATURES]).mean(), 3),
            "forest_recall": round(forest.predict(q[FEATURES]).mean(), 3),
            "median_name_len": int(q.qname_len.median()),
            "median_entropy": round(float(q.entropy.median()), 2),
        }

    # ---- Test 1b: retrain the forest with small pieces (fairness) ----------
    extra = pd.concat([small_piece_queries(pool, k, n=1500) for k in CHUNK_SIZES])
    Xtr = pd.concat([train[FEATURES], extra[FEATURES]])
    ytr = pd.concat([train["is_exfil"], extra["is_exfil"]])
    forest2 = RandomForestClassifier(n_estimators=100, random_state=0, n_jobs=-1).fit(Xtr, ytr)
    benign_test = test[test.is_exfil == 0]
    hours = sum((g.timestamp.max() - g.timestamp.min()) / 3600
                for _, g in benign_test.groupby("capture_file"))
    fp = int(forest2.predict(benign_test[FEATURES]).sum())
    out["test1b_retrained"] = {
        "recall_by_chunk": {k: round(forest2.predict(small_piece_queries(pool, k)[FEATURES]).mean(), 3)
                            for k in CHUNK_SIZES},
        "benign_false_alarms": fp,
        "false_alarms_per_hour": round(fp / hours, 2),
    }

    # ---- Test 2: slow and small, through the hybrid gate -------------------
    benign_stream = test[(test.capture_file == "benign_2.pcap")].sort_values("timestamp")
    t0, t1 = benign_stream.timestamp.min(), benign_stream.timestamp.max()
    benign_probs = forest.predict_proba(benign_stream[FEATURES])[:, 1]
    benign_times = benign_stream.timestamp.values
    out["test2_slow_and_small"]["benign_queries_per_second"] = round(len(benign_stream) / (t1 - t0), 2)
    for k in [8, 16, 63]:
        out["test2_slow_and_small"][k] = {}
        for interval in INTERVALS:
            times = np.arange(t0, t1, interval)
            attack_q = small_piece_queries(pool, k, n=len(times))
            attack_probs = forest.predict_proba(attack_q[FEATURES])[:, 1]
            stream = pd.DataFrame({
                "t": np.concatenate([benign_times, times]),
                "p": np.concatenate([benign_probs, attack_probs]),
                "attack": np.concatenate([np.zeros(len(benign_times)), np.ones(len(times))]),
            }).sort_values("t")
            outcomes = Counter()
            for s in range(0, len(stream) - WINDOW + 1, WINDOW):
                w = stream.iloc[s:s + WINDOW]
                if w.attack.any():               # only windows that contain attack queries
                    outcomes[window_outcome(w.p.values)] += 1
            total = sum(outcomes.values())
            out["test2_slow_and_small"][k][interval] = {
                "attack_windows": total,
                "caught_or_escalated": round((outcomes["detected"] + outcomes["escalated"]) / total, 3),
                "detected": outcomes["detected"], "escalated": outcomes["escalated"],
                "missed": outcomes["missed"],
            }

    (RESULTS / "risk_test_results.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
