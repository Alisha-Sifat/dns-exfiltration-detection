"""
experiments.py
--------------
Final comparison: existing approaches vs. the proposed behavioral detector.

Detectors compared (all see exactly the same lookups)
    Rule         Baseline A: alert if name >= L characters or entropy >= E.
    Hybrid       The existing method [Mahdavifar et al. 2021]: per-query Random
                 Forest + 100-lookup windows. A window counts as a detection if any
                 lookup scores >= 0.7 OR if >= 40% score 0.4-0.7 (we generously
                 assume its time-based re-check then succeeds).
    Per-query+   A STRONGER per-query Random Forest, retrained with small-piece
                 examples (fairness check from Stage 2). Alert if score >= 0.5.
    Proposed     Our detector (detector.py), with the SAME per-query model as the
                 hybrid method inside it, so any gain comes from the behavior part.

Data (never mixed between training and testing)
    Background traffic   training: benign.pcap + benign_1.pcap (13.2 h)
                         testing:  benign_2.pcap (5.5 h), plus any extra benign
                                   captures given with --extra-benign (e.g. your own)
    Attack data          real encoded data recovered from the attack captures;
                         training pieces come from the audio/compressed/exe sessions,
                         test pieces from the image/text/video sessions.

Attack trials (test)
    Piece size  8, 16, 32, 63 characters per lookup
    Speed       one lookup every 0.5 s ... 5 min
    Timing      regular, or jittered (random gaps, a "smarter" attacker)
    Each trial: one attack of 90 minutes injected into the test background at
    one of 4 start times. A detector succeeds if it alerts on the attack within
    those 90 minutes.

Usage
    python src/experiments.py [--extra-benign data/processed/my_capture.csv ...]
"""

import argparse
import json
import math
import random
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from baselines import ThresholdRule, split
from detector import (ALERT_COOLDOWN, BEHAVIOR_FEATURES, MIN_UNIQUE_SUBS,
                      BehaviorTracker, split_name)
from features import FEATURES, features_from_name, load_queries

UNIQUE_1H = BEHAVIOR_FEATURES.index("unique_subs_3600s")

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "processed"
RESULTS = ROOT / "results"

TRAIN_ATTACK = {"light_audio.pcap", "light_compressed.pcap", "light_exe.pcap"}
TEST_BENIGN = "benign_2.pcap"
CHUNKS = [8, 16, 32, 63]
INTERVALS = [0.5, 2, 5, 15, 30, 60, 120, 300]
ATTACK_MINUTES = 90
FALSE_ALARM_BUDGET = 0.5        # alerts per hour allowed on training background
SEED = 0


# --------------------------------------------------------------------------- data
def encoded_pool(df, sessions):
    """Base64url data characters from real exfiltration lookups of some sessions."""
    rows = df[(df.is_exfil == 1) & df.capture_file.isin(sessions)]
    parts = rows.visible_name.str.split(".")
    return "".join(p[1] for p in parts if len(p) > 1 and len(p[1]) >= 20)


def background(df, files):
    """Complete benign lookups of some captures, as a time-sorted DataFrame."""
    b = df[(df.capture_file.isin(files)) & (df.is_exfil == 0) & (df.truncated == 0)]
    b = b.sort_values("timestamp")
    return pd.DataFrame({"t": b.timestamp.values, "client": b.src_ip.values,
                         "name": b.visible_name.values, "attack": 0})


def make_attack(t0, minutes, interval, chunk, pool, rng, client, domain, jitter):
    """DNSExfiltrator-style lookups: <number>.<data>.<domain>, one every `interval` s."""
    times, t, i = [], t0, 0
    while t < t0 + minutes * 60:
        times.append(t)
        gap = rng.expovariate(1 / interval) if jitter else interval
        t += max(gap, 0.05)
    names = []
    for i in range(len(times)):
        start = rng.randrange(0, len(pool) - chunk)
        names.append(f"{i}.{pool[start:start + chunk]}.{domain}")
    return pd.DataFrame({"t": times, "client": client, "name": names, "attack": 1})


def random_domain(rng):
    word = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(rng.randint(5, 10)))
    return f"{word}.{rng.choice(['com', 'net', 'org', 'io', 'ca'])}"


# --------------------------------------------------------------------- scoring
def query_matrix(names):
    return pd.DataFrame([features_from_name(n) for n in names])[FEATURES]


def behavior_features(stream, q_scores):
    """Run the tracker over a stream; returns (keys, feature matrix)."""
    tracker, keys, rows = BehaviorTracker(), [], []
    for t, c, n, s in zip(stream.t.values, stream.client.values, stream.name.values, q_scores):
        k, f = tracker.update(t, c, n, s)
        keys.append(k)
        rows.append(f)
    return keys, np.array(rows, dtype=float)


def alert_times(times, keys, flagged):
    """Turn per-lookup flags into alert events (one per key per 10 minutes)."""
    last, out = {}, []
    for t, k, f in zip(times, keys, flagged):
        if f and t - last.get(k, -1e18) >= ALERT_COOLDOWN:
            last[k] = t
            out.append((t, k))
    return out


def proposed_flags(F, probs, threshold):
    """Per-lookup alert flags for the proposed detector: the behavior probability
    passes the threshold AND the sustained-pattern guard is satisfied."""
    return (probs >= threshold) & (F[:, UNIQUE_1H] >= MIN_UNIQUE_SUBS)


def hybrid_alerts(times, q_scores):
    """Existing hybrid method: one decision per block of 100 consecutive lookups."""
    out, last = [], -1e18
    for s in range(0, len(q_scores) - 99, 100):
        w = q_scores[s:s + 100]
        hit = (w >= 0.7).any() or ((w >= 0.4) & (w < 0.7)).mean() >= 0.4
        t = times[s + 99]
        if hit and t - last >= ALERT_COOLDOWN:
            last = t
            out.append((s, s + 100, t))
    return out


# ------------------------------------------------------------------- training
def build_training(bg_frames, pool, rng, q_model):
    """Background + many injected attacks -> behavior feature rows and labels."""
    X, y = [], []
    for bg in bg_frames:
        t0, t1 = bg.t.min(), bg.t.max()
        attacks, start = [], t0
        while start + 60 * 60 < t1:
            interval = math.exp(rng.uniform(math.log(0.5), math.log(600)))
            attacks.append(make_attack(start, 60, interval, rng.randint(4, 63), pool, rng,
                                       bg.client.iloc[0], random_domain(rng), rng.random() < 0.5))
            start += 20 * 60                 # a new attacker every 20 minutes
        stream = pd.concat([bg] + attacks).sort_values("t", kind="stable")
        q = q_model.predict_proba(query_matrix(stream.name))[:, 1]
        keys, F = behavior_features(stream, q)
        lab = stream.attack.values
        # A positive example is an attack lookup only once the pattern is
        # established (>= MIN_UNIQUE_SUBS different subdomains in the last hour).
        # Earlier attack lookups are dropped: the detector is not expected to fire
        # on them, so they must not teach it a first-packet shortcut.
        established = F[:, UNIQUE_1H] >= MIN_UNIQUE_SUBS
        pos = np.where((lab == 1) & established)[0]
        neg = np.where(lab == 0)[0]
        # Cap each attack at 300 rows so fast attacks do not swamp slow ones.
        by_domain = pd.Series(pos).groupby([keys[i][1] for i in pos])
        keep = np.concatenate([neg] +
                              [g.sample(min(len(g), 300), random_state=SEED).values for _, g in by_domain])
        X.append(F[keep])
        y.append(lab[keep])
    return np.vstack(X), np.concatenate(y)


def false_alarms_per_hour(bg, q_model, b_model, threshold):
    q = q_model.predict_proba(query_matrix(bg.name))[:, 1]
    keys, F = behavior_features(bg, q)
    p = b_model.predict_proba(F)[:, 1]
    hours = (bg.t.max() - bg.t.min()) / 3600
    return p, keys, F, hours


def choose_threshold(bgs, pool, rng, q_model):
    """Out-of-fold: train on one background, measure false alarms on the other."""
    candidates = np.round(np.arange(0.30, 0.991, 0.01), 2)
    rates = np.zeros(len(candidates))
    for i in range(2):
        Xtr, ytr = build_training([bgs[i]], pool, rng, q_model)
        model = RandomForestClassifier(n_estimators=150, min_samples_leaf=3,
                                       random_state=SEED, n_jobs=-1).fit(Xtr, ytr)
        p, keys, Fcv, hours = false_alarms_per_hour(bgs[1 - i], q_model, model, 0)
        times = bgs[1 - i].t.values
        for j, thr in enumerate(candidates):
            rates[j] += len(alert_times(times, keys, proposed_flags(Fcv, p, thr))) / hours / 2
    ok = candidates[rates <= FALSE_ALARM_BUDGET]
    return float(ok.min() if len(ok) else candidates[-1]), dict(zip(candidates.tolist(), rates.round(3).tolist()))


# ------------------------------------------------------------------- testing
def run_trial(bg, bg_q, bg_rf2, attack, models):
    """Detection result of each detector for one injected attack."""
    rule, q_model, rf2, b_model, thr = models
    a_q = query_matrix(attack.name)
    stream = pd.concat([bg.assign(q=bg_q, q2=bg_rf2),
                        attack.assign(q=q_model.predict_proba(a_q)[:, 1],
                                      q2=rf2.predict_proba(a_q)[:, 1],
                                      rule=rule.predict(a_q))]).sort_values("t", kind="stable")
    times, is_attack = stream.t.values, stream.attack.values
    start, end = attack.t.min(), attack.t.min() + ATTACK_MINUTES * 60
    first = {}

    # Rule and per-query+: first attack lookup they flag
    for name, col, cut in [("rule", "rule", 0.5), ("per_query_plus", "q2", 0.5)]:
        hits = stream[(stream.attack == 1) & (stream[col] >= cut)]
        first[name] = hits.t.min() if len(hits) else None

    # Hybrid: first 100-lookup block that contains attack lookups and is flagged
    first["hybrid"] = None
    for s, e, t in hybrid_alerts(times, stream.q.values):
        if is_attack[s:e].any():
            first["hybrid"] = t
            break

    # Proposed: behavior probability over threshold AND sustained-pattern guard
    keys, F = behavior_features(stream, stream.q.values)
    p = b_model.predict_proba(F)[:, 1]
    flags = proposed_flags(F, p, thr)
    hit = np.where((is_attack == 1) & flags)[0]
    first["proposed"] = times[hit[0]] if len(hit) else None

    out = {}
    for name, t in first.items():
        detected = t is not None and t <= end
        sent = int(((attack.t <= t).sum()) if detected else len(attack))
        out[name] = {"detected": detected,
                     "minutes_to_detect": round((t - start) / 60, 2) if detected else None,
                     "lookups_before_alert": sent}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extra-benign", nargs="*", default=[],
                    help="extra benign query CSVs (from extract_queries.py) to test false alarms on")
    args = ap.parse_args()
    rng = random.Random(SEED)

    df = load_queries(DATA / "attack_light.csv", DATA / "benign.csv")
    train, _ = split(df)
    train_pool = encoded_pool(df, TRAIN_ATTACK)
    test_pool = encoded_pool(df, set(df.capture_file) - TRAIN_ATTACK)

    # Existing per-query model (same as Baseline B) and the threshold rule
    q_model = RandomForestClassifier(n_estimators=100, random_state=SEED, n_jobs=-1).fit(
        train[FEATURES], train.is_exfil)
    rule = ThresholdRule().fit(train[FEATURES], train.is_exfil)

    # Stronger per-query model: also trained on small pieces from the TRAINING pool
    small = []
    for k in range(4, 64, 4):
        for i in range(400):
            s = rng.randrange(0, len(train_pool) - k)
            small.append(f"{i}.{train_pool[s:s + k]}.{random_domain(rng)}")
    X2 = pd.concat([train[FEATURES], query_matrix(small)])
    y2 = np.concatenate([train.is_exfil.values, np.ones(len(small))])
    rf2 = RandomForestClassifier(n_estimators=100, random_state=SEED, n_jobs=-1).fit(X2, y2)

    # Proposed: train on dataset benign AND realistic machine-generated traffic
    # (CDN, ads, telemetry, speed-test), so the model learns that many unique
    # subdomains to one domain is often normal. We use the standard 0.5 decision
    # threshold of the Random Forest rather than tuning it.
    bg_train = [background(df, ["benign.pcap"]), background(df, ["benign_1.pcap"]),
                add_extra(DATA / "realistic_train.csv")]
    threshold, threshold_curve = 0.5, {"note": "standard Random Forest majority threshold"}
    Xtr, ytr = build_training(bg_train, train_pool, rng, q_model)
    b_model = RandomForestClassifier(n_estimators=150, min_samples_leaf=3,
                                     random_state=SEED, n_jobs=-1).fit(Xtr, ytr)
    print(f"proposed: threshold {threshold}, trained on {len(ytr)} rows ({int(ytr.sum())} attack)")

    # ---- false alarms on test background(s)
    backgrounds = {"dataset benign_2 (5.5 h)": background(df, [TEST_BENIGN])}
    for path in args.extra_benign:
        extra = add_extra(path)
        backgrounds[f"{Path(path).stem} ({(extra.t.max() - extra.t.min()) / 3600:.1f} h)"] = extra
    false_alarms = {}
    for label, bg in backgrounds.items():
        hours = (bg.t.max() - bg.t.min()) / 3600
        qm = query_matrix(bg.name)
        q, q2, r = q_model.predict_proba(qm)[:, 1], rf2.predict_proba(qm)[:, 1], rule.predict(qm)
        keys, F = behavior_features(bg, q)
        p = b_model.predict_proba(F)[:, 1]
        times = bg.t.values
        false_alarms[label] = {
            "lookups": len(bg), "hours": round(hours, 2),
            "rule": round(len(alert_times(times, keys, r == 1)) / hours, 2),
            "hybrid": round(len(hybrid_alerts(times, q)) / hours, 2),
            "per_query_plus": round(len(alert_times(times, keys, q2 >= 0.5)) / hours, 2),
            "proposed": round(len(alert_times(times, keys, proposed_flags(F, p, threshold))) / hours, 2),
        }
        print(label, false_alarms[label])

    # ---- attack trials on the dataset test background
    bg = backgrounds["dataset benign_2 (5.5 h)"]
    qm = query_matrix(bg.name)
    bg_q, bg_rf2 = q_model.predict_proba(qm)[:, 1], rf2.predict_proba(qm)[:, 1]
    span = bg.t.max() - bg.t.min() - ATTACK_MINUTES * 60
    starts = [bg.t.min() + span * f for f in (0.05, 0.35, 0.65, 0.95)]
    models = (rule, q_model, rf2, b_model, threshold)
    trials = []
    for chunk in CHUNKS:
        for interval in INTERVALS:
            for jitter in (False, True):
                for s in starts:
                    attack = make_attack(s, ATTACK_MINUTES, interval, chunk, test_pool, rng,
                                         bg.client.iloc[0], random_domain(rng), jitter)
                    res = run_trial(bg, bg_q, bg_rf2, attack, models)
                    trials.append({"chunk": chunk, "interval": interval, "jitter": jitter,
                                   "start_h": round((s - bg.t.min()) / 3600, 2),
                                   "lookups_sent": len(attack), **{
                                       f"{d}_{k}": v for d, r in res.items() for k, v in r.items()}})
            print(f"chunk {chunk}: done")
    trials = pd.DataFrame(trials)
    RESULTS.mkdir(exist_ok=True)
    trials.to_csv(RESULTS / "final_trials.csv", index=False)

    importance = dict(sorted(zip(BEHAVIOR_FEATURES, b_model.feature_importances_.round(4).tolist()),
                             key=lambda kv: -kv[1]))
    summary = {"threshold": threshold, "threshold_curve_out_of_fold": threshold_curve,
               "false_alarms_per_hour": false_alarms, "behavior_feature_importance": importance,
               "rule_thresholds": [rule.len_threshold, rule.entropy_threshold]}
    (RESULTS / "final_summary.json").write_text(json.dumps(summary, indent=2))
    joblib.dump({"query_model": q_model, "behavior_model": b_model, "threshold": threshold,
                 "rule_thresholds": (rule.len_threshold, rule.entropy_threshold)},
                RESULTS / "final_models.joblib")
    print(json.dumps({k: v for k, v in summary.items() if k != "threshold_curve_out_of_fold"}, indent=2))


def add_extra(path):
    """Load an extra benign capture CSV (from extract_queries.py) as a background stream."""
    d = pd.read_csv(path)
    d = d[d.truncated == 0].sort_values("timestamp")
    return pd.DataFrame({"t": d.timestamp.values, "client": d.src_ip.values,
                         "name": d.visible_name.values, "attack": 0})


if __name__ == "__main__":
    main()
