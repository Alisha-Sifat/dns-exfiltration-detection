"""
audit_csv.py
------------
Checks the dataset's own CSV feature files (stateless) for exfiltration traffic.

Finding this script reproduces
    The rows labelled "attack" are background traffic captured during the attack
    period; the exfiltration queries themselves were dropped because the packet
    captures were cut off at 96 bytes. A per-query classifier trained on these
    CSVs can only reach the accuracy ceiling set by identical rows carrying both
    labels.

Usage
    python src/audit_csv.py <folder containing the unzipped CSV files>
"""

import glob
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

RESULTS = Path(__file__).resolve().parent.parent / "results"


def load(folder, pattern, label):
    files = glob.glob(f"{folder}/**/{pattern}", recursive=True)
    return pd.concat([pd.read_csv(f).assign(label=label) for f in files], ignore_index=True)


def main():
    folder = sys.argv[1]
    attack = load(folder, "stateless_features-*light_[!b]*.csv", 1)
    attack = pd.concat([attack, load(folder, "stateless_features-heavy_*.csv", 1)])
    benign = pd.concat([load(folder, "stateless_features-*benign*.csv", 0)])
    feats = [c for c in attack.columns if c not in ("timestamp", "label")]

    both = pd.concat([attack, benign], ignore_index=True)
    both[feats] = both[feats].astype(str)
    groups = both.groupby(feats).label.agg(["mean", "size"])
    ceiling = float((np.maximum(groups["mean"], 1 - groups["mean"]) * groups["size"]).sum()
                    / groups["size"].sum())

    benign_rows = set(map(tuple, benign[feats].astype(str).values))
    result = {
        "attack_rows": len(attack),
        "attack_rows_mentioning_attacker_domain":
            int(attack["sld"].astype(str).str.contains("cicresearch", case=False).sum()),
        "distinct_attack_rows": int(len(attack.drop_duplicates(feats))),
        "share_of_attack_rows_also_in_benign":
            round(float(attack[feats].astype(str).apply(tuple, axis=1).isin(benign_rows).mean()), 4),
        "max_subdomain_length_attack": int(attack["subdomain_length"].max()),
        "accuracy_ceiling_for_any_classifier": round(ceiling, 4),
    }
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "csv_audit.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
