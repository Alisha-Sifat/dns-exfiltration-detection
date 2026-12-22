"""
features.py
-----------
Per-query (stateless) features shared by both baselines.

We only use features a real detector could compute on a complete packet.
Features that depend on how the dataset was captured (for example, whether a
packet was truncated, or how many labels happen to be visible) are left out,
because a model could use them to "cheat".

Character counts are turned into ratios so that a cut-off name and a full name
of the same kind look alike.
"""

import math
from collections import Counter

import pandas as pd

FEATURES = [
    "qname_len",          # total length of the query name (recovered exactly)
    "longest_label_len",  # longest single label, e.g. a 63-character data chunk
    "entropy",            # randomness of the subdomain, bits per character
    "digit_ratio",        # share of digits in the subdomain
    "upper_ratio",        # share of capital letters
    "special_ratio",      # share of symbols such as '-' or '_'
]


def add_features(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    chars = (df["digits"] + df["uppercase"] + df["lowercase"] + df["special"]).clip(lower=1)
    df["digit_ratio"] = df["digits"] / chars
    df["upper_ratio"] = df["uppercase"] / chars
    df["special_ratio"] = df["special"] / chars
    return df


def features_from_name(name: str) -> dict:
    """The same six features, computed straight from a complete query name.

    Used for live traffic and generated attack queries. It follows the same
    rules as extract_queries.py: the subdomain is everything except the last
    two labels (e.g. 'www' in 'www.google.com').
    """
    labels = [x for x in name.split(".") if x]
    sub = ".".join(labels[:-2]) if len(labels) > 2 else ""
    letters = sub.replace(".", "")
    counts = Counter(letters)
    n = len(letters)
    ent = -sum(c / n * math.log2(c / n) for c in counts.values()) if n else 0.0
    total = max(n, 1)
    return {
        "qname_len": len(name),
        "longest_label_len": max((len(x) for x in labels), default=0),
        "entropy": round(ent, 4),
        "digit_ratio": sum(ch.isdigit() for ch in sub) / total,
        "upper_ratio": sum(ch.isupper() for ch in sub) / total,
        "special_ratio": sum(not ch.isalnum() and ch != "." for ch in sub) / total,
    }


def load_queries(*paths) -> pd.DataFrame:
    df = pd.concat([pd.read_csv(p) for p in paths], ignore_index=True)
    return add_features(df)
