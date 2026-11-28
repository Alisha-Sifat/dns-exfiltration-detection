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


def load_queries(*paths) -> pd.DataFrame:
    df = pd.concat([pd.read_csv(p) for p in paths], ignore_index=True)
    return add_features(df)
