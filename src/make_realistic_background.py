"""
make_realistic_background.py
----------------------------
Builds a HARDER benign test capture by adding realistic "noisy" DNS traffic to
the dataset's benign_2 capture.

Why
    The dataset's benign traffic is mostly plain website lookups. Real networks
    also produce a lot of machine-generated DNS traffic that has MANY different
    subdomains under one domain - content-delivery networks (CDNs), advertising,
    analytics and telemetry. That traffic is the hard case for any exfiltration
    detector, because "many unique subdomains under one domain" is exactly what
    data theft looks like. A detector that cannot tell them apart will raise
    false alarms. This script lets us test that before we have a live capture.

    Subdomain shapes are modelled on common real services (hash-like CDN names,
    ad/telemetry beacons); no real user data is used.

Output
    data/processed/realistic_background.csv, in the same columns as
    extract_queries.py, so it plugs into experiments.py via --extra-benign.

Usage
    python src/make_realistic_background.py
"""

import argparse
import random
import string
from pathlib import Path

import pandas as pd

from features import features_from_name   # noqa: F401 (kept for column parity checks)

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "processed"
rng = random.Random(7)

# Real-world noisy domains and the shape of their subdomains. These produce many
# different subdomains under one domain, which superficially resembles data theft.
# The speed-test / measurement services are the hardest case: they use many long,
# random-looking hostnames, exactly like exfiltration.
NOISY = [
    # (domain, subdomain generator, lookups per hour)
    ("akamaiedge.net", lambda: _hash(rng.randint(12, 20)), 90),
    ("cloudfront.net", lambda: _hash(rng.randint(12, 16)), 70),
    ("fastly.net", lambda: f"{_word(6)}-{_hash(8)}", 60),
    ("googlevideo.com", lambda: f"r{rng.randint(1,9)}---sn-{_hash(8)}", 80),
    ("doubleclick.net", lambda: f"{_word(4)}{rng.randint(0,999)}", 50),
    ("google-analytics.com", lambda: _word(rng.randint(5, 9)), 40),
    ("awsapp.io", lambda: _hash(rng.randint(10, 14)), 45),
    ("telemetry.io", lambda: f"{_hex(8)}.{_word(5)}", 35),
    # Speed-test / network-measurement services: many unique long hostnames.
    ("ooklaserver.net", lambda: f"{_word(rng.randint(5,9))}{rng.randint(1,99)}-{_hash(rng.randint(6,10))}", 60),
    ("speedtestcustom.com", lambda: _hash(rng.randint(12, 18)), 40),
    ("measurement-lab.org", lambda: f"mlab{rng.randint(1,4)}-{_word(3)}{rng.randint(10,99)}", 30),
]


def _hash(n):
    return "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def _hex(n):
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def _word(n):
    return "".join(rng.choice(string.ascii_lowercase) for _ in range(n))


def char_stats(name):
    labels = [x for x in name.split(".") if x]
    sub = ".".join(labels[:-2]) if len(labels) > 2 else ""
    letters = sub.replace(".", "")
    return {
        "subdomain_length": len(sub), "qname_len": len(name),
        "longest_label_len": max((len(x) for x in labels), default=0),
        "digits": sum(c.isdigit() for c in sub), "uppercase": sum(c.isupper() for c in sub),
        "lowercase": sum(c.islower() for c in sub),
        "special": sum(not c.isalnum() and c != "." for c in sub),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--base", default="benign_2.pcap", help="benign capture to add noise to")
    ap.add_argument("--out", default="realistic_background.csv")
    args = ap.parse_args()
    global rng
    rng = random.Random(args.seed)

    base = pd.read_csv(DATA / "benign.csv")
    base = base[(base.capture_file == args.base) & (base.truncated == 0)].copy()
    client = base.src_ip.mode()[0]
    t0, t1 = base.timestamp.min(), base.timestamp.max()
    hours = (t1 - t0) / 3600

    rows = []
    for domain, gen, per_hour in NOISY:
        n = int(per_hour * hours)
        for _ in range(n):
            name = f"{gen()}.{domain}"
            t = rng.uniform(t0, t1)
            cs = char_stats(name)
            rows.append({"timestamp": round(t, 6), "src_ip": client, "dst_ip": "8.8.8.8",
                         "src_port": 53000, "capture_file": "realistic_noise", "session": "benign",
                         "is_exfil": 0, "truncated": 0, "visible_name": name,
                         "n_labels_visible": name.count(".") + 1,
                         "first_label": name.split(".")[0][:63],
                         "first_label_len": len(name.split(".")[0]),
                         "entropy": round(_entropy(name), 4), "qtype": 1, **cs})
    noise = pd.DataFrame(rows)
    out = pd.concat([base, noise], ignore_index=True).sort_values("timestamp")
    out.to_csv(DATA / args.out, index=False)
    uniq = noise.groupby(noise.visible_name.str.split(".").str[-2:].str.join(".")).visible_name.nunique()
    print(f"wrote {len(out):,} lookups ({len(noise):,} added noisy) over {hours:.1f} h")
    print("unique subdomains per noisy domain per capture:")
    print(uniq.sort_values(ascending=False).to_string())


def _entropy(name):
    import math
    from collections import Counter
    labels = [x for x in name.split(".") if x]
    sub = "".join(labels[:-2]) if len(labels) > 2 else ""
    c = Counter(sub)
    n = len(sub)
    return -sum(v / n * math.log2(v / n) for v in c.values()) if n else 0.0


if __name__ == "__main__":
    main()
