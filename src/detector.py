"""
detector.py
-----------
The PROPOSED detector: always-on, per-client behavioral analysis of DNS traffic.

Idea in one paragraph
    The existing hybrid method judges each lookup on its own and only looks at
    behavior over time when many lookups already look suspicious. A slow,
    small-piece attacker never triggers that. Our detector keeps a running
    record for every (client, parent domain) pair - for example
    (192.168.1.5, cicresearch.ca) - and updates it on EVERY lookup. Even when
    each lookup looks normal, data theft leaves a pattern over minutes:
        - many different subdomains under one domain (each carries new data)
        - a steady stream of characters hidden in those subdomains
        - machine-like timing between lookups
    A Random Forest turns these behavior features into an attack probability.

Main pieces
    split_name()       -> (parent domain, subdomain), e.g. ('bbc.co.uk', 'www')
    SlidingWindow      -> counts, unique subdomains and characters in the last W seconds
    BehaviorTracker    -> one set of windows per (client, domain); returns features
    ProposedDetector   -> tracker + trained model + alert threshold
"""

import warnings
from collections import Counter, defaultdict, deque

import numpy as np
import tldextract

# The models are trained with named columns but queried one row at a time from
# plain arrays in the live detector; silence the harmless "no feature names"
# notice so the demo output stays readable.
warnings.filterwarnings("ignore", message="X does not have valid feature names")

# Offline domain splitter: uses the public-suffix list bundled with tldextract,
# so 'bbc.co.uk' is one website, not 'co.uk'.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

WINDOWS = (60, 600, 3600)      # 1 minute, 10 minutes, 1 hour
TIMING_GAPS = 20               # how many recent gaps to use for timing regularity
ALERT_COOLDOWN = 600           # one alert per (client, domain) per 10 minutes
MIN_UNIQUE_SUBS = 5            # never alert until we have seen a sustained pattern:
                               # at least this many DIFFERENT subdomains under one
                               # domain within the last hour. One odd-looking lookup
                               # is not enough; data theft is a pattern over time.

BEHAVIOR_FEATURES = (
    [f"{stat}_{w}s" for w in WINDOWS for stat in ("queries", "unique_subs", "sub_chars")]
    + ["unique_ratio_3600s",   # share of lookups with a never-seen-before subdomain
       "mean_sub_len_3600s",   # average subdomain length
       "mean_query_score_600s",  # average per-query suspicion (from the existing model)
       "max_query_score_600s",
       "timing_cv",            # variation of gaps between lookups (low = machine-like)
       "client_share_600s"]    # share of this client's lookups going to this domain
)


def split_name(name):
    """Return (parent domain, subdomain) for a query name."""
    name = name.lower().rstrip(".")
    r = _EXTRACT(name)
    parent = r.top_domain_under_public_suffix or r.domain or name
    return parent, r.subdomain


class SlidingWindow:
    """Keeps the lookups of the last `seconds` seconds and their statistics."""

    def __init__(self, seconds):
        self.seconds = seconds
        self.items = deque()          # (time, subdomain, score)
        self.subs = Counter()         # how many times each subdomain is in the window
        self.chars = 0                # total subdomain characters in the window
        self.score_sum = 0.0
        self.score_max = deque()      # monotonic queue for the window maximum

    def add(self, t, sub, score):
        self.items.append((t, sub, score))
        self.subs[sub] += 1
        self.chars += len(sub)
        self.score_sum += score
        while self.score_max and self.score_max[-1][1] <= score:
            self.score_max.pop()
        self.score_max.append((t, score))
        self._expire(t)

    def _expire(self, now):
        while self.items and self.items[0][0] <= now - self.seconds:
            _, sub, score = self.items.popleft()
            self.subs[sub] -= 1
            if not self.subs[sub]:
                del self.subs[sub]
            self.chars -= len(sub)
            self.score_sum -= score
        while self.score_max and self.score_max[0][0] <= now - self.seconds:
            self.score_max.popleft()

    def __len__(self):
        return len(self.items)


class BehaviorTracker:
    """Per-(client, domain) running record. Call update() once per lookup."""

    def __init__(self):
        self.windows = defaultdict(lambda: [SlidingWindow(w) for w in WINDOWS])
        self.gaps = defaultdict(lambda: deque(maxlen=TIMING_GAPS))
        self.last_time = {}
        self.client_window = defaultdict(lambda: deque())   # all lookups of a client, 10 min

    def update(self, t, client, name, query_score):
        """Add one lookup and return (key, feature list) for its (client, domain)."""
        parent, sub = split_name(name)
        key = (client, parent)

        for window in self.windows[key]:
            window.add(t, sub, query_score)

        if key in self.last_time:
            self.gaps[key].append(t - self.last_time[key])
        self.last_time[key] = t

        cw = self.client_window[client]
        cw.append(t)
        while cw and cw[0] <= t - 600:
            cw.popleft()

        w60, w600, w3600 = self.windows[key]
        feats = []
        for w in (w60, w600, w3600):
            feats += [len(w), len(w.subs), w.chars]
        n = len(w3600)
        gaps = np.array(self.gaps[key]) if len(self.gaps[key]) >= 3 else None
        feats += [
            len(w3600.subs) / n,
            w3600.chars / n,
            w600.score_sum / len(w600),
            w600.score_max[0][1],
            float(gaps.std() / gaps.mean()) if gaps is not None and gaps.mean() > 0 else -1.0,
            len(w600) / len(cw),
        ]
        return key, feats


class ProposedDetector:
    """Live detector: per-query model + behavior tracker + behavior model."""

    def __init__(self, query_model, behavior_model, threshold):
        self.query_model = query_model        # existing per-query Random Forest
        self.behavior_model = behavior_model  # our Random Forest on behavior features
        self.threshold = threshold
        self.tracker = BehaviorTracker()
        self.last_alert = {}

    def process(self, t, client, name, query_features):
        """Handle one lookup. Returns an alert dict, or None."""
        q_score = float(self.query_model.predict_proba([query_features])[0, 1])
        key, feats = self.tracker.update(t, client, name, q_score)
        unique_subs_1h = feats[BEHAVIOR_FEATURES.index("unique_subs_3600s")]
        if unique_subs_1h < MIN_UNIQUE_SUBS:      # not a sustained pattern yet
            return None
        prob = float(self.behavior_model.predict_proba([feats])[0, 1])
        if prob >= self.threshold and t - self.last_alert.get(key, -1e18) >= ALERT_COOLDOWN:
            self.last_alert[key] = t
            return {"time": t, "client": key[0], "domain": key[1], "probability": prob,
                    "unique_subdomains_1h": feats[BEHAVIOR_FEATURES.index("unique_subs_3600s")],
                    "hidden_chars_1h": feats[BEHAVIOR_FEATURES.index("sub_chars_3600s")]}
        return None
