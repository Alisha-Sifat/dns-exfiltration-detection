"""
monitor.py  -  Terminal 1 of the live demo
------------------------------------------
Plays two roles, like a network's DNS server would see them:

  1. NETWORK MONITOR: every DNS lookup that arrives is checked by
       - the EXISTING hybrid method (per-lookup model + 100-lookup blocks), and
       - our PROPOSED behavioral detector (per client and domain, over time).
     Alerts from each are printed as they happen.

  2. ATTACKER'S DNS SERVER: lookups for the attacker's domain are decoded and the
     stolen file is rebuilt in demo/received/, proving the theft really works.

Time can be sped up (--speed 10 = one real minute counts as ten), so a one-hour
slow attack can be shown in six minutes. Use the same --speed in all three programs.

Run:   python demo/monitor.py --speed 10
"""

import argparse
import base64
import csv
import socket
import sys
import time
from collections import deque
from pathlib import Path

import joblib

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from detector import ProposedDetector, split_name      # noqa: E402
from dnswire import DEMO_HOST, DEMO_PORT, parse_name     # noqa: E402
from features import FEATURES, features_from_name      # noqa: E402

BLOCK = 100           # existing method: decide once per 100 lookups
COOLDOWN = 600        # at most one alert per 10 simulated minutes per detector/domain


def clock(seconds):
    s = int(seconds)
    return f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"


def banner(who, text):
    line = "=" * 78
    print(f"\n{line}\n  ALERT  [{who}]\n  {text}\n{line}\n", flush=True)


class AttackerServer:
    """What the attacker's DNS server does: collect pieces and rebuild the file."""

    def __init__(self, domain, out_dir):
        self.domain, self.out_dir = domain.lower(), out_dir
        self.pieces, self.name, self.total, self.saved = {}, "recovered_file.txt", None, False

    def receive(self, qname):
        labels = qname.split(".")
        if not qname.lower().endswith(self.domain) or len(labels) < 3:
            return
        tag, data = labels[0], labels[1]
        if tag == "init" and data.isdigit():
            self.total, self.pieces, self.saved = int(data), {}, False
        elif tag.isdigit():
            self.pieces[int(tag)] = data
            if self.total and len(self.pieces) == self.total and not self.saved:
                encoded = "".join(self.pieces[i] for i in range(self.total))
                content = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
                self.out_dir.mkdir(exist_ok=True)
                (self.out_dir / self.name).write_bytes(content)
                self.saved = True
                print(f"\n>>> Attacker's server has received the WHOLE file "
                      f"({len(content):,} bytes) -> saved as demo/received/{self.name}\n", flush=True)

    @property
    def bytes_received(self):
        return sum(len(p) for p in self.pieces.values()) * 3 // 4


def main():
    ap = argparse.ArgumentParser(description="Live DNS monitor: existing vs proposed detector")
    ap.add_argument("--speed", type=float, default=20, help="time speed-up factor (same in all programs)")
    ap.add_argument("--port", type=int, default=DEMO_PORT)
    ap.add_argument("--attacker-domain", default="attacker-demo.net")
    args = ap.parse_args()

    models = joblib.load(ROOT / "results" / "final_models.joblib")
    q_model, b_model = models["query_model"], models["behavior_model"]
    q_model.n_jobs = b_model.n_jobs = 1          # one lookup at a time: single thread is fastest
    proposed = ProposedDetector(q_model, b_model, models["threshold"])
    server = AttackerServer(args.attacker_domain, ROOT / "demo" / "received")

    log_path = ROOT / "demo" / "alerts_log.csv"
    log = open(log_path, "w", newline="")
    writer = csv.writer(log)
    writer.writerow(["sim_time", "detector", "domain", "details"])

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # A big receive buffer so short bursts of background traffic are not dropped.
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    except OSError:
        pass
    sock.bind((DEMO_HOST, args.port))
    sock.settimeout(1.0)

    print(f"Monitor listening on {DEMO_HOST}:{args.port}  |  time speed-up x{args.speed:g}")
    print("Waiting for lookups... start background.py, then attacker.py.\n", flush=True)

    t0, last_status = None, 0.0
    block, block_domains = deque(), deque()
    counts = {"lookups": 0, "existing": 0, "proposed": 0}
    existing_last = {}

    while True:
        try:
            packet, (client, _) = sock.recvfrom(4096)
        except socket.timeout:
            packet = None
        except KeyboardInterrupt:
            break
        now = time.time()
        if t0 is None and packet:
            t0 = now
        if packet:
            qname = parse_name(packet)
            if not qname:
                continue
            t = (now - t0) * args.speed
            counts["lookups"] += 1
            server.receive(qname)
            feats = features_from_name(qname)
            row = [feats[f] for f in FEATURES]

            # ---- PROPOSED detector (also returns the per-lookup score it used)
            alert = proposed.process(t, client, qname, row)
            if alert:
                counts["proposed"] += 1
                text = (f"PROPOSED detector: client {alert['client']} -> {alert['domain']}\n"
                        f"  {alert['unique_subdomains_1h']:.0f} different subdomains and "
                        f"{alert['hidden_chars_1h']:.0f} characters hidden in them in the last hour "
                        f"(probability {alert['probability']:.2f})  at {clock(t)}")
                banner("PROPOSED", text)
                writer.writerow([clock(t), "proposed", alert["domain"], text.replace("\n", " ")])
                log.flush()

            # ---- EXISTING hybrid method: one decision per block of 100 lookups
            score = float(q_model.predict_proba([row])[0, 1])
            block.append(score)
            block_domains.append(split_name(qname)[0])
            if len(block) == BLOCK:
                high = [d for s, d in zip(block, block_domains) if s >= 0.7]
                mid = sum(0.4 <= s < 0.7 for s in block)
                if high or mid >= 0.4 * BLOCK:
                    dom = high[0] if high else "(several)"
                    if t - existing_last.get(dom, -1e18) >= COOLDOWN:
                        existing_last[dom] = t
                        counts["existing"] += 1
                        why = (f"a lookup to {dom} looks malicious on its own" if high else
                               f"{mid} of 100 lookups look suspicious -> time-based check")
                        banner("EXISTING", f"EXISTING hybrid method: {why}  at {clock(t)}")
                        writer.writerow([clock(t), "existing", dom, why])
                        log.flush()
                block.clear()
                block_domains.clear()

        if t0 and now - last_status >= 5:
            last_status = now
            t = (now - t0) * args.speed
            print(f"[{clock(t)}] lookups {counts['lookups']:>6,} | existing alerts {counts['existing']} | "
                  f"proposed alerts {counts['proposed']} | stolen data received "
                  f"{server.bytes_received:,} bytes", flush=True)

    log.close()
    print(f"\nStopped. Alerts saved to {log_path}")


if __name__ == "__main__":
    main()
