"""
background.py  -  Terminal 2 of the live demo
---------------------------------------------
Replays NORMAL DNS lookups (real lookups recorded in the public dataset) to the
monitor, keeping their original timing, so the detectors must find any attack
inside ordinary browsing traffic, as on a real network.

Run:   python demo/background.py --speed 10
"""

import argparse
import csv
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dnswire import DEMO_HOST, DEMO_PORT, build_query   # noqa: E402

SAMPLE = Path(__file__).resolve().parent / "background_sample.csv"


def main():
    ap = argparse.ArgumentParser(description="Replay normal DNS lookups to the monitor")
    ap.add_argument("--speed", type=float, default=10,
                    help="time speed-up factor (use the same value in all three programs)")
    ap.add_argument("--port", type=int, default=DEMO_PORT)
    ap.add_argument("--file", default=str(SAMPLE), help="CSV with columns t,name")
    args = ap.parse_args()

    with open(args.file) as fh:
        rows = [(float(r["t"]), r["name"]) for r in csv.DictReader(fh)]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    print(f"Replaying {len(rows):,} normal lookups at x{args.speed:g} speed (Ctrl+C to stop).")

    loop = 0
    while True:
        start_real, first = time.time(), rows[0][0]
        for i, (t, name) in enumerate(rows):
            wait = start_real + (t - first) / args.speed - time.time()
            if wait > 0:
                time.sleep(wait)
            sock.sendto(build_query(name), (DEMO_HOST, args.port))
            if i % 500 == 0:
                print(f"  sent {loop * len(rows) + i:,} normal lookups so far", flush=True)
        loop += 1          # loop the capture so the background never runs out


if __name__ == "__main__":
    main()
