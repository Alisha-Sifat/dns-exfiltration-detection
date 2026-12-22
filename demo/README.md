# Live Demo — DNS Exfiltration Detection

This demo runs entirely on one laptop with plain Python. It shows the existing
method **missing** a slow, small data-theft attack while the **proposed**
behavioral detector catches it, and shows the attacker's server rebuilding the
stolen file.

Everything talks over real DNS packets on `127.0.0.1` (localhost). Nothing
leaves your computer, and no administrator rights are needed.

## Before you start

- Run the experiments once first, so the trained models exist:
  `python src/experiments.py` (creates `results/final_models.joblib`).
- Install the requirements: `pip install -r requirements.txt`.

## Run it (three terminals)

Open three terminals in the project folder. Use the **same `--speed`** in all three.

**Terminal 1 — the network monitor (existing vs proposed):**
```
python demo/monitor.py --speed 20
```

**Terminal 2 — normal background browsing traffic:**
```
python demo/background.py --speed 20
```

**Terminal 3 — the attacker (test-traffic generator, localhost only):**
```
python demo/attacker.py --chunk 8 --interval 30 --speed 20
```

`--chunk 8` = 8 characters of stolen data per lookup (small, stealthy).
`--interval 30` = one lookup every 30 seconds (slow). `--speed 20` makes one
real second count as 20, so a slow attack is visible in minutes.

## What you will see

- **Terminal 1** prints a status line every few seconds. The **existing hybrid
  method raises no alert**. After the attacker has used a handful of different
  subdomains, the **proposed detector raises an alert** naming the client, the
  domain, and how many different subdomains and hidden characters it saw.
- When all pieces have been sent, Terminal 1 prints that the attacker's server
  **received the whole file**, saved in `demo/received/`.
- Alerts are also written to `demo/alerts_log.csv`.

## Settings for different demonstrations

| Goal | Command for Terminal 3 |
|---|---|
| Quick full run (file rebuilt fast) | `--chunk 16 --interval 5 --speed 60` |
| Classic low-and-slow (existing misses) | `--chunk 8 --interval 60 --speed 30` |
| Fast attack (both catch it) | `--chunk 32 --interval 1 --speed 20` |

Keep `--speed` the same in all three terminals. On a slower laptop, use a
smaller `--speed` (e.g. 10) so the monitor keeps up with the background traffic.

## The demo files

| File | Role |
|---|---|
| `monitor.py` | Network monitor (both detectors) and the attacker's receiving server |
| `background.py` | Replays real normal DNS lookups as background traffic |
| `attacker.py` | Test-traffic generator (localhost only); sends a demo file through DNS |
| `dnswire.py` | Builds and reads DNS packets |
| `secret_demo_file.txt` | A harmless fake "sensitive" file used by the demo |
| `background_sample.csv` | The normal lookups replayed as background |
