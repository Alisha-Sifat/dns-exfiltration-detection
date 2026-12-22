# Behavior-Aware Detection of Low-and-Slow DNS Data Exfiltration

**EE-353 Computer Networks — Final Project**
Alisha Sifat (550881, BESE-16A) · Amman Tahir (547516, BESE-16A)

This project detects **low-and-slow DNS data exfiltration**: an attacker stealing
data through DNS queries slowly, a few characters at a time, to evade detection.
It shows that existing detectors miss this attack, and that an always-on,
per-client behavioral detector catches it without raising false alarms on
realistic network traffic.

---

## 1. Required software and dependencies

- **Python 3.10 or newer**
- Python packages (exact versions in `requirements.txt`):
  `dpkt, pandas, numpy, scikit-learn, joblib, matplotlib, tldextract`

## 2. Installation and setup

```
# from the project folder
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## 3. Dataset and input requirements

Download **CIC-Bell-DNS-EXF-2021** from
https://www.unb.ca/cic/datasets/dns-exf-2021.html and unzip it into `data/raw/`:

```
data/raw/csv/    the CSV folder (Attacks_light, Benign, Benign_light, ...)
data/raw/pcap/   from the PCAP folder: Attacks_light_pcap, Benign_pcap, Benign_light_pcap
```

Unzip each archive into a folder of the same name (e.g. `Attacks_light.zip` →
`data/raw/csv/Attacks_light/`). Only the light-attack and benign captures are
needed; the heavy-attack captures are optional.

## 4. How to run the project

Run the whole experiment pipeline with one command:

```
bash run_all.sh
```

This audits the dataset, recovers the attack traffic from the packets, trains
and tests all four detectors, and writes results and figures to `results/`.

To run the **live demo** (three terminals, one laptop), see `demo/README.md`.

## 5. Important commands and options

| Command | What it does |
|---|---|
| `python src/audit_csv.py data/raw/csv` | Shows the dataset's CSV files are missing the attack traffic |
| `python src/extract_queries.py attack <out.csv> <pcaps...>` | Recovers DNS queries from packet captures |
| `python src/experiments.py` | Trains and tests all four detectors |
| `python src/experiments.py --extra-benign my_capture.csv` | Adds your own captured traffic to the false-alarm test |
| `python src/make_realistic_background.py` | Builds the realistic CDN/ad test traffic |
| `python src/final_figures.py` | Draws the final report figures |

## 6. Expected output

All results are written to `results/`:

| File | Contents |
|---|---|
| `csv_audit.json` | 1 of 294,353 CSV "attack" rows mention the attacker; 75.3% accuracy ceiling |
| `final_summary.json` | Threshold, false alarms per hour, feature importance |
| `final_trials.csv` | Detection result of every attack trial |
| `final_models.joblib` | The trained models (used by the live demo) |
| `figures/final_fig1..4_*.png` | Detection vs. speed, false alarms, time to detection, feature importance |

Key numbers: the existing hybrid method detects only 8% of slow 16-character
attacks; the proposed detector detects 100% with 0 false alarms per hour on
realistic traffic, where a retrained per-query detector raises 13 per hour.

## 7. How to reproduce the experiments

Run `bash run_all.sh`. Every random step uses a fixed seed, so the numbers and
figures are identical on every run. To test against your own network traffic,
capture DNS lookups with Wireshark (filter `udp.port == 53`), save as a `.pcap`
or `.pcapng`, run `python src/extract_queries.py benign my_capture.csv my.pcap`,
and pass `--extra-benign my_capture.csv` to `experiments.py`.

---

## Code overview

| File | Role |
|---|---|
| `src/extract_queries.py` | Recovers DNS queries from `.pcap`/`.pcapng`, including truncated packets |
| `src/features.py` | Per-query features |
| `src/detector.py` | **The proposed behavioral detector** (per-client, time-windowed) |
| `src/baselines.py` | Threshold rule and per-query Random Forest |
| `src/experiments.py` | The full four-way comparison |
| `src/make_realistic_background.py` | Builds realistic CDN/ad test traffic |
| `src/audit_csv.py` | Audit of the dataset's CSV files |
| `src/final_figures.py` | Final report figures |
| `demo/` | The live, three-terminal demonstration |
