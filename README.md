# Behavior-Aware Detection of Low-and-Slow DNS Data Exfiltration

EE-353 Computer Networks project · Alisha Sifat (550881) & Amman Tahir (547516)

Stage 2 code: dataset audit, packet extraction, the two baseline detectors, and
early tests of the slow-and-small attack scenario.

## 1. Requirements

- Python 3.10 or newer
- Packages: `pip install -r requirements.txt`

## 2. Dataset

Download CIC-Bell-DNS-EXF-2021 from https://www.unb.ca/cic/datasets/dns-exf-2021.html
and unzip each zip file into a folder with the same name as the zip, inside `data/raw/`
(for example `Attacks_light.zip` → `data/raw/csv/Attacks_light/`):

```
data/raw/csv/    the CSV folder (Attacks_heavy, Attacks_light, Benign, Benign_heavy, Benign_light)
data/raw/pcap/   from the PCAP folder: Attacks_light_pcap, Benign_pcap, Benign_light_pcap
```

## 3. How to run

Run everything with one command from the project folder:

```
bash run_all.sh
```

Or step by step:

| Step | Command | What it does |
|---|---|---|
| 1 | `python src/audit_csv.py data/raw/csv` | Checks the dataset's CSV files for exfiltration traffic |
| 2 | `python src/extract_queries.py attack data/processed/attack_light.csv data/raw/pcap/Attacks_light_pcap/Attacks/*.pcap` | Recovers every DNS query from the attack captures, including cut-off packets |
| 3 | `python src/extract_queries.py benign data/processed/benign.csv data/raw/pcap/Benign_light_pcap/Benign/benign.pcap data/raw/pcap/Benign_pcap/Benign/*.pcap` | Same for the benign captures |
| 4 | `python src/baselines.py` | Trains and tests Baseline A (rule) and Baseline B (Random Forest) |
| 5 | `python src/risk_tests.py` | Tests small-piece and slow-and-small attacks |
| 6 | `python src/make_figures.py` | Draws the figures |

## 4. Expected output

All results go to `results/`:

| File | Contents |
|---|---|
| `csv_audit.json` | 1 of 294,353 "attack" CSV rows mentions the attacker's domain; accuracy ceiling 75.3% |
| `baseline_results.json` | Precision, recall, F1, false alarms per hour, confusion matrices, feature importance |
| `risk_test_results.json` | Detection by data-piece size, retrained baseline, and the slow-and-small window test |
| `figures/fig1_recall_vs_piece_size.png` | Detection vs. characters of data per query |
| `figures/fig2_hybrid_vs_attack_speed.png` | Hybrid method vs. attacker speed |
| `figures/fig3_feature_importance.png` | What the Random Forest relies on |

Results are reproducible: every random step uses a fixed seed.

## 5. Code overview

| File | Role |
|---|---|
| `src/extract_queries.py` | Reads .pcap files byte by byte; recovers cut-off DNS queries and their true length |
| `src/features.py` | The six per-query features shared by both baselines |
| `src/baselines.py` | Baseline A and Baseline B, trained and tested on separate capture sessions |
| `src/risk_tests.py` | Small-piece queries and slow-and-small injection into real benign traffic |
| `src/audit_csv.py` | Audit of the dataset's own CSV files |
| `src/make_figures.py` | Figures for the report |
