#!/usr/bin/env bash
# Runs the whole project pipeline. See README.md for the expected data layout.
set -e
cd "$(dirname "$0")"
mkdir -p data/processed results/figures

echo "== 1. Audit the dataset's CSV files =="
python src/audit_csv.py data/raw/csv

echo "== 2. Recover DNS queries from the packet captures =="
python src/extract_queries.py attack data/processed/attack_light.csv data/raw/pcap/Attacks_light_pcap/Attacks/*.pcap
python src/extract_queries.py benign data/processed/benign.csv \
    data/raw/pcap/Benign_light_pcap/Benign/benign.pcap data/raw/pcap/Benign_pcap/Benign/*.pcap

echo "== 3. Reproduce the Stage-2 baselines (fast attack) and risk tests =="
python src/baselines.py
python src/risk_tests.py

echo "== 4. Build realistic background traffic (train and test variants) =="
python src/make_realistic_background.py --seed 7 --base benign_2.pcap --out realistic_background.csv
python src/make_realistic_background.py --seed 11 --base benign_1.pcap --out realistic_train.csv

echo "== 5. Full four-way comparison (existing vs proposed) =="
python src/experiments.py --extra-benign data/processed/realistic_background.csv

echo "== 6. Draw the figures =="
python src/make_figures.py
python src/final_figures.py

echo "Done. Results and figures are in results/"
