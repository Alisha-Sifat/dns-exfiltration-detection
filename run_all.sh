#!/usr/bin/env bash
# Runs the whole Stage 2 pipeline. See README.md for the expected data layout.
set -e
cd "$(dirname "$0")"
mkdir -p data/processed results/figures

python src/audit_csv.py data/raw/csv
python src/extract_queries.py attack data/processed/attack_light.csv data/raw/pcap/Attacks_light_pcap/Attacks/*.pcap
python src/extract_queries.py benign data/processed/benign.csv \
    data/raw/pcap/Benign_light_pcap/Benign/benign.pcap data/raw/pcap/Benign_pcap/Benign/*.pcap
python src/baselines.py
python src/risk_tests.py
python src/make_figures.py
echo "Done. Results are in results/"
