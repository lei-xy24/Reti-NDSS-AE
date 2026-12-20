#!/usr/bin/env bash
# Experiment E2: Multi-batch BFT Latency vs. Throughput trend & CSV
# (Reti-BFT, JUMBO, Dumbo-NG, sDumbo, FIN, Dumbo)
# Usage: ./scripts/run_experiment_2.sh [timeout_sec] [repeats] [f] [batch_sizes] [extra_flags...]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TIMEOUT="${1:-240}"
REPEATS="${2:-1}"
F_VAL="${3:-5}"
BATCHES="${4:-100,1000,5000,10000}"
if [[ $# -ge 4 ]]; then shift 4; else shift $#; fi

PYTHONUNBUFFERED=1 python3 "${ROOT_DIR}/scripts/ae_helper.py" e2 \
  --timeout "${TIMEOUT}" --repeats "${REPEATS}" --f "${F_VAL}" --batches "${BATCHES}" "$@"
