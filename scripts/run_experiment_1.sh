#!/usr/bin/env bash
# Experiment E1: Multi-run MVBA latency comparison & plot (Reti-MVBA, FIN-MVBA, sMVBA, Dumbo-MVBA)
# Usage: ./scripts/run_experiment_1.sh [timeout_sec] [repeats] [f_scales] [epochs_per_repeat] [extra_flags...]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TIMEOUT="${1:-120}"
REPEATS="${2:-3}"
SCALES="${3:-2,4,6,8}"
EPOCHS="${4:-15}"
if [[ $# -ge 4 ]]; then shift 4; else shift $#; fi

PYTHONUNBUFFERED=1 python3 "${ROOT_DIR}/scripts/ae_helper.py" e1 \
  --timeout "${TIMEOUT}" --repeats "${REPEATS}" --scales "${SCALES}" --runs "${EPOCHS}" "$@"
