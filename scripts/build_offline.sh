#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

echo "[Build] Compiling executables offline using vendored Go modules..."
mkdir -p "${ROOT_DIR}/bin"

go build -mod=vendor -o "${ROOT_DIR}/bin/keygen" ./cmd/keygen
go build -mod=vendor -o "${ROOT_DIR}/bin/server" ./cmd/server
go build -mod=vendor -o "${ROOT_DIR}/bin/mvba_bench" ./cmd/mvba_bench

cp -f "${ROOT_DIR}/bin/keygen" "${ROOT_DIR}/keygen"
cp -f "${ROOT_DIR}/bin/server" "${ROOT_DIR}/server"
cp -f "${ROOT_DIR}/bin/mvba_bench" "${ROOT_DIR}/mvba_bench"

echo "[Build] Success! Executables built in project root and ./bin/:"
ls -lh "${ROOT_DIR}/keygen" "${ROOT_DIR}/server" "${ROOT_DIR}/mvba_bench"
