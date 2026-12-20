# Artifact Evaluation for *Asynchronous Pessimistic Information Dispersal and Its Applications in Asynchronous BFT* (NDSS 2027)

This repository contains the source code, offline vendored dependencies, automated evaluation & plotting scripts, and reference outputs for **Reti-MVBA** and **Reti-BFT** (permanently archived on Zenodo via Concept DOI <https://doi.org/10.5281/zenodo.25429429>, resolving always to the latest release), alongside unified Golang implementations of state-of-the-art baseline protocols:

- **MVBA Protocols (`E1`, 4 protocols)**:
  - `Reti-MVBA`: Our MVBA construction built from Asynchronous Pessimistic Information Dispersal (APID), Reliable Agreement (RA), unbiased ABA, and a high-threshold common coin (using Bulletin-PKI signatures exclusively for equivocation detection).
  - `FIN-MVBA`: Signature-free constant-round MVBA (`constmvba`, CCS '23).
  - `sMVBA`: Speeding-Dumbo MVBA with concatenated ECDSA quorum certificates (NDSS '22).
  - `Dumbo-MVBA`: Erasure-coded `APDB` dispersal + `sMVBA` with KOSK BLS12-381 multi-signatures (PODC '20 / TDSC '25).
- **Asynchronous BFT Protocols (`E2`, 6 protocols)**:
  - `Reti-BFT`: Our pipelined multi-proposer asynchronous BFT protocol built on APID (`consensus = 28`, 4 parallel leaders per consensus round, with PKI signatures used exclusively for equivocation detection; the single-leader `consensus = 24` variant from Figure 8 of the paper is also included in `src/consensus/`).
  - `JUMBO`: Parallel multi-chain BFT using KOSK BLS12-381 multi-signatures and `Dumbo-MVBA` (TDSC '25).
  - `Dumbo-NG`: Parallel multi-chain BFT using concatenated $(2f+1)$ ECDSA QCs and `sMVBA` (CCS '22).
  - `FIN`: Signature-free serial ACS BFT (`ECRBC + WRBC + FIN-MVBA`, CCS '23).
  - `sDumbo`: Serial ACS BFT using Provable Broadcast, `sMVBA`, and threshold encryption/decryption (NDSS '22).
  - `Dumbo`: Serial ACS BFT using `PRBC` and `CKPS01 MVBA` with Boldyreva threshold BLS signatures (CCS '20).

> **Note on Baselines & Unified Metrics:** In addition to reproducing the core comparisons against `FIN-MVBA`, `FIN`, and `sDumbo` in Section VIII of the reviewed paper, this artifact includes additional baselines (`sMVBA`, `Dumbo-MVBA`, `JUMBO`, `Dumbo-NG`, `Dumbo`) prepared for our paper revision. Across all BFT protocols in `E2`, reported latency uses a unified **non-residence protocol stage latency** definition (single-slot broadcast/dispersal confirmation duration plus single-round consensus ordering/recovery duration, excluding pipeline buffer waiting time; consistency with `Breakdown.log` is enforced by `go test` within $\le 2\text{ ms}$). Steady-state throughput and stage latency are evaluated over the exact pre-grace window `[warmup + 1 .. target_epochs]` across complete replicas.

---

## 1. Hardware & Software Requirements

### Hardware Dependencies
Both Artifact Evaluation experiments (`E1` and `E2`, ~16 compute-minutes total) run on a **single commodity machine** simulating all server replicas and deterministic workloads (no multi-region AWS account, GPU, or root `tc` privilege is required):
- **CPU**: 8 or more vCPUs / cores (16 vCPUs recommended)
- **Memory**: 16 GB RAM or more (32 GB RAM recommended)
- **Disk**: 40 GB free space (SSD recommended)

### Software Dependencies
Tested on **Ubuntu Server 24.04 LTS** (`linux/amd64`):
- **Go**: `go1.26.8 linux/amd64` or higher
- **Python**: `Python 3.10` or higher with `python3-matplotlib` (installed directly via `apt` for PDF/PNG plot generation)
- **Standard utilities**: `git`, `wget`, `zip`, `unzip`, `psmisc`

Install all dependencies on a clean Ubuntu Server 24.04 LTS machine (~2–3 minutes) with:

```bash
sudo apt-get update
sudo apt-get install -y git wget zip unzip psmisc python3 python3-matplotlib

wget https://go.dev/dl/go1.26.8.linux-amd64.tar.gz
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf go1.26.8.linux-amd64.tar.gz
rm -f go1.26.8.linux-amd64.tar.gz
export PATH=/usr/local/go/bin:$PATH
echo 'export PATH=/usr/local/go/bin:$PATH' >> ~/.bashrc
go version
```

---

## 2. Installation, Offline Build & Kick-the-Tires Smoke Test

1. Clone the repository and enter the root directory:
   ```bash
   git clone https://github.com/lei-xy24/Reti-NDSS-AE.git
   cd Reti-NDSS-AE
   ```
2. Build all executables offline (all third-party Go modules are vendored under `vendor/`):
   ```bash
   ./scripts/build_offline.sh
   ```
   After a successful build (~10 seconds), three executables (`keygen`, `server`, `mvba_bench`) are generated in the root directory of the project (and under `./bin/`).
3. *(Optional Kick-the-Tires Check, ~15 seconds)* Run the 4-replica smoke test for `Reti-MVBA` and `Reti-BFT`:
   ```bash
   python3 ./scripts/ae_helper.py smoke
   ```
   *(Optional Unit & Regression Suite, ~3 minutes)* Run all 20 Go package test suites offline:
   ```bash
   GOPROXY=off GOSUMDB=off go test -mod=vendor -count=1 ./...
   ```

---

## 3. Reproducing the Major Claims (`E1` & `E2`)

Both experiment scripts run fresh measurements by default (pass `--resume` only if you explicitly wish to resume verified cached runs), keep Git-tracked files untouched (writing transient runtime configs under `var/run_conf.json`), export `.csv` tables to `eval_results/`, render `.pdf` and `.png` plots to `eval_results/plots/` (comparable against `reference_results/plots/`), and print a final `===== Result =====` summary line.

### Experiment E1: Multi-Scale Latency of MVBA Protocols (~7 compute-minutes)

Evaluates `Reti-MVBA`, `FIN-MVBA`, `sMVBA`, and `Dumbo-MVBA` across four network sizes $n = 7\ (f = 2)$, $n = 13\ (f = 4)$, $n = 19\ (f = 6)$, and $n = 25\ (f = 8)$ using deterministic length-$n$ binary indicator vectors with $n-1$ ones (3 independent runs $\times$ 15 measured epochs after 3 warmup epochs per run):

```bash
./scripts/run_experiment_1.sh 120 3 2,4,6,8 15
```

- **Optional arguments**: `[timeout_sec=120] [repeats=3] [f_scales=2,4,6,8] [epochs_per_repeat=15]`
- **Generated files**: `eval_results/E1_mvba_latency.csv`, `eval_results/plots/E1_mvba_latency.{pdf,png}`
- **Reference terminal output** (AWS EC2 `c5.4xlarge`, 16 vCPUs, 32 GB RAM, 768/768 complete replica runs):
  ```text
  Protocol       | f=2 (n=7)          | f=4 (n=13)         | f=6 (n=19)         | f=8 (n=25)
  --------------------------------------------------------------------------------------------------
  Reti-MVBA      |  36.88 +/-  0.09   |  91.09 +/-  0.49   | 184.01 +/-  0.86   | 208.59 +/-  0.75
  FIN-MVBA       |  30.18 +/-  1.04   | 117.66 +/-  5.16   | 242.85 +/-  5.65   | 450.64 +/- 17.77
  sMVBA          |  25.72 +/-  0.42   |  87.16 +/-  0.49   | 206.39 +/-  3.47   | 397.77 +/-  2.52
  Dumbo-MVBA     |  57.61 +/-  0.74   | 169.24 +/-  2.23   | 348.12 +/-  3.72   | 623.61 +/-  7.10

  ===== Result =====
  [E1] n=7(f=2): [Reti-MVBA=36.88ms, FIN-MVBA=30.18ms, sMVBA=25.72ms, Dumbo-MVBA=57.61ms] || n=13(f=4): [Reti-MVBA=91.09ms, FIN-MVBA=117.66ms, sMVBA=87.16ms, Dumbo-MVBA=169.24ms] || n=19(f=6): [Reti-MVBA=184.01ms, FIN-MVBA=242.85ms, sMVBA=206.39ms, Dumbo-MVBA=348.12ms] || n=25(f=8): [Reti-MVBA=208.59ms, FIN-MVBA=450.64ms, sMVBA=397.77ms, Dumbo-MVBA=623.61ms]
  ```

---

### Experiment E2: BFT Stage Latency vs. Throughput across Batch Sizes (~9 compute-minutes)

Evaluates all 6 BFT protocols (`Reti-BFT`, `JUMBO`, `Dumbo-NG`, `sDumbo`, `FIN`, `Dumbo`) at $n = 16\ (f = 5)$ across four batch sizes $b \in \{100, 1000, 5000, 10000\}$ with deterministic 250-byte pseudo-random transactions (24 runs total):

```bash
./scripts/run_experiment_2.sh 240 1 5 100,1000,5000,10000
```

- **Optional arguments**: `[timeout_sec=240] [repeats=1] [f=5] [batch_sizes=100,1000,5000,10000]`
- **Generated files**: `eval_results/E2_latency_throughput.csv`, `eval_results/plots/E2_latency_throughput.{pdf,png}`
- **Reference terminal output** (AWS EC2 `c5.4xlarge`, 16 vCPUs, 32 GB RAM, 384/384 complete replica runs):
  ```text
  Protocol     | Batch b | Throughput (ktx/s) |    Latency (s)
  ------------------------------------------------------------
  Reti-BFT     |     100 |               6.17 |          0.337
  Reti-BFT     |    1000 |              45.93 |          0.785
  Reti-BFT     |    5000 |             102.17 |          2.632
  Reti-BFT     |   10000 |             119.00 |          3.745
  JUMBO        |     100 |               8.28 |          0.563
  JUMBO        |    1000 |              60.19 |          0.799
  JUMBO        |    5000 |             137.69 |          1.920
  JUMBO        |   10000 |             144.19 |          2.390
  Dumbo-NG     |     100 |               6.68 |          0.724
  Dumbo-NG     |    1000 |              43.86 |          1.106
  Dumbo-NG     |    5000 |             116.99 |          2.265
  Dumbo-NG     |   10000 |             106.84 |          3.109
  sDumbo       |     100 |               1.39 |          0.814
  sDumbo       |    1000 |              12.43 |          0.885
  sDumbo       |    5000 |              44.49 |          1.252
  sDumbo       |   10000 |              64.78 |          1.698
  FIN          |     100 |               3.50 |          0.323
  FIN          |    1000 |              13.72 |          0.812
  FIN          |    5000 |              20.64 |          2.665
  FIN          |   10000 |              23.30 |          4.894
  Dumbo        |     100 |               0.28 |          3.971
  Dumbo        |    1000 |               2.23 |          4.929
  Dumbo        |    5000 |               8.16 |          6.742
  Dumbo        |   10000 |              12.20 |          9.017

  ===== Result =====
  [E2] (n=16, f=5, batches=[100, 1000, 5000, 10000]) Reti-BFT: low_lat=0.34s (b=100) -> tput=119.00 ktx/s, lat=3.75s (b=10000) | JUMBO: low_lat=0.56s (b=100) -> tput=144.19 ktx/s, lat=2.39s (b=10000) | Dumbo-NG: low_lat=0.72s (b=100) -> tput=106.84 ktx/s, lat=3.11s (b=10000) | sDumbo: low_lat=0.81s (b=100) -> tput=64.78 ktx/s, lat=1.70s (b=10000) | FIN: low_lat=0.32s (b=100) -> tput=23.30 ktx/s, lat=4.89s (b=10000) | Dumbo: low_lat=3.97s (b=100) -> tput=12.20 ktx/s, lat=9.02s (b=10000)
  ```

---

## 4. Repository Structure

```text
.
├── cmd/
│   ├── keygen/             # Cryptographic key generator (threshold PRF, HMAC, ECDSA, BLS12-381)
│   ├── server/             # BFT replica daemon & deterministic 250B transaction feeder
│   └── mvba_bench/         # Standalone multi-process gRPC benchmark driver for MVBA protocols
├── src/                    # Unified Go implementation of APID, Reti-MVBA, Reti-BFT, and baselines
├── scripts/                # Offline build script & automated smoke/E1/E2 evaluation + plotting runners
├── reference_results/      # Reference CSVs and PDF/PNG plots for E1 and E2
├── aws_bench/              # Optional multi-region AWS EC2 orchestration & plotting suite (6 regions)
└── vendor/                 # Vendored Go module dependencies for offline compilation
```
