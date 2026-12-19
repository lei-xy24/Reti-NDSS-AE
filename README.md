# Artifact Evaluation for *Asynchronous Pessimistic Information Dispersal and Its Applications in Asynchronous BFT* (NDSS 2027)

This repository contains the source code, offline vendored dependencies, automated evaluation & plotting scripts, and reference outputs for **Reti-MVBA** and **Reti-BFT** (permanently archived on Zenodo at <https://doi.org/10.5281/zenodo.25429430>), alongside unified Golang implementations of all baseline protocols evaluated in our paper:

- **MVBA Protocols (`E1`, 4 protocols)**:
  - `Reti-MVBA`: Our MVBA construction built from Asynchronous Pessimistic Information Dispersal (APID), Reliable Agreement (RA), unbiased ABA, and a high-threshold common coin (using Bulletin-PKI signatures exclusively for equivocation detection).
  - `FIN-MVBA`: Signature-free constant-round MVBA (`constmvba`, CCS '23).
  - `sMVBA`: Speeding-Dumbo MVBA with concatenated ECDSA quorum certificates (NDSS '22).
  - `Dumbo-MVBA`: Erasure-coded `APDB` dispersal + `sMVBA` with KOSK BLS12-381 multi-signatures (PODC '20 / TDSC '25).
- **Asynchronous BFT Protocols (`E2`, 6 protocols)**:
  - `Reti-BFT`: Our asynchronous multi-proposer BFT protocol built on APID with PKI signatures used exclusively for equivocation detection.
  - `JUMBO`: Parallel multi-chain BFT using KOSK BLS12-381 multi-signatures and `Dumbo-MVBA` (TDSC '25).
  - `Dumbo-NG`: Parallel multi-chain BFT using concatenated $(2f+1)$ ECDSA QCs and `sMVBA` (CCS '22).
  - `FIN`: Signature-free serial ACS BFT (`ECRBC + WRBC + FIN-MVBA`, CCS '23).
  - `sDumbo`: Serial ACS BFT using Provable Broadcast, `sMVBA`, and threshold encryption/decryption (NDSS '22).
  - `Dumbo`: Serial ACS BFT using `PRBC` and `CKPS01 MVBA` with Boldyreva threshold BLS signatures (CCS '20).

---

## 1. Hardware & Software Requirements

### Hardware Dependencies
Both Artifact Evaluation experiments (`E1` and `E2`, ~11 compute-minutes total) run on a **single machine** simulating all server replicas and deterministic transaction workloads (no multi-region AWS account or root `tc` privilege is required):
- **CPU**: 8 or more vCPUs / cores (16 vCPUs recommended)
- **Memory**: 16 GB RAM or more (32 GB RAM recommended)
- **Disk**: 40 GB free space (SSD recommended)

### Software Dependencies
Tested on **Ubuntu Server 24.04 LTS** (`linux/amd64`):
- **Go**: `go1.26.8 linux/amd64` or higher
- **Python**: `Python 3.10` or higher with `python3-matplotlib` (installed directly via `apt` for PDF/PNG plot generation)
- **Standard utilities**: `git`, `wget`, `zip`, `unzip`, `psmisc`

Install all dependencies on a clean Ubuntu Server 24.04 LTS machine with:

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

## 2. Installation & Offline Build

1. Clone the repository and enter the root directory:
   ```bash
   git clone https://github.com/lei-xy24/Reti-NDSS-AE.git
   cd Reti-NDSS-AE
   ```
2. Build all executables offline (all third-party Go modules are vendored under `vendor/`):
   ```bash
   ./scripts/build_offline.sh
   ```

After a successful build, three executables (`keygen`, `server`, `mvba_bench`) are generated in the root directory of the project (and under `./bin/`).

---

## 3. Reproducing the Major Claims (`E1` & `E2`)

Each experiment script exports summary `.csv` tables to `eval_results/`, renders publication-quality `.pdf` and `.png` plots to `eval_results/plots/` (which can be directly compared against `reference_results/plots/`), and prints a final `===== Result =====` summary line on the terminal.

### Experiment E1: Multi-Scale Latency of MVBA Protocols (~4 compute-minutes)

Evaluates `Reti-MVBA`, `FIN-MVBA`, `sMVBA`, and `Dumbo-MVBA` across four network sizes $n = 7\ (f = 2)$, $n = 13\ (f = 4)$, $n = 19\ (f = 6)$, and $n = 25\ (f = 8)$ with $n$-identifier inputs (3 independent runs $\times$ 15 measured epochs after 3 warmup epochs per run):

```bash
./scripts/run_experiment_1.sh 120 3 2,4,6,8 15
```

- **Optional arguments**: `[timeout_sec=120] [repeats=3] [f_scales=2,4,6,8] [epochs_per_repeat=15]`
- **Generated files**: `eval_results/E1_mvba_latency.csv`, `eval_results/plots/E1_mvba_latency.{pdf,png}`
- **Reference terminal output** (AWS EC2 `c5.4xlarge`, 16 vCPUs, 32 GB RAM):
  ```text
  Protocol       | f=2 (n=7)          | f=4 (n=13)         | f=6 (n=19)         | f=8 (n=25)
  --------------------------------------------------------------------------------------------------
  Reti-MVBA      |  35.58 +/-  0.27   |  84.84 +/-  0.49   | 216.13 +/-  9.35   | 247.62 +/-  6.36
  FIN-MVBA       |  31.38 +/-  1.18   | 107.47 +/-  7.53   | 277.28 +/-  6.84   | 496.01 +/-  2.87
  sMVBA          |  26.10 +/-  0.35   |  87.50 +/-  0.16   | 204.60 +/-  3.66   | 396.56 +/-  1.55
  Dumbo-MVBA     |  57.73 +/-  0.23   | 167.82 +/-  1.46   | 346.59 +/-  0.13   | 622.18 +/-  0.36

  ===== Result =====
  [E1] n=7(f=2): [Reti-MVBA=35.58ms, FIN-MVBA=31.38ms, sMVBA=26.10ms, Dumbo-MVBA=57.73ms] || n=13(f=4): [Reti-MVBA=84.84ms, FIN-MVBA=107.47ms, sMVBA=87.50ms, Dumbo-MVBA=167.82ms] || n=19(f=6): [Reti-MVBA=216.13ms, FIN-MVBA=277.28ms, sMVBA=204.60ms, Dumbo-MVBA=346.59ms] || n=25(f=8): [Reti-MVBA=247.62ms, FIN-MVBA=496.01ms, sMVBA=396.56ms, Dumbo-MVBA=622.18ms]
  ```

---

### Experiment E2: BFT Latency vs. Throughput across Batch Sizes (~7 compute-minutes)

Evaluates all 6 BFT protocols (`Reti-BFT`, `JUMBO`, `Dumbo-NG`, `sDumbo`, `FIN`, `Dumbo`) at $n = 16\ (f = 5)$ across four batch sizes $b \in \{100, 1000, 5000, 10000\}$ (each run averages steady-state epochs across all 16 replicas; 24 runs total):

```bash
./scripts/run_experiment_2.sh 240 1 5 100,1000,5000,10000
```

- **Optional arguments**: `[timeout_sec=240] [repeats=1] [f=5] [batch_sizes=100,1000,5000,10000]`
- **Generated files**: `eval_results/E2_latency_throughput.csv`, `eval_results/plots/E2_latency_throughput.{pdf,png}`
- **Reference terminal output** (AWS EC2 `c5.4xlarge`, 16 vCPUs, 32 GB RAM):
  ```text
  Protocol     | Batch b | Throughput (ktx/s) |    Latency (s)
  ------------------------------------------------------------
  Reti-BFT     |     100 |               6.62 |          0.318
  Reti-BFT     |    1000 |              50.43 |          0.640
  Reti-BFT     |    5000 |             107.88 |          2.558
  Reti-BFT     |   10000 |             128.88 |          3.540
  JUMBO        |     100 |               8.63 |          0.972
  JUMBO        |    1000 |              60.90 |          1.375
  JUMBO        |    5000 |             139.20 |          3.061
  JUMBO        |   10000 |             155.66 |          3.995
  Dumbo-NG     |     100 |               4.99 |          1.681
  Dumbo-NG     |    1000 |              40.91 |          2.115
  Dumbo-NG     |    5000 |             114.17 |          3.900
  Dumbo-NG     |   10000 |             120.45 |          5.124
  sDumbo       |     100 |               1.56 |          0.711
  sDumbo       |    1000 |              12.88 |          0.854
  sDumbo       |    5000 |              46.79 |          1.188
  sDumbo       |   10000 |              59.10 |          1.861
  FIN          |     100 |               2.79 |          0.406
  FIN          |    1000 |              12.65 |          0.878
  FIN          |    5000 |              20.76 |          2.684
  FIN          |   10000 |              22.90 |          4.912
  Dumbo        |     100 |               0.29 |          3.984
  Dumbo        |    1000 |               2.39 |          4.814
  Dumbo        |    5000 |               8.06 |          6.823
  Dumbo        |   10000 |              12.07 |          9.113

  ===== Result =====
  [E2] (n=16, f=5, batches=[100, 1000, 5000, 10000]) Reti-BFT: low_lat=0.32s (b=100) -> tput=128.88 ktx/s, lat=3.54s (b=10000) | JUMBO: low_lat=0.97s (b=100) -> tput=155.66 ktx/s, lat=4.00s (b=10000) | Dumbo-NG: low_lat=1.68s (b=100) -> tput=120.45 ktx/s, lat=5.12s (b=10000) | sDumbo: low_lat=0.71s (b=100) -> tput=59.10 ktx/s, lat=1.86s (b=10000) | FIN: low_lat=0.41s (b=100) -> tput=22.90 ktx/s, lat=4.91s (b=10000) | Dumbo: low_lat=3.98s (b=100) -> tput=12.07 ktx/s, lat=9.11s (b=10000)
  ```

---

## 4. Repository Structure

```text
.
├── cmd/
│   ├── keygen/             # Cryptographic key generator (threshold PRF, HMAC, ECDSA, BLS12-381)
│   ├── server/             # BFT replica daemon & zero-overhead deterministic benchmark feeder
│   └── mvba_bench/         # Standalone multi-process gRPC benchmark driver for MVBA protocols
├── src/                    # Unified Go implementation of APID, Reti-MVBA, Reti-BFT, and baselines
├── scripts/                # Offline build script & automated E1-E2 evaluation + plotting runners
├── reference_results/      # Reference CSVs and PDF/PNG plots for E1 and E2
├── aws_bench/              # Optional multi-region AWS EC2 orchestration & plotting suite (6 regions)
└── vendor/                 # Vendored Go module dependencies for offline compilation
```
