#!/usr/bin/env python3
"""
Unified Single-Machine Artifact Evaluation Runner and Plotter
for Reti-MVBA (E1) and Reti-BFT (E2) (NDSS 2027).

Features:
- E1: Evaluates Reti-MVBA, FIN-MVBA, sMVBA, and Dumbo-MVBA across multiple network scales.
- E2: Evaluates Reti-BFT, JUMBO, Dumbo-NG, sDumbo, FIN, and Dumbo across batch sizes
  b in {100, 1000, 5000, 10000} at n = 16 (f = 5), plotting Latency vs. Throughput curves
  under unified non-residence protocol stage latency (Transmission + Consensus Ordering).
- Runs fresh measurements by default (optional --resume validates binary SHA-256 and exact run parameters).
- Keeps Git-tracked files untouched (writes transient runtime config under var/run_conf.json)
  and scopes process cleanup strictly to executables inside this repository.
- Dynamically scales per-replica GOMEMLIMIT based on host RAM (with GOGC=50).
- Automatically generates publication-quality PDF & PNG figures under eval_results/plots/.
"""
import argparse
import csv
import hashlib
import json
import os
import shutil
import signal
import statistics
import subprocess
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT_DIR / "eval_results"
RAW_LOGS_DIR = RESULTS_DIR / "raw_logs"
PLOTS_DIR = RESULTS_DIR / "plots"

BFT_ORDER = ["retibft", "jumbo", "dumbong", "sdumbo", "fin", "dumbo"]

BFT_PROTOCOLS = {
    "retibft": {"id": 28, "label": "Reti-BFT", "color": "#2CA02C", "marker": "D", "ls": "-"},
    "jumbo":   {"id": 22, "label": "JUMBO",    "color": "#1F77B4", "marker": "s", "ls": "--"},
    "dumbong": {"id": 21, "label": "Dumbo-NG", "color": "#9467BD", "marker": "P", "ls": "-."},
    "sdumbo":  {"id": 20, "label": "sDumbo",   "color": "#17BECF", "marker": "v", "ls": ":"},
    "fin":     {"id": 17, "label": "FIN",      "color": "#BCBD22", "marker": ">", "ls": ":"},
    "dumbo":   {"id": 19, "label": "Dumbo",    "color": "#E377C2", "marker": "<", "ls": ":"},
}

MVBA_PROTOCOLS = [
    ("reti-mvba",  "Reti-MVBA",  "#2CA02C", "D"),
    ("fin-mvba",   "FIN-MVBA",   "#BCBD22", ">"),
    ("smvba",      "sMVBA",      "#17BECF", "v"),
    ("dumbo-mvba", "Dumbo-MVBA", "#1F77B4", "s"),
]


def try_import_matplotlib():
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        return plt
    except ImportError:
        print("[Plot Warning] python3-matplotlib not installed; skipping PDF/PNG plot generation (CSV tables saved).")
        return None


def mean_std(vals: list[float]) -> tuple[float, float]:
    if not vals:
        return (0.0, 0.0)
    if len(vals) == 1:
        return (vals[0], 0.0)
    return (statistics.mean(vals), statistics.stdev(vals))


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def ensure_binaries() -> tuple[Path, Path, Path]:
    keygen = ROOT_DIR / "bin" / "keygen"
    server = ROOT_DIR / "bin" / "server"
    mvba = ROOT_DIR / "bin" / "mvba_bench"
    if not (keygen.exists() and server.exists() and mvba.exists()):
        subprocess.run(["bash", str(ROOT_DIR / "scripts" / "build_offline.sh")], check=True)
    return keygen, server, mvba


def kill_repo_processes() -> None:
    """Terminates only server/mvba_bench processes launched from this repository."""
    targets = (
        str(ROOT_DIR / "bin" / "server"),
        str(ROOT_DIR / "bin" / "mvba_bench"),
        str(ROOT_DIR / "server"),
        str(ROOT_DIR / "mvba_bench"),
    )
    my_pid = os.getpid()
    killed = False
    try:
        res = subprocess.run(
            ["ps", "-axo", "pid=,command="],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        for line in res.stdout.splitlines():
            s = line.strip()
            if not s:
                continue
            parts = s.split(None, 1)
            if len(parts) < 2:
                continue
            try:
                pid = int(parts[0])
            except ValueError:
                continue
            if pid == my_pid:
                continue
            cmd = parts[1]
            if any(t in cmd for t in targets):
                try:
                    os.kill(pid, signal.SIGKILL)
                    killed = True
                except OSError:
                    pass
    except Exception:
        pass
    if killed:
        time.sleep(0.25)


def ensure_keys(keygen_bin: Path, n: int, f: int) -> None:
    marker = ROOT_DIR / "etc" / ".keygen_scale"
    tag = f"{n}:{f}"
    if marker.exists() and marker.read_text(encoding="utf-8").strip() == tag:
        if (ROOT_DIR / "etc" / "ecdsa_key" / f"{n-1}" / "ecdsa.json").exists():
            return
    for d in (ROOT_DIR / "etc").glob("*_key"):
        if d.is_dir():
            shutil.rmtree(d, ignore_errors=True)
    print(f"[Setup] Generating cryptographic keys for n={n}, f={f}...", flush=True)
    subprocess.run([str(keygen_bin), "-home", str(ROOT_DIR), str(n), str(f)], check=True)
    marker.write_text(tag, encoding="utf-8")


def write_config(n: int, consensus_id: int, batch_size: int, base_port: int = 12000) -> Path:
    replicas = [
        {"id": str(i), "host": "127.0.0.1", "port": str(base_port + i)}
        for i in range(n)
    ]
    cfg = {
        "maxBatchSize": batch_size,
        "maxTxSize": 250,
        "sleepTimer": 30,
        "clientTimer": 10000,
        "broadcastTimer": 20000,
        "verbose": False,
        "cryptoOpt": 0,
        "logOpt": 0,
        "maliciousNode": False,
        "maliciousMode": 0,
        "maliciousNID": "",
        "splitPorts": False,
        "consensus": consensus_id,
        "ngPipelineDepth": 2,
        "fairnessBeta": 0.0,
        "replicas": replicas,
    }
    var_dir = ROOT_DIR / "var"
    var_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = var_dir / "run_conf.json"
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return cfg_path


def bft_epoch_plan(slug: str, f_val: int, batch_size: int = 1000) -> tuple[int, int]:
    """Returns (target_epochs, warmup_epochs) balanced for steady-state accuracy and sweep speed."""
    n = 3 * f_val + 1
    if slug == "retibft":
        warmup = max(3, (n + 3) // 4 + 2)
        if batch_size >= 10000:
            return (warmup + 8, warmup)
        return (warmup + 10, warmup)
    if slug in ("jumbo", "dumbong"):
        if batch_size >= 10000:
            return (7, 2)
        return (9, 2)
    if slug == "dumbo":
        if f_val >= 5 and batch_size >= 5000:
            return (6, 1)
        if f_val >= 5:
            return (7, 2)
    if batch_size >= 10000:
        return (7, 2)
    return (9, 2)


def clear_var_logs() -> Path:
    var_log = ROOT_DIR / "var" / "log"
    if var_log.exists():
        shutil.rmtree(var_log, ignore_errors=True)
    var_log.mkdir(parents=True, exist_ok=True)
    return var_log


def archive_logs(dest_dir: Path, metrics: dict) -> None:
    var_log = ROOT_DIR / "var" / "log"
    if dest_dir.exists():
        shutil.rmtree(dest_dir, ignore_errors=True)
    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    if var_log.exists():
        shutil.copytree(var_log, dest_dir)
    else:
        dest_dir.mkdir(parents=True, exist_ok=True)
    (dest_dir / "_METRICS.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")


def parse_bft_logs(log_root: Path, warmup: int, target_epochs: int) -> dict | None:
    node_tputs = []
    node_lats_ms = []
    timeout_nodes = 0
    incomplete_nodes = 0

    for err_path in sorted(log_root.glob("proc_*.err")):
        txt = err_path.read_text(encoding="utf-8", errors="replace")
        if "[BenchTimeout]" in txt:
            timeout_nodes += 1

    for eva_path in sorted(log_root.glob("*/*_Eva.log")):
        nid = eva_path.parent.name
        err_file = log_root / f"proc_{nid}.err"
        if err_file.exists() and "[BenchTimeout]" in err_file.read_text(encoding="utf-8", errors="replace"):
            continue

        rows = []
        for ln in eva_path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = ln.split()
            if len(parts) >= 9:
                try:
                    avg_batch = int(parts[3])
                    tput = int(parts[4])
                    lat_ms = int(parts[6])
                    slots = int(parts[8])
                    rows.append((avg_batch, tput, lat_ms, slots))
                except ValueError:
                    continue

        if len(rows) < target_epochs or target_epochs <= warmup:
            incomplete_nodes += 1
            continue

        # Evaluate strictly over the pre-grace steady-state window [warmup + 1 .. target_epochs]
        # while all n replicas are active, eliminating sensitivity to grace-period extra commits.
        win = rows[warmup:target_epochs]

        sum_txs, sum_dur_s = 0.0, 0.0
        lats = []
        for avg_batch, tput, lat_ms, slots in win:
            txs = float(avg_batch * max(slots, 1))
            dur_s = (txs / float(tput)) if tput > 0 else max(lat_ms / 1000.0, 0.001)
            sum_txs += txs
            sum_dur_s += dur_s
            lats.append(float(lat_ms))
        if sum_dur_s > 0 and lats:
            node_tputs.append((sum_txs / sum_dur_s) / 1000.0)
            node_lats_ms.append(statistics.mean(lats))

    if not node_tputs:
        return None

    return {
        "throughput_ktx_s": round(statistics.median(node_tputs), 3),
        "latency_ms": round(statistics.median(node_lats_ms), 2),
        "reporting_nodes": len(node_tputs),
        "incomplete_nodes": incomplete_nodes,
        "timeout_nodes": timeout_nodes,
    }


def wait_for_cluster_exit(
    procs: list[subprocess.Popen],
    quorum_size: int,
    timeout_sec: int,
    drain_after_quorum_sec: float = 6.5,
) -> tuple[bool, int, int]:
    """Waits for all n replicas to exit cleanly (or drains up to drain_after_quorum_sec after quorum)."""
    deadline = time.time() + timeout_sec + 10
    quorum_reached_at: float | None = None

    while time.time() < deadline:
        alive = 0
        ok_exited = 0
        bad_exited = 0
        for p in procs:
            rc = p.poll()
            if rc is None:
                alive += 1
            elif rc == 0:
                ok_exited += 1
            else:
                bad_exited += 1
        if alive == 0:
            return (ok_exited >= quorum_size and bad_exited == 0, ok_exited, bad_exited)
        if ok_exited >= quorum_size:
            if quorum_reached_at is None:
                quorum_reached_at = time.time()
            elif time.time() - quorum_reached_at >= drain_after_quorum_sec:
                return (bad_exited == 0, ok_exited, bad_exited)
        time.sleep(0.15)

    ok_exited = sum(1 for p in procs if p.poll() == 0)
    bad_exited = sum(1 for p in procs if p.poll() not in (None, 0))
    return (ok_exited >= quorum_size and bad_exited == 0, ok_exited, bad_exited)


def detect_host_ram_mib() -> int:
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                kb = int(line.split()[1])
                return max(4096, kb // 1024)
    except Exception:
        pass
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        page_size = os.sysconf("SC_PAGE_SIZE")
        if pages > 0 and page_size > 0:
            return max(4096, int((pages * page_size) // (1024 * 1024)))
    except Exception:
        pass
    return 16384


def replica_env(n: int) -> dict[str, str]:
    """Bounds per-replica Go heap proportionally to host RAM so n concurrent replicas run cleanly."""
    env = os.environ.copy()
    usable_mib = int(detect_host_ram_mib() * 0.75)
    per_proc_mib = max(450, min(2400, int(usable_mib / max(n, 1))))
    env["GOMEMLIMIT"] = f"{per_proc_mib}MiB"
    env["GOGC"] = "50"
    return env


def run_bft_point_once(
    keygen_bin: Path,
    server_bin: Path,
    slug: str,
    f_val: int,
    batch_size: int,
    rep_idx: int,
    repeats: int,
    timeout_sec: int,
    resume: bool = False,
    max_attempts: int = 3,
    base_port: int = 12200,
) -> dict:
    cache_dir = RAW_LOGS_DIR / f"f{f_val}_b{batch_size}_{slug}_r{rep_idx}"
    cache_file = cache_dir / "_METRICS.json"
    meta = BFT_PROTOCOLS[slug]
    n = 3 * f_val + 1
    quorum_size = 2 * f_val + 1
    target_epochs, warmup_epochs = bft_epoch_plan(slug, f_val, batch_size)
    bin_sig = file_sha256(server_bin)
    cache_sig = f"bft:{bin_sig}:id{meta['id']}:n{n}:f{f_val}:b{batch_size}:t{target_epochs}:w{warmup_epochs}"

    if resume and cache_file.exists():
        try:
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            if (
                cached.get("cache_sig") == cache_sig
                and cached.get("throughput_ktx_s", 0) > 0
                and cached.get("timeout_nodes", 0) == 0
                and cached.get("reporting_nodes", 0) >= quorum_size
            ):
                print(
                    f"  [Resumed] {meta['label']} (n={n}, f={f_val}, b={batch_size}, run={rep_idx}/{repeats}): "
                    f"tput={cached['throughput_ktx_s']:.2f} ktx/s, lat={cached['latency_ms']:.1f} ms "
                    f"({cached['reporting_nodes']}/{n} replicas)",
                    flush=True,
                )
                return cached
        except Exception:
            pass

    ensure_keys(keygen_bin, n, f_val)
    child_env = replica_env(n)

    for attempt in range(1, max_attempts + 1):
        kill_repo_processes()
        clear_var_logs()
        port_offset = base_port + ((rep_idx * 3 + attempt) % 20) * 100
        cfg_path = write_config(n, meta["id"], batch_size, base_port=port_offset)

        startup_lead_ms = max(1100, n * 65)
        start_unix_ms = int(time.time() * 1000) + startup_lead_ms

        print(
            f"  [Run {rep_idx}/{repeats}] {meta['label']} (n={n}, f={f_val}, b={batch_size}, "
            f"epochs={target_epochs}, warmup={warmup_epochs}, attempt={attempt}/{max_attempts})...",
            flush=True,
        )
        procs: list[subprocess.Popen] = []
        stderr_files = []
        try:
            for i in range(n):
                err_f = open(ROOT_DIR / "var" / "log" / f"proc_{i}.err", "w", encoding="utf-8")
                stderr_files.append(err_f)
                p = subprocess.Popen(
                    [
                        str(server_bin),
                        "-home", str(ROOT_DIR),
                        "-config", str(cfg_path),
                        "-bench-target-epochs", str(target_epochs),
                        "-bench-start-unix-ms", str(start_unix_ms),
                        "-bench-grace-ms", "3200",
                        "-bench-max-sec", str(timeout_sec),
                        str(i),
                    ],
                    stdout=err_f,
                    stderr=subprocess.STDOUT,
                    env=child_env,
                )
                procs.append(p)

            cluster_ok, _, bad_exited = wait_for_cluster_exit(procs, quorum_size, timeout_sec)

            for p in procs:
                if p.poll() is None:
                    p.terminate()
            time.sleep(0.2)
            for p in procs:
                if p.poll() is None:
                    p.kill()
            for f_obj in stderr_files:
                f_obj.close()

            parsed = parse_bft_logs(ROOT_DIR / "var" / "log", warmup_epochs, target_epochs)
            if (
                cluster_ok
                and bad_exited == 0
                and parsed
                and parsed["timeout_nodes"] == 0
                and parsed["reporting_nodes"] >= quorum_size
            ):
                parsed["cache_sig"] = cache_sig
                parsed["target_epochs"] = target_epochs
                parsed["warmup_epochs"] = warmup_epochs
                parsed["attempts_used"] = attempt
                archive_logs(cache_dir, parsed)
                print(
                    f"    -> tput={parsed['throughput_ktx_s']:.2f} ktx/s, lat={parsed['latency_ms']:.1f} ms "
                    f"({parsed['reporting_nodes']}/{n} complete replicas)",
                    flush=True,
                )
                return parsed

            rep_cnt = parsed["reporting_nodes"] if parsed else 0
            to_cnt = parsed["timeout_nodes"] if parsed else 0
            print(
                f"    [Warn] Attempt {attempt} incomplete (complete={rep_cnt}/{n}, timeouts={to_cnt}, bad_exit={bad_exited}); retrying...",
                flush=True,
            )
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()
            for f_obj in stderr_files:
                if not f_obj.closed:
                    f_obj.close()
            kill_repo_processes()

    raise RuntimeError(f"{meta['label']} (f={f_val}, b={batch_size}, run={rep_idx}) failed after {max_attempts} attempts")


def sweep_bft(
    keygen_bin: Path,
    server_bin: Path,
    scales: list[int],
    batches: list[int],
    repeats: int,
    timeout_sec: int,
    resume: bool = False,
    protocols: list[str] | None = None,
) -> list[dict]:
    protos = protocols or BFT_ORDER
    rows = []
    for f_val in scales:
        n = 3 * f_val + 1
        print(f"\n=== Sweeping Scale f={f_val} (n={n}), Batches={batches}, Repeats={repeats} ===", flush=True)
        ensure_keys(keygen_bin, n, f_val)
        for b_val in batches:
            for slug in protos:
                run_tputs = []
                run_lats_s = []
                rep_nodes_min = n

                for r_idx in range(1, repeats + 1):
                    m = run_bft_point_once(
                        keygen_bin, server_bin, slug, f_val, b_val,
                        rep_idx=r_idx, repeats=repeats, timeout_sec=timeout_sec, resume=resume,
                    )
                    run_tputs.append(float(m["throughput_ktx_s"]))
                    run_lats_s.append(float(m["latency_ms"]) / 1000.0)
                    rep_nodes_min = min(rep_nodes_min, int(m["reporting_nodes"]))

                tput_mean, tput_std = mean_std(run_tputs)
                lat_mean, lat_std = mean_std(run_lats_s)

                rows.append({
                    "f": f_val,
                    "n": n,
                    "slug": slug,
                    "protocol": BFT_PROTOCOLS[slug]["label"],
                    "batch_size": b_val,
                    "repeats": repeats,
                    "throughput_ktx_s": round(tput_mean, 3),
                    "throughput_std_ktx_s": round(tput_std, 3),
                    "latency_s": round(lat_mean, 3),
                    "latency_std_s": round(lat_std, 3),
                    "min_reporting_nodes": rep_nodes_min,
                })
    return rows


def run_mvba_once(
    keygen_bin: Path,
    mvba_bin: Path,
    proto: str,
    label: str,
    f_val: int,
    rep_idx: int,
    repeats: int,
    epochs: int,
    warmup: int,
    timeout_sec: int,
    resume: bool = False,
    max_attempts: int = 3,
    base_port: int = 14200,
) -> tuple[float, int]:
    n = 3 * f_val + 1
    quorum_size = 2 * f_val + 1
    bin_sig = file_sha256(mvba_bin)
    cache_sig = f"mvba:{bin_sig}:{proto}:n{n}:f{f_val}:e{epochs}:w{warmup}"
    cache_dir = RAW_LOGS_DIR / f"mvba_f{f_val}_{proto}_r{rep_idx}"
    cache_file = cache_dir / "_METRICS.json"

    if resume and cache_file.exists():
        try:
            obj = json.loads(cache_file.read_text(encoding="utf-8"))
            if obj.get("cache_sig") == cache_sig and int(obj.get("reporting_nodes", 0)) >= quorum_size:
                lat = float(obj["avg_latency_ms"])
                rep_n = int(obj["reporting_nodes"])
                print(
                    f"  [Resumed] {label} (n={n}, f={f_val}, run={rep_idx}/{repeats}): "
                    f"{lat:.2f} ms ({rep_n}/{n} replicas)",
                    flush=True,
                )
                return (lat, rep_n)
        except Exception:
            pass

    ensure_keys(keygen_bin, n, f_val)
    child_env = replica_env(n)

    for attempt in range(1, max_attempts + 1):
        kill_repo_processes()
        clear_var_logs()
        port_offset = base_port + ((rep_idx * 3 + attempt) % 20) * 100
        cfg_path = write_config(n, 17, 100, base_port=port_offset)
        startup_lead_ms = max(1100, n * 65)
        start_unix_ms = int(time.time() * 1000) + startup_lead_ms

        print(
            f"  [Run {rep_idx}/{repeats}] {label} (n={n}, f={f_val}, epochs={epochs}, warmup={warmup}, attempt={attempt}/{max_attempts})...",
            flush=True,
        )
        procs: list[subprocess.Popen] = []
        stderr_files = []
        try:
            for i in range(n):
                err_f = open(ROOT_DIR / "var" / "log" / f"mvba_proc_{i}.err", "w", encoding="utf-8")
                stderr_files.append(err_f)
                p = subprocess.Popen(
                    [
                        str(mvba_bin),
                        "-home", str(ROOT_DIR),
                        "-config", str(cfg_path),
                        "-proto", proto,
                        "-warmup", str(warmup),
                        "-epochs", str(epochs),
                        "-start-unix-ms", str(start_unix_ms),
                        "-grace-ms", "3500",
                        "-max-sec", str(timeout_sec),
                        str(i),
                    ],
                    stdout=err_f,
                    stderr=subprocess.STDOUT,
                    env=child_env,
                )
                procs.append(p)

            cluster_ok, _, bad_exited = wait_for_cluster_exit(procs, quorum_size, timeout_sec)
            for p in procs:
                if p.poll() is None:
                    p.terminate()
            time.sleep(0.2)
            for p in procs:
                if p.poll() is None:
                    p.kill()
            for f_obj in stderr_files:
                f_obj.close()

            node_avgs = []
            for jf in sorted((ROOT_DIR / "var" / "log").glob(f"*/mvba_{proto}.json")):
                try:
                    obj = json.loads(jf.read_text(encoding="utf-8"))
                    if (
                        int(obj.get("measure_epochs", -1)) == epochs
                        and int(obj.get("warmup_epochs", -1)) == warmup
                        and len(obj.get("latencies_ms", [])) == epochs
                    ):
                        node_avgs.append(float(obj["avg_latency_ms"]))
                except Exception:
                    continue

            if cluster_ok and bad_exited == 0 and len(node_avgs) >= quorum_size:
                avg_ms = round(statistics.mean(node_avgs), 2)
                archive_logs(
                    cache_dir,
                    {
                        "avg_latency_ms": avg_ms,
                        "reporting_nodes": len(node_avgs),
                        "measure_epochs": epochs,
                        "warmup_epochs": warmup,
                        "attempts_used": attempt,
                        "cache_sig": cache_sig,
                    },
                )
                print(f"    -> latency={avg_ms:.2f} ms ({len(node_avgs)}/{n} replicas)", flush=True)
                return (avg_ms, len(node_avgs))

            print(
                f"    [Warn] Attempt {attempt} incomplete ({len(node_avgs)}/{n} nodes, bad_exit={bad_exited}); retrying...",
                flush=True,
            )
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()
            for f_obj in stderr_files:
                if not f_obj.closed:
                    f_obj.close()
            kill_repo_processes()

    raise RuntimeError(f"[E1] {label} (f={f_val}, run={rep_idx}) failed after {max_attempts} attempts")


# ==============================================================================
# Plotting Utilities (Publication-Quality PDF & PNG)
# ==============================================================================

def plot_e1_mvba(scales: list[int], stats_by_f: dict[int, dict[str, tuple[float, float]]]) -> list[Path]:
    plt = try_import_matplotlib()
    if plt is None:
        return []
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)

    fig, ax = plt.subplots(figsize=(7.5, 4.6))
    num_p = len(MVBA_PROTOCOLS)
    width = 0.8 / num_p
    xs = list(range(len(scales)))

    for idx, (_, label, color, _) in enumerate(MVBA_PROTOCOLS):
        offsets = [x - 0.4 + (idx + 0.5) * width for x in xs]
        means = [stats_by_f[f_val][label][0] for f_val in scales]
        stds = [stats_by_f[f_val][label][1] for f_val in scales]
        has_err = any(s > 0 for s in stds)
        bars = ax.bar(
            offsets, means, width=width * 0.92,
            yerr=stds if has_err else None, capsize=3 if has_err else 0,
            label=label, color=color, edgecolor="#222222", linewidth=0.7, alpha=0.9,
        )
        for bar, val in zip(bars, means):
            ax.text(
                bar.get_x() + bar.get_width() / 2.0, bar.get_height() + max(means) * 0.015,
                f"{val:.0f}", ha="center", va="bottom", fontsize=7.5, fontweight="bold",
            )

    ax.set_xticks(xs)
    ax.set_xticklabels([f"f = {f}\n(n = {3*f+1})" for f in scales], fontsize=10, fontweight="bold")
    ax.set_ylabel("Consensus Latency (ms)", fontsize=10.5, fontweight="bold")
    ax.set_title("E1: Latency of MVBA Protocols as Network Size Scales", fontsize=11.5, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(frameon=True, fontsize=9)
    fig.tight_layout()

    saved = []
    for ext in ("pdf", "png"):
        p = PLOTS_DIR / f"E1_mvba_latency.{ext}"
        fig.savefig(p, dpi=220)
        saved.append(p)
    plt.close(fig)
    return saved


def plot_e2_latency_throughput(rows: list[dict], f_val: int, repeats: int) -> list[Path]:
    plt = try_import_matplotlib()
    if plt is None:
        return []
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)

    n = 3 * f_val + 1
    fig, ax = plt.subplots(figsize=(6.8, 4.7))
    sub_rows = [r for r in rows if r["f"] == f_val]

    for slug in BFT_ORDER:
        p_rows = sorted([r for r in sub_rows if r["slug"] == slug], key=lambda x: x["batch_size"])
        if not p_rows:
            continue
        meta = BFT_PROTOCOLS[slug]
        xs = [r["throughput_ktx_s"] for r in p_rows]
        ys = [r["latency_s"] for r in p_rows]
        yerrs = [r["latency_std_s"] for r in p_rows]
        has_err = any(e > 0 for e in yerrs)
        is_reti = slug == "retibft"
        ax.errorbar(
            xs, ys, yerr=yerrs if has_err else None, label=meta["label"],
            color=meta["color"], marker=meta["marker"], linestyle=meta["ls"],
            linewidth=2.6 if is_reti else 1.9,
            markersize=7.5 if is_reti else 6.2,
            capsize=2.5 if has_err else 0.0,
            alpha=0.96 if is_reti else 0.88,
            zorder=6 if is_reti else 3,
        )
        end_r = p_rows[-1]
        ax.annotate(
            f"b={end_r['batch_size']}",
            (end_r["throughput_ktx_s"], end_r["latency_s"]),
            textcoords="offset points", xytext=(4, 3),
            fontsize=8 if is_reti else 7.5,
            fontweight="bold" if is_reti else "normal",
            color=meta["color"],
        )

    rep_note = f", {repeats} runs/point" if repeats > 1 else ""
    ax.set_title(f"E2: Stage Latency vs. Throughput (n = {n}, f = {f_val}{rep_note})", fontsize=11.5, fontweight="bold")
    ax.set_xlabel("Throughput (ktx/sec)", fontsize=10.5, fontweight="bold")
    ax.set_ylabel("Stage Latency (sec)", fontsize=10.5, fontweight="bold")
    ax.margins(x=0.14, y=0.10)
    ax.set_xlim(left=0)
    ax.set_ylim(bottom=0)
    ax.grid(True, linestyle="--", alpha=0.35)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.15), ncol=6, fontsize=8.8, frameon=True)
    fig.tight_layout()

    saved = []
    for ext in ("pdf", "png"):
        p = PLOTS_DIR / f"E2_latency_throughput.{ext}"
        fig.savefig(p, dpi=220, bbox_inches="tight")
        saved.append(p)
    plt.close(fig)
    return saved


# ==============================================================================
# Subcommands Smoke, E1 & E2
# ==============================================================================

def write_lt_csv(csv_path: Path, rows: list[dict]) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "f", "n", "protocol", "batch_size", "repeats",
                "throughput_ktx_s", "throughput_std_ktx_s",
                "latency_s", "latency_std_s", "min_reporting_nodes",
            ],
            extrasaction="ignore",
        )
        writer.writeheader()
        writer.writerows(rows)


def cmd_smoke(args: argparse.Namespace) -> None:
    keygen_bin, server_bin, mvba_bin = ensure_binaries()
    print("=== [Smoke Test] Kick-the-Tires Verification (n=4, f=1) ===", flush=True)
    lat_ms, rep_mvba = run_mvba_once(
        keygen_bin, mvba_bin, "reti-mvba", "Reti-MVBA", f_val=1,
        rep_idx=1, repeats=1, epochs=4, warmup=1, timeout_sec=args.timeout, resume=False,
    )
    bft_m = run_bft_point_once(
        keygen_bin, server_bin, "retibft", f_val=1, batch_size=100,
        rep_idx=1, repeats=1, timeout_sec=args.timeout, resume=False,
    )
    print(
        f"\n===== Smoke Test PASSED =====\n"
        f"[Smoke] Reti-MVBA (n=4): {lat_ms:.2f} ms ({rep_mvba}/4 replicas) | "
        f"Reti-BFT (n=4, b=100): {bft_m['throughput_ktx_s']:.2f} ktx/s, {bft_m['latency_ms']:.1f} ms "
        f"({bft_m['reporting_nodes']}/4 replicas)",
        flush=True,
    )


def cmd_e1(args: argparse.Namespace) -> None:
    keygen_bin, _, mvba_bin = ensure_binaries()
    scales = [int(x) for x in args.scales.split(",") if x.strip()]
    use_resume = bool(args.resume and not args.fresh)
    stats_by_f: dict[int, dict[str, tuple[float, float]]] = {}
    csv_rows = []

    for f_val in scales:
        n = 3 * f_val + 1
        print(f"\n=== [E1] MVBA Scale f={f_val} (n={n}), Repeats={args.repeats}, Epochs/Run={args.runs} ===", flush=True)
        ensure_keys(keygen_bin, n, f_val)
        stats_by_f[f_val] = {}
        for proto_slug, label, _, _ in MVBA_PROTOCOLS:
            samples = []
            min_rep = n
            for r in range(1, args.repeats + 1):
                lat_ms, rep_n = run_mvba_once(
                    keygen_bin, mvba_bin, proto_slug, label, f_val,
                    rep_idx=r, repeats=args.repeats,
                    epochs=args.runs, warmup=args.warmup,
                    timeout_sec=args.timeout, resume=use_resume,
                )
                samples.append(lat_ms)
                min_rep = min(min_rep, rep_n)
            m, sd = mean_std(samples)
            stats_by_f[f_val][label] = (round(m, 2), round(sd, 2))
            csv_rows.append({
                "f": f_val, "n": n, "protocol": label, "repeats": args.repeats,
                "epochs_per_repeat": args.runs,
                "latency_ms": round(m, 2), "latency_std_ms": round(sd, 2),
                "min_reporting_nodes": min_rep,
            })

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    csv_path = RESULTS_DIR / "E1_mvba_latency.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f,
            fieldnames=[
                "f", "n", "protocol", "repeats", "epochs_per_repeat",
                "latency_ms", "latency_std_ms", "min_reporting_nodes",
            ],
        )
        w.writeheader()
        w.writerows(csv_rows)

    plots = plot_e1_mvba(scales, stats_by_f)

    print("\n--- [E1] MVBA Latency Table (mean +/- std in ms) ---")
    hdr = f"{'Protocol':<14} | " + " | ".join(f"f={f} (n={3*f+1})".ljust(18) for f in scales)
    print(hdr)
    print("-" * len(hdr))
    for _, label, _, _ in MVBA_PROTOCOLS:
        cells = [f"{stats_by_f[f][label][0]:6.2f} +/- {stats_by_f[f][label][1]:5.2f}".ljust(18) for f in scales]
        print(f"{label:<14} | " + " | ".join(cells))
    print(f"Saved CSV: {csv_path}")
    if plots:
        print("Saved Plots: " + ", ".join(str(p) for p in plots))

    print("\n===== Result =====")
    segs = []
    for f_val in scales:
        n = 3 * f_val + 1
        p_str = ", ".join(f"{lbl}={stats_by_f[f_val][lbl][0]:.2f}ms" for _, lbl, _, _ in MVBA_PROTOCOLS)
        segs.append(f"n={n}(f={f_val}): [{p_str}]")
    print("[E1] " + " || ".join(segs), flush=True)


def cmd_e2(args: argparse.Namespace) -> None:
    keygen_bin, server_bin, _ = ensure_binaries()
    batches = [int(x) for x in args.batches.split(",") if x.strip()]
    use_resume = bool(args.resume and not args.fresh)
    rows = sweep_bft(
        keygen_bin, server_bin, scales=[args.f], batches=batches,
        repeats=args.repeats, timeout_sec=args.timeout, resume=use_resume,
    )

    csv_path = RESULTS_DIR / "E2_latency_throughput.csv"
    write_lt_csv(csv_path, rows)
    plots = plot_e2_latency_throughput(rows, args.f, args.repeats)

    n = 3 * args.f + 1
    print(f"\n--- [E2] Stage Latency vs. Throughput Trend (n={n}, f={args.f}, repeats={args.repeats}) ---")
    print(f"{'Protocol':<12} | {'Batch b':>7} | {'Throughput (ktx/s)':>18} | {'Latency (s)':>14}")
    print("-" * 60)
    low_rows = {}
    high_rows = {}
    for slug in BFT_ORDER:
        p_rows = sorted([r for r in rows if r["slug"] == slug], key=lambda x: x["batch_size"])
        for r in p_rows:
            print(
                f"{r['protocol']:<12} | {r['batch_size']:>7d} | "
                f"{r['throughput_ktx_s']:>18.2f} | "
                f"{r['latency_s']:>14.3f}"
            )
        low_rows[slug] = p_rows[0]
        high_rows[slug] = p_rows[-1]

    print(f"Saved CSV: {csv_path}")
    if plots:
        print("Saved Plots: " + ", ".join(str(p) for p in plots))

    print("\n===== Result =====")
    parts = [
        f"{BFT_PROTOCOLS[s]['label']}: low_lat={low_rows[s]['latency_s']:.2f}s (b={low_rows[s]['batch_size']}) -> "
        f"tput={high_rows[s]['throughput_ktx_s']:.2f} ktx/s, lat={high_rows[s]['latency_s']:.2f}s (b={high_rows[s]['batch_size']})"
        for s in BFT_ORDER
    ]
    print(f"[E2] (n={n}, f={args.f}, batches={batches}) " + " | ".join(parts), flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Reti NDSS Artifact Evaluation Runner & Plotter (Smoke, E1 & E2)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("smoke", help="Quick n=4 kick-the-tires functional smoke test (~20s)")
    ps.add_argument("--timeout", type=int, default=60)

    p1 = sub.add_parser("e1", help="Experiment E1: Multi-scale MVBA latency comparison & plot")
    p1.add_argument("--timeout", type=int, default=120)
    p1.add_argument("--repeats", type=int, default=3)
    p1.add_argument("--runs", type=int, default=15)
    p1.add_argument("--warmup", type=int, default=3)
    p1.add_argument("--scales", type=str, default="2,4,6,8")
    p1.add_argument("--fresh", action="store_true", help="Force fresh run (default)")
    p1.add_argument("--resume", action="store_true", help="Reuse verified cached runs matching binary & parameters")

    p2 = sub.add_parser("e2", help="Experiment E2: BFT Stage Latency vs. Throughput trend & plot")
    p2.add_argument("--timeout", type=int, default=240)
    p2.add_argument("--f", type=int, default=5)
    p2.add_argument("--batches", type=str, default="100,1000,5000,10000")
    p2.add_argument("--repeats", type=int, default=1)
    p2.add_argument("--fresh", action="store_true", help="Force fresh run (default)")
    p2.add_argument("--resume", action="store_true", help="Reuse verified cached runs matching binary & parameters")

    args = parser.parse_args()
    if args.cmd == "smoke":
        cmd_smoke(args)
    elif args.cmd == "e1":
        cmd_e1(args)
    elif args.cmd == "e2":
        cmd_e2(args)


if __name__ == "__main__":
    main()
