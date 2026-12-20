#!/usr/bin/env python3
"""
Paired Identical-Environment WAN Benchmark Runner for Reti-BFT (24) vs JUMBO (22) on AWS EC2.

Fairness invariants:
1. Both protocols execute on the EXACT same subset of EC2 m5.xlarge instances [0 .. 3f] (evenly split across 6 regions).
2. At every (f, b) point, Reti-BFT and JUMBO run back-to-back within seconds of each other under identical WAN conditions.
3. Identical configuration parameters: maxTxSize=250, maxBatchSize=b, ngPipelineDepth=2, fairnessBeta=0, verbose=false,
   identical deterministic 250-byte incompressible transaction stream, and synchronized Amazon Time Sync UTC barrier T0.
"""
import argparse
import concurrent.futures
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import time
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
ROOT_DIR = BENCH_DIR.parent
REPO_DIR = ROOT_DIR if (ROOT_DIR / "go.mod").exists() else (ROOT_DIR / "bftlib")
RESULTS_DIR = ROOT_DIR / "results"
RAW_LOGS_DIR = RESULTS_DIR / "raw_logs"
PROGRESS_FILE = RESULTS_DIR / "progress.jsonl"
STATE_FILE = BENCH_DIR / "cluster_state.json"
STAGING_DIR = BENCH_DIR / "staging"

LINUX_SERVER_BIN = (
    (REPO_DIR / "bin_linux" / "server")
    if (REPO_DIR / "bin_linux" / "server").exists()
    else (REPO_DIR / "bin" / "server")
)
LOCAL_KEYGEN_BIN = REPO_DIR / "bin" / "keygen"

PROTOCOLS = [
    {"id": 28, "name": "Reti-BFT-Fast-S2", "slug": "retibft_fast_s2", "le_step": 2},
    {"id": 26, "name": "Reti-BFT-Opt-S2",  "slug": "retibft_opt_s2",  "le_step": 2},
    {"id": 24, "name": "Reti-BFT-S2",      "slug": "retibft_s2",      "le_step": 2},
    {"id": 28, "name": "Reti-BFT-Fast",    "slug": "retibft_fast"},
    {"id": 26, "name": "Reti-BFT-Opt",     "slug": "retibft_opt"},
    {"id": 24, "name": "Reti-BFT",         "slug": "retibft"},
    {"id": 22, "name": "JUMBO",            "slug": "jumbo"},
    {"id": 22, "name": "JUMBO-B08",        "slug": "jumbo_b08", "fairness_beta": 0.8},
    {"id": 22, "name": "JUMBO-B09",        "slug": "jumbo_b09", "fairness_beta": 0.9},
    {"id": 21, "name": "Dumbo-NG",         "slug": "dumbong"},
    {"id": 18, "name": "FIN-NG",           "slug": "finng"},
    {"id": 25, "name": "SQ",               "slug": "sq"},
    {"id": 20, "name": "sDumbo",           "slug": "sdumbo"},
    {"id": 19, "name": "Dumbo",            "slug": "dumbo"},
    {"id": 17, "name": "FIN",              "slug": "fin"},
    {"id": 27, "name": "Mysticeti-C",      "slug": "mysticeti"},
]

# Scales requested by user: f = 1 (n=4), f = 10 (n=31), f = 20 (n=61), f = 30 (n=91)
# Note: b=10000 is included at every scale f for unified Latency Breakdown comparison!
BATCH_SWEEP_BY_F = {
    1:  [200, 1000, 2500, 5000, 10000, 20000],
    10: [200, 1000, 2500, 5000, 10000, 20000],
    20: [200, 1000, 2500, 5000, 10000, 15000, 20000],
    30: [200, 1000, 2500, 5000, 7500, 10000, 15000],
    50: [200, 1000, 2500, 5000, 7500, 10000, 12500],
    80: [100, 200, 500, 1000, 2500, 4000, 6000, 8000],
}


def epoch_plan(proto_slug: str, f_val: int, batch_size: int) -> tuple[int, int, int]:
    """Returns (target_epochs, warmup_epochs, max_run_sec)."""
    if proto_slug in ("dumbo", "sdumbo", "fin"):
        # Sequential ACS protocols commit >= n-f batches per synchronized epoch with 0 multi-chain backlog warmup.
        if f_val == 1:
            return (14, 2, 200)
        if f_val == 10:
            return (11, 2, 340)
        if f_val >= 80:
            if proto_slug == "dumbo":
                return (4, 1, 400)
            return (8, 2, 460)
        if f_val >= 50:
            if proto_slug == "dumbo":
                return (4, 1, 260)
            return (8, 2, 380)
        if f_val >= 30 and proto_slug == "dumbo":
            return (5, 1, 240)
        return (9, 2, 320)

    if proto_slug == "mysticeti":
        # Uncertified DAG protocol commits up to n DAG blocks every wave round (~1 round/commit in steady state).
        if f_val >= 80:
            if batch_size >= 3200:
                return (18, 5, 520)
            return (24, 6, 480)
        if f_val >= 50:
            if batch_size >= 7500:
                return (20, 5, 460)
            return (24, 6, 420)
        if f_val >= 30:
            return (30, 7, 340)
        return (36, 8, 280)

    if proto_slug in ("jumbo", "jumbo_b08", "jumbo_b09", "dumbong", "finng"):
        # Multi-chain MVBA-cut NG protocols order all >= n-f chains simultaneously every epoch (~3-4 slots/chain/epoch).
        if f_val >= 80:
            if proto_slug == "finng":
                return (9, 2, 520)
            return (11, 3, 460)
        if f_val >= 50:
            if proto_slug == "finng":
                return (10, 2, 460)
            return (12, 3, 420)
        if f_val >= 30:
            return (12, 3, 340)
        if f_val >= 20:
            return (13, 3, 280)
        if batch_size >= 30000:
            return (16, 3, 420)
        return (16, 3, 300)

    if proto_slug in ("retibft_opt_s2", "retibft_fast_s2"):
        if f_val == 10:
            if batch_size >= 30000:
                return (22, 12, 460)
            if batch_size >= 20000:
                return (22, 12, 360)
            return (28, 15, 300)
        return (28, 15, 320)

    if proto_slug == "retibft_s2":
        if f_val == 10:
            if batch_size >= 20000:
                return (44, 28, 380)
            return (56, 36, 320)
        return (56, 36, 340)

    if proto_slug in ("retibft_opt", "retibft_fast"):
        # Reti-BFT-Opt (26) / Reti-BFT-Fast (28) order m=4 distinct leaders in parallel per epoch.
        if f_val == 1:
            return (16, 3, 180)
        if f_val == 10:
            if batch_size >= 30000:
                return (26, 14, 420)
            if batch_size >= 20000:
                return (26, 14, 340)
            return (32, 18, 280)
        if f_val == 20:
            return (32, 17, 300)
        if f_val == 30:
            return (40, 23, 340)
        if f_val == 50:
            if batch_size >= 10000:
                return (52, 38, 520)
            if batch_size >= 5000:
                return (56, 40, 460)
            return (62, 44, 400)
        if f_val >= 80:
            if batch_size >= 6000:
                return (72, 55, 720)
            if batch_size >= 5000:
                return (76, 58, 660)
            if batch_size >= 4000:
                return (78, 60, 620)
            if batch_size >= 2500:
                return (84, 64, 540)
            if batch_size >= 1000:
                return (92, 70, 440)
            return (100, 76, 360)
        return (40, 23, 340)

    # Reti-BFT (24) and SQ (25) elect 1 random leader k per epoch and deliver [W[k]..ep];
    # warmup reaches steady-state multi-block chain length while keeping runtime practical.
    if f_val == 1:
        return (26, 8, 180)
    if f_val == 10:
        if batch_size >= 20000:
            return (52, 34, 340)
        return (64, 42, 300)
    if f_val == 20:
        if batch_size >= 10000:
            return (82, 58, 340)
        return (100, 72, 300)
    # f == 30 (n = 91)
    if batch_size >= 7500:
        return (105, 76, 380)
    return (128, 94, 340)


JUMP_HOST_IPS: list[str] = []
DIRECT_OK_IPS: set[str] = set()


def should_use_jump(ip: str, is_ap: bool, attempt: int) -> bool:
    if not JUMP_HOST_IPS:
        return False
    if DIRECT_OK_IPS and ip not in DIRECT_OK_IPS:
        return True
    return (attempt >= 2) or is_ap


def ssh_base_args(ssh_key: str, via_jump: bool = False, target_ip: str = "", jump_seed: int = 0) -> list[str]:
    args = [
        "-i", ssh_key,
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "-o", "ConnectTimeout=18",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=4",
        "-o", "BatchMode=yes",
    ]
    if via_jump and JUMP_HOST_IPS:
        jip = JUMP_HOST_IPS[jump_seed % len(JUMP_HOST_IPS)]
        if jip == target_ip and len(JUMP_HOST_IPS) > 1:
            jip = JUMP_HOST_IPS[(jump_seed + 1) % len(JUMP_HOST_IPS)]
        if jip != target_ip:
            proxy = (
                f"ssh -i {ssh_key} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                f"-o LogLevel=ERROR -o ConnectTimeout=15 -W %h:%p ubuntu@{jip}"
            )
            args.extend(["-o", f"ProxyCommand={proxy}"])
    return args


def run_ssh(node: dict, ssh_key: str, remote_cmd: str, timeout: int = 120, retries: int = 10) -> subprocess.CompletedProcess:
    last_exc = None
    ip = node["public_ip"]
    nid = int(node.get("id", 0))
    is_ap = node.get("region") == "ap-southeast-1"
    for attempt in range(retries):
        via_jump = should_use_jump(ip, is_ap, attempt)
        cmd = ["ssh", *ssh_base_args(ssh_key, via_jump=via_jump, target_ip=ip, jump_seed=nid + attempt), f"ubuntu@{ip}", remote_cmd]
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
            if res.returncode == 255 and attempt + 1 < retries:
                time.sleep(2.0 * ((attempt % 4) + 1))
                continue
            return res
        except subprocess.TimeoutExpired as e:
            last_exc = e
            if attempt + 1 < retries:
                time.sleep(2.0 * ((attempt % 4) + 1))
                continue
            raise last_exc


def scp_to(node: dict, ssh_key: str, local_path: Path, remote_path: str, timeout: int = 240, retries: int = 6) -> None:
    ip = node["public_ip"]
    nid = int(node.get("id", 0))
    is_ap = node.get("region") == "ap-southeast-1"
    last_err = ""
    for attempt in range(retries):
        via_jump = should_use_jump(ip, is_ap, attempt)
        cmd = ["scp", "-C", "-q", *ssh_base_args(ssh_key, via_jump=via_jump, target_ip=ip, jump_seed=nid + attempt), str(local_path), f"ubuntu@{ip}:{remote_path}"]
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
            if res.returncode == 0:
                return
            last_err = res.stderr
        except subprocess.TimeoutExpired as e:
            last_err = f"TimeoutExpired({e})"
        time.sleep(2.5 * (attempt + 1))
    raise RuntimeError(f"SCP to node {node['id']} ({ip}) failed after {retries} retries: {last_err}")


def discover_jump_hosts_and_init_nodes(nodes: list[dict], ssh_key: str) -> None:
    global JUMP_HOST_IPS, DIRECT_OK_IPS

    def probe_direct(n: dict) -> str:
        ip = n["public_ip"]
        cmd = [
            "ssh", "-i", ssh_key,
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR",
            "-o", "ConnectTimeout=8",
            "-o", "BatchMode=yes",
            f"ubuntu@{ip}",
            "printf 'MaxStartups 200:30:400\\nMaxSessions 200\\n' | sudo tee /etc/ssh/sshd_config.d/99-bench.conf >/dev/null && "
            "(sudo systemctl reload ssh 2>/dev/null || sudo systemctl reload sshd 2>/dev/null || true) && echo DIRECT_OK",
        ]
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=14)
            if res.returncode == 0 and "DIRECT_OK" in res.stdout:
                return ip
        except Exception:
            pass
        return ""

    print(f"Probing direct SSH reachability across {len(nodes)} nodes to select verified jump relays...", flush=True)
    direct_ips = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        for ip in ex.map(probe_direct, nodes):
            if ip:
                direct_ips.append(ip)

    if not direct_ips:
        raise RuntimeError("0 nodes were directly reachable over SSH from local host!")

    DIRECT_OK_IPS = set(direct_ips)
    JUMP_HOST_IPS = direct_ips[:24]
    print(f"Selected {len(JUMP_HOST_IPS)} verified direct SSH jump relays (out of {len(direct_ips)} direct-reachable nodes).", flush=True)

    init_cmd = (
        "mkdir -p /home/ubuntu/bft/bin /home/ubuntu/bft/etc /home/ubuntu/bft/var/log && "
        "(swapon --show | grep -q swapfile || "
        "(sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile >/dev/null && sudo swapon /swapfile)) && "
        "echo INIT_OK"
    )
    workers = min(32, max(8, len(JUMP_HOST_IPS) * 4))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(run_ssh, n, ssh_key, init_cmd, 45) for n in nodes]
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            if res.returncode != 0 or "INIT_OK" not in res.stdout:
                raise RuntimeError(f"Node init failed: {res.stderr}")
    print(f"Verified SSH + swap + directories ready across all {len(nodes)} nodes.", flush=True)


def scp_from(node: dict, ssh_key: str, remote_path: str, local_path: Path, timeout: int = 180, retries: int = 6) -> bool:
    cmd = ["scp", "-C", "-q", *ssh_base_args(ssh_key), f"ubuntu@{node['public_ip']}:{remote_path}", str(local_path)]
    for attempt in range(retries):
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
            if res.returncode == 0:
                return True
        except subprocess.TimeoutExpired:
            pass
        time.sleep(2.0 * (attempt + 1))
    return False


def regional_relay_distribute(
    nodes: list[dict],
    ssh_key: str,
    local_file: Path,
    remote_tmp_path: str,
    install_cmd: str,
    cached_dest_path: str = "",
    expected_sha256: str = "",
) -> None:
    """Uploads local_file once per AWS region, then fans out intra-region over 10 Gbps VPC private IP."""
    by_region: dict[str, list[dict]] = {}
    for n in nodes:
        by_region.setdefault(n["region"], []).append(n)

    def relay_one_region(reg: str, reg_nodes: list[dict]) -> None:
        ordered = sorted(reg_nodes, key=lambda x: (0 if x["public_ip"] in DIRECT_OK_IPS else 1, x["id"]))
        seed = ordered[0]
        peers = ordered[1:]
        run_ssh(seed, ssh_key, "mkdir -p /home/ubuntu/bft/bin /home/ubuntu/bft/etc /home/ubuntu/bft/var/log", timeout=30)
        seed_has_cache = False
        if cached_dest_path and expected_sha256:
            chk = run_ssh(seed, ssh_key, f"sha256sum {cached_dest_path} 2>/dev/null || true", timeout=20)
            if chk.returncode == 0 and expected_sha256 in chk.stdout:
                cp_res = run_ssh(seed, ssh_key, f"cp -f {cached_dest_path} {remote_tmp_path}", timeout=20)
                seed_has_cache = (cp_res.returncode == 0)
        if not seed_has_cache:
            scp_to(seed, ssh_key, local_file, remote_tmp_path, timeout=300)
        if peers:
            scp_to(seed, ssh_key, Path(ssh_key), "/tmp/.bench_relay_key", timeout=60)
            peer_ips = " ".join(
                p.get("private_ip") or p["public_ip"] for p in peers
            )
            escaped_install = install_cmd.replace("\\", "\\\\").replace('"', '\\"')
            fanout_py = (
                "chmod 600 /tmp/.bench_relay_key && "
                "python3 -c '"
                "import concurrent.futures, subprocess, sys\n"
                f"ips = \"{peer_ips}\".split()\n"
                f"icmd = \"{escaped_install}\"\n"
                "ssh_opts = [\"-i\", \"/tmp/.bench_relay_key\", \"-o\", \"StrictHostKeyChecking=no\", \"-o\", \"UserKnownHostsFile=/dev/null\", \"-o\", \"ConnectTimeout=12\"]\n"
                "def push_and_install(ip):\n"
                "  try:\n"
                f"    r1 = subprocess.run([\"scp\", \"-q\", *ssh_opts, \"{remote_tmp_path}\", f\"ubuntu@{{ip}}:{remote_tmp_path}\"], timeout=45)\n"
                "    if r1.returncode != 0: return (ip, r1.returncode)\n"
                "    r2 = subprocess.run([\"ssh\", *ssh_opts, f\"ubuntu@{ip}\", icmd], timeout=30)\n"
                "    return (ip, r2.returncode)\n"
                "  except Exception:\n"
                "    return (ip, 1)\n"
                "with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:\n"
                "  bad = [ip for ip, rc in ex.map(push_and_install, ips) if rc != 0]\n"
                "sys.exit(1 if bad else 0)\n"
                "'; rc=$?; rm -f /tmp/.bench_relay_key; exit $rc"
            )
            r_fan = run_ssh(seed, ssh_key, fanout_py, timeout=240, retries=2)
            r_seed = run_ssh(seed, ssh_key, install_cmd, timeout=90)
            if r_seed.returncode != 0:
                raise RuntimeError(f"seed install_cmd failed in {reg}: {r_seed.stderr}")
            if r_fan.returncode == 0:
                return
            # Fallback: push directly to peers in this region (seed already ran install_cmd above!)
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex2:
                for fut in [ex2.submit(scp_to, p, ssh_key, local_file, remote_tmp_path, 240) for p in peers]:
                    fut.result()
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex3:
                futs = [ex3.submit(run_ssh, n, ssh_key, install_cmd, 90) for n in peers]
                for fut in concurrent.futures.as_completed(futs):
                    res = fut.result()
                    if res.returncode != 0:
                        raise RuntimeError(f"install_cmd failed in {reg}: {res.stderr}")
            return

        r_seed = run_ssh(seed, ssh_key, install_cmd, timeout=90)
        if r_seed.returncode != 0:
            raise RuntimeError(f"seed install_cmd failed in {reg}: {r_seed.stderr}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = [ex.submit(relay_one_region, reg, rnodes) for reg, rnodes in by_region.items()]
        for fut in concurrent.futures.as_completed(futs):
            fut.result()


def upload_server_binary(nodes: list[dict], ssh_key: str) -> None:
    if not LINUX_SERVER_BIN.exists():
        raise FileNotFoundError(f"Missing Linux server binary: {LINUX_SERVER_BIN}")
    local_sha = hashlib.sha256(LINUX_SERVER_BIN.read_bytes()).hexdigest()
    print(f"Syncing static Linux server binary ({LINUX_SERVER_BIN.stat().st_size / 1e6:.1f} MB, sha256={local_sha[:12]}) to {len(nodes)} nodes...", flush=True)
    t0 = time.time()

    if len(nodes) >= 8:
        regional_relay_distribute(
            nodes,
            ssh_key,
            LINUX_SERVER_BIN,
            "/home/ubuntu/bft/bin/server.new",
            "pkill -9 -x server 2>/dev/null || true; mkdir -p /home/ubuntu/bft/bin /home/ubuntu/bft/etc /home/ubuntu/bft/var/log && chmod +x /home/ubuntu/bft/bin/server.new && mv /home/ubuntu/bft/bin/server.new /home/ubuntu/bft/bin/server",
            cached_dest_path="/home/ubuntu/bft/bin/server",
            expected_sha256=local_sha,
        )
        print(f"Binary synced across {len(nodes)} nodes via intra-region relay in {time.time() - t0:.1f}s.", flush=True)
        return

    def push_one(node: dict) -> bool:
        chk = run_ssh(
            node,
            ssh_key,
            "pkill -9 -x server 2>/dev/null || true; "
            "mkdir -p /home/ubuntu/bft/bin /home/ubuntu/bft/etc /home/ubuntu/bft/var/log && "
            "sha256sum /home/ubuntu/bft/bin/server 2>/dev/null || true",
            timeout=30,
        )
        if chk.returncode == 0 and local_sha in chk.stdout:
            return False
        scp_to(node, ssh_key, LINUX_SERVER_BIN, "/home/ubuntu/bft/bin/server.new", timeout=240)
        res = run_ssh(node, ssh_key, "chmod +x /home/ubuntu/bft/bin/server.new && mv /home/ubuntu/bft/bin/server.new /home/ubuntu/bft/bin/server")
        if res.returncode != 0:
            raise RuntimeError(f"chmod/mv server failed on node {node['id']}: {res.stderr}")
        return True

    uploaded = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        futs = [ex.submit(push_one, n) for n in nodes]
        for fut in concurrent.futures.as_completed(futs):
            if fut.result():
                uploaded += 1
    print(f"Binary synced across {len(nodes)} nodes ({uploaded} uploaded, {len(nodes)-uploaded} cached) in {time.time() - t0:.1f}s.", flush=True)


def generate_and_push_keys(active_nodes: list[dict], f_val: int, ssh_key: str) -> None:
    n_val = 3 * f_val + 1
    assert len(active_nodes) == n_val
    STAGING_DIR.mkdir(parents=True, exist_ok=True)
    scale_dir = STAGING_DIR / f"keys_f{f_val}_n{n_val}"
    tar_path = STAGING_DIR / f"keys_f{f_val}_n{n_val}.tar.gz"

    if scale_dir.exists():
        shutil.rmtree(scale_dir)
    (scale_dir / "bin").mkdir(parents=True, exist_ok=True)
    (scale_dir / "etc").mkdir(parents=True, exist_ok=True)
    # Symlink/copy keygen into scale_dir/bin so SetHomeDir() writes into scale_dir/etc/*_key without touching repo etc/!
    shutil.copy2(LOCAL_KEYGEN_BIN, scale_dir / "bin" / "keygen")

    print(f"\n[f={f_val}, n={n_val}] Generating unified crypto keyset locally...", flush=True)
    t0 = time.time()
    subprocess.run([str(scale_dir / "bin" / "keygen"), str(n_val), str(f_val)], cwd=str(scale_dir), check=True)

    with tarfile.open(tar_path, "w:gz") as tf:
        for kd in ["mac_key", "thresprf_key", "thresprf_high_key", "bls_key", "ecdsa_key"]:
            p = scale_dir / "etc" / kd
            if p.exists():
                tf.add(p, arcname=kd)

    size_kb = tar_path.stat().st_size / 1024.0
    print(f"[f={f_val}, n={n_val}] Packed unified key archive ({size_kb:.1f} KB) in {time.time() - t0:.1f}s; pushing to {n_val} nodes...", flush=True)

    t1 = time.time()

    if len(active_nodes) >= 8:
        regional_relay_distribute(
            active_nodes,
            ssh_key,
            tar_path,
            "/home/ubuntu/bft/keys.tar.gz",
            "rm -rf /home/ubuntu/bft/etc/*_key && "
            "tar -xzf /home/ubuntu/bft/keys.tar.gz -C /home/ubuntu/bft/etc && "
            "rm -f /home/ubuntu/bft/keys.tar.gz",
        )
        print(f"[f={f_val}, n={n_val}] Keys distributed to all {n_val} nodes via intra-region relay in {time.time() - t1:.1f}s.", flush=True)
        return

    def push_keys(node: dict) -> None:
        scp_to(node, ssh_key, tar_path, "/home/ubuntu/bft/keys.tar.gz", timeout=180)
        cmd = (
            "rm -rf /home/ubuntu/bft/etc/*_key && "
            "tar -xzf /home/ubuntu/bft/keys.tar.gz -C /home/ubuntu/bft/etc && "
            "rm -f /home/ubuntu/bft/keys.tar.gz"
        )
        res = run_ssh(node, ssh_key, cmd)
        if res.returncode != 0:
            raise RuntimeError(f"Key unpack failed on node {node['id']}: {res.stderr}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=28) as ex:
        futs = [ex.submit(push_keys, n) for n in active_nodes]
        for fut in concurrent.futures.as_completed(futs):
            fut.result()
    print(f"[f={f_val}, n={n_val}] Keys distributed to all {n_val} nodes in {time.time() - t1:.1f}s.", flush=True)


def configure_tc_shaping(nodes: list[dict], ssh_key: str, rtt_ms: float, bw_mbps: float) -> None:
    """Configures Linux tc (htb + netem) on each node's default NIC for BFT ports 11000-11255 only.
    Adding delay_ms = rtt_ms / 2 on egress for both dport and sport in [11000, 11255] yields exact
    rtt_ms round-trip latency between every distinct pair of replicas while leaving SSH (port 22)
    completely unshaped and full-speed.
    """
    if rtt_ms <= 0 and bw_mbps <= 0:
        return
    delay_ms = max(0.0, rtt_ms / 2.0)
    rate_mbit = bw_mbps if bw_mbps > 0 else 10000.0
    burst_kb = max(256, min(4096, int(rate_mbit * 1.6)))
    bw_label = f"{rate_mbit:.0f}Mbps" if bw_mbps > 0 else "none (10Gbps htb passthrough)"

    tc_script = (
        "set -e\n"
        "DEV=$(ip -o -4 route show to default | awk '{print $5; exit}')\n"
        "if [ -z \"$DEV\" ]; then echo NO_DEFAULT_DEV >&2; exit 1; fi\n"
        "if ! sudo modprobe sch_netem 2>/dev/null || ! sudo modprobe sch_htb 2>/dev/null; then\n"
        "  sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null && "
        "  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iproute2 linux-modules-extra-$(uname -r) >/dev/null && "
        "  sudo modprobe sch_netem && sudo modprobe sch_htb\n"
        "fi\n"
        "sudo tc qdisc del dev \"$DEV\" root 2>/dev/null || true\n"
        "sudo tc qdisc add dev \"$DEV\" root handle 1: htb default 10\n"
        "sudo tc class add dev \"$DEV\" parent 1: classid 1:10 htb rate 10000mbit ceil 10000mbit burst 1600kb cburst 1600kb\n"
        f"sudo tc class add dev \"$DEV\" parent 1: classid 1:20 htb rate {rate_mbit:.2f}mbit ceil {rate_mbit:.2f}mbit burst {burst_kb}kb cburst {burst_kb}kb\n"
        + (
            f"sudo tc qdisc add dev \"$DEV\" parent 1:20 handle 20: netem delay {delay_ms:.2f}ms limit 100000\n"
            if delay_ms > 0
            else "sudo tc qdisc add dev \"$DEV\" parent 1:20 handle 20: fq_codel\n"
        )
        + "sudo tc filter add dev \"$DEV\" protocol ip parent 1:0 prio 1 u32 match ip protocol 6 0xff match ip dport 11000 0xfff8 flowid 1:20\n"
        + "sudo tc filter add dev \"$DEV\" protocol ip parent 1:0 prio 1 u32 match ip protocol 6 0xff match ip sport 11000 0xfff8 flowid 1:20\n"
        + "sudo tc filter add dev \"$DEV\" protocol ip parent 1:0 prio 1 u32 match ip protocol 6 0xff match ip dport 11008 0xff80 flowid 1:20\n"
        + "sudo tc filter add dev \"$DEV\" protocol ip parent 1:0 prio 1 u32 match ip protocol 6 0xff match ip sport 11008 0xff80 flowid 1:20\n"
        + "echo TC_OK:$DEV"
    )
    print(
        f"Configuring Linux tc shaping across {len(nodes)} nodes: "
        f"RTT={rtt_ms:.1f}ms (egress delay={delay_ms:.1f}ms), upload cap={rate_mbit:.0f}Mbps (BFT TCP ports 11000..11255, SSH unshaped)...",
        flush=True,
    )
    workers = min(32, max(8, len(nodes)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(run_ssh, n, ssh_key, tc_script, 180): n for n in nodes}
        for fut in concurrent.futures.as_completed(futs):
            n = futs[fut]
            res = fut.result()
            if res.returncode != 0 or "TC_OK:" not in res.stdout:
                raise RuntimeError(f"tc shaping failed on node {n['id']}: stdout={res.stdout} stderr={res.stderr}")

    if len(nodes) >= 2 and delay_ms > 0:
        n0, n1 = nodes[0], nodes[1]
        target_host = n1.get("private_ip") or n1["public_ip"]
        run_ssh(n1, ssh_key, "pkill -9 -x server 2>/dev/null || true", timeout=15)
        srv_cmd = (
            "python3 -c '"
            "import socket; "
            "s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); "
            "s.bind((\"0.0.0.0\", 11000)); s.listen(4); s.settimeout(12); "
            "c,_=s.accept(); c.recv(16); c.sendall(b\"pong\"); c.close(); s.close()"
            "' >/dev/null 2>&1 & echo SRV_READY"
        )
        run_ssh(n1, ssh_key, srv_cmd, timeout=15)
        time.sleep(0.4)
        cli_cmd = (
            f"python3 -c '"
            f"import socket, time; "
            f"s=socket.create_connection((\"{target_host}\", 11000), timeout=8); "
            f"t0=time.perf_counter(); s.sendall(b\"ping\"); d=s.recv(16); dt=(time.perf_counter()-t0)*1000.0; "
            f"s.close(); print(f\"MEASURED_RTT_MS={{dt:.2f}}\")"
            f"'"
        )
        r_probe = run_ssh(n0, ssh_key, cli_cmd, timeout=15)
        probe_out = r_probe.stdout.strip()
        print(f"Verified shaped TCP port-11000 RTT (node {n0['id']} <-> node {n1['id']}): {probe_out}", flush=True)
        if "MEASURED_RTT_MS=" not in probe_out:
            raise RuntimeError(f"Failed to verify shaped port-11000 RTT: stdout={probe_out} stderr={r_probe.stderr}")
        measured_ms = float(probe_out.split("MEASURED_RTT_MS=")[-1].splitlines()[0])
        if abs(measured_ms - rtt_ms) > max(20.0, 0.25 * rtt_ms):
            raise RuntimeError(f"Shaped RTT {measured_ms:.2f}ms deviates from target {rtt_ms:.2f}ms!")


def get_remote_utc_ms(node0: dict, ssh_key: str) -> int:
    res = run_ssh(node0, ssh_key, "date +%s%3N", timeout=15)
    if res.returncode == 0 and res.stdout.strip().isdigit():
        return int(res.stdout.strip())
    return int(time.time() * 1000)


def build_conf_json(
    active_nodes: list[dict],
    consensus_id: int,
    batch_size: int,
    le_step: int = 1,
    fairness_beta: float = 0.0,
    use_private_ip: bool = False,
) -> str:
    cfg = {
        "maxBatchSize": batch_size,
        "maxTxSize": 250,
        "sleepTimer": 60,
        "clientTimer": 60000,
        "broadcastTimer": 120000,
        "verbose": False,
        "evalMode": 0,
        "evalInterval": 10,
        "cryptoOpt": 0,
        "local": False,
        "maliciousNode": False,
        "maliciousMode": 0,
        "maliciousNID": "1,2",
        "splitPorts": False,
        "logOpt": 0,
        "consensus": consensus_id,
        "ngPipelineDepth": 2,
        "retiLEStep": max(1, int(le_step)),
        "fairnessBeta": float(fairness_beta),
        "replicas": [
            {
                "id": str(n["id"]),
                "host": (n.get("private_ip") or n["public_ip"]) if use_private_ip else n["public_ip"],
                "port": str(n["port"]),
            }
            for n in active_nodes
        ],
    }
    return json.dumps(cfg, indent=2)


def quick_parse_run_metrics(out_dir: Path, warmup_epochs: int) -> tuple[float, float, int, int]:
    """Returns (steady_tput_ktx_s, steady_lat_s, median_epochs_per_node, error_log_count)."""
    err_files = list(out_dir.glob("*/*_Error.log"))
    non_empty_errs = sum(1 for p in err_files if p.stat().st_size > 0)

    node_tputs = []
    node_lats = []
    epoch_counts = []

    for eva_file in sorted(out_dir.glob("*/*_Eva.log")):
        lines = [ln.strip() for ln in eva_file.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        rows = []
        for ln in lines:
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
        if not rows:
            continue
        epoch_counts.append(len(rows))
        # Steady window: drop warmup_epochs at head and last 1 drain epoch if enough rows
        start_idx = min(warmup_epochs, max(0, len(rows) - 5))
        end_idx = len(rows) - 1 if len(rows) - start_idx > 4 else len(rows)
        window = rows[start_idx:end_idx]
        if not window:
            window = rows[-5:]

        sum_txs = 0.0
        sum_dur_s = 0.0
        lats = []
        for avg_batch, tput, lat_ms, slots in window:
            txs = float(avg_batch * max(slots, 1))
            if tput > 0:
                dur_s = txs / float(tput)
            else:
                dur_s = max(lat_ms / 1000.0, 0.001)
            sum_txs += txs
            sum_dur_s += dur_s
            lats.append(lat_ms / 1000.0)
        if sum_dur_s > 0:
            node_tputs.append((sum_txs / sum_dur_s) / 1000.0)
        if lats:
            node_lats.append(sum(lats) / len(lats))

    if not node_tputs:
        return (0.0, 0.0, 0, non_empty_errs)
    epoch_counts.sort()
    node_tputs.sort()
    node_lats.sort()
    med_ep = epoch_counts[len(epoch_counts) // 2]
    return (
        node_tputs[len(node_tputs) // 2],
        node_lats[len(node_lats) // 2],
        med_ep,
        non_empty_errs,
    )


def run_single_point(
    active_nodes: list[dict],
    f_val: int,
    batch_size: int,
    proto: dict,
    ssh_key: str,
    use_private_ip: bool = False,
) -> tuple[float, float, int]:
    n_val = len(active_nodes)
    slug = proto["slug"]
    out_dir = RAW_LOGS_DIR / f"f{f_val}_b{batch_size}_{slug}"
    done_marker = out_dir / "_SUCCESS.json"

    target_epochs, warmup_epochs, max_run_sec = epoch_plan(slug, f_val, batch_size)

    if done_marker.exists():
        meta = json.loads(done_marker.read_text(encoding="utf-8"))
        print(
            f"  [SKIP-CACHED] f={f_val} b={batch_size} {proto['name']}: "
            f"tput={meta['tput_ktx_s']:.2f} ktx/s, lat={meta['lat_s']:.3f} s (epochs={meta['median_epochs']})",
            flush=True,
        )
        return (meta["tput_ktx_s"], meta["lat_s"], meta["median_epochs"])

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    conf_str = build_conf_json(
        active_nodes,
        proto["id"],
        batch_size,
        proto.get("le_step", 1),
        proto.get("fairness_beta", 0.0),
        use_private_ip=use_private_ip,
    )
    STAGING_DIR.mkdir(parents=True, exist_ok=True)
    conf_file = STAGING_DIR / f"conf_f{f_val}_b{batch_size}_{slug}.json"
    conf_file.write_text(conf_str, encoding="utf-8")

    # 1. Clean remote logs & push conf.json to all n nodes in ONE SSH round-trip per node
    conf_bytes = conf_str.encode("utf-8")

    def prep_node(node: dict) -> None:
        remote_cmd = (
            "pkill -9 -x server 2>/dev/null || true; "
            "rm -rf /home/ubuntu/bft/var/log/* /home/ubuntu/bft/server.out /home/ubuntu/bft/logs_*.tar.gz && "
            "cat > /home/ubuntu/bft/etc/conf.json"
        )
        ip = node["public_ip"]
        nid = int(node.get("id", 0))
        is_ap = node.get("region") == "ap-southeast-1"
        last_err = ""
        for attempt in range(10):
            via_jump = should_use_jump(ip, is_ap, attempt)
            cmd = ["ssh", *ssh_base_args(ssh_key, via_jump=via_jump, target_ip=ip, jump_seed=nid + attempt), f"ubuntu@{ip}", remote_cmd]
            try:
                res = subprocess.run(cmd, input=conf_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=65)
                if res.returncode == 0:
                    return
                last_err = res.stderr.decode("utf-8", errors="replace")
            except subprocess.TimeoutExpired as e:
                last_err = str(e)
            time.sleep(min(10.0, 2.0 * ((attempt % 4) + 1)))
        raise RuntimeError(f"prep_node failed on node {node['id']}: {last_err}")

    start_workers = 72 if n_val > 100 else (56 if n_val >= 60 else 16)
    if JUMP_HOST_IPS and len(DIRECT_OK_IPS) < n_val // 2:
        start_workers = min(start_workers, max(16, len(JUMP_HOST_IPS) * 5))
    with concurrent.futures.ThreadPoolExecutor(max_workers=start_workers) as ex:
        futs = [ex.submit(prep_node, n) for n in active_nodes]
        for fut in concurrent.futures.as_completed(futs):
            fut.result()

    # 2. Compute synchronized AWS UTC start barrier T0 (scaled for large-cluster SSH launch + HTTP/2 connection warmup)
    lead_ms = 7000 if n_val <= 31 else (11000 if n_val <= 61 else (22000 if n_val <= 100 else (34000 if n_val <= 160 else 46000)))
    ec2_now_ms = get_remote_utc_ms(active_nodes[0], ssh_key)
    t0_ms = ec2_now_ms + lead_ms
    grace_ms = 5000 if n_val <= 31 else (10000 if n_val <= 100 else 12000)

    t_wall_start = time.time()
    print(
        f"  [RUN] f={f_val} (n={n_val}) | b={batch_size:5d} | {proto['name']:8s} | targetEpochs={target_epochs} (warmup={warmup_epochs}) ...",
        flush=True,
    )

    def start_node(node: dict) -> None:
        nid = node["id"]
        cmd = (
            "( cd /home/ubuntu/bft && ulimit -n 65535 && "
            f"GOMEMLIMIT=14200MiB GOGC=40 nohup setsid ./bin/server -home /home/ubuntu/bft "
            f"-bench-target-epochs {target_epochs} "
            f"-bench-start-unix-ms {t0_ms} "
            f"-bench-grace-ms {grace_ms} "
            f"-bench-max-sec {max_run_sec} "
            f"{nid} </dev/null >/home/ubuntu/bft/server.out 2>&1 & ) </dev/null >/dev/null 2>&1"
        )
        res = run_ssh(node, ssh_key, cmd, timeout=30)
        if res.returncode != 0:
            raise RuntimeError(f"Failed to start server on node {nid}: {res.stderr}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=start_workers) as ex:
        futs = [ex.submit(start_node, n) for n in active_nodes]
        for fut in concurrent.futures.as_completed(futs):
            fut.result()

    # 3. Poll cluster completion (sample subset + full check once sample finishes)
    sample_nodes = active_nodes if n_val <= 16 else active_nodes[:: max(1, n_val // 10)]
    poll_deadline = time.time() + max_run_sec + 35
    time.sleep(max(3.0, lead_ms / 1000.0 + 2.0))

    while time.time() < poll_deadline:
        def check_alive(node: dict) -> tuple[int, bool, str]:
            try:
                res = run_ssh(
                    node,
                    ssh_key,
                    "pgrep -x server >/dev/null && echo RUNNING || echo EXITED; "
                    "tail -n 2 /home/ubuntu/bft/server.out 2>/dev/null || true",
                    timeout=20,
                    retries=1,
                )
                lines = [x.strip() for x in res.stdout.splitlines() if x.strip()]
                running = not (lines and lines[0] == "EXITED")
                tail_txt = " | ".join(lines[1:]) if len(lines) > 1 else ""
                return node["id"], running, tail_txt
            except Exception as e:
                return node["id"], True, f"poll-retry({e})"

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            statuses = [fut.result() for fut in [ex.submit(check_alive, sn) for sn in sample_nodes]]

        running_cnt = sum(1 for _, r_flag, _ in statuses if r_flag)
        exited_cnt = len(statuses) - running_cnt
        if running_cnt == 0:
            break
        # Once >= 1/2 of sampled replicas have reached targetEpochs + graceMs and exited,
        # < 1/2 (< 2/3 BFT quorum) remain online so no further BFT epochs can commit; avoid waiting max_run_sec on stragglers.
        if len(statuses) >= 6 and exited_cnt >= (len(statuses) + 1) // 2:
            time.sleep(3)
            break
        time.sleep(4)

    # Wait briefly for any remaining non-sampled peers to finish grace shutdown, then stop cleanly & harvest logs
    time.sleep(2)

    def stop_and_harvest(node: dict) -> None:
        nid = node["id"]
        node_dir = out_dir / str(nid)
        node_dir.mkdir(parents=True, exist_ok=True)
        stream_cmd = (
            "pkill -TERM -x server 2>/dev/null || true; "
            "sleep 0.3; "
            "pkill -9 -x server 2>/dev/null || true; "
            "cd /home/ubuntu/bft && "
            f"tar -czf - var/log/{nid} server.out 2>/dev/null || true"
        )
        ip = node["public_ip"]
        is_ap = node.get("region") == "ap-southeast-1"
        for attempt in range(8):
            via_jump = should_use_jump(ip, is_ap, attempt)
            cmd = ["ssh", *ssh_base_args(ssh_key, via_jump=via_jump, target_ip=ip, jump_seed=nid + attempt), f"ubuntu@{ip}", stream_cmd]
            try:
                res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=75)
                if res.returncode == 0 and len(res.stdout) > 0:
                    with tarfile.open(fileobj=io.BytesIO(res.stdout), mode="r:gz") as tf:
                        for member in tf.getmembers():
                            if member.isfile():
                                base = os.path.basename(member.name)
                                if base:
                                    src = tf.extractfile(member)
                                    if src is not None:
                                        (node_dir / base).write_bytes(src.read())
                    return
            except Exception:
                pass
            time.sleep(2.0 * (attempt + 1))

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        futs = [ex.submit(stop_and_harvest, n) for n in active_nodes]
        for fut in concurrent.futures.as_completed(futs):
            fut.result()

    elapsed = time.time() - t_wall_start
    tput_ktx, lat_s, med_ep, err_cnt = quick_parse_run_metrics(out_dir, warmup_epochs)
    print(
        f"  [DONE in {elapsed:5.1f}s] f={f_val} b={batch_size:5d} {proto['name']:8s} -> "
        f"Throughput = {tput_ktx:7.2f} ktx/s | Latency = {lat_s:6.3f} s | medianEpochs={med_ep} | errLogs={err_cnt}",
        flush=True,
    )

    record = {
        "f": f_val,
        "n": n_val,
        "batch_size": batch_size,
        "protocol_id": proto["id"],
        "protocol": proto["name"],
        "slug": slug,
        "target_epochs": target_epochs,
        "warmup_epochs": warmup_epochs,
        "median_epochs": med_ep,
        "tput_ktx_s": round(tput_ktx, 4),
        "lat_s": round(lat_s, 4),
        "error_logs": err_cnt,
        "wall_sec": round(elapsed, 2),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    min_ok_ep = 1 if (slug == "dumbo" and f_val >= 50) else max(5, warmup_epochs + 3)
    if med_ep >= min_ok_ep:
        done_marker.write_text(json.dumps(record, indent=2), encoding="utf-8")
    with open(PROGRESS_FILE, "a", encoding="utf-8") as pf:
        pf.write(json.dumps(record) + "\n")

    return (tput_ktx, lat_s, med_ep)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scales", type=str, default="1,10,20,30", help="Comma-separated f scales to run")
    ap.add_argument("--protocols", type=str, default="retibft,jumbo", help="Comma-separated protocol slugs to run")
    ap.add_argument("--batches", type=str, default="", help="Optional comma-separated explicit batch sizes override")
    ap.add_argument("--no-early-stop", action="store_true", help="Run all configured batch sizes without early stop")
    ap.add_argument("--skip-deploy", action="store_true", help="Skip binary and key upload when already synced on active cluster")
    ap.add_argument("--skip-binary", action="store_true", help="Skip binary upload while still generating and pushing scale keys")
    ap.add_argument("--skip-keys", action="store_true", help="Upload updated binary only, skipping key regeneration/upload")
    ap.add_argument("--results-dir", type=str, default="results", help="Output results directory (relative to repo root or absolute)")
    ap.add_argument("--tc-rtt-ms", type=float, default=0.0, help="Optional homogeneous WAN RTT in ms enforced via Linux tc netem")
    ap.add_argument("--tc-bw-mbps", type=float, default=0.0, help="Optional per-node upload bandwidth cap in Mbps enforced via Linux tc htb")
    ap.add_argument("--use-private-ip", action="store_true", help="Use intra-VPC private_ip in conf.json when all nodes are in one region")
    args = ap.parse_args()

    global RESULTS_DIR, RAW_LOGS_DIR, PROGRESS_FILE
    rdir = Path(args.results_dir)
    if not rdir.is_absolute():
        rdir = ROOT_DIR / rdir
    RESULTS_DIR = rdir
    RAW_LOGS_DIR = RESULTS_DIR / "raw_logs"
    PROGRESS_FILE = RESULTS_DIR / "progress.jsonl"

    scales = [int(x.strip()) for x in args.scales.split(",") if x.strip()]
    wanted_slugs = {x.strip().lower() for x in args.protocols.split(",") if x.strip()}
    selected_protocols = [p for p in PROTOCOLS if p["slug"] in wanted_slugs]
    if not selected_protocols:
        raise ValueError(f"No matching protocols for --protocols={args.protocols}")
    if not STATE_FILE.exists():
        raise FileNotFoundError(f"Cluster state file not found: {STATE_FILE}")

    state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    all_nodes = sorted(state["nodes"], key=lambda x: x["id"])
    ssh_key = state["ssh_key_path"]

    max_needed = max(3 * f + 1 for f in scales)
    if len(all_nodes) < max_needed:
        raise RuntimeError(f"Cluster has {len(all_nodes)} nodes, but max scale requires {max_needed}")

    discover_jump_hosts_and_init_nodes(all_nodes[:max_needed], ssh_key)
    if args.tc_rtt_ms > 0 or args.tc_bw_mbps > 0:
        configure_tc_shaping(all_nodes[:max_needed], ssh_key, args.tc_rtt_ms, args.tc_bw_mbps)

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    RAW_LOGS_DIR.mkdir(parents=True, exist_ok=True)

    # Upload static Linux server binary ONCE to all nodes needed across the entire experiment
    if not args.skip_deploy and not args.skip_binary:
        upload_server_binary(all_nodes[:max_needed], ssh_key)

    for f_val in scales:
        n_val = 3 * f_val + 1
        active_nodes = all_nodes[:n_val]
        if not args.skip_deploy and not args.skip_keys:
            generate_and_push_keys(active_nodes, f_val, ssh_key)

        if args.batches.strip():
            batches = [int(x.strip()) for x in args.batches.split(",") if x.strip()]
        else:
            batches = BATCH_SWEEP_BY_F[f_val]
        overloaded = {p["slug"]: False for p in selected_protocols}

        for b in batches:
            for proto in selected_protocols:
                slug = proto["slug"]
                if slug == "dumbo" and f_val >= 50 and overloaded[slug]:
                    print(f"  [EARLY-STOP] Skipping f={f_val} b={b} for Dumbo (CKPS01 O(n^3) already > 55s latency)", flush=True)
                    continue
                if not args.no_early_stop and overloaded[slug] and b > 10000:
                    print(f"  [EARLY-STOP] Skipping f={f_val} b={b} for {proto['name']} (already saturated > 18s)", flush=True)
                    continue
                tput, lat, med_ep = run_single_point(
                    active_nodes,
                    f_val,
                    b,
                    proto,
                    ssh_key,
                    use_private_ip=args.use_private_ip,
                )
                if slug == "dumbo" and f_val >= 50 and b >= 2500 and (lat > 55.0 or med_ep < 2):
                    overloaded[slug] = True
                elif b >= 5000 and lat > 18.0:
                    overloaded[slug] = True

    print("\n=== ALL PAIRED BENCHMARK POINTS COMPLETED SUCCESSFULLY ===", flush=True)


if __name__ == "__main__":
    main()
