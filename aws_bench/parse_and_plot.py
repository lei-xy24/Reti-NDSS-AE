#!/usr/bin/env python3
"""
Offline Parser & Publication-Quality Plotter for Reti-BFT vs JUMBO AWS EC2 Evaluation.
Produces from a SINGLE EC2 sweep:
  1. summary_latency_throughput.csv + plots/fig1_latency_throughput.{png,pdf}
  2. summary_breakdown.csv          + plots/fig2_latency_breakdown.{png,pdf}
  3. summary_peak_throughput.csv    + plots/fig3_peak_throughput.{png,pdf}
"""
import argparse
import csv
import json
import re
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT_DIR / "results"
RAW_LOGS_DIR = RESULTS_DIR / "raw_logs"
PLOTS_DIR = RESULTS_DIR / "plots"

PROTO_META = {
    "retibft_fast_s2": {"name": "Reti-BFT-Fast (28, S=2)", "color": "#00CED1", "marker": "^", "ls": "--"},
    "retibft_opt_s2":  {"name": "Reti-BFT-Opt (26, S=2)",  "color": "#4BB543", "marker": "D", "ls": "--"},
    "retibft_s2":      {"name": "Reti-BFT (24, S=2)",      "color": "#FF5722", "marker": "o", "ls": "--"},
    "retibft_fast": {"name": "Reti-BFT-Fast (28)", "color": "#008B8B", "marker": "^", "ls": "-"},
    "retibft_opt":  {"name": "Reti-BFT-Opt (26)",  "color": "#2CA02C", "marker": "D", "ls": "-"},
    "retibft":      {"name": "Reti-BFT (24)",      "color": "#D62728", "marker": "o", "ls": "-"},
    "jumbo":       {"name": "JUMBO",             "color": "#1F77B4", "marker": "s", "ls": "--"},
    "jumbo_b08":   {"name": "JUMBO (β=0.8)",     "color": "#3B82F6", "marker": "s", "ls": "-."},
    "jumbo_b09":   {"name": "JUMBO (β=0.9)",     "color": "#60A5FA", "marker": "s", "ls": ":"},
    "dumbong":     {"name": "Dumbo-NG",          "color": "#9467BD", "marker": "P", "ls": "-."},
    "finng":       {"name": "FIN-NG",            "color": "#8C564B", "marker": "X", "ls": "-."},
    "sq":          {"name": "SQ",                "color": "#FF7F0E", "marker": "h", "ls": "-."},
    "sdumbo":      {"name": "sDumbo",            "color": "#17BECF", "marker": "v", "ls": ":"},
    "dumbo":       {"name": "Dumbo",             "color": "#E377C2", "marker": "<", "ls": ":"},
    "fin":         {"name": "FIN",               "color": "#BCBD22", "marker": ">", "ls": ":"},
    "mysticeti":   {"name": "Mysticeti-C",       "color": "#111111", "marker": "*", "ls": "-"},
}
PLOT_ORDER = ["mysticeti", "retibft_fast_s2", "retibft_fast", "retibft_opt_s2", "retibft_opt", "jumbo", "jumbo_b08", "jumbo_b09", "finng", "sdumbo", "fin"]
PLOT_ORDER_WITH_LEGACY = ["mysticeti", "retibft_fast_s2", "retibft_fast", "retibft_opt_s2", "retibft_opt", "retibft_s2", "retibft", "jumbo", "jumbo_b08", "jumbo_b09", "finng", "sdumbo", "fin"]

SCALES = [1, 5, 10, 20, 30, 50, 80]


def default_warmup(slug: str, f_val: int, batch_size: int) -> int:
    if slug in ("dumbo", "sdumbo", "fin"):
        if slug == "dumbo" and (f_val >= 30 or (f_val == 20 and batch_size >= 10000)):
            return 1
        return 2
    if slug == "mysticeti":
        if f_val >= 80:
            return 5 if batch_size >= 3200 else 6
        if f_val >= 50:
            return 5 if batch_size >= 7500 else 6
        if f_val >= 30:
            return 5 if batch_size >= 10000 else 6
        return 6 if batch_size >= 10000 else 7
    if slug in ("jumbo", "jumbo_b08", "jumbo_b09", "dumbong", "finng"):
        if slug == "finng" and f_val >= 50:
            return 2
        return 3
    if slug in ("retibft_opt_s2", "retibft_fast_s2"):
        if f_val == 10:
            return 10 if batch_size >= 10000 else 12
        return 14
    if slug == "retibft_s2":
        if f_val == 10:
            return 28 if batch_size >= 20000 else 36
        return 36
    if slug in ("retibft_opt", "retibft_fast"):
        if f_val == 1:
            return 3
        if f_val == 5:
            return 6
        if f_val == 10:
            return 10
        if f_val == 20:
            return 14 if batch_size >= 10000 else 15
        if f_val == 30:
            return 19 if batch_size >= 10000 else 20
        if f_val == 50:
            if batch_size >= 10000:
                return 38
            if batch_size >= 5000:
                return 40
            return 44
        if f_val >= 80:
            if batch_size >= 4000:
                return 60
            if batch_size >= 2500:
                return 64
            if batch_size >= 1000:
                return 70
            return 76
        return 23
    if f_val == 1:
        return 8
    if f_val == 10:
        return 34 if batch_size >= 20000 else 42
    if f_val == 20:
        return 70 if batch_size >= 10000 else 85
    return 95 if batch_size >= 10000 else 115


def parse_eva_and_breakdown() -> tuple[list[dict], dict]:
    """Parses all raw_logs/f<f>_b<b>_<slug>/ directories."""
    lt_rows = []
    bd_raw = {}  # (f, b, slug) -> dict of phase -> mean_sec

    dir_re = re.compile(r"^f(\d+)_b(\d+)_([a-z0-9_]+)$")
    if not RAW_LOGS_DIR.exists():
        raise FileNotFoundError(f"Missing raw logs directory: {RAW_LOGS_DIR}")

    for run_dir in sorted(RAW_LOGS_DIR.iterdir()):
        if not run_dir.is_dir():
            continue
        m = dir_re.match(run_dir.name)
        if not m:
            continue
        f_val = int(m.group(1))
        b_val = int(m.group(2))
        slug = m.group(3)
        if slug not in PROTO_META:
            continue

        warmup = default_warmup(slug, f_val, b_val)
        marker = run_dir / "_SUCCESS.json"
        if marker.exists():
            try:
                warmup = json.loads(marker.read_text(encoding="utf-8")).get("warmup_epochs", warmup)
            except Exception:
                pass

        node_tputs = []
        node_lats = []
        node_epochs = []

        for eva_path in sorted(run_dir.glob("*/*_Eva.log")):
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
            if not rows:
                continue
            node_epochs.append(len(rows))
            s_idx = min(warmup, max(0, len(rows) - 5))
            e_idx = len(rows) - 1 if len(rows) - s_idx > 4 else len(rows)
            win = rows[s_idx:e_idx] or rows[-5:]

            sum_txs, sum_dur_s = 0.0, 0.0
            lats = []
            for avg_batch, tput, lat_ms, slots in win:
                txs = float(avg_batch * max(slots, 1))
                dur_s = (txs / float(tput)) if tput > 0 else max(lat_ms / 1000.0, 0.001)
                sum_txs += txs
                sum_dur_s += dur_s
                lats.append(lat_ms / 1000.0)
            if sum_dur_s > 0:
                node_tputs.append((sum_txs / sum_dur_s) / 1000.0)
            if lats:
                node_lats.append(float(np.mean(lats)))

        # Parse Breakdown.log across nodes in the exact same steady window
        phase_names = None
        node_phase_means = []
        for bd_path in sorted(run_dir.glob("*/*_Breakdown.log")):
            b_rows = []
            header = None
            for ln in bd_path.read_text(encoding="utf-8", errors="replace").splitlines():
                parts = ln.split()
                if len(parts) >= 5 and ":" in parts[2]:
                    try:
                        vals = [int(x) for x in parts[3:]]
                        header = parts[2].split(":")
                        if len(header) == len(vals):
                            b_rows.append(vals)
                    except ValueError:
                        continue
            if not b_rows or not header:
                continue
            phase_names = header
            s_idx = min(warmup, max(0, len(b_rows) - 5))
            e_idx = len(b_rows) - 1 if len(b_rows) - s_idx > 4 else len(b_rows)
            win = b_rows[s_idx:e_idx] or b_rows[-5:]
            arr = np.array(win, dtype=float) / 1000.0  # convert ms -> sec
            node_phase_means.append(arr.mean(axis=0))

        if not node_tputs:
            continue

        # Unified non-residence stage latency (single-slot broadcast confirmation + single-round consensus ordering)
        # for parallel multi-chain/slot BFT protocols; Mysticeti-C preserves DAG original (commitMs - proposeMs).
        if slug in ("jumbo", "jumbo_b08", "jumbo_b09", "dumbong", "finng", "sq") and node_phase_means:
            stage_node_lats = [float(np.sum(pm)) for pm in node_phase_means]
            mean_lat = float(np.median(stage_node_lats))
            std_lat = float(np.std(stage_node_lats))
        else:
            mean_lat = float(np.median(node_lats))
            std_lat = float(np.std(node_lats))

        mean_tput = float(np.median(node_tputs))
        std_tput = float(np.std(node_tputs))

        lt_rows.append(
            {
                "f": f_val,
                "n": 3 * f_val + 1,
                "protocol": PROTO_META[slug]["name"],
                "slug": slug,
                "batch_size": b_val,
                "throughput_ktx_s": round(mean_tput, 3),
                "throughput_std_ktx_s": round(std_tput, 3),
                "latency_s": round(mean_lat, 3),
                "latency_std_s": round(std_lat, 3),
                "reporting_nodes": len(node_tputs),
                "median_epochs": int(np.median(node_epochs)),
            }
        )

        if phase_names and node_phase_means:
            med_phases = np.median(np.vstack(node_phase_means), axis=0)
            bd_raw[(f_val, b_val, slug)] = {
                p: round(float(v), 4) for p, v in zip(phase_names, med_phases)
            }

    lt_rows.sort(key=lambda r: (r["f"], r["slug"], r["batch_size"]))
    return lt_rows, bd_raw


def write_csvs_and_plots(lt_rows: list[dict], bd_raw: dict, env_label: str = "6 AWS regions") -> None:
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Write summary_latency_throughput.csv
    lt_csv = RESULTS_DIR / "summary_latency_throughput.csv"
    with open(lt_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "f", "n", "protocol", "batch_size",
                "throughput_ktx_s", "latency_s",
                "throughput_std_ktx_s", "latency_std_s",
                "reporting_nodes", "median_epochs",
            ],
            extrasaction="ignore",
        )
        writer.writeheader()
        writer.writerows(lt_rows)

    # 2. Extract Peak Throughput per (f, slug)
    peak_by_f_slug = {}
    for r in lt_rows:
        key = (r["f"], r["slug"])
        if key not in peak_by_f_slug or r["throughput_ktx_s"] > peak_by_f_slug[key]["throughput_ktx_s"]:
            peak_by_f_slug[key] = r

    peak_rows = []
    present_scales = sorted({r["f"] for r in lt_rows})
    for f_val in present_scales:
        jumbo_pk = peak_by_f_slug.get((f_val, "jumbo"))
        for slug in PLOT_ORDER:
            pk = peak_by_f_slug.get((f_val, slug))
            if pk:
                ratio = (
                    round(pk["throughput_ktx_s"] / jumbo_pk["throughput_ktx_s"], 3)
                    if slug.startswith("retibft") and jumbo_pk and jumbo_pk["throughput_ktx_s"] > 0
                    else ""
                )
                peak_rows.append(
                    {
                        "f": f_val,
                        "n": 3 * f_val + 1,
                        "protocol": PROTO_META[slug]["name"],
                        "peak_throughput_ktx_s": pk["throughput_ktx_s"],
                        "peak_batch_size": pk["batch_size"],
                        "latency_at_peak_s": pk["latency_s"],
                        "reti_over_jumbo_ratio": ratio,
                    }
                )

    peak_csv = RESULTS_DIR / "summary_peak_throughput.csv"
    with open(peak_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "f", "n", "protocol", "peak_throughput_ktx_s",
                "peak_batch_size", "latency_at_peak_s", "reti_over_jumbo_ratio",
            ],
        )
        writer.writeheader()
        writer.writerows(peak_rows)

    # 3. Extract Latency Breakdown at reference batch (b=10k for f<=30, b=2.5k for f>=80) and b = peak across scales
    bd_rows = []
    for f_val in present_scales:
        ref_label = "b=2.5k" if f_val >= 80 else "b=10k"
        ref_b = 2500 if f_val >= 80 else 10000
        for mode_label, get_b in [
            (ref_label, lambda s, rb=ref_b: rb),
            ("peak", lambda s, fv=f_val: peak_by_f_slug[(fv, s)]["batch_size"] if (fv, s) in peak_by_f_slug else None),
        ]:
            for slug in PLOT_ORDER:
                b_sel = get_b(slug)
                if b_sel is None or (f_val, b_sel, slug) not in bd_raw:
                    continue
                phases = bd_raw[(f_val, b_sel, slug)]
                # Map into unified 3 macro-stages for clean cross-protocol side-by-side comparison + keep exact subphases
                trans_s = phases.get("Transmission", 0.0)
                if slug.startswith("retibft"):
                    elec_s = phases.get("Election", 0.0)
                    ra_s = phases.get("RA", 0.0)
                    raba_s = phases.get("RABA", 0.0)
                    disp_rec_s = ra_s
                    agree_s = elec_s + raba_s
                    if "Election" in phases:
                        detail = f"Transmission={trans_s:.3f}s, Election={elec_s:.3f}s, RA={ra_s:.3f}s, RABA={raba_s:.3f}s"
                    else:
                        detail = f"Transmission={trans_s:.3f}s, RA={ra_s:.3f}s, RABA={raba_s:.3f}s"
                elif slug == "dumbong":
                    disp_rec_s = phases.get("SPB_Election", 0.0)
                    agree_s = phases.get("Vote_Output", 0.0)
                    detail = f"Transmission={trans_s:.3f}s, SPB_Election={disp_rec_s:.3f}s, Vote_Output={agree_s:.3f}s"
                elif slug == "finng":
                    disp_rec_s = phases.get("avwBRBC", 0.0)
                    agree_s = phases.get("RABA", 0.0)
                    detail = f"Transmission={trans_s:.3f}s, avwBRBC={disp_rec_s:.3f}s, RABA={agree_s:.3f}s"
                elif slug == "sdumbo":
                    trans_s = phases.get("PB", 0.0)
                    disp_rec_s = phases.get("SPB_Election", 0.0)
                    vote_s = phases.get("Vote_Output", 0.0)
                    tpke_s = phases.get("TPKE", 0.0)
                    agree_s = vote_s + tpke_s
                    if "TPKE" in phases:
                        detail = f"PB={trans_s:.3f}s, SPB_Election={disp_rec_s:.3f}s, Vote_Output={vote_s:.3f}s, TPKE={tpke_s:.3f}s"
                    else:
                        detail = f"PB={trans_s:.3f}s, SPB_Election={disp_rec_s:.3f}s, Vote_Output={vote_s:.3f}s"
                elif slug == "dumbo":
                    trans_s = phases.get("PRBC", 0.0)
                    disp_rec_s = phases.get("CBC_CommitRBC", 0.0)
                    aba_s = phases.get("ABA", 0.0)
                    tpke_s = phases.get("TPKE", 0.0)
                    agree_s = aba_s + tpke_s
                    if "TPKE" in phases:
                        detail = f"PRBC={trans_s:.3f}s, CBC_CommitRBC={disp_rec_s:.3f}s, ABA={aba_s:.3f}s, TPKE={tpke_s:.3f}s"
                    else:
                        detail = f"PRBC={trans_s:.3f}s, CBC_CommitRBC={disp_rec_s:.3f}s, ABA={aba_s:.3f}s"
                elif slug == "fin":
                    trans_s = phases.get("RBC1", 0.0)
                    disp_rec_s = phases.get("RBC2", 0.0)
                    agree_s = phases.get("RABA", 0.0)
                    detail = f"RBC1={trans_s:.3f}s, RBC2={disp_rec_s:.3f}s, RABA={agree_s:.3f}s"
                elif slug == "sq":
                    trans_s = phases.get("Propose", 0.0)
                    elec_s = phases.get("Election", 0.0)
                    exch_s = phases.get("Exchange", 0.0)
                    disp_rec_s = elec_s + exch_s
                    agree_s = phases.get("MBA", 0.0)
                    detail = f"Propose={trans_s:.3f}s, Election={elec_s:.3f}s, Exchange={exch_s:.3f}s, MBA={agree_s:.3f}s"
                elif slug == "mysticeti":
                    trans_s = phases.get("DAGDisseminate", 0.0)
                    disp_rec_s = phases.get("CertPattern", 0.0)
                    agree_s = phases.get("CommitOrder", 0.0)
                    detail = f"DAGDisseminate={trans_s:.3f}s, CertPattern={disp_rec_s:.3f}s, CommitOrder={agree_s:.3f}s"
                else:
                    pd_s = phases.get("APDB_PD", 0.0)
                    rc_s = phases.get("APDB_RC", 0.0)
                    disp_rec_s = pd_s + rc_s
                    agree_s = phases.get("sMVBA", 0.0)
                    detail = f"Transmission={trans_s:.3f}s, APDB_PD={pd_s:.3f}s, sMVBA={agree_s:.3f}s, APDB_RC={rc_s:.3f}s"
                total_s = sum(phases.values())
                bd_rows.append(
                    {
                        "f": f_val,
                        "n": 3 * f_val + 1,
                        "setting": mode_label,
                        "batch_size": b_sel,
                        "protocol": PROTO_META[slug]["name"],
                        "slug": slug,
                        "transmission_s": round(trans_s, 4),
                        "dispersal_recovery_s": round(disp_rec_s, 4),
                        "agreement_s": round(agree_s, 4),
                        "total_s": round(total_s, 4),
                        "raw_phases": json.dumps(phases),
                        "phase_detail": detail,
                    }
                )

    bd_csv = RESULTS_DIR / "summary_breakdown.csv"
    with open(bd_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "f", "n", "setting", "batch_size", "protocol",
                "transmission_s", "dispersal_recovery_s", "agreement_s",
                "total_s", "phase_detail",
            ],
            extrasaction="ignore",
        )
        writer.writeheader()
        writer.writerows(bd_rows)

    plt.rcParams.update({
        "font.size": 11,
        "axes.titlesize": 12,
        "axes.labelsize": 11,
        "legend.fontsize": 10,
        "axes.grid": True,
        "grid.alpha": 0.3,
        "grid.linestyle": "--",
    })

    def render_plots(order: list[str], suffix: str = "") -> None:
        sub_lt = [r for r in lt_rows if r["slug"] in order]
        sub_bd = [r for r in bd_rows if r["slug"] in order]
        if not sub_lt:
            return

        # === FIGURE 1: Latency vs. Throughput Curves ===
        if len(present_scales) == 1:
            ncols, nrows = 1, 1
            fig1, axes1 = plt.subplots(1, 1, figsize=(9.6, 6.2), squeeze=False)
        elif len(present_scales) in (3, 5, 6):
            ncols = 3
            nrows = (len(present_scales) + ncols - 1) // ncols
            fig1, axes1 = plt.subplots(nrows, ncols, figsize=(6.0 * ncols, 4.9 * nrows), squeeze=False)
        else:
            ncols = 2 if len(present_scales) > 1 else 1
            nrows = (len(present_scales) + ncols - 1) // ncols
            fig1, axes1 = plt.subplots(nrows, ncols, figsize=(6.0 * ncols, 4.9 * nrows), squeeze=False)
        fig1_handles = {}
        label_offsets = {
            "mysticeti":       (6, 6),
            "retibft_fast_s2": (6, 7),
            "retibft_fast":    (6, 6),
            "retibft_opt_s2":  (6, -11),
            "retibft_opt":     (6, -9),
            "retibft_s2":      (6, 7),
            "retibft":         (6, 5),
            "jumbo":       (6, -11),
            "jumbo_b08":   (6, -9),
            "jumbo_b09":   (6, -11),
            "dumbong":     (6, 5),
            "finng":       (7, -3),
            "sq":          (6, 5),
            "sdumbo":      (6, -10),
            "dumbo":       (6, 4),
            "fin":         (6, 4),
        }
        for idx, f_val in enumerate(present_scales):
            ax = axes1[idx // ncols][idx % ncols]
            n_val = 3 * f_val + 1
            for slug in order:
                pts = [r for r in sub_lt if r["f"] == f_val and r["slug"] == slug]
                pts.sort(key=lambda r: r["batch_size"])
                if not pts:
                    continue
                xs = [r["throughput_ktx_s"] for r in pts]
                ys = [r["latency_s"] for r in pts]
                meta = PROTO_META[slug]
                (line,) = ax.plot(
                    xs, ys,
                    label=meta["name"],
                    color=meta["color"],
                    marker=meta["marker"],
                    linestyle=meta["ls"],
                    linewidth=2.2,
                    markersize=6.5,
                )
                if slug not in fig1_handles:
                    fig1_handles[slug] = line
            max_x = max((r["throughput_ktx_s"] for r in sub_lt if r["f"] == f_val), default=10.0)
            non_sq_ys = [
                r["latency_s"]
                for r in sub_lt
                if r["f"] == f_val
                and not (f_val >= 30 and r["slug"] == "dumbo")
                and r["slug"] != "sq"
            ]
            non_outlier_ys = [
                r["latency_s"]
                for r in sub_lt
                if r["f"] == f_val and not (f_val >= 30 and r["slug"] == "dumbo")
            ]
            sq_max_y = max((r["latency_s"] for r in sub_lt if r["f"] == f_val and r["slug"] == "sq"), default=0.0)
            base_max_y = max(non_sq_ys, default=0.0)
            if base_max_y > 0 and sq_max_y > 2.5 * base_max_y:
                y_cap = base_max_y * 1.25
            else:
                max_y = max(non_outlier_ys, default=max((r["latency_s"] for r in sub_lt if r["f"] == f_val), default=1.0))
                y_cap = max_y * 1.15
            for slug in order:
                pk_row = peak_by_f_slug.get((f_val, slug))
                if pk_row is not None and pk_row["latency_s"] <= y_cap:
                    meta = PROTO_META[slug]
                    b_txt = f"b={pk_row['batch_size']/1000:g}k" if pk_row["batch_size"] >= 1000 else f"b={pk_row['batch_size']}"
                    ax.annotate(
                        b_txt,
                        (pk_row["throughput_ktx_s"], pk_row["latency_s"]),
                        textcoords="offset points",
                        xytext=label_offsets.get(slug, (6, 4)),
                        fontsize=8.0,
                        fontweight="bold",
                        color=meta["color"],
                    )
            if any(r["f"] == f_val and r["slug"] == "sq" and r["latency_s"] > y_cap for r in sub_lt):
                s_pts = [r for r in sub_lt if r["f"] == f_val and r["slug"] == "sq"]
                s_min_l = min(r["latency_s"] for r in s_pts)
                s_max_l = max(r["latency_s"] for r in s_pts)
                s_pk = peak_by_f_slug.get((f_val, "sq"))
                s_max_x = s_pk["throughput_ktx_s"] if s_pk else max(r["throughput_ktx_s"] for r in s_pts)
                s_b = f"b={s_pk['batch_size']/1000:g}k" if (s_pk and s_pk["batch_size"] >= 1000) else ""
                ax.annotate(
                    f"SQ: {s_min_l:.1f}-{s_max_l:.1f}s\n(peak {s_max_x:.1f} ktx/s @ {s_b}, off-scale ↑)",
                    xy=(min(max_x * 0.95, 84.0), y_cap * 0.98),
                    xytext=(max_x * 0.27, y_cap * 0.84),
                    arrowprops={"arrowstyle": "->", "color": PROTO_META["sq"]["color"], "lw": 1.6},
                    fontsize=8.2,
                    fontweight="bold",
                    color=PROTO_META["sq"]["color"],
                    bbox={"boxstyle": "round,pad=0.25", "fc": "white", "ec": PROTO_META["sq"]["color"], "alpha": 0.92},
                )
            if f_val >= 30 and any(r["f"] == f_val and r["slug"] == "dumbo" and r["latency_s"] > y_cap for r in sub_lt):
                d_pts = [r for r in sub_lt if r["f"] == f_val and r["slug"] == "dumbo"]
                d_min_l = min(r["latency_s"] for r in d_pts)
                d_max_l = max(r["latency_s"] for r in d_pts)
                d_max_x = max(r["throughput_ktx_s"] for r in d_pts)
                ax.annotate(
                    f"Dumbo: {d_min_l:.0f}-{d_max_l:.0f}s\n(<={d_max_x:.1f} ktx/s, off-scale ↑)",
                    xy=(d_max_x, y_cap * 0.98),
                    xytext=(max_x * 0.05, y_cap * 0.87),
                    arrowprops={"arrowstyle": "->", "color": PROTO_META["dumbo"]["color"], "lw": 1.6},
                    fontsize=8.2,
                    fontweight="bold",
                    color=PROTO_META["dumbo"]["color"],
                    bbox={"boxstyle": "round,pad=0.25", "fc": "white", "ec": PROTO_META["dumbo"]["color"], "alpha": 0.9},
                )
            scale_env = env_label.replace("6 AWS regions", "4 AWS regions") if n_val == 4 else env_label
            ax.set_title(f"f = {f_val} (n = {n_val} replicas, {scale_env})", fontweight="bold")
            ax.set_xlabel("Throughput (ktx/sec)")
            ax.set_ylabel("Latency (sec)")
            ax.set_xlim(0, max_x * 1.15)
            ax.set_ylim(0, y_cap)

        for idx in range(len(present_scales), nrows * ncols):
            axes1[idx // ncols][idx % ncols].set_visible(False)

        if fig1_handles:
            ordered_slugs = [s for s in order if s in fig1_handles]
            leg_ncol = min(6, len(ordered_slugs)) if len(present_scales) == 1 else min(8, len(ordered_slugs))
            leg_y = 1.07 if len(present_scales) == 1 else (1.015 if nrows >= 2 else 1.02)
            fig1.legend(
                [fig1_handles[s] for s in ordered_slugs],
                [PROTO_META[s]["name"] for s in ordered_slugs],
                loc="upper center",
                ncol=leg_ncol,
                bbox_to_anchor=(0.5, leg_y),
                frameon=True,
            )
        sup_y = 1.13 if len(present_scales) == 1 else (1.055 if nrows >= 2 else 1.09)
        fig1.suptitle("Latency vs. Throughput on AWS EC2 WAN (Parallel NG vs. Sequential ACS Protocols)", fontsize=14, fontweight="bold", y=sup_y)
        fig1.tight_layout()
        fig1.savefig(PLOTS_DIR / f"fig1_latency_throughput{suffix}.png", dpi=240, bbox_inches="tight")
        fig1.savefig(PLOTS_DIR / f"fig1_latency_throughput{suffix}.pdf", bbox_inches="tight")
        plt.close(fig1)

        # === FIGURE 2: Latency Breakdown Horizontal Stacked Bars (all present scales) ===
        bd_scales = present_scales
        max_rows_per_scale = max((sum(1 for r in sub_bd if r["f"] == fv) for fv in bd_scales), default=8)
        fig2_h = max(4.5, 0.42 * max_rows_per_scale + 1.2) * len(bd_scales)
        fig2, axes2 = plt.subplots(len(bd_scales), 1, figsize=(11.6, fig2_h), squeeze=False)
        phase_colors = {
            "Transmission":   "#4C78A8",
            "RA":             "#F58518",
            "RABA":           "#54A24B",
            "APDB_PD":        "#E45756",
            "sMVBA":          "#72B7B2",
            "APDB_RC":        "#B279A2",
            "SPB_Election":   "#9D755D",
            "Vote_Output":    "#FF9DA6",
            "avwBRBC":        "#EDC948",
            "PB":             "#17BECF",
            "PRBC":           "#6BAED6",
            "CBC_CommitRBC":  "#FD8D3C",
            "ABA":            "#74C476",
            "RBC1":           "#3182BD",
            "RBC2":           "#E6550D",
            "TPKE":           "#9467BD",
            "Propose":        "#4C78A8",
            "Election":       "#EDC948",
            "Exchange":       "#FF9DA6",
            "MBA":            "#54A24B",
            "DAGDisseminate": "#2B5C8F",
            "CertPattern":    "#E07B39",
            "CommitOrder":    "#3A9A5B",
        }
        legend_handles = {}

        for idx, f_val in enumerate(bd_scales):
            ax = axes2[idx][0]
            n_val = 3 * f_val + 1
            sub = [r for r in sub_bd if r["f"] == f_val]
            max_tot = max((r["total_s"] for r in sub), default=1.0)
            min_text_val = max(0.09, 0.055 * max_tot)
            y_labels = []
            for row_i, item in enumerate(sub):
                phases = json.loads(item["raw_phases"])
                label = f"{item['protocol']} ({item['setting']}, b={item['batch_size']})"
                y_labels.append(label)
                left = 0.0
                for p_name, val in phases.items():
                    c = phase_colors.get(p_name, "#999999")
                    bar = ax.barh(row_i, val, left=left, height=0.58, color=c, edgecolor="white", linewidth=0.8)
                    if p_name not in legend_handles:
                        legend_handles[p_name] = bar[0]
                    if val >= min_text_val:
                        ax.text(left + val / 2.0, row_i, f"{val:.2f}s", va="center", ha="center", fontsize=8.3, color="white", fontweight="bold")
                    left += val
                ax.text(left + 0.012 * max_tot, row_i, f" {left:.2f}s", va="center", ha="left", fontsize=9, fontweight="bold")

            ax.set_yticks(range(len(y_labels)))
            ax.set_yticklabels(y_labels)
            ax.invert_yaxis()
            ax.set_xlabel("Latency Breakdown (sec)")
            ax.set_title(f"Phase Latency Breakdown at f = {f_val} (n = {n_val})", fontweight="bold")
            ax.set_xlim(0, max_tot * 1.16)

        if legend_handles:
            leg_rows = (len(legend_handles) + 6) // 7
            legend_inches = 0.32 + 0.26 * leg_rows
            top_rect = max(0.86, 1.0 - legend_inches / fig2_h)
            fig2.legend(
                list(legend_handles.values()),
                list(legend_handles.keys()),
                loc="upper center",
                ncol=min(7, len(legend_handles)),
                bbox_to_anchor=(0.5, 0.998),
                frameon=True,
            )
            fig2.tight_layout(rect=[0, 0, 1, top_rect])
        else:
            fig2.tight_layout()
        fig2.savefig(PLOTS_DIR / f"fig2_latency_breakdown{suffix}.png", dpi=240, bbox_inches="tight")
        fig2.savefig(PLOTS_DIR / f"fig2_latency_breakdown{suffix}.pdf", bbox_inches="tight")
        plt.close(fig2)

        # === FIGURE 3: Peak Throughput Scalability vs. Network Scale f ===
        fig3, ax3 = plt.subplots(figsize=(16.2, 5.8))
        present_slugs = [s for s in order if any((f_val, s) in peak_by_f_slug for f_val in present_scales)]
        x = np.arange(len(present_scales))
        width = min(0.22, 0.86 / max(1, len(present_slugs)))

        all_bars = []
        all_vals = []
        for idx_s, slug in enumerate(present_slugs):
            offset = (idx_s - (len(present_slugs) - 1) / 2.0) * width
            vals = [peak_by_f_slug.get((f_val, slug), {}).get("throughput_ktx_s", 0.0) for f_val in present_scales]
            all_vals.extend(vals)
            bars = ax3.bar(
                x + offset,
                vals,
                width,
                label=PROTO_META[slug]["name"],
                color=PROTO_META[slug]["color"],
                edgecolor="black",
                linewidth=0.6,
            )
            all_bars.extend(list(bars))

        for b in all_bars:
            h = b.get_height()
            if h > 0:
                ax3.annotate(
                    f"{h:.1f}",
                    xy=(b.get_x() + b.get_width() / 2, h),
                    xytext=(0, 3),
                    textcoords="offset points",
                    ha="center",
                    va="bottom",
                    fontsize=7.6 if len(present_slugs) <= 7 else 7.1,
                    rotation=26 if len(present_slugs) <= 7 else 42,
                    fontweight="bold",
                )

        ax3.set_xticks(x)
        if "6 AWS regions" in env_label and 1 in present_scales and any(fv > 1 for fv in present_scales):
            xtick_labels = [
                f"f = {f_val}\n(n = {3*f_val+1}, {'4 reg.' if 3*f_val+1 == 4 else '6 reg.'})"
                for f_val in present_scales
            ]
            fig3_env = env_label.replace("6 AWS regions", "4/6 AWS regions")
        else:
            xtick_labels = [f"f = {f_val}\n(n = {3*f_val+1})" for f_val in present_scales]
            fig3_env = env_label
        ax3.set_xticklabels(xtick_labels)
        ax3.set_ylabel("Peak Throughput (ktx/sec)")
        ax3.set_title(f"Approximate Peak Throughput Scalability ({fig3_env})", fontweight="bold")
        max_pk = max(all_vals + [10.0])
        if len(present_scales) == 1:
            ax3.set_ylim(0, max_pk * 1.38)
            ax3.legend(loc="upper center", ncol=min(6, max(1, len(present_slugs))), frameon=True)
        else:
            ax3.set_ylim(0, max_pk * 1.28)
            ax3.legend(loc="upper center", ncol=min(9, max(1, len(present_slugs))), frameon=True)

        fig3.tight_layout()
        fig3.savefig(PLOTS_DIR / f"fig3_peak_throughput{suffix}.png", dpi=240, bbox_inches="tight")
        fig3.savefig(PLOTS_DIR / f"fig3_peak_throughput{suffix}.pdf", bbox_inches="tight")
        plt.close(fig3)

    render_plots(PLOT_ORDER, suffix="")
    no_mysticeti_order = [s for s in PLOT_ORDER if s != "mysticeti"]
    if len(no_mysticeti_order) < len(PLOT_ORDER):
        render_plots(no_mysticeti_order, suffix="_no_mysticeti")

    print(f"Wrote summaries:\n  - {lt_csv}\n  - {bd_csv}\n  - {peak_csv}", flush=True)
    print(f"Wrote plots (with & without Mysticeti-C) under {PLOTS_DIR}", flush=True)


def main() -> None:
    global PLOT_ORDER, RESULTS_DIR, RAW_LOGS_DIR, PLOTS_DIR
    ap = argparse.ArgumentParser()
    ap.add_argument("--include-legacy-reti", action="store_true", help="Also include old Reti-BFT (24) curves where present")
    ap.add_argument("--results-dir", type=str, default="results", help="Input/output results directory (relative to repo root or absolute)")
    ap.add_argument("--env-label", type=str, default="6 AWS regions", help="Subtitle environment label for generated plots")
    args = ap.parse_args()
    rdir = Path(args.results_dir)
    if not rdir.is_absolute():
        rdir = ROOT_DIR / rdir
    RESULTS_DIR = rdir
    RAW_LOGS_DIR = RESULTS_DIR / "raw_logs"
    PLOTS_DIR = RESULTS_DIR / "plots"
    if args.include_legacy_reti:
        PLOT_ORDER = PLOT_ORDER_WITH_LEGACY
    lt_rows, bd_raw = parse_eva_and_breakdown()
    lt_rows = [r for r in lt_rows if r["slug"] in PLOT_ORDER]
    if not lt_rows:
        raise RuntimeError("No valid Eva.log data found under results/raw_logs/")
    write_csvs_and_plots(lt_rows, bd_raw, env_label=args.env_label)


if __name__ == "__main__":
    main()
