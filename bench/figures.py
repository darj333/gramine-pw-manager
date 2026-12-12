#!/usr/bin/env python3
"""Paper figures for Contribution 2 (Argon2id memory cost vs EPC on Scalable SGX).

Reads the raw run files (main.jsonl, followup.jsonl) written by run_bench.py and
writes one PDF + one PNG per figure:

  fig1_scaling   KDF time vs m, all environments (log-log), EPC marked
  fig2_knee      EDMM t=3 near E: KDF time (top) and excess EPC faults per page (bottom)
  fig3_tcontrol  EDMM KDF time vs m/E for t = 1, 2, 3 (the t=1 anomaly)
  fig4_perpass   cost of one extra pass at ~0.1 E, with 95% bootstrap CIs
  fig5_threads   p = 1 vs p = 4 at ~79 MiB and ~794 MiB, per environment
  fig6_warm      per-call KDF time over 5 calls in one process (warm series)

Usage:
  python3 figures.py --main main.jsonl --followup followup.jsonl --out figs/
Only `status == "ok"` records are used. Cell statistic = median of kdf_ns[0]
(cold) or of kdf_ns[k] per call index (warm). The pilot is not used.

Conventions match claude/analysis/results_stats.py: E = 7936 MiB; the EDMM
fault baseline B is the median of (minflt - m_kib/4) over EDMM p=4 cold trials
with m <= 0.95 E; excess faults = minflt - m_kib/4 - B.
"""
import argparse
import collections
import json
import os

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker

E_MIB = 7936
SEED = 20261212
NBOOT = 2000

# Environment identity: fixed categorical order (validated palette, light mode).
# Contrast vs white is < 3:1 for slots 2-4, so every series also gets a distinct
# marker and a direct label - identity never rests on colour alone.
ENV = collections.OrderedDict([
    ("native",     dict(label="native",         color="#257de0", marker="o")),
    ("direct",     dict(label="gramine-direct", color="#f47230", marker="s")),
    ("sgx-static", dict(label="SGX static",     color="#00b894", marker="^")),
    ("sgx-edmm",   dict(label="SGX EDMM",       color="#f2a600", marker="D")),
])
TEXT = "#1f1f1f"
TEXT2 = "#6b6b6b"
GRID = "#e6e6e6"
REF = "#9c9c9c"
BLUE_RAMP = ["#84b9f3", "#338ced", "#1757ac"]  # ordinal ramp for t = 1, 2, 3


def style():
    plt.rcParams.update({
        "font.size": 9, "axes.titlesize": 10, "axes.labelsize": 9,
        "axes.edgecolor": REF, "axes.labelcolor": TEXT, "xtick.color": TEXT2,
        "ytick.color": TEXT2, "axes.grid": True, "grid.color": GRID,
        "grid.linewidth": 0.6, "axes.spines.top": False, "axes.spines.right": False,
        "legend.frameon": False, "lines.linewidth": 2, "lines.markersize": 5,
        "savefig.bbox": "tight", "pdf.fonttype": 42,
    })


# ------------------------------------------------------------------ data ----
def load(paths):
    rows = []
    for p in paths:
        if not p:
            continue
        with open(p) as f:
            rows += [json.loads(l) for l in f if l.strip()]
    ok = [r for r in rows if r.get("status") == "ok"]
    print(f"loaded {len(rows)} records, {len(ok)} ok")
    return ok


def mib(r):
    return r["trial"]["m_kib"] / 1024


def kdf_ms(r, call=0):
    return r["result"]["kdf_ns"][call] / 1e6


def env_key(r):
    t = r["trial"]
    # static runs at two fixed sizes; figures use 8G where both exist unless asked
    return t["env"], t.get("enclave_size")


def cells(rows, env, t=3, p=4, size=None, mode="cold"):
    """{m_mib(rounded to 0.1): [records]} for one environment/setting."""
    out = collections.defaultdict(list)
    for r in rows:
        tr = r["trial"]
        if tr["env"] != env or tr["t"] != t or tr["p"] != p or tr["mode"] != mode:
            continue
        if size is not None and tr.get("enclave_size") != size:
            continue
        out[round(mib(r), 1)].append(r)
    return dict(sorted(out.items()))


def med(rs, f=kdf_ms):
    return float(np.median([f(r) for r in rs]))


def boot_ci(values, stat=np.median, rng=None):
    rng = rng or np.random.default_rng(SEED)
    v = np.asarray(values)
    bs = [stat(rng.choice(v, len(v))) for _ in range(NBOOT)]
    return np.percentile(bs, [2.5, 97.5])


def nearest(d, target):
    """Key of dict d closest to target (cells are at grid values, not round numbers)."""
    return min(d, key=lambda k: abs(k - target)) if d else None


def fault_baseline(rows):
    xs = [r["host_rusage"]["minflt"] - r["trial"]["m_kib"] // 4 for r in rows
          if r["trial"]["env"] == "sgx-edmm" and r["trial"]["p"] == 4
          and r["trial"]["mode"] == "cold" and mib(r) <= 0.95 * E_MIB]
    return float(np.median(xs))


def save(fig, out, name):
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(out, f"{name}.{ext}"), dpi=200)
    plt.close(fig)
    print(f"wrote {name}.pdf/.png")


def epc_line(ax, x, label=True, y=None):
    ax.axvline(x, color=REF, lw=1, ls="--", zorder=0)
    if label:
        ax.annotate(f"E = {E_MIB} MiB", (x, 0.98) if y is None else (x, y),
                    xycoords=("data", "axes fraction"), xytext=(4, 0),
                    textcoords="offset points", ha="left", va="top",
                    color=TEXT2, fontsize=8)


# --------------------------------------------------------------- figures ----
def fig1_scaling(rows, out):
    fig, ax = plt.subplots(figsize=(6.5, 4.2))
    for env, sty in ENV.items():
        size = "8G" if env == "sgx-static" else None
        c = cells(rows, env, size=size)
        if env == "sgx-static":  # static-8G only holds m >= ~4 GiB; fill below with 4G
            c4 = cells(rows, env, size="4G")
            c = dict(sorted({**c4, **c}.items()))
        if not c:
            continue
        ms = np.array(list(c))
        md = np.array([med(v) for v in c.values()]) / 1e3
        ax.plot(ms, md, color=sty["color"], marker=sty["marker"], label=sty["label"])
    ax.set_xscale("log"); ax.set_yscale("log")
    epc_line(ax, E_MIB, y=0.06)
    ax.set_xlabel("Argon2 memory cost m (MiB, log scale)")
    ax.set_ylabel("KDF time (s, log scale)")
    ax.set_title("KDF time grows linearly with m; the enclave adds a per-MiB cost (t = 3, p = 4)",
                 loc="left", color=TEXT)
    ax.legend(loc="upper left")
    save(fig, out, "fig1_scaling")


def fig2_knee(rows, out):
    B = fault_baseline(rows)
    c = {m: v for m, v in cells(rows, "sgx-edmm").items() if m >= 0.7 * E_MIB}
    if not c:
        print("fig2: no EDMM data"); return
    r = np.array(list(c)) / E_MIB
    t = np.array([med(v) for v in c.values()]) / 1e3
    exc = np.array([med(v, lambda x: (x["host_rusage"]["minflt"] - x["trial"]["m_kib"] // 4 - B)
                        / (x["trial"]["m_kib"] / 4)) for v in c.values()])
    # below-EPC line fitted on 0.5 E .. 0.97 E cell medians (same range as the text)
    cb = {m: v for m, v in cells(rows, "sgx-edmm").items() if 0.5 * E_MIB <= m <= 0.97 * E_MIB + 1}
    xb = np.array(list(cb)); yb = np.array([med(v) for v in cb.values()]) / 1e3
    k, b0 = np.polyfit(xb, yb, 1)
    onset = None
    for ri, e in zip(r, exc):
        if e > 0.01:
            onset = ri; break
    prev = max([ri for ri, e in zip(r, exc) if e <= 0.01 and (onset is None or ri < onset)], default=None)

    fig, (a1, a2) = plt.subplots(2, 1, figsize=(6.5, 5.4), sharex=True,
                                 gridspec_kw=dict(height_ratios=[3, 2], hspace=0.12))
    col = ENV["sgx-edmm"]["color"]
    xx = np.linspace(r.min(), r.max(), 50)
    a1.plot(xx, (k * xx * E_MIB + b0), color=REF, lw=1, ls=":",
            label=f"below-EPC fit, {k * 1e3:.2f} ms/MiB")
    a1.plot(r, t, color=col, marker="D", label="SGX EDMM, t = 3")
    a1.set_ylabel("KDF time (s)")
    a2.plot(r, exc, color=TEXT2, marker="o")
    a2.set_ylabel("excess EPC faults\nper 4 KiB page of m")
    a2.set_xlabel("m / E")
    for ax in (a1, a2):
        epc_line(ax, 1.0, label=(ax is a1))
        if onset is not None and prev is not None:
            ax.axvspan(prev, onset, color=REF, alpha=0.25, lw=0)
    if onset is not None and prev is not None:
        a1.annotate(f"paging onset\n({prev:.2f}, {onset:.2f}] E", (prev, 0.95),
                    xycoords=("data", "axes fraction"), xytext=(-6, 0),
                    textcoords="offset points", ha="right", va="top", color=TEXT2, fontsize=8)
    a1.legend(loc="upper left", bbox_to_anchor=(0, 0.8))
    a1.set_title("EDMM: EPC paging starts just below E and then dominates KDF time",
                 loc="left", color=TEXT)
    save(fig, out, "fig2_knee")


def fig3_tcontrol(rows, out):
    fig, ax = plt.subplots(figsize=(6.5, 3.8))
    for t, colr in zip((1, 2, 3), BLUE_RAMP):
        c = {m: v for m, v in cells(rows, "sgx-edmm", t=t).items() if m >= 0.85 * E_MIB}
        if not c:
            continue
        r = np.array(list(c)) / E_MIB
        y = np.array([med(v) for v in c.values()]) / 1e3
        ax.plot(r, y, color=colr, marker="o", label=f"t = {t}")
        ax.annotate(f"t = {t}", (r[-1], y[-1]), xytext=(5, 0), textcoords="offset points",
                    va="center", color=TEXT, fontsize=8)
    epc_line(ax, 1.0)
    ax.set_xlabel("m / E"); ax.set_ylabel("KDF time (s)")
    ax.set_title("At m = E one pass (t = 1) takes longer than three (SGX EDMM, p = 4)",
                 loc="left", color=TEXT)
    ax.legend(loc="upper left")
    save(fig, out, "fig3_tcontrol")


def fig4_perpass(rows, out):
    rng = np.random.default_rng(SEED)
    target = 0.1 * E_MIB
    arms = [("native", None, "native"), ("direct", None, "gramine-direct"),
            ("sgx-static", "4G", "SGX static 4G"), ("sgx-static", "8G", "SGX static 8G"),
            ("sgx-edmm", None, "SGX EDMM")]
    names, est, lo, hi, cols = [], [], [], [], []
    for env, size, name in arms:
        c1 = cells(rows, env, t=1, size=size); c3 = cells(rows, env, t=3, size=size)
        m = nearest(c1, target)
        if m is None or abs(m - target) > 5 or m not in c3:
            continue
        a1 = np.array([kdf_ms(r) for r in c1[m]]); a3 = np.array([kdf_ms(r) for r in c3[m]])
        f = lambda x1, x3: (np.median(x3) - np.median(x1)) / 2 / m
        bs = [f(rng.choice(a1, len(a1)), rng.choice(a3, len(a3))) for _ in range(NBOOT)]
        e = f(a1, a3); l, h = np.percentile(bs, [2.5, 97.5])
        names.append(name); est.append(e); lo.append(e - l); hi.append(h - e)
        cols.append(ENV[env]["color"])
    if not names:
        print("fig4: no t=1/t=3 pairs"); return
    fig, ax = plt.subplots(figsize=(6.5, 3.2))
    y = np.arange(len(names))[::-1]
    ax.barh(y, est, color=cols, height=0.55, xerr=[lo, hi],
            error_kw=dict(ecolor=TEXT2, lw=1, capsize=3))
    for yi, e, h, n in zip(y, est, hi, names):
        ax.annotate(f"{e:.3f}  ({e / est[0]:.2f}×)", (e + h, yi), xytext=(6, 0),
                    textcoords="offset points", va="center", color=TEXT, fontsize=8)
    ax.set_yticks(y, names); ax.grid(axis="y", visible=False)
    ax.set_xlabel("ms per MiB per extra pass (95% bootstrap CI)")
    sgx = [e / est[0] for e, n in zip(est, names) if n.startswith("SGX")]
    ax.set_xlim(0, max(e + h for e, h in zip(est, hi)) * 1.35)
    ax.set_title(f"Once pages are resident, an enclave pass costs "
                 f"{min(sgx):.1f}–{max(sgx):.1f}× native (m ≈ {target:.0f} MiB)",
                 loc="left", color=TEXT)
    save(fig, out, "fig4_perpass")


def fig5_threads(rows, out):
    targets = [0.01 * E_MIB, 0.1 * E_MIB]
    fig, axes = plt.subplots(1, 2, figsize=(6.5, 3.2))
    envs = [("native", None), ("direct", None), ("sgx-static", "4G"), ("sgx-edmm", None)]
    for ax, tg in zip(axes, targets):
        labels, v1, v4, cols = [], [], [], []
        for env, size in envs:
            c1 = cells(rows, env, p=1, size=size); c4 = cells(rows, env, p=4, size=size)
            m1 = nearest(c1, tg); m4 = nearest(c4, tg)
            if m1 is None or m4 is None or abs(m1 - tg) > 5 or abs(m4 - tg) > 5:
                continue
            labels.append(ENV[env]["label"]); v1.append(med(c1[m1])); v4.append(med(c4[m4]))
            cols.append(ENV[env]["color"])
        x = np.arange(len(labels))
        ax.bar(x - 0.2, v1, 0.38, color=cols, alpha=0.45, label="p = 1")
        ax.bar(x + 0.2, v4, 0.38, color=cols, label="p = 4")
        ax.set_xticks(x, labels, rotation=20, ha="right"); ax.grid(axis="x", visible=False)
        ax.set_title(f"m ≈ {tg:.0f} MiB", loc="left", color=TEXT)
    axes[0].set_ylabel("KDF time (ms)")
    axes[0].legend(loc="upper left")
    fig.subplots_adjust(top=0.82, wspace=0.25)
    fig.suptitle("Inside an enclave, four lanes are slower than one at small m",
                 x=0.02, ha="left", color=TEXT)
    save(fig, out, "fig5_threads")


def fig6_warm(rows, out):
    W = collections.defaultdict(list)
    for r in rows:
        tr = r["trial"]
        if tr["mode"] == "warm":
            W[(tr["env"], tr.get("enclave_size"), round(mib(r)))].append(
                np.array(r["result"]["kdf_ns"]) / 1e6)
    if not W:
        print("fig6: no warm series"); return
    sizes = sorted({k[2] for k in W})
    fig, axes = plt.subplots(1, len(sizes), figsize=(6.5, 3.4), sharey=False, squeeze=False)
    for ax, m in zip(axes[0], sizes):
        order = lambda kv: (list(ENV).index(kv[0][0]), str(kv[0][1]))  # static: 4G before 8G
        for (env, size, mm), series in sorted(W.items(), key=order):
            if mm != m:
                continue
            md = np.median(np.vstack(series), axis=0)
            sty = ENV[env]
            lab = sty["label"] + (f" {size.replace('G', ' GiB')}" if env == "sgx-static" else "")
            small_static = env == "sgx-static" and size == "4G"
            ax.plot(np.arange(1, len(md) + 1), md / 1e3, color=sty["color"],
                    marker=sty["marker"], label=lab,
                    ls="--" if small_static else "-",
                    mfc="white" if small_static else sty["color"],
                    ms=7 if small_static else 5, zorder=3 if small_static else 2)
        ax.set_yscale("log"); ax.set_xticks(range(1, 6))
        ax.yaxis.set_major_locator(matplotlib.ticker.LogLocator(subs=(1, 2, 5)))
        ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}"))
        ax.yaxis.set_minor_formatter(matplotlib.ticker.NullFormatter())
        ax.legend(loc="center right", fontsize=7)
        ax.set_xlabel("call number in one process"); ax.set_title(f"m ≈ {m} MiB", loc="left", color=TEXT)
    axes[0][0].set_ylabel("KDF time per call (s, log scale)")
    fig.subplots_adjust(top=0.82, wspace=0.3)
    fig.text(0.02, -0.10, "At 794 MiB the 4 GiB (dashed) and 8 GiB static enclaves coincide; "
             "only 8 GiB fits 3968 MiB.", color=TEXT2, fontsize=7.5)
    fig.suptitle("Static enclaves pay first touch once; EDMM pays it on every call",
                 x=0.02, ha="left", color=TEXT)
    save(fig, out, "fig6_warm")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--main", required=True)
    ap.add_argument("--followup")
    ap.add_argument("--out", default="figs")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    style()
    rows = load([a.main, a.followup])
    for f in (fig1_scaling, fig2_knee, fig3_tcontrol, fig4_perpass, fig5_threads, fig6_warm):
        f(rows, a.out)


if __name__ == "__main__":
    main()
