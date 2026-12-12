#!/usr/bin/env python3
"""Trial planner / runner / sanity-summary for the Argon2id-vs-EPC experiment.

Subcommands
  plan     build a seeded, randomized, interleaved trial list (plan.json)
  builds   print the distinct manifest builds the plan needs (shell script)
  meta     capture the environment (kernel, CPU, SGX/EPC, versions, ...)
  run      execute a plan, one fresh subprocess per trial, append JSONL
  summary  per-cell medians + cross-environment digest correctness check

Design rules (each one is a lesson from earlier phases of this project):
  * never discard a child's stderr (Phase 3b, Class 7): it is stored with
    every trial that wrote anything to it, and always for failures
  * every setting that changes a build is part of the logged plan
  * run order is randomized and interleaved across ALL cells and
    environments from a logged seed (Mytkowicz et al., ASPLOS 2009), so
    drift (thermal, neighbours, page cache) is not confounded with m or env
  * the grid is defined relative to the MEASURED EPC size, never in absolute
    MB, so RQ2 (does the knee coincide with EPC capacity?) is testable on
    whatever instance type was provisioned
  * static-mode enclave size is NOT chosen per cell. Per-cell sizing made the
    enclave size jump exactly at m/E ~ 1, confounding enclave size with m.
    A small fixed set of sizes is used instead (see static_sizes()).

2026-12-04 changes: fixed static sizes; host rusage via os.wait4 (wall time
no longer quantized by polling); plan hash stored in every record and
checked on resume; meta captures EPC size, SGX2 bit and NUMA; summary keys
cells by enclave size and prints NO DATA instead of a vacuous PASS; retried
trials are re-shuffled with a logged seed.
"""
import argparse
import glob
import hashlib
import json
import math
import os
import platform
import random
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
VENV_PY = os.path.join(HERE, "venv", "bin", "python3")
BENCH_SCRIPT = os.path.join(HERE, "bench_kdf.py")

# Fractions of the measured EPC (E). The dense band around 1.0 is where the
# model predicts a knee (m* ~ E_eff); the low end is the cache/TLB regime.
DEFAULT_RATIOS = [0.005, 0.01, 0.02, 0.05, 0.1, 0.25, 0.5, 0.75,
                  0.9, 1.0, 1.1, 1.25, 1.5]
CONTROL_RATIOS = [0.1, 0.5, 1.0, 1.5]          # where t=1 / p=1 controls run
# Absolute parameter sets from the literature (RFC 9106, OWASP, Tippe & Berner)
REFERENCE_MIB = [4, 19, 64, 2048]

ENVS = ("native", "direct", "sgx-static", "sgx-edmm")


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def round_m_kib(m_kib, p):
    """Argon2 works in 4*p-block units; use values that are exact multiples
    so requested m == effective m."""
    unit = 4 * p
    return max(8 * p, int(math.ceil(m_kib / unit)) * unit)


def pow2_gib_at_least(mib):
    gib = max(1, math.ceil(mib / 1024))
    return 1 << (gib - 1).bit_length()


def pow2_gib_below(mib):
    """Largest power-of-two GiB strictly below mib (>= 1 GiB)."""
    g = 1
    while (g * 2) * 1024 < mib:
        g *= 2
    return g


def size_mib(size):
    return int(size.rstrip("G")) * 1024


def static_sizes(a, max_m_kib):
    """Fixed static-mode enclave sizes.

    auto -> two sizes: the largest power of two strictly below E (the
    'fits-in-EPC' baseline: no paging at load) and the smallest power of two
    that holds the largest cell plus overhead (pages at load when > E).
    Cells that fit in both are run at both, which measures the enclave-size
    effect at fixed m instead of confounding it with m.
    Power of two: the SDM's ECREATE requires SECS.SIZE to be a power of two
    [verify in the current SDM, Vol. 3D]; Gramine's docs state no such rule."""
    if a.static_sizes != "auto":
        return [s.strip() for s in a.static_sizes.split(",") if s.strip()]
    small = pow2_gib_below(a.epc_mib)
    big = pow2_gib_at_least(max_m_kib / 1024 + a.overhead_mib)
    return [f"{g}G" for g in sorted({small, big})]


# ----------------------------------------------------------------- plan ----
def cmd_plan(a):
    rng = random.Random(a.seed)
    envs = [e.strip() for e in a.envs.split(",")]
    for e in envs:
        if e not in ENVS:
            sys.exit(f"unknown env {e!r}; choose from {ENVS}")

    cells = []  # (m_kib, t, p, kind)
    for r in (float(x) for x in a.ratios.split(",")):
        cells.append((round_m_kib(r * a.epc_mib * 1024, a.p), a.t, a.p, f"ratio:{r}"))
    if a.include_reference:
        for mib in REFERENCE_MIB:
            cells.append((round_m_kib(mib * 1024, a.p), a.t, a.p, f"ref:{mib}MiB"))
    if a.controls:
        ctl_ratios = [float(x) for x in a.ctl_ratios.split(",") if x.strip()]
        ctl_ts = [int(x) for x in a.ctl_t_values.split(",") if x.strip()]
        for r in ctl_ratios:
            m = round_m_kib(r * a.epc_mib * 1024, a.p)
            for tv in ctl_ts:
                if tv != a.t:
                    cells.append((m, tv, a.p, f"ctl-t{tv}:{r}"))
        for r in [float(x) for x in a.ctl_p1_ratios.split(",") if x.strip()]:
            cells.append((round_m_kib(r * a.epc_mib * 1024, 1), a.t, 1, f"ctl-p1:{r}"))
    dropped = sorted({c[3] for c in cells if c[0] / 1024 > a.max_mib})
    cells = [c for c in cells if c[0] / 1024 <= a.max_mib]
    if dropped:
        print(f"NOTE: --max-mib {a.max_mib:g} dropped cells: {', '.join(dropped)}",
              file=sys.stderr)
    seen, uniq = set(), []
    for c in cells:
        if c[:3] not in seen:
            seen.add(c[:3]); uniq.append(c)
    cells = uniq
    if not cells:
        sys.exit("no cells left after --max-mib")

    env_cap = {}
    for item in (x for x in a.env_max_mib.split(",") if x.strip()):
        k, v = item.split("=")
        if k.strip() not in ENVS:
            sys.exit(f"--env-max-mib: unknown env {k!r}")
        env_cap[k.strip()] = float(v)

    def cells_for(env):
        cap = env_cap.get(env, float("inf"))
        return [c for c in cells if c[0] / 1024 <= cap]

    for env in envs:
        cut = sorted({c[3] for c in cells} - {c[3] for c in cells_for(env)})
        if cut:
            print(f"NOTE: {env} capped at {env_cap[env]:g} MiB, dropped: {', '.join(cut)}",
                  file=sys.stderr)
    sizes = (static_sizes(a, max(c[0] for c in cells_for("sgx-static")))
             if "sgx-static" in envs and cells_for("sgx-static") else [])

    def sizes_for(env, m):
        if env == "sgx-static":
            fit = [s for s in sizes if m / 1024 + a.overhead_mib <= size_mib(s)]
            if not fit:
                sys.exit(f"no static size fits m={m} KiB (+{a.overhead_mib} MiB); "
                         f"sizes={sizes}")
            return fit
        if env == "sgx-edmm":
            return [a.edmm_enclave_size]
        return [None]

    trials = []
    for env in envs:
        cap = env_cap.get(env, float("inf"))
        for (m, t, p, kind) in cells_for(env):
            big = a.large_reps is not None and m >= a.large_from * a.epc_mib * 1024
            for size in sizes_for(env, m):
                for rep in range(a.large_reps if big else a.reps):
                    trials.append({"env": env, "m_kib": m, "t": t, "p": p,
                                   "kind": kind, "mode": "cold", "calls": 1,
                                   "rep": rep, "enclave_size": size})
        for r in (float(x) for x in a.warm_ratios.split(",") if x):
            m = round_m_kib(r * a.epc_mib * 1024, a.p)
            if m / 1024 > min(a.max_mib, cap):
                continue
            for size in sizes_for(env, m):
                for rep in range(a.warm_procs):
                    trials.append({"env": env, "m_kib": m, "t": a.t, "p": a.p,
                                   "kind": f"warm:{r}", "mode": "warm",
                                   "calls": a.warm_calls, "rep": rep,
                                   "enclave_size": size})

    rng.shuffle(trials)  # global interleave across cells AND environments
    for i, tr in enumerate(trials):
        tr["id"] = i
    plan = {"created": utcnow(), "seed": a.seed, "epc_mib": a.epc_mib,
            "static_sizes": sizes,
            "params": {k: (None if isinstance(v, float) and not math.isfinite(v) else v)
                       for k, v in vars(a).items() if k != "func"},
            "n_trials": len(trials), "trials": trials}
    with open(a.out, "w") as f:
        json.dump(plan, f, indent=1, allow_nan=False)
    dist = sorted({(t["env"], t["enclave_size"]) for t in trials}, key=str)
    print(f"{len(trials)} trials, {len(cells)} cells, seed={a.seed} -> {a.out}")
    print(f"static sizes: {sizes or '-'}; distinct builds: {len(dist)} "
          f"(run: run_bench.py builds --plan {a.out})")


# --------------------------------------------------------------- builds ----
def tag_for(env, size):
    if env == "direct":
        return "direct"
    if env == "sgx-edmm":
        return f"edmm-{size}"
    return f"static-{size}"


def cmd_builds(a):
    plan = json.load(open(a.plan))
    seen = sorted({(t["env"], t["enclave_size"]) for t in plan["trials"]
                   if t["env"] in ("direct", "sgx-static", "sgx-edmm")}, key=str)
    lines = ["#!/bin/sh", "set -e",
             "# generated by run_bench.py builds -- review before running",
             "# Class 8: venv must be created with `pip install --no-compile`",
             f"make TAG=direct MAX_THREADS={a.max_threads}"
             f"{' NO_ASLR=1' if a.no_aslr else ''}"]
    for env, size in seen:
        if env == "direct":
            continue
        edmm = "1" if env == "sgx-edmm" else "0"
        lines.append(f"make SGX=1 TAG={tag_for(env, size)} ENCLAVE_SIZE={size} "
                     f"EDMM={edmm} MAX_THREADS={a.max_threads}"
                     f"{' ENABLE_STATS=1' if a.stats else ''}"
                     f"{' NO_ASLR=1' if a.no_aslr else ''}")
    text = "\n".join(lines) + "\n"
    if a.out:
        open(a.out, "w").write(text); os.chmod(a.out, 0o755)
        print(f"wrote {a.out} ({len(seen)} distinct builds)")
    else:
        print(text)


# ----------------------------------------------------------------- meta ----
def _sh(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {"cmd": " ".join(cmd), "rc": r.returncode,
                "stdout": r.stdout.strip()[-8000:], "stderr": r.stderr.strip()[-2000:]}
    except Exception as e:  # recorded, never swallowed silently
        return {"cmd": " ".join(cmd), "error": f"{type(e).__name__}: {e}"}


def _read(path, n=8000):
    try:
        return open(path).read(n).strip()
    except Exception as e:
        return f"unreadable: {type(e).__name__}"


def cmd_meta(a):
    meta = {
        "captured": utcnow(),
        "platform": platform.platform(),
        "uname": _sh(["uname", "-a"]),
        "kernel_cmdline": _read("/proc/cmdline"),
        "os_release": _read("/etc/os-release"),
        "lscpu": _sh(["lscpu"]),
        "cpu_flags_sgx": sorted({f for line in _read("/proc/cpuinfo", 200000).splitlines()
                                 if line.startswith("flags")
                                 for f in line.split(":", 1)[1].split() if "sgx" in f}),
        "meminfo": _read("/proc/meminfo", 4000),
        "thp_enabled": _read("/sys/kernel/mm/transparent_hugepage/enabled"),
        "thp_defrag": _read("/sys/kernel/mm/transparent_hugepage/defrag"),
        "cpu_governor": _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
        "affinity": sorted(os.sched_getaffinity(0)),
        "numa": _sh(["numactl", "-H"]),
        "sgx_devices": {d: os.path.exists(d) for d in
                        ("/dev/sgx_enclave", "/dev/sgx_provision", "/dev/sgx_vepc",
                         "/dev/sgx/enclave", "/dev/isgx")},
        # EPC size: three independent sources, so a disagreement is visible.
        "dmesg_sgx": _sh(["sh", "-c", "dmesg 2>/dev/null | grep -i sgx || "
                          "journalctl -k --no-pager 2>/dev/null | grep -i sgx"]),
        "sysfs_sgx": {p: _read(p) for p in
                      glob.glob("/sys/devices/system/node/node*/x86/sgx_*")},
        "cpuid_leaf7_sgx": _sh(["sh", "-c", "cpuid -1 -l 0x7 | grep -i sgx"]),
        "cpuid_leaf12_s0": _sh(["cpuid", "-1", "-l", "0x12", "-s", "0"]),
        "cpuid_leaf12_s2": _sh(["cpuid", "-1", "-l", "0x12", "-s", "2"]),
        "is_sgx_available": _sh(["is-sgx-available"]),
        "gramine_sgx_version": _sh(["gramine-sgx", "--version"]),
        "gramine_direct_version": _sh(["gramine-direct", "--version"]),
        "dpkg_gramine": _sh(["dpkg", "-l", "gramine"]),
        "venv_python": _sh([VENV_PY, "--version"]),
        "pip_freeze": _sh([VENV_PY, "-m", "pip", "freeze", "--all"]),
        "bench_kdf_sha256": sha256_file(BENCH_SCRIPT),
        "manifests": {},
        "sigstructs": {},
        "plan_sha256": None,
    }
    for fn in sorted(os.listdir(HERE)):
        path = os.path.join(HERE, fn)
        if fn.startswith("bench-") and (fn.endswith(".manifest") or fn.endswith(".manifest.sgx")):
            meta["manifests"][fn] = sha256_file(path)
        if fn.startswith("bench-") and fn.endswith(".sig"):
            meta["sigstructs"][fn] = _sh(["gramine-sgx-sigstruct-view", path])
    if a.plan and os.path.exists(a.plan):
        meta["plan_sha256"] = sha256_file(a.plan)
    json.dump(meta, open(a.out, "w"), indent=1)
    print(f"wrote {a.out}")
    epc = meta["dmesg_sgx"].get("stdout", "")
    print("dmesg sgx lines:\n  " + ("\n  ".join(epc.splitlines()[:6]) or "(none)"))
    print("sysfs sgx:", meta["sysfs_sgx"] or "(none)")
    print("cpu sgx flags:", meta["cpu_flags_sgx"] or "(none)")


# ------------------------------------------------------------------ run ----
def build_command(trial):
    args = ["--m", str(trial["m_kib"]), "--t", str(trial["t"]),
            "--p", str(trial["p"]), "--reps", str(trial["calls"])]
    env = trial["env"]
    if env == "native":
        return [VENV_PY, BENCH_SCRIPT] + args
    tag = tag_for(env, trial["enclave_size"])
    runner = "gramine-direct" if env == "direct" else "gramine-sgx"
    # same argv convention as host_cli.py: <runner> <manifest-name> <script> args
    return [runner, f"bench-{tag}", "/bench_kdf.py"] + args


def _drain(stream, sink):
    sink.append(stream.read())


def run_one(trial, timeout):
    cmd = build_command(trial)
    rec = {"trial": trial, "cmd": cmd, "started": utcnow()}
    t0 = time.perf_counter_ns()
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                stdin=subprocess.DEVNULL, text=True, cwd=HERE,
                                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    except OSError as e:  # e.g. gramine-sgx not installed: record, don't crash the run
        rec.update(status="launch_failed", error=f"{type(e).__name__}: {e}",
                   wall_ns=time.perf_counter_ns() - t0)
        return rec
    out_buf, err_buf = [], []
    readers = [threading.Thread(target=_drain, args=(proc.stdout, out_buf)),
               threading.Thread(target=_drain, args=(proc.stderr, err_buf))]
    for th in readers:
        th.start()
    timed_out = threading.Event()

    def _kill():
        timed_out.set()
        try:
            proc.kill()
        except OSError:
            pass
    timer = threading.Timer(timeout, _kill)
    timer.start()
    # wait4 reaps the child AND returns its host-side rusage; wall time is
    # taken right after it returns, so it is not quantized by polling.
    _, wstatus, ru = os.wait4(proc.pid, 0)
    rec["wall_ns"] = time.perf_counter_ns() - t0
    timer.cancel()
    proc.returncode = os.waitstatus_to_exitcode(wstatus)  # Popen must not reap again
    for th in readers:
        th.join()
    out = "".join(out_buf); err = "".join(err_buf)
    rec["returncode"] = proc.returncode
    rec["host_rusage"] = {"utime_s": ru.ru_utime, "stime_s": ru.ru_stime,
                          "maxrss_kib": ru.ru_maxrss, "minflt": ru.ru_minflt,
                          "majflt": ru.ru_majflt, "nvcsw": ru.ru_nvcsw,
                          "nivcsw": ru.ru_nivcsw}
    status = "timeout" if timed_out.is_set() else ("ok" if proc.returncode == 0 else "error")
    if err.strip() or status != "ok":
        rec["stderr"] = err[-6000:]
    if status == "ok":
        lines = [l for l in out.splitlines() if l.strip()]
        try:
            rec["result"] = json.loads(lines[-1])
            if len(lines) != 1:
                rec["stdout_extra_lines"] = len(lines) - 1  # contract violation, surfaced
        except Exception as e:
            status = "bad_output"
            rec["error"] = f"{type(e).__name__}: {e}"
            rec["stdout"] = out[-4000:]
    else:
        rec["stdout"] = out[-2000:]
    rec["status"] = status
    return rec


def cmd_run(a):
    plan = json.load(open(a.plan))
    plan_hash = sha256_file(a.plan)
    done = {}
    if os.path.exists(a.out):
        for n, line in enumerate(open(a.out), 1):
            r = json.loads(line)
            if r.get("plan_sha256") != plan_hash:
                sys.exit(f"{a.out} line {n} was recorded against a different plan "
                         f"({r.get('plan_sha256')!r} != {plan_hash!r}); refusing to mix. "
                         "Use a new --out file.")
            done[r["trial"]["id"]] = r["status"]
    todo = [t for t in plan["trials"] if t["id"] not in done]
    retries = [t for t in plan["trials"]
               if a.retry_failed and t["id"] in done and done[t["id"]] != "ok"]
    if retries:
        # Retries necessarily run after the main sequence; shuffle them with a
        # logged seed so they are at least not in plan order. Report this.
        rseed = a.retry_seed if a.retry_seed is not None else plan["seed"] + 1
        random.Random(rseed).shuffle(retries)
        print(f"{len(retries)} failed trials will be retried (seed {rseed})", file=sys.stderr)
    todo += retries
    if a.envs:
        keep = set(a.envs.split(","))
        todo = [t for t in todo if t["env"] in keep]
    if a.limit:
        todo = todo[: a.limit]
    print(f"{len(todo)} trials to run ({len(done)} already recorded)", file=sys.stderr)
    order0 = sum(1 for _ in open(a.out)) if os.path.exists(a.out) else 0
    with open(a.out, "a") as f:
        for i, tr in enumerate(todo):
            rec = run_one(tr, a.timeout)
            rec["order"] = order0 + i
            rec["plan_sha256"] = plan_hash
            rec["retry"] = tr["id"] in done
            f.write(json.dumps(rec) + "\n"); f.flush()
            msg = (f"[{i + 1}/{len(todo)}] id={tr['id']} {tr['env']} "
                   f"{tr['enclave_size'] or ''} m={tr['m_kib']} t={tr['t']} p={tr['p']} "
                   f"-> {rec['status']} {rec['wall_ns'] / 1e9:.2f}s")
            if rec["status"] != "ok":
                msg += f": {(rec.get('stderr') or rec.get('error') or '')[-300:]!r}"
            print(msg, file=sys.stderr)
            if a.cooldown:
                time.sleep(a.cooldown)


# -------------------------------------------------------------- summary ----
def cmd_summary(a):
    rows = [json.loads(l) for l in open(a.results)]
    if a.latest_attempt:  # when a trial was retried, keep only its last record
        last = {}
        for r in rows:
            last[r["trial"]["id"]] = r
        rows = list(last.values())
    bad = [r for r in rows if r["status"] != "ok"]
    ok = [r for r in rows if r["status"] == "ok"]
    print(f"{len(rows)} records, {len(ok)} ok, {len(bad)} not ok "
          f"({', '.join(sorted({r['status'] for r in bad})) or '-'})")
    if not ok:
        print("digest check: NO DATA (no successful trials)")
        return 1

    digests = {}
    for r in ok:
        k = (r["trial"]["m_kib"], r["trial"]["t"], r["trial"]["p"])
        digests.setdefault(k, set()).add(r["result"]["digest"])
        if not r["result"]["digest_consistent"]:
            digests[k].add("INCONSISTENT-WITHIN-PROCESS")
    mism = {k: v for k, v in digests.items() if len(v) != 1}
    envs_seen = sorted({r["trial"]["env"] for r in ok})
    print(f"digest check over envs {envs_seen}: "
          + ("PASS" if not mism else f"FAIL {mism}"))

    if a.reference:
        try:
            from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
            sys.path.insert(0, HERE)
            from bench_kdf import PASSWORD, SALT, HASH_LEN
            n_ref = 0
            for (m, t, p), ds in sorted(digests.items()):
                if m > a.reference_max_kib:
                    continue
                ref = Argon2id(salt=SALT, length=HASH_LEN, iterations=t, lanes=p,
                               memory_cost=m).derive(PASSWORD).hex()
                n_ref += 1
                if ds != {ref}:
                    print(f"  REFERENCE MISMATCH at m={m} t={t} p={p}: {ds} vs {ref}")
            print(f"reference check (OpenSSL Argon2id): {n_ref} cells compared")
        except Exception as e:
            print(f"reference check skipped: {type(e).__name__}: {e}")

    cells = {}
    for r in ok:
        if r["trial"]["mode"] != "cold":
            continue
        t = r["trial"]
        cells.setdefault((t["env"], t["enclave_size"] or "-", t["m_kib"], t["t"], t["p"]),
                         []).append((r["result"]["kdf_ns"][0] / 1e6, r["wall_ns"] / 1e6))
    print(f"{'env':<11}{'encl':>8}{'m_MiB':>10}{'t':>3}{'p':>3}{'n':>4}"
          f"{'kdf_med_ms':>12}{'kdf_MAD':>9}{'wall_med_ms':>13}")
    for k in sorted(cells, key=lambda k: (k[0], k[1], k[3], k[4], k[2])):
        kd = [x[0] for x in cells[k]]; wl = [x[1] for x in cells[k]]
        med = statistics.median(kd)
        mad = statistics.median(abs(x - med) for x in kd)
        print(f"{k[0]:<11}{k[1]:>8}{k[2] / 1024:>10.1f}{k[3]:>3}{k[4]:>3}{len(kd):>4}"
              f"{med:>12.1f}{mad:>9.1f}{statistics.median(wl):>13.1f}")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("plan"); p.set_defaults(func=cmd_plan)
    p.add_argument("--epc-mib", type=float, required=True,
                   help="MEASURED EPC size of this VM in MiB (not the datasheet value)")
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--reps", type=int, default=20, help="cold trials per (env, size, cell)")
    p.add_argument("--large-from", type=float, default=0.9,
                   help="cells with m >= this fraction of EPC use --large-reps")
    p.add_argument("--large-reps", type=int, default=None,
                   help="reduced cold repetitions for large cells (size it from "
                        "pilot variance, Kalibera & Jones 2013; default: same as --reps)")
    p.add_argument("--envs", default="native,direct,sgx-static,sgx-edmm")
    p.add_argument("--t", type=int, default=3)
    p.add_argument("--p", type=int, default=4)
    p.add_argument("--ratios", default=",".join(map(str, DEFAULT_RATIOS)))
    p.add_argument("--max-mib", type=float, default=float("inf"),
                   help="cap on m (MiB): usable non-EPC RAM minus headroom")
    p.add_argument("--env-max-mib", default="",
                   help='per-environment cap on m, e.g. "native=4700,direct=4700,sgx-static=7300" '
                        "(Case B: EPC carved out of RAM)")
    p.add_argument("--include-reference", action="store_true",
                   help="add RFC 9106 / OWASP / common-deployment absolute points")
    p.add_argument("--controls", action="store_true", help="add t and p=1 controls")
    p.add_argument("--ctl-ratios", default=",".join(map(str, CONTROL_RATIOS)),
                   help="ratios at which the t controls run")
    p.add_argument("--ctl-t-values", default="1",
                   help='time costs for the t controls, e.g. "1,2" (the main --t is skipped)')
    p.add_argument("--ctl-p1-ratios", default=",".join(map(str, CONTROL_RATIOS)),
                   help="ratios at which the p=1 control runs")
    p.add_argument("--warm-ratios", default="0.1,1.0", help="empty string disables")
    p.add_argument("--warm-calls", type=int, default=10)
    p.add_argument("--warm-procs", type=int, default=3)
    p.add_argument("--overhead-mib", type=float, default=512,
                   help="non-KDF enclave memory (interpreter, libs, stacks); calibrate")
    p.add_argument("--static-sizes", default="auto",
                   help='"auto" or a comma list such as "4G,16G"')
    p.add_argument("--edmm-enclave-size", default="default",
                   help='"default" omits sgx.enclave_size (Gramine default with EDMM)')
    p.add_argument("--out", default="plan.json")

    p = sub.add_parser("builds"); p.set_defaults(func=cmd_builds)
    p.add_argument("--plan", default="plan.json")
    p.add_argument("--max-threads", type=int, default=32,
                   help="same value in both SGX arms so they differ only in EDMM")
    p.add_argument("--stats", action="store_true", help="build with sgx.enable_stats")
    p.add_argument("--no-aslr", action="store_true",
                   help="build every Gramine arm with loader.insecure__disable_aslr = true")
    p.add_argument("--out")

    p = sub.add_parser("meta"); p.set_defaults(func=cmd_meta)
    p.add_argument("--plan"); p.add_argument("--out", default="meta.json")

    p = sub.add_parser("run"); p.set_defaults(func=cmd_run)
    p.add_argument("--plan", default="plan.json")
    p.add_argument("--out", default="results.jsonl")
    p.add_argument("--envs", help="comma list to restrict this invocation")
    p.add_argument("--limit", type=int)
    p.add_argument("--timeout", type=float, default=1800)
    p.add_argument("--cooldown", type=float, default=0.0)
    p.add_argument("--retry-failed", action="store_true")
    p.add_argument("--retry-seed", type=int)

    p = sub.add_parser("summary"); p.set_defaults(func=cmd_summary)
    p.add_argument("--results", default="results.jsonl")
    p.add_argument("--latest-attempt", action="store_true",
                   help="count only the last record of each trial id")
    p.add_argument("--reference", action="store_true",
                   help="also check digests against OpenSSL's Argon2id (cryptography>=44)")
    p.add_argument("--reference-max-kib", type=int, default=1 << 20)

    a = ap.parse_args()
    sys.exit(a.func(a) or 0)


if __name__ == "__main__":
    main()
