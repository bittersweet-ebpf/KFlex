#!/usr/bin/env python3
"""
Single-core Vanilla Redis vs eBPF vs Aegean benchmark.

This machine is the server. Client load generation uses memtier_benchmark
over SSH. Run as a normal user (not sudo); privileged server steps
self-elevate.

  python3 bench.py --exp get
  python3 bench.py --exp rw
  python3 bench.py --exp get --val-sizes 8,16,32,64,128,256
"""
from __future__ import print_function

import argparse
import getpass
import json
import os
import shlex
import signal
import subprocess
import sys
import time

try:
    import yaml
except ImportError:
    yaml = None

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, "..", ".."))
CONFIG_PATH = os.path.join(ROOT_DIR, "config.yaml")
PROJECT_CONFIG_PATH = os.path.join(SCRIPT_DIR, "config.yaml")
RESULTS_DIR = os.path.join(SCRIPT_DIR, "results")
RESULTS_PATH = os.path.join(RESULTS_DIR, "results.json")

SERVER_NIC = "eth1"
CLIENT_NIC = "eth1"
REDIS_PORT = 6379
SYSTEMS = ("vanilla", "ebpf", "aegean")
SYS_LABELS = {
    "vanilla": "Vanilla Redis",
    "ebpf": "eBPF Redis cache",
    "aegean": "Aegean Redis cache",
}

REDIS_PLAIN_SH = os.path.join(SCRIPT_DIR, "run_redis.sh")
REDIS_TLS_SH = os.path.join(SCRIPT_DIR, "redis", "run.sh")
REDIS_OPENSSL_CONF = os.path.join(SCRIPT_DIR, "redis", "openssl-ktls.cnf")
EBPF_CACHE = os.path.join(SCRIPT_DIR, "ebpf", "redis_cache")
EBPF_OBJ = os.path.join(SCRIPT_DIR, "ebpf", "redis_kern.o")
EBPF_KO = os.path.join(SCRIPT_DIR, "ebpf", "build", "redis_ktls.ko")
EBPF_STATS_PATH = "/sys/kernel/debug/ebpf_redis/stats"
EBPF_LOG = "/tmp/kflex_ebpf_redis.log"
RUNTIME_KO = os.path.join(ROOT_DIR, "runtime", "build", "core", "aegean_rt.ko")
STREAM_HOOK_KO = os.path.join(SCRIPT_DIR, "aegean", "hook", "build", "kflex_stream_hook.ko")
AEGEAN_REDIS_KO = os.path.join(SCRIPT_DIR, "aegean", "build", "redis_aegean.ko")
STATE_FILE = "/tmp/kflex_bench_state.json"
AEGEAN_STATS_PATH = "/sys/kernel/debug/aegean_redis/stats"
REDIS_CLI_TLS = [
    "redis-cli", "--tls", "--insecure",
    "--tls-ciphers", "AES128-GCM-SHA256",
]
MEMTIER_TLS = [
    "--tls",
    "--tls-skip-verify",
    "--tls-protocols=TLSv1.2",
]


def load_config():
    cfg = {}
    if yaml is not None and os.path.isfile(CONFIG_PATH):
        with open(CONFIG_PATH) as f:
            cfg = yaml.safe_load(f) or {}
    return cfg


def load_project_config():
    cfg = {}
    if yaml is not None and os.path.isfile(PROJECT_CONFIG_PATH):
        with open(PROJECT_CONFIG_PATH) as f:
            cfg = yaml.safe_load(f) or {}
    return cfg


def parse_exp_list(spec):
    experiments = []
    if spec is None:
        return experiments
    parts = spec if isinstance(spec, (list, tuple)) else str(spec).split(",")
    for part in parts:
        name = str(part).strip()
        if not name:
            continue
        if name not in ("get", "rw"):
            raise SystemExit("unknown experiment '%s' in config.yaml" % name)
        experiments.append(name)
    return experiments


def apply_bench_config(args, bench_cfg):
    bench_cfg = bench_cfg or {}
    if not isinstance(bench_cfg, dict):
        raise SystemExit("config.yaml bench must be a mapping of parameter names")

    defaults = {
        "duration": 10.0,
        "workers": 8,
        "conns": 4,
        "pipeline": 1,
        "keys": 1000,
        "val_size": 64,
        "key_prefix": "memtier-",
        "dist": "gaussian",
        "proto": "tcp",
    }
    aliases = {
        "threads": "workers",
        "clients": "conns",
        "key_maximum": "keys",
        "data_size": "val_size",
        "key-prefix": "key_prefix",
        "val-size": "val_size",
    }
    normalized = {}
    for key, value in bench_cfg.items():
        normalized[aliases.get(key, key)] = value

    for key, fallback in defaults.items():
        if getattr(args, key, None) is None:
            setattr(args, key, normalized.get(key, fallback))

    experiments = [args.exp] if args.exp else parse_exp_list(normalized.get("exp"))
    if not experiments:
        experiments = ["get"]
    if args.systems is None and normalized.get("systems") is not None:
        args.systems = normalized.get("systems")
    return experiments


def save_results(project_cfg, exp, args, records):
    os.makedirs(RESULTS_DIR, exist_ok=True)
    payload = {}
    if os.path.isfile(RESULTS_PATH):
        try:
            with open(RESULTS_PATH) as f:
                payload = json.load(f) or {}
        except Exception:
            payload = {}
    payload["project"] = project_cfg.get("project")
    payload["venue"] = project_cfg.get("venue")
    payload["paper"] = project_cfg.get("paper")
    payload["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    runs = payload.get("runs") or {}
    slim_records = []
    for rec in records:
        slim_records.append({
            "system": rec["system"],
            "set_ratio": rec["set_ratio"],
            "val_size": rec.get("val_size", args.val_size),
            "rps": rec["rps"],
            "requests": rec["requests"],
            "gets": rec["gets"],
            "sets": rec["sets"],
            "errors": rec["errors"],
            "timeouts": rec["timeouts"],
            "lat_avg_us": rec["lat_avg_us"],
            "lat_p50_us": rec["lat_p50_us"],
            "lat_p99_us": rec["lat_p99_us"],
            "lat_p999_us": rec["lat_p999_us"],
        })
    runs[exp] = {
        "duration": args.duration,
        "workers": args.workers,
        "conns": args.conns,
        "pipeline": args.pipeline,
        "keys": args.keys,
        "val_size": args.val_size,
        "val_sizes": list(getattr(args, "val_sizes", [args.val_size])),
        "key_prefix": args.key_prefix,
        "proto": args.proto,
        "systems": list(args.systems),
        "records": slim_records,
    }
    payload["runs"] = runs
    with open(RESULTS_PATH, "w") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print("[bench] wrote %s (%s)" % (RESULTS_PATH, exp))


def run(cmd, check=True, capture=True):
    r = subprocess.run(
        cmd,
        shell=isinstance(cmd, str),
        universal_newlines=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
    )
    if check and r.returncode != 0:
        raise RuntimeError("Command failed (%s): %s\n%s" % (r.returncode, cmd, r.stdout or ""))
    return r


def pid_alive(pid):
    if not pid:
        return False
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False


def load_state():
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE) as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def save_state(state):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)


def lsmod_has(mod_name):
    try:
        with open("/proc/modules") as f:
            for line in f:
                if line.split(" ", 1)[0] == mod_name:
                    return True
    except OSError:
        pass
    return False


def stop_pid(pid, sig=signal.SIGINT, wait_s=5.0):
    if not pid or not pid_alive(pid):
        return
    os.kill(int(pid), sig)
    deadline = time.time() + wait_s
    while time.time() < deadline:
        if not pid_alive(pid):
            return
        time.sleep(0.1)
    if pid_alive(pid):
        os.kill(int(pid), signal.SIGKILL)


def ebpf_off(state):
    pid = state.get("ebpf_pid")
    if pid_alive(pid):
        print("[server] Stopping sockmap Redis cache ...")
        stop_pid(pid)
    if lsmod_has("redis_ktls"):
        print("[server] Unloading redis_ktls.ko ...")
        run("rmmod redis_ktls")
    state["ebpf_pid"] = None
    save_state(state)


def aegean_off(state, unload_core=False):
    if lsmod_has("redis_aegean"):
        print("[server] Unloading redis_aegean.ko ...")
        run("rmmod redis_aegean")
    if lsmod_has("kflex_stream_hook") and (
            unload_core or state.get("hook_loaded_by_bench")):
        print("[server] Unloading kflex_stream_hook.ko ...")
        run("rmmod kflex_stream_hook")
        state["hook_loaded_by_bench"] = False
    if unload_core and lsmod_has("aegean_rt") and state.get("runtime_loaded_by_bench"):
        print("[server] Unloading aegean_rt.ko ...")
        run("rmmod aegean_rt")
        state["runtime_loaded_by_bench"] = False
    state["aegean_enabled"] = False
    save_state(state)


def cache_off(state, unload_core=False):
    ebpf_off(state)
    aegean_off(state, unload_core=unload_core)
    state["mode"] = "vanilla"
    save_state(state)


def ebpf_on(state):
    cache_off(state)
    proto = state.get("proto") or "tcp"
    if proto == "tls":
        if not os.path.exists(EBPF_KO):
            raise RuntimeError("eBPF kTLS cache missing; run ./compile.sh ebpf")
        print("[server] Loading eBPF Redis kTLS cache ...")
        run("insmod %s port=%d" % (EBPF_KO, REDIS_PORT))
        state["mode"] = "ebpf"
        save_state(state)
        print("[server] eBPF Redis cache is ON (port=%d)" % REDIS_PORT)
        return
    if not os.path.exists(EBPF_CACHE) or not os.path.exists(EBPF_OBJ):
        raise RuntimeError("eBPF sockmap cache missing; run ./compile.sh ebpf")
    print("[server] Loading sockmap Redis cache ...")
    logf = open(EBPF_LOG, "w")
    proc = subprocess.Popen(
        [EBPF_CACHE, EBPF_OBJ, "/sys/fs/cgroup"],
        stdout=logf,
        stderr=subprocess.STDOUT,
        preexec_fn=os.setpgrp,
    )
    time.sleep(0.4)
    if proc.poll() is not None:
        logf.close()
        raise RuntimeError("redis_cache failed to start; see %s" % EBPF_LOG)
    state["ebpf_pid"] = proc.pid
    state["mode"] = "ebpf"
    save_state(state)
    print("[server] eBPF Redis cache is ON (port=%d, pid=%d)" % (REDIS_PORT, proc.pid))


def aegean_on(state):
    cache_off(state)
    proto = state.get("proto") or "tcp"
    if proto == "tls":
        raise RuntimeError("Aegean Redis cache currently supports plaintext TCP only")
    if not os.path.exists(RUNTIME_KO):
        raise RuntimeError("aegean_rt.ko not found: %s (run make -C ../../runtime core)" % RUNTIME_KO)
    if not os.path.exists(STREAM_HOOK_KO):
        raise RuntimeError("kflex_stream_hook.ko not found: %s (run ./compile.sh aegean)" % STREAM_HOOK_KO)
    if not os.path.exists(AEGEAN_REDIS_KO):
        raise RuntimeError("redis_aegean.ko not found: %s (run ./compile.sh aegean)" % AEGEAN_REDIS_KO)
    if not lsmod_has("aegean_rt"):
        print("[server] Loading %s ..." % RUNTIME_KO)
        run("insmod %s" % RUNTIME_KO)
        state["runtime_loaded_by_bench"] = True
    if not lsmod_has("kflex_stream_hook"):
        print("[server] Loading %s ..." % STREAM_HOOK_KO)
        run("insmod %s" % STREAM_HOOK_KO)
        state["hook_loaded_by_bench"] = True
    print("[server] Loading %s (port=%d) ..." % (AEGEAN_REDIS_KO, REDIS_PORT))
    run("insmod %s port=%d" % (AEGEAN_REDIS_KO, REDIS_PORT))
    state["aegean_enabled"] = True
    state["mode"] = "aegean"
    save_state(state)
    print("[server] Aegean Redis cache is ON (port=%d)" % REDIS_PORT)


def cmd_start(listen, proto="tcp"):
    state = load_state()
    cache_off(state)
    proto = proto or "tcp"
    print("[server] Starting Redis on %s:%d proto=%s ..." % (listen, REDIS_PORT, proto))
    run([REDIS_TLS_SH, "stop"], check=False)
    run([REDIS_PLAIN_SH, "stop"], check=False)
    if proto == "tls":
        run([REDIS_TLS_SH, "start"])
    else:
        run([REDIS_PLAIN_SH, "start"])
    state["listen"] = listen
    state["proto"] = proto
    state["mode"] = "vanilla"
    save_state(state)


def cmd_mode(mode):
    state = load_state()
    if mode == "off" or mode == "vanilla":
        cache_off(state)
        print("[server] cache is OFF")
    elif mode == "ebpf":
        ebpf_on(state)
    elif mode == "aegean":
        aegean_on(state)
    else:
        raise RuntimeError("unknown mode %s" % mode)


def cmd_flush(listen):
    state = load_state()
    proto = state.get("proto") or "tcp"
    env = os.environ.copy()
    if proto == "tls":
        env["OPENSSL_CONF"] = REDIS_OPENSSL_CONF
        cmd = REDIS_CLI_TLS + ["-h", listen, "-p", str(REDIS_PORT), "FLUSHDB"]
    else:
        cmd = ["redis-cli", "-h", listen, "-p", str(REDIS_PORT), "FLUSHDB"]
    r = subprocess.run(
        cmd,
        universal_newlines=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
    )
    if r.returncode != 0:
        raise RuntimeError("FLUSHDB failed: %s" % (r.stdout or ""))


def cmd_stats():
    state = load_state()
    mode = state.get("mode")
    if mode == "aegean" and os.path.exists(AEGEAN_STATS_PATH):
        print(open(AEGEAN_STATS_PATH).read().rstrip())
        return
    if mode == "ebpf" and (state.get("proto") or "tcp") == "tls" and os.path.exists(EBPF_STATS_PATH):
        print(open(EBPF_STATS_PATH).read().rstrip())
        return
    if mode == "ebpf" and pid_alive(state.get("ebpf_pid")):
        try:
            os.kill(int(state["ebpf_pid"]), signal.SIGUSR1)
            time.sleep(0.2)
        except OSError:
            pass
        if os.path.exists(EBPF_LOG):
            text = open(EBPF_LOG).read()
            lines = [ln for ln in text.splitlines() if ln.startswith("STAT ")]
            if lines:
                print("\n".join(lines[-9:]))
                return
    print("[server] No cache stats available.")


def cmd_stop():
    state = load_state()
    cache_off(state, unload_core=True)
    print("[server] Stopping Redis ...")
    run([REDIS_TLS_SH, "stop"], check=False)
    run([REDIS_PLAIN_SH, "stop"], check=False)
    save_state(state)
    print("[server] Stopped.")


def sudo_ctl(args_list):
    cmd = ["sudo", sys.executable, os.path.abspath(__file__), "--ctl"] + args_list
    r = run(cmd)
    if r.stdout:
        sys.stdout.write(r.stdout)
        sys.stdout.flush()
    return r.stdout or ""


def ssh_base(args):
    cmd = [
        "ssh",
        "-p", str(args.client_port),
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=8",
    ]
    if args.ssh_key:
        cmd += ["-i", args.ssh_key]
    cmd.append("%s@%s" % (args.client_user, args.client))
    return cmd


def memtier_ratio(set_ratio):
    set_pct = int(round(float(set_ratio) * 100))
    get_pct = 100 - set_pct
    if set_pct <= 0:
        return "0:1"
    if get_pct <= 0:
        return "1:0"
    return "%d:%d" % (set_pct, get_pct)


def parse_memtier(output, duration):
    rows = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 8:
            continue
        kind = parts[0]
        if kind not in ("Sets", "Gets", "Totals"):
            continue
        try:
            rows[kind] = {
                "ops": float(parts[1]),
                "avg_ms": None if parts[4] == "---" else float(parts[4]),
                "p50_ms": None if parts[5] == "---" else float(parts[5]),
                "p99_ms": None if parts[6] == "---" else float(parts[6]),
                "p999_ms": None if parts[7] == "---" else float(parts[7]),
            }
        except ValueError:
            continue
    totals = rows.get("Totals")
    if not totals:
        raise RuntimeError("failed to parse memtier output:\n%s" % output)
    gets = rows.get("Gets") or {}
    sets = rows.get("Sets") or {}
    rps = totals["ops"]
    requests = int(round(rps * float(duration)))
    get_rps = gets.get("ops") or 0.0
    set_rps = sets.get("ops") or 0.0

    def ms_to_us(val):
        return 0.0 if val is None else float(val) * 1000.0

    return {
        "rps": rps,
        "requests": requests,
        "gets": int(round(get_rps * float(duration))),
        "sets": int(round(set_rps * float(duration))),
        "errors": 0,
        "timeouts": 0,
        "lat_avg_us": ms_to_us(totals["avg_ms"]),
        "lat_p50_us": ms_to_us(totals["p50_ms"]),
        "lat_p95_us": ms_to_us(totals["p99_ms"]),
        "lat_p99_us": ms_to_us(totals["p99_ms"]),
        "lat_p999_us": ms_to_us(totals["p999_ms"]),
    }


def run_memtier(args, extra):
    remote = "memtier_benchmark " + " ".join(shlex.quote(a) for a in extra)
    print("[client] SSH -> %s@%s:%s nic=%s targeting %s:%d" % (
        args.client_user, args.client, args.client_port, CLIENT_NIC, args.server, REDIS_PORT))
    r = subprocess.run(
        ssh_base(args) + [remote],
        universal_newlines=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    if r.returncode != 0:
        raise RuntimeError("client memtier failed (rc=%s)\n%s" % (r.returncode, r.stdout))
    return r.stdout or ""


def preload_keys(args):
    extra = [
        "-s", args.server,
        "-p", str(REDIS_PORT),
        "--protocol=redis",
        "-t", str(args.workers),
        "-c", str(args.conns),
        "--pipeline=1",
        "-d", str(args.val_size),
        "--key-prefix", args.key_prefix,
        "--key-minimum", "1",
        "--key-maximum", str(args.keys),
        "--ratio", "1:0",
        "--key-pattern", "P:P",
        "--hide-histogram",
        "-n", "allkeys",
    ]
    if args.proto == "tls":
        extra += MEMTIER_TLS
    print("[client] Preloading %d keys (%dB values) ..." % (args.keys, args.val_size))
    run_memtier(args, extra)


def run_client_once(args, set_ratio):
    pattern = "G:G" if args.dist == "gaussian" else "R:R"
    extra = [
        "-s", args.server,
        "-p", str(REDIS_PORT),
        "--protocol=redis",
        "-t", str(args.workers),
        "-c", str(args.conns),
        "--pipeline", str(args.pipeline),
        "-d", str(args.val_size),
        "--key-prefix", args.key_prefix,
        "--key-minimum", "1",
        "--key-maximum", str(args.keys),
        "--ratio", memtier_ratio(set_ratio),
        "--key-pattern", pattern,
        "--distinct-client-seed",
        "--hide-histogram",
        "--test-time", str(int(args.duration) if float(args.duration).is_integer() else args.duration),
    ]
    if args.proto == "tls":
        extra += MEMTIER_TLS
    out = run_memtier(args, extra)
    for line in out.splitlines():
        print(line)
    return parse_memtier(out, args.duration)


def build_plan(exp, systems):
    points = []
    if exp == "get":
        points.append((0.0,))
    elif exp == "rw":
        for sr in (0.0, 0.1, 0.5, 0.9):
            points.append((sr,))
    else:
        raise ValueError("unknown experiment %s" % exp)
    plan = []
    for sys_name in systems:
        for (sr,) in points:
            plan.append((sys_name, sr))
    return plan


def format_markdown(records, args):
    lines = []
    lines.append("# KFlex Redis Benchmark Results (`%s`)" % args.exp)
    lines.append("")
    lines.append(
        "- **Server**: `%s:%d` (`%s`, 1 core) | **Client**: `%s` (`%s`, proto=%s, workers=%d, conns=%d, pipeline=%d, duration=%.1fs)"
        % (args.server, REDIS_PORT, SERVER_NIC, args.client, CLIENT_NIC, args.proto,
           args.workers, args.conns, args.pipeline, args.duration)
    )
    lines.append("")
    by_key = {(round(r["set_ratio"], 4), r["system"]): r for r in records}

    val_sizes = sorted({int(r.get("val_size", args.val_size)) for r in records})
    if args.exp == "get" and len(val_sizes) > 1:
        lines.append("## Single-Core Pure GET Value-Size Sweep")
        lines.append("")
        header = ["Value (B)"] + ["%s (MOPS)" % SYS_LABELS[s] for s in args.systems]
        lines.append("| " + " | ".join(header) + " |")
        lines.append("| " + " | ".join([":---:"] * len(header)) + " |")
        by_size = {(int(r.get("val_size", args.val_size)), r["system"]): r for r in records}
        for vs in val_sizes:
            row = [str(vs)]
            for sys_name in args.systems:
                rec = by_size.get((vs, sys_name))
                row.append("%.3f" % (rec["rps"] / 1e6) if rec else "-")
            lines.append("| " + " | ".join(row) + " |")
        lines.append("")
    elif args.exp == "get":
        lines.append("## Single-Core Pure GET")
        lines.append("")
        lines.append("| System | Throughput (MOPS) | P50 (us) | P99 (us) |")
        lines.append("| :--- | :---: | :---: | :---: |")
        vanilla = by_key.get((0.0, "vanilla"))
        for sys_name in args.systems:
            rec = by_key.get((0.0, sys_name))
            if not rec:
                continue
            lines.append("| %s | %.3f | %.1f | %.1f |" % (
                SYS_LABELS[sys_name], rec["rps"] / 1e6, rec["lat_p50_us"], rec["lat_p99_us"]))
        if vanilla and vanilla["rps"] > 0:
            lines.append("")
            for sys_name in args.systems:
                rec = by_key.get((0.0, sys_name))
                if sys_name == "vanilla" or not rec:
                    continue
                lines.append("%s / Vanilla = **%.2fx**" % (
                    SYS_LABELS[sys_name], rec["rps"] / vanilla["rps"]))
        lines.append("")
    else:
        lines.append("## Read/Write Ratio Sweep (1 core, Redis TCP)")
        lines.append("")
        header = ["GET:SET"] + ["%s (MOPS)" % SYS_LABELS[s] for s in args.systems]
        lines.append("| " + " | ".join(header) + " |")
        lines.append("| " + " | ".join([":---:"] * len(header)) + " |")
        for sr in (0.0, 0.1, 0.5, 0.9):
            g_pct = int(round((1.0 - sr) * 100))
            s_pct = int(round(sr * 100))
            row = ["%d:%d" % (g_pct, s_pct)]
            for sys_name in args.systems:
                rec = by_key.get((sr, sys_name))
                row.append("%.3f" % (rec["rps"] / 1e6) if rec else "-")
            lines.append("| " + " | ".join(row) + " |")
        lines.append("")

    lines.append("## Detailed Metrics")
    lines.append("")
    lines.append("| System | SET Ratio | Throughput (MOPS) | Gets | Sets | P50 (us) | P99 (us) |")
    lines.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |")
    for r in records:
        lines.append("| %s | %.2f | %.3f | %s | %s | %.1f | %.1f |" % (
            SYS_LABELS[r["system"]], r["set_ratio"], r["rps"] / 1e6,
            r["gets"], r["sets"], r["lat_p50_us"], r["lat_p99_us"]))
    lines.append("")
    return "\n".join(lines)


def parse_ctl(argv):
    p = argparse.ArgumentParser(prog="bench.py --ctl")
    p.add_argument("action", choices=["start", "mode", "flush", "stats", "stop"])
    p.add_argument("mode", nargs="?", default=None)
    p.add_argument("--listen", default=None)
    p.add_argument("--proto", choices=["tcp", "tls"], default="tcp")
    return p.parse_args(argv)


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "--ctl":
        if os.geteuid() != 0:
            os.execvp("sudo", ["sudo", sys.executable] + sys.argv)
        ctl = parse_ctl(sys.argv[2:])
        listen = ctl.listen or load_config().get("server_ip")
        if ctl.action == "start":
            cmd_start(listen, ctl.proto)
        elif ctl.action == "mode":
            cmd_mode(ctl.mode or "off")
        elif ctl.action == "flush":
            cmd_flush(listen)
        elif ctl.action == "stats":
            cmd_stats()
        elif ctl.action == "stop":
            cmd_stop()
        return

    cfg = load_config()
    project_cfg = load_project_config()
    p = argparse.ArgumentParser(description="Vanilla vs eBPF vs Aegean Redis benchmark")
    p.add_argument("--exp", choices=["get", "rw"], default=None,
                   help="get: 1-core pure GET; rw: 1-core SET ratio sweep")
    p.add_argument("--server", default=cfg.get("server_ip"), help="Server IP (default: config.yaml)")
    p.add_argument("--client", default=cfg.get("client_ip"), help="Client IP (default: config.yaml)")
    p.add_argument("--client-port", type=int, default=int(cfg.get("client_port") or 36000))
    p.add_argument("--client-user", default=getpass.getuser())
    p.add_argument("--ssh-key", default=None)
    p.add_argument("--workers", type=int, default=None)
    p.add_argument("--conns", type=int, default=None)
    p.add_argument("--pipeline", type=int, default=None)
    p.add_argument("--duration", type=float, default=None)
    p.add_argument("--keys", type=int, default=None)
    p.add_argument("--val-size", type=int, default=None)
    p.add_argument("--key-prefix", default=None)
    p.add_argument("--dist", choices=["gaussian", "uniform"], default=None)
    p.add_argument("--systems", default=None,
                   help="Comma-separated systems: vanilla,ebpf,aegean")
    p.add_argument("--proto", choices=["tcp", "tls"], default=None,
                   help="tcp: plaintext Redis; tls: Redis with kTLS")
    p.add_argument("--val-sizes", default=None,
                   help="Comma-separated value sizes for a -d sweep, e.g. 8,16,32,64,128,256")
    p.add_argument("--no-stop", action="store_true")
    args = p.parse_args()
    experiments = apply_bench_config(args, project_cfg.get("bench"))
    systems_override = args.systems

    if not args.server or not args.client:
        raise SystemExit("server/client IP missing; set config.yaml or pass --server/--client")

    if os.geteuid() == 0:
        print("[bench] Note: running as root; SSH to client may need --client-user.")

    for exp in experiments:
        args.exp = exp
        if systems_override:
            args.systems = systems_override
        else:
            args.systems = "vanilla,ebpf,aegean"
        if isinstance(args.systems, str):
            args.systems = [s.strip() for s in args.systems.split(",") if s.strip()]
        for s in args.systems:
            if s not in SYSTEMS:
                raise SystemExit("unknown system '%s' (expected %s)" % (s, ",".join(SYSTEMS)))

        if args.val_sizes:
            args.val_sizes = [int(x) for x in str(args.val_sizes).split(",") if x.strip()]
        else:
            args.val_sizes = [int(args.val_size)]
        plan = build_plan(args.exp, args.systems)
        print("[bench] exp=%s proto=%s server=%s:%d nic=%s client=%s nic=%s runs=%d duration=%.1fs val_sizes=%s" % (
            args.exp, args.proto, args.server, REDIS_PORT, SERVER_NIC, args.client, CLIENT_NIC,
            len(plan) * len(args.val_sizes), args.duration,
            ",".join(str(v) for v in args.val_sizes)))

        records = []
        started = False
        cur_sys = None
        run_idx = 0
        total_runs = len(plan) * len(args.val_sizes)
        try:
            sudo_ctl(["start", "--listen", args.server, "--proto", args.proto])
            started = True
            cur_sys = "vanilla"
            for val_size in args.val_sizes:
                args.val_size = val_size
                for sys_name, set_ratio in plan:
                    run_idx += 1
                    if sys_name != cur_sys:
                        sudo_ctl(["mode", sys_name])
                        cur_sys = sys_name
                        time.sleep(0.3)
                    sudo_ctl(["flush", "--listen", args.server])
                    preload_keys(args)
                    res = run_client_once(args, set_ratio)
                    stats = sudo_ctl(["stats"]) if sys_name in ("ebpf", "aegean") else ""
                    rec = {
                        "system": sys_name,
                        "set_ratio": set_ratio,
                        "val_size": val_size,
                        "rps": res["rps"],
                        "requests": res["requests"],
                        "gets": res["gets"],
                        "sets": res["sets"],
                        "errors": res["errors"],
                        "timeouts": res["timeouts"],
                        "lat_avg_us": res["lat_avg_us"],
                        "lat_p50_us": res["lat_p50_us"],
                        "lat_p95_us": res["lat_p95_us"],
                        "lat_p99_us": res["lat_p99_us"],
                        "lat_p999_us": res["lat_p999_us"],
                        "server_stats": stats,
                    }
                    records.append(rec)
                    print("[%d/%d] sys=%-7s d=%-3d set=%.2f -> %.3f MOPS  p50=%.1fus  p99=%.1fus" % (
                        run_idx, total_runs, sys_name, val_size, set_ratio, rec["rps"] / 1e6,
                        rec["lat_p50_us"], rec["lat_p99_us"]))
                    sys.stdout.flush()
        finally:
            if started and not args.no_stop:
                print("\n[bench] Stopping server ...")
                try:
                    sudo_ctl(["stop"])
                except Exception as e:
                    print("[bench] stop failed: %s" % e)

        if records:
            save_results(project_cfg, args.exp, args, records)
            print("\n" + format_markdown(records, args))


if __name__ == "__main__":
    main()
