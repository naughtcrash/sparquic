#!/usr/bin/env python3
import argparse
import json
import math
from datetime import datetime, timezone
from statistics import median
import os
import platform
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPARK_BIN = ROOT / "bin" / "quic_server_main"
QUICHE_BIN = ROOT / "tests" / "bench" / "quiche_bench_server" / "target" / "release" / "quiche_bench_server"
LOADGEN_BIN = ROOT / "tests" / "bench" / "bench_loadgen"
RESULTS_JSON = ROOT / "tests" / "bench" / "latest_results.json"


def parse_size_kib(s: str) -> float:
    m = re.match(r"^\s*([0-9.]+)\s*([BKMG]?)\s*$", s.strip(), re.IGNORECASE)
    if not m:
        return 0.0
    val = float(m.group(1))
    unit = m.group(2).upper()
    if unit == "B":
        return val / 1024.0
    if unit in ("", "K"):
        return val
    if unit == "M":
        return val * 1024.0
    if unit == "G":
        return val * 1024.0 * 1024.0
    return val


def sample_rss_mib(pid: int) -> float:
    proc_status = Path(f"/proc/{pid}/status")
    if proc_status.exists():
        try:
            for line in proc_status.read_text().splitlines():
                if line.startswith("VmRSS:"):
                    return round(float(line.split()[1]) / 1024.0, 2)
        except Exception:
            pass
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True, stderr=subprocess.DEVNULL)
        if out.strip():
            return round(float(out.strip()) / 1024.0, 2)
    except Exception:
        pass
    return 0.0


def sample_memory_kib(pid: int) -> dict:
    rss_mib = sample_rss_mib(pid)
    phys_kib = rss_mib * 1024.0
    phys_peak_kib = phys_kib

    proc_status = Path(f"/proc/{pid}/status")
    if proc_status.exists():
        try:
            for line in proc_status.read_text().splitlines():
                if line.startswith("VmHWM:"):
                    phys_peak_kib = float(line.split()[1])
        except Exception:
            pass
    elif sys.platform == "darwin":
        try:
            vout = subprocess.check_output(["vmmap", "-summary", str(pid)], text=True, stderr=subprocess.DEVNULL)
            for line in vout.splitlines():
                if line.startswith("Physical footprint:"):
                    phys_kib = parse_size_kib(line.split(":", 1)[1])
                elif line.startswith("Physical footprint (peak):"):
                    phys_peak_kib = parse_size_kib(line.split(":", 1)[1])
        except Exception:
            pass

    return {
        "rss_mib": round(rss_mib, 2),
        "phys_mib": round(phys_kib / 1024.0, 2),
        "phys_peak_mib": round(phys_peak_kib / 1024.0, 2),
    }


def setup_pki_and_assets(tmp: Path) -> dict:
    openssl = "/opt/homebrew/opt/openssl@3/bin/openssl"
    if not os.path.exists(openssl):
        openssl = "openssl"

    cnf = tmp / "pki.cnf"
    cnf.write_text(
        "[req]\n"
        "distinguished_name = dn\n"
        "prompt = no\n"
        "[dn]\n"
        "CN = SparquicBench\n"
        "[ca_ext]\n"
        "basicConstraints = critical,CA:TRUE\n"
        "keyUsage = critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier = hash\n"
        "[srv_ext]\n"
        "basicConstraints = critical,CA:FALSE\n"
        "keyUsage = critical,digitalSignature\n"
        "extendedKeyUsage = serverAuth\n"
        "subjectAltName = DNS:localhost,IP:127.0.0.1\n"
        "[cli_ext]\n"
        "basicConstraints = critical,CA:FALSE\n"
        "keyUsage = critical,digitalSignature\n"
        "extendedKeyUsage = clientAuth\n"
    )

    def run_ossl(args):
        subprocess.run([openssl] + args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # 3-tier ECDSA P-256 Server PKI
    run_ossl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(tmp / "srv_root.key")])
    run_ossl(["req", "-x509", "-new", "-key", str(tmp / "srv_root.key"), "-out", str(tmp / "srv_root.pem"),
              "-days", "2", "-subj", "/CN=BenchServerRootCA", "-config", str(cnf), "-extensions", "ca_ext"])

    run_ossl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(tmp / "srv_inter.key")])
    run_ossl(["req", "-new", "-key", str(tmp / "srv_inter.key"), "-out", str(tmp / "srv_inter.csr"),
              "-subj", "/CN=BenchServerInterCA", "-config", str(cnf)])
    run_ossl(["x509", "-req", "-in", str(tmp / "srv_inter.csr"), "-CA", str(tmp / "srv_root.pem"),
              "-CAkey", str(tmp / "srv_root.key"), "-CAcreateserial", "-out", str(tmp / "srv_inter.pem"),
              "-days", "2", "-extfile", str(cnf), "-extensions", "ca_ext"])

    run_ossl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(tmp / "srv_leaf.key")])
    run_ossl(["req", "-new", "-key", str(tmp / "srv_leaf.key"), "-out", str(tmp / "srv_leaf.csr"),
              "-subj", "/CN=localhost", "-config", str(cnf)])
    run_ossl(["x509", "-req", "-in", str(tmp / "srv_leaf.csr"), "-CA", str(tmp / "srv_inter.pem"),
              "-CAkey", str(tmp / "srv_inter.key"), "-CAcreateserial", "-out", str(tmp / "srv_leaf.pem"),
              "-days", "2", "-extfile", str(cnf), "-extensions", "srv_ext"])
    (tmp / "srv_fullchain.pem").write_bytes((tmp / "srv_leaf.pem").read_bytes() + (tmp / "srv_inter.pem").read_bytes())

    # 3-tier ECDSA P-256 Client PKI (mTLS)
    run_ossl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(tmp / "cli_root.key")])
    run_ossl(["req", "-x509", "-new", "-key", str(tmp / "cli_root.key"), "-out", str(tmp / "cli_root.pem"),
              "-days", "2", "-subj", "/CN=BenchClientRootCA", "-config", str(cnf), "-extensions", "ca_ext"])

    run_ossl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(tmp / "cli_inter.key")])
    run_ossl(["req", "-new", "-key", str(tmp / "cli_inter.key"), "-out", str(tmp / "cli_inter.csr"),
              "-subj", "/CN=BenchClientInterCA", "-config", str(cnf)])
    run_ossl(["x509", "-req", "-in", str(tmp / "cli_inter.csr"), "-CA", str(tmp / "cli_root.pem"),
              "-CAkey", str(tmp / "cli_root.key"), "-CAcreateserial", "-out", str(tmp / "cli_inter.pem"),
              "-days", "2", "-extfile", str(cnf), "-extensions", "ca_ext"])

    run_ossl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(tmp / "cli_leaf.key")])
    run_ossl(["req", "-new", "-key", str(tmp / "cli_leaf.key"), "-out", str(tmp / "cli_leaf.csr"),
              "-subj", "/CN=bench-mtls-client", "-config", str(cnf)])
    run_ossl(["x509", "-req", "-in", str(tmp / "cli_leaf.csr"), "-CA", str(tmp / "cli_inter.pem"),
              "-CAkey", str(tmp / "cli_inter.key"), "-CAcreateserial", "-out", str(tmp / "cli_leaf.pem"),
              "-days", "2", "-extfile", str(cnf), "-extensions", "cli_ext"])
    (tmp / "cli_fullchain.pem").write_bytes((tmp / "cli_leaf.pem").read_bytes() + (tmp / "cli_inter.pem").read_bytes())

    www = tmp / "www"
    www.mkdir()
    (www / "asset.bin").write_bytes(b"Z" * 131072)

    props = tmp / "bench.properties"
    base_props = (ROOT / "server.properties").read_text()
    base_props = re.sub(r"^drain_period_ms.*", "drain_period_ms = 20", base_props, flags=re.MULTILINE)
    props.write_text(base_props)

    props_high = tmp / "bench_high.properties"
    high_props = re.sub(r"^max_connections=.*", "max_connections=16896", base_props, flags=re.MULTILINE)
    high_props = re.sub(r"^idle_timeout_ms=.*", "idle_timeout_ms=90000", high_props, flags=re.MULTILINE)
    props_high.write_text(high_props)

    return {
        "srv_root": str(tmp / "srv_root.pem"),
        "srv_fullchain": str(tmp / "srv_fullchain.pem"),
        "srv_key": str(tmp / "srv_leaf.key"),
        "cli_root": str(tmp / "cli_root.pem"),
        "cli_fullchain": str(tmp / "cli_fullchain.pem"),
        "cli_key": str(tmp / "cli_leaf.key"),
        "www": str(www),
        "props": str(props),
        "props_high": str(props_high),
    }


def pick_free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def ensure_binaries_built() -> None:
    lg_src = ROOT / "tests" / "interop" / "go_quic_client" / "cmd" / "bench_loadgen" / "main.go"
    need_lg = (not LOADGEN_BIN.exists()) or (
        lg_src.exists() and lg_src.stat().st_mtime > LOADGEN_BIN.stat().st_mtime
    )
    if need_lg:
        subprocess.run(
            ["go", "build", "-o", str(LOADGEN_BIN), "./cmd/bench_loadgen"],
            cwd=str(ROOT / "tests" / "interop" / "go_quic_client"),
            check=True,
        )
    cargo_env = os.environ.copy()
    if sys.platform == "darwin":
        # BoringSSL needs a C/C++ compiler even when Alire's Ada toolchain is on PATH.
        cargo_env.setdefault("CC", "/usr/bin/cc")
        cargo_env.setdefault("CXX", "/usr/bin/c++")
    # Cargo checks source freshness even when CI restores the target directory.
    subprocess.run(
        ["cargo", "build", "--release", "--locked"],
        cwd=str(ROOT / "tests" / "bench" / "quiche_bench_server"),
        env=cargo_env,
        check=True,
    )


def run_one_case(engine: str, workers: int, workload: dict, env_files: dict, tmp: Path) -> dict:
    port = pick_free_udp_port()
    srv_log = tmp / f"{engine}_{workers}w_{workload['name']}.log"

    if engine == "sparquic":
        cfg_file = env_files["props_high"] if workload["conns"] > 2500 else env_files["props"]
        cmd = [
            str(SPARK_BIN),
            "--workers", str(workers),
            "--cert", env_files["srv_fullchain"],
            "--key", env_files["srv_key"],
            "--config", cfg_file,
            "--port", str(port),
        ]
        if sys.platform.startswith("linux") and workers > 1:
            cmd.append("--reuseport")
    else:
        cmd = [
            str(QUICHE_BIN),
            "--workers", str(workers),
            "--cert", env_files["srv_fullchain"],
            "--key", env_files["srv_key"],
            "--port", str(port),
        ]

    if workload.get("www"):
        cmd += ["--www", env_files["www"]]
    if workload.get("retry"):
        cmd += ["--retry"]
    if workload.get("mtls"):
        cmd += ["--mtls-ca", env_files["cli_root"]]

    log_fp = open(srv_log, "wb")
    proc = subprocess.Popen(cmd, stdout=log_fp, stderr=subprocess.STDOUT)
    ready_deadline = time.time() + 5.0
    while time.time() < ready_deadline:
        if proc.poll() is not None:
            log_fp.close()
            raise RuntimeError(f"{engine} exited early: {srv_log.read_text(errors='replace')}")
        txt = srv_log.read_text(errors="replace") if srv_log.exists() else ""
        if "listening" in txt.lower():
            break
        time.sleep(0.05)
    time.sleep(0.10)
    if proc.poll() is not None:
        log_fp.close()
        raise RuntimeError(f"{engine} exited early: {srv_log.read_text(errors='replace')}")

    idle_mem = sample_memory_kib(proc.pid)

    addr = f"127.0.0.1:{port}"
    base_lg = [str(LOADGEN_BIN), "-addr", addr, "-ca", env_files["srv_root"]]
    if workload.get("mtls"):
        base_lg += ["-cert", env_files["cli_fullchain"], "-key", env_files["cli_key"]]

    if workload["mode"] == "hold_conns":
        ready_f = tmp / f"ready_{engine}_{workers}.txt"
        stop_f = tmp / f"stop_{engine}_{workers}.txt"
        ready_f.unlink(missing_ok=True)
        stop_f.unlink(missing_ok=True)
        lg_cmd = base_lg + [
            "-mode", "hold_conns",
            "-conns", str(workload["conns"]),
            "-ops", "1",
            "-ready-file", str(ready_f),
            "-stop-file", str(stop_f),
        ]
        if workload["conns"] > 2500:
            lg_cmd += ["-sockets", "256"]
        lg_proc = subprocess.Popen(lg_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        deadline = time.time() + (180.0 if workload["conns"] > 2500 else 60.0)
        while not ready_f.exists() and time.time() < deadline:
            if lg_proc.poll() is not None:
                break
            time.sleep(0.05)
        time.sleep(0.20)
        active_mem = sample_memory_kib(proc.pid)
        stop_f.write_text("stop")
        lg_out, lg_err = lg_proc.communicate(timeout=90 if workload["conns"] > 2500 else 30)
        if lg_proc.returncode != 0:
            srv_tail = srv_log.read_text(errors="replace")[-1500:] if srv_log.exists() else ""
            os.kill(proc.pid, signal.SIGKILL)
            os.wait4(proc.pid, 0)
            log_fp.close()
            raise RuntimeError(f"loadgen failed: {lg_err}\nserver log:\n{srv_tail}")
        lg_data = json.loads(lg_out.strip().splitlines()[-1])
    else:
        warm_cmd = base_lg + ["-mode", workload["mode"], "-conns", "4", "-ops", "4"]
        check_response_before_fin = engine == "quiche" and workload["mode"] == "h3_static_128k"
        if check_response_before_fin:
            warm_cmd.append("-h3-response-before-fin")
        warm_res = subprocess.run(warm_cmd, capture_output=True, text=True)
        if warm_res.returncode != 0 or (
            check_response_before_fin and json.loads(warm_res.stdout)["errors"] != 0
        ):
            srv_tail = srv_log.read_text(errors="replace")[-1500:] if srv_log.exists() else ""
            os.kill(proc.pid, signal.SIGKILL)
            os.wait4(proc.pid, 0)
            log_fp.close()
            raise RuntimeError(f"warmup failed ({engine} {workers}w {workload['name']}): {warm_res.stderr}\nserver log:\n{srv_tail}")

        lg_cmd = base_lg + [
            "-mode", workload["mode"],
            "-conns", str(workload["conns"]),
            "-ops", str(workload["ops"]),
        ]
        lg_proc = subprocess.Popen(lg_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        peak_active_rss = idle_mem["rss_mib"]
        while lg_proc.poll() is None:
            time.sleep(0.10)
            if lg_proc.poll() is None:
                peak_active_rss = max(peak_active_rss, sample_rss_mib(proc.pid))
        lg_out, lg_err = lg_proc.communicate()
        if lg_proc.returncode != 0:
            srv_tail = srv_log.read_text(errors="replace")[-1500:] if srv_log.exists() else ""
            os.kill(proc.pid, signal.SIGKILL)
            os.wait4(proc.pid, 0)
            log_fp.close()
            raise RuntimeError(f"loadgen failed ({engine} {workers}w {workload['name']}): {lg_err}\nserver log:\n{srv_tail}")
        lg_data = json.loads(lg_out.strip().splitlines()[-1])
        final_snap = sample_memory_kib(proc.pid)
        active_mem = {
            "rss_mib": max(peak_active_rss, final_snap["rss_mib"]),
            "phys_mib": max(idle_mem["phys_mib"], final_snap["phys_mib"]),
            "phys_peak_mib": max(idle_mem["phys_peak_mib"], final_snap["phys_peak_mib"], final_snap["phys_mib"]),
        }

    os.kill(proc.pid, signal.SIGTERM)
    _, _, rusage = os.wait4(proc.pid, 0)
    log_fp.close()

    if lg_data["errors"]:
        srv_tail = srv_log.read_text(errors="replace")[-1500:]
        raise RuntimeError(
            f"Benchmark {engine} {workers}w {workload['name']} had {lg_data['errors']} errors!\n"
            f"load generator stderr:\n{lg_err.strip()}\nserver log tail:\n{srv_tail}"
        )

    user_cpu_ms = rusage.ru_utime * 1000.0
    sys_cpu_ms = rusage.ru_stime * 1000.0
    total_cpu_ms = user_cpu_ms + sys_cpu_ms
    # macOS ru_maxrss is bytes; Linux ru_maxrss is KiB
    if sys.platform == "darwin":
        maxrss_mib = rusage.ru_maxrss / (1024.0 * 1024.0)
    else:
        maxrss_mib = rusage.ru_maxrss / 1024.0
    ops_total = max(1, lg_data["ops"])
    wall_ms = max(0.001, lg_data["wall_ms"])

    return {
        "engine": engine,
        "workers": workers,
        "workload": workload["name"],
        "mode": workload["mode"],
        "ops": lg_data["ops"],
        "errors": lg_data["errors"],
        "wall_ms": round(wall_ms, 2),
        "ops_per_sec": round(lg_data.get("ops_per_sec", 0.0), 1),
        "mib_per_sec": round(lg_data.get("mib_per_sec", 0.0), 2),
        "p50_us": round(lg_data.get("p50_us", 0.0), 1),
        "p95_us": round(lg_data.get("p95_us", 0.0), 1),
        "p99_us": round(lg_data.get("p99_us", 0.0), 1),
        "user_cpu_ms": round(user_cpu_ms, 2),
        "sys_cpu_ms": round(sys_cpu_ms, 2),
        "total_cpu_ms": round(total_cpu_ms, 2),
        "cpu_pct_of_wall": round((total_cpu_ms / wall_ms) * 100.0, 1),
        "cpu_us_per_op": round((total_cpu_ms * 1000.0) / ops_total, 2),
        "idle_phys_mib": idle_mem["phys_mib"],
        "active_phys_mib": active_mem["phys_mib"],
        "peak_phys_mib": max(active_mem["phys_peak_mib"], active_mem["phys_mib"]),
        "idle_rss_mib": idle_mem["rss_mib"],
        "active_rss_mib": active_mem["rss_mib"],
        "ru_maxrss_mib": round(maxrss_mib, 2),
    }


def median_interval(differences):
    """Two-sided sign interval with at least 95% coverage for independent pairs."""
    ordered = sorted(differences)
    n = len(ordered)
    tail = 0
    interval = None
    for k in range(n // 2):
        tail += math.comb(n, k)
        if 40 * tail > 2 ** n:
            break
        interval = ordered[k], ordered[-k - 1]
    return interval


def schedule(workers, trials):
    engines = ("sparquic", "quiche")
    for trial in range(1, trials + 1):
        for w in workers:
            for position, engine in enumerate(engines if trial % 2 else engines[::-1], 1):
                yield w, trial, position, engine


def compare(pairs, metric):
    sp = [p["sparquic"][metric] for p in pairs]
    qu = [p["quiche"][metric] for p in pairs]
    if any(not math.isfinite(x) or (metric != "rss_delta_kib" and x <= 0) for x in sp + qu):
        return "—", "—", "—", "Unavailable"
    interval = median_interval([s - q for s, q in zip(sp, qu)])
    if not interval:
        limits, result = "—", "Descriptive only"
    else:
        low, high = interval
        limits = f"[{low:+.2f}, {high:+.2f}]"
        if low <= 0 <= high:
            result = "Inconclusive"
        else:
            result = "Sparquic" if (low > 0) == (metric == "ops_per_sec") else "quiche"
    return f"{median(sp):,.2f}", f"{median(qu):,.2f}", limits, result


def build_markdown_report(results):
    groups = {}
    for r in results:
        key = r["workers"], r["workload"], r["mode"]
        pair = groups.setdefault(key, {}).setdefault(r["trial"], {})
        if r["engine"] in pair or r["errors"] or not r["ops"]:
            raise ValueError(f"Duplicate or failed measurement for {key}")
        pair[r["engine"]] = r

    lines = [
        f"### Sparquic vs quiche {results[0]['quiche_version']} on {platform.system()} {platform.machine()}",
        "",
        "Medians by engine and ≥95% sign intervals for paired differences (Sparquic minus quiche).",
        "Intervals assume independent trials and apply per metric. Fewer than six pairs are descriptive.",
        "CPU includes startup and warmup. RSS is sampled while active. Peak RSS comes from wait4.",
        "One worker uses one UDP socket per engine. Four workers compare native configurations",
        "(Linux Sparquic uses kernel distribution, quiche uses a dispatcher).",
        "",
        "| Workers | Workload | Pairs | Metric | Sparquic | quiche | Difference interval | Favored |",
        "|---:|---|---:|---|---:|---:|---:|---|",
    ]
    for (w, name, mode), trials in sorted(groups.items()):
        pairs = list(trials.values())
        if any(set(p) != {"sparquic", "quiche"} for p in pairs):
            raise ValueError(f"Missing paired observation for {name}")
        metrics = [("active_rss_mib", "Active RSS MiB"), ("ru_maxrss_mib", "Peak RSS MiB")]
        if mode == "hold_conns":
            if any(p["sparquic"]["ops"] != p["quiche"]["ops"] for p in pairs):
                raise ValueError(f"Unequal connection counts for {name}")
            metrics += [("idle_rss_mib", "Idle RSS MiB"), ("rss_delta_kib", "RSS growth KiB/conn")]
        else:
            metrics = [("ops_per_sec", "Ops/s"), ("p50_us", "p50 µs"), ("p95_us", "p95 µs"),
                       ("p99_us", "p99 µs"), ("cpu_us_per_op", "CPU µs/op")] + metrics
        for metric, label in metrics:
            cells = compare(pairs, metric)
            lines.append(f"| {w} | {name} | {len(pairs)} | {label} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Sparquic vs Cloudflare quiche head-to-head benchmark")
    ap.add_argument("--smoke", action="store_true", help="Quick smoke benchmark")
    ap.add_argument("--ci", action="store_true", help="CI-sized benchmark with high-connection RSS scaling (1 and 4 workers)")
    ap.add_argument("--high-conn", action="store_true", help="Dedicated 250..65,536 active connection RSS scaling sweep (4 workers)")
    ap.add_argument("--65k", dest="scale_65k", action="store_true", help="Dedicated 16k, 32k, 65,536 active connection RSS benchmark (4 workers)")
    ap.add_argument("--json-out", default=str(RESULTS_JSON), help="Path for JSON output")
    ap.add_argument("--markdown-out", default="", help="Optional path for Markdown per-metric comparison")
    ap.add_argument("--repetitions", type=int, help="Paired trials per workload and worker count")
    args = ap.parse_args()
    repetitions = args.repetitions
    if repetitions is None:
        repetitions = 1 if args.smoke or args.scale_65k or args.high_conn else 6
    if repetitions < 1:
        ap.error("--repetitions must be positive")

    ensure_binaries_built()

    if args.smoke:
        workloads = [
            {"name": "W1_Handshake_Churn", "mode": "handshake_churn", "conns": 8, "ops": 10},
            {"name": "W4_H3_Healthz", "mode": "h3_healthz", "conns": 8, "ops": 20},
        ]
        workers = [1, 4]
    elif args.scale_65k:
        workloads = [
            {"name": f"Hold_{c}_Connections", "mode": "hold_conns", "conns": c, "ops": 1}
            for c in (16384, 32768, 65536)
        ]
        workers = [4]
    elif args.high_conn:
        workloads = [
            {"name": f"Hold_{c}_Connections", "mode": "hold_conns", "conns": c, "ops": 1}
            for c in (250, 1000, 4000, 16384, 32768, 65536)
        ]
        workers = [4]
    elif args.ci:
        workloads = [
            {"name": "W1_Handshake_3Tier_Chain", "mode": "handshake_churn", "conns": 24, "ops": 35},
            {"name": "W2_Stream_Echo_64B", "mode": "stream_echo_64b", "conns": 24, "ops": 250},
            {"name": "W3_Stream_Echo_4KiB", "mode": "stream_echo_4k", "conns": 24, "ops": 150},
            {"name": "W4_HTTP3_GET_Healthz", "mode": "h3_healthz", "conns": 24, "ops": 250},
            {"name": "W5_HTTP3_Static_128KiB", "mode": "h3_static_128k", "conns": 24, "ops": 40, "www": True},
            {"name": "W6_Stateless_Retry_Flood", "mode": "retry_churn", "conns": 24, "ops": 25, "retry": True},
            {"name": "W7_mTLS_3Tier_Fullchain", "mode": "mtls_churn", "conns": 24, "ops": 25, "mtls": True},
            {"name": "W8_Hold_250_Connections", "mode": "hold_conns", "conns": 250, "ops": 1},
            {"name": "W9_Hold_1000_Connections", "mode": "hold_conns", "conns": 1000, "ops": 1},
            {"name": "W10_Hold_2500_Connections", "mode": "hold_conns", "conns": 2500, "ops": 1},
        ]
        workers = [1, 4]
    else:
        workloads = [
            {"name": "W1_Handshake_3Tier_Chain", "mode": "handshake_churn", "conns": 32, "ops": 50},
            {"name": "W2a_Stream_Echo_64B_12s", "mode": "stream_echo_64b", "conns": 3, "ops": 2500},
            {"name": "W2b_Stream_Echo_64B_128s", "mode": "stream_echo_64b", "conns": 32, "ops": 400},
            {"name": "W3a_Stream_Echo_4KiB_12s", "mode": "stream_echo_4k", "conns": 3, "ops": 1500},
            {"name": "W3b_Stream_Echo_4KiB_128s", "mode": "stream_echo_4k", "conns": 32, "ops": 250},
            {"name": "W4a_HTTP3_GET_Healthz_12s", "mode": "h3_healthz", "conns": 3, "ops": 2500},
            {"name": "W4b_HTTP3_GET_Healthz_128s", "mode": "h3_healthz", "conns": 32, "ops": 400},
            {"name": "W5_HTTP3_Static_128KiB", "mode": "h3_static_128k", "conns": 32, "ops": 75, "www": True},
            {"name": "W6_Stateless_Retry_Flood", "mode": "retry_churn", "conns": 32, "ops": 35, "retry": True},
            {"name": "W7_mTLS_3Tier_Fullchain", "mode": "mtls_churn", "conns": 32, "ops": 35, "mtls": True},
            {"name": "W8_Hold_500_Connections", "mode": "hold_conns", "conns": 500, "ops": 1},
            {"name": "W9_Hold_2000_Connections", "mode": "hold_conns", "conns": 2000, "ops": 1},
            {"name": "W10_Hold_4000_Connections", "mode": "hold_conns", "conns": 4000, "ops": 1},
        ]
        workers = [1, 4]

    lock = (ROOT / "tests/bench/quiche_bench_server/Cargo.lock").read_text()
    revision = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True)
    metadata = {
        "quiche_version": re.search(r'name = "quiche"\s+version = "([^"]+)"', lock).group(1),
        "revision": revision.stdout.strip() or "unknown",
        "host": platform.platform(), "started": datetime.now(timezone.utc).isoformat(),
        "repetitions": repetitions,
    }
    results = []
    with tempfile.TemporaryDirectory(prefix="sparquic_vs_quiche_") as td:
        tmp = Path(td)
        env_files = setup_pki_and_assets(tmp)
        for wl in workloads:
            print(f"\n=== Workload: {wl['name']} ===", flush=True)
            for w, trial, position, eng in schedule(workers, repetitions):
                try:
                    r = run_one_case(eng, w, wl, env_files, tmp)
                except Exception as exc:
                    # Preserve the first failure and completed measurements. Never
                    # publish a comparison computed from a truncated set of trials.
                    failure = dict(metadata, trial=trial, position=position, parameters=wl,
                                   workers=w, engine=eng, failure=str(exc))
                    Path(args.json_out).write_text(json.dumps(results + [failure], indent=2))
                    raise
                r.update(metadata, trial=trial, position=position, parameters=wl)
                r["rss_delta_kib"] = (r["active_rss_mib"] - r["idle_rss_mib"]) * 1024 / max(1, r["ops"])
                results.append(r)
                print(
                    f"  {eng:8s} {w}w | ops={r['ops']:5d} err={r['errors']} | "
                    f"rate={r['ops_per_sec']:9.1f}/s ({r['mib_per_sec']:6.1f} MiB/s) | "
                    f"p50={r['p50_us']:7.1f}us p99={r['p99_us']:8.1f}us | "
                    f"CPU={r['total_cpu_ms']:7.1f}ms ({r['cpu_us_per_op']:6.2f}us/op) | "
                    f"RSS={r['idle_rss_mib']:.1f}->{r['active_rss_mib']:.1f}MiB",
                    flush=True,
                )

    Path(args.json_out).write_text(json.dumps(results, indent=2))
    md = build_markdown_report(results)
    print("\n" + md)

    if args.markdown_out:
        Path(args.markdown_out).write_text(md)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as sf:
            sf.write(md + "\n")


if __name__ == "__main__":
    main()
