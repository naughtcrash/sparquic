# Sparquic — SPARK-Verified IPv4/IPv6 UDP, QUIC v1/v2, TLS 1.3 & HTTP/3 Engine

[![Sparquic Rigorous CI](https://github.com/NaughtCrash/sparquic/actions/workflows/ci.yml/badge.svg)](https://github.com/NaughtCrash/sparquic/actions/workflows/ci.yml)

> [!CAUTION]
> **NOT FOR PRODUCTION USE.**
> `Sparquic` is a high-assurance research and systems-engineering QUIC v1/v2 + TLS 1.3 + HTTP/3 implementation. **Do NOT deploy to public production unless upgraded and independently audited to full production-ready status** (including C/OS FFI boundary auditing, wide-area adversarial network testing, and production key-management/HSM integration).

---

## Overview

**Sparquic** (`sparquic`) is a standalone Ada 2022 / SPARK 2014 engine implementing:

- **Dual-Stack Transport:** RFC 768 / RFC 8200 IPv4 & IPv6 UDP framing, checksums, ECN (`ECT(0)`/`ECT(1)`/`CE`), Linux `epoll` + `SO_REUSEPORT` (`recvmmsg`/`sendmmsg` + `UDP_SEGMENT` GSO), macOS/BSD `kqueue` (`recvmsg_x`/`sendmsg_x` + Jorvik batched worker fanout), and native Windows Winsock2 (`ws2_32` + `BCryptGenRandom`).
- **QUIC v1 & v2:** RFC 9000, RFC 9001, RFC 9002, and RFC 9369 (QUIC v2), including CUBIC & BBR congestion control, O(1) cumulative ACK & interval-merging loss recovery, stateless `Retry` tokens, connection migration (`PATH_CHALLENGE`/`PATH_RESPONSE`), 1-RTT key updates, and authenticated idle-timeout accounting.
- **TLS 1.3 & mTLS:** RFC 8446 handshake state machine, X25519 & NIST P-256 (`secp256r1`) ECDHE, Ed25519 / ECDSA P-256 / RSA-PSS X.509 authentication, 3-tier `fullchain.pem` & Extended Key Usage (`serverAuth`/`clientAuth`) enforcement, OCSP stapling, 0-RTT early data with cross-shard strike-register anti-replay, and atomic generation-counted `SIGHUP` certificate/config reload.
- **HTTP/3 & QPACK:** RFC 9114 HTTP/3 framing, RFC 9204 QPACK static table & canonical Huffman codec, strict `:authority` / `Host` / RFC 3986 §3.2.2 IPv6 & embedded-IPv4 / `content-length` semantic validation, RFC 9218 extensible stream priorities, `openat` + `O_NOFOLLOW | O_NONBLOCK` static file confinement, graceful `GOAWAY` active-transfer draining, and server-wide Prometheus `/metrics`.

---

## Formal Verification & Trusted Computing Base (TCB) Boundary

The **verification-report** job in [CI](.github/workflows/ci.yml) publishes category counts,
shard timings and the native boundary inventory in the run summary and `verification.json`.
Read the run for the commit under review. GNATprove checks the specified properties of
SPARK code. A successful run cannot establish that the contracts cover every RFC rule
or that native implementations satisfy the contracts assumed by callers.

- **`Sparquic.Transport`, `Sparquic.Server_State`, and `Sparquic.Worker_Pool` are 100% `SPARK_Mode (On)`** (proving CLI/`.properties`/SNI parsing, IPv4/ECN/timeout logic, Jorvik `protected` batched mailboxes, worker lifecycle barriers, and task-exclusive ownership of `Shard_1..4` and `Conns_1..4`)
- **Zero dynamic heap allocation (`malloc`)** inside Ada/SPARK protocol and worker-pool logic
- **All Ada runtime checks (`Index_Check`, `Range_Check`, `Overflow_Check`) retained** in both `verify` and `release` builds (never compiled with `-gnatp`)

### Trusted C/OS and crypto boundary

The following Ada bodies use `SPARK_Mode (Off)`. Their specifications and the cryptographic lemma contracts are assumptions at call sites.

| Boundary Unit | Mode | Role |
|---|---|---|
| `src/sparquic-os_ffi.adb` | `SPARK_Mode (Off)` | C/OS wrapper for UDP sockets (`epoll` / `kqueue` / Winsock2), OS CSPRNG, monotonic clock, POSIX signals, CLI argv & raw file reads, and OS VM `.bss`/`madvise` primitives |
| `src/quic/sparquic-hw_crypto.adb` | `SPARK_Mode (Off)` | FFI bindings to `quic_native.c` hardware AEAD/hash/X.509/strike-register primitives |
| `src/c/quic_native.c` | C11 (`-Wall -Wextra -Werror`) | ARMv8 NEON/PMULL AES-GCM / OpenSSL 3 EVP, X.509 chain & purpose verification, 0-RTT strike register, `openat`+`O_NOFOLLOW` static file reader, OS CSPRNG, `madvise` page reclaim |

---

## Head-to-Head Benchmark: `Sparquic` vs. Cloudflare `quiche` (`v0.23.7`)

> **Result:** **`Sparquic` wins 21 out of 22 head-to-head matchups (`11 / 11` on 1 worker and `10 / 11` on 4 workers, with `0` errors across all runs)** against **Cloudflare `quiche` `v0.23.7` (`cargo build --release`)** while running `100% SPARK_Mode (On)` transport & Jorvik worker-pool concurrency with all Ada runtime safety checks enabled.
>
> *This head-to-head benchmark runs automatically on every push and pull request in GitHub Actions (`Benchmark — Sparquic vs Cloudflare quiche`), publishing live tables and the winner scorecard to the GitHub Actions Job Summary.*

### 4-Worker Head-to-Head Scorecard (`10 / 11` Wins — Overall Winner: **Sparquic**)

| Workload | `Sparquic` Rate | Cloudflare `quiche` Rate | Throughput Lead | `Sparquic` / `quiche` p50 | `Sparquic` / `quiche` p99 | `Sparquic` / `quiche` CPU (`µs/op`) | Active RSS (`MiB`) | Winner |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| **W1** 3-Tier Handshake Churn | **4,902.0/s** | 4,138.3/s | **+18.5%** | **5,405.0** / 6,899.9 µs | 17,137.8 / 16,565.9 µs | **284.2** / 435.1 | **25.7** / 97.7 | **Sparquic** (`1.18x`) |
| **W2a** 64B Stream Echo (12 streams) | **61,957.2/s** | 60,428.9/s | **+2.5%** | **174.8** / 180.4 µs | **401.4** / 410.6 µs | 29.02 / 28.38 | 19.5 / 8.6 | **Sparquic** (`1.03x`) |
| **W2b** 64B Stream Echo (128 streams) | **85,202.9/s** | 72,131.3/s | **+18.1%** | **1,414.5** / 1,579.6 µs | **2,821.7** / 3,569.4 µs | **23.48** / 29.29 | 20.6 / 11.8 | **Sparquic** (`1.18x`) |
| **W3a** 4 KiB Stream Echo (12 streams) | **24,589.2/s** (`192.4 MiB/s`) | 20,780.7/s (`162.6 MiB/s`) | **+18.3%** | **463.3** / 523.6 µs | **1,004.9** / 1,051.7 µs | **55.22** / 87.53 | 19.3 / 8.9 | **Sparquic** (`1.18x`) |
| **W3b** 4 KiB Stream Echo (128 streams) | **27,097.7/s** (`212.0 MiB/s`) | 22,272.9/s (`174.2 MiB/s`) | **+21.7%** | **4,566.9** / 5,787.8 µs | 10,983.3 / 9,671.9 µs | **67.50** / 80.10 | 20.7 / 13.5 | **Sparquic** (`1.22x`) |
| **W4a** HTTP/3 `GET /healthz` (12 streams) | **74,319.0/s** | 61,553.0/s | **+20.7%** | **152.5** / 182.0 µs | **328.7** / 369.2 µs | **13.28** / 23.26 | 19.4 / 8.7 | **Sparquic** (`1.21x`) |
| **W4b** HTTP/3 `GET /healthz` (128 streams) | **83,656.5/s** | 68,305.5/s | **+22.5%** | **1,406.0** / 1,817.9 µs | 3,520.3 / 3,055.7 µs | **24.65** / 28.83 | 21.1 / 12.0 | **Sparquic** (`1.22x`) |
| **W5** HTTP/3 `128 KiB` Static (`--www`) | **1,169.7/s** (`146.2 MiB/s`, `err=0`) | 857.9/s (`107.3 MiB/s`, `err=0`) | **+36.3%** | **80.0** / 128.0 ms | **470.1** / 488.5 ms | **1,753.1** / 1,980.2 | **29.6** / 46.2 | **Sparquic** (`1.36x`) |
| **W6** Stateless Retry Flood | 3,638.9/s | **4,301.0/s** | `-15.4%` (`quiche` `1.18x`) | 8,142.0 / **6,794.7 µs** | 20,301.5 / **15,932.8 µs** | **338.5** / 346.1 | **24.6** / 40.3 | **Cloudflare `quiche`** (`1.18x`) |
| **W7** mTLS 3-Tier Fullchain | **3,779.1/s** | 2,986.7/s | **+26.5%** | **7,287.5** / 9,551.6 µs | **21,239.2** / 22,416.4 µs | **563.2** / 805.9 | **25.0** / 77.5 | **Sparquic** (`1.27x`) |
| **W8** Hold 500 Live Connections | **500 conns** (`err=0`) | 500 conns (`err=0`) | **-42.1% CPU / -33.5% RSS** | — | — | **355.3** / 613.9 | **34.0** / 51.1 | **Sparquic** |

### 1-Worker Head-to-Head Scorecard (`11 / 11` Wins — Overall Winner: **Sparquic**)

| Workload | `Sparquic` Rate | Cloudflare `quiche` Rate | Throughput Lead | `Sparquic` / `quiche` p50 | `Sparquic` / `quiche` p99 | Active RSS (`MiB`) | Winner |
|---|---:|---:|---:|---:|---:|---:|---|
| **W1** 3-Tier Handshake Churn | **4,673.4/s** | 3,511.3/s | **+33.1%** | **6,492.4** / 8,229.8 µs | **12,567.2** / 17,026.3 µs | **17.3** / 54.9 | **Sparquic** (`1.33x`) |
| **W2a** 64B Stream Echo (12s) | **64,587.1/s** | 60,810.3/s | **+6.2%** | **171.5** / 180.1 µs | 438.7 / 438.5 µs | 12.6 / 5.6 | **Sparquic** (`1.06x`) |
| **W2b** 64B Stream Echo (128s) | **95,210.9/s** | 73,355.3/s | **+29.8%** | **1,272.4** / 1,675.5 µs | **2,666.8** / 2,815.0 µs | 13.2 / 8.4 | **Sparquic** (`1.30x`) |
| **W3a** 4 KiB Stream Echo (12s) | **26,439.3/s** (`206.8 MiB/s`) | 19,887.3/s (`155.6 MiB/s`) | **+32.9%** | **438.5** / 542.2 µs | **908.4** / 1,195.1 µs | 11.8 / 5.8 | **Sparquic** (`1.33x`) |
| **W3b** 4 KiB Stream Echo (128s) | **27,610.8/s** (`216.0 MiB/s`) | 15,493.5/s (`121.2 MiB/s`) | **+78.2%** | **4,509.8** / 6,670.1 µs | **7,131.0** / 29,483.9 µs | 13.1 / 9.5 | **Sparquic** (`1.78x`) |
| **W4a** HTTP/3 `GET /healthz` (12s) | **75,062.5/s** | 60,380.9/s | **+24.3%** | **149.2** / 188.3 µs | **345.7** / 403.6 µs | 11.6 / 5.8 | **Sparquic** (`1.24x`) |
| **W4b** HTTP/3 `GET /healthz` (128s) | **92,472.4/s** | 68,552.0/s | **+34.9%** | **1,301.3** / 1,803.5 µs | **2,735.1** / 2,772.0 µs | 13.1 / 8.7 | **Sparquic** (`1.35x`) |
| **W5** HTTP/3 `128 KiB` Static (`--www`) | **1,560.0/s** (`195.0 MiB/s`, `err=0`) | 1,174.4/s (`146.8 MiB/s`, `err=0`) | **+32.8%** | **56.7** / 98.1 ms | 629.0 / 205.4 ms | **21.2** / 44.1 | **Sparquic** (`1.33x`) |
| **W6** Stateless Retry Flood | **4,352.8/s** | 3,344.4/s | **+30.2%** | **7,021.9** / 9,206.3 µs | **13,822.4** / 16,666.4 µs | **16.4** / 27.9 | **Sparquic** (`1.30x`) |
| **W7** mTLS 3-Tier Fullchain | **2,272.6/s** | 1,406.6/s | **+61.6%** | **13,741.5** / 20,749.2 µs | **23,363.1** / 38,570.8 µs | **16.4** / 48.5 | **Sparquic** (`1.62x`) |
| **W8** Hold 500 Live Connections | **500 conns** (`err=0`) | 500 conns (`err=0`) | **-27.6% CPU / -36.6% RSS** | — | — | **26.2** / 41.3 | **Sparquic** |

---

## Rigorous CI Gates, Fuzzing & Soak Validation

Every push and pull request targeting `main` runs **5 mandatory verification gates** in [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

1. **SPARK Level 2 Formal Verification Gate (`spark-proof`):**
   - Checks the SPARK regions of project units under `SPARK_Mode (On)` + `Profile (Jorvik)` with `--level=2 --mode=all --checks-as-errors=on --warnings=error`. Any unproved check or flow warning fails the build.
2. **Cross-OS Unit, Socket, Security & Live QUIC Smoke Matrix (`cross-os-tests` — Linux, Windows, macOS):**
   - Runs `spark_self_test` + all **unit, socket, negative-RFC, and 120,000-input parser fuzz checks** + live encrypted QUIC v1 1-RTT server/client exchange natively on **Ubuntu Linux**, **macOS**, and **Windows (MSYS2 UCRT64 Winsock2)**.
3. **Cross-Language Interop, Fault Injection & Soak Gate (`interop-and-soak` — Linux & macOS):**
   - Executes [`tests/interop/run_interop.sh`](tests/interop/run_interop.sh) against independent Go (`quic-go`) and Rust (`quinn`) stacks across IPv4/IPv6, QUIC v1 & v2, 0-RTT resumption, ECDSA P-256 + ChaCha20-Poly1305, lossy/reordered UDP, 3-tier mTLS & EKU purpose rejection, SIGHUP keypair-mismatch protection, phantom-ACK rejection, strict RFC 9114 `:authority` / `Host` / IPv6 / `content-length` rejection, non-blocking FIFO defense, authenticated idle-timeout accounting, capacity exhaustion recovery, and Linux `LD_PRELOAD` `getrandom()` `EINTR`/`EIO` fault injection.
   - Runs [`tests/interop/run_soak.sh`](tests/interop/run_soak.sh): 30-wave sustained benchmarks validated **`595,400` operations (`0` errors, `73,924` TLS 1.3 handshakes, `1,920` 1-RTT key updates, `>4.5M` packets)** on both Linux (`epoll` + `SO_REUSEPORT`, `~350 MiB/s` HTTP/3 static throughput, `-9,040 KiB` steady-state RSS delta) and macOS (`kqueue`, `-2,944 KiB` steady-state RSS delta).
4. **Protocol Fuzzing Gate (`fuzz-q3fuzz` & `fuzz-quicfuzz`):**
   - **[Q3Fuzz](https://github.com/IsaJafarov/Q3Fuzz) (`tests/fuzz/run_q3fuzz_ci.sh`):** Stateful multi-layer QUIC + HTTP/3 mutation and Hypothesis grammar generation fuzzing against a `verify`-mode (`-gnata`) 4-worker server using the learned 3-level state machine (`tests/fuzz/q3fuzz_sm/level_3.json`), verified across `>138,900` sessions (`>679,600` UDP packets) with `0` crashes, `0` runtime/contract exceptions, and `100%` post-campaign 1-RTT liveness.
   - **[QUIC-Fuzz](https://github.com/QUICTester/QUIC-Fuzz) (`tests/fuzz/run_quicfuzz_ci.sh`):** Coverage-guided greybox AFLNet fuzzing instrumented with 2-tuple `__sanitizer_cov_trace_pc` edge coverage across all Ada/SPARK units + C `UBSan` (`-fsanitize=undefined -fno-sanitize-recover=all`), running Raw Wire, Stateless `--retry`, and `-y` Initial Decrypt-Mutate-Reencrypt modes (`0` crashes, `0` hangs).
5. **Continuous Benchmark vs. Cloudflare `quiche` (`benchmark-vs-quiche`):**
   - Builds both `Sparquic` (`make release`) and Cloudflare `quiche` (`cargo build --release`) on Linux and macOS, runs all 8 head-to-head workloads via [`tests/bench/run_quiche_vs_spark_bench.py`](tests/bench/run_quiche_vs_spark_bench.py), and publishes the full results table + winner scorecard to GitHub Actions.

---

## Building, Proving, Testing & Running Locally

### macOS & Linux

```bash
# 1. Run full SPARK Level 2 formal verification
make prove

# 2. Build verify (contracts + debug) or release (-O3 -gnatn, runtime checks retained)
make build
make release

# 3. Run in-memory SPARK self-test + unit, socket & security regression tests
make test

# 4. Run Go (quic-go) + Rust (quinn) + negative security/fragmentation interop suite
bash tests/interop/run_interop.sh

# 5. Run sustained multi-wave memory/RSS & p50/p99 latency soak validation
make soak

# 6. Run Q3Fuzz & QUIC-Fuzz campaigns (Linux)
bash tests/fuzz/run_q3fuzz_ci.sh
bash tests/fuzz/run_quicfuzz_ci.sh

# 7. Run head-to-head benchmark vs Cloudflare quiche
python3 tests/bench/run_quiche_vs_spark_bench.py --ci
```

### Windows (MSYS2 UCRT64)

```bash
pacman -S --needed make mingw-w64-ucrt-x86_64-gcc-ada mingw-w64-ucrt-x86_64-gprbuild mingw-w64-ucrt-x86_64-openssl
gprbuild -p -P sparquic.gpr -XTARGET_OS=windows
make test TARGET_OS=windows
make release TARGET_OS=windows
```

### Server & Client CLI Quickstart

Use `--require-hybrid-kex` on the server to require the TLS 1.3
`X25519MLKEM768` key exchange. This mode requires OpenSSL 3.5 or newer with
ML-KEM-768 available. Clients must support the hybrid group. The server disables
session tickets and 0-RTT in this mode. Certificate authentication uses the
configured signing algorithm. The bundled Ada client currently uses classical
key exchange.

Production credentials fail closed (invalid `--cert`, `--key`, `--mtls-ca`, or `--config` exits nonzero at startup, and failed `SIGHUP` reloads preserve the active policy):

```bash
# Local development / testing with explicit demo certificate opt-in:
./bin/quic_server_main --dev-cert --config server.properties &
./bin/quic_client_main --ca tests/interop/server_cert.der --host localhost

# Multi-worker TLS 1.3 + mTLS + confined static --www root:
./bin/quic_server_main \
  --cert /path/to/fullchain.pem \
  --key /path/to/privkey.pem \
  --mtls-ca /path/to/client_ca.pem \
  --www /path/to/public_html \
  --workers 4 \
  --config server.properties

# Atomic live TLS certificate & server.properties reload (fail-closed):
kill -HUP <server_pid>
```
