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

All **41 compilation units** are analyzed under **`pragma SPARK_Mode (On)` + `pragma Profile (Jorvik)` + `pragma Partition_Elaboration_Policy (Sequential)`** and prove at **SPARK Level 2** (`--mode=all --level=2 --checks-as-errors=on --warnings=error` across CVC5, Z3, and Alt-Ergo) with:

- **12,303 / 12,303 verification checks proved** (`3,188` flow/initialization/aliasing/task-exclusivity checks + `9,115` SMT prover VCs, including `Always_Terminates`, Jorvik ceiling-priority protocol, task nontermination, and disjoint per-worker shard data-race freedom)
- **0 unproved checks**, **0 justified checks**, **0 warnings**, and **0 `pragma Assume`**
- **`Sparquic.Transport`, `Sparquic.Server_State`, and `Sparquic.Worker_Pool` are 100% `SPARK_Mode (On)`** (proving CLI/`.properties`/SNI parsing, IPv4/ECN/timeout logic, Jorvik `protected` batched mailboxes, worker lifecycle barriers, and task-exclusive ownership of `Shard_1..4` and `Conns_1..4`)
- **Zero dynamic heap allocation (`malloc`)** inside Ada/SPARK protocol and worker-pool logic
- **All Ada runtime checks (`Index_Check`, `Range_Check`, `Overflow_Check`) retained** in both `verify` and `release` builds (never compiled with `-gnatp`)

### Minimal C/OS FFI Boundary (`SPARK_Mode (Off)` Thin Bodies behind `SPARK_Mode (On)` `.ads` Contracts)

Only **2 thin 1-to-1 C/OS FFI wrapper bodies** in the entire Ada codebase use `SPARK_Mode (Off)`:

| Boundary Unit | Mode | Role |
|---|---|---|
| `src/sparquic-os_ffi.adb` | `SPARK_Mode (Off)` | Minimal 1-to-1 C/OS wrapper for UDP sockets (`epoll` / `kqueue` / Winsock2), OS CSPRNG, monotonic clock, POSIX signals, CLI argv & raw file reads, and OS VM `.bss`/`madvise` primitives |
| `src/quic/sparquic-hw_crypto.adb` | `SPARK_Mode (Off)` | Thin 1-to-1 FFI bindings to `quic_native.c` hardware AEAD/hash/X.509/strike-register primitives |
| `src/c/quic_native.c` | C11 (`-Wall -Wextra -Werror`) | ARMv8 NEON/PMULL AES-GCM / OpenSSL 3 EVP, X.509 chain & purpose verification, 0-RTT strike register, `openat`+`O_NOFOLLOW` static file reader, OS CSPRNG, `madvise` page reclaim |

---

## Head-to-head benchmark against Cloudflare quiche

CI archives raw paired trials and separate throughput, latency, CPU and memory comparisons.
Use the one-worker runs to compare a single receiving socket per engine. Four-worker runs
measure each server's native architecture. On Linux, Sparquic distributes packets in the
kernel with SO_REUSEPORT. The quiche harness dispatches from one receiving socket.

After building the release binaries, run
`python3 tests/bench/run_quiche_vs_spark_bench.py --ci --repetitions 6 --json-out results.json --markdown-out results.md`.
The first engine alternates between trials. An interval containing zero is inconclusive.
Interpret intervals per metric and workload, allowing for correlated measurements on shared runners.
Smoke and large scaling sweeps default to one descriptive pair. The previous single-run
tables against quiche 0.23.7 remain in Git history.

---

## Rigorous CI Gates, Fuzzing & Soak Validation

Every push and pull request targeting `main` runs **5 mandatory verification gates** in [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

1. **SPARK Level 2 Formal Verification Gate (`spark-proof`):**
   - Proves 100% of all 41 compilation units under `SPARK_Mode (On)` + `Profile (Jorvik)` with `--level=2 --mode=all --checks-as-errors=on --warnings=error`. Any unproved check or flow warning fails the build.
2. **Cross-OS Unit, Socket, Security & Live QUIC Smoke Matrix (`cross-os-tests` — Linux, Windows, macOS):**
   - Runs `spark_self_test` + all **319 unit, socket, negative-RFC, and 120,000-input parser fuzz checks** + live encrypted QUIC v1 1-RTT server/client exchange natively on **Ubuntu Linux**, **macOS**, and **Windows (MSYS2 UCRT64 Winsock2)**.
3. **Cross-Language Interop, Fault Injection & Soak Gate (`interop-and-soak` — Linux & macOS):**
   - Executes [`tests/interop/run_interop.sh`](tests/interop/run_interop.sh) against independent Go (`quic-go`) and Rust (`quinn`) stacks across IPv4/IPv6, QUIC v1 & v2, 0-RTT resumption, ECDSA P-256 + ChaCha20-Poly1305, lossy/reordered UDP, 3-tier mTLS & EKU purpose rejection, SIGHUP keypair-mismatch protection, phantom-ACK rejection, strict RFC 9114 `:authority` / `Host` / IPv6 / `content-length` rejection, non-blocking FIFO defense, authenticated idle-timeout accounting, capacity exhaustion recovery, and Linux `LD_PRELOAD` `getrandom()` `EINTR`/`EIO` fault injection.
   - Runs [`tests/interop/run_soak.sh`](tests/interop/run_soak.sh): 30-wave sustained benchmarks validated **`595,400` operations (`0` errors, `73,924` TLS 1.3 handshakes, `1,920` 1-RTT key updates, `>4.5M` packets)** on both Linux (`epoll` + `SO_REUSEPORT`, `~350 MiB/s` HTTP/3 static throughput, `-9,040 KiB` steady-state RSS delta) and macOS (`kqueue`, `-2,944 KiB` steady-state RSS delta).
4. **Protocol Fuzzing Gate (`fuzz-q3fuzz` & `fuzz-quicfuzz`):**
   - **[Q3Fuzz](https://github.com/IsaJafarov/Q3Fuzz) (`tests/fuzz/run_q3fuzz_ci.sh`):** Stateful multi-layer QUIC + HTTP/3 mutation and Hypothesis grammar generation fuzzing against a `verify`-mode (`-gnata`) 4-worker server using the learned 3-level state machine (`tests/fuzz/q3fuzz_sm/level_3.json`), verified across `>138,900` sessions (`>679,600` UDP packets) with `0` crashes, `0` runtime/contract exceptions, and `100%` post-campaign 1-RTT liveness.
   - **[QUIC-Fuzz](https://github.com/QUICTester/QUIC-Fuzz) (`tests/fuzz/run_quicfuzz_ci.sh`):** Coverage-guided greybox AFLNet fuzzing instrumented with 2-tuple `__sanitizer_cov_trace_pc` edge coverage across all Ada/SPARK units + C `UBSan` (`-fsanitize=undefined -fno-sanitize-recover=all`), running Raw Wire, Stateless `--retry`, and `-y` Initial Decrypt-Mutate-Reencrypt modes (`0` crashes, `0` hangs).
5. **Continuous Benchmark vs. Cloudflare `quiche` (`benchmark-vs-quiche`):**
   - Builds both `Sparquic` (`make release`) and Cloudflare `quiche` (`cargo build --release`) on Linux and macOS, runs paired workloads via [`tests/bench/run_quiche_vs_spark_bench.py`](tests/bench/run_quiche_vs_spark_bench.py), and publishes the full results table + per-metric estimates to GitHub Actions.

---

## Building, Proving, Testing & Running Locally

### macOS & Linux

```bash
# 1. Run full SPARK Level 2 formal verification (all 41 units)
make prove

# 2. Build verify (contracts + debug) or release (-O3 -gnatn, runtime checks retained)
make build
make release

# 3. Run in-memory SPARK self-test + 319 unit, socket & security regression tests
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
