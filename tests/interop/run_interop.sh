#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
SERVER_BIN="$ROOT_DIR/bin/quic_server_main"

if [ ! -x "$SERVER_BIN" ]; then
  echo "Building SPARK QUIC v1 server..."
  (cd "$ROOT_DIR" && make build)
fi

SERVER_PID=""
cleanup() {
  if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

CLIENT_BIN="$ROOT_DIR/bin/quic_client_main"

echo "================================================================"
echo "  0. Fail-Closed Security & Operational Startup Checks"
echo "================================================================"
if "$SERVER_BIN" --port 4439 >/dev/null 2>&1; then
  echo "FAIL: server started without --cert/--key or --dev-cert" >&2
  exit 1
fi
if "$SERVER_BIN" --dev-cert --cert /nonexistent.pem --key /nonexistent.key --port 4439 >/dev/null 2>&1; then
  echo "FAIL: server started with invalid --cert/--key" >&2
  exit 1
fi
if "$SERVER_BIN" --dev-cert --mtls-ca /nonexistent_ca.pem --port 4439 >/dev/null 2>&1; then
  echo "FAIL: server started with missing --mtls-ca (fail-open!)" >&2
  exit 1
fi
if "$SERVER_BIN" --dev-cert --config /nonexistent.properties --port 4439 >/dev/null 2>&1; then
  echo "FAIL: server exited 0 with missing --config file" >&2
  exit 1
fi
if "$CLIENT_BIN" >/dev/null 2>&1; then
  echo "FAIL: client ran without --ca or --dev-cert" >&2
  exit 1
fi
echo "All fail-closed startup & nonzero exit-code checks passed!"

echo ""
echo "================================================================"
echo "  1. Starting SPARK Platinum QUIC v1 Server (IPv4 127.0.0.1:4433)"
echo "================================================================"
"$SERVER_BIN" --dev-cert &
SERVER_PID=$!
sleep 0.5

# Verify supplied Ada/SPARK client authenticates valid CA + hostname and rejects wrong CA
"$CLIENT_BIN" --ca "$ROOT_DIR/tests/interop/server_cert.der" --host localhost
if "$CLIENT_BIN" --ca "$ROOT_DIR/tests/interop/server_p256_cert.der" --host localhost >/dev/null 2>&1; then
  echo "FAIL: Ada QUIC client accepted server with mismatched CA!" >&2
  exit 1
fi

echo ""
echo "================================================================"
echo "  2. Running Go (quic-go) IPv4 Interoperability Suite"
echo "================================================================"
(cd "$ROOT_DIR/tests/interop/go_quic_client" && go test -v -count=1 ./...)

echo ""
echo "================================================================"
echo "  3. Running Rust (quinn) IPv4 Interoperability Suite"
echo "================================================================"
(cd "$ROOT_DIR/tests/interop/rust_quinn_client" && cargo test --test interop -- --nocapture)

QUINN_UPSTREAM="$ROOT_DIR/tests/interop/rust_quinn_client/target/debug/examples/client"
if [ -x "$QUINN_UPSTREAM" ]; then
  echo ""
  echo "================================================================"
  echo "  3b. Running Unmodified Upstream quinn/examples/client.rs (IPv4)"
  echo "================================================================"
  "$QUINN_UPSTREAM" --ca "$ROOT_DIR/tests/interop/server_cert.der" --host localhost --bind 0.0.0.0:0 https://127.0.0.1:4433/upstream-quinn-ipv4
fi

cleanup
SERVER_PID=""

echo ""
echo "================================================================"
echo "  4. Starting SPARK Platinum QUIC v1 Server (IPv6 [::1]:4433)"
echo "================================================================"
"$SERVER_BIN" --dev-cert --ipv6 &
SERVER_PID=$!
sleep 0.5

echo ""
echo "================================================================"
echo "  5. Running Go (quic-go + upstream http09) & Rust (quinn + --rebind) IPv6 Interop Tests"
echo "================================================================"
(cd "$ROOT_DIR/tests/interop/go_quic_client" && SPARK_QUIC_TEST_IPV6=1 go test -v -count=1 -run "TestIPv6HandshakeAndEcho|TestUpstreamQuicGoHTTP09_IPv6" ./...)
(cd "$ROOT_DIR/tests/interop/rust_quinn_client" && SPARK_QUIC_TEST_IPV6=1 cargo test --test interop test_ipv6_handshake_and_echo -- --nocapture)
if [ -x "$QUINN_UPSTREAM" ]; then
  "$QUINN_UPSTREAM" --ca "$ROOT_DIR/tests/interop/server_cert.der" --host localhost --bind "[::]:0" "https://[::1]:4433/upstream-quinn-ipv6"
  "$QUINN_UPSTREAM" --ca "$ROOT_DIR/tests/interop/server_cert.der" --host localhost --bind "[::]:0" --rebind "https://[::1]:4433/upstream-quinn-ipv6-rebind"
fi

cleanup
SERVER_PID=""

echo ""
echo "================================================================"
echo "  6. Stateless RFC 9000 RETRY (--retry --port 4434) & Graceful SIGTERM"
echo "================================================================"
RETRY_LOG="$(mktemp)"
"$SERVER_BIN" --dev-cert --retry --port 4434 > "$RETRY_LOG" 2>&1 &
SERVER_PID=$!
sleep 0.5

(cd "$ROOT_DIR/tests/interop/go_quic_client" && SPARK_QUIC_ADDR_V4=127.0.0.1:4434 go test -v -count=1 -run "TestSingleBidiStreamEchoIPv4|TestUpstreamQuicGoHTTP09_Handshake" ./...)
(cd "$ROOT_DIR/tests/interop/rust_quinn_client" && SPARK_QUIC_ADDR_V4=127.0.0.1:4434 cargo test --test interop test_single_bidi_stream_echo_ipv4 -- --nocapture)
if [ -x "$QUINN_UPSTREAM" ]; then
  "$QUINN_UPSTREAM" --ca "$ROOT_DIR/tests/interop/server_cert.der" --host localhost --bind 0.0.0.0:0 https://127.0.0.1:4434/upstream-quinn-retry
fi

# Verify graceful SIGTERM shutdown emits metrics and exits cleanly
kill -TERM "$SERVER_PID"
wait "$SERVER_PID"
SERVER_PID=""
cat "$RETRY_LOG"
grep -q "SPARK QUIC metrics:" "$RETRY_LOG"
grep -q "retries= [1-9]" "$RETRY_LOG"
grep -q "hs_ok= [1-9]" "$RETRY_LOG"
rm -f "$RETRY_LOG"

echo ""
echo "================================================================"
echo "  7. WebPKI ECDSA P-256 (--p256) + ChaCha20-Poly1305 Interop"
echo "================================================================"
"$SERVER_BIN" --dev-cert --p256 --port 4435 &
SERVER_PID=$!
sleep 0.5

(cd "$ROOT_DIR/tests/interop/go_quic_client" && SPARK_QUIC_ADDR_V4=127.0.0.1:4435 SPARK_QUIC_TEST_P256=1 go test -v -count=1 -run "TestECDSAP256HandshakeAndEcho" ./...)
(cd "$ROOT_DIR/tests/interop/rust_quinn_client" && SPARK_QUIC_ADDR_V4=127.0.0.1:4435 SPARK_QUIC_TEST_P256=1 cargo test --test interop test_ecdsa_p256_and_chacha20_echo -- --nocapture)
if [ -x "$QUINN_UPSTREAM" ]; then
  "$QUINN_UPSTREAM" --ca "$ROOT_DIR/tests/interop/server_p256_cert.der" --host localhost --bind 0.0.0.0:0 https://127.0.0.1:4435/upstream-quinn-ecdsa-p256
fi

cleanup
SERVER_PID=""

echo ""
echo "================================================================"
echo "  8. kqueue + SO_REUSEPORT Multi-Worker (--reuseport --port 4436)"
echo "================================================================"
REUSE_LOG_1="$(mktemp)"
REUSE_LOG_2="$(mktemp)"
"$SERVER_BIN" --dev-cert --reuseport --port 4436 > "$REUSE_LOG_1" 2>&1 &
RPID_1=$!
"$SERVER_BIN" --dev-cert --reuseport --port 4436 > "$REUSE_LOG_2" 2>&1 &
RPID_2=$!
sleep 0.5

(cd "$ROOT_DIR/tests/interop/go_quic_client" && SPARK_QUIC_ADDR_V4=127.0.0.1:4436 go test -v -count=1 -run "TestUpstreamQuicGoHTTP09_Handshake" ./...)
(cd "$ROOT_DIR/tests/interop/rust_quinn_client" && SPARK_QUIC_ADDR_V4=127.0.0.1:4436 cargo test --test interop test_single_bidi_stream_echo_ipv4 -- --nocapture)

kill -TERM "$RPID_1" "$RPID_2" 2>/dev/null || true
wait "$RPID_1" 2>/dev/null || true
wait "$RPID_2" 2>/dev/null || true
grep -q "SO_REUSEPORT" "$REUSE_LOG_1"
grep -q "SO_REUSEPORT" "$REUSE_LOG_2"
rm -f "$REUSE_LOG_1" "$REUSE_LOG_2"

echo ""
echo "================================================================"
echo "  9. 3-Tier fullchain.pem, Purpose Enforcement, 4-Worker mTLS & Global /metrics"
echo "================================================================"
MTLS_TMP="$(mktemp -d)"
OPENSSL_BIN="openssl"
if [ -x /opt/homebrew/opt/openssl@3/bin/openssl ]; then
  OPENSSL_BIN="/opt/homebrew/opt/openssl@3/bin/openssl"
fi

cat > "$MTLS_TMP/pki_ext.cnf" <<'EOF'
[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash

[srv_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1,IP:::1

[cli_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
EOF

# Build 3-tier Server PKI (Root -> Intermediate -> Server Leaf + Wrong-Purpose clientAuth Leaf)
"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$MTLS_TMP/srv_root.key" 2>/dev/null
"$OPENSSL_BIN" req -x509 -new -key "$MTLS_TMP/srv_root.key" -out "$MTLS_TMP/srv_root.pem" -days 2 -subj "/CN=SparkTestServerRootCA" -config "$MTLS_TMP/pki_ext.cnf" -extensions ca_ext 2>/dev/null

"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$MTLS_TMP/srv_inter.key" 2>/dev/null
"$OPENSSL_BIN" req -new -key "$MTLS_TMP/srv_inter.key" -out "$MTLS_TMP/srv_inter.csr" -subj "/CN=SparkTestServerIntermediateCA" 2>/dev/null
"$OPENSSL_BIN" x509 -req -in "$MTLS_TMP/srv_inter.csr" -CA "$MTLS_TMP/srv_root.pem" -CAkey "$MTLS_TMP/srv_root.key" -CAcreateserial -out "$MTLS_TMP/srv_inter.pem" -days 2 -extfile "$MTLS_TMP/pki_ext.cnf" -extensions ca_ext 2>/dev/null

"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$MTLS_TMP/srv_leaf.key" 2>/dev/null
"$OPENSSL_BIN" req -new -key "$MTLS_TMP/srv_leaf.key" -out "$MTLS_TMP/srv_leaf.csr" -subj "/CN=localhost" 2>/dev/null
"$OPENSSL_BIN" x509 -req -in "$MTLS_TMP/srv_leaf.csr" -CA "$MTLS_TMP/srv_inter.pem" -CAkey "$MTLS_TMP/srv_inter.key" -CAcreateserial -out "$MTLS_TMP/srv_leaf.pem" -days 2 -extfile "$MTLS_TMP/pki_ext.cnf" -extensions srv_ext 2>/dev/null
cat "$MTLS_TMP/srv_leaf.pem" "$MTLS_TMP/srv_inter.pem" > "$MTLS_TMP/srv_fullchain.pem"

# Server leaf restricted to clientAuth ONLY (must be rejected by server cert verifier even when pinned!)
"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$MTLS_TMP/srv_bad_eku.key" 2>/dev/null
"$OPENSSL_BIN" req -new -key "$MTLS_TMP/srv_bad_eku.key" -out "$MTLS_TMP/srv_bad_eku.csr" -subj "/CN=localhost" 2>/dev/null
"$OPENSSL_BIN" x509 -req -in "$MTLS_TMP/srv_bad_eku.csr" -CA "$MTLS_TMP/srv_inter.pem" -CAkey "$MTLS_TMP/srv_inter.key" -CAcreateserial -out "$MTLS_TMP/srv_bad_eku.pem" -days 2 -extfile "$MTLS_TMP/pki_ext.cnf" -extensions cli_ext 2>/dev/null
cat "$MTLS_TMP/srv_bad_eku.pem" "$MTLS_TMP/srv_inter.pem" > "$MTLS_TMP/srv_bad_fullchain.pem"

# Build 3-tier Client PKI (Root -> Intermediate -> Client Leaf + Wrong-Purpose serverAuth Leaf)
"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$MTLS_TMP/cli_root.key" 2>/dev/null
"$OPENSSL_BIN" req -x509 -new -key "$MTLS_TMP/cli_root.key" -out "$MTLS_TMP/cli_root.pem" -days 2 -subj "/CN=SparkTestClientRootCA" -config "$MTLS_TMP/pki_ext.cnf" -extensions ca_ext 2>/dev/null

"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$MTLS_TMP/cli_inter.key" 2>/dev/null
"$OPENSSL_BIN" req -new -key "$MTLS_TMP/cli_inter.key" -out "$MTLS_TMP/cli_inter.csr" -subj "/CN=SparkTestClientIntermediateCA" 2>/dev/null
"$OPENSSL_BIN" x509 -req -in "$MTLS_TMP/cli_inter.csr" -CA "$MTLS_TMP/cli_root.pem" -CAkey "$MTLS_TMP/cli_root.key" -CAcreateserial -out "$MTLS_TMP/cli_inter.pem" -days 2 -extfile "$MTLS_TMP/pki_ext.cnf" -extensions ca_ext 2>/dev/null

"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$MTLS_TMP/cli_leaf.key" 2>/dev/null
"$OPENSSL_BIN" req -new -key "$MTLS_TMP/cli_leaf.key" -out "$MTLS_TMP/cli_leaf.csr" -subj "/CN=mtls-valid-client" 2>/dev/null
"$OPENSSL_BIN" x509 -req -in "$MTLS_TMP/cli_leaf.csr" -CA "$MTLS_TMP/cli_inter.pem" -CAkey "$MTLS_TMP/cli_inter.key" -CAcreateserial -out "$MTLS_TMP/cli_leaf.pem" -days 2 -extfile "$MTLS_TMP/pki_ext.cnf" -extensions cli_ext 2>/dev/null
cat "$MTLS_TMP/cli_leaf.pem" "$MTLS_TMP/cli_inter.pem" > "$MTLS_TMP/cli_fullchain.pem"

# Client cert restricted to serverAuth ONLY (audit reproduction: MUST be rejected by mTLS verifier!)
"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$MTLS_TMP/cli_srvonly.key" 2>/dev/null
"$OPENSSL_BIN" req -new -key "$MTLS_TMP/cli_srvonly.key" -out "$MTLS_TMP/cli_srvonly.csr" -subj "/CN=mtls-wrong-purpose" 2>/dev/null
"$OPENSSL_BIN" x509 -req -in "$MTLS_TMP/cli_srvonly.csr" -CA "$MTLS_TMP/cli_inter.pem" -CAkey "$MTLS_TMP/cli_inter.key" -CAcreateserial -out "$MTLS_TMP/cli_srvonly.pem" -days 2 -extfile "$MTLS_TMP/pki_ext.cnf" -extensions srv_ext 2>/dev/null
cat "$MTLS_TMP/cli_srvonly.pem" "$MTLS_TMP/cli_inter.pem" > "$MTLS_TMP/cli_srvonly_fullchain.pem"

# 9a. Wrong-purpose server cert (clientAuth EKU) MUST be rejected by Ada client (both Root CA & pinned!)
"$SERVER_BIN" --cert "$MTLS_TMP/srv_bad_fullchain.pem" --key "$MTLS_TMP/srv_bad_eku.key" --port 4437 > "$MTLS_TMP/bad_srv.log" 2>&1 &
SERVER_PID=$!
sleep 0.4
grep -q "port 4437" "$MTLS_TMP/bad_srv.log"
if "$CLIENT_BIN" --port 4437 --ca "$MTLS_TMP/srv_root.pem" --host localhost > "$MTLS_TMP/bad_cli1.log" 2>&1; then
  echo "FAIL: Ada client accepted clientAuth-only server cert via Root CA!" >&2
  rm -rf "$MTLS_TMP"
  exit 1
fi
grep -q "Failed server TLS authentication" "$MTLS_TMP/bad_cli1.log"
if "$CLIENT_BIN" --port 4437 --ca "$MTLS_TMP/srv_bad_eku.pem" --host localhost > "$MTLS_TMP/bad_cli2.log" 2>&1; then
  echo "FAIL: Ada client accepted pinned clientAuth-only server cert!" >&2
  rm -rf "$MTLS_TMP"
  exit 1
fi
grep -q "Failed server TLS authentication" "$MTLS_TMP/bad_cli2.log"
kill -TERM "$SERVER_PID"
wait "$SERVER_PID"
SERVER_PID=""

# 9b. Valid 3-tier server fullchain.pem verified by Ada client trusting ONLY Root CA
"$SERVER_BIN" --cert "$MTLS_TMP/srv_fullchain.pem" --key "$MTLS_TMP/srv_leaf.key" --port 4437 > "$MTLS_TMP/chain_srv.log" 2>&1 &
SERVER_PID=$!
sleep 0.4
"$CLIENT_BIN" --port 4437 --ca "$MTLS_TMP/srv_root.pem" --host localhost
kill -TERM "$SERVER_PID"
wait "$SERVER_PID"
SERVER_PID=""

# 9c. 4-Worker mTLS (unauth rejected, serverAuth client cert rejected, 3-tier client fullchain accepted, global /metrics)
"$SERVER_BIN" --workers 4 --cert "$MTLS_TMP/srv_fullchain.pem" --key "$MTLS_TMP/srv_leaf.key" --mtls-ca "$MTLS_TMP/cli_root.pem" --config "$ROOT_DIR/server.properties" --port 4437 > "$MTLS_TMP/srv.log" 2>&1 &
SERVER_PID=$!
sleep 0.4
grep -q "port 4437" "$MTLS_TMP/srv.log"

# Unauthenticated Ada client targeting port 4437 MUST fail with server CONNECTION_CLOSE
if "$CLIENT_BIN" --port 4437 --ca "$MTLS_TMP/srv_root.pem" --host localhost > "$MTLS_TMP/unauth_ada.log" 2>&1; then
  echo "FAIL: unauthenticated Ada client succeeded against --mtls-ca server on port 4437!" >&2
  rm -rf "$MTLS_TMP"
  exit 1
fi
grep -q "CONNECTION_CLOSE" "$MTLS_TMP/unauth_ada.log"

(cd "$ROOT_DIR/tests/interop/go_quic_client" && \
  SPARK_QUIC_ADDR_V4=127.0.0.1:4437 \
  SPARK_SRV_ROOT_CA="$MTLS_TMP/srv_root.pem" \
  SPARK_CLI_WRONG_PURPOSE_CERT="$MTLS_TMP/cli_srvonly_fullchain.pem" \
  SPARK_CLI_WRONG_PURPOSE_KEY="$MTLS_TMP/cli_srvonly.key" \
  SPARK_CLI_FULLCHAIN_CERT="$MTLS_TMP/cli_fullchain.pem" \
  SPARK_CLI_KEY="$MTLS_TMP/cli_leaf.key" \
  go test -v -count=1 -run "TestFullchainAndMTLSAndGlobalMetrics" ./...)

# Delete CA file on disk and send SIGHUP: server MUST reject reload and preserve active mTLS policy!
rm -f "$MTLS_TMP/cli_root.pem"
kill -HUP "$SERVER_PID"
sleep 0.4
grep -q "FAILED TLS/CA validation; kept previous active policy" "$MTLS_TMP/srv.log"

(cd "$ROOT_DIR/tests/interop/go_quic_client" && \
  SPARK_QUIC_ADDR_V4=127.0.0.1:4437 \
  SPARK_SRV_ROOT_CA="$MTLS_TMP/srv_root.pem" \
  SPARK_CLI_WRONG_PURPOSE_CERT="$MTLS_TMP/cli_srvonly_fullchain.pem" \
  SPARK_CLI_WRONG_PURPOSE_KEY="$MTLS_TMP/cli_srvonly.key" \
  SPARK_CLI_FULLCHAIN_CERT="$MTLS_TMP/cli_fullchain.pem" \
  SPARK_CLI_KEY="$MTLS_TMP/cli_leaf.key" \
  go test -v -count=1 -run "TestFullchainAndMTLSAndGlobalMetrics" ./...)

kill -TERM "$SERVER_PID"
wait "$SERVER_PID"
SERVER_PID=""
rm -rf "$MTLS_TMP"

echo ""
echo "================================================================"
echo "  10. 4-Worker Graceful Shutdown Drain During Active Transfers"
echo "================================================================"
DRAIN_TMP="$(mktemp -d)"
mkdir -p "$DRAIN_TMP/www"
dd if=/dev/zero bs=1024 count=128 2>/dev/null | tr '\0' 'Z' > "$DRAIN_TMP/www/asset.bin"
cp "$ROOT_DIR/server.properties" "$DRAIN_TMP/drain.properties"
sed -i.bak 's/^drain_period_ms.*/drain_period_ms = 1200/' "$DRAIN_TMP/drain.properties"

"$SERVER_BIN" --workers 4 --dev-cert --www "$DRAIN_TMP/www" --config "$DRAIN_TMP/drain.properties" --port 4438 > "$DRAIN_TMP/drain_srv.log" 2>&1 &
SERVER_PID=$!
sleep 0.4
grep -q "port 4438" "$DRAIN_TMP/drain_srv.log"

(cd "$ROOT_DIR/tests/interop/go_quic_client" && \
  SPARK_QUIC_ADDR_V4=127.0.0.1:4438 \
  SPARK_DRAIN_TEST=1 \
  SPARK_SERVER_PID="$SERVER_PID" \
  SPARK_DRAIN_ASSET="$DRAIN_TMP/www/asset.bin" \
  go test -v -count=1 -run "TestGracefulShutdownDrainsActiveTransfers" ./...)

wait "$SERVER_PID"
SERVER_PID=""
grep -q "SPARK QUIC metrics:" "$DRAIN_TMP/drain_srv.log"
rm -rf "$DRAIN_TMP"

echo ""
echo "================================================================"
echo "  11. Client CSPRNG, Mandatory Identity, Cert/Key Mismatch,"
echo "      Idle-Auth, Strict HTTP/3, FIFO, Exhaustion & Linux RNG"
echo "================================================================"
SEC_TMP="$(mktemp -d)"
cat > "$SEC_TMP/sec_ext.cnf" <<'EOF'
[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash

[other_srv_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:other.example

[ip_srv_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1,IP:::1
EOF

"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$SEC_TMP/root.key" 2>/dev/null
"$OPENSSL_BIN" req -x509 -new -key "$SEC_TMP/root.key" -out "$SEC_TMP/root.pem" -days 2 -subj "/CN=SparkSecRoot" -config "$SEC_TMP/sec_ext.cnf" -extensions ca_ext 2>/dev/null

"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$SEC_TMP/other.key" 2>/dev/null
"$OPENSSL_BIN" req -new -key "$SEC_TMP/other.key" -out "$SEC_TMP/other.csr" -subj "/CN=other.example" 2>/dev/null
"$OPENSSL_BIN" x509 -req -in "$SEC_TMP/other.csr" -CA "$SEC_TMP/root.pem" -CAkey "$SEC_TMP/root.key" -CAcreateserial -out "$SEC_TMP/other.pem" -days 2 -extfile "$SEC_TMP/sec_ext.cnf" -extensions other_srv_ext 2>/dev/null

"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$SEC_TMP/ip_ok.key" 2>/dev/null
"$OPENSSL_BIN" req -new -key "$SEC_TMP/ip_ok.key" -out "$SEC_TMP/ip_ok.csr" -subj "/CN=localhost" 2>/dev/null
"$OPENSSL_BIN" x509 -req -in "$SEC_TMP/ip_ok.csr" -CA "$SEC_TMP/root.pem" -CAkey "$SEC_TMP/root.key" -CAcreateserial -out "$SEC_TMP/ip_ok.pem" -days 2 -extfile "$SEC_TMP/sec_ext.cnf" -extensions ip_srv_ext 2>/dev/null

# 11a. Client ephemeral CSPRNG randomness per connection (no fixed secret/random/CIDs)
(cd "$ROOT_DIR/tests/interop/go_quic_client" && \
  SPARK_CLIENT_BIN="$CLIENT_BIN" \
  go test -v -count=1 -run "TestClientEphemeralRandomness" ./...)

# 11b. Without --host, client derives IP:127.0.0.1 and MUST reject valid CA-signed cert for DNS:other.example!
"$SERVER_BIN" --cert "$SEC_TMP/other.pem" --key "$SEC_TMP/other.key" --port 4439 > "$SEC_TMP/other_srv.log" 2>&1 &
SERVER_PID=$!
sleep 0.4
grep -q "port 4439" "$SEC_TMP/other_srv.log"
if "$CLIENT_BIN" --port 4439 --ca "$SEC_TMP/root.pem" > "$SEC_TMP/nohost_other.log" 2>&1; then
  echo "FAIL: client without --host accepted server certificate for other.example!" >&2
  rm -rf "$SEC_TMP"
  exit 1
fi
grep -q "Failed server TLS authentication" "$SEC_TMP/nohost_other.log"
# With explicit --host other.example, same server succeeds
"$CLIENT_BIN" --port 4439 --ca "$SEC_TMP/root.pem" --host other.example
kill -TERM "$SERVER_PID"
wait "$SERVER_PID"
SERVER_PID=""

# 11c. Mismatched cert/key MUST fail at startup AND be rejected on SIGHUP reload without breaking active policy!
if "$SERVER_BIN" --cert "$SEC_TMP/ip_ok.pem" --key "$SEC_TMP/other.key" --port 4439 > "$SEC_TMP/mismatch_start.log" 2>&1; then
  echo "FAIL: server started with mismatched certificate and private key!" >&2
  rm -rf "$SEC_TMP"
  exit 1
fi
cp "$SEC_TMP/ip_ok.pem" "$SEC_TMP/live.pem"
cp "$SEC_TMP/ip_ok.key" "$SEC_TMP/live.key"
"$SERVER_BIN" --cert "$SEC_TMP/live.pem" --key "$SEC_TMP/live.key" --port 4439 > "$SEC_TMP/live_srv.log" 2>&1 &
SERVER_PID=$!
sleep 0.4
# Without --host, client derives IP:127.0.0.1 and succeeds against IP-SAN cert!
"$CLIENT_BIN" --port 4439 --ca "$SEC_TMP/root.pem"
# Replace live.key with mismatched key and send SIGHUP: reload MUST fail closed and preserve working credentials!
cp "$SEC_TMP/other.key" "$SEC_TMP/live.key"
kill -HUP "$SERVER_PID"
sleep 0.4
grep -q "FAILED TLS/CA validation; kept previous active policy" "$SEC_TMP/live_srv.log"
"$CLIENT_BIN" --port 4439 --ca "$SEC_TMP/root.pem"
kill -TERM "$SERVER_PID"
wait "$SERVER_PID"
SERVER_PID=""

# A valid replacement identity plus invalid properties must commit neither.
# Repeat for the inline worker and the shared generation publisher.
for workers in 1 4; do
  cp "$SEC_TMP/ip_ok.pem" "$SEC_TMP/live.pem"
  cp "$SEC_TMP/ip_ok.key" "$SEC_TMP/live.key"
  printf 'max_connections=64\n' > "$SEC_TMP/live.properties"
  log="$SEC_TMP/reload-$workers.log"
  "$SERVER_BIN" --workers "$workers" --cert "$SEC_TMP/live.pem" --key "$SEC_TMP/live.key" \
    --config "$SEC_TMP/live.properties" --port 4439 > "$log" 2>&1 &
  SERVER_PID=$!
  wait_for_reload_log() {
    for _ in {1..100}; do
      if grep -Fq "$1" "$log"; then return 0; fi
      if ! kill -0 "$SERVER_PID" 2>/dev/null; then break; fi
      sleep 0.05
    done
    cat "$log" >&2
    return 1
  }
  wait_for_reload_log 'port 4439'
  "$CLIENT_BIN" --port 4439 --ca "$SEC_TMP/root.pem"
  cp "$SEC_TMP/other.pem" "$SEC_TMP/live.pem"
  cp "$SEC_TMP/other.key" "$SEC_TMP/live.key"
  printf 'max_connections=0\n' > "$SEC_TMP/live.properties"
  kill -HUP "$SERVER_PID"
  wait_for_reload_log 'FAILED config validation'
  "$CLIENT_BIN" --port 4439 --ca "$SEC_TMP/root.pem"
  printf 'max_connections=64\n' > "$SEC_TMP/live.properties"
  kill -HUP "$SERVER_PID"
  wait_for_reload_log 'atomic TLS certificate & config reload complete'
  "$CLIENT_BIN" --port 4439 --ca "$SEC_TMP/root.pem" --host other.example
  kill -TERM "$SERVER_PID"
  wait "$SERVER_PID"
  SERVER_PID=""
done

# 11d. Strict RFC 9114 HTTP/3 request-header validation + non-blocking FIFO static file defense
mkdir -p "$SEC_TMP/www"
printf 'HELLO_STATIC' > "$SEC_TMP/www/hello.txt"
mkfifo "$SEC_TMP/www/hang.fifo"
"$SERVER_BIN" --workers 4 --dev-cert --www "$SEC_TMP/www" --port 4439 > "$SEC_TMP/h3_srv.log" 2>&1 &
SERVER_PID=$!
sleep 0.4
(cd "$ROOT_DIR/tests/interop/go_quic_client" && \
  SPARK_QUIC_ADDR_V4=127.0.0.1:4439 \
  SPARK_H3_STRICT_TEST=1 \
  go test -v -count=1 -run "TestHTTP3MalformedHeadersAndFIFONonBlocking" ./...)
kill -TERM "$SERVER_PID"
wait "$SERVER_PID"
SERVER_PID=""

# 11e. Unauthenticated/invalid packets MUST NOT extend 300ms server idle timeout
cp "$ROOT_DIR/server.properties" "$SEC_TMP/idle.properties"
sed -i.bak 's/^idle_timeout_ms.*/idle_timeout_ms = 300/' "$SEC_TMP/idle.properties"
sed -i.bak 's/^drain_period_ms.*/drain_period_ms = 100/' "$SEC_TMP/idle.properties"
"$SERVER_BIN" --dev-cert --config "$SEC_TMP/idle.properties" --port 4439 > "$SEC_TMP/idle_srv.log" 2>&1 &
SERVER_PID=$!
sleep 0.4
(cd "$ROOT_DIR/tests/interop/go_quic_client" && \
  SPARK_QUIC_ADDR_V4=127.0.0.1:4439 \
  SPARK_IDLE_AUTH_TEST=1 \
  go test -v -count=1 -run "TestInvalidPacketsDoNotExtendIdleTimeout" ./...)
kill -TERM "$SERVER_PID"
wait "$SERVER_PID"
SERVER_PID=""

# 11f. Sustained connection/handshake/stream exhaustion & clean recovery
cp "$ROOT_DIR/server.properties" "$SEC_TMP/exhaust.properties"
sed -i.bak 's/^max_connections.*/max_connections = 24/' "$SEC_TMP/exhaust.properties"
sed -i.bak 's/^retry_hs_threshold.*/retry_hs_threshold = 6/' "$SEC_TMP/exhaust.properties"
sed -i.bak 's/^idle_timeout_ms.*/idle_timeout_ms = 400/' "$SEC_TMP/exhaust.properties"
sed -i.bak 's/^drain_period_ms.*/drain_period_ms = 100/' "$SEC_TMP/exhaust.properties"
"$SERVER_BIN" --dev-cert --config "$SEC_TMP/exhaust.properties" --port 4439 > "$SEC_TMP/exhaust_srv.log" 2>&1 &
SERVER_PID=$!
sleep 0.4
(cd "$ROOT_DIR/tests/interop/go_quic_client" && \
  SPARK_QUIC_ADDR_V4=127.0.0.1:4439 \
  SPARK_EXHAUSTION_TEST=1 \
  go test -v -count=1 -run "TestSustainedCapacityExhaustionAndRecovery" ./...)
kill -TERM "$SERVER_PID"
wait "$SERVER_PID"
SERVER_PID=""

# 11g. Linux runtime getrandom() EINTR retry & permanent-error fail-closed LD_PRELOAD fault injection
if [ "$(uname -s)" = "Linux" ]; then
  echo "--- Running Linux getrandom() LD_PRELOAD fault-injection checks ---"
  cat > "$SEC_TMP/rng_fault.c" <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/types.h>

typedef ssize_t (*getrandom_fn)(void *, size_t, unsigned int);
static int g_calls = 0;

ssize_t getrandom(void *buf, size_t buflen, unsigned int flags) {
  const char *mode = getenv("SPARK_RNG_FAULT");
  if (mode && mode[0] == 'E' && mode[1] == 'I' && mode[2] == 'N') {
    if (g_calls++ < 3) {
      errno = EINTR;
      return -1;
    }
  } else if (mode && mode[0] == 'E' && mode[1] == 'I' && mode[2] == 'O') {
    errno = EIO;
    return -1;
  }
  getrandom_fn real_gr = (getrandom_fn)dlsym(RTLD_NEXT, "getrandom");
  if (!real_gr) {
    errno = ENOSYS;
    return -1;
  }
  return real_gr(buf, buflen, flags);
}
EOF
  cc -shared -fPIC -O2 "$SEC_TMP/rng_fault.c" -o "$SEC_TMP/rng_fault.so" -ldl
  "$SERVER_BIN" --dev-cert --port 4439 > "$SEC_TMP/rng_srv.log" 2>&1 &
  SERVER_PID=$!
  sleep 0.4
  # Transient EINTR (3 times) MUST retry and succeed!
  LD_PRELOAD="$SEC_TMP/rng_fault.so" SPARK_RNG_FAULT=EINTR "$CLIENT_BIN" --port 4439 --dev-cert
  # Permanent EIO MUST fail closed immediately (exit code 1, not timeout 124/137/143) with explicit CSPRNG error!
  EIO_RC=0
  timeout 3s env LD_PRELOAD="$SEC_TMP/rng_fault.so" SPARK_RNG_FAULT=EIO "$CLIENT_BIN" --port 4439 --dev-cert > "$SEC_TMP/rng_eio.log" 2>&1 || EIO_RC=$?
  if [ "$EIO_RC" -eq 0 ]; then
    echo "FAIL: client succeeded despite permanent getrandom() EIO failure!" >&2
    rm -rf "$SEC_TMP"
    exit 1
  fi
  if [ "$EIO_RC" -eq 124 ] || [ "$EIO_RC" -eq 137 ] || [ "$EIO_RC" -eq 143 ]; then
    echo "FAIL: client hung until timeout (rc=$EIO_RC) on permanent getrandom() EIO failure!" >&2
    cat "$SEC_TMP/rng_eio.log" >&2 || true
    rm -rf "$SEC_TMP"
    exit 1
  fi
  if [ "$EIO_RC" -ne 1 ] || ! grep -q "Failed to obtain cryptographic randomness from OS CSPRNG" "$SEC_TMP/rng_eio.log"; then
    echo "FAIL: unexpected exit ($EIO_RC) or missing CSPRNG error message on permanent getrandom() EIO!" >&2
    cat "$SEC_TMP/rng_eio.log" >&2 || true
    rm -rf "$SEC_TMP"
    exit 1
  fi
  kill -TERM "$SERVER_PID"
  wait "$SERVER_PID"
  SERVER_PID=""
fi

if "$OPENSSL_BIN" list -kem-algorithms 2>/dev/null | grep -F 'ML-KEM-768' >/dev/null; then
  echo "=== Hybrid-only TLS 1.3 over QUIC ==="
  "$SERVER_BIN" --dev-cert --require-hybrid-kex --workers 4 --port 4439 > "$SEC_TMP/hybrid.log" 2>&1 &
  SERVER_PID=$!
  sleep 0.4
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    cat "$SEC_TMP/hybrid.log" >&2
    exit 1
  fi
  (cd "$ROOT_DIR/tests/interop/go_quic_client" && \
    SPARK_HYBRID_KEX_TEST=1 SPARK_QUIC_ADDR_V4=127.0.0.1:4439 \
      go test -v -count=1 -timeout 20s -run '^TestHybridOnlyKeyExchange$' .)
  python3 - "$OPENSSL_BIN" "$ROOT_DIR/tests/interop/server_cert.pem" <<'PY'
import subprocess
import sys

# The explicit key-share marker sends only the classical share in ClientHello 1.
result = subprocess.run(
    [sys.argv[1], "s_client", "-quic", "-connect", "127.0.0.1:4439",
     "-alpn", "hq-interop", "-groups", "*X25519:X25519MLKEM768",
     "-servername", "localhost", "-verify_hostname", "localhost",
     "-CAfile", sys.argv[2], "-verify_return_error", "-brief", "-msg", "-no_ign_eof"],
    input="", capture_output=True, text=True, timeout=15,
)
if (result.returncode or "CONNECTION ESTABLISHED" not in result.stderr
        or "cf 21 ad 74" not in result.stdout.lower()):
    raise SystemExit(f"Hybrid HelloRetryRequest failed:\n{result.stdout}\n{result.stderr}")
print("OpenSSL verified the certificate and completed a hybrid HelloRetryRequest handshake.")
PY
  cleanup
  SERVER_PID=""
fi

rm -rf "$SEC_TMP"

echo ""
echo "================================================================"
echo "  ALL CROSS-LANGUAGE QUIC v1 INTEROPERABILITY TESTS PASSED!"
echo "================================================================"
