#!/usr/bin/env bash
# Run from repo root on POSIX or MSYS2. The optional suffix is .exe on Windows.
set -euo pipefail
suffix=${1:-}
log=srv_smoke.log
"./bin/quic_server_main$suffix" --workers 1 --dev-cert --port 4433 >"$log" 2>&1 &
pid=$!
cleanup() {
    local result=$?
    trap - EXIT
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
        if [[ $suffix == .exe ]]; then
            wait "$pid" || true
        else
            wait "$pid" || result=1
        fi
    else
        echo "Server exited before cleanup" >&2
        result=1
    fi
    if (( result )); then cat "$log" >&2; fi
    exit "$result"
}
trap cleanup EXIT
for ((i=0; i<200; ++i)); do
    kill -0 "$pid" 2>/dev/null || exit 1
    if grep -Eq 'listening on IPv[46] port 4433([^0-9]|$)' "$log"; then
        "./bin/quic_client_main$suffix" --port 4433 --dev-cert --host localhost
        exit 0
    fi
    sleep 0.05
done
echo 'Timed out waiting for the QUIC server to bind port 4433' >&2
exit 1
