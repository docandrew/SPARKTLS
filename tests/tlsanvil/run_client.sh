#!/bin/bash
# TLS-Anvil adversarial protocol test suite -- CLIENT mode.
#
# Runs the TLS-Anvil docker image as an adversarial server against SPARKTLS's
# tls_fetch client. Covers client-side TLS 1.2 and TLS 1.3 handshake,
# ServerHello, EncryptedExtensions, CertificateRequest, Alert, and state-machine
# conformance that server-only runs (tests/tlsanvil/run.sh and tlsfuzzer) never
# exercise.
#
# Uses a lightweight host-side loopback trigger daemon so TLS-Anvil (running in
# Docker with --network host) triggers native host bin/examples/tls_fetch with
# zero glibc/library mismatch inside the container.
#
# Skipped automatically if Docker isn't available.
set +e
DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$DIR/../.."
CLIENT="$REPO_ROOT/bin/examples/tls_fetch"
PORT="${TLSANVIL_CLIENT_PORT:-8444}"
TRIGGER_PORT="${TLSANVIL_TRIGGER_PORT:-18444}"
export ALR_NON_INTERACTIVE=1
export NO_COLOR=1
OUTPUT_DIR="${TLSANVIL_CLIENT_OUTPUT_DIR:-/tmp/tlsanvil_client_out_$$}"

if ! command -v docker >/dev/null 2>&1; then
    echo "=== TLS-Anvil (client) ==="
    echo "  SKIP: docker not installed"
    exit 0
fi

if docker info >/dev/null 2>&1; then
    DOCKER_PREFIX=""
elif getent group docker | grep -qw "$USER" \
     && sg docker -c "docker info" >/dev/null 2>&1; then
    DOCKER_PREFIX="sg docker -c "
elif command -v sudo >/dev/null && sudo -n docker info >/dev/null 2>&1; then
    DOCKER_PREFIX="sudo "
else
    echo "=== TLS-Anvil (client) ==="
    echo "  SKIP: docker not accessible (add \$USER to docker group)"
    exit 0
fi
docker_run() {
    if [ "$DOCKER_PREFIX" = "sg docker -c " ]; then
        sg docker -c "docker $*"
    else
        ${DOCKER_PREFIX}docker "$@"
    fi
}

if [ "${TLSANVIL_SKIP_BUILD:-0}" != "1" ]; then
    echo "Rebuilding sparktls + examples..."
    (cd "$REPO_ROOT" && alr -n --no-tty build 2>&1 | tail -2)
    (cd "$REPO_ROOT/examples" && alr -n --no-tty build 2>&1 | tail -2)
fi

if [ ! -x "$CLIENT" ]; then
    echo "FAIL: tls_fetch not built ($CLIENT)"
    exit 2
fi

mkdir -p "$OUTPUT_DIR"
rm -rf "$OUTPUT_DIR"/* 2>/dev/null || true

# Container-side trigger script: pokes the host trigger daemon, which runs
# tls_fetch -k --non-fips https://127.0.0.1:$PORT/ with a short timeout.
# Note: /dev/tcp requires bash (present at /usr/bin/bash in the Anvil image).
cat > "$OUTPUT_DIR/trigger.sh" <<EOF
#!/usr/bin/bash
exec 3<>/dev/tcp/127.0.0.1/$TRIGGER_PORT 2>/dev/null && read -r _ <&3 || true
exit 0
EOF
chmod +x "$OUTPUT_DIR/trigger.sh"

# Host-side loopback trigger daemon (one client launch per TCP poke).
# SIGCHLD=SIG_IGN prevents zombie accumulation across thousands of handshakes;
# timeout 4 kills stalled connections when Anvil holds a socket open.
python3 - "$TRIGGER_PORT" "$PORT" "$CLIENT" <<'PY' &
import signal, socket, subprocess, sys
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
tport, port, client = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", tport))
srv.listen(64)
while True:
    conn, _ = srv.accept()
    try:
        subprocess.Popen(
            ["timeout", "4", client, "-k", "--non-fips", "--timeout", "1", f"https://localhost:{port}/"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        conn.sendall(b"OK\n")
    finally:
        conn.close()
PY
TRIGGER_PID=$!
trap 'kill "$TRIGGER_PID" 2>/dev/null || true' EXIT
sleep 0.5

echo "=== TLS-Anvil adversarial client test ==="
echo "Pulling TLS-Anvil image (fast if cached)..."
docker_run pull ghcr.io/tls-attacker/tlsanvil:latest 2>&1 | tail -1

echo "Running TLS-Anvil client suite against $CLIENT (port $PORT)..."
docker_run run --rm --network host -v "$OUTPUT_DIR:/output" \
    ghcr.io/tls-attacker/tlsanvil:latest \
    -outputFolder /output -strength 1 -ignoreCache -disableTcpDump \
    -parallelHandshakes "${TLSANVIL_PARALLEL_HANDSHAKES:-1}" \
    ${TLSANVIL_EXTRA_ARGS:-} \
    client -port "$PORT" -triggerScript /output/trigger.sh >"$OUTPUT_DIR/run.log" 2>&1
RC=$?

kill "$TRIGGER_PID" 2>/dev/null || true

if [ -f "$DIR/EXPECTED_CLIENT_FAILURES.txt" ]; then
    python3 "$DIR/summarize.py" "$OUTPUT_DIR" --expected "$DIR/EXPECTED_CLIENT_FAILURES.txt" \
        $([ "${1:-}" = "--update-baseline" ] && echo --update-baseline)
else
    python3 "$DIR/summarize.py" "$OUTPUT_DIR"
fi
exit $?
