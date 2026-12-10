#!/bin/bash
# Benchmark SPARKTLS handshake throughput vs OpenSSL
#
# Measures:
#   1. Handshakes/sec (X25519MLKEM768 PQ hybrid): SPARKTLS vs OpenSSL
#   2. Handshakes/sec (X25519 classical):         SPARKTLS vs OpenSSL
#   3. x509 certificate validation throughput:    SPARKTLS vs OpenSSL
#
# Prerequisites: openssl, tls_bench_server binary, x509_validate binary
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
REPO="$DIR/.."

# ---------------------------------------------------------------------------
# Force a RELEASE build before measuring.
#
# run_all.sh --checked leaves the tree built with SPARKTLS_BUILD_MODE=debug
# (-Og, no inlining), SPARKTLS_CONTRACTS=enabled (-gnata) and runtime checks
# unsuppressed. Benchmarking whatever happens to be on disk after a test run
# therefore measures an unoptimized binary with assertions live: measured
# 2026-08-16, that reported SPARKTLS handshakes at 0.66x OpenSSL, where the
# release build is 1.55x. Rebuild here so the script cannot be fooled.
# Set BENCH_NO_REBUILD=1 to skip (e.g. when measuring a tree you built
# deliberately some other way).
# ---------------------------------------------------------------------------
if [ "${BENCH_NO_REBUILD:-0}" != "1" ]; then
    echo "Rebuilding in release mode (set BENCH_NO_REBUILD=1 to skip)..."
    export SPARKTLS_BUILD_MODE=optimize
    export SPARKTLS_CONTRACTS=disabled
    export SPARKTLS_RUNTIME_CHECKS=disabled
    export ALR_NON_INTERACTIVE=1
    ( cd "$REPO" && alr build ) > /tmp/bench_build.log 2>&1 || {
        echo "Release rebuild FAILED; see /tmp/bench_build.log" >&2; exit 1; }
    ( cd "$REPO/examples" && alr exec -- gprbuild -P sparktls_examples.gpr -j0 ) \
        >> /tmp/bench_build.log 2>&1 || {
        echo "Examples rebuild FAILED; see /tmp/bench_build.log" >&2; exit 1; }
    #  FIPS integrity test: RBG.Init refuses to start without the MACs.
    "$REPO/tools/fips_inject/inject_all.sh" "$REPO/bin/examples" >> /tmp/bench_build.log 2>&1
    ( cd "$REPO" && alr exec -- gprbuild -P tests/x509/x509_validate.gpr -j0 ) \
        >> /tmp/bench_build.log 2>&1 || true
fi
SPARKTLS_SERVER="$REPO/bin/examples/tls_bench_server"
X509_VALIDATE="$REPO/bin/tests/x509_validate"
CERT="$REPO/tests/certs/server.crt"
KEY="$REPO/tests/certs/server.key"
PORT_SPARK=8443
PORT_OSSL=8444
DURATION="${DURATION:-10}"

# Generate test certs if needed
if [ ! -f "$CERT" ]; then
    mkdir -p "$(dirname "$CERT")"
    openssl genpkey -algorithm ED25519 -out "$KEY" 2>/dev/null
    openssl req -new -x509 -key "$KEY" -out "$CERT" \
        -days 365 -subj "/CN=localhost" 2>/dev/null
    echo "Generated test certs"
fi

BENCH_TMP="$(mktemp -d)"
cleanup() {
    kill "${SPARK_PID:-}" 2>/dev/null || true
    kill "${OSSL_PID:-}"  2>/dev/null || true
    rm -rf "$BENCH_TMP" "${CHAIN_DIR:-}"
}
trap cleanup EXIT

make_group_cnf() {
    local group="$1" out="$2"
    cat > "$out" <<EOF
openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
Groups = ${group}
EOF
}

run_handshake_group() {
    local label="$1" group="$2"
    local cnf="$BENCH_TMP/openssl_${group}.cnf"
    make_group_cnf "$group" "$cnf"

    echo "--- Handshakes (${label}, ${DURATION}s each) ---"

    local sp_conns="" sp_secs="" os_conns="" os_secs=""

    if [ -f "$SPARKTLS_SERVER" ]; then
        # Single-threaded epoll server matching openssl s_server (no per-connection
        # thread/stack creation). --non-fips enables standalone X25519 alongside PQ.
        "$SPARKTLS_SERVER" "$CERT" "$KEY" "$PORT_SPARK" --non-fips >/dev/null 2>&1 &
        SPARK_PID=$!
        sleep 0.5

        if kill -0 "$SPARK_PID" 2>/dev/null; then
            local res
            res=$(OPENSSL_CONF="$cnf" openssl s_time -connect "localhost:$PORT_SPARK" \
                -new -time "$DURATION" 2>&1 || true)
            echo "  SPARKTLS:"
            echo "$res" | tail -3 | sed 's/^/    /'
            sp_conns=$(echo "$res" | awk '/real seconds/ {print $1}')
            sp_secs=$(echo "$res"  | awk '/real seconds/ {print $4}')
            kill "$SPARK_PID" 2>/dev/null || true
            wait "$SPARK_PID" 2>/dev/null || true
            SPARK_PID=""
        else
            echo "  SPARKTLS server failed to start"
        fi
    else
        echo "  SPARKTLS server not found: $SPARKTLS_SERVER"
        echo "  Build with: cd examples && alr build"
    fi

    openssl s_server -key "$KEY" -cert "$CERT" -accept "$PORT_OSSL" \
        -tls1_3 -groups "$group" -quiet -naccept 100000 &>/dev/null &
    OSSL_PID=$!
    sleep 0.5

    if kill -0 "$OSSL_PID" 2>/dev/null; then
        local res
        res=$(OPENSSL_CONF="$cnf" openssl s_time -connect "localhost:$PORT_OSSL" \
            -new -time "$DURATION" 2>&1 || true)
        echo "  OpenSSL:"
        echo "$res" | tail -3 | sed 's/^/    /'
        os_conns=$(echo "$res" | awk '/real seconds/ {print $1}')
        os_secs=$(echo "$res"  | awk '/real seconds/ {print $4}')
        kill "$OSSL_PID" 2>/dev/null || true
        wait "$OSSL_PID" 2>/dev/null || true
        OSSL_PID=""
    else
        echo "  OpenSSL server failed to start (group ${group} unsupported by this OpenSSL?)"
    fi

    if [ -n "$sp_conns" ] && [ -n "$os_conns" ] && [ "${os_conns:-0}" -gt 0 ]; then
        awk -v lbl="$label" -v sc="$sp_conns" -v ss="${sp_secs:-$DURATION}" \
            -v oc="$os_conns" -v os="${os_secs:-$DURATION}" \
            'BEGIN {
                sr = sc / ss; orate = oc / os;
                printf "  => %-28s SPARKTLS %7.0f/s vs OpenSSL %7.0f/s (%.2fx)\n", lbl, sr, orate, sr / orate;
            }'
    fi
    echo ""
    sleep 0.3
}

echo "============================================"
echo "  SPARKTLS Handshake Benchmark"
echo "============================================"
echo ""

# Test 1: Post-quantum hybrid TLS 1.3 (X25519MLKEM768)
if openssl list -kem-algorithms 2>/dev/null | grep -qi "ML-KEM-768"; then
    run_handshake_group "X25519MLKEM768 (PQ hybrid)" "X25519MLKEM768"
else
    echo "--- Handshakes (X25519MLKEM768): SKIPPED (host OpenSSL lacks ML-KEM-768) ---"
    echo ""
fi

# Test 2: Classical TLS 1.3 (X25519)
run_handshake_group "X25519 (classical)" "X25519"

# -----------------------------------------------------------
# Test 3: x509 certificate validation throughput
# -----------------------------------------------------------
# Measured IN-PROCESS on both sides.
#
# This test used to run a shell loop that fork/exec'd a whole binary per
# validation, plus a `date` subprocess per iteration to check the clock.
# At ~16 ms per spawn it reported ~60 validations/sec for BOTH sides --
# i.e. it measured process creation, not certificate validation, and so
# showed the two as equal no matter how either performed. In-process the
# real figure is ~5000/sec.
#
# It also compared unlike work: it validated tests/certs/server.crt, which
# carries no extendedKeyUsage. SPARKTLS requires EKU serverAuth on a TLS
# leaf (CA/Browser Forum baseline requirements); bare `openssl verify`
# ignores EKU unless given -purpose. So OpenSSL was timing a SUCCESS and
# SPARKTLS a FAILURE. We now mint a CA -> leaf chain carrying SAN, EKU
# serverAuth and KU digitalSignature, and pass -purpose sslserver to
# OpenSSL, so both sides do the same work and both succeed.
# -----------------------------------------------------------
echo "--- Test 3: x509 certificate validation throughput ---"

X509_ITERS="${X509_ITERS:-5000}"
CHAIN_DIR="$(mktemp -d)"

# CA
openssl genpkey -algorithm ED25519 -out "$CHAIN_DIR/ca.key" 2>/dev/null
openssl req -new -x509 -key "$CHAIN_DIR/ca.key" -out "$CHAIN_DIR/ca.crt" \
    -days 365 -subj "/CN=Bench Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

# Leaf issued BY the CA (not self-signed)
openssl genpkey -algorithm ED25519 -out "$CHAIN_DIR/leaf.key" 2>/dev/null
openssl req -new -key "$CHAIN_DIR/leaf.key" -out "$CHAIN_DIR/leaf.csr" \
    -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in "$CHAIN_DIR/leaf.csr" -CA "$CHAIN_DIR/ca.crt" \
    -CAkey "$CHAIN_DIR/ca.key" -CAcreateserial -out "$CHAIN_DIR/leaf.crt" \
    -days 365 -extfile <(printf "subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n") 2>/dev/null

if [ -f "$X509_VALIDATE" ] && [ -f "$CHAIN_DIR/leaf.crt" ]; then
    # Sanity: both must AGREE the chain is valid, or the numbers are
    # comparing different work and must not be reported.
    # NB: "|| RC=$?" is required -- under `set -e` a bare non-zero exit here
    # would terminate the script before we could inspect it, which is exactly
    # the case this check exists to detect.
    SP_RC=0
    "$X509_VALIDATE" "$CHAIN_DIR/leaf.crt" "$CHAIN_DIR/ca.crt" --hostname localhost >/dev/null 2>&1 || SP_RC=$?
    OS_RC=0
    openssl verify -purpose sslserver -CAfile "$CHAIN_DIR/ca.crt" "$CHAIN_DIR/leaf.crt" >/dev/null 2>&1 || OS_RC=$?
    if [ "$SP_RC" -ne 0 ] || [ "$OS_RC" -ne 0 ]; then
        echo "  SKIPPED: validators disagree on the test chain" \
             "(sparktls=$SP_RC openssl=$OS_RC) -- would compare unlike work"
    else
        # SPARKTLS: N validations inside one process
        SP_OUT=$("$X509_VALIDATE" "$CHAIN_DIR/leaf.crt" "$CHAIN_DIR/ca.crt" \
                    --hostname localhost --repeat "$X509_ITERS" 2>&1 | tail -1)
        echo "  SPARKTLS x509: $SP_OUT"

        # OpenSSL: same count in ONE process by repeating the cert argument,
        # so spawn cost is amortised the same way.
        ARGS=(); for _ in $(seq "$X509_ITERS"); do ARGS+=("$CHAIN_DIR/leaf.crt"); done
        START=$(date +%s%N)
        openssl verify -purpose sslserver -CAfile "$CHAIN_DIR/ca.crt" "${ARGS[@]}" >/dev/null 2>&1 || true
        MS=$(( ($(date +%s%N) - START) / 1000000 ))
        [ "$MS" -lt 1 ] && MS=1
        echo "  OpenSSL x509:  $X509_ITERS validations in ${MS} ms ($((X509_ITERS * 1000 / MS))/sec)"
    fi
else
    echo "  x509_validate or test chain not found"
fi

echo ""
echo "============================================"
echo "  Done"
echo "============================================"
