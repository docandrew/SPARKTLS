#!/bin/bash
# sparktls_cli smoke lane: every subcommand, every key algorithm, checked
# against OpenSSL and against a real handshake with the material it made.
#
#   tests/cli/run.sh            # builds cli/ if needed, ~15 s
#
# Summary line: === CLI: <passed>/<total> passed, <failed> failed ===
DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$DIR/../.."
CLI="$REPO_ROOT/bin/sparktls_cli"
SERVER="$REPO_ROOT/bin/examples/tls_blocking_server"
export ALR_NON_INTERACTIVE=1 NO_COLOR=1

if [ ! -x "$CLI" ]; then
    (cd "$REPO_ROOT/cli" && alr -n --no-tty build 2>&1 | tail -2)
fi
if [ ! -x "$CLI" ]; then
    echo "=== CLI: 0/1 passed, 1 failed ==="; echo "  FAIL: bin/sparktls_cli not built"; exit 1
fi

PASS=0; FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); [ -n "${2:-}" ] && printf '%s\n' "$2" | head -5 | sed 's/^/      /'; }
check() {   # label command...   (must succeed)
    local label=$1; shift; local out
    if out=$("$@" 2>&1); then pass "$label"; else fail "$label" "$out"; fi
}
check_fails() {   # label command...   (must fail)
    local label=$1; shift; local out
    if out=$("$@" 2>&1); then fail "$label (unexpectedly succeeded)" "$out"; else pass "$label"; fi
}

W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
PORT=${SPARKTLS_CLI_TEST_PORT:-18630}
echo "=== sparktls_cli smoke tests ($W) ==="

for algo in ed25519 p256 p384 mldsa44 mldsa65 mldsa87; do
    K="$W/$algo"; mkdir -p "$K"
    check "$algo: generate key"        "$CLI" generate "$algo" key to "$K/ca.key"
    check "$algo: create ca"           "$CLI" create ca for "Test CA $algo" using "$K/ca.key" to "$K/ca.crt" valid-for 30
    check "$algo: generate leaf key"   "$CLI" generate "$algo" key to "$K/leaf.key"
    check "$algo: sign leaf with ca"   "$CLI" sign "$K/leaf.key" with-ca "$K/ca.key" "$K/ca.crt" for localhost to "$K/leaf.crt" with-san localhost,127.0.0.1 valid-for 30
    check "$algo: create csr"          "$CLI" create csr for example.test using "$K/leaf.key" to "$K/leaf.csr" with-san example.test
    check "$algo: sign-csr"            "$CLI" sign-csr "$K/leaf.csr" with-ca "$K/ca.key" "$K/ca.crt" to "$K/csr-leaf.crt" valid-for 30
    check "$algo: devcert"             "$CLI" devcert localhost to "$K/dev.key" "$K/dev.crt" algo "$algo"
    check "$algo: show"                "$CLI" show "$K/leaf.crt"
    check "$algo: verify leaf"         "$CLI" verify "$K/leaf.crt" --ca "$K/ca.crt" --host localhost
    check "$algo: verify csr-signed"   "$CLI" verify "$K/csr-leaf.crt" --ca "$K/ca.crt" --host example.test
    check_fails "$algo: verify rejects wrong host"  "$CLI" verify "$K/leaf.crt" --ca "$K/ca.crt" --host other.test
    check_fails "$algo: verify rejects wrong ca"    "$CLI" verify "$K/leaf.crt" --ca "$K/dev.crt"
    #  OpenSSL must agree with everything we produced.
    check "$algo: openssl parses key"   openssl pkey -in "$K/leaf.key" -noout
    check "$algo: openssl parses cert"  openssl x509 -in "$K/leaf.crt" -noout -text
    check "$algo: openssl verifies chain" openssl verify -CAfile "$K/ca.crt" "$K/leaf.crt"
    check "$algo: openssl verifies csr"  openssl req -in "$K/leaf.csr" -noout -verify
    check "$algo: openssl accepts devcert" openssl verify -CAfile "$K/dev.crt" "$K/dev.crt"
    #  And a handshake: our server with the CLI's material, OpenSSL client.
    if [ -x "$SERVER" ]; then
        SPARKTLS_PORT=$PORT "$SERVER" "$K/leaf.crt" "$K/leaf.key" >/dev/null 2>&1 &
        SPID=$!; sleep 0.7
        out=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -CAfile "$K/ca.crt" -verify_return_error 2>&1)
        kill $SPID 2>/dev/null; wait $SPID 2>/dev/null
        if echo "$out" | grep -q "Verify return code: 0 (ok)" && echo "$out" | grep -q "Cipher is TLS"; then
            pass "$algo: handshake with CLI-issued certificate, chain verified by OpenSSL"
        else
            fail "$algo: handshake with CLI-issued certificate" "$(echo "$out" | grep -E 'Verify|error|alert' | head -3)"
        fi
        PORT=$((PORT + 1))
    fi
done

check_fails "rejects unknown command" "$CLI" frobnicate
check_fails "rejects missing key file" "$CLI" create ca for x using "$W/nope.key" to "$W/nope.crt"

#  Hardening checks (2026-09-14 security sweep).
K="$W/p256"
mode=$(stat -c %a "$K/leaf.key")
if [ "$mode" = "600" ]; then pass "private key file is mode 0600"; else fail "private key file is mode 0600 (got $mode)"; fi
mode=$(stat -c %a "$K/leaf.crt")
if [ "$mode" = "644" ]; then pass "certificate file is mode 0644"; else fail "certificate file is mode 0644 (got $mode)"; fi
check_fails "refuses to overwrite an existing key file"   "$CLI" generate p256 key to "$K/leaf.key"
check_fails "refuses to overwrite an existing certificate" "$CLI" devcert localhost to "$W/x.key" "$K/leaf.crt"
check_fails "rejects an IPv4 SAN octet above 255 (sign)"   "$CLI" sign "$K/leaf.key" with-ca "$K/ca.key" "$K/ca.crt" for h to "$W/bad1.crt" with-san 999.1.1.1
check_fails "rejects an IPv4 SAN octet above 255 (csr)"    "$CLI" create csr for h using "$K/leaf.key" to "$W/bad1.csr" with-san 999.1.1.1
check_fails "rejects valid-for 0"                          "$CLI" sign "$K/leaf.key" with-ca "$K/ca.key" "$K/ca.crt" for h to "$W/bad2.crt" valid-for 0
check_fails "rejects valid-for beyond year 9999"           "$CLI" sign "$K/leaf.key" with-ca "$K/ca.key" "$K/ca.crt" for h to "$W/bad3.crt" valid-for 4000000
LONG=$(printf 'a%.0s' $(seq 1 300))
check_fails "rejects an over-long name instead of truncating" "$CLI" devcert "$LONG" to "$W/l.key" "$W/l.crt"
check_fails "rejects an over-long output path"             "$CLI" generate p256 key to "$W/$LONG.key"
[ -f "$W/bad1.crt" ] || [ -f "$W/bad2.crt" ] || [ -f "$W/bad3.crt" ] || [ -f "$W/l.key" ] && fail "a refused command still wrote a file" || pass "refused commands leave no files behind"
#  Proof of possession: a CSR whose signature was corrupted must not be signed.
python3 - "$K/leaf.csr" "$W/tampered.csr" <<'PY'
import base64, sys
pem = open(sys.argv[1]).read().splitlines()
der = bytearray(base64.b64decode("".join(l for l in pem if not l.startswith("-----"))))
der[-1] ^= 0x01                    # last byte of the signature
b = base64.b64encode(bytes(der)).decode()
open(sys.argv[2], "w").write("-----BEGIN CERTIFICATE REQUEST-----\n" + "\n".join(b[i:i+64] for i in range(0, len(b), 64)) + "\n-----END CERTIFICATE REQUEST-----\n")
PY
check_fails "sign-csr refuses a CSR whose signature does not verify" "$CLI" sign-csr "$W/tampered.csr" with-ca "$K/ca.key" "$K/ca.crt" to "$W/tampered.crt"
check "sign-csr still accepts a genuine CSR"               "$CLI" sign-csr "$K/leaf.csr" with-ca "$K/ca.key" "$K/ca.crt" to "$W/genuine.crt"
check "issued leaf carries EKU serverAuth"                 sh -c "openssl x509 -in '$K/leaf.crt' -noout -ext extendedKeyUsage | grep -q 'Server Authentication'"

#  Post-Quantum UX, RFC 9881 key encodings, full OpenSSL <-> SPARKTLS PQ matrix
PQW="$W/pq_ux"; mkdir -p "$PQW"
check "devcert defaults to ML-DSA-65 [Post-Quantum]"       sh -c "'$CLI' devcert localhost to '$PQW/dev.key' '$PQW/dev.crt' && '$CLI' show '$PQW/dev.crt' | grep -q 'ML-DSA-65' && '$CLI' show '$PQW/dev.crt' | grep -q '\[Post-Quantum\]'"
check "devcert-classical defaults to P-256"                sh -c "'$CLI' devcert-classical localhost to '$PQW/cdev.key' '$PQW/cdev.crt' && '$CLI' show '$PQW/cdev.crt' | grep -q 'EC P-256'"
check "generate post-quantum alias"                        "$CLI" generate post-quantum key to "$PQW/pq_alias.key"
check "generate pq alias"                                  "$CLI" generate pq key to "$PQW/pq_short.key"

wait_port() {
    local p=$1 i=0
    while [ $i -lt 100 ]; do
        if ss -lnt 2>/dev/null | grep -q ":$p "; then return 0; fi
        sleep 0.02; i=$((i + 1))
    done
    return 1
}

FETCH="$REPO_ROOT/bin/examples/tls_fetch"
MTLS_CLIENT="$REPO_ROOT/bin/examples/mtls_test_client"

#  All 3 RFC 9881 key encodings (seed / expanded / both) across all 3 ML-DSA variants:
#  generated by sparktls_cli, parsed by OpenSSL, signed by CLI, verified by OpenSSL,
#  and served live by OpenSSL s_server to SPARKTLS tls_fetch --pq=pure.
for algo in mldsa44 mldsa65 mldsa87; do
    for fmt in seed expanded both; do
        KF="$PQW/${algo}_${fmt}"
        check "generate $algo as $fmt"                       "$CLI" generate "$algo" key to "$KF.key" as "$fmt"
        check "openssl parses $algo ($fmt)"                  openssl pkey -in "$KF.key" -noout
        check "cli signs cert from $algo ($fmt)"             "$CLI" sign "$KF.key" with-ca "$W/$algo/ca.key" "$W/$algo/ca.crt" for localhost to "$KF.crt" with-san localhost,127.0.0.1 valid-for 30
        check "openssl verifies cert from $algo ($fmt)"      openssl verify -CAfile "$W/$algo/ca.crt" "$KF.crt"
        if [ -x "$FETCH" ]; then
            openssl s_server -accept "$PORT" -cert "$KF.crt" -key "$KF.key" -groups MLKEM1024 -WWW >/dev/null 2>&1 &
            OPID=$!; wait_port "$PORT"
            out=$("$FETCH" -v --cafile "$W/$algo/ca.crt" --pq=pure "https://localhost:$PORT/" 2>&1)
            kill $OPID 2>/dev/null; wait $OPID 2>/dev/null
            if echo "$out" | grep -q "PURE POST-QUANTUM" && echo "$out" | grep -q "MLKEM1024"; then
                pass "openssl s_server ($algo/$fmt key) <-> tls_fetch --pq=pure"
            else
                fail "openssl s_server ($algo/$fmt key) <-> tls_fetch --pq=pure" "$out"
            fi
            PORT=$((PORT + 1))
        fi
    done
done

check "create pki mints ML-DSA-87 CA + ML-DSA-65 leaf"     "$CLI" create pki for localhost in "$PQW/pki"
check "verify pki with require-pq passes"                  "$CLI" verify "$PQW/pki/server.crt" --ca "$PQW/pki/ca.crt" --host localhost require-pq
check "openssl verifies create pki chain"                  openssl verify -CAfile "$PQW/pki/ca.crt" "$PQW/pki/server.crt"
check_fails "verify require-pq rejects classical P-256"    "$CLI" verify "$W/p256/leaf.crt" --ca "$W/p256/ca.crt" --host localhost require-pq

#  Tampered ML-DSA CSR proof-of-possession rejection
python3 - "$W/mldsa65/leaf.csr" "$PQW/tampered_mldsa.csr" <<'PY'
import base64, sys
pem = open(sys.argv[1]).read().splitlines()
der = bytearray(base64.b64decode("".join(l for l in pem if not l.startswith("-----"))))
der[-1] ^= 0x01
b = base64.b64encode(bytes(der)).decode()
open(sys.argv[2], "w").write("-----BEGIN CERTIFICATE REQUEST-----\n" + "\n".join(b[i:i+64] for i in range(0, len(b), 64)) + "\n-----END CERTIFICATE REQUEST-----\n")
PY
check_fails "sign-csr refuses tampered ML-DSA-65 CSR"      "$CLI" sign-csr "$PQW/tampered_mldsa.csr" with-ca "$W/mldsa65/ca.key" "$W/mldsa65/ca.crt" to "$PQW/tampered_mldsa.crt"

#  Mixed CA x leaf signature matrix: every CA algo signing ML-DSA-65 leaf,
#  and ML-DSA-87 CA signing every leaf algo (verified by both CLI and OpenSSL).
MIXW="$W/mixed"; mkdir -p "$MIXW"
for ca_algo in ed25519 p256 p384 mldsa44 mldsa65 mldsa87; do
    check "mixed chain: $ca_algo CA signs mldsa65 leaf" \
        "$CLI" sign "$W/mldsa65/leaf.key" with-ca "$W/$ca_algo/ca.key" "$W/$ca_algo/ca.crt" \
        for localhost to "$MIXW/${ca_algo}_ca_mldsa65_leaf.crt" with-san localhost,127.0.0.1 valid-for 30
    check "mixed chain ($ca_algo CA -> mldsa65): cli verify" \
        "$CLI" verify "$MIXW/${ca_algo}_ca_mldsa65_leaf.crt" --ca "$W/$ca_algo/ca.crt" --host localhost
    check "mixed chain ($ca_algo CA -> mldsa65): openssl verify" \
        openssl verify -CAfile "$W/$ca_algo/ca.crt" "$MIXW/${ca_algo}_ca_mldsa65_leaf.crt"
done
for leaf_algo in ed25519 p256 p384 mldsa44 mldsa87; do
    check "mixed chain: mldsa87 CA signs $leaf_algo leaf" \
        "$CLI" sign "$W/$leaf_algo/leaf.key" with-ca "$W/mldsa87/ca.key" "$W/mldsa87/ca.crt" \
        for localhost to "$MIXW/mldsa87_ca_${leaf_algo}_leaf.crt" with-san localhost,127.0.0.1 valid-for 30
    check "mixed chain (mldsa87 CA -> $leaf_algo): cli verify" \
        "$CLI" verify "$MIXW/mldsa87_ca_${leaf_algo}_leaf.crt" --ca "$W/mldsa87/ca.crt" --host localhost
    check "mixed chain (mldsa87 CA -> $leaf_algo): openssl verify" \
        openssl verify -CAfile "$W/mldsa87/ca.crt" "$MIXW/mldsa87_ca_${leaf_algo}_leaf.crt"
done

#  Full bidirectional OpenSSL <-> SPARKTLS interop matrix:
#  ALL 6 signature types x ALL 3 PQ KEX groups (X25519MLKEM768, MLKEM768, MLKEM1024)
#  in BOTH directions, verifying exact negotiated KEX group & peer signature algorithm.
ossl_sig_pat() {
    case "$1" in
        mldsa44) echo "mldsa44" ;;
        mldsa65) echo "mldsa65" ;;
        mldsa87) echo "mldsa87" ;;
        ed25519) echo "ed25519" ;;
        p256)    echo "ecdsa_secp256r1_sha256" ;;
        p384)    echo "ecdsa_secp384r1_sha384" ;;
    esac
}
fetch_sig_pat() {
    case "$1" in
        mldsa44) echo "ML-DSA-44" ;;
        mldsa65) echo "ML-DSA-65" ;;
        mldsa87) echo "ML-DSA-87" ;;
        ed25519) echo "Ed25519" ;;
        p256)    echo "ECDSA-P256-SHA256" ;;
        p384)    echo "ECDSA-P384-SHA384" ;;
    esac
}
is_mldsa() {
    case "$1" in mldsa44|mldsa65|mldsa87) return 0 ;; *) return 1 ;; esac
}

if [ -x "$SERVER" ] && [ -x "$FETCH" ]; then
    #  SPARKTLS <-> SPARKTLS pure PQ sanity check
    SPARKTLS_PORT=$PORT "$SERVER" "$PQW/pki/server.crt" "$PQW/pki/server.key" --pq=pure >/dev/null 2>&1 &
    SPID=$!; wait_port "$PORT"
    out=$("$FETCH" -v --cafile "$PQW/pki/ca.crt" --pq=pure "https://localhost:$PORT/" 2>&1)
    kill $SPID 2>/dev/null; wait $SPID 2>/dev/null
    if echo "$out" | grep -q "PURE POST-QUANTUM" && echo "$out" | grep -q "MLKEM1024" && echo "$out" | grep -q "ML-DSA-65"; then
        pass "tls_blocking_server --pq=pure <-> tls_fetch --pq=pure (MLKEM1024 + ML-DSA-65)"
    else
        fail "tls_blocking_server --pq=pure <-> tls_fetch --pq=pure" "$out"
    fi
    PORT=$((PORT + 1))

    #  Direction 1: SPARKTLS server (tls_blocking_server) <-> OpenSSL s_client
    #  All 6 signature types x all 3 PQ KEX groups (18 combinations)
    for algo in ed25519 p256 p384 mldsa44 mldsa65 mldsa87; do
        K="$W/$algo"
        osig=$(ossl_sig_pat "$algo")
        SPARKTLS_PORT=$PORT "$SERVER" "$K/leaf.crt" "$K/leaf.key" --pq=preferred >/dev/null 2>&1 &
        SPID=$!; wait_port "$PORT"
        for grp in X25519MLKEM768 MLKEM768 MLKEM1024; do
            out=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -groups "$grp" -CAfile "$K/ca.crt" -verify_return_error 2>&1)
            if echo "$out" | grep -q "Verify return code: 0 (ok)" \
               && echo "$out" | grep -q "Cipher is TLS" \
               && echo "$out" | grep -q "Negotiated TLS1.3 group: $grp" \
               && echo "$out" | grep -q "Peer signature type: $osig"; then
                pass "SPARKTLS server <-> openssl s_client ($algo + $grp)"
            else
                fail "SPARKTLS server <-> openssl s_client ($algo + $grp)" "$(echo "$out" | grep -E 'Verify|Negotiated|Peer signature|error|alert' | head -5)"
            fi
        done
        kill $SPID 2>/dev/null; wait $SPID 2>/dev/null
        PORT=$((PORT + 1))
    done

    #  Direction 2: OpenSSL s_server (serving sparktls_cli certs) <-> SPARKTLS client (tls_fetch)
    #  All 6 signature types x all 3 PQ KEX groups (18 combinations)
    for algo in ed25519 p256 p384 mldsa44 mldsa65 mldsa87; do
        K="$W/$algo"
        fsig=$(fetch_sig_pat "$algo")
        for grp in X25519MLKEM768 MLKEM768 MLKEM1024; do
            #  Choose strictest valid PQ policy for this (algo, grp) pair
            if is_mldsa "$algo" && [ "$grp" != "X25519MLKEM768" ]; then
                pol="pure"; badge="PURE POST-QUANTUM"
            elif is_mldsa "$algo"; then
                pol="required"; badge="POST-QUANTUM"
            else
                pol="preferred"; badge=""
            fi
            openssl s_server -accept "$PORT" -cert "$K/leaf.crt" -key "$K/leaf.key" -groups "$grp" -WWW >/dev/null 2>&1 &
            OPID=$!; wait_port "$PORT"
            out=$("$FETCH" -v --cafile "$K/ca.crt" --pq="$pol" "https://localhost:$PORT/" 2>&1)
            kill $OPID 2>/dev/null; wait $OPID 2>/dev/null
            badge_ok=1
            if [ -n "$badge" ]; then
                echo "$out" | grep -q "$badge" || badge_ok=0
            else
                echo "$out" | grep -q "POST-QUANTUM" && badge_ok=0
            fi
            if echo "$out" | grep -q "Key Exchange: $grp" \
               && echo "$out" | grep -q "Peer Auth: $fsig" \
               && [ "$badge_ok" -eq 1 ]; then
                pass "openssl s_server <-> SPARKTLS client --pq=$pol ($algo + $grp)"
            else
                fail "openssl s_server <-> SPARKTLS client --pq=$pol ($algo + $grp)" "$out"
            fi
            PORT=$((PORT + 1))
        done
    done

    #  Migration chain policy check: P-256 root CA -> ML-DSA-65 leaf served by OpenSSL
    #  --pq=required MUST accept (permits legacy root during transition),
    #  --pq=pure MUST reject (requires ML-DSA trust anchor).
    openssl s_server -accept "$PORT" -cert "$MIXW/p256_ca_mldsa65_leaf.crt" -key "$W/mldsa65/leaf.key" -groups MLKEM1024 -WWW >/dev/null 2>&1 &
    OPID=$!; wait_port "$PORT"
    out=$("$FETCH" -v --cafile "$W/p256/ca.crt" --pq=required "https://localhost:$PORT/" 2>&1)
    if echo "$out" | grep -q "Key Exchange: MLKEM1024" && echo "$out" | grep -q "Peer Auth: ML-DSA-65"; then
        pass "migration chain (P-256 root -> ML-DSA-65 leaf): --pq=required accepts"
    else
        fail "migration chain (P-256 root -> ML-DSA-65 leaf): --pq=required accepts" "$out"
    fi
    if "$FETCH" -v --cafile "$W/p256/ca.crt" --pq=pure "https://localhost:$PORT/" >/dev/null 2>&1; then
        fail "migration chain (P-256 root -> ML-DSA-65 leaf): --pq=pure should reject classical root"
    else
        pass "migration chain (P-256 root -> ML-DSA-65 leaf): --pq=pure rejects classical root"
    fi
    kill $OPID 2>/dev/null; wait $OPID 2>/dev/null
    PORT=$((PORT + 1))

    #  Live Mutual TLS (mTLS) between OpenSSL and SPARKTLS with ML-DSA client certs
    #  Direction 1: SPARKTLS server --mtls-require --pq=pure <-> OpenSSL s_client
    SPARKTLS_PORT=$PORT "$SERVER" "$W/mldsa65/leaf.crt" "$W/mldsa65/leaf.key" --pq=pure --mtls-require "$W/mldsa87/ca.crt" >/dev/null 2>&1 &
    SPID=$!; wait_port "$PORT"
    for calgo in mldsa44 mldsa65 mldsa87; do
        out=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -groups MLKEM1024 \
              -CAfile "$W/mldsa65/ca.crt" -verify_return_error \
              -cert "$MIXW/mldsa87_ca_${calgo}_leaf.crt" -key "$W/$calgo/leaf.key" 2>&1)
        if echo "$out" | grep -q "Verify return code: 0 (ok)" && echo "$out" | grep -q "Negotiated TLS1.3 group: MLKEM1024"; then
            pass "mTLS: SPARKTLS server --pq=pure <-> openssl s_client ($calgo client cert)"
        else
            fail "mTLS: SPARKTLS server --pq=pure <-> openssl s_client ($calgo client cert)" "$(echo "$out" | grep -E 'Verify|error|alert' | head -4)"
        fi
    done
    #  Negative mTLS: client with no cert must be rejected
    out=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -groups MLKEM1024 -CAfile "$W/mldsa65/ca.crt" 2>&1)
    if echo "$out" | grep -qiE "certificate required|alert"; then
        pass "mTLS: SPARKTLS server --mtls-require rejects client without cert"
    else
        fail "mTLS: SPARKTLS server --mtls-require rejects client without cert" "$out"
    fi
    kill $SPID 2>/dev/null; wait $SPID 2>/dev/null
    PORT=$((PORT + 1))

    #  Direction 2: OpenSSL s_server -Verify 1 <-> SPARKTLS mtls_test_client
    if [ -x "$MTLS_CLIENT" ]; then
        openssl s_server -accept "$PORT" -cert "$W/mldsa65/leaf.crt" -key "$W/mldsa65/leaf.key" \
            -Verify 1 -CAfile "$W/mldsa87/ca.crt" -groups MLKEM1024 -rev >/dev/null 2>&1 &
        OPID=$!; wait_port "$PORT"
        for calgo in mldsa44 mldsa65 mldsa87; do
            if "$MTLS_CLIENT" --port "$PORT" --host localhost \
                --cert-file "$MIXW/mldsa87_ca_${calgo}_leaf.crt" --key-file "$W/$calgo/leaf.key" \
                --trust-cert "$W/mldsa65/ca.crt" --message $'hello-pq-mtls\n' --expect-echo >/dev/null 2>&1; then
                pass "mTLS: openssl s_server <-> SPARKTLS client ($calgo client cert + MLKEM1024)"
            else
                fail "mTLS: openssl s_server <-> SPARKTLS client ($calgo client cert + MLKEM1024)"
            fi
        done
        kill $OPID 2>/dev/null; wait $OPID 2>/dev/null
        PORT=$((PORT + 1))
    fi

    #  Adversarial security regression checks (C-4, H-11)
    #  C-4: CSR with trailing bytes appended to DER must be rejected by sign-csr
    python3 - "$W/mldsa65/leaf.csr" "$W/mldsa65/leaf_trailing.csr" <<'PYEOF'
import base64, sys
pem = open(sys.argv[1]).read()
lines = [l.strip() for l in pem.splitlines() if l.strip() and not l.startswith("-----")]
der = base64.b64decode("".join(lines)) + b"\x00\x00"
b64 = base64.b64encode(der).decode()
wrapped = "\n".join(b64[i:i+64] for i in range(0, len(b64), 64))
open(sys.argv[2], "w").write(f"-----BEGIN CERTIFICATE REQUEST-----\n{wrapped}\n-----END CERTIFICATE REQUEST-----\n")
PYEOF
    if "$CLI" sign-csr "$W/mldsa65/leaf_trailing.csr" with-ca "$W/mldsa65/ca.key" "$W/mldsa65/ca.crt" to "$W/mldsa65/bad_trailing.crt" >/dev/null 2>&1; then
        fail "C-4: sign-csr must reject CSR with trailing DER bytes"
    else
        pass "C-4: sign-csr rejects CSR with trailing DER bytes"
    fi
    #  C-4: sign-csr must reject non-CSR PEM label (e.g. CERTIFICATE)
    if "$CLI" sign-csr "$W/mldsa65/leaf.crt" with-ca "$W/mldsa65/ca.key" "$W/mldsa65/ca.crt" to "$W/mldsa65/bad_label.crt" >/dev/null 2>&1; then
        fail "C-4: sign-csr must reject CERTIFICATE PEM label"
    else
        pass "C-4: sign-csr rejects non-CSR PEM label"
    fi
    #  H-11: tls_blocking_server and tls_fetch fail closed on unknown --pq= / --revocation= / bad --mtls-require
    if "$SERVER" "$W/mldsa65/leaf.crt" "$W/mldsa65/leaf.key" --pq=bogus >/dev/null 2>&1; then
        fail "H-11: tls_blocking_server must fail closed on --pq=bogus"
    else
        pass "H-11: tls_blocking_server fails closed on --pq=bogus"
    fi
    if "$SERVER" "$W/mldsa65/leaf.crt" "$W/mldsa65/leaf.key" --mtls-require "$W/does_not_exist.crt" >/dev/null 2>&1; then
        fail "H-11: tls_blocking_server must fail closed on missing --mtls-require CA"
    else
        pass "H-11: tls_blocking_server fails closed on missing --mtls-require CA"
    fi
    if "$FETCH" --pq=bogus https://localhost:8443/ >/dev/null 2>&1; then
        fail "H-11: tls_fetch must fail closed on --pq=bogus"
    else
        pass "H-11: tls_fetch fails closed on --pq=bogus"
    fi
    if "$FETCH" --revocation=bogus https://localhost:8443/ >/dev/null 2>&1; then
        fail "H-11: tls_fetch must fail closed on --revocation=bogus"
    else
        pass "H-11: tls_fetch fails closed on --revocation=bogus"
    fi
fi

TOTAL=$((PASS + FAIL))
echo "=== CLI: $PASS/$TOTAL passed, $FAIL failed ==="
[ $FAIL -eq 0 ] && exit 0 || exit 1
