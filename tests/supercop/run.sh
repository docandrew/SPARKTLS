#!/usr/bin/env bash
# Run SUPERCOP (supercop-20261018) derandomized checksum, memory-safety,
# overlap/alignment, optional TIMECOP (Valgrind), and cycle-count testing
# across SPARKMLDSA, SPARKMLKEM, SPARKTLSCrypto, and SPARKNaCl.
#
# Usage:
#   ./run.sh mldsa           # FIPS 204 ML-DSA-44/65/87 (hedged + det) vs frozen + pinned ref
#   ./run.sh all             # All 25 fast primitives across all 4 crates
#   ./run.sh timecop         # Valgrind TIMECOP=1 strict CT suite across sparktlscrypto
#   ./run.sh crypto_kem mlkem768   # Single SUPERCOP <op> <prim>
#
# Environment variables:
#   SUPERCOP_TARBALL=/path/to/supercop-20261018.tar.xz
#   SUPERCOP_WORKDIR=/tmp/spark_supercop_work
#   ONLY_SPARK=1             # (default 1) skip unrelated upstream impls via sticky bit
#   VERIFY_REF=1             # (default 1) also build & cross-check pinned pq-crystals ref
#   TIMECOP=1                # enable Valgrind TIMECOP constant-time checks
#   TIMECOP_STRICT=1         # fail if any tested impl reports timecop_fail/timecop_error
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BRIDGE="$DIR/bridge"
MODE="${1:-mldsa}"
if [ "$MODE" = "timecop" ]; then
  export TIMECOP=1
  export TIMECOP_STRICT="${TIMECOP_STRICT:-1}"
fi
if [ "${TIMECOP:-}" != "" ]; then
  DEFAULT_WORK="/tmp/spark_supercop_timecop"
  BRIDGE_MODE="timecop"
  BRIDGE_LIB="$BRIDGE/lib/timecop/libspark_supercop.a"
else
  DEFAULT_WORK="/tmp/spark_supercop_work"
  BRIDGE_MODE="native"
  BRIDGE_LIB="$BRIDGE/lib/libspark_supercop.a"
fi
WORK="${SUPERCOP_WORKDIR:-$DEFAULT_WORK}"
CACHE="$WORK/cache"
SC_VER="supercop-20261018"
SC_SHA256="9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288"
PQC_COMMIT="d35ba3fe5449bee3e6d43e1f296c3ca818bd36be"
SC_DIR="$WORK/$SC_VER"
PQC_DIR="$CACHE/pqcrystals-dilithium-ref-$PQC_COMMIT"
ONLY_SPARK="${ONLY_SPARK:-1}"
VERIFY_REF="${VERIFY_REF:-1}"

mkdir -p "$CACHE"

# 1. Build Ada C-ABI bridge and bundle all static archives into one .a
echo "=== [1/5] Building spark_supercop Ada bridge (mode=$BRIDGE_MODE) ==="
( cd "$BRIDGE" && SPARK_SUPERCOP_MODE="$BRIDGE_MODE" alr -n --no-tty build --release )

BUNDLE="$WORK/libspark_supercop_all.a"
eval "$(cd "$BRIDGE" && alr exec -- sh -c '
  echo "GPR_PATH=\"$GPR_PROJECT_PATH\""
  echo "ADALIB=\"$(gnatls -v | awk "/adalib/ {print \$1; exit}")\""
  echo "export PATH=\"$PATH\""
')"

# Inside `nix develop`, Alire's toolchain gcc links against the host dynamic
# loader (/lib64/ld-linux-x86-64.so.2), which lacks libc6-dbg on GitHub's
# ubuntu-24.04 runners and causes Nix's Valgrind (TIMECOP=1) to abort.
# Mirror tests/ctgrind/run.sh by pointing the ELF interpreter at Nix's loader
# via a slash-free wrapper (SUPERCOP turns compiler strings into filenames).
SC_CC="gcc"
SC_CXX="g++"
if [ -n "${NIX_CC:-}" ] && [ -f "$NIX_CC/nix-support/dynamic-linker" ]; then
  NIX_LD="$(cat "$NIX_CC/nix-support/dynamic-linker")"
  REAL_GCC="$(command -v gcc)"
  REAL_GXX="$(command -v g++)"
  mkdir -p "$WORK/bin"
  for pair in "sc-gcc:$REAL_GCC" "sc-g++:$REAL_GXX"; do
    wname="${pair%%:*}"
    rbin="${pair#*:}"
    cat > "$WORK/bin/$wname" <<WRAP
#!/usr/bin/env bash
link=1
for a in "\$@"; do
  case "\$a" in -c|-S|-E|--version|-v) link=0 ;; esac
done
if [ "\$link" = "1" ]; then
  exec "$rbin" "\$@" -Wl,--dynamic-linker="$NIX_LD"
else
  exec "$rbin" "\$@"
fi
WRAP
    chmod +x "$WORK/bin/$wname"
  done
  export PATH="$WORK/bin:$PATH"
  SC_CC="sc-gcc"
  SC_CXX="sc-g++"
fi

# Resolve exact archives from alr environment
LIBS=("$BRIDGE_LIB")
IFS=':' read -ra GPR_DIRS <<< "$GPR_PATH"
for d in "${GPR_DIRS[@]}"; do
  [ -d "$d/lib" ] || continue
  for cand in \
    "$d/lib/libsparkmldsa.a" \
    "$d/lib/libsparkmlkem.a" \
    "$d/lib/assume_bmi2_adx/libsparktlscrypto.a" \
    "$d/lib/libsparktlscrypto.a" \
    "$d/lib/libSparknacl.a" \
    "$d/lib/generic_none/libkeccak.a" \
    "$d/lib/libkeccak.a"; do
    if [ -f "$cand" ]; then
      # Avoid adding both assume_bmi2_adx and plain libsparktlscrypto.a
      if [[ "$cand" == */lib/libsparktlscrypto.a ]] && [ -f "$d/lib/assume_bmi2_adx/libsparktlscrypto.a" ]; then
        continue
      fi
      LIBS+=("$cand")
    fi
  done
done
[ -f "$ADALIB/libgnat.a" ] && LIBS+=("$ADALIB/libgnat.a")

echo "Bundling ${#LIBS[@]} archives into $BUNDLE:"
printf '  %s\n' "${LIBS[@]}"
{
  echo "create $BUNDLE"
  for lib in "${LIBS[@]}"; do
    echo "addlib $lib"
  done
  echo "save"
  echo "end"
} | ar -M
ranlib "$BUNDLE"

# 2. Obtain, verify SHA-256, & unpack supercop-20261018
echo "=== [2/5] Preparing $SC_VER (pinned SHA-256) ==="
TARBALL="${SUPERCOP_TARBALL:-$CACHE/$SC_VER.tar.xz}"
if [ ! -f "$TARBALL" ]; then
  echo "Downloading https://bench.cr.yp.to/supercop/$SC_VER.tar.xz ..."
  curl -fsSL -o "$TARBALL.part" "https://bench.cr.yp.to/supercop/$SC_VER.tar.xz"
  mv "$TARBALL.part" "$TARBALL"
fi
echo "$SC_SHA256  $TARBALL" | sha256sum -c --quiet || {
  echo "ERROR: SHA-256 mismatch for $TARBALL (expected $SC_SHA256)" >&2
  exit 1
}
if [ ! -d "$SC_DIR" ]; then
  echo "Unpacking $TARBALL into $WORK ..."
  tar -xJf "$TARBALL" -C "$WORK"
  if [ "${TIMECOP:-}" != "" ]; then
    # Valgrind-safe baseline ISA (avoids Zen 5 AVX-512 SIGILL under Valgrind)
    printf '%s -march=x86-64-v2 -mtune=generic -O2 -g -fno-tree-vectorize -fwrapv\n' "$SC_CC" > "$SC_DIR/okcompilers/c"
    printf '%s -march=x86-64-v2 -mtune=generic -O2 -g -fno-tree-vectorize -fwrapv\n' "$SC_CXX" > "$SC_DIR/okcompilers/cpp"
  else
    # Keep a single fast native GCC compiler in okcompilers/c so runs are snappy
    printf '%s -march=native -mtune=native -O3 -fomit-frame-pointer -fwrapv\n' "$SC_CC" > "$SC_DIR/okcompilers/c"
    printf '%s -march=native -mtune=native -O3 -fomit-frame-pointer -fwrapv\n' "$SC_CXX" > "$SC_DIR/okcompilers/cpp"
  fi
fi

# 3. Fetch & SHA-256-verify commit-pinned pq-crystals FIPS 204 C reference (optional when VERIFY_REF=0)
echo "=== [3/5] Preparing pq-crystals FIPS 204 C reference (commit ${PQC_COMMIT:0:12}, VERIFY_REF=$VERIFY_REF) ==="
PQC_ARG=""
if [ "$VERIFY_REF" = "1" ]; then
  if [ ! -f "$PQC_DIR/sign.c" ]; then
    mkdir -p "$PQC_DIR"
    PQC_BASE="https://raw.githubusercontent.com/pq-crystals/dilithium/$PQC_COMMIT/ref"
    for fn in config.h fips202.c fips202.h ntt.c ntt.h packing.c packing.h \
              params.h poly.c poly.h polyvec.c polyvec.h reduce.c reduce.h \
              rounding.c rounding.h sign.c sign.h symmetric.h symmetric-shake.c; do
      curl -fsSL -o "$PQC_DIR/$fn" "$PQC_BASE/$fn"
    done
  fi
  ( cd "$PQC_DIR" && sha256sum -c "$DIR/pqcrystals-dilithium-ref.sha256" --quiet ) || {
    echo "ERROR: SHA-256 mismatch in pinned pq-crystals/dilithium ref ($PQC_COMMIT)" >&2
    exit 1
  }
  PQC_ARG="$PQC_DIR"
fi

# 4. Initialize SUPERCOP once & inject bundled SPARK archive into libsupercop.a
echo "=== [4/5] Initializing SUPERCOP & generating shims ==="
HOSTSHORT="$(hostname | sed 's/\..*//' | tr -cd '[a-z][A-Z][0-9]' | tr '[A-Z]' '[a-z]')"
SC_BENCH="$SC_DIR/bench/$HOSTSHORT"
if [ ! -d "$SC_BENCH/lib" ]; then
  ( cd "$SC_DIR" && sh do-part init ) || true
fi

ABI="$("$SC_BENCH/bin/okabi" | head -1)"
SC_LIB="$SC_BENCH/lib/$ABI/libsupercop.a"
if [ ! -f "$SC_LIB" ]; then
  echo "ERROR: SUPERCOP init failed to produce $SC_LIB" >&2
  exit 1
fi

# Build SUPERCOP's derandomized knownrandombytes.o + fastrandombytes.o (via chacha20)
if [ ! -f "$SC_BENCH/lib/$ABI/knownrandombytes.o" ]; then
  echo "Bootstrapping SUPERCOP knownrandombytes.o (crypto_stream/chacha20 -> crypto_rng/chacha20)..."
  while IFS= read -r apih; do
    idir="$(dirname "$apih")"
    case "$idir" in
      */e/ref) chmod -t "$idir" ;;
      *)       chmod +t "$idir" ;;
    esac
  done < <(find "$SC_DIR/crypto_stream/chacha20" -name "api.h")
  ( cd "$SC_DIR" && sh do-part crypto_stream chacha20 ) >/dev/null 2>&1 || true
  ( cd "$SC_DIR" && sh do-part crypto_rng chacha20 ) >/dev/null 2>&1 || true
  if [ ! -f "$SC_BENCH/lib/$ABI/knownrandombytes.o" ]; then
    echo "ERROR: failed to build knownrandombytes.o" >&2
    exit 1
  fi
fi

# Refresh libsupercop.a with our freshly built SPARK bundle
if [ ! -f "$SC_BENCH/lib/$ABI/libsupercop.orig.a" ]; then
  cp "$SC_LIB" "$SC_BENCH/lib/$ABI/libsupercop.orig.a"
fi
{
  echo "create $SC_LIB"
  echo "addlib $SC_BENCH/lib/$ABI/libsupercop.orig.a"
  echo "addlib $BUNDLE"
  echo "save"
  echo "end"
} | ar -M
ranlib "$SC_LIB"

python3 "$DIR/gen_shims.py" "$SC_DIR" "$PQC_ARG"

# Helper: hide non-SPARK upstream impls with sticky bit (+t) when ONLY_SPARK=1
mask_other_impls() {
  local op="$1" prim="$2"
  [ "$ONLY_SPARK" = "1" ] || return 0
  local pdir="$SC_DIR/$op/$prim"
  [ -d "$pdir" ] || return 0
  while IFS= read -r apih; do
    local idir
    idir="$(dirname "$apih")"
    case "$idir" in
      */sparkmldsa|*/sparkmlkem|*/sparktlscrypto|*/sparknacl)
        chmod -t "$idir"
        ;;
      */pqcrystals_ref)
        if [ "$VERIFY_REF" = "1" ]; then
          chmod -t "$idir"
        else
          chmod +t "$idir"
        fi
        ;;
      *)
        chmod +t "$idir"
        ;;
    esac
  done < <(find "$pdir" -name "api.h")
}

# Build target primitive list
TARGETS=()
if [ "$MODE" = "mldsa" ]; then
  TARGETS=(
    "crypto_sign mldsa44"
    "crypto_sign mldsa65"
    "crypto_sign mldsa87"
    "crypto_sign mldsa44det"
    "crypto_sign mldsa65det"
    "crypto_sign mldsa87det"
  )
elif [ "$MODE" = "timecop" ]; then
  # All 7 sparktlscrypto secret-bearing primitives (plus sparknacl peers on
  # ed25519, curve25519, poly1305) — all expected to achieve strict timecop_pass.
  TARGETS=(
    "crypto_aead aes128gcmv1"
    "crypto_aead aes256gcmv1"
    "crypto_sign ed25519"
    "crypto_scalarmult curve25519"
    "crypto_scalarmult nistp256"
    "crypto_onetimeauth poly1305"
    "crypto_auth hmacsha256"
    "crypto_stream chacha20"
    "crypto_stream salsa20"
    "crypto_stream xsalsa20"
    "crypto_core salsa20"
    "crypto_core hsalsa20"
  )
elif [ "$MODE" = "all" ]; then
  TARGETS=(
    "crypto_sign mldsa44"
    "crypto_sign mldsa65"
    "crypto_sign mldsa87"
    "crypto_sign mldsa44det"
    "crypto_sign mldsa65det"
    "crypto_sign mldsa87det"
    "crypto_kem mlkem768"
    "crypto_kem mlkem1024"
    "crypto_aead aes128gcmv1"
    "crypto_aead aes256gcmv1"
    "crypto_sign ed25519"
    "crypto_scalarmult curve25519"
    "crypto_scalarmult nistp256"
    "crypto_onetimeauth poly1305"
    "crypto_hash sha1"
    "crypto_hash sha256"
    "crypto_hash sha384"
    "crypto_hash sha512"
    "crypto_auth hmacsha256"
    "crypto_secretbox xsalsa20poly1305"
    "crypto_stream chacha20"
    "crypto_stream salsa20"
    "crypto_stream xsalsa20"
    "crypto_core salsa20"
    "crypto_core hsalsa20"
  )
elif [ $# -eq 2 ]; then
  TARGETS=("$1 $2")
else
  echo "Usage: $0 [mldsa|all|timecop|<crypto_op> <prim>]" >&2
  exit 2
fi

# 5. Execute SUPERCOP do-part for every target and verify checksums
echo "=== [5/5] Running SUPERCOP tests (${#TARGETS[@]} primitives) ==="
RESULTS_LOG="$WORK/results.tsv"
: > "$RESULTS_LOG"
FAILS=0

for entry in "${TARGETS[@]}"; do
  read -r op prim <<< "$entry"
  mask_other_impls "$op" "$prim"
  echo "--- SUPERCOP: $op/$prim ---"
  ( cd "$SC_DIR" && sh do-part "$op" "$prim" ) > "$WORK/last_${op}_${prim}.log" 2>&1 || true

  DATA="$SC_BENCH/data"
  # Parse try / tryfails lines for this primitive
  if grep -qE " $op $prim/.* tryfails " "$DATA"; then
    echo "  FAIL (tryfails) in $op/$prim:"
    grep -E " $op $prim/.* tryfails " "$DATA" | head -n 10 | sed 's/^/    /'
    FAILS=$((FAILS + 1))
  fi

  # Extract every try line: "... try <small>/<big> <ok|fails|unknown> <cycles> ... <impl>"
  TRY_COUNT=0
  while IFS= read -r line; do
    TRY_COUNT=$((TRY_COUNT + 1))
    cs="$(echo "$line" | awk '{for(i=1;i<=NF;i++) if($i=="try") {print $(i+1); break}}')"
    st="$(echo "$line" | awk '{for(i=1;i<=NF;i++) if($i=="try") {print $(i+2); break}}')"
    cyc="$(echo "$line" | awk '{for(i=1;i<=NF;i++) if($i=="try") {print $(i+3); break}}')"
    impl="$(echo "$line" | awk '{for(i=1;i<=NF;i++) if($i=="try") {print $(i+6); break}}')"
    printf "%s/%s\t%s\t%s\t%s\t%s\n" "$op" "$prim" "$impl" "$st" "$cyc" "$cs" | tee -a "$RESULTS_LOG"
    if [ "$st" != "ok" ]; then
      echo "  FAIL: $impl checksum status is '$st' (expected 'ok')"
      FAILS=$((FAILS + 1))
    fi
  done < <(grep -E " $op $prim/.* try " "$DATA" || true)

  if [ "$TRY_COUNT" -eq 0 ]; then
    echo "  FAIL: no SUPERCOP try results produced for $op/$prim (check $WORK/last_${op}_${prim}.log)"
    FAILS=$((FAILS + 1))
  fi

  # Report (and optionally enforce) TIMECOP results if TIMECOP is enabled
  if [ "${TIMECOP:-}" != "" ]; then
    grep -E " $op $prim/.* timecop_(pass|fail|error) " "$DATA" | sed 's/^/  [TIMECOP] /' || true
    if [ "${TIMECOP_STRICT:-0}" = "1" ]; then
      if ! grep -qE " $op $prim/.* timecop_pass " "$DATA"; then
        echo "  FAIL (TIMECOP_STRICT): no timecop_pass line recorded for $op/$prim"
        FAILS=$((FAILS + 1))
      fi
      if grep -qE " $op $prim/.* (timecop_fail|timecop_error) " "$DATA"; then
        echo "  FAIL (TIMECOP_STRICT): constant-time violation or error in $op/$prim"
        FAILS=$((FAILS + 1))
      fi
    fi
  fi

  # Cross-check ML-DSA: assert sparkmldsa checksum == pqcrystals_ref checksum when VERIFY_REF=1
  if [[ "$op" == "crypto_sign" && "$prim" == mldsa* && "$VERIFY_REF" = "1" ]]; then
    cs_spark="$(awk -F'\t' -v k="$op/$prim" '$1==k && $2 ~ /sparkmldsa$/ {print $5}' "$RESULTS_LOG" | tail -1)"
    cs_ref="$(awk -F'\t' -v k="$op/$prim" '$1==k && $2 ~ /pqcrystals_ref$/ {print $5}' "$RESULTS_LOG" | tail -1)"
    if [ -z "$cs_spark" ] || [ -z "$cs_ref" ] || [ "$cs_spark" != "$cs_ref" ]; then
      echo "  FAIL: $op/$prim checksum MISMATCH! sparkmldsa=$cs_spark vs pqcrystals_ref=$cs_ref"
      FAILS=$((FAILS + 1))
    else
      echo "  MATCH: $op/$prim sparkmldsa == pqcrystals_ref == frozen ($cs_spark)"
    fi
  fi
done

echo ""
echo "================================================================"
echo "  SUPERCOP SUMMARY ($SC_VER)"
echo "================================================================"
column -t -s $'\t' "$RESULTS_LOG" || cat "$RESULTS_LOG"
echo "================================================================"
if [ "$FAILS" -ne 0 ]; then
  echo "OVERALL: FAIL ($FAILS failures)"
  exit 1
fi
echo "OVERALL: PASS (0 failures)"
