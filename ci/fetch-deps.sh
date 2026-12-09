#!/usr/bin/env bash
# Clone the sibling crates that alire.toml pins by relative path.
#
# Why this exists: sparktls's alire.toml pins sparkx509, sparktlscrypto,
# sparkmlkem and sparkentropy with `path='../<name>'`; sparknacl comes
# from the Alire index. That is deliberate — it lets local
# development edit the crates side by side and have sparktls pick the changes
# up immediately. But CI checks out only sparktls, so those paths dangle and
# Alire falls back to the community index, where sparkx509 and sparktlscrypto
# are not published. The build then fails before anything is tested.
#
# `actions/checkout` cannot place a repo outside $GITHUB_WORKSPACE, so we
# clone the siblings ourselves into the parent directory.
#
# Idempotent: existing checkouts are left alone, so it is harmless to run on a
# developer machine that already has the siblings.
#
# Usage:  ci/fetch-deps.sh

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PARENT="$(dirname "$ROOT")"

# Commit-pinned for reproducibility. Bump deliberately, not by tracking a
# branch — a moving dependency makes CI failures impossible to bisect.
# Pins as of 2026-09-15. Override with the environment variable to test
# against a different revision (e.g. SPARKTLSCRYPTO_REF=master).
SPARKX509_URL="https://github.com/docandrew/sparkx509.git"
SPARKX509_REF="${SPARKX509_REF:-80188dace434ac79d0151d8ef34a7e93f849a653}"   # master 2026-12-08 (RFC 5280 DN equality, ocsp-nocheck, duplicate CRL ext rejection & proofs)

SPARKTLSCRYPTO_URL="https://github.com/docandrew/sparktlscrypto.git"
SPARKTLSCRYPTO_REF="${SPARKTLSCRYPTO_REF:-c1b098a5a74980c3aa568367a89ff6d77167af9e}"   # master 2026-12-04 (Fiat-Crypto pure-SPARK P-384 + fixed-base table)


# ML-KEM-768/1024 for hybrid & pure PQ key exchange (a library dependency).
SPARKMLKEM_URL="https://github.com/docandrew/sparkmlkem.git"
SPARKMLKEM_REF="${SPARKMLKEM_REF:-d9a8f03f16ac24921fbb22d975d7ba891c39aac0}"   # master 2026-09-24, PR #2 (build with -fno-tree-vrp)

# ML-DSA-44/65/87 (FIPS 204) for post-quantum TLS 1.3 signatures and certs.
SPARKMLDSA_URL="https://github.com/docandrew/sparkmldsa.git"
SPARKMLDSA_REF="${SPARKMLDSA_REF:-90b56b6ff5ab5b953e2fcf501417040e0fd67e25}"   # master 2026-12-03, initial pure-SPARK FIPS 204 ML-DSA-44/65/87

#  SPARK PIV client + Linux usbfs CCID transport; the examples project
#  (tls_yubikey_server, piv_signer) withs sparkpiv_linux.gpr. Library code
#  never depends on it.
SPARKPIV_URL="https://github.com/docandrew/sparkpiv.git"
SPARKPIV_REF="${SPARKPIV_REF:-df7f05ae02f732094a4229a4c2c1cc3e6ac35b56}"   # main 2026-09-24, PR #2 (build with -fno-tree-vrp)

# Needed by examples/ (pinned ../../sparkentropy). Without it the examples
# build fails and tls_fetch / tls_blocking_server never exist -- which the
# integration, protocol (tlsfuzzer), realworld and benchmark suites all need.
SPARKENTROPY_URL="https://github.com/docandrew/sparkentropy.git"
SPARKENTROPY_REF="${SPARKENTROPY_REF:-d92938ebf6cde3074dacc89a1da50a208f57af20}"   # main 2026-09-24, PR #3 (-fno-tree-vrp guard)

clone_at() {
    local url="$1" ref="$2" dir="$3"
    if [[ -d "$PARENT/$dir" ]]; then
        echo "== $dir already present, leaving it alone"
        return
    fi
    echo "== cloning $dir @ ${ref:0:12}"
    git clone --quiet "$url" "$PARENT/$dir"
    git -C "$PARENT/$dir" checkout --quiet "$ref"
}

# Directory names must match the paths in alire.toml. All lowercase, which
# is also what `git clone` produces from the repo names -- no override needed.
clone_at "$SPARKX509_URL"      "$SPARKX509_REF"      "sparkx509"
clone_at "$SPARKTLSCRYPTO_URL" "$SPARKTLSCRYPTO_REF" "sparktlscrypto"
clone_at "$SPARKENTROPY_URL"   "$SPARKENTROPY_REF"   "sparkentropy"
clone_at "$SPARKMLKEM_URL"     "$SPARKMLKEM_REF"     "sparkmlkem"
clone_at "$SPARKMLDSA_URL"     "$SPARKMLDSA_REF"     "sparkmldsa"
clone_at "$SPARKPIV_URL"       "$SPARKPIV_REF"       "sparkpiv"

# sparknacl comes from the Alire index (sparknacl ^4.0.0 -> 4.0.1), not from a
# sibling clone: its git manifest pins gnatprove ^14.1.1, which no release of
# gnatprove 16 can satisfy, while the index release only requires gnat >= 14.2.1.
echo "== sibling crates ready under $PARENT"
ls -d "$PARENT"/sparkx509 "$PARENT"/sparktlscrypto "$PARENT"/sparkentropy "$PARENT"/sparkmlkem "$PARENT"/sparkmldsa 2>/dev/null
