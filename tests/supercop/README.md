# SUPERCOP (`supercop-20261018`) Test Harness for SPARKTLS Cryptography

This self-contained harness runs Daniel J. Bernstein & Tanja Lange's
[SUPERCOP](https://bench.cr.yp.to/supercop.html) (`supercop-20261018`)
derandomized checksum, memory-safety (guard canaries, unaligned/overlapping
buffers), cycle-count, and Valgrind **TIMECOP** constant-time tests against
all four cryptographic crates without modifying any crate source or patching
upstream SUPERCOP:

- **SPARKMLDSA**: FIPS 204 `mldsa44`, `mldsa65`, `mldsa87` (hedged & deterministic)
- **SPARKMLKEM**: FIPS 203 `mlkem768`, `mlkem1024`
- **SPARKTLSCrypto**: `aes128gcmv1`, `aes256gcmv1`, `ed25519`, `curve25519`,
  `nistp256`, `poly1305`, `sha1`, `sha256`, `sha384`, `sha512`, `hmacsha256`
- **SPARKNaCl 4.0.1** (read-only baseline): `ed25519`, `curve25519`, `poly1305`,
  `sha256`, `sha384`, `sha512`, `rfsb509`, `xsalsa20poly1305`, `chacha20`,
  `salsa20`, `xsalsa20`, `core/salsa20`, `core/hsalsa20`

## Pinned Upstream Inputs & Multi-Oracle ML-DSA Checksums

All external inputs are pinned by cryptographic hash and verified on every run:

- **`supercop-20261018.tar.xz`**: SHA-256
  `9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288`
- **`pq-crystals/dilithium` (`ref/`)**: pinned commit
  `d35ba3fe5449bee3e6d43e1f296c3ca818bd36be`, verified per-file against
  `pqcrystals-dilithium-ref.sha256`
- **Frozen FIPS 204 ML-DSA checksums** (`checksums/crypto_sign/mldsa*/`):
  **triply verified bit-for-bit** across three independent implementations:
  1. `SPARKMLDSA` (pure-SPARK FIPS 204)
  2. `pq-crystals/dilithium` `ref/` @ `d35ba3fe5449bee3e6d43e1f296c3ca818bd36be`
  3. `pq-code-package/mldsa-native` `v2.1.0` @ `c9999d77599a9f0f0281ad745ad59a83f177b22c`

## Usage

```bash
# FIPS 204 ML-DSA-44/65/87 (hedged + det) vs frozen checksums + pinned pq-crystals ref
bash tests/supercop/run.sh mldsa

# All 25 fast primitives (37 implementations) across all 4 crates
bash tests/supercop/run.sh all

# Strict Valgrind TIMECOP constant-time suite (all 7 sparktlscrypto + 8 sparknacl CT impls)
bash tests/supercop/run.sh timecop

# Offline run against cached supercop tarball + frozen checksums only (no GitHub fetch)
VERIFY_REF=0 SUPERCOP_TARBALL=/path/to/supercop-20261018.tar.xz bash tests/supercop/run.sh mldsa

# Single SUPERCOP primitive (including slow crypto_hash/rfsb509)
bash tests/supercop/run.sh crypto_hash rfsb509
```

## CI Workflow

See `.github/workflows/supercop.yml` for the two CI jobs:
- `supercop-checksums`: runs `tests/supercop/run.sh all`
- `supercop-timecop`: runs `tests/supercop/run.sh timecop` (`TIMECOP=1 TIMECOP_STRICT=1`)
