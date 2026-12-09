# Frozen FIPS 204 ML-DSA SUPERCOP Checksums

Upstream `supercop-20261018` does not yet ship FIPS 204 `crypto_sign/mldsa*`
primitives (only pre-standardization `dilithium2/3/5`).

Every `checksumsmall` and `checksumbig` file in this directory was **triply
verified bit-for-bit** under `supercop-20261018` (`knownrandombytes`, empty
FIPS 204 context `ctx=""`) across three independent implementations:

1. **SPARKMLDSA** (formally verified pure-SPARK FIPS 204 ML-DSA)
2. **pq-crystals/dilithium** `ref/` at pinned commit `d35ba3fe5449bee3e6d43e1f296c3ca818bd36be`
3. **pq-code-package/mldsa-native** `v2.1.0` at pinned commit `c9999d77599a9f0f0281ad745ad59a83f177b22c`

All three implementations produced identical 256-bit `checksumsmall` and
`checksumbig` hashes across all six variants (`mldsa44`, `mldsa65`, `mldsa87`,
`mldsa44det`, `mldsa65det`, `mldsa87det`).
