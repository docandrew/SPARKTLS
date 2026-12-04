# sparktls_cli

`sparktls_cli` is the user-facing command line utility for SPARKTLS
certificate tasks. It can generate private keys, create development
certificates, build self-signed CA or leaf certificates, create and sign CSRs,
inspect certificates, and verify certificate chains.

The CLI is intended for local development, testing, and inspection workflows.
It is not a replacement for a public CA, ACME client, or full certificate
management system.

## Build

From this directory:

```sh
alr -n --no-tty build
```

The executable is written to the parent repository's `bin` directory:

```sh
../bin/sparktls_cli --help
```

## Test

From this directory:

```sh
tests/run.sh
```

The test script builds `sparktls_cli`, runs the main key/certificate/CSR
workflows in a temporary directory, and checks selected help and error paths.

## File Formats

Generation and signing commands write PEM:

- Private keys are written as `-----BEGIN PRIVATE KEY-----`.
- Certificates are written as `-----BEGIN CERTIFICATE-----`.
- CSRs are written as `-----BEGIN CERTIFICATE REQUEST-----`.

The `show` and `verify` commands accept certificates as either PEM or raw DER.

## Algorithms

Key generation supports:

- **Post-Quantum (FIPS 204 ML-DSA, RFC 9881 PKCS#8):**
  - `mldsa44` (NIST Level 2)
  - `mldsa65` (NIST Level 3; aliases: `post-quantum`, `pq`; default for `devcert`)
  - `mldsa87` (NIST Level 5; used for `create pki` root CA)
- **Classical:**
  - `ed25519`
  - `p256` (default for `devcert-classical`)
  - `p384`

ML-DSA private keys are written in RFC 9881 `seed` form by default (32-byte
seed). Use `as seed`, `as expanded`, or `as both` on `generate` to select a
specific RFC 9881 encoding. All three forms are accepted when loading keys.

## Commands

### Generate a Private Key

```sh
sparktls_cli generate <algo> key to <file> [as seed|expanded|both]
```

Examples:

```sh
sparktls_cli generate mldsa65 key to server.key
sparktls_cli generate post-quantum key to server.key
sparktls_cli generate mldsa87 key to ca.key as both
sparktls_cli generate p256 key to legacy.key
```

### Generate a Development Certificate

```sh
sparktls_cli devcert <name> to <key-file> <cert-file> [options]
sparktls_cli devcert-classical <name> to <key-file> <cert-file> [options]
```

Options:

- `algo <mldsa44|mldsa65|mldsa87|post-quantum|pq|ed25519|p256|p384>`:
  key algorithm (`devcert` defaults to `mldsa65`; `devcert-classical` defaults to `p256`)
- `valid-for <days>`: validity period, default `365`
- `with-san <n1,n2,...>`: extra DNS names or IPv4 addresses

`devcert` automatically includes `<name>`, `localhost`, and `127.0.0.1` as
subject alternative names. The certificate is self-signed and intended as a
development trust anchor.

Examples:

```sh
sparktls_cli devcert localhost to server.key server.crt
sparktls_cli devcert-classical localhost to legacy.key legacy.crt
```

### Create a Post-Quantum PKI (One Command)

```sh
sparktls_cli create pki for <name> in <dir> [options]
```

Creates `<dir>/ca.key` + `<dir>/ca.crt` (ML-DSA-87 root CA) and
`<dir>/server.key` + `<dir>/server.crt` (ML-DSA-65 leaf signed by the CA),
and prints ready-to-run `tls_blocking_server` and `tls_fetch` commands.

Example:

```sh
sparktls_cli create pki for localhost in ./pq-pki
```

### Create a Self-Signed Certificate

```sh
sparktls_cli create cert for <name> using <key> to <file> [options]
sparktls_cli create ca for <name> using <key> to <file> [options]
```

Options:

- `valid-for <days>`: validity period, default `365`
- `with-san <n1,n2,...>`: DNS names or IPv4 addresses
- `with-org <org>`: organization name

Examples:

```sh
sparktls_cli create ca for "Local Test CA" using ca.key to ca.crt valid-for 3650
sparktls_cli create cert for localhost using server.key to server.crt with-san localhost,127.0.0.1
```

### Sign a Leaf Certificate With a CA

```sh
sparktls_cli sign <leaf-key> with-ca <ca-key> <ca-cert> for <name> to <file> [options]
```

Options:

- `valid-for <days>`: validity period, default `365`
- `with-san <n1,n2,...>`: DNS names or IPv4 addresses
- `with-org <org>`: organization name

Example:

```sh
sparktls_cli sign server.key with-ca ca.key ca.crt for localhost to server.crt with-san localhost,127.0.0.1
```

### Create a CSR

```sh
sparktls_cli create csr for <name> using <key> to <file> [with-san <n1,n2,...>]
```

Example:

```sh
sparktls_cli create csr for localhost using server.key to server.csr with-san localhost,127.0.0.1
```

### Sign a CSR

```sh
sparktls_cli sign-csr <csr.pem> with-ca <ca-key> <ca-cert> to <cert.pem> [valid-for <days>]
```

The current CSR signing path extracts the subject and public key from the CSR.
SAN extraction from CSR extensions is not yet implemented, so add SANs through
the direct `sign` command when SANs are required.

Example:

```sh
sparktls_cli sign-csr server.csr with-ca ca.key ca.crt to server.crt valid-for 90
```

### Show a Certificate

```sh
sparktls_cli show <cert.pem|cert.der> [--brief]
```

`show` prints certificate fields, validity, public key information, extensions,
and structural validation results. Use `--brief` or `-b` for a compact summary.

Example:

```sh
sparktls_cli show server.crt --brief
```

### Verify a Certificate Chain

```sh
sparktls_cli verify <cert.pem|cert.der> --ca <ca.pem|ca.der> [--ca <int.pem|int.der>] [--host <name>] [require-pq]
```

Provide the end-entity certificate first, followed by one or more issuer
certificates with `--ca`. The order of `--ca` certificates should follow the
chain from the leaf issuer toward the trust anchor. Use `--host` to check the
leaf certificate's subject alternative names, and add `require-pq` to require
post-quantum ML-DSA keys and signatures across every certificate in the chain.

Examples:

```sh
sparktls_cli verify server.crt --ca ca.crt --host localhost
sparktls_cli verify server.crt --ca ca.crt --host localhost require-pq
```

## Example Local Post-Quantum CA Workflow

```sh
sparktls_cli generate mldsa87 key to ca.key
sparktls_cli create ca for "Local PQ CA" using ca.key to ca.crt valid-for 3650

sparktls_cli generate mldsa65 key to server.key
sparktls_cli sign server.key with-ca ca.key ca.crt for localhost to server.crt with-san localhost,127.0.0.1

sparktls_cli verify server.crt --ca ca.crt --host localhost require-pq
```

## Exit Status

- `0`: command succeeded
- `1`: command ran but the requested operation failed, such as invalid input or
  failed verification
- `2`: command line usage error
