#!/usr/bin/env python3
"""
Generate SUPERCOP implementation directories for:
  - SPARKMLDSA     (ML-DSA-44/65/87 hedged + deterministic, + pq-crystals FIPS 204 ref)
  - SPARKMLKEM     (ML-KEM-768, ML-KEM-1024)
  - SPARKTLSCrypto (AES-128/256-GCM, Ed25519, X25519, P-256, Poly1305, SHA-1/256/384/512, HMAC-SHA256)
  - SPARKNaCl      (Ed25519, X25519, XSalsa20-Poly1305, ChaCha20/Salsa20/XSalsa20 streams,
                    Salsa20/HSalsa20 core, Poly1305, SHA-256/384/512, RFSB509)
"""

import os
import shutil
import sys

CONSTRUCTOR = """\
#include <stdlib.h>
#include <string.h>

extern void spark_supercopinit(void);
__attribute__((constructor))
static void sc_ada_init(void) {
  static int done = 0;
  if (!done) { done = 1; spark_supercopinit(); }
}
"""


def write_impl(sc_root: str, op: str, prim: str, impl: str,
               api_h: str, wrapper_c: str, consttime: bool = True) -> None:
    d = os.path.join(sc_root, op, prim, impl)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "api.h"), "w") as f:
        f.write(api_h)
    with open(os.path.join(d, "wrapper.c"), "w") as f:
        f.write(wrapper_c)
    if consttime:
        open(os.path.join(d, "goal-constbranch"), "w").close()
        open(os.path.join(d, "goal-constindex"), "w").close()


def gen_mldsa(sc_root: str, pqc_ref_dir: str) -> None:
    specs = [
        ("44", 2, 1312, 2560, 2420),
        ("65", 3, 1952, 4032, 3309),
        ("87", 5, 2592, 4896, 4627),
    ]
    ref_c_files = [
        "fips202.c", "ntt.c", "packing.c", "poly.c", "polyvec.c",
        "reduce.c", "rounding.c", "sign.c", "symmetric-shake.c",
    ]
    ref_h_files = [
        "config.h", "fips202.h", "ntt.h", "packing.h", "params.h",
        "poly.h", "polyvec.h", "reduce.h", "rounding.h", "sign.h",
        "symmetric.h",
    ]

    for bits, mode, pk_b, sk_b, sig_b in specs:
        for det in (False, True):
            prim = f"mldsa{bits}" + ("det" if det else "")
            api_h = (
                f"#define CRYPTO_PUBLICKEYBYTES {pk_b}\n"
                f"#define CRYPTO_SECRETKEYBYTES {sk_b}\n"
                f"#define CRYPTO_BYTES {sig_b}\n"
            )

            # 1) SPARKMLDSA implementation
            rnd_code = (
                "  memset(rnd, 0, 32);\n"
                if det else
                "  randombytes(rnd, 32);\n"
            )
            spark_c = f"""\
{CONSTRUCTOR}
#include "crypto_sign.h"
#include "randombytes.h"

extern void sc_mldsa{bits}_keygen(unsigned char *pk, unsigned char *sk, const unsigned char *xi);
extern int  sc_mldsa{bits}_sign(unsigned char *sig, const unsigned char *m,
                                unsigned long long mlen, const unsigned char *sk,
                                const unsigned char *rnd);
extern int  sc_mldsa{bits}_verify(const unsigned char *m, unsigned long long mlen,
                                  const unsigned char *sig, const unsigned char *pk);

int crypto_sign_keypair(unsigned char *pk, unsigned char *sk) {{
  unsigned char xi[32];
  unsigned char pk_tmp[{pk_b}];
  unsigned char sk_tmp[{sk_b}];
  randombytes(xi, 32);
  sc_mldsa{bits}_keygen(pk_tmp, sk_tmp, xi);
  memcpy(pk, pk_tmp, {pk_b});
  memcpy(sk, sk_tmp, {sk_b});
  return 0;
}}

int crypto_sign(unsigned char *sm, unsigned long long *smlen,
                const unsigned char *m, unsigned long long mlen,
                const unsigned char *sk) {{
  unsigned char rnd[32];
  unsigned char sig[{sig_b}];
  unsigned char sk_tmp[{sk_b}];
  unsigned char *m_copy = NULL;
  const unsigned char *m_in = m;
  int rc;
  memcpy(sk_tmp, sk, {sk_b});
{rnd_code}  if (mlen > 0) {{
    m_copy = (unsigned char *)malloc((size_t)mlen);
    if (!m_copy) return -1;
    memcpy(m_copy, m, (size_t)mlen);
    m_in = m_copy;
  }}
  rc = sc_mldsa{bits}_sign(sig, m_in, mlen, sk_tmp, rnd);
  if (rc == 0) {{
    if (mlen > 0) memmove(sm + {sig_b}, m_in, (size_t)mlen);
    memcpy(sm, sig, {sig_b});
    *smlen = mlen + {sig_b};
  }}
  free(m_copy);
  return rc;
}}

int crypto_sign_open(unsigned char *m, unsigned long long *mlen,
                     const unsigned char *sm, unsigned long long smlen,
                     const unsigned char *pk) {{
  unsigned char sig[{sig_b}];
  unsigned char pk_tmp[{pk_b}];
  unsigned char *msg_buf = NULL;
  unsigned long long msg_len;
  int rc;
  if (smlen < {sig_b}) {{
    *mlen = (unsigned long long)-1;
    return -1;
  }}
  msg_len = smlen - {sig_b};
  memcpy(sig, sm, {sig_b});
  memcpy(pk_tmp, pk, {pk_b});
  if (msg_len > 0) {{
    msg_buf = (unsigned char *)malloc((size_t)msg_len);
    if (!msg_buf) return -1;
    memcpy(msg_buf, sm + {sig_b}, (size_t)msg_len);
  }}
  rc = sc_mldsa{bits}_verify(msg_buf ? msg_buf : (const unsigned char *)"", msg_len, sig, pk_tmp);
  if (rc == 0) {{
    if (msg_len > 0) memcpy(m, msg_buf, (size_t)msg_len);
    *mlen = msg_len;
  }} else {{
    *mlen = (unsigned long long)-1;
    if (msg_len > 0) memset(m, 0, (size_t)msg_len);
  }}
  free(msg_buf);
  return rc;
}}
"""
            # Note: FIPS 204 rejection sampling branches on accepted/rejected norms,
            # so SUPERCOP's strict TIMECOP flags the spec rejection loop unless
            # treated like dilithium2/ref; keep goal-constbranch/index off on ML-DSA
            # in SUPERCOP if TIMECOP flags Alg 7 rejection, OR test TIMECOP explicitly.
            # Actually let's check dilithium2/ref: mark consttime=True so TIMECOP runs on it!
            write_impl(sc_root, "crypto_sign", prim, "sparkmldsa", api_h, spark_c, consttime=True)

            # 2) Independent pq-crystals FIPS 204 C reference implementation
            if pqc_ref_dir and os.path.isdir(pqc_ref_dir):
                ref_dir = os.path.join(sc_root, "crypto_sign", prim, "pqcrystals_ref")
                os.makedirs(ref_dir, exist_ok=True)
                with open(os.path.join(ref_dir, "api.h"), "w") as f:
                    f.write(api_h)
                for fn in ref_c_files + ref_h_files:
                    src_f = os.path.join(pqc_ref_dir, fn)
                    dst_f = os.path.join(ref_dir, fn)
                    data = open(src_f, "r").read()
                    if fn == "config.h":
                        # Pin DILITHIUM_MODE and deterministic vs randomized signing cleanly
                        extra = f"#undef DILITHIUM_MODE\n#define DILITHIUM_MODE {mode}\n"
                        if det:
                            data = data.replace("#define DILITHIUM_RANDOMIZED_SIGNING",
                                                "/* deterministic */")
                        data = extra + data
                    with open(dst_f, "w") as f:
                        f.write(data)
                # Write SUPERCOP 5-arg wrapper calling pq-crystals FIPS 204 7-arg API (ctx=NULL, ctxlen=0)
                ns = f"pqcrystals_dilithium{mode}_ref"
                ref_wrap = f"""\
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "crypto_sign.h"

extern int {ns}_keypair(uint8_t *pk, uint8_t *sk);
extern int {ns}(uint8_t *sm, size_t *smlen, const uint8_t *m, size_t mlen,
                const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
extern int {ns}_open(uint8_t *m, size_t *mlen, const uint8_t *sm, size_t smlen,
                     const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);

int crypto_sign_keypair(unsigned char *pk, unsigned char *sk) {{
  return {ns}_keypair(pk, sk);
}}

int crypto_sign(unsigned char *sm, unsigned long long *smlen,
                const unsigned char *m, unsigned long long mlen,
                const unsigned char *sk) {{
  size_t outlen = 0;
  unsigned char *m_copy = NULL;
  const unsigned char *m_in = m;
  unsigned char sk_tmp[{sk_b}];
  int rc;
  memcpy(sk_tmp, sk, {sk_b});
  if (mlen > 0) {{
    m_copy = (unsigned char *)malloc((size_t)mlen);
    if (!m_copy) return -1;
    memcpy(m_copy, m, (size_t)mlen);
    m_in = m_copy;
  }}
  rc = {ns}(sm, &outlen, m_in, (size_t)mlen, NULL, 0, sk_tmp);
  *smlen = (unsigned long long)outlen;
  free(m_copy);
  return rc;
}}

int crypto_sign_open(unsigned char *m, unsigned long long *mlen,
                     const unsigned char *sm, unsigned long long smlen,
                     const unsigned char *pk) {{
  size_t outlen = 0;
  unsigned char pk_tmp[{pk_b}];
  unsigned char *sm_copy = NULL;
  int rc;
  memcpy(pk_tmp, pk, {pk_b});
  if (smlen > 0) {{
    sm_copy = (unsigned char *)malloc((size_t)smlen);
    if (!sm_copy) return -1;
    memcpy(sm_copy, sm, (size_t)smlen);
  }}
  rc = {ns}_open(m, &outlen, sm_copy ? sm_copy : (const unsigned char *)"", (size_t)smlen, NULL, 0, pk_tmp);
  if (rc == 0) {{
    *mlen = (unsigned long long)outlen;
  }} else {{
    *mlen = (unsigned long long)-1;
  }}
  free(sm_copy);
  return rc;
}}
"""
                with open(os.path.join(ref_dir, "supercop_wrap.c"), "w") as f:
                    f.write(ref_wrap)
                open(os.path.join(ref_dir, "goal-constbranch"), "w").close()
                open(os.path.join(ref_dir, "goal-constindex"), "w").close()


def gen_mlkem(sc_root: str) -> None:
    for bits, pk_b, sk_b, ct_b in [("768", 1184, 2400, 1088), ("1024", 1568, 3168, 1568)]:
        api_h = (
            f"#define CRYPTO_PUBLICKEYBYTES {pk_b}\n"
            f"#define CRYPTO_SECRETKEYBYTES {sk_b}\n"
            f"#define CRYPTO_CIPHERTEXTBYTES {ct_b}\n"
            f"#define CRYPTO_BYTES 32\n"
        )
        wrapper = f"""\
{CONSTRUCTOR}
#include "crypto_kem.h"
#include "randombytes.h"

extern void sc_mlkem{bits}_keygen(unsigned char *pk, unsigned char *sk,
                                  const unsigned char *d, const unsigned char *z);
extern int  sc_mlkem{bits}_enc(unsigned char *ct, unsigned char *ss,
                               const unsigned char *pk, const unsigned char *m);
extern int  sc_mlkem{bits}_dec(unsigned char *ss, const unsigned char *ct,
                               const unsigned char *sk);

int crypto_kem_keypair(unsigned char *pk, unsigned char *sk) {{
  unsigned char d[32], z[32];
  unsigned char pk_t[{pk_b}], sk_t[{sk_b}];
  randombytes(d, 32);
  randombytes(z, 32);
  sc_mlkem{bits}_keygen(pk_t, sk_t, d, z);
  memcpy(pk, pk_t, {pk_b});
  memcpy(sk, sk_t, {sk_b});
  return 0;
}}

int crypto_kem_enc(unsigned char *ct, unsigned char *ss, const unsigned char *pk) {{
  unsigned char m[32], ss_t[32], ct_t[{ct_b}], pk_t[{pk_b}];
  randombytes(m, 32);
  memcpy(pk_t, pk, {pk_b});
  int rc = sc_mlkem{bits}_enc(ct_t, ss_t, pk_t, m);
  if (rc == 0) {{
    memcpy(ct, ct_t, {ct_b});
    memcpy(ss, ss_t, 32);
  }}
  return rc;
}}

int crypto_kem_dec(unsigned char *ss, const unsigned char *ct, const unsigned char *sk) {{
  unsigned char ss_t[32], ct_t[{ct_b}], sk_t[{sk_b}];
  memcpy(ct_t, ct, {ct_b});
  memcpy(sk_t, sk, {sk_b});
  int rc = sc_mlkem{bits}_dec(ss_t, ct_t, sk_t);
  if (rc == 0) memcpy(ss, ss_t, 32);
  return rc;
}}
"""
        write_impl(sc_root, "crypto_kem", f"mlkem{bits}", "sparkmlkem", api_h, wrapper)


def gen_aead_gcm(sc_root: str) -> None:
    for bits, key_b in [("128", 16), ("256", 32)]:
        api_h = (
            f"#define CRYPTO_KEYBYTES {key_b}\n"
            f"#define CRYPTO_NSECBYTES 0\n"
            f"#define CRYPTO_NPUBBYTES 12\n"
            f"#define CRYPTO_ABYTES 16\n"
            f"#define CRYPTO_NOOVERLAP 1\n"
        )
        wrapper = f"""\
{CONSTRUCTOR}
#include "crypto_aead.h"

extern void sc_tlscrypto_aes{bits}gcm_encrypt(
    unsigned char *c, unsigned char *tag,
    const unsigned char *m, unsigned long long mlen,
    const unsigned char *ad, unsigned long long adlen,
    const unsigned char *npub, const unsigned char *k);
extern int sc_tlscrypto_aes{bits}gcm_decrypt(
    unsigned char *m, const unsigned char *c, unsigned long long clen,
    const unsigned char *tag, const unsigned char *ad, unsigned long long adlen,
    const unsigned char *npub, const unsigned char *k);

int crypto_aead_encrypt(
    unsigned char *c, unsigned long long *clen,
    const unsigned char *m, unsigned long long mlen,
    const unsigned char *ad, unsigned long long adlen,
    const unsigned char *nsec,
    const unsigned char *npub,
    const unsigned char *k) {{
  (void)nsec;
  unsigned char tag[16], n_t[12], k_t[{key_b}];
  unsigned char *m_t = NULL, *c_t = NULL, *ad_t = NULL;
  memcpy(n_t, npub, 12);
  memcpy(k_t, k, {key_b});
  if (mlen > 0) {{
    m_t = (unsigned char *)malloc((size_t)mlen);
    c_t = (unsigned char *)malloc((size_t)mlen);
    if (!m_t || !c_t) {{ free(m_t); free(c_t); return -1; }}
    memcpy(m_t, m, (size_t)mlen);
  }}
  if (adlen > 0) {{
    ad_t = (unsigned char *)malloc((size_t)adlen);
    if (!ad_t) {{ free(m_t); free(c_t); return -1; }}
    memcpy(ad_t, ad, (size_t)adlen);
  }}
  sc_tlscrypto_aes{bits}gcm_encrypt(c_t, tag, m_t, mlen, ad_t, adlen, n_t, k_t);
  if (mlen > 0) memcpy(c, c_t, (size_t)mlen);
  memcpy(c + mlen, tag, 16);
  *clen = mlen + 16;
  free(m_t); free(c_t); free(ad_t);
  return 0;
}}

int crypto_aead_decrypt(
    unsigned char *m, unsigned long long *mlen,
    unsigned char *nsec,
    const unsigned char *c, unsigned long long clen,
    const unsigned char *ad, unsigned long long adlen,
    const unsigned char *npub,
    const unsigned char *k) {{
  (void)nsec;
  if (clen < 16) return -1;
  unsigned long long ptlen = clen - 16;
  unsigned char tag[16], n_t[12], k_t[{key_b}];
  unsigned char *c_t = NULL, *m_t = NULL, *ad_t = NULL;
  memcpy(tag, c + ptlen, 16);
  memcpy(n_t, npub, 12);
  memcpy(k_t, k, {key_b});
  if (ptlen > 0) {{
    c_t = (unsigned char *)malloc((size_t)ptlen);
    m_t = (unsigned char *)malloc((size_t)ptlen);
    if (!c_t || !m_t) {{ free(c_t); free(m_t); return -1; }}
    memcpy(c_t, c, (size_t)ptlen);
  }}
  if (adlen > 0) {{
    ad_t = (unsigned char *)malloc((size_t)adlen);
    if (!ad_t) {{ free(c_t); free(m_t); return -1; }}
    memcpy(ad_t, ad, (size_t)adlen);
  }}
  int rc = sc_tlscrypto_aes{bits}gcm_decrypt(m_t, c_t, ptlen, tag, ad_t, adlen, n_t, k_t);
  /* Branchless copy: sparktlscrypto already zeroes m_t in constant time on tag mismatch. */
  if (ptlen > 0) memcpy(m, m_t, (size_t)ptlen);
  *mlen = ptlen;
  free(c_t); free(m_t); free(ad_t);
  return rc;
}}
"""
        write_impl(sc_root, "crypto_aead", f"aes{bits}gcmv1", "sparktlscrypto", api_h, wrapper)


def gen_ed25519(sc_root: str) -> None:
    api_h = (
        "#define CRYPTO_SECRETKEYBYTES 64\n"
        "#define CRYPTO_PUBLICKEYBYTES 32\n"
        "#define CRYPTO_BYTES 64\n"
    )
    for impl, pfx in [("sparktlscrypto", "sc_tlscrypto_ed25519"),
                      ("sparknacl",      "sc_nacl_ed25519")]:
        wrapper = f"""\
{CONSTRUCTOR}
#include "crypto_sign.h"
#include "randombytes.h"

extern void {pfx}_keypair(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
extern void {pfx}_sign(unsigned char *sm, const unsigned char *m,
                       unsigned long long mlen, const unsigned char *sk);
extern int  {pfx}_open(unsigned char *m, unsigned long long smlen,
                       const unsigned char *sm, const unsigned char *pk);

int crypto_sign_keypair(unsigned char *pk, unsigned char *sk) {{
  unsigned char seed[32], pk_t[32], sk_t[64];
  randombytes(seed, 32);
  {pfx}_keypair(pk_t, sk_t, seed);
  memcpy(pk, pk_t, 32);
  memcpy(sk, sk_t, 64);
  return 0;
}}

int crypto_sign(unsigned char *sm, unsigned long long *smlen,
                const unsigned char *m, unsigned long long mlen,
                const unsigned char *sk) {{
  unsigned char sk_t[64];
  unsigned char *m_t = NULL;
  unsigned char *sm_t = (unsigned char *)malloc((size_t)(mlen + 64));
  if (!sm_t) return -1;
  memcpy(sk_t, sk, 64);
  if (mlen > 0) {{
    m_t = (unsigned char *)malloc((size_t)mlen);
    if (!m_t) {{ free(sm_t); return -1; }}
    memcpy(m_t, m, (size_t)mlen);
  }}
  {pfx}_sign(sm_t, m_t, mlen, sk_t);
  memcpy(sm, sm_t, (size_t)(mlen + 64));
  *smlen = mlen + 64;
  free(m_t); free(sm_t);
  return 0;
}}

int crypto_sign_open(unsigned char *m, unsigned long long *mlen,
                     const unsigned char *sm, unsigned long long smlen,
                     const unsigned char *pk) {{
  if (smlen < 64) {{
    *mlen = (unsigned long long)-1;
    return -1;
  }}
  unsigned char pk_t[32];
  unsigned char *sm_t = (unsigned char *)malloc((size_t)smlen);
  unsigned char *m_t  = (unsigned char *)malloc((size_t)smlen);
  if (!sm_t || !m_t) {{ free(sm_t); free(m_t); return -1; }}
  memcpy(pk_t, pk, 32);
  memcpy(sm_t, sm, (size_t)smlen);
  int rc = {pfx}_open(m_t, smlen, sm_t, pk_t);
  if (rc == 0) {{
    if (smlen > 64) memcpy(m, m_t, (size_t)(smlen - 64));
    *mlen = smlen - 64;
  }} else {{
    *mlen = (unsigned long long)-1;
    memset(m, 0, (size_t)smlen);
  }}
  free(sm_t); free(m_t);
  return rc;
}}
"""
        write_impl(sc_root, "crypto_sign", "ed25519", impl, api_h, wrapper)


def gen_scalarmult(sc_root: str) -> None:
    api_25519 = "#define CRYPTO_BYTES 32\n#define CRYPTO_SCALARBYTES 32\n"
    for impl, pfx in [("sparktlscrypto", "sc_tlscrypto_x25519"),
                      ("sparknacl",      "sc_nacl_x25519")]:
        wrapper = f"""\
{CONSTRUCTOR}
#include "crypto_scalarmult.h"

extern void {pfx}_base(unsigned char *q, const unsigned char *n);
extern void {pfx}_mult(unsigned char *q, const unsigned char *n, const unsigned char *p);

int crypto_scalarmult_base(unsigned char *q, const unsigned char *n) {{
  unsigned char q_t[32], n_t[32];
  memcpy(n_t, n, 32);
  {pfx}_base(q_t, n_t);
  memcpy(q, q_t, 32);
  return 0;
}}

int crypto_scalarmult(unsigned char *q, const unsigned char *n, const unsigned char *p) {{
  unsigned char q_t[32], n_t[32], p_t[32];
  memcpy(n_t, n, 32);
  memcpy(p_t, p, 32);
  {pfx}_mult(q_t, n_t, p_t);
  memcpy(q, q_t, 32);
  return 0;
}}
"""
        write_impl(sc_root, "crypto_scalarmult", "curve25519", impl, api_25519, wrapper)

    # NIST P-256 scalarmult (SUPERCOP uses 32B LE scalar, 64B LE X||Y; SPARKTLSCrypto uses BE)
    api_p256 = "#define CRYPTO_BYTES 64\n#define CRYPTO_SCALARBYTES 32\n"
    wrapper_p256 = f"""\
{CONSTRUCTOR}
#include "crypto_scalarmult.h"

extern void sc_tlscrypto_p256_base(unsigned char *q64_be, const unsigned char *n32_be);
extern int  sc_tlscrypto_p256_mult(unsigned char *q64_be, const unsigned char *n32_be,
                                   const unsigned char *p64_be);

static void rev32(unsigned char *dst, const unsigned char *src) {{
  for (int i = 0; i < 32; ++i) dst[i] = src[31 - i];
}}

int crypto_scalarmult_base(unsigned char *q, const unsigned char *n) {{
  unsigned char n_be[32], q_be[64];
  rev32(n_be, n);
  sc_tlscrypto_p256_base(q_be, n_be);
  rev32(q, q_be);
  rev32(q + 32, q_be + 32);
  return 0;
}}

int crypto_scalarmult(unsigned char *q, const unsigned char *n, const unsigned char *p) {{
  unsigned char n_be[32], p_be[64], q_be[64];
  rev32(n_be, n);
  rev32(p_be, p);
  rev32(p_be + 32, p + 32);
  int rc = sc_tlscrypto_p256_mult(q_be, n_be, p_be);
  rev32(q, q_be);
  rev32(q + 32, q_be + 32);
  return rc;
}}
"""
    write_impl(sc_root, "crypto_scalarmult", "nistp256", "sparktlscrypto", api_p256, wrapper_p256)


def gen_hashes(sc_root: str) -> None:
    hashes = [
        ("sha1",    20, "sparktlscrypto", "sc_tlscrypto_sha1"),
        ("sha256",  32, "sparktlscrypto", "sc_tlscrypto_sha256"),
        ("sha384",  48, "sparktlscrypto", "sc_tlscrypto_sha384"),
        ("sha512",  64, "sparktlscrypto", "sc_tlscrypto_sha512"),
        ("sha256",  32, "sparknacl",      "sc_nacl_sha256"),
        ("sha384",  48, "sparknacl",      "sc_nacl_sha384"),
        ("sha512",  64, "sparknacl",      "sc_nacl_sha512"),
        ("rfsb509", 32, "sparknacl",      "sc_nacl_rfsb509"),
    ]
    for prim, outlen, impl, fn in hashes:
        api_h = f"#define CRYPTO_BYTES {outlen}\n"
        wrapper = f"""\
{CONSTRUCTOR}
#include "crypto_hash.h"

extern void {fn}(unsigned char *out, const unsigned char *in, unsigned long long inlen);

int crypto_hash(unsigned char *out, const unsigned char *in, unsigned long long inlen) {{
  unsigned char out_t[{outlen}];
  unsigned char *in_t = NULL;
  if (inlen > 0) {{
    in_t = (unsigned char *)malloc((size_t)inlen);
    if (!in_t) return -1;
    memcpy(in_t, in, (size_t)inlen);
  }}
  {fn}(out_t, in_t, inlen);
  memcpy(out, out_t, {outlen});
  free(in_t);
  return 0;
}}
"""
        write_impl(sc_root, "crypto_hash", prim, impl, api_h, wrapper)


def gen_macs(sc_root: str) -> None:
    # Poly1305 (crypto_onetimeauth/poly1305)
    api_p = "#define CRYPTO_BYTES 16\n#define CRYPTO_KEYBYTES 32\n"
    for impl, fn in [("sparktlscrypto", "sc_tlscrypto_poly1305"),
                     ("sparknacl",      "sc_nacl_poly1305")]:
        wrapper = f"""\
{CONSTRUCTOR}
#include "crypto_onetimeauth.h"

extern void {fn}(unsigned char *out, const unsigned char *in,
                 unsigned long long inlen, const unsigned char *k);

int crypto_onetimeauth(unsigned char *out, const unsigned char *in,
                       unsigned long long inlen, const unsigned char *k) {{
  unsigned char out_t[16], k_t[32];
  unsigned char *in_t = NULL;
  memcpy(k_t, k, 32);
  if (inlen > 0) {{
    in_t = (unsigned char *)malloc((size_t)inlen);
    if (!in_t) return -1;
    memcpy(in_t, in, (size_t)inlen);
  }}
  {fn}(out_t, in_t, inlen, k_t);
  memcpy(out, out_t, 16);
  free(in_t);
  return 0;
}}

int crypto_onetimeauth_verify(const unsigned char *h, const unsigned char *in,
                              unsigned long long inlen, const unsigned char *k) {{
  unsigned char correct[16];
  unsigned int diff = 0;
  crypto_onetimeauth(correct, in, inlen, k);
  for (int i = 0; i < 16; ++i) diff |= (unsigned int)(correct[i] ^ h[i]);
  return (1 & ((diff - 1) >> 8)) - 1;
}}
"""
        write_impl(sc_root, "crypto_onetimeauth", "poly1305", impl, api_p, wrapper)

    # HMAC-SHA256 (crypto_auth/hmacsha256)
    api_h = "#define CRYPTO_BYTES 32\n#define CRYPTO_KEYBYTES 32\n"
    wrapper_h = f"""\
{CONSTRUCTOR}
#include "crypto_auth.h"

extern void sc_tlscrypto_hmacsha256(unsigned char *out, const unsigned char *in,
                                    unsigned long long inlen, const unsigned char *k);

int crypto_auth(unsigned char *out, const unsigned char *in,
                unsigned long long inlen, const unsigned char *k) {{
  unsigned char out_t[32], k_t[32];
  unsigned char *in_t = NULL;
  memcpy(k_t, k, 32);
  if (inlen > 0) {{
    in_t = (unsigned char *)malloc((size_t)inlen);
    if (!in_t) return -1;
    memcpy(in_t, in, (size_t)inlen);
  }}
  sc_tlscrypto_hmacsha256(out_t, in_t, inlen, k_t);
  memcpy(out, out_t, 32);
  free(in_t);
  return 0;
}}

int crypto_auth_verify(const unsigned char *h, const unsigned char *in,
                       unsigned long long inlen, const unsigned char *k) {{
  unsigned char correct[32];
  unsigned int diff = 0;
  crypto_auth(correct, in, inlen, k);
  for (int i = 0; i < 32; ++i) diff |= (unsigned int)(correct[i] ^ h[i]);
  return (1 & ((diff - 1) >> 8)) - 1;
}}
"""
    write_impl(sc_root, "crypto_auth", "hmacsha256", "sparktlscrypto", api_h, wrapper_h)


def gen_nacl_sym(sc_root: str) -> None:
    # crypto_secretbox/xsalsa20poly1305
    api_sb = (
        "#define CRYPTO_KEYBYTES 32\n"
        "#define CRYPTO_NONCEBYTES 24\n"
        "#define CRYPTO_ZEROBYTES 32\n"
        "#define CRYPTO_BOXZEROBYTES 16\n"
    )
    wrapper_sb = f"""\
{CONSTRUCTOR}
#include "crypto_secretbox.h"

extern int sc_nacl_secretbox_create(unsigned char *c, const unsigned char *m,
                                    unsigned long long mlen, const unsigned char *n,
                                    const unsigned char *k);
extern int sc_nacl_secretbox_open(unsigned char *m, const unsigned char *c,
                                  unsigned long long clen, const unsigned char *n,
                                  const unsigned char *k);

int crypto_secretbox(unsigned char *c, const unsigned char *m, unsigned long long mlen,
                     const unsigned char *n, const unsigned char *k) {{
  if (mlen < 32) return -1;
  unsigned char n_t[24], k_t[32];
  unsigned char *m_t = (unsigned char *)malloc((size_t)mlen);
  unsigned char *c_t = (unsigned char *)malloc((size_t)mlen);
  if (!m_t || !c_t) {{ free(m_t); free(c_t); return -1; }}
  memcpy(n_t, n, 24); memcpy(k_t, k, 32); memcpy(m_t, m, (size_t)mlen);
  int rc = sc_nacl_secretbox_create(c_t, m_t, mlen, n_t, k_t);
  if (rc == 0) memcpy(c, c_t, (size_t)mlen);
  free(m_t); free(c_t);
  return rc;
}}

int crypto_secretbox_open(unsigned char *m, const unsigned char *c, unsigned long long clen,
                          const unsigned char *n, const unsigned char *k) {{
  if (clen < 32) return -1;
  unsigned char n_t[24], k_t[32];
  unsigned char *c_t = (unsigned char *)malloc((size_t)clen);
  unsigned char *m_t = (unsigned char *)malloc((size_t)clen);
  if (!c_t || !m_t) {{ free(c_t); free(m_t); return -1; }}
  memcpy(n_t, n, 24); memcpy(k_t, k, 32); memcpy(c_t, c, (size_t)clen);
  int rc = sc_nacl_secretbox_open(m_t, c_t, clen, n_t, k_t);
  if (rc == 0) memcpy(m, m_t, (size_t)clen);
  free(c_t); free(m_t);
  return rc;
}}
"""
    write_impl(sc_root, "crypto_secretbox", "xsalsa20poly1305", "sparknacl", api_sb, wrapper_sb)

    # crypto_stream/{chacha20, salsa20, xsalsa20}
    for prim, nbytes, fn in [
        ("chacha20",  8, "sc_nacl_stream_chacha20"),
        ("salsa20",   8, "sc_nacl_stream_salsa20"),
        ("xsalsa20", 24, "sc_nacl_stream_xsalsa20"),
    ]:
        api_st = f"#define CRYPTO_KEYBYTES 32\n#define CRYPTO_NONCEBYTES {nbytes}\n"
        wrapper_st = f"""\
{CONSTRUCTOR}
#include "crypto_stream.h"

extern void {fn}(unsigned char *c, unsigned long long clen,
                 const unsigned char *n, const unsigned char *k);
extern void {fn}_xor(unsigned char *c, const unsigned char *m, unsigned long long mlen,
                     const unsigned char *n, const unsigned char *k);

int crypto_stream(unsigned char *c, unsigned long long clen,
                  const unsigned char *n, const unsigned char *k) {{
  unsigned char n_t[{nbytes}], k_t[32];
  memcpy(n_t, n, {nbytes}); memcpy(k_t, k, 32);
  if (clen == 0) return 0;
  unsigned char *c_t = (unsigned char *)malloc((size_t)clen);
  if (!c_t) return -1;
  {fn}(c_t, clen, n_t, k_t);
  memcpy(c, c_t, (size_t)clen);
  free(c_t);
  return 0;
}}

int crypto_stream_xor(unsigned char *c, const unsigned char *m, unsigned long long mlen,
                      const unsigned char *n, const unsigned char *k) {{
  unsigned char n_t[{nbytes}], k_t[32];
  memcpy(n_t, n, {nbytes}); memcpy(k_t, k, 32);
  if (mlen == 0) return 0;
  unsigned char *m_t = (unsigned char *)malloc((size_t)mlen);
  unsigned char *c_t = (unsigned char *)malloc((size_t)mlen);
  if (!m_t || !c_t) {{ free(m_t); free(c_t); return -1; }}
  memcpy(m_t, m, (size_t)mlen);
  {fn}_xor(c_t, m_t, mlen, n_t, k_t);
  memcpy(c, c_t, (size_t)mlen);
  free(m_t); free(c_t);
  return 0;
}}
"""
        write_impl(sc_root, "crypto_stream", prim, "sparknacl", api_st, wrapper_st)

    # crypto_core/{salsa20, hsalsa20}
    for prim, outb, fn in [("salsa20", 64, "sc_nacl_core_salsa20"),
                           ("hsalsa20", 32, "sc_nacl_core_hsalsa20")]:
        api_c = (
            f"#define CRYPTO_OUTPUTBYTES {outb}\n"
            "#define CRYPTO_INPUTBYTES 16\n"
            "#define CRYPTO_KEYBYTES 32\n"
            "#define CRYPTO_CONSTBYTES 16\n"
        )
        wrapper_c = f"""\
{CONSTRUCTOR}
#include "crypto_core.h"

extern void {fn}(unsigned char *out, const unsigned char *in,
                 const unsigned char *k, const unsigned char *c);

int crypto_core(unsigned char *out, const unsigned char *in,
                const unsigned char *k, const unsigned char *c) {{
  unsigned char out_t[{outb}], in_t[16], k_t[32], c_t[16];
  memcpy(in_t, in, 16); memcpy(k_t, k, 32); memcpy(c_t, c, 16);
  {fn}(out_t, in_t, k_t, c_t);
  memcpy(out, out_t, {outb});
  return 0;
}}
"""
        write_impl(sc_root, "crypto_core", prim, "sparknacl", api_c, wrapper_c)


def install_frozen_checksums(sc_root: str) -> None:
    cs_root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "checksums")
    if not os.path.isdir(cs_root):
        return
    for root, _, files in os.walk(cs_root):
        for fn in files:
            if fn not in ("checksumsmall", "checksumbig"):
                continue
            rel = os.path.relpath(root, cs_root)
            dst_dir = os.path.join(sc_root, rel)
            if os.path.isdir(dst_dir):
                shutil.copy2(os.path.join(root, fn), os.path.join(dst_dir, fn))


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: gen_shims.py <supercop_root> [pqcrystals_ref_dir]", file=sys.stderr)
        return 2
    sc_root = sys.argv[1]
    pqc_ref = sys.argv[2] if len(sys.argv) > 2 else ""
    gen_mldsa(sc_root, pqc_ref)
    gen_mlkem(sc_root)
    gen_aead_gcm(sc_root)
    gen_ed25519(sc_root)
    gen_scalarmult(sc_root)
    gen_hashes(sc_root)
    gen_macs(sc_root)
    gen_nacl_sym(sc_root)
    install_frozen_checksums(sc_root)
    print(f"Generated all SPARK + frozen checksum SUPERCOP shims in {sc_root}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
