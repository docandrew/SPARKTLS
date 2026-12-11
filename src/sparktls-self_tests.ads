--  FIPS 140-3 cryptographic algorithm self-tests (CASTs, IG 10.3.A).
--
--  One known-answer test for every approved algorithm the module offers,
--  each run through the same entry point a TLS session uses (the blinded
--  scalar multiplications, the prepared key paths the dispatchers choose).
--  The known answers are in SPARKTLS.Self_Tests.Vectors, generated from
--  sources outside this code by tools/self_test_vectors/generate.py.
--
--  SPARKTLS.Initialize (through SPARKTLS.RBG) runs them at start-up, before
--  the generator can serve
--  anything: HMAC_SHA256 first (the integrity test's own algorithm,
--  IG 10.2.A), then SPARKTLS.Integrity, then Remaining. The DRBG's own
--  health test (SP 800-90A 11.3) stays in the DRBG.
--
--  What each test covers:
--    HMAC-SHA-256 (and so SHA-256), HMAC-SHA-384 (and SHA-384), SHA-512
--    AES-GCM encrypt and decrypt, 128- and 256-bit keys, through the
--      one-shot entry points (GCM_KAT) and through the prepared ones on the
--      tier the CPU will use, with forged records that must be rejected
--      and zeroed (SPARKTLSCrypto.AES_GCM.Self_Test)
--    HKDF (SP 800-56C, SHA-256 and SHA-384), the TLS 1.2 PRF with the Extended
--      Master Secret (SHA-256 and SHA-384), the TLS 1.3 HKDF-Expand-Label
--      (SHA-256 and SHA-384)
--    ECDSA sign and verify, P-256 and P-384; ECDH shared secret, both curves
--    RSA PKCS#1 v1.5 and RSA-PSS sign and verify (2048-bit, SHA-256, with
--      forged signature rejection)
--    Ed25519 sign and verify
--    ML-KEM-768 and ML-KEM-1024 key generation, encapsulation, decapsulation,
--      and the implicit rejection of a modified ciphertext
--    ML-DSA-44, ML-DSA-65, and ML-DSA-87 key generation, sign, verify, and
--      forged signature rejection
package SPARKTLS.Self_Tests
  with SPARK_Mode => On
is
   --  Procedures, not functions: several of the primitives are not
   --  annotated Always_Terminates, which a function would need them to be.
   procedure HMAC_SHA256 (OK : out Boolean);

   procedure Remaining (OK : out Boolean);
end SPARKTLS.Self_Tests;
