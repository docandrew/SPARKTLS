--  C-ABI bridge exposing SPARKMLDSA, SPARKMLKEM, SPARKTLSCrypto, and SPARKNaCl
--  primitives to SUPERCOP harnesses without modifying any upstream crate.

with Interfaces.C; use Interfaces.C;
with System;

package Spark_Supercop is

   ----------------------------------------------------------------------------
   --  SPARKMLDSA (FIPS 204 ML-DSA-44 / ML-DSA-65 / ML-DSA-87)
   ----------------------------------------------------------------------------
   procedure SC_MLDSA44_KeyGen
     (PK : System.Address; SK : System.Address; Xi : System.Address)
     with Export, Convention => C, External_Name => "sc_mldsa44_keygen";

   function SC_MLDSA44_Sign
     (Sig  : System.Address;
      M    : System.Address;
      MLen : unsigned_long_long;
      SK   : System.Address;
      Rnd  : System.Address) return int
     with Export, Convention => C, External_Name => "sc_mldsa44_sign";

   function SC_MLDSA44_Verify
     (M    : System.Address;
      MLen : unsigned_long_long;
      Sig  : System.Address;
      PK   : System.Address) return int
     with Export, Convention => C, External_Name => "sc_mldsa44_verify";

   procedure SC_MLDSA65_KeyGen
     (PK : System.Address; SK : System.Address; Xi : System.Address)
     with Export, Convention => C, External_Name => "sc_mldsa65_keygen";

   function SC_MLDSA65_Sign
     (Sig  : System.Address;
      M    : System.Address;
      MLen : unsigned_long_long;
      SK   : System.Address;
      Rnd  : System.Address) return int
     with Export, Convention => C, External_Name => "sc_mldsa65_sign";

   function SC_MLDSA65_Verify
     (M    : System.Address;
      MLen : unsigned_long_long;
      Sig  : System.Address;
      PK   : System.Address) return int
     with Export, Convention => C, External_Name => "sc_mldsa65_verify";

   procedure SC_MLDSA87_KeyGen
     (PK : System.Address; SK : System.Address; Xi : System.Address)
     with Export, Convention => C, External_Name => "sc_mldsa87_keygen";

   function SC_MLDSA87_Sign
     (Sig  : System.Address;
      M    : System.Address;
      MLen : unsigned_long_long;
      SK   : System.Address;
      Rnd  : System.Address) return int
     with Export, Convention => C, External_Name => "sc_mldsa87_sign";

   function SC_MLDSA87_Verify
     (M    : System.Address;
      MLen : unsigned_long_long;
      Sig  : System.Address;
      PK   : System.Address) return int
     with Export, Convention => C, External_Name => "sc_mldsa87_verify";

   ----------------------------------------------------------------------------
   --  SPARKMLKEM (FIPS 203 ML-KEM-768 / ML-KEM-1024)
   ----------------------------------------------------------------------------
   procedure SC_MLKEM768_KeyGen
     (PK : System.Address; SK : System.Address;
      D  : System.Address; Z  : System.Address)
     with Export, Convention => C, External_Name => "sc_mlkem768_keygen";

   function SC_MLKEM768_Enc
     (CT : System.Address; SS : System.Address;
      PK : System.Address; M  : System.Address) return int
     with Export, Convention => C, External_Name => "sc_mlkem768_enc";

   function SC_MLKEM768_Dec
     (SS : System.Address; CT : System.Address; SK : System.Address) return int
     with Export, Convention => C, External_Name => "sc_mlkem768_dec";

   procedure SC_MLKEM1024_KeyGen
     (PK : System.Address; SK : System.Address;
      D  : System.Address; Z  : System.Address)
     with Export, Convention => C, External_Name => "sc_mlkem1024_keygen";

   function SC_MLKEM1024_Enc
     (CT : System.Address; SS : System.Address;
      PK : System.Address; M  : System.Address) return int
     with Export, Convention => C, External_Name => "sc_mlkem1024_enc";

   function SC_MLKEM1024_Dec
     (SS : System.Address; CT : System.Address; SK : System.Address) return int
     with Export, Convention => C, External_Name => "sc_mlkem1024_dec";

   ----------------------------------------------------------------------------
   --  SPARKTLSCrypto (AEAD, Ed25519, X25519, P-256, Poly1305, SHA-*, HMAC)
   ----------------------------------------------------------------------------
   procedure SC_AES128GCM_Encrypt
     (C     : System.Address;
      Tag   : System.Address;
      M     : System.Address;
      MLen  : unsigned_long_long;
      AD    : System.Address;
      ADLen : unsigned_long_long;
      NPub  : System.Address;
      K     : System.Address)
     with Export, Convention => C, External_Name => "sc_tlscrypto_aes128gcm_encrypt";

   function SC_AES128GCM_Decrypt
     (M     : System.Address;
      C     : System.Address;
      CLen  : unsigned_long_long;
      Tag   : System.Address;
      AD    : System.Address;
      ADLen : unsigned_long_long;
      NPub  : System.Address;
      K     : System.Address) return int
     with Export, Convention => C, External_Name => "sc_tlscrypto_aes128gcm_decrypt";

   procedure SC_AES256GCM_Encrypt
     (C     : System.Address;
      Tag   : System.Address;
      M     : System.Address;
      MLen  : unsigned_long_long;
      AD    : System.Address;
      ADLen : unsigned_long_long;
      NPub  : System.Address;
      K     : System.Address)
     with Export, Convention => C, External_Name => "sc_tlscrypto_aes256gcm_encrypt";

   function SC_AES256GCM_Decrypt
     (M     : System.Address;
      C     : System.Address;
      CLen  : unsigned_long_long;
      Tag   : System.Address;
      AD    : System.Address;
      ADLen : unsigned_long_long;
      NPub  : System.Address;
      K     : System.Address) return int
     with Export, Convention => C, External_Name => "sc_tlscrypto_aes256gcm_decrypt";

   procedure SC_TLS_Ed25519_Keypair
     (PK : System.Address; SK : System.Address; Seed : System.Address)
     with Export, Convention => C, External_Name => "sc_tlscrypto_ed25519_keypair";

   procedure SC_TLS_Ed25519_Sign
     (SM   : System.Address;
      M    : System.Address;
      MLen : unsigned_long_long;
      SK   : System.Address)
     with Export, Convention => C, External_Name => "sc_tlscrypto_ed25519_sign";

   function SC_TLS_Ed25519_Open
     (M     : System.Address;
      SMLen : unsigned_long_long;
      SM    : System.Address;
      PK    : System.Address) return int
     with Export, Convention => C, External_Name => "sc_tlscrypto_ed25519_open";

   procedure SC_TLS_X25519_Base
     (Q : System.Address; N : System.Address)
     with Export, Convention => C, External_Name => "sc_tlscrypto_x25519_base";

   procedure SC_TLS_X25519_Mult
     (Q : System.Address; N : System.Address; P : System.Address)
     with Export, Convention => C, External_Name => "sc_tlscrypto_x25519_mult";

   procedure SC_TLS_P256_Base
     (Q64 : System.Address; N32_BE : System.Address)
     with Export, Convention => C, External_Name => "sc_tlscrypto_p256_base";

   function SC_TLS_P256_Mult
     (Q64 : System.Address; N32_BE : System.Address; P64_BE : System.Address) return int
     with Export, Convention => C, External_Name => "sc_tlscrypto_p256_mult";

   procedure SC_TLS_Poly1305
     (Out16 : System.Address;
      M     : System.Address;
      MLen  : unsigned_long_long;
      K32   : System.Address)
     with Export, Convention => C, External_Name => "sc_tlscrypto_poly1305";

   procedure SC_TLS_SHA1
     (Out20 : System.Address; M : System.Address; MLen : unsigned_long_long)
     with Export, Convention => C, External_Name => "sc_tlscrypto_sha1";

   procedure SC_TLS_SHA256
     (Out32 : System.Address; M : System.Address; MLen : unsigned_long_long)
     with Export, Convention => C, External_Name => "sc_tlscrypto_sha256";

   procedure SC_TLS_SHA384
     (Out48 : System.Address; M : System.Address; MLen : unsigned_long_long)
     with Export, Convention => C, External_Name => "sc_tlscrypto_sha384";

   procedure SC_TLS_SHA512
     (Out64 : System.Address; M : System.Address; MLen : unsigned_long_long)
     with Export, Convention => C, External_Name => "sc_tlscrypto_sha512";

   procedure SC_TLS_HMAC_SHA256
     (Out32 : System.Address;
      M     : System.Address;
      MLen  : unsigned_long_long;
      K32   : System.Address)
     with Export, Convention => C, External_Name => "sc_tlscrypto_hmacsha256";

   ----------------------------------------------------------------------------
   --  SPARKNaCl (wrapped read-only: Ed25519, X25519, Secretbox, Streams, Core,
   --  Poly1305, SHA-256/384/512, RFSB509)
   ----------------------------------------------------------------------------
   procedure SC_NaCl_Ed25519_Keypair
     (PK : System.Address; SK : System.Address; Seed : System.Address)
     with Export, Convention => C, External_Name => "sc_nacl_ed25519_keypair";

   procedure SC_NaCl_Ed25519_Sign
     (SM   : System.Address;
      M    : System.Address;
      MLen : unsigned_long_long;
      SK   : System.Address)
     with Export, Convention => C, External_Name => "sc_nacl_ed25519_sign";

   function SC_NaCl_Ed25519_Open
     (M     : System.Address;
      SMLen : unsigned_long_long;
      SM    : System.Address;
      PK    : System.Address) return int
     with Export, Convention => C, External_Name => "sc_nacl_ed25519_open";

   procedure SC_NaCl_X25519_Base
     (Q : System.Address; N : System.Address)
     with Export, Convention => C, External_Name => "sc_nacl_x25519_base";

   procedure SC_NaCl_X25519_Mult
     (Q : System.Address; N : System.Address; P : System.Address)
     with Export, Convention => C, External_Name => "sc_nacl_x25519_mult";

   function SC_NaCl_Secretbox_Create
     (C    : System.Address;
      M    : System.Address;
      MLen : unsigned_long_long;
      N24  : System.Address;
      K32  : System.Address) return int
     with Export, Convention => C, External_Name => "sc_nacl_secretbox_create";

   function SC_NaCl_Secretbox_Open
     (M    : System.Address;
      C    : System.Address;
      CLen : unsigned_long_long;
      N24  : System.Address;
      K32  : System.Address) return int
     with Export, Convention => C, External_Name => "sc_nacl_secretbox_open";

   procedure SC_NaCl_Stream_ChaCha20
     (C : System.Address; CLen : unsigned_long_long;
      N8 : System.Address; K32 : System.Address)
     with Export, Convention => C, External_Name => "sc_nacl_stream_chacha20";

   procedure SC_NaCl_Stream_ChaCha20_Xor
     (C : System.Address; M : System.Address; MLen : unsigned_long_long;
      N8 : System.Address; K32 : System.Address)
     with Export, Convention => C, External_Name => "sc_nacl_stream_chacha20_xor";

   procedure SC_NaCl_Stream_Salsa20
     (C : System.Address; CLen : unsigned_long_long;
      N8 : System.Address; K32 : System.Address)
     with Export, Convention => C, External_Name => "sc_nacl_stream_salsa20";

   procedure SC_NaCl_Stream_Salsa20_Xor
     (C : System.Address; M : System.Address; MLen : unsigned_long_long;
      N8 : System.Address; K32 : System.Address)
     with Export, Convention => C, External_Name => "sc_nacl_stream_salsa20_xor";

   procedure SC_NaCl_Stream_XSalsa20
     (C : System.Address; CLen : unsigned_long_long;
      N24 : System.Address; K32 : System.Address)
     with Export, Convention => C, External_Name => "sc_nacl_stream_xsalsa20";

   procedure SC_NaCl_Stream_XSalsa20_Xor
     (C : System.Address; M : System.Address; MLen : unsigned_long_long;
      N24 : System.Address; K32 : System.Address)
     with Export, Convention => C, External_Name => "sc_nacl_stream_xsalsa20_xor";

   procedure SC_NaCl_Core_Salsa20
     (Out64 : System.Address; In16 : System.Address;
      K32   : System.Address; C16  : System.Address)
     with Export, Convention => C, External_Name => "sc_nacl_core_salsa20";

   procedure SC_NaCl_Core_HSalsa20
     (Out32 : System.Address; In16 : System.Address;
      K32   : System.Address; C16  : System.Address)
     with Export, Convention => C, External_Name => "sc_nacl_core_hsalsa20";

   procedure SC_NaCl_Poly1305
     (Out16 : System.Address; M : System.Address;
      MLen  : unsigned_long_long; K32 : System.Address)
     with Export, Convention => C, External_Name => "sc_nacl_poly1305";

   procedure SC_NaCl_SHA256
     (Out32 : System.Address; M : System.Address; MLen : unsigned_long_long)
     with Export, Convention => C, External_Name => "sc_nacl_sha256";

   procedure SC_NaCl_SHA384
     (Out48 : System.Address; M : System.Address; MLen : unsigned_long_long)
     with Export, Convention => C, External_Name => "sc_nacl_sha384";

   procedure SC_NaCl_SHA512
     (Out64 : System.Address; M : System.Address; MLen : unsigned_long_long)
     with Export, Convention => C, External_Name => "sc_nacl_sha512";

   procedure SC_NaCl_RFSB509
     (Out32 : System.Address; M : System.Address; MLen : unsigned_long_long)
     with Export, Convention => C, External_Name => "sc_nacl_rfsb509";

end Spark_Supercop;
