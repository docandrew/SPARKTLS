--  Key Generation and PKCS#8 Serialization

with X509; use type X509.N32;
with SPARKNaCl; use SPARKNaCl;

package Key_Util is

   type Key_Algorithm is
     (Algo_Ed25519,
      Algo_P256,
      Algo_P384,
      Algo_MLDSA44,
      Algo_MLDSA65,
      Algo_MLDSA87);

   --  RFC 9881 ML-DSA PKCS#8 PrivateKey encoding choices:
   --    Format_Seed     : [0] IMPLICIT OCTET STRING (32 bytes, default)
   --    Format_Expanded : OCTET STRING (2560 / 4032 / 4896 bytes)
   --    Format_Both     : SEQUENCE { OCTET STRING seed, OCTET STRING expanded }
   type MLDSA_Key_Format is (Format_Seed, Format_Expanded, Format_Both);

   Max_Priv_DER : constant := 5120;
   Max_SPKI_DER : constant := 2656;

   function Is_MLDSA (Algo : Key_Algorithm) return Boolean
   is (Algo in Algo_MLDSA44 | Algo_MLDSA65 | Algo_MLDSA87);

   function Algorithm_Display_Name (Algo : Key_Algorithm) return String
   is (case Algo is
         when Algo_Ed25519 => "Ed25519",
         when Algo_P256    => "P-256",
         when Algo_P384    => "P-384",
         when Algo_MLDSA44 => "ML-DSA-44",
         when Algo_MLDSA65 => "ML-DSA-65",
         when Algo_MLDSA87 => "ML-DSA-87");

   --  Generate a keypair and encode the private key as PKCS#8 DER.
   --  Also returns the public key in SubjectPublicKeyInfo DER format
   --  (needed for embedding in certificates).
   procedure Generate_Key
     (Algo      : Key_Algorithm;
      Priv_DER  : out X509.Byte_Seq;
      Priv_Len  : out X509.N32;
      SPKI_DER  : out X509.Byte_Seq;
      SPKI_Len  : out X509.N32;
      OK        : out Boolean;
      Format    : MLDSA_Key_Format := Format_Seed)
   with Pre => Priv_DER'First = 0 and Priv_DER'Length >= Max_Priv_DER
               and SPKI_DER'First = 0 and SPKI_DER'Length >= Max_SPKI_DER;

   --  Loaded private key material
   type Private_Key is record
      Algo     : Key_Algorithm := Algo_Ed25519;
      --  Ed25519:    64-byte expanded key (seed || public)
      --  P-256:      32-byte scalar
      --  P-384:      48-byte scalar
      --  ML-DSA-44:  2560-byte expanded secret key
      --  ML-DSA-65:  4032-byte expanded secret key
      --  ML-DSA-87:  4896-byte expanded secret key
      Raw      : Byte_Seq (0 .. 4895) := (others => 0);
      Raw_Len  : N32 := 0;
      --  SubjectPublicKeyInfo DER (for embedding in certs)
      SPKI     : X509.Byte_Seq (0 .. Max_SPKI_DER - 1) := (others => 0);
      SPKI_Len : X509.N32 := 0;
      Valid    : Boolean := False;
   end record;

   --  Load a private key from a PEM file.
   --  Derives the public key and builds the SPKI.
   procedure Load_Private_Key
     (Path : String;
      Key  : out Private_Key);

   --  Load a private key directly from in-memory PKCS#8 DER bytes
   --  (avoids write-then-reopen TOCTOU when generating keys).
   procedure Load_Private_Key_DER
     (DER : X509.Byte_Seq;
      Key : out Private_Key);

   --  Volatile scrubbing of key material and DER byte buffers.
   procedure Sanitize (Key : in out Private_Key);
   procedure Sanitize_Bytes (Buf : in out X509.Byte_Seq)
   with No_Inline;

end Key_Util;
