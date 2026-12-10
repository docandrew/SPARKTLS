--  SPARKTLS.Credentials.Parsing  SPARK-verified credential parsing
--
--  Pure parsing of PKCS#8 keys and PEM-encoded identities.
--  No file I/O  operates on in-memory byte/string buffers.
--  SPARK_Mode On: formally verified for memory safety and fail-closed contracts.

with X509;
with SPARKNaCl; use SPARKNaCl;
with SPARKTLS.PEM;
with SPARKTLS.Cert_Verify;

package SPARKTLS.Credentials.Parsing
  with SPARK_Mode => On
is
   --  Extract raw key bytes from a PKCS#8 DER-encoded OneAsymmetricKey.
   --  Supports Ed25519, P-256, P-384, RSA, and ML-DSA-{44,65,87}.
   --  Output format depends on algorithm:
   --    Ed25519: 64 bytes (seed expanded to signing key)
   --    P-256:   32 bytes (scalar)
   --    P-384:   48 bytes (scalar)
   --    RSA:     n_len(2) || n || d_len(2) || d || e(4) [ || CRT ]
   --    ML-DSA:  2560 / 4032 / 4896 bytes (expanded secret key)
   procedure Extract_Key
     (DER     : X509.Byte_Seq;
      DER_Len : X509.N32;
      Key_Out : out Byte_Seq;
      Key_Len : out N32;
      OK      : out Boolean)
   with
     Global => null,
     Pre    =>
       DER'First = 0
       and then DER'Last < X509.N32'Last
       and then DER_Len <= DER'Last + 1
       and then Key_Out'First = 0
       and then Key_Out'Last < N32'Last,
     Post   =>
       (if OK then Key_Len in 1 .. Key_Out'Last + 1
        else Key_Len = 0 and then (for all I in Key_Out'Range => Key_Out (I) = 0));

   --  Load identity from PEM strings (no file I/O).
   --  Cert_PEM: leaf cert + optional intermediate chain.
   --  Key_PEM: single PKCS#8 private key (no trailing extra PEM blocks).
   --  Public_Only: ignore Key_PEM (may be empty) and load the certificate
   --  chain alone through Cert_Verify.Set_Identity_Public, for an identity
   --  whose signatures come from Config.Sign.
   procedure Load_Identity_PEM
     (Id          : out Identity;
      Cert_PEM    : String;
      Key_PEM     : String;
      OK          : out Boolean;
      Public_Only : Boolean := False)
   with
     Pre  =>
       Cert_PEM'Last <= PEM.Max_PEM_Input
       and then Key_PEM'Last <= PEM.Max_PEM_Input,
     Post =>
       Identity_Valid (Id)
       and then (if OK then
                   Id.Has_Identity
                   and then Id.Has_Private_Key = (not Public_Only)
                   and then Cert_Verify.Sign_Algo_Matches_PK
                              (Id.Sign_Algo, X509.PK_Algorithm (Id.Cert))
                 else
                   not Id.Has_Identity
                   and then not Id.Has_Private_Key
                   and then Id.Sign_Algo = Sign_None
                   and then Cert_Verify.Identity_Secrets_Zeroed (Id));

end SPARKTLS.Credentials.Parsing;
