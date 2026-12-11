with SPARKTLS.HS_Pool;
with Interfaces;           use Interfaces;
with SPARKNaCl.Cryptobox;
with SPARKNaCl.Scalar;
with SPARKTLSCrypto.Hashing.SHA256;
with SPARKNaCl.Hashing.SHA384;
with SPARKNaCl.Hashing.SHA512;
with SPARKNaCl.Sign;
with SPARKTLSCrypto.Ed25519;
with SPARKTLSCrypto.P256.Point;
with SPARKTLSCrypto.P256.ECDSA;
with SPARKTLSCrypto.P384.Point;
with SPARKTLSCrypto.P384.ECDSA;
with SPARKTLSCrypto.RFC6979;
with SPARKTLSCrypto.RSA;
use SPARKTLSCrypto;
with SPARKTLS.Cert_Verify;
with SPARKTLS.Key_Schedule_12;
with SPARKTLS.RFLX_Bridge; use SPARKTLS.RFLX_Bridge;
with SPARKTLS.RFLX_Borrow;
with RFLX.RFLX_Builtin_Types;
with RFLX.RFLX_Types;
with RFLX.TLS_Handshake.Server_Hello;
with RFLX.TLS_Handshake.SH_Extensions_TLS;
with RFLX.TLS_Handshake.SH_Extension_TLS;
with RFLX.TLS_Handshake.TLS_1_2_New_Session_Ticket;
with RFLX.TLS_Handshake.TLS_1_2_Server_Key_Exchange_ECDHE;
with RFLX.TLS_Handshake.TLS_1_2_Client_Key_Exchange_ECDHE;
with RFLX.TLS_Common;
with RFLX.Tls_Parameters;
with RFLX.Tls_Extensiontype_Values;

with SPARKTLS_Transcript;
use type SPARKTLS_Transcript.Transcript_State;

package body SPARKTLS.Handshake.TLS12
  with SPARK_Mode => On
is

   pragma Unevaluated_Use_Of_Old (Allow);
   package RBT renames RFLX.RFLX_Builtin_Types;
   use type RBT.Bytes_Ptr;
   use type RFLX.RFLX_Types.Base_Integer;

   Max_Sig : constant := Max_Sig_Bytes;  --  RSA-8192; see the spec
   --  RFC 5246 6.2.1: largest handshake fragment one record can carry;
   --  a CertificateStatus larger than this would need fragmenting, so the
   --  server does not offer to staple such a response.
   Max_HS_Fragment_12 : constant := 16_384;
   --  Helper: write a 3-byte big-endian length
   procedure Put24 (Buf : in out Byte_Seq; Pos : N32; Val : N32)
   with
     Pre =>
       Pos <= N32'Last - 2
       and then Pos >= Buf'First
       and then Pos + 2 <= Buf'Last
       and then Val < 2 ** 24
   is
   begin
      Buf (Pos) := Byte (Val / 65536);
      Buf (Pos + 1) := Byte ((Val / 256) mod 256);
      Buf (Pos + 2) := Byte (Val mod 256);
   end Put24;

   --  Helper: write a 2-byte big-endian value
   procedure Put16 (Buf : in out Byte_Seq; Pos : N32; Val : Unsigned_16)
   with Pre => Pos <= N32'Last - 1 and then Pos >= Buf'First and then Pos + 1 <= Buf'Last
   is
   begin
      Buf (Pos) := Byte (Val / 256);
      Buf (Pos + 1) := Byte (Val mod 256);
   end Put16;

   ------------------------------------------------------------------
   --  Build_Server_Hello_Done (RFC 5246 7.4.5)
   --  Empty message: type(1)=0x0E || length(3)=0x000000
   ------------------------------------------------------------------

   procedure Build_Server_Hello_Done (Result : out Byte_Seq; Len : out N32) is
   begin
      Result := (others => 0);
      Result (0) := HS_Msg_Wire (HT_Server_Hello_Done);  --  0x0E
      Result (1) := 0;
      Result (2) := 0;
      Result (3) := 0;
      Len := Server_Hello_Done_Len;
   end Build_Server_Hello_Done;

   ------------------------------------------------------------------
   --  Build_Server_Key_Exchange (RFC 8422 5.4, RFC 5246 7.4.3)
   --
   --  Wire format:
   --    handshake_header: type(1)=0x0C || length(3)
   --    ec_params:
   --      curve_type(1)=0x03 || named_curve(2)
   --    ec_point:
   --      point_len(1) || point(N)
   --    signature:
   --      hash_alg(1) || sig_alg(1) || sig_len(2) || sig(M)
   --
   --  Signature input (RFC 5246 7.4.3):
   --    client_random[32] || server_random[32] ||
   --    curve_type[1] || named_curve[2] || point_len[1] || point[N]
   ------------------------------------------------------------------

   --  RFC 8446 4.2.3 rsa_pss_rsae_sha{256,384,512} over the SKE signature
   --  input. OK is False on a malformed local identity or a failed sign.
   procedure Sign_SKE_RSA_PSS
     (Id      : in Identity;
      Scheme  : in Maybe_Sig_Scheme;
      Msg     : in Byte_Seq;
      Sig     : out Byte_Seq;
      Sig_Len : out N32;
      OK      : out Boolean)
   with
     Pre  =>
       Sig'First = 0
       and then Sig'Last >= Max_Sig - 1
       and then Sig'Last < N32'Last
       --  hash-padding headroom (SHA-2 Pre family)
       and then Msg'Last < N32'Last - 128,
     Post => (if OK then Sig_Len <= Max_Sig)
   is
      Rand_OK : Boolean;
   begin
      Sig := (others => 0);
      Sig_Len := 0;
      OK := False;
      if Id.RSA_Mod_Len < 64
        or Id.RSA_Mod_Len > Max_Sig  --  Sig buffer bound (identities are <= RSA-4096 anyway)
        or Id.RSA_Modulus'Last < N32 (Id.RSA_Mod_Len) - 1
        or Id.RSA_Priv_Exp'Last < N32 (Id.RSA_Mod_Len) - 1
      then
         return;
      end if;
      declare
         --  Hash the SKE Sig_Input with the matching hash.
         H256   : SPARKTLSCrypto.Hashing.SHA256.Digest;
         H384   : SPARKNaCl.Hashing.SHA384.Digest;
         H512   : SPARKNaCl.Hashing.SHA512.Digest;
         Salt32 : Bytes_32;
         Salt48 : Bytes_48;
         Salt64 : Bytes_64;
         Blind  : Bytes_16;   --  SR-61 exponent blinding
      begin
         Draw (Byte_Seq (Blind), Rand_OK);
         if not Rand_OK then
            return;
         end if;
         case Scheme is
            when Sig_RSA_PSS_SHA256 =>
               SPARKTLSCrypto.Hashing.SHA256.Hash (H256, Msg);
               Draw (Byte_Seq (Salt32), Rand_OK);
               if Rand_OK then
               SPARKTLSCrypto.RSA.Sign_PSS
                 (M_Hash    => Byte_Seq (H256),
                  Hash_Len  => 32,
                  Hash_Alg  => SPARKTLSCrypto.RSA.PSS_SHA256,
                  Modulus   => Id.RSA_Modulus,
                  Mod_Len   => Id.RSA_Mod_Len,
                  Priv_Exp  => Id.RSA_Priv_Exp,
                  Pub_Exp   => Id.RSA_Pub_Exp,
                  CRT       => Id.RSA_CRT,
                  Blind     => Blind,
                  Salt      => Byte_Seq (Salt32),
                  Signature => Sig,
                  Sig_Len   => Sig_Len,
                  OK        => OK);
               end if;

            when Sig_RSA_PSS_SHA384 =>
               SPARKNaCl.Hashing.SHA384.Hash (H384, Msg);
               Draw (Byte_Seq (Salt48), Rand_OK);
               if Rand_OK then
               SPARKTLSCrypto.RSA.Sign_PSS
                 (M_Hash    => Byte_Seq (H384),
                  Hash_Len  => 48,
                  Hash_Alg  => SPARKTLSCrypto.RSA.PSS_SHA384,
                  Modulus   => Id.RSA_Modulus,
                  Mod_Len   => Id.RSA_Mod_Len,
                  Priv_Exp  => Id.RSA_Priv_Exp,
                  Pub_Exp   => Id.RSA_Pub_Exp,
                  CRT       => Id.RSA_CRT,
                  Blind     => Blind,
                  Salt      => Byte_Seq (Salt48),
                  Signature => Sig,
                  Sig_Len   => Sig_Len,
                  OK        => OK);
               end if;

            when others =>
               --  0x0806
               SPARKNaCl.Hashing.SHA512.Hash (H512, Msg);
               Draw (Byte_Seq (Salt64), Rand_OK);
               if Rand_OK then
               SPARKTLSCrypto.RSA.Sign_PSS
                 (M_Hash    => Byte_Seq (H512),
                  Hash_Len  => 64,
                  Hash_Alg  => SPARKTLSCrypto.RSA.PSS_SHA512,
                  Modulus   => Id.RSA_Modulus,
                  Mod_Len   => Id.RSA_Mod_Len,
                  Priv_Exp  => Id.RSA_Priv_Exp,
                  Pub_Exp   => Id.RSA_Pub_Exp,
                  CRT       => Id.RSA_CRT,
                  Blind     => Blind,
                  Salt      => Byte_Seq (Salt64),
                  Signature => Sig,
                  Sig_Len   => Sig_Len,
                  OK        => OK);
               end if;
         end case;
         Sanitize (Byte_Seq (Blind));
      end;
   end Sign_SKE_RSA_PSS;

   --  RFC 5246 7.4.1.4.1 rsa_pkcs1_sha{256,384,512} over the SKE signature
   --  input (TLS 1.2 only; verify-side counterpart lives in Cert_Verify).
   procedure Sign_SKE_RSA_PKCS1
     (Id      : in Identity;
      Scheme  : in Maybe_Sig_Scheme;
      Msg     : in Byte_Seq;
      Sig     : out Byte_Seq;
      Sig_Len : out N32;
      OK      : out Boolean)
   with
     Pre  =>
       Sig'First = 0
       and then Sig'Last >= Max_Sig - 1
       and then Sig'Last < N32'Last
       and then Msg'Last < N32'Last - 128,
     Post => (if OK then Sig_Len <= Max_Sig)
   is
      Rand_OK : Boolean;
   begin
      Sig := (others => 0);
      Sig_Len := 0;
      OK := False;
      if Id.RSA_Mod_Len < 64
        or Id.RSA_Mod_Len > Max_Sig  --  Sig buffer bound (identities are <= RSA-4096 anyway)
        or Id.RSA_Modulus'Last < N32 (Id.RSA_Mod_Len) - 1
        or Id.RSA_Priv_Exp'Last < N32 (Id.RSA_Mod_Len) - 1
      then
         return;
      end if;
      declare
         H256  : SPARKTLSCrypto.Hashing.SHA256.Digest;
         H384  : SPARKNaCl.Hashing.SHA384.Digest;
         H512  : SPARKNaCl.Hashing.SHA512.Digest;
         Blind : Bytes_16;   --  SR-61 exponent blinding
      begin
         Draw (Byte_Seq (Blind), Rand_OK);
         if not Rand_OK then
            return;
         end if;
         case Scheme is
            when Sig_RSA_PKCS1_SHA256 =>
               SPARKTLSCrypto.Hashing.SHA256.Hash (H256, Msg);
               SPARKTLSCrypto.RSA.Sign_PKCS1_v1_5
                 (M_Hash    => Byte_Seq (H256),
                  Hash_Len  => 32,
                  Modulus   => Id.RSA_Modulus,
                  Mod_Len   => Id.RSA_Mod_Len,
                  Priv_Exp  => Id.RSA_Priv_Exp,
                  Pub_Exp   => Id.RSA_Pub_Exp,
                  CRT       => Id.RSA_CRT,
                  Blind     => Blind,
                  Signature => Sig,
                  Sig_Len   => Sig_Len,
                  OK        => OK);

            when Sig_RSA_PKCS1_SHA384 =>
               SPARKNaCl.Hashing.SHA384.Hash (H384, Msg);
               SPARKTLSCrypto.RSA.Sign_PKCS1_v1_5
                 (M_Hash    => Byte_Seq (H384),
                  Hash_Len  => 48,
                  Modulus   => Id.RSA_Modulus,
                  Mod_Len   => Id.RSA_Mod_Len,
                  Priv_Exp  => Id.RSA_Priv_Exp,
                  Pub_Exp   => Id.RSA_Pub_Exp,
                  CRT       => Id.RSA_CRT,
                  Blind     => Blind,
                  Signature => Sig,
                  Sig_Len   => Sig_Len,
                  OK        => OK);

            when others =>
               --  0x0601
               SPARKNaCl.Hashing.SHA512.Hash (H512, Msg);
               SPARKTLSCrypto.RSA.Sign_PKCS1_v1_5
                 (M_Hash    => Byte_Seq (H512),
                  Hash_Len  => 64,
                  Modulus   => Id.RSA_Modulus,
                  Mod_Len   => Id.RSA_Mod_Len,
                  Priv_Exp  => Id.RSA_Priv_Exp,
                  Pub_Exp   => Id.RSA_Pub_Exp,
                  CRT       => Id.RSA_CRT,
                  Blind     => Blind,
                  Signature => Sig,
                  Sig_Len   => Sig_Len,
                  OK        => OK);
         end case;
         Sanitize (Byte_Seq (Blind));
      end;
   end Sign_SKE_RSA_PKCS1;

   --  ecdsa_secp256r1_sha256 over the SKE signature input, RFC 6979
   --  deterministic nonce, DER-encoded (r,s).
   procedure Sign_SKE_ECDSA_P256
     (Id      : in Identity;
      Msg     : in Byte_Seq;
      Sig     : out Byte_Seq;
      Sig_Len : out N32;
      OK      : out Boolean)
   with
     Pre  =>
       Sig'First = 0
       and then Sig'Last >= Max_Sig - 1
       and then Sig'Last < N32'Last
       and then Msg'Last < N32'Last - 128,
     Post => (if OK then Sig_Len <= Max_Sig)
   is
      Rand_OK : Boolean;
      H              : constant SPARKTLSCrypto.Hashing.SHA256.Digest :=
        SPARKTLSCrypto.Hashing.SHA256.Hash (Msg);
      K_Bytes        : Bytes_32;
      K_OK           : Boolean;
      R_Half, S_Half : SPARKTLSCrypto.P256.ECDSA.ECDSA_Sig_Half;
      Blind          : Byte_Seq (0 .. 39);   --  SR-62 scalar/coordinate blinding
   begin
      Sig := (others => 0);
      Sig_Len := 0;
      OK := False;
      --  RFC 6979 deterministic nonce.
      SPARKTLSCrypto.RFC6979.Derive_K_P256
        (D  => Bytes_32 (Id.ECDSA_P256_Key),
         H  => Bytes_32 (H),
         K  => K_Bytes,
         OK => K_OK);
      Draw (Blind, Rand_OK);
      if K_OK and Rand_OK then
         SPARKTLSCrypto.P256.ECDSA.Sign
           (Hash  => H,
            D     => SPARKTLSCrypto.P256.ECDSA.ECDSA_Sig_Half (Id.ECDSA_P256_Key),
            K     => SPARKTLSCrypto.P256.ECDSA.ECDSA_Sig_Half (K_Bytes),
            Blind => Blind,
            R_Out => R_Half,
            S_Out => S_Half,
            OK    => OK);
         if OK then
            Handshake.ECDSA_To_DER (Byte_Seq (R_Half), Byte_Seq (S_Half), 32, Sig, Sig_Len);
         end if;
      end if;
      --  A leaked nonce is the private key; scrub it, the blind and the
      --  signature halves on every path.
      Sanitize (Byte_Seq (K_Bytes));
      Sanitize (Blind);
      Sanitize (Byte_Seq (R_Half));
      Sanitize (Byte_Seq (S_Half));
   end Sign_SKE_ECDSA_P256;

   --  ecdsa_secp384r1_sha384 over the SKE signature input, RFC 6979
   --  deterministic nonce (HMAC-SHA-384 DRBG), DER-encoded (r,s).
   procedure Sign_SKE_ECDSA_P384
     (Id      : in Identity;
      Msg     : in Byte_Seq;
      Sig     : out Byte_Seq;
      Sig_Len : out N32;
      OK      : out Boolean)
   with
     Pre  =>
       Sig'First = 0
       and then Sig'Last >= Max_Sig - 1
       and then Sig'Last < N32'Last
       and then Msg'Last < N32'Last - 128,
     Post => (if OK then Sig_Len <= Max_Sig)
   is
      Rand_OK : Boolean;
      H       : constant SPARKNaCl.Hashing.SHA384.Digest := SPARKNaCl.Hashing.SHA384.Hash (Msg);
      K_Bytes : Bytes_48;
      K_OK    : Boolean;
      R_Half  : Byte_Seq (0 .. 47);
      S_Half  : Byte_Seq (0 .. 47);
      Blind   : Byte_Seq (0 .. 55);   --  scalar/coordinate blinding
   begin
      Sig := (others => 0);
      Sig_Len := 0;
      OK := False;
      --  RFC 6979 deterministic nonce (HMAC-SHA-384 DRBG).
      SPARKTLSCrypto.RFC6979.Derive_K_P384
        (D  => Bytes_48 (Id.ECDSA_P384_Key),
         H  => Bytes_48 (H),
         K  => K_Bytes,
         OK => K_OK);
      Draw (Blind, Rand_OK);
      if K_OK and Rand_OK then
         SPARKTLSCrypto.P384.ECDSA.Sign
           (Hash  => H,
            D     => Byte_Seq (Id.ECDSA_P384_Key),
            K     => Byte_Seq (K_Bytes),
            Blind => Blind,
            R_Out => R_Half,
            S_Out => S_Half,
            OK    => OK);
         if OK then
            Handshake.ECDSA_To_DER (R_Half, S_Half, 48, Sig, Sig_Len);
         end if;
      end if;
      Sanitize (Byte_Seq (K_Bytes));
      Sanitize (Blind);
      Sanitize (R_Half);
      Sanitize (S_Half);
   end Sign_SKE_ECDSA_P384;

   --  ServerKeyExchange ECParameters (RFC 4492 5.4): curve_type(1) ||
   --  named_curve(2) || point_len(1) || uncompressed point, using the
   --  server's ephemeral public key for the negotiated group.
   --  Params_Len = 0 means the group is unsupported.
   --  No contract: gnatprove inlines this at its single call site, where
   --  Blind is a Byte_Seq (0 .. 55) (the P-256 blind is its first 40
   --  bytes), so the blinded Mulgen preconditions and the Params length
   --  facts hold without an explicit contract.
   procedure Fill_SKE_Params
     (KE : in KE_State; Blind : in Byte_Seq; Params : out Byte_Seq; Params_Len : out N32)
   is
      Pt_Len : N32;
   begin
      Params := (others => 0);
      Params_Len := 0;

      Pt_Len := Point_Len_For_Group (KE.Curve);

      Params (0) := EC_Curve_Type_Named;  --  0x03
      Put16 (Params, 1, ECDHE_Group_Wire (KE.Curve));
      Params (3) := Byte (Pt_Len);

      --  Copy the server's ephemeral public key into params
      case KE.Curve is
         when Group_X25519 =>
            declare
               PK  : SPARKNaCl.Cryptobox.Public_Key;
               PKB : Bytes_32;
            begin
               declare
                  Dummy_SK : SPARKNaCl.Cryptobox.Secret_Key;
               begin
                  SPARKNaCl.Cryptobox.Keypair (KE.Local_SK, PK, Dummy_SK);
               end;
               PKB := SPARKNaCl.Cryptobox.Serialize (PK);
               Params (4 .. 4 + 31) := Byte_Seq (PKB);
            end;

         when Group_Secp256r1 =>
            declare
               PK_Jac : SPARKTLSCrypto.P256.Point.P256_Jacobian;
               PK_Enc : Byte_Seq (0 .. 64);
            begin
               SPARKTLSCrypto.P256.Point.P256_Mulgen_Blinded (PK_Jac, KE.P256_SK, Blind (0 .. 39));
               SPARKTLSCrypto.P256.Point.P256_To_Affine (PK_Jac);
               SPARKTLSCrypto.P256.Point.P256_Encode (PK_Enc, PK_Jac);
               Params (4 .. 4 + 64) := PK_Enc;
            end;

         when Group_Secp384r1 =>
            declare
               PK_Enc : Byte_Seq (0 .. 96);
            begin
               SPARKTLSCrypto.P384.Point.P384_Mulgen_Blinded (PK_Enc, KE.P384_SK, Blind);
               Params (4 .. 4 + 96) := PK_Enc;
            end;
         when Group_X25519MLKEM768 | Group_MLKEM768 | Group_MLKEM1024 =>
            --  TLS 1.3 only (draft-ietf-tls-ecdhe-mlkem / draft-ietf-tls-mlkem);
            --  a TLS 1.2 handshake never selects these groups.
            null;
      end case;

      Params_Len := 4 + Pt_Len;
   end Fill_SKE_Params;

   procedure Build_Server_Key_Exchange
     (HC     : in Handshake_Context;
      Id     : in Identity;
      Sign   : in Sign_Fn;
      Result : out Byte_Seq;
      Len    : out N32)
   is
      --  EC params + point bytes (without handshake header)
      Params     : Byte_Seq (0 .. 3 + P384_Point_Len) := (others => 0);
      Params_Len : N32;

      --  Signature input: client_random || server_random || params
      Sig_Input     : Byte_Seq (0 .. 63 + 4 + P384_Point_Len) := (others => 0);
      Sig_Input_Len : N32;

      --  Signature output
      Sig     : Byte_Seq (0 .. Max_Sig - 1) := (others => 0);
      Sig_Len : N32 := 0;
      Sig_OK  : Boolean;

      package SKE renames RFLX.TLS_Handshake.TLS_1_2_Server_Key_Exchange_ECDHE;

      --  Our negotiated group / signature scheme as the RecordFlux enum the
      --  setters take. Codepoints match the wire (see Maybe_Sig_Scheme).
      function RFLX_Group
        (G : Maybe_ECDHE_Group) return RFLX.Tls_Parameters.TLS_Supported_Groups_Enum
      is (case G is
            when Group_X25519    => RFLX.Tls_Parameters.X25519,
            when Group_Secp256r1 => RFLX.Tls_Parameters.Secp256r1,
            when others          => RFLX.Tls_Parameters.Secp384r1)
      with Pre => G /= Group_None;

      function RFLX_Sig_Scheme
        (S : Maybe_Sig_Scheme) return RFLX.Tls_Parameters.TLS_SignatureScheme_Enum
      is (case S is
            when Sig_RSA_PKCS1_SHA256  => RFLX.Tls_Parameters.Rsa_Pkcs1_Sha256,
            when Sig_RSA_PKCS1_SHA384  => RFLX.Tls_Parameters.Rsa_Pkcs1_Sha384,
            when Sig_RSA_PKCS1_SHA512  => RFLX.Tls_Parameters.Rsa_Pkcs1_Sha512,
            when Sig_ECDSA_P256_SHA256 => RFLX.Tls_Parameters.Ecdsa_Secp256r1_Sha256,
            when Sig_ECDSA_P384_SHA384 => RFLX.Tls_Parameters.Ecdsa_Secp384r1_Sha384,
            when Sig_RSA_PSS_SHA256    => RFLX.Tls_Parameters.Rsa_Pss_Rsae_Sha256,
            when Sig_RSA_PSS_SHA384    => RFLX.Tls_Parameters.Rsa_Pss_Rsae_Sha384,
            when Sig_RSA_PSS_SHA512    => RFLX.Tls_Parameters.Rsa_Pss_Rsae_Sha512,
            when others                => RFLX.Tls_Parameters.Ed25519_0807)
      with Pre => S /= Scheme_None;
   begin
      Result := (others => 0);
      Len := 0;

      declare
         Blind   : Byte_Seq (0 .. 55);   --  scalar/coordinate blinding
         Rand_OK : Boolean;
      begin
         Draw (Blind, Rand_OK);
         if not Rand_OK then
            return;
         end if;
         Fill_SKE_Params (HC.KE, Blind, Params, Params_Len);
         Sanitize (Blind);
      end;
      if Params_Len = 0 then
         return;
      end if;

      --  RFC 5246 7.4.3: Build signature input.
      --  MUST be: client_random[32] || server_random[32] || params
      --  Getting this wrong enables MITM attacks.
      Sig_Input (0 .. 31) := Byte_Seq (HC.Client_Random);
      Sig_Input (32 .. 63) := Byte_Seq (HC.Server_Random);
      Sig_Input (64 .. 64 + Params_Len - 1) := Params (0 .. Params_Len - 1);
      Sig_Input_Len := 64 + Params_Len;

      --  Sign using the negotiated signature algorithm
      --  The sig algo wire value is the 2-byte SignatureScheme from
      --  the client's signature_algorithms extension.
      begin
         if Is_PQ_Sig_Scheme (HC.Negotiated_Sig_Algo) then
            --  draft-ietf-tls-mldsa 3: ML-DSA is TLS 1.3 only; refuse in TLS 1.2 SKE.
            return;
         end if;
         if Sign /= null then
            --  External signer.
            declare
               Digest     : Byte_Seq (0 .. 63);
               Digest_Len : N32;
            begin
               Scheme_Digest (HC.Negotiated_Sig_Algo, Sig_Input (0 .. Sig_Input_Len - 1), Digest, Digest_Len);
               Invoke_Signer
                 (Sign, Id, HC.Negotiated_Sig_Algo, False, Sig_Input (0 .. Sig_Input_Len - 1),
                  Digest, Digest_Len, Sig, Sig_Len, Sig_OK);
               if Sig_OK
                 and then not SPARKTLS.Cert_Verify.Verify_Signature_TLS12
                                (Sig_Input (0 .. Sig_Input_Len - 1), Sig (0 .. Sig_Len - 1),
                                 Id.Cert, HC.Negotiated_Sig_Algo)
               then
                  Sig := (others => 0);
                  Sig_Len := 0;
                  Sig_OK := False;
               end if;
            end;
         elsif not Id.Has_Private_Key then
            --  Public-only identity and no callback: refuse rather than
            --  sign with the all-zero key fields.
            Sig_OK := False;
         else
         case HC.Negotiated_Sig_Algo is
            when Sig_RSA_PSS_SHA256 | Sig_RSA_PSS_SHA384 | Sig_RSA_PSS_SHA512 =>
               Sign_SKE_RSA_PSS
                 (Id, HC.Negotiated_Sig_Algo,
                  Sig_Input (0 .. Sig_Input_Len - 1), Sig, Sig_Len, Sig_OK);

            when Sig_RSA_PKCS1_SHA256 | Sig_RSA_PKCS1_SHA384 | Sig_RSA_PKCS1_SHA512 =>
               Sign_SKE_RSA_PKCS1
                 (Id, HC.Negotiated_Sig_Algo,
                  Sig_Input (0 .. Sig_Input_Len - 1), Sig, Sig_Len, Sig_OK);

            when Sig_Ed25519 =>
               --  ed25519
               --  Hash_Algo=0x08, Sig_Algo=0x07 already set above.
               --  Ed25519 signs the raw Sig_Input (no pre-hash; the
               --  underlying primitive does SHA-512 internally).
               declare
                  SM_Len : constant N32 := 64 + Sig_Input_Len;
                  SM     : Byte_Seq (0 .. SM_Len - 1);
                  SK     : Bytes_64;
               begin
                  SK := Id.Ed25519_Key;
                  SPARKTLSCrypto.Ed25519.Sign (SM, Sig_Input (0 .. Sig_Input_Len - 1), SK);
                  Sanitize (Byte_Seq (SK));
                  Sig (0 .. 63) := SM (0 .. 63);
                  Sig_Len := 64;
                  Sig_OK := True;
               end;

            when Sig_ECDSA_P256_SHA256 =>
               --  ecdsa_secp256r1_sha256
               Sign_SKE_ECDSA_P256
                 (Id, Sig_Input (0 .. Sig_Input_Len - 1), Sig, Sig_Len, Sig_OK);

            when Sig_ECDSA_P384_SHA384 =>
               --  ecdsa_secp384r1_sha384
               Sign_SKE_ECDSA_P384
                 (Id, Sig_Input (0 .. Sig_Input_Len - 1), Sig, Sig_Len, Sig_OK);

            when others =>
               return;
         end case;
         end if;

         if not Sig_OK or Sig_Len = 0 or Sig_Len > Max_Sig then
            return;
         end if;

         --  Assemble into handshake message:
         --  header: type(1) || length(3)
         --  body:   params(Params_Len) ||
         --          hash_alg(1) || sig_alg(1) || sig_len(2) || sig(Sig_Len)
         declare
            Body_Len : constant N32 := Params_Len + 2 + 2 + Sig_Len;  --  params + algo + len + sig
            Total    : constant N32 := 4 + Body_Len;
            Pt_Len   : constant N32 := Params_Len - 4;  --  curve_type(1)+curve(2)+len(1) prefix
            --  Inline scratch (no heap): Total <= Max_Server_Key_Exchange is
            --  checked just below, so the body fits; Borrow pins the bounds.
            Scratch  : aliased RBT.Bytes (1 .. RBT.Index (Max_Server_Key_Exchange)) := (others => 0);
            Holder   : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
            Buf      : RBT.Bytes_Ptr;
            Ctx      : SKE.Context;
         begin
            if Total > Max_Server_Key_Exchange
              or else Pt_Len not in 1 .. 255
              or else HC.KE.Curve = Group_None
              or else HC.Negotiated_Sig_Algo = Scheme_None
            then
               return;
            end if;

            --  RFC 4492 5.4 / RFC 5246 7.4.3: ECParams (named_curve) + point,
            --  then the 2-byte SignatureScheme (= the legacy hash||sig bytes)
            --  and the signature. The signature was computed above over
            --  client_random || server_random || ECParams.
            SPARKTLS.RFLX_Borrow.Borrow (Scratch, Scratch'First, Scratch'Last, Holder, Buf);
            SKE.Initialize (Ctx, Buf);
            SKE.Set_Curve_Type (Ctx, RFLX.Tls_Parameters.Named_Curve);
            SKE.Set_Named_Curve (Ctx, RFLX_Group (HC.KE.Curve));
            SKE.Set_Point_Length
              (Ctx, RFLX.TLS_Handshake.TLS_1_2_SKE_Point_Length (Pt_Len));
            SKE.Set_Point (Ctx, To_RFLX (Params (4 .. Params_Len - 1)));
            SKE.Set_Algorithm (Ctx, RFLX_Sig_Scheme (HC.Negotiated_Sig_Algo));
            SKE.Set_Signature_Length
              (Ctx, RFLX.TLS_Handshake.TLS_1_2_SKE_Signature_Length (Sig_Len));
            SKE.Set_Signature (Ctx, To_RFLX (Sig (0 .. Sig_Len - 1)));
            SKE.Take_Buffer (Ctx, Buf);

            Result (0) := HS_Msg_Wire (HT_Server_Key_Exchange);
            Put24 (Result, 1, Body_Len);
            Result (4 .. 4 + Body_Len - 1) :=
              To_NaCl (Buf.all (1 .. RBT.Index (Body_Len)));
            SPARKTLS.RFLX_Borrow.Discard (Buf);
            Len := Total;
         end;
      end;
   end Build_Server_Key_Exchange;

   ------------------------------------------------------------------
   --  Build_Client_Key_Exchange (RFC 8422 5.7)
   --
   --  Wire format:
   --    handshake_header: type(1)=0x10 || length(3)
   --    body: point_len(1) || point(N)
   ------------------------------------------------------------------

   procedure Build_Client_Key_Exchange
     (HC : in Handshake_Context; Result : out Byte_Seq; Len : out N32; Err : out Error_Code)
   is
      Pt_Len : constant N32 := Point_Len_For_Group (HC.KE.Curve);
   begin
      Result := (others => 0);
      Len := 0;
      Err := Internal_Error;

      if Pt_Len = 0 then
         return;
      end if;

      --  Handshake header: type || length
      --  Body = point_len(1) + point(Pt_Len)
      Result (0) := HS_Msg_Wire (HT_Client_Key_Exchange);
      Put24 (Result, 1, 1 + Pt_Len);

      --  Point length prefix
      Result (4) := Byte (Pt_Len);

      --  Copy our public key
      case HC.KE.Curve is
         when Group_X25519 =>
            declare
               PK  : SPARKNaCl.Cryptobox.Public_Key;
               PKB : Bytes_32;
            begin
               declare
                  Dummy_SK : SPARKNaCl.Cryptobox.Secret_Key;
               begin
                  SPARKNaCl.Cryptobox.Keypair (HC.KE.Local_SK, PK, Dummy_SK);
               end;
               PKB := SPARKNaCl.Cryptobox.Serialize (PK);
               Result (5 .. 5 + 31) := Byte_Seq (PKB);
            end;

         when Group_Secp256r1 =>
            declare
               PK_Jac : SPARKTLSCrypto.P256.Point.P256_Jacobian;
               PK_Enc : Byte_Seq (0 .. 64);
            begin
               declare
                  Blind   : Byte_Seq (0 .. 39);   --  SR-62
                  Rand_OK : Boolean;
               begin
                  Draw (Blind, Rand_OK);
                  if not Rand_OK then
                     Err := Entropy_Failure;
                     return;   --  Len stays 0
                  end if;
                  SPARKTLSCrypto.P256.Point.P256_Mulgen_Blinded (PK_Jac, HC.KE.P256_SK, Blind);
                  Sanitize (Blind);
               end;
               SPARKTLSCrypto.P256.Point.P256_To_Affine (PK_Jac);
               SPARKTLSCrypto.P256.Point.P256_Encode (PK_Enc, PK_Jac);
               Result (5 .. 5 + 64) := PK_Enc;
            end;

         when Group_Secp384r1 =>
            declare
               PK_Enc  : Byte_Seq (0 .. 96);
               Blind   : Byte_Seq (0 .. 55);   --  scalar/coordinate blinding
               Rand_OK : Boolean;
            begin
               Draw (Blind, Rand_OK);
               if not Rand_OK then
                  Err := Entropy_Failure;
                  return;   --  Len stays 0
               end if;
               SPARKTLSCrypto.P384.Point.P384_Mulgen_Blinded (PK_Enc, HC.KE.P384_SK, Blind);
               Sanitize (Blind);
               Result (5 .. 5 + 96) := PK_Enc;
            end;
         when Group_X25519MLKEM768 | Group_MLKEM768 | Group_MLKEM1024 =>
            --  TLS 1.3 only (draft-ietf-tls-ecdhe-mlkem / draft-ietf-tls-mlkem);
            --  a TLS 1.2 handshake never selects these groups.
            null;
      end case;

      Len := 4 + 1 + Pt_Len;  --  header + point_len + point
      Err := No_Error;
   end Build_Client_Key_Exchange;

   ------------------------------------------------------------------
   --  Parse_Server_Key_Exchange (RFC 8422 5.4)
   ------------------------------------------------------------------

   ------------------------------------------------------------------
   --  Parse_Server_Key_Exchange (RFC 8422 5.4)
   --
   --  Data is the handshake body (after 4-byte HS header).
   --  Wire format:
   --    curve_type[1] = 0x03 (named_curve)
   --    named_curve[2]
   --    point_len[1]
   --    point[point_len]
   --    sig_hash_alg[1] || sig_alg[1] || sig_len[2] || sig[sig_len]
   --
   --  Extracts and verifies: group, server ephemeral ECDHE pubkey, and
   --  signature over client_random || server_random || params.
   ------------------------------------------------------------------

   procedure Parse_Server_Key_Exchange
     (HC   : in out Engaged_Context;
      D    : in SPARKTLS.HS_Pool.HS_Data;
      Data : in Byte_Seq;
      OK   : out Boolean)
   is
      package SKE renames RFLX.TLS_Handshake.TLS_1_2_Server_Key_Exchange_ECDHE;
      Buf : RBT.Bytes_Ptr := null;
      Holder : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
      Ctx : SKE.Context;
   begin
      OK := False;

      --  Minimum body: curve_type(1) + curve(2) + pt_len(1) + pt(1) +
      --                algo(2) + sig_len(2) + sig(1) = 10
      if Data'Length < 10 then
         return;
      end if;
      pragma Assert (Data'First = 0);
      pragma Assert (Data'Last >= 9);

      --  RFLX parse. The TLS_1_2_Server_Key_Exchange_ECDHE message
      --  enforces curve_type = Named_Curve (rejects explicit-prime /
      --  explicit-char2  those were never legal for modern TLS 1.2).
      SPARKTLS.RFLX_Borrow.Borrow_Read (Data, Data'First, N32 (Data'Length), Holder, Buf);
      SKE.Initialize (Ctx, Buf, Written_Last => RBT.Bit_Length (Buf'Length * 8));
      SKE.Verify_Message (Ctx);
      if not SKE.Well_Formed_Message (Ctx) then
         SKE.Take_Buffer (Ctx, Buf);
         SPARKTLS.RFLX_Borrow.Discard (Buf);
         return;
      end if;

      declare
         NC      : constant RFLX.Tls_Parameters.TLS_Supported_Groups := SKE.Get_Named_Curve (Ctx);
         Curve   : constant Maybe_ECDHE_Group :=
           (if NC.Known
            then
              (case NC.Enum is
                 when RFLX.Tls_Parameters.Secp256r1 => Group_Secp256r1,
                 when RFLX.Tls_Parameters.Secp384r1 => Group_Secp384r1,
                 when RFLX.Tls_Parameters.X25519 => Group_X25519,
                 when others => Group_None)
            else Group_None);
         Pt_Len  : constant N32 := N32 (SKE.Get_Point_Length (Ctx));
         Sig_Len : constant N32 := N32 (SKE.Get_Signature_Length (Ctx));
      begin
         if Curve = Group_None then
            --  RFC 8422 5.4: a named_curve we did not offer (an unknown
            --  group, or one that is TLS 1.3 only such as X25519MLKEM768,
            --  which draft-ietf-tls-ecdhe-mlkem forbids in TLS 1.2) is
            --  illegal_parameter (BoGo BadECDHECurve,
            --  ClientShouldNotAllowInTLS12-X25519MLKEM768).
            HC.Ext_Parse_Err := Illegal_Parameter;
            SKE.Take_Buffer (Ctx, Buf);
            SPARKTLS.RFLX_Borrow.Discard (Buf);
            return;
         end if;
         if Sig_Len = 0 or Sig_Len > Max_Sig then
            SKE.Take_Buffer (Ctx, Buf);
            SPARKTLS.RFLX_Borrow.Discard (Buf);
            return;
         end if;

         if Pt_Len /= Point_Len_For_Group (Curve) then
            HC.Ext_Parse_Err := Illegal_Parameter;
            SKE.Take_Buffer (Ctx, Buf);
            SPARKTLS.RFLX_Borrow.Discard (Buf);
            return;
         end if;
         pragma Assert (Pt_Len = Point_Len_For_Group (Curve));
         pragma Assert (Pt_Len <= P384_Point_Len);
         pragma Assert (Sig_Len in 1 .. Max_Sig);
         HC.KE.Curve := Curve;
         HC.KE.Negotiated := True;

         --  Extract server's ephemeral public key.
         declare
            Pt_RFLX : RBT.Bytes (1 .. RBT.Index (Pt_Len));
         begin
            SKE.Get_Point (Ctx, Pt_RFLX);
            case Curve is
               when Group_X25519 =>
                  pragma Assert (Pt_Len = X25519_Point_Len);
                  for I in N32 range 0 .. 31 loop
                     HC.KE.Peer_PK (I) := Byte (Pt_RFLX (RBT.Index (I + 1)));
                  end loop;

               when Group_Secp256r1 =>
                  pragma Assert (Pt_Len = P256_Point_Len);
                  if Byte (Pt_RFLX (1)) /= 16#04# then
                     HC.Ext_Parse_Err := Illegal_Parameter;
                     SKE.Take_Buffer (Ctx, Buf);
                     SPARKTLS.RFLX_Borrow.Discard (Buf);
                     return;
                  end if;
                  for I in N32 range 0 .. 64 loop
                     HC.KE.P256_PK (I) := Byte (Pt_RFLX (RBT.Index (I + 1)));
                  end loop;

               when Group_Secp384r1 =>
                  pragma Assert (Pt_Len = P384_Point_Len);
                  if Byte (Pt_RFLX (1)) /= 16#04# then
                     HC.Ext_Parse_Err := Illegal_Parameter;
                     SKE.Take_Buffer (Ctx, Buf);
                     SPARKTLS.RFLX_Borrow.Discard (Buf);
                     return;
                  end if;
                  for I in N32 range 0 .. 96 loop
                     HC.KE.P384_PK (I) := Byte (Pt_RFLX (RBT.Index (I + 1)));
                  end loop;

               when others =>
                  SKE.Take_Buffer (Ctx, Buf);
                  SPARKTLS.RFLX_Borrow.Discard (Buf);
                  return;
            end case;
         end;

         if 4 + Pt_Len > Data'Length then
            SKE.Take_Buffer (Ctx, Buf);
            SPARKTLS.RFLX_Borrow.Discard (Buf);
            return;
         end if;
         pragma Assert (4 + Pt_Len <= Data'Length);

         --  RFC 5246 7.4.3: verify signature over
         --  client_random || server_random || params
         --  (params = curve_type(1) + named_curve(2) + point_len(1) + point).
         --  Not verifying allows MITM to substitute the ECDHE pubkey.
         declare
            Params_Len    : constant N32 := 4 + Pt_Len;
            Sig_Input_Len : constant N32 := 64 + Params_Len;
            Sig_Input     : Byte_Seq (0 .. Sig_Input_Len - 1) := (others => 0);
            Sig_Bytes     : Byte_Seq (0 .. Sig_Len - 1);
            Sig_RFLX      : RBT.Bytes (1 .. RBT.Index (Sig_Len));
            Sig_OK        : Boolean;
            Alg_Value     : constant RFLX.RFLX_Types.Base_Integer :=
              RFLX.Tls_Parameters.To_Base_Integer (SKE.Get_Algorithm (Ctx));
            Sig_Scheme    : Maybe_Sig_Scheme;
         begin
            if Params_Len > Data'Length
              or else Alg_Value > RFLX.RFLX_Types.Base_Integer (Unsigned_16'Last)
            then
               SKE.Take_Buffer (Ctx, Buf);
               SPARKTLS.RFLX_Borrow.Discard (Buf);
               return;
            end if;
            pragma Assert (Params_Len <= Data'Length);
            pragma Assert (Data'First = 0);
            pragma Assert (Params_Len - 1 <= Data'Last);
            pragma Assert (Alg_Value <= RFLX.RFLX_Types.Base_Integer (Unsigned_16'Last));
            Sig_Scheme := Scheme_From_Wire (Unsigned_16 (Alg_Value));

            --  RFC 5246 7.4.3: the pair MUST be one the client listed in
            --  signature_algorithms. The TLS 1.3 CertificateVerify path
            --  already checks Cfg.Verify_Sig_Algos; mirror it here
            --  so a disabled algorithm cannot authenticate the ECDHE params.
            --  A code point we do not represent (Scheme_None: unassigned or
            --  SHA-1) can never have been in our signature_algorithms:
            --  illegal_parameter (RFC 5246 7.4.3), not a signature failure.
            if Sig_Scheme = Scheme_None
              or else (HC.Cfg.Verify_Sig_Algo_Count > 0
                       and then not Sig_Scheme_In_List
                                      (Sig_Scheme, HC.Cfg.Verify_Sig_Algos, HC.Cfg.Verify_Sig_Algo_Count))
            then
               HC.Ext_Parse_Err := Illegal_Parameter;
               SKE.Take_Buffer (Ctx, Buf);
               SPARKTLS.RFLX_Borrow.Discard (Buf);
               return;
            end if;

            Sig_Input (0 .. 31) := Byte_Seq (HC.Client_Random);
            Sig_Input (32 .. 63) := Byte_Seq (HC.Server_Random);
            --  params is the first Params_Len bytes of the input
            --  (RFLX field order is curve_type then named_curve then
            --  point_length then point  matches RFC 8422 5.4 wire).
            Sig_Input (64 .. 64 + Params_Len - 1) := Data (0 .. Params_Len - 1);

            SKE.Get_Signature (Ctx, Sig_RFLX);
            for I in N32 range 0 .. Sig_Len - 1 loop
               Sig_Bytes (I) := Byte (Sig_RFLX (RBT.Index (I + 1)));
            end loop;

            if D.Peer_Leaf.Present then
               Sig_OK :=
                 Cert_Verify.Verify_Signature_TLS12
                   (Data       => Sig_Input,
                    Sig        => Sig_Bytes,
                    Cert       => D.Peer_Leaf.Cert,
                    Sig_Scheme => Sig_Scheme);
            else
               Sig_OK := False;
            end if;

            if not Sig_OK then
               SKE.Take_Buffer (Ctx, Buf);
               SPARKTLS.RFLX_Borrow.Discard (Buf);
               return;
            end if;
            HC.Negotiated_Sig_Algo := Sig_Scheme;
         end;
      end;

      SKE.Take_Buffer (Ctx, Buf);
      SPARKTLS.RFLX_Borrow.Discard (Buf);
      OK := True;
   end Parse_Server_Key_Exchange;

   ------------------------------------------------------------------
   --  Parse_Client_Key_Exchange (RFC 8422 5.7)
   --
   --  Extracts the client's ephemeral ECDHE public key.
   --  Data layout: point_len(1) || point(N)
   --  The curve is already set in HC.KE.Curve.
   ------------------------------------------------------------------

   procedure Parse_Client_Key_Exchange
     (HC : in out Engaged_Context; Data : in Byte_Seq; OK : out Boolean)
   is
      package CKE renames RFLX.TLS_Handshake.TLS_1_2_Client_Key_Exchange_ECDHE;
      Buf : RBT.Bytes_Ptr;
      Holder : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
      Ctx : CKE.Context;
   begin
      OK := False;

      --  Minimum: point_len(1) + point(1) = 2
      if Data'Length < 2 then
         return;
      end if;

      SPARKTLS.RFLX_Borrow.Borrow_Read (Data, Data'First, N32 (Data'Length), Holder, Buf);
      CKE.Initialize (Ctx, Buf, Written_Last => RBT.Bit_Length (Buf'Length * 8));
      CKE.Verify_Message (Ctx);
      if not CKE.Well_Formed_Message (Ctx) then
         CKE.Take_Buffer (Ctx, Buf);
         SPARKTLS.RFLX_Borrow.Discard (Buf);
         return;
      end if;

      declare
         Pt_Len  : constant N32 := N32 (CKE.Get_Point_Length (Ctx));
         Pt_RFLX : RBT.Bytes (1 .. RBT.Index (Pt_Len));
      begin
         --  RFC 5246 7.4.7: body ends exactly at 1 + Pt_Len bytes.
         --  Trailing bytes (BoGo TrailingMessageData-ClientKeyExchange)
         --  are a protocol error.
         if Data'Length /= 1 + Pt_Len then
            CKE.Take_Buffer (Ctx, Buf);
            SPARKTLS.RFLX_Borrow.Discard (Buf);
            return;
         end if;

         if Pt_Len /= Point_Len_For_Group (HC.KE.Curve) then
            HC.Ext_Parse_Err := Illegal_Parameter;
            CKE.Take_Buffer (Ctx, Buf);
            SPARKTLS.RFLX_Borrow.Discard (Buf);
            return;
         end if;

         CKE.Get_Point (Ctx, Pt_RFLX);
         case HC.KE.Curve is
            when Group_X25519 =>
               for I in N32 range 0 .. 31 loop
                  HC.KE.Peer_PK (I) := Byte (Pt_RFLX (RBT.Index (I + 1)));
               end loop;

            when Group_Secp256r1 =>
               if Byte (Pt_RFLX (1)) /= 16#04# then
                  HC.Ext_Parse_Err := Illegal_Parameter;
                  CKE.Take_Buffer (Ctx, Buf);
                  SPARKTLS.RFLX_Borrow.Discard (Buf);
                  return;
               end if;
               for I in N32 range 0 .. 64 loop
                  HC.KE.P256_PK (I) := Byte (Pt_RFLX (RBT.Index (I + 1)));
               end loop;

            when Group_Secp384r1 =>
               if Byte (Pt_RFLX (1)) /= 16#04# then
                  HC.Ext_Parse_Err := Illegal_Parameter;
                  CKE.Take_Buffer (Ctx, Buf);
                  SPARKTLS.RFLX_Borrow.Discard (Buf);
                  return;
               end if;
               for I in N32 range 0 .. 96 loop
                  HC.KE.P384_PK (I) := Byte (Pt_RFLX (RBT.Index (I + 1)));
               end loop;

            when others =>
               CKE.Take_Buffer (Ctx, Buf);
               SPARKTLS.RFLX_Borrow.Discard (Buf);
               return;
         end case;
      end;

      CKE.Take_Buffer (Ctx, Buf);
      SPARKTLS.RFLX_Borrow.Discard (Buf);
      OK := True;
   end Parse_Client_Key_Exchange;

   ------------------------------------------------------------------
   --  Build_Finished_12 (RFC 5246 7.4.9)
   ------------------------------------------------------------------

   procedure Build_Finished_12
     (Master          : in Bytes_48;
      Label           : in String;
      Transcript_Hash : in Byte_Seq;
      Use_SHA384      : in Boolean;
      Result          : out Byte_Seq;
      Len             : out N32)
   is
      VD : Key_Schedule_12.Verify_Data_12;
   begin
      Result := (others => 0);

      --  Compute verify_data via PRF
      Key_Schedule_12.Compute_Finished_12 (VD, Master, Label, Transcript_Hash, Use_SHA384);

      --  Build message: type(1) || length(3) || verify_data(12)
      Result (0) := HS_Msg_Wire (HT_Finished);  --  0x14
      Result (1) := 0;
      Result (2) := 0;
      Result (3) := 12;           --  verify_data_length
      Result (4 .. 15) := Byte_Seq (VD);

      Len := Finished_12_Total_Len;
   end Build_Finished_12;

   ------------------------------------------------------------------
   --  Build_Certificate_Verify_12 (RFC 5246 7.4.8)
   --
   --  TLS 1.2: signs Hash(handshake_messages) directly.
   --  No "TLS 1.3, server CertificateVerify\x00" context prefix.
   ------------------------------------------------------------------

   --  TLS 1.2 CertificateVerify RSA-PSS over a pre-computed transcript
   --  hash (RFC 5246 7.4.8 with RFC 8446 4.2.3 scheme codes). The hash
   --  width follows the scheme; the identity guard fails closed.
   procedure Sign_CV12_RSA_PSS
     (Id      : in Identity;
      Scheme  : in Maybe_Sig_Scheme;
      TH      : in Byte_Seq;
      Sig     : out Byte_Seq;
      Sig_Len : out N32;
      OK      : out Boolean)
   with
     Pre  =>
       Sig'First = 0
       and then Sig'Last >= Max_Sig - 1
       and then Sig'Last < N32'Last
       and then TH'First = 0
       and then (if Scheme = Sig_RSA_PSS_SHA512 then TH'Last >= 63
                 elsif Scheme = Sig_RSA_PSS_SHA384 then TH'Last >= 47
                 else TH'Last >= 31),
     Post => (if OK then Sig_Len <= Max_Sig)
   is
      Rand_OK : Boolean;
      Blind : Bytes_16;   --  SR-61 exponent blinding
   begin
      Sig := (others => 0);
      Sig_Len := 0;
      OK := False;
      if Id.RSA_Mod_Len not in 64 .. Max_Sig  --  Sig buffer bound (identities are <= RSA-4096 anyway)
        or else Id.RSA_Modulus'Last < N32 (Id.RSA_Mod_Len) - 1
        or else Id.RSA_Priv_Exp'Last < N32 (Id.RSA_Mod_Len) - 1
        or else Sig'Last < N32 (Id.RSA_Mod_Len) - 1
      then
         return;
      end if;
      Draw (Byte_Seq (Blind), Rand_OK);
      if not Rand_OK then
         return;
      end if;
      case Scheme is
         when Sig_RSA_PSS_SHA256 =>
            declare
               Salt : Bytes_32;
            begin
               Draw (Byte_Seq (Salt), Rand_OK);
               if Rand_OK then
               SPARKTLSCrypto.RSA.Sign_PSS
                 (M_Hash    => TH (TH'First .. TH'First + 31),
                  Hash_Len  => 32,
                  Hash_Alg  => SPARKTLSCrypto.RSA.PSS_SHA256,
                  Modulus   => Id.RSA_Modulus,
                  Mod_Len   => Id.RSA_Mod_Len,
                  Priv_Exp  => Id.RSA_Priv_Exp,
                  Pub_Exp   => Id.RSA_Pub_Exp,
                  CRT       => Id.RSA_CRT,
                  Blind     => Blind,
                  Salt      => Byte_Seq (Salt),
                  Signature => Sig,
                  Sig_Len   => Sig_Len,
                  OK        => OK);
               end if;
            end;

         when Sig_RSA_PSS_SHA384 =>
            --  A transcript hash of the wrong width fails closed (OK stays
            --  False) and still reaches the scrub below.
            if TH'Length = 48 then
               declare
                  Salt : Bytes_48;
               begin
                  Draw (Byte_Seq (Salt), Rand_OK);
                  if Rand_OK then
                  SPARKTLSCrypto.RSA.Sign_PSS
                    (M_Hash    => TH (TH'First .. TH'First + 47),
                     Hash_Len  => 48,
                     Hash_Alg  => SPARKTLSCrypto.RSA.PSS_SHA384,
                     Modulus   => Id.RSA_Modulus,
                     Mod_Len   => Id.RSA_Mod_Len,
                     Priv_Exp  => Id.RSA_Priv_Exp,
                     Pub_Exp   => Id.RSA_Pub_Exp,
                     CRT       => Id.RSA_CRT,
                     Blind     => Blind,
                     Salt      => Byte_Seq (Salt),
                     Signature => Sig,
                     Sig_Len   => Sig_Len,
                     OK        => OK);
                  end if;
               end;
            end if;

         when others =>
            --  0x0806
            if TH'Length = 64 then
               declare
                  Salt : Bytes_64;
               begin
                  Draw (Byte_Seq (Salt), Rand_OK);
                  if Rand_OK then
                  SPARKTLSCrypto.RSA.Sign_PSS
                    (M_Hash    => TH (TH'First .. TH'First + 63),
                     Hash_Len  => 64,
                     Hash_Alg  => SPARKTLSCrypto.RSA.PSS_SHA512,
                     Modulus   => Id.RSA_Modulus,
                     Mod_Len   => Id.RSA_Mod_Len,
                     Priv_Exp  => Id.RSA_Priv_Exp,
                     Pub_Exp   => Id.RSA_Pub_Exp,
                     CRT       => Id.RSA_CRT,
                     Blind     => Blind,
                     Salt      => Byte_Seq (Salt),
                     Signature => Sig,
                     Sig_Len   => Sig_Len,
                     OK        => OK);
                  end if;
               end;
            end if;
      end case;
      Sanitize (Byte_Seq (Blind));
   end Sign_CV12_RSA_PSS;

   --  TLS 1.2 CertificateVerify RSA PKCS#1 v1.5 over a pre-computed
   --  transcript hash. Width follows the scheme; guard fails closed.
   procedure Sign_CV12_RSA_PKCS1
     (Id      : in Identity;
      Scheme  : in Maybe_Sig_Scheme;
      TH      : in Byte_Seq;
      Sig     : out Byte_Seq;
      Sig_Len : out N32;
      OK      : out Boolean)
   with
     Pre  =>
       Sig'First = 0
       and then Sig'Last >= Max_Sig - 1
       and then Sig'Last < N32'Last
       and then TH'First = 0
       and then TH'Last < N32'Last - 64,
     Post => (if OK then Sig_Len <= Max_Sig)
   is
      Rand_OK : Boolean;
      H_Len : constant N32 :=
        (if Scheme = Sig_RSA_PKCS1_SHA256 then 32
         elsif Scheme = Sig_RSA_PKCS1_SHA384 then 48
         else 64);
      Blind : Bytes_16;   --  SR-61 exponent blinding
   begin
      Sig := (others => 0);
      Sig_Len := 0;
      OK := False;
      if Id.RSA_Mod_Len not in 64 .. Max_Sig  --  Sig buffer bound (identities are <= RSA-4096 anyway)
        or else Id.RSA_Modulus'Last < N32 (Id.RSA_Mod_Len) - 1
        or else Id.RSA_Priv_Exp'Last < N32 (Id.RSA_Mod_Len) - 1
        or else Sig'Last < N32 (Id.RSA_Mod_Len) - 1
        or else N32 (TH'Length) /= H_Len
      then
         return;
      end if;
      Draw (Byte_Seq (Blind), Rand_OK);
      if not Rand_OK then
         return;
      end if;
      SPARKTLSCrypto.RSA.Sign_PKCS1_v1_5
        (M_Hash    => TH (TH'First .. TH'First + H_Len - 1),
         Hash_Len  => H_Len,
         Modulus   => Id.RSA_Modulus,
         Mod_Len   => Id.RSA_Mod_Len,
         Priv_Exp  => Id.RSA_Priv_Exp,
         Pub_Exp   => Id.RSA_Pub_Exp,
         CRT       => Id.RSA_CRT,
         Blind     => Blind,
         Signature => Sig,
         Sig_Len   => Sig_Len,
         OK        => OK);
      Sanitize (Byte_Seq (Blind));
   end Sign_CV12_RSA_PKCS1;

   --  ecdsa_secp256r1_sha256 over a pre-computed hash, RFC 6979 nonce,
   --  DER-encoded (r,s).
   procedure Sign_Hash_ECDSA_P256
     (Id      : in Identity;
      H       : in Bytes_32;
      Sig     : out Byte_Seq;
      Sig_Len : out N32;
      OK      : out Boolean)
   with
     Pre  =>
       Sig'First = 0
       and then Sig'Last >= Max_Sig - 1
       and then Sig'Last < N32'Last,
     Post => (if OK then Sig_Len <= Max_Sig)
   is
      Rand_OK : Boolean;
      K_Bytes        : Bytes_32;
      K_OK           : Boolean;
      R_Half, S_Half : SPARKTLSCrypto.P256.ECDSA.ECDSA_Sig_Half;
      Blind          : Byte_Seq (0 .. 39);   --  SR-62 scalar/coordinate blinding
   begin
      Sig := (others => 0);
      Sig_Len := 0;
      OK := False;
      --  RFC 6979 deterministic nonce.
      SPARKTLSCrypto.RFC6979.Derive_K_P256
        (D => Bytes_32 (Id.ECDSA_P256_Key), H => H, K => K_Bytes, OK => K_OK);
      Draw (Blind, Rand_OK);
      if K_OK and Rand_OK then
         SPARKTLSCrypto.P256.ECDSA.Sign
           (Hash  => SPARKTLSCrypto.Hashing.SHA256.Digest (H),
            D     => SPARKTLSCrypto.P256.ECDSA.ECDSA_Sig_Half (Id.ECDSA_P256_Key),
            K     => SPARKTLSCrypto.P256.ECDSA.ECDSA_Sig_Half (K_Bytes),
            Blind => Blind,
            R_Out => R_Half,
            S_Out => S_Half,
            OK    => OK);
         if OK then
            Handshake.ECDSA_To_DER (Byte_Seq (R_Half), Byte_Seq (S_Half), 32, Sig, Sig_Len);
         end if;
      end if;
      Sanitize (Byte_Seq (K_Bytes));
      Sanitize (Blind);
      Sanitize (Byte_Seq (R_Half));
      Sanitize (Byte_Seq (S_Half));
   end Sign_Hash_ECDSA_P256;

   --  ecdsa_secp384r1_sha384 over a pre-computed hash, RFC 6979 nonce
   --  (HMAC-SHA-384 DRBG), DER-encoded (r,s).
   procedure Sign_Hash_ECDSA_P384
     (Id      : in Identity;
      H       : in Bytes_48;
      Sig     : out Byte_Seq;
      Sig_Len : out N32;
      OK      : out Boolean)
   with
     Pre  =>
       Sig'First = 0
       and then Sig'Last >= Max_Sig - 1
       and then Sig'Last < N32'Last,
     Post => (if OK then Sig_Len <= Max_Sig)
   is
      Rand_OK : Boolean;
      K_Bytes : Bytes_48;
      K_OK    : Boolean;
      R_Half  : Byte_Seq (0 .. 47);
      S_Half  : Byte_Seq (0 .. 47);
      Blind   : Byte_Seq (0 .. 55);   --  scalar/coordinate blinding
   begin
      Sig := (others => 0);
      Sig_Len := 0;
      OK := False;
      --  RFC 6979 deterministic nonce (HMAC-SHA-384 DRBG).
      SPARKTLSCrypto.RFC6979.Derive_K_P384
        (D => Bytes_48 (Id.ECDSA_P384_Key), H => H, K => K_Bytes, OK => K_OK);
      Draw (Blind, Rand_OK);
      if K_OK and Rand_OK then
         SPARKTLSCrypto.P384.ECDSA.Sign
           (Hash  => SPARKNaCl.Hashing.SHA384.Digest (H),
            D     => Byte_Seq (Id.ECDSA_P384_Key),
            K     => Byte_Seq (K_Bytes),
            Blind => Blind,
            R_Out => R_Half,
            S_Out => S_Half,
            OK    => OK);
         if OK then
            Handshake.ECDSA_To_DER (R_Half, S_Half, 48, Sig, Sig_Len);
         end if;
      end if;
      Sanitize (Byte_Seq (K_Bytes));
      Sanitize (Blind);
      Sanitize (R_Half);
      Sanitize (S_Half);
   end Sign_Hash_ECDSA_P384;

   procedure Build_Certificate_Verify_12
     (Transcript_Hash : in Byte_Seq;
      Id              : in Identity;
      Sig_Algo_Wire   : in Maybe_Sig_Scheme;
      Sign            : in Sign_Fn;
      Result          : out Byte_Seq;
      Len             : out N32)
   is
      Sig                 : Byte_Seq (0 .. Max_Sig - 1) := (others => 0);
      Sig_Len             : N32 := 0;
      Sig_OK              : Boolean;
      Hash_Algo, Sig_Algo : Byte;
   begin
      Result := (others => 0);
      Len := 0;

      --  TLS 1.2: sign the transcript hash directly (no context prefix
      --  for hashed schemes; Ed25519 receives the raw transcript).
      --  Wire (Hash_Algo, Sig_Algo) = high/low bytes of scheme.
      Hash_Algo := Byte (Shift_Right (Sig_Scheme_Wire (Sig_Algo_Wire), 8));
      Sig_Algo := Byte (Sig_Scheme_Wire (Sig_Algo_Wire) and 16#FF#);
      if Sign /= null then
         --  External signer. The message is the whole
         --  transcript, which the streamed transcript cannot replay, so the
         --  signer gets the digest only; Ed25519 is never negotiated for a
         --  TLS 1.2 client CertificateVerify for the same reason.
         declare
            Digest : Byte_Seq (0 .. 63) := (others => 0);
            D_Len  : constant N32 := Transcript_Hash'Length;
         begin
            if D_Len not in 32 | 48 | 64
              or else Sig_Algo_Wire = Sig_Ed25519
              or else Is_PQ_Sig_Scheme (Sig_Algo_Wire)
            then
               return;
            end if;
            Digest (0 .. D_Len - 1) := Transcript_Hash;
            Invoke_Signer
              (Sign, Id, Sig_Algo_Wire, False, Empty_Message, Digest, D_Len, Sig, Sig_Len, Sig_OK);
            if Sig_OK then
               declare
                  H256 : Bytes_32 := (others => 0);
                  H384 : Bytes_48 := (others => 0);
                  H512 : Bytes_64 := (others => 0);
               begin
                  case D_Len is
                     when 32     => H256 := Bytes_32 (Digest (0 .. 31));
                     when 48     => H384 := Bytes_48 (Digest (0 .. 47));
                     when others => H512 := Bytes_64 (Digest (0 .. 63));
                  end case;
                  if not SPARKTLS.Cert_Verify.Verify_Signature_TLS12_Hashed
                           (H256, H384, H512, Sig (0 .. Sig_Len - 1), Id.Cert, Sig_Algo_Wire)
                  then
                     Sig := (others => 0);
                     Sig_Len := 0;
                     Sig_OK := False;
                  end if;
               end;
            end if;
         end;
      elsif not Id.Has_Private_Key then
         Sig_OK := False;
      else
      case Sig_Algo_Wire is
         when Sig_RSA_PSS_SHA256 | Sig_RSA_PSS_SHA384 | Sig_RSA_PSS_SHA512 =>
            Sign_CV12_RSA_PSS
              (Id, Sig_Algo_Wire, Transcript_Hash, Sig, Sig_Len, Sig_OK);

         when Sig_RSA_PKCS1_SHA256 | Sig_RSA_PKCS1_SHA384 | Sig_RSA_PKCS1_SHA512 =>
            Sign_CV12_RSA_PKCS1 (Id, Sig_Algo_Wire, Transcript_Hash, Sig, Sig_Len, Sig_OK);

         when Sig_ECDSA_P384_SHA384 =>
            --  ecdsa_secp384r1_sha384 (mTLS w/ P-384 key)
            if Transcript_Hash'Length /= 48 then
               return;
            end if;
            Sign_Hash_ECDSA_P384
              (Id, Bytes_48 (Transcript_Hash (Transcript_Hash'First .. Transcript_Hash'First + 47)),
               Sig, Sig_Len, Sig_OK);

         when Sig_Ed25519 =>
            --  ed25519
            --  Ed25519 signs the raw transcript (the caller passed the
            --  raw transcript bytes rather than a pre-hash).
            declare
               SM_Len : constant N32 := 64 + Transcript_Hash'Length;
               SM     : Byte_Seq (0 .. SM_Len - 1);
               SK     : Bytes_64;
            begin
               SK := Id.Ed25519_Key;
               SPARKTLSCrypto.Ed25519.Sign (SM, Transcript_Hash, SK);
               Sanitize (Byte_Seq (SK));
               Sig (0 .. 63) := SM (0 .. 63);
               Sig_Len := 64;
               Sig_OK := True;
            end;

         when Sig_ECDSA_P256_SHA256 =>
            --  ecdsa_secp256r1_sha256
            Hash_Algo := 4;
            Sig_Algo := 3;
            Sign_Hash_ECDSA_P256
              (Id,
               Bytes_32 (Transcript_Hash (Transcript_Hash'First .. Transcript_Hash'First + 31)),
               Sig, Sig_Len, Sig_OK);

         when others =>
            return;
      end case;
      end if;

      if not Sig_OK or Sig_Len = 0 then
         return;
      end if;

      --  Wire format: type(1)=0x0F || length(3) ||
      --               hash_alg(1) || sig_alg(1) || sig_len(2) || sig(N)
      declare
         Body_Len : constant N32 := 2 + 2 + Sig_Len;
         Total    : constant N32 := 4 + Body_Len;
      begin
         if Total - 1 > Result'Last then
            return;
         end if;

         pragma Assert (Sig_Len <= Max_Sig);
         pragma Assert (Body_Len <= 4 + Max_Sig);
         pragma Assert (Total <= 8 + Max_Sig);

         Result (0) := 16#0F#;  --  CertificateVerify type
         Put24 (Result, 1, Body_Len);
         Result (4) := Hash_Algo;
         Result (5) := Sig_Algo;
         Put16 (Result, 6, Unsigned_16 (Sig_Len));
         Result (8 .. 8 + Sig_Len - 1) := Sig (0 .. Sig_Len - 1);
         Len := Total;
      end;
   end Build_Certificate_Verify_12;

   ------------------------------------------------------------------
   --  Stubs for remaining procedures
   ------------------------------------------------------------------

   ------------------------------------------------------------------
   --  Build_Server_Hello_12 (RFC 5246 7.4.1.2)
   --
   --  Uses direct serialization. The TLS 1.2 ServerHello layout is
   --  fixed-size apart from a small extension list, and handwritten
   --  encoding keeps this path heap-free and straightforward to prove.
   --
   --  TLS 1.2 ServerHello:
   --    server_version = 0x0303 (real version)
   --    random[32]
   --    session_id_length[1] + session_id[0..32]
   --    cipher_suite[2] (TLS 1.2 ECDHE+AEAD suite)
   --    compression_method[1] = 0x00
   --    extensions:
   --      renegotiation_info (0xFF01)  empty for initial handshake
   --
   --  No supported_versions extension (that's TLS 1.3).
   --  No key_share extension (ECDHE is in ServerKeyExchange).
   ------------------------------------------------------------------

   procedure Build_Server_Hello_12
     (Negotiated : in Supported_Suite;
      ALPN       : in out Hostname_Buf;
      HC         : in out Engaged_Context;
      Result     : out Byte_Seq;
      Len        : out N32)
   is
      subtype TLS12_SID_Len is N32 range 0 .. 32;
      subtype TLS12_ALPN_Data_Len is N32 range 0 .. 258;
      subtype TLS12_ALPN_Ext_Len is N32 range 0 .. 262;
      subtype TLS12_SH_Ext_Total is N32 range 0 .. 283;
      subtype TLS12_SH_Ext_Block_Len is N32 range 0 .. 285;
      subtype TLS12_SH_Body_Len is N32 range 38 .. 355;
      subtype TLS12_SH_Msg_Len is N32 range 42 .. 359;

      --  Renegotiation info (0xFF01): data = 1 byte (length=0).
      --  Always emit. RFC 5746 3.6 says only emit if the client
      --  offered (extension or SCSV); but most real clients always
      --  send the extension, and a few TLS-Anvil tests rely on us
      --  echoing it. Pragmatic: ALWAYS emit (no security risk
      --  the empty initial-handshake form binds the connection).
      RI_Data_Len : constant := 1;
      --  RFC 5746 3.6: server emits renegotiation_info only when
      --  the client signalled support  either by sending the
      --  extension itself or by including the TLS_EMPTY_RENEGOTIATION_
      --  INFO_SCSV (0x00FF) signaling cipher suite. BoGo
      --  Renegotiate-Server-NoExt verifies we DON'T echo it when
      --  neither signal is present.
      Emit_RI    : constant Boolean := HC.Saw_Reneg_Info;
      RI_Ext_Len : constant N32 := (if Emit_RI then 4 + RI_Data_Len else 0);

      --  Extended master secret (0x0017): no data (empty extension)
      EMS_Data_Len : constant := 0;

      --  Server name (0x0000): empty ack when configured and the
      --  client sent SNI.
      SNI_Ext_Len : constant N32 :=
        (if HC.Cfg.Ack_Server_Name and then HC.Peer_SNI.Len > 0 then 4 else 0);

      --  ALPN (0x0010): if client offered and server configured
      --  Data: list_len(2) + proto_len(1) + proto(N)
      Selected_ALPN : constant Hostname_Buf := SPARKTLS.Handshake.Server_Msgs.Select_ALPN (HC);
      ALPN_Match    : constant Boolean := Selected_ALPN.Len > 0;
      ALPN_Data_Len : constant TLS12_ALPN_Data_Len :=
        (if ALPN_Match then N32 (3 + Selected_ALPN.Len) else 0);
      ALPN_Ext_Len  : constant TLS12_ALPN_Ext_Len := (if ALPN_Match then 4 + ALPN_Data_Len else 0);

      --  EMS extension is only echoed in ServerHello when the
      --  client's ClientHello included it (RFC 7627 5.1).
      EMS_Ext_Len : constant N32 := (if HC.Use_EMS then 4 + EMS_Data_Len else 0);

      --  RFC 5077 3.3: empty session_ticket ext in SH signals to the
      --  client that a NewSessionTicket message will follow. Echoed
      --  iff (a) client offered the extension and (b) we have ticket-
      --  encryption keys configured. The actual NST message is built
      --  by Process_Client_Finished_12 in the full-handshake path.
      --  "We can issue tickets" is now simply "the caller wired up a key
      --  source". Whether a usable key actually exists is the callback's
      --  answer at issue time (Found => False just means no ticket), so we
      --  no longer inspect key slots here.
      Emit_ST_Ext : constant Boolean :=
        HC.T12.Ticket_Offered and then HC.T12.Ticket_Will_Issue;
      ST_Ext_Len  : constant N32 := (if Emit_ST_Ext then 4 else 0);

      --  RFC 6066 8 status_request (0x0005): empty echo when the client
      --  asked, this is a full handshake (an abbreviated one has no
      --  Certificate to follow) and the identity carries a staple that
      --  fits one handshake fragment. CertificateStatus then follows
      --  Certificate in the flight (Build_Certificate_Status_12).
      Emit_SR_Ext : constant Boolean :=
        HC.Client_Wants_Staple
        and then not HC.T12.Resuming
        and then HC.Cfg.Local.OCSP_Staple_Len > 0
        and then HC.Cfg.Local.OCSP_Staple_Len <= Max_HS_Fragment_12 - 8;
      SR_Ext_Len  : constant N32 := (if Emit_SR_Ext then 4 else 0);

      --  Extensions total
      Ext_Total     : constant TLS12_SH_Ext_Total :=
        RI_Ext_Len + EMS_Ext_Len + SNI_Ext_Len + ALPN_Ext_Len + ST_Ext_Len + SR_Ext_Len;
      Ext_Block_Len : constant TLS12_SH_Ext_Block_Len :=
        (if Ext_Total > 0 then 2 + Ext_Total else 0);

      --  ServerHello body size:
      --  version(2) + random(32) + sid_len(1) + sid(N) + suite(2)
      --  + comp(1) + optional ext_len(2) + extensions.
      SID_Out_Len : constant TLS12_SID_Len :=
        (if HC.T12.Resuming then HC.Legacy_Session_ID_Len else 32);
      SH_Body_Len : constant TLS12_SH_Body_Len := 38 + SID_Out_Len + Ext_Block_Len;
      SH_Msg_Len  : constant TLS12_SH_Msg_Len := 4 + SH_Body_Len;

      Pos : N32;

      --  Write a 2-byte big-endian value strictly past the ServerHello.random
      --  window (bytes 6..37) while preserving the RFC 8446 4.1.3 downgrade
      --  sentinel bytes Result (30..37) with zero quantifier overhead.
      procedure Put16_After_Random (Buf : in out Byte_Seq; Off : N32; Val : Unsigned_16)
      with
        Pre  =>
          Buf'First = 0
          and then Buf'Last >= 37
          and then Off >= 38
          and then Off <= Buf'Last - 1,
        Post =>
          Buf (30) = Buf'Old (30)
          and then Buf (31) = Buf'Old (31)
          and then Buf (32) = Buf'Old (32)
          and then Buf (33) = Buf'Old (33)
          and then Buf (34) = Buf'Old (34)
          and then Buf (35) = Buf'Old (35)
          and then Buf (36) = Buf'Old (36)
          and then Buf (37) = Buf'Old (37)
      is
      begin
         Buf (Off)     := Byte (Val / 256);
         Buf (Off + 1) := Byte (Val mod 256);
      end Put16_After_Random;
   begin
      Result := (others => 0);
      Len := 0;

      --  Generate server random + session ID (use temps to avoid SPARK aliasing)
      declare
         Tmp_SR  : Bytes_32;
         Tmp_SID : Bytes_32;
         Rand_OK : Boolean;
      begin
         Draw (Byte_Seq (Tmp_SR), Rand_OK);
         if not Rand_OK then
            HC.Ext_Parse_Err := Entropy_Failure;
            return;
         end if;
         if HC.Cfg.Versions /= TLS_1_2_Only then
            --  RFC 8446 4.1.3: a TLS 1.3-capable server negotiating
            --  TLS 1.2 MUST mark ServerHello.random with DOWNGRD\x01.
            Tmp_SR (24) := 16#44#;
            Tmp_SR (25) := 16#4F#;
            Tmp_SR (26) := 16#57#;
            Tmp_SR (27) := 16#4E#;
            Tmp_SR (28) := 16#47#;
            Tmp_SR (29) := 16#52#;
            Tmp_SR (30) := 16#44#;
            Tmp_SR (31) := 16#01#;
         end if;
         HC.Server_Random := Tmp_SR;
         --  RFC 5246 7.4.1.3 / RFC 5077 3.4: when resuming a session
         --  the server MUST echo the client's offered session_id in SH.
         --  HC.Legacy_Session_ID was populated from the client's CH; do
         --  NOT overwrite it on the resume path. For a fresh handshake
         --  generate a new SID as before.
         if not HC.T12.Resuming then
            Draw (Byte_Seq (Tmp_SID), Rand_OK);
            if not Rand_OK then
               HC.Ext_Parse_Err := Entropy_Failure;
               return;
            end if;
            HC.Legacy_Session_ID := Tmp_SID;
            HC.Legacy_Session_ID_Len := 32;
         end if;
      end;

      if SH_Msg_Len - 1 > Result'Last then
         return;
      end if;

      pragma Assert (SH_Msg_Len <= Max_Server_Hello_12);

      --  Handshake header: type(1) = 0x02 || length(3)
      Result (0) := 16#02#;  --  ServerHello
      Result (1) := Byte (SH_Body_Len / 65536);
      Result (2) := Byte ((SH_Body_Len / 256) mod 256);
      Result (3) := Byte (SH_Body_Len mod 256);

      Pos := 4;

      --  RFC 5246 7.4.1.3: version = 0x0303 (actual TLS 1.2).
      pragma Assert (ServerHello_Legacy_Version_RFC_8446_4_1_3 (TLS_1_2));
      Result (Pos) := 16#03#;
      Result (Pos + 1) := 16#03#;
      Pos := Pos + 2;

      pragma Assert (Random_Length_RFC_5246_7_4_1_2 (HC.Server_Random));
      Result (6 .. 37) := Byte_Seq (HC.Server_Random);
      pragma Assert
        (if HC.Cfg.Versions /= TLS_1_2_Only
         then Result (30) = 16#44#
              and then Result (31) = 16#4F#
              and then Result (32) = 16#57#
              and then Result (33) = 16#4E#
              and then Result (34) = 16#47#
              and then Result (35) = 16#52#
              and then Result (36) = 16#44#
              and then Result (37) = 16#01#);
      Pos := 38;

      pragma Assert (SID_Out_Len in 0 .. 32);
      Result (Pos) := Byte (SID_Out_Len);
      Pos := Pos + 1;
      if SID_Out_Len > 0 then
         Result (Pos .. Pos + SID_Out_Len - 1) :=
           Byte_Seq (HC.Legacy_Session_ID (0 .. SID_Out_Len - 1));
      end if;
      Pos := Pos + SID_Out_Len;

      Put16_After_Random (Result, Pos, Wire_Of (Negotiated));
      Pos := Pos + 2;

      --  RFC 5246 6.2.2 / 7.4.1.4: compression_method MUST be 0
      --  (null compression). CRIME-class attacks come from anything
      --  else; we never accept or emit non-zero here.
      pragma Assert (Compression_Method_None_RFC_5246_6_2_2 (0));
      Result (Pos) := 0;
      Pos := Pos + 1;

      if Ext_Total > 0 then
         Put16_After_Random (Result, Pos, Unsigned_16 (Ext_Total));
         Pos := Pos + 2;
      end if;

      --  renegotiation_info (0xFF01). RFC 5746 3.6: emit only when
      --  the client signalled support  via the extension itself or
      --  the TLS_EMPTY_RENEGOTIATION_INFO_SCSV (0x00FF) cipher
      --  suite. Both signals land in HC.Saw_Reneg_Info during CH
      --  parsing. BoGo Renegotiate-Server-NoExt verifies we DON'T
      --  echo it when the client offered neither.
      if Emit_RI then
         declare
            RI_Raw : constant Byte_Seq (0 .. 0) := (0 => 0);
         begin
            pragma Assert (RI_Empty_Initial_RFC_5746_3_5 (RI_Raw));
            Put16_After_Random (Result, Pos, 16#FF01#);
            Put16_After_Random (Result, Pos + 2, Unsigned_16 (RI_Data_Len));
            Result (Pos + 4) := RI_Raw (0);
            Pos := Pos + RI_Ext_Len;
         end;
      end if;

      --  extended_master_secret (0x0017, RFC 7627). RFC 7627 5.1:
      --  echo the extension only if the client offered it.
      if HC.Use_EMS then
         pragma Assert (EMS_Extension_Empty_Body_RFC_7627_5_1 (0));
         Put16_After_Random (Result, Pos, 16#0017#);
         Put16_After_Random (Result, Pos + 2, 0);
         Pos := Pos + EMS_Ext_Len;
      end if;

      --  RFC 6066 3 server_name acknowledgement: empty body. Same
      --  condition as SNI_Ext_Len above: without it the ack was stored
      --  (harmlessly, over the zeroed buffer) even when not counted.
      if HC.Cfg.Ack_Server_Name and then HC.Peer_SNI.Len > 0 then
         Put16_After_Random (Result, Pos, 16#0000#);
         Put16_After_Random (Result, Pos + 2, 0);
         Pos := Pos + SNI_Ext_Len;
      end if;

      --  RFC 5077 3.3 session_ticket (0x0023)  empty body.
      if Emit_ST_Ext then
         Put16_After_Random (Result, Pos, 16#0023#);
         Put16_After_Random (Result, Pos + 2, 0);
         Pos := Pos + ST_Ext_Len;
      end if;

      --  RFC 6066 8 status_request (0x0005) -- empty body; promises a
      --  CertificateStatus message after Certificate.
      if Emit_SR_Ext then
         Put16_After_Random (Result, Pos, 16#0005#);
         Put16_After_Random (Result, Pos + 2, 0);
         Pos := Pos + SR_Ext_Len;
         HC.T12.Server_Will_Staple := True;
      end if;

      --  ALPN (0x0010)  if client offered and server matches.
      if ALPN_Match then
         declare
            Proto_Len : constant Natural := Selected_ALPN.Len;
         begin
            Put16_After_Random (Result, Pos, 16#0010#);
            Put16_After_Random (Result, Pos + 2, Unsigned_16 (ALPN_Data_Len));
            Result (Pos + 4) := Byte ((Proto_Len + 1) / 256);
            Result (Pos + 5) := Byte ((Proto_Len + 1) mod 256);
            Result (Pos + 6) := Byte (Proto_Len);
            for I in 1 .. Proto_Len loop
               pragma Loop_Invariant (I in 1 .. Proto_Len);
               Result (Pos + N32 (6 + I)) := Byte (Character'Pos (Selected_ALPN.Data (I)));
            end loop;
            Pos := Pos + ALPN_Ext_Len;

            --  Store negotiated ALPN in session.
            ALPN := Selected_ALPN;
         end;
      end if;

      pragma Assert (Pos = SH_Msg_Len);
      Len := SH_Msg_Len;
   end Build_Server_Hello_12;

   ------------------------------------------------------------------
   --  Build_Certificate_Chain_12 (RFC 5246 7.4.2)
   --
   --  TLS 1.2 Certificate:
   --    type(1)=0x0B || msg_length(3) ||
   --    cert_list_length(3) ||
   --    { cert_length(3) || cert_data[N] }*
   --
   --  No certificate_request_context (TLS 1.3 only).
   --  No per-certificate extensions (TLS 1.3 only).
   ------------------------------------------------------------------

   procedure Build_Certificate_Chain_12 (Id : in Identity; Result : out Byte_Seq; Len : out N32) is
      Pos        : N32;
      List_Start : N32;
      List_Len   : N32;
   begin
      Result := (others => 0);
      Len := 0;

      if Id.NaCl_Cert_Len = 0 or else Id.NaCl_Cert_Len > Max_Cert_DER_Len then
         return;
      end if;

      --  Compute the full certificate_list length first. TLS 1.2
      --  Certificate entries are 3-byte DER length plus DER bytes.
      List_Len := 3 + Id.NaCl_Cert_Len;
      for I in 0 .. Id.Int_Count - 1 loop
         pragma
           Loop_Invariant (List_Len <= 3 + Id.NaCl_Cert_Len + N32 (I) * (3 + N32 (Max_Cert_DER)));
         if Id.Ints (I).Present then
            List_Len := List_Len + 3 + N32 (Id.Ints (I).DER_Len);
         end if;
      end loop;

      --  Handshake header (4) + certificate_list_length (3) + list.
      if List_Len > 2 ** 24 - 4 or else List_Len > N32 (Result'Length) - 7 then
         return;
      end if;
      pragma Assert (List_Len + 3 < 2 ** 24);

      --  Handshake header placeholder (fill length later)
      Result (0) := 16#0B#;  --  Certificate
      Pos := 4;

      --  Certificate list length placeholder (fill later)
      List_Start := Pos;
      Pos := Pos + 3;

      --  Leaf certificate (use NaCl_Cert which is SPARKNaCl.Byte_Seq)
      --  Need space for: cert_len(3) + cert_data(NaCl_Cert_Len)
      if Pos <= Result'Last and then 3 + Id.NaCl_Cert_Len <= Result'Last - Pos + 1 then
         Put24 (Result, Pos, Id.NaCl_Cert_Len);
         Pos := Pos + 3;
         Result (Pos .. Pos + Id.NaCl_Cert_Len - 1) := Id.NaCl_Cert_DER (0 .. Id.NaCl_Cert_Len - 1);
         Pos := Pos + Id.NaCl_Cert_Len;
      else
         return;
      end if;

      --  Intermediate certificates
      for I in 0 .. Id.Int_Count - 1 loop
         pragma Loop_Invariant (Pos >= 7);
         pragma Loop_Invariant (Pos <= Result'Last + 1);
         if Id.Ints (I).Present and then Id.Ints (I).DER_Len > 0 then
            declare
               Int_Len : constant N32 := N32 (Id.Ints (I).DER_Len);
            begin
               if Pos <= Result'Last and then 3 + Int_Len <= Result'Last - Pos + 1 then
                  Put24 (Result, Pos, Int_Len);
                  Pos := Pos + 3;
                  for J in N32 range 0 .. Int_Len - 1 loop
                     pragma Loop_Invariant (Pos + J <= Result'Last);
                     declare
                        K : constant X509.N32 := X509.N32 (Natural (J));
                     begin
                        pragma Assert (K <= Id.Ints (I).DER'Last);
                        Result (Pos + J) := Byte (Id.Ints (I).DER (K));
                     end;
                  end loop;
                  Pos := Pos + Int_Len;
               else
                  Len := 0;
                  return;
               end if;
            end;
         end if;
      end loop;

      --  Fill certificate list length
      Put24 (Result, List_Start, List_Len);

      --  Fill handshake message length
      Put24 (Result, 1, List_Len + 3);

      Len := List_Len + 7;
   end Build_Certificate_Chain_12;

   ------------------------------------------------------------------
   --  RFC 5077 3.3 TLS 1.2 NewSessionTicket build/parse via RFLX
   ------------------------------------------------------------------

   procedure Build_New_Session_Ticket_12
     (Lifetime_Hint : in Interfaces.Unsigned_32;
      Ticket        : in Byte_Seq;
      Result        : out Byte_Seq;
      Len           : out N32)
   is
      package NST renames RFLX.TLS_Handshake.TLS_1_2_New_Session_Ticket;
      Ticket_Len : constant N32 := Ticket'Last + 1;
      Body_Len   : constant N32 := 4 + 2 + Ticket_Len;
      Total_Len  : constant N32 := 4 + Body_Len;
      --  Inline scratch (no heap), sized by the ticket bound in the Pre.
      Scratch    : aliased RBT.Bytes (1 .. RBT.Index (6 + Max_TLS12_Ticket_Len)) := (others => 0);
      Holder     : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
      Buf        : RBT.Bytes_Ptr;
      Ctx        : NST.Context;
   begin
      Result := (others => 0);
      Len := 0;

      if Total_Len - 1 > Result'Last then
         return;
      end if;

      --  Build the body via RFLX.
      SPARKTLS.RFLX_Borrow.Borrow (Scratch, Scratch'First, Scratch'Last, Holder, Buf);
      NST.Initialize (Ctx, Buf);
      NST.Set_Ticket_Lifetime_Hint (Ctx, RFLX.TLS_Handshake.Ticket_Lifetime (Lifetime_Hint));
      NST.Set_Ticket_Length (Ctx, RFLX.TLS_Handshake.TLS_1_2_NST_Ticket_Length (Ticket_Len));
      if Ticket_Len > 0 then
         NST.Set_Ticket (Ctx, To_RFLX (Ticket));
      else
         NST.Set_Ticket_Empty (Ctx);
      end if;
      NST.Take_Buffer (Ctx, Buf);

      --  Prepend HS header (type=0x04, 3-byte body length).
      Result (0) := 16#04#;
      Result (1) := Byte (Body_Len / 65536);
      Result (2) := Byte ((Body_Len / 256) mod 256);
      Result (3) := Byte (Body_Len mod 256);
      Result (4 .. 4 + Body_Len - 1) := To_NaCl (Buf.all (1 .. RBT.Index (Body_Len)));

      SPARKTLS.RFLX_Borrow.Discard (Buf);
      Len := Total_Len;
   end Build_New_Session_Ticket_12;

   procedure Parse_New_Session_Ticket_12
     (NST_Body      : in Byte_Seq;
      Lifetime_Hint : out Interfaces.Unsigned_32;
      Ticket_Len    : out N32;
      OK            : out Boolean)
   is
      package NST renames RFLX.TLS_Handshake.TLS_1_2_New_Session_Ticket;
      Buf : RBT.Bytes_Ptr;
      Holder : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
      Ctx : NST.Context;
   begin
      Lifetime_Hint := 0;
      Ticket_Len := 0;
      OK := False;

      --  Smallest body = lifetime(4) + ticket_len(2) = 6 bytes.
      if N32 (NST_Body'Length) < 6 then
         return;
      end if;

      SPARKTLS.RFLX_Borrow.Borrow_Read (NST_Body, NST_Body'First, NST_Body'Length, Holder, Buf);
      NST.Initialize (Ctx, Buf, Written_Last => RBT.Bit_Length (NST_Body'Length * 8));
      NST.Verify_Message (Ctx);
      if not NST.Well_Formed_Message (Ctx) then
         NST.Take_Buffer (Ctx, Buf);
         SPARKTLS.RFLX_Borrow.Discard (Buf);
         return;
      end if;

      Lifetime_Hint := Interfaces.Unsigned_32 (NST.Get_Ticket_Lifetime_Hint (Ctx));
      Ticket_Len := N32 (NST.Get_Ticket_Length (Ctx));

      NST.Take_Buffer (Ctx, Buf);
      SPARKTLS.RFLX_Borrow.Discard (Buf);

      --  Final structural sanity: declared sizes match wire length.
      if Ticket_Len + 6 /= N32 (NST_Body'Length) then
         Ticket_Len := 0;
         return;
      end if;

      OK := True;
   end Parse_New_Session_Ticket_12;

   ------------------------------------------------------------------
   --  Build_Certificate_Status_12 (RFC 6066 8)
   ------------------------------------------------------------------
   procedure Build_Certificate_Status_12
     (Id : in Identity; Result : out Byte_Seq; Len : out N32)
   is
      SL : constant N32 := Id.OCSP_Staple_Len;
   begin
      Result := (others => 0);
      Len := 0;
      if SL = 0 then
         return;
      end if;
      Result (0) := HS_Msg_Wire (HT_Certificate_Status);
      Result (1) := Byte ((4 + SL) / 65536);
      Result (2) := Byte (((4 + SL) / 256) mod 256);
      Result (3) := Byte ((4 + SL) mod 256);
      Result (4) := 1;  --  status_type ocsp
      Result (5) := Byte (SL / 65536);
      Result (6) := Byte ((SL / 256) mod 256);
      Result (7) := Byte (SL mod 256);
      Result (8 .. 7 + SL) := Id.OCSP_Staple (0 .. SL - 1);
      Len := 8 + SL;
   end Build_Certificate_Status_12;

end SPARKTLS.Handshake.TLS12;
