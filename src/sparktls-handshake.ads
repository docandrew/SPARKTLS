with SPARKNaCl;
use SPARKNaCl;

--  TLS 1.3 Handshake -- Shared Utilities
--
--  Constants, header parsing, and ECDSA DER encoding.
--  Protocol-specific messages are in child packages:
--    SPARKTLS.Handshake.Client_Msgs  -- Build_Client_Hello, Parse_Server_Hello
--    SPARKTLS.Handshake.Server_Msgs  -- Parse_Client_Hello, shared ALPN selection
--    SPARKTLS.Handshake.Certs        -- Shared X.509 helpers and TLS 1.2 parser
--    SPARKTLS.Handshake.TLS12        -- TLS 1.2 handshake messages
--    SPARKTLS.Handshake.TLS13        -- TLS 1.3 handshake messages

package SPARKTLS.Handshake
  with SPARK_Mode => On
is
   --  Handshake message type codes (RFC 8446 Section 4)
   --  HandshakeType names are the Maybe_HS_Msg enum literals in SPARKTLS;
   --  wire bytes come from HS_Msg_Wire.

   --  Extension type codes
   Ext_Server_Name          : constant := 16#00_00#;
   Ext_Supported_Groups     : constant := 16#00_0A#;
   Ext_Signature_Algorithms : constant := 16#00_0D#;
   Ext_Key_Share            : constant := 16#00_33#;
   Ext_PSK_Key_Exchange     : constant := 16#00_2D#;
   Ext_Supported_Versions   : constant := 16#00_2B#;

   --  RFC 8446 Section 4: Parse handshake message header.
   --  Every handshake message starts with type(1) + length(3).
   --  Returns the type and body length.
   procedure Parse_Handshake_Header
     (Data     : in Byte_Seq;
      Msg_Type : out HS_Msg_Type;
      Msg_Len  : out N32;
      OK       : out Boolean)
      --  Body uses Data'Length and To_RFLX, both First-agnostic.
   with
     Pre => Data'Length > 0 and Data'Last < N32 (Natural'Last),
     Post =>
       (if OK
        then
          Msg_Type /= HT_Unknown
          and Msg_Len <= Max_HS_Msg
          and Msg_Len <= N32 (Data'Length) - 4);

   --  Encode ECDSA (r, s) values as DER SEQUENCE of two INTEGERs.
   --  Used by both TLS 1.3 CertificateVerify and TLS 1.2 ServerKeyExchange.
   Max_ECDSA_DER_Len : constant := 140;

   procedure ECDSA_To_DER
     (R_Raw, S_Raw : in Byte_Seq; Half_Len : in N32; DER_Out : out Byte_Seq; DER_Len : out N32)
   with
     Global => null,
     Pre    =>
       R_Raw'First = 0
       and then R_Raw'Last >= Half_Len - 1
       and then S_Raw'First = 0
       and then S_Raw'Last >= Half_Len - 1
       and then Half_Len in 32 | 48
       and then DER_Out'First = 0
       and then DER_Out'Last >= Max_ECDSA_DER_Len - 1,
     Post   =>
       DER_Len <= Max_ECDSA_DER_Len
       and then (if DER_Len > 0 then
                   DER_Len in 8 .. (if Half_Len = 32 then 72 else 104)
                   and then DER_Out (0) = 16#30#
                   and then N32 (DER_Out (1)) = DER_Len - 2
                   and then (for some I in 0 .. Half_Len - 1 => R_Raw (I) /= 0)
                   and then (for some I in 0 .. Half_Len - 1 => S_Raw (I) /= 0)
                 else
                   (for all I in DER_Out'Range => DER_Out (I) = 0));

   ----------------------------------------------------------------------------
   --  External signing (Config.Sign), shared by the TLS 1.3 and 1.2
   --  builders. See the Sign_Fn documentation in SPARKTLS.
   ----------------------------------------------------------------------------

   Empty_Message : constant Byte_Seq (1 .. 0) := (others => 0);

   --  Schemes a TLS 1.3 CertificateVerify may carry; TLS 1.2 also allows
   --  PKCS#1 v1.5, and strictly forbids ML-DSA (draft-ietf-tls-mldsa 3).
   function Valid_TLS13_Scheme (S : Maybe_Sig_Scheme) return Boolean
   is (S in Sig_ECDSA_P256_SHA256 | Sig_ECDSA_P384_SHA384
           | Sig_RSA_PSS_SHA256 | Sig_RSA_PSS_SHA384 | Sig_RSA_PSS_SHA512
           | Sig_Ed25519
           | Sig_MLDSA_44 | Sig_MLDSA_65 | Sig_MLDSA_87);
   function Valid_TLS12_Scheme (S : Maybe_Sig_Scheme) return Boolean
   is ((Valid_TLS13_Scheme (S) and then not Is_PQ_Sig_Scheme (S))
       or else S in Sig_RSA_PKCS1_SHA256 | Sig_RSA_PKCS1_SHA384 | Sig_RSA_PKCS1_SHA512);

   --  Expected pre-hash digest length for Scheme (0 for pure-message schemes
   --  Ed25519 / ML-DSA and for Scheme_None).
   function Expected_Digest_Len (S : Maybe_Sig_Scheme) return N32
   is (case S is
         when Sig_RSA_PKCS1_SHA256 | Sig_RSA_PSS_SHA256 | Sig_ECDSA_P256_SHA256 => 32,
         when Sig_RSA_PKCS1_SHA384 | Sig_RSA_PSS_SHA384 | Sig_ECDSA_P384_SHA384 => 48,
         when Sig_RSA_PKCS1_SHA512 | Sig_RSA_PSS_SHA512                         => 64,
         when others                                                            => 0);

   --  Exact wire signature length shape by scheme.
   function Sig_Shape_Valid
     (Scheme : Maybe_Sig_Scheme; Id : Identity; Sig_Len : N32) return Boolean
   is (case Scheme is
         when Sig_Ed25519                                                        => Sig_Len = 64,
         when Sig_MLDSA_44                                                       => Sig_Len = 2420,
         when Sig_MLDSA_65                                                       => Sig_Len = 3309,
         when Sig_MLDSA_87                                                       => Sig_Len = 4627,
         when Sig_ECDSA_P256_SHA256                                              => Sig_Len in 8 .. 72,
         when Sig_ECDSA_P384_SHA384                                              => Sig_Len in 8 .. 104,
         when Sig_RSA_PKCS1_SHA256 | Sig_RSA_PKCS1_SHA384 | Sig_RSA_PKCS1_SHA512
            | Sig_RSA_PSS_SHA256 | Sig_RSA_PSS_SHA384 | Sig_RSA_PSS_SHA512      =>
           Id.RSA_Mod_Len in 64 .. 512 and then Sig_Len = Id.RSA_Mod_Len,
         when Scheme_None                                                        => False);

   --  Hash (Message) under the hash the scheme names. Digest_Len is 0 for
   --  Ed25519 / ML-DSA (pure-message schemes) and for Scheme_None.
   procedure Scheme_Digest
     (Scheme     : in     Maybe_Sig_Scheme;
      Message    : in     Byte_Seq;
      Digest     :    out Byte_Seq;
      Digest_Len :    out N32)
   with
     Global => null,
     Pre    => Message'First = 0
               and then Message'Length in 1 .. 4096
               and then Digest'First = 0
               and then Digest'Last = 63,
     Post   => Digest_Len = Expected_Digest_Len (Scheme);

   --  Pick a TLS sig-algo wire code...
   function Sig_Algo_Compatible_With_Cert
     (Scheme : Maybe_Sig_Scheme; Cert : Signing_Algorithm; Allow_PKCS1_v1_5 : Boolean := False)
      return Boolean
   is (Scheme = Scheme_None
       or else (case Cert is
                  when Sign_Ed25519 => Scheme = Sig_Ed25519,
                  when Sign_ECDSA_P256 => Scheme = Sig_ECDSA_P256_SHA256,
                  when Sign_ECDSA_P384 => Scheme = Sig_ECDSA_P384_SHA384,
                  when Sign_RSA_PSS =>
                    Scheme in Sig_RSA_PSS_SHA256 | Sig_RSA_PSS_SHA384 | Sig_RSA_PSS_SHA512
                    or else (Allow_PKCS1_v1_5
                             and then Scheme in
                                        Sig_RSA_PKCS1_SHA256
                                        | Sig_RSA_PKCS1_SHA384
                                        | Sig_RSA_PKCS1_SHA512),
                  when Sign_MLDSA_44 => Scheme = Sig_MLDSA_44,
                  when Sign_MLDSA_65 => Scheme = Sig_MLDSA_65,
                  when Sign_MLDSA_87 => Scheme = Sig_MLDSA_87,
                  when Sign_None => False));

   --  Ask the application's signer for a signature and check the shape of
   --  what comes back. Validates Id.Has_Identity, scheme/version compatibility,
   --  certificate key compatibility, digest length, and message presence BEFORE
   --  invoking the callback so an unusable request never reaches an HSM.
   procedure Invoke_Signer
     (Sign       : in     Sign_Fn;
      Id         : in     Identity;
      Scheme     : in     Maybe_Sig_Scheme;
      For_TLS13  : in     Boolean;
      Message    : in     Byte_Seq;
      Digest     : in     Byte_Seq;
      Digest_Len : in     N32;
      Sig        :    out Byte_Seq;
      Sig_Len    :    out N32;
      Sig_OK     :    out Boolean)
   with
     Pre  => Sign /= null
             and then Digest'First = 0
             and then Digest'Last = 63
             and then Digest_Len in 0 | 32 | 48 | 64
             and then Sig'First = 0
             and then Sig'Length in 512 .. 5120
             and then (if Is_PQ_Sig_Scheme (Scheme) then Sig'Length >= Max_CV_Sig_Bytes),
     Post => (if Sig_OK then
                Id.Has_Identity
                and then Sig_Len in 1 .. Sig'Length
                and then (if For_TLS13 then Valid_TLS13_Scheme (Scheme)
                          else Valid_TLS12_Scheme (Scheme))
                and then Sig_Algo_Compatible_With_Cert
                           (Scheme, Id.Sign_Algo, Allow_PKCS1_v1_5 => not For_TLS13)
                and then Digest_Len = Expected_Digest_Len (Scheme)
                and then Sig_Shape_Valid (Scheme, Id, Sig_Len)
              else
                Sig_Len = 0 and then (for all I in Sig'Range => Sig (I) = 0));

   function Pick_Sig_Algo
     (Sig_Algs : Byte_Seq; Cert : Signing_Algorithm; Allow_PKCS1_v1_5 : Boolean := False)
      return Maybe_Sig_Scheme
   with
     Pre => Sig_Algs'Last < N32'Last,
     Post => Sig_Algo_Compatible_With_Cert (Pick_Sig_Algo'Result, Cert, Allow_PKCS1_v1_5);

   function Pick_Sig_Algo_With_Prefs
     (Sig_Algs         : Byte_Seq;
      Cert             : Signing_Algorithm;
      Prefs            : Sig_Algo_List;
      Count            : Natural;
      Allow_PKCS1_v1_5 : Boolean := False) return Maybe_Sig_Scheme
   with
     Pre => Sig_Algs'Last < N32'Last and then Count <= Max_Sig_Algos,
     Post =>
       Sig_Algo_Compatible_With_Cert (Pick_Sig_Algo_With_Prefs'Result, Cert, Allow_PKCS1_v1_5);

   ----------------------------------------------------------------------------
   --  SP 800-56A Rev. 3 5.6.1.2.2 ephemeral EC private scalar generation
   --  (rejection sampling in [1, n - 1] with constant-time range check).
   ----------------------------------------------------------------------------
   procedure Draw_P256_Scalar (SK : out Bytes_32; OK : out Boolean);
   procedure Draw_P384_Scalar (SK : out Bytes_48; OK : out Boolean);

end SPARKTLS.Handshake;
