with SPARKNaCl; use SPARKNaCl;
with X509;
with SPARKTLSCrypto.P384.Field;
with SPARKTLSCrypto.P384.ECDSA;

--  Certificate Signature & Chain Verification
--
--  Verifies certificate signatures and validates certificate chains.
--  Uses SPARKTLS crypto (RSA-PSS, ECDSA P-256/P-384, Ed25519).

package SPARKTLS.Cert_Verify
  with SPARK_Mode => On
is
   use type X509.Algorithm_ID;
   use type X509.N32;

   function Is_PQ_X509_Algo (A : X509.Algorithm_ID) return Boolean
   is (A in X509.Algo_ML_DSA_44 | X509.Algo_ML_DSA_65 | X509.Algo_ML_DSA_87);

   function EKU_Purpose_Of (P : Validation_Purpose) return X509.EKU_Purpose
   is (case P is
         when Purpose_Server => X509.EKU_Server_Auth,
         when Purpose_Client => X509.EKU_Client_Auth,
         when Purpose_Any    => X509.EKU_Any_Purpose);

   --  Config.Min_RSA_Bits floor in every mode; CA/Browser Forum 6.1.5's
   --  multiple-of-8 bit-length rule additionally in Mode_WebPKI.
   function RSA_Key_Acceptable
     (Cert : X509.Certificate; Mode : Validation_Mode; Min_RSA_Bits : Natural)
      return Boolean;
   --  Verify a certificate's signature against its issuer's public key.
   function Verify_Cert_Signature
     (Cert_DER : Byte_Seq; Cert : X509.Certificate; Issuer : X509.Certificate)
      return Boolean
   with Pre  => Cert_DER'First = 0 and Cert_DER'Last < N32'Last - 256,
        Post => (if Verify_Cert_Signature'Result then
                   X509.TBS (Cert).Present
                   and then X509.Sig_Algorithm (Cert) not in
                              X509.Algo_Unknown | X509.Algo_RSA_PKCS1_SHA1);

   --  Verify Sig over Data with Signer's public key. This is the
   --  primitive behind Verify_Cert_Signature, exposed for the objects
   --  whose to-be-signed bytes are not a certificate: CRL TBSCertList and
   --  OCSP tbsResponseData (SPARKTLS.Revocation). Data may be any slice
   --  (its bounds are not assumed to start at 0); Sig is the raw
   --  signature value (X509.Sig_Data convention).
   function Verify_Raw_Signature
     (Data     : Byte_Seq;
      Sig_Algo : X509.Algorithm_ID;
      Sig      : X509.Byte_Seq;
      Signer   : X509.Certificate) return Boolean
   with Pre => Data'Last < N32'Last - 256
               and Sig'First = 0
               and Sig'Length > 0
               and Sig'Length <= X509.Max_Sig_Bytes;

   --  Verify Sig over X509.Byte_Seq Data without forcing callers (e.g., CRL
   --  verification over multi-MB TBSCertList) to allocate a full stack copy.
   --  Hashes RSA/ECDSA inputs incrementally in fixed-size stack chunks and
   --  bounds direct stack-copy algorithms (ML-DSA, Ed25519) safely below
   --  typical thread stack limits.
   function Verify_Raw_Signature_X509
     (Data     : X509.Byte_Seq;
      Sig_Algo : X509.Algorithm_ID;
      Sig      : X509.Byte_Seq;
      Signer   : X509.Certificate) return Boolean
   with Pre => Data'Length > 0
               and Data'Last < X509.N32 (N32'Last - 256)
               and Sig'First = 0
               and Sig'Length > 0
               and Sig'Length <= X509.Max_Sig_Bytes;

   --  Validation result
   type Validation_Result is
     (Valid,
      Err_Parse_Failed,
      Err_Structural,
      Err_Cert_Too_Large,
      Err_Expired,
      Err_Unknown_Critical,
      Err_Unknown_Algorithm,
      Err_Signature_Invalid,
      Err_Not_CA,
      Err_Missing_AKI,
      Err_Forbidden_EKU,
      Err_Wrong_EKU,
      Err_Missing_SAN,
      Err_Weak_Key,
      Err_Issuer_Mismatch,
      Err_Name_Constraint,
      Err_Path_Length_Exceeded,
      Err_Hostname_Mismatch,
      Err_No_Trust_Anchor);

   --  Validate a trust anchor (root CA).
   --  Checks: structural validity, CA flag, known algorithms, date validity.
   --  Does NOT verify the root's self-signature (trust anchors are trusted
   --  by definition, and self-signature verification is not required by
   --  RFC 5280 6.1).
   function Validate_Root
     (Root         : X509.Certificate;
      Root_DER     : X509.Byte_Seq;
      Now          : X509.Date_Time;
      Mode         : Validation_Mode := Mode_WebPKI;
      Min_RSA_Bits : Natural := 2048;
      PQ_Policy    : Post_Quantum_Policy := PQ_Preferred) return Validation_Result
   with
     Pre  =>
       Root_DER'First = 0
       and Root_DER'Last < X509.N32'Last
       and X509.Spans_Valid (Root, Root_DER'Last),
     Post =>
       (if Validate_Root'Result = Valid
        then
          --  RFC 5280 6.1.1(d): trust anchor must parse
          X509.Is_Valid (Root)
          --  RFC 5280 4.2: no unrecognized critical extensions
          and not X509.Has_Unknown_Critical_Extension (Root)
          --  RFC 5280 4.1.2.5: must be within validity period
          and X509.Is_Date_Valid (Root, Now)
          --  RFC 5280 4.2.1.9: trust anchor must be CA
          and X509.Is_CA (Root)
          --  RFC 5280 4.2.1.9: BC must be critical on CA certs
          and X509.Is_Basic_Constraints_Critical (Root)
          --  Full structural validity excluding only Bad_Serial
          --  (legacy-root tolerance: Bad_Serial-only certs like Starfield G2
          --  violate RFC 5280 4.1.2.2 but ship in every major trust store;
          --  every other structural check is enforced).
          and X509.Is_Structurally_Valid_Ignore_Serial (Root, Now)
          --  RFC 5280 4.2.1.2: CA certs MUST have SKI
          and not X509.CA_Missing_Subject_Key_ID (Root)
          --  RFC 5280 4.2.1.1: non-self-issued certs MUST have AKI
          and (X509.Is_Self_Issued (Root, Root_DER)
               or else X509.Authority_Key_ID (Root).Present)
          --  CABF 7.1.2.1: WebPKI root EKU & AKI rules
          and (if Mode = Mode_WebPKI
               then
                 not X509.Has_EKU (Root)
                 and not X509.AKID_Serial (Root).Present
                 and not X509.Has_AKID_Issuer (Root)
                 and not X509.Has_AKID_Missing_Key_ID (Root)
                 and X509.AKI_Matches_SKI (Root, Root_DER))
          --  RSA minimum key strength
          and RSA_Key_Acceptable (Root, Mode, Min_RSA_Bits)
          --  PQ_Pure_Only: trust anchor must be pure ML-DSA
          and (if PQ_Policy = PQ_Pure_Only
               then
                 Is_PQ_X509_Algo (X509.PK_Algorithm (Root))
                 and Is_PQ_X509_Algo (X509.Sig_Algorithm (Root))));

   ----------------------------------------------------------------------------
   --  Chain validation building blocks
   --
   --  The caller walks the chain and calls these for each level:
   --    1. Validate_Root        trust anchor
   --    2. Validate_Link        each issuer->subject pair
   --    3. Validate_Leaf_Policy  leaf-specific policy checks
   --
   --  All SPARK_Mode On.  DER buffers use X509.Byte_Seq so that
   --  X509 functions (Issuer_Matches, Satisfies_Name_Constraints,
   --  Matches_Hostname) can be called directly.
   ----------------------------------------------------------------------------

   --  Verify a certificate's signature using X509.Byte_Seq DER.
   --  Copies TBS bytes to SPARKNaCl.Byte_Seq internally for crypto.
   function Verify_Cert_Signature
     (Cert_DER : X509.Byte_Seq;
      Cert     : X509.Certificate;
      Issuer   : X509.Certificate) return Boolean
   with Pre  => Cert_DER'First = 0 and Cert_DER'Last < 2 ** 31 - 257,
        Post => (if Verify_Cert_Signature'Result then
                   X509.TBS (Cert).Present
                   and then X509.Sig_Algorithm (Cert) not in
                              X509.Algo_Unknown | X509.Algo_RSA_PKCS1_SHA1);

   --  Validate one link in the chain: Issuer signs Cert.
   --
   --  Always checks (RFC 5280):
   --    - Cert structural validity (parse, dates, extensions, encoding)
   --    - Cert AKI present
   --    - Issuer DN matches Cert's Issuer field
   --    - Issuer Key Usage allows cert signing
   --    - Issuer EKU allows signing (if present)
   --    - Issuer name constraints satisfied
   --    - Issuer path length constraint not exceeded
   --    - Cryptographic signature verification
   --
   --  Mode_WebPKI additionally checks:
   --    - RSA keys >= 2048 bits and divisible by 8
   --
   --  Must_Be_CA: True for intermediates, False for leaf.
   --  CAs_Below_Issuer: number of CA certs between the issuer and
   --    the leaf (for path length constraint checking).
   function Validate_Link
     (Cert_DER         : X509.Byte_Seq;
      Cert             : X509.Certificate;
      Issuer_DER       : X509.Byte_Seq;
      Issuer           : X509.Certificate;
      Now              : X509.Date_Time;
      Must_Be_CA       : Boolean;
      CAs_Below_Issuer : Natural;
      Mode             : Validation_Mode := Mode_WebPKI;
      --  The purpose the chain is validated for. An EKU-bearing issuer
      --  must carry it (CA/Browser Forum, Chromium, NSS); Purpose_Any
      --  accepts either TLS purpose, the pre-2026-09 behaviour.
      Purpose          : Validation_Purpose := Purpose_Any;
      --  Smallest RSA modulus accepted (Config.Min_RSA_Bits), every mode.
      Min_RSA_Bits     : Natural := 2048;
      PQ_Policy        : Post_Quantum_Policy := PQ_Preferred)
      return Validation_Result
   with
     Pre  =>
       Cert_DER'First = 0
       and Cert_DER'Last < 2 ** 31 - 257
       and Issuer_DER'First = 0
       and Issuer_DER'Last < 2 ** 31 - 257
       and X509.Spans_Valid (Cert, Cert_DER'Last)
       and X509.Spans_Valid (Issuer, Issuer_DER'Last),
     Post =>
       (if Validate_Link'Result = Valid
        then
          --  RFC 5280 6.1.3: full structural validity (incl. parse, dates,
          --  critical extensions, DER, algorithms, key usage)
          X509.Is_Structurally_Valid (Cert, Now)
          and X509.Is_Date_Valid (Cert, Now)
          --  RFC 5280 4.2.1.9: intermediates must have BasicConstraints CA:TRUE
          --  and every issuer must itself be a CA
          and (if Must_Be_CA then X509.Is_CA (Cert))
          and X509.Is_CA (Issuer)
          --  RFC 5280 4.2.1.1: non-root certs must carry AKI
          and X509.Authority_Key_ID (Cert).Present
          --  RFC 5280 6.1.3: issuer DN must match
          and X509.Issuer_Matches (Cert, Cert_DER, Issuer, Issuer_DER)
          --  RFC 5280 4.2.1.3: issuer KeyUsage must permit cert signing
          and X509.Issuer_May_Sign (Issuer)
          --  Issuer EKU (if present) must permit signing for Purpose
          and X509.Issuer_EKU_Allows_Signing (Issuer, EKU_Purpose_Of (Purpose))
          --  RFC 5280 4.2.1.10: NameConstraints must be critical in RFC5280 mode
          and (if Mode = Mode_RFC5280 then not X509.Has_NC_Noncritical (Issuer))
          --  RFC 5280 4.2.1.10: name constraints must be satisfied
          --  (self-issued intermediates are exempt per 4.2.1.10)
          and (if not (Must_Be_CA and then X509.Is_Self_Issued (Cert, Cert_DER))
               then
                 X509.Satisfies_Name_Constraints
                   (Cert, Cert_DER, Issuer, Issuer_DER,
                    Force_Check_CN => not Must_Be_CA))
          --  RFC 5280 4.2.1.9: issuer pathLenConstraint not exceeded
          and (if X509.Has_Path_Len_Constraint (Issuer)
               then CAs_Below_Issuer <= X509.Path_Len_Constraint (Issuer))
          --  Cryptographic signature over TBS verified under Issuer's key
          and Verify_Cert_Signature (Cert_DER, Cert, Issuer)
          --  RSA minimum key size / WebPKI multiple-of-8 rule (cert & issuer)
          and RSA_Key_Acceptable (Cert, Mode, Min_RSA_Bits)
          and RSA_Key_Acceptable (Issuer, Mode, Min_RSA_Bits)
          --  Post-quantum policy enforcement
          and (if PQ_Policy = PQ_Pure_Only
               then
                 Is_PQ_X509_Algo (X509.PK_Algorithm (Cert))
                 and Is_PQ_X509_Algo (X509.Sig_Algorithm (Cert))
                 and Is_PQ_X509_Algo (X509.PK_Algorithm (Issuer)))
          and (if PQ_Policy = PQ_Required
               then Is_PQ_X509_Algo (X509.PK_Algorithm (Cert))));

   --  Validate leaf-specific policy.
   --  Called after Validate_Link succeeds on the leaf.
   --
   --  Always checks (RFC 5280):
   --    - EKU matches Purpose (if EKU present)
   --    - Hostname matches SAN/CN
   --
   --  Mode_WebPKI additionally checks:
   --    - Leaf must have EKU with serverAuth (Purpose_Server)
   --    - anyExtendedKeyUsage forbidden on leaf
   --    - No purpose CABF TLS BR 7.1.2.7.10 forbids (Purpose_Server,
   --      see Has_BR_Forbidden_Leaf_EKU)
   --    - EKU must not be critical
   --    - SAN extension must be present (DNS or IP)
   --    - Leaf must not be a CA
   --    - RSA keys >= 2048 bits and divisible by 8
   --
   --  CABF BR 7.1.4.3 CN/SAN copy requirements are issuance rules
   --  and are not enforced by the consumer validator.

   --  CA/Browser Forum TLS Baseline Requirements 7.1.2.7.10, Subscriber
   --  Certificate Extended Key Usage (v2.3.1, the requirements table):
   --  https://cabforum.org/working-groups/server/baseline-requirements/requirements/#712710-subscriber-certificate-extended-key-usage
   --  id-kp-serverAuth MUST be present and id-kp-clientAuth MAY be; these
   --  purposes MUST NOT be: id-kp-codeSigning, id-kp-emailProtection,
   --  id-kp-timeStamping, id-kp-OCSPSigning, anyExtendedKeyUsage and
   --  Precertificate Signing Certificate (1.3.6.1.4.1.11129.2.4.4). Any
   --  other value is NOT RECOMMENDED and stays accepted. RFC 5280
   --  4.2.1.12 forbids none of them, so only Mode_WebPKI applies this.
   function Has_BR_Forbidden_Leaf_EKU (Leaf : X509.Certificate) return Boolean
   is (X509.Has_EKU_Code_Signing (Leaf)
       or else X509.Has_EKU_Email_Protection (Leaf)
       or else X509.Has_EKU_Time_Stamping (Leaf)
       or else X509.Has_EKU_OCSP_Signing (Leaf)
       or else X509.Has_EKU_Any_Purpose (Leaf)
       or else X509.Has_EKU_Precert_Signing (Leaf));

   function Validate_Leaf_Policy
     (Leaf     : X509.Certificate;
      Leaf_DER : X509.Byte_Seq;
      Hostname : String;
      Purpose  : Validation_Purpose := Purpose_Server;
      Mode     : Validation_Mode := Mode_WebPKI;
      Min_RSA_Bits : Natural := 2048) return Validation_Result
   with
     Pre  =>
       Leaf_DER'First = 0
       and Leaf_DER'Last < X509.N32'Last
       and X509.Spans_Valid (Leaf, Leaf_DER'Last),
     Post =>
       --  RFC 5280 4.2.1.12: if EKU present but wrong, reject.
       --  In Mode_RFC5280, anyExtendedKeyUsage satisfies serverAuth/clientAuth;
       --  in Mode_WebPKI, anyExtendedKeyUsage is forbidden on leaves.
       (if X509.Has_EKU (Leaf)
          and then Purpose = Purpose_Server
          and then not X509.Has_EKU_Server_Auth (Leaf)
          and then not (Mode = Mode_RFC5280 and then X509.Has_EKU_Any_Purpose (Leaf))
        then Validate_Leaf_Policy'Result /= Valid)
       and
         (if X509.Has_EKU (Leaf)
            and then Purpose = Purpose_Client
            and then not X509.Has_EKU_Client_Auth (Leaf)
            and then not (Mode = Mode_RFC5280 and then X509.Has_EKU_Any_Purpose (Leaf))
          then Validate_Leaf_Policy'Result /= Valid)
       and
         (if Mode = Mode_WebPKI
            and then Purpose = Purpose_Any
            and then X509.Has_EKU (Leaf)
            and then not X509.Has_EKU_Server_Auth (Leaf)
            and then not X509.Has_EKU_Client_Auth (Leaf)
          then Validate_Leaf_Policy'Result /= Valid)
       and
         --  WebPKI: missing EKU â reject
         (if Mode = Mode_WebPKI
            and then Purpose = Purpose_Server
            and then not X509.Has_EKU (Leaf)
          then Validate_Leaf_Policy'Result /= Valid)
       and
         --  WebPKI: a purpose CABF TLS BR 7.1.2.7.10 forbids -> reject
         (if Mode = Mode_WebPKI
            and then Purpose = Purpose_Server
            and then Has_BR_Forbidden_Leaf_EKU (Leaf)
          then Validate_Leaf_Policy'Result /= Valid)
       and
         --  WebPKI: CA cert as leaf â reject
         (if Mode = Mode_WebPKI and then X509.Is_CA (Leaf)
          then Validate_Leaf_Policy'Result /= Valid)
       and
         --  WebPKI: anyExtendedKeyUsage, critical EKU, or missing server SAN -> reject
         (if Validate_Leaf_Policy'Result = Valid and then Mode = Mode_WebPKI
          then
            not X509.Has_EKU_Any_Purpose (Leaf)
            and not X509.Is_EKU_Critical (Leaf)
            and (Purpose /= Purpose_Server
                 or else X509.SAN_Count (Leaf) > 0
                 or else X509.IP_SAN_Count (Leaf) > 0)
            and not X509.Is_CA (Leaf))
       and
         --  RSA minimum key strength & ML-DSA KeyUsage rules
         (if Validate_Leaf_Policy'Result = Valid
          then
            RSA_Key_Acceptable (Leaf, Mode, Min_RSA_Bits)
            and not X509.Has_Bad_MLDSA_Key_Usage (Leaf)
            and (if Purpose in Purpose_Server | Purpose_Client
                    and then X509.Has_Key_Usage (Leaf)
                 then X509.KU_Digital_Signature (Leaf)))
       and
         --  Hostname mismatch â reject (when hostname provided)
         (if Hostname'Length > 0
            and then not X509.Matches_Hostname (Leaf, Leaf_DER, Hostname)
          then Validate_Leaf_Policy'Result /= Valid);

   --  Verify a raw signature against a certificate's public key.
   --
   --  Used for:
   --    TLS 1.2 ServerKeyExchange: Data = client_random || server_random || params
   --    TLS 1.3 CertificateVerify: Data = 64*0x20 || context || 0x00 || hash
   --
   --  Sig_Scheme: the TLS 1.3 SignatureScheme (2-byte wire value), e.g.:
   --    0x0804 = rsa_pss_rsae_sha256
   --    0x0403 = ecdsa_secp256r1_sha256
   --    0x0503 = ecdsa_secp384r1_sha384
   --    0x0807 = ed25519
   --
   --  For TLS 1.2 split format (hash_alg || sig_alg), the caller
   --  maps to the equivalent SignatureScheme before calling.
   --
   --  Returns True if the signature is valid.
   function Verify_Signature
     (Data       : Byte_Seq;
      Sig        : Byte_Seq;
      Cert       : X509.Certificate;
      Sig_Scheme : Maybe_Sig_Scheme) return Boolean
   with
     Pre =>
       Data'First = 0
       and Data'Last < N32'Last - 256  --  +64 prefix in Ed25519 path
       and Sig'First = 0
       and Sig'Length > 0
       and Sig'Last < N32'Last - 256;

   --  TLS 1.2 signs ServerKeyExchange with hash_algorithm ||
   --  signature_algorithm.  The ECDSA signature algorithm does not bind
   --  the certificate curve; for example, a P-256 ECDSA key may sign a
   --  SHA-384 digest.  TLS 1.3 SignatureScheme values remain stricter and
   --  are handled by Verify_Signature above.
   function Verify_Signature_TLS12
     (Data       : Byte_Seq;
      Sig        : Byte_Seq;
      Cert       : X509.Certificate;
      Sig_Scheme : Maybe_Sig_Scheme) return Boolean
   with
     Pre =>
       Data'First = 0
       and Data'Last < N32'Last - 256
       and Sig'First = 0
       and Sig'Length > 0
       and Sig'Last < N32'Last - 256;

   --  Digest-based entry points for the streamed handshake transcript
   --  (carve 2): the raw transcript no longer exists, so TLS 1.2
   --  CertificateVerify passes the three transcript digests and the
   --  scheme picks one.  Ed25519 (0x0807) is refused here -- PureEdDSA
   --  signs the raw message, which no digest can stand in for.
   function Verify_Signature_Hashed
     (H256_In    : Bytes_32;
      H384_In    : Bytes_48;
      H512_In    : Bytes_64;
      Sig        : Byte_Seq;
      Cert       : X509.Certificate;
      Sig_Scheme : Maybe_Sig_Scheme) return Boolean
   with Pre => Sig'First = 0 and Sig'Length > 0 and Sig'Last < N32'Last - 256;

   function Verify_Signature_TLS12_Hashed
     (H256_In    : Bytes_32;
      H384_In    : Bytes_48;
      H512_In    : Bytes_64;
      Sig        : Byte_Seq;
      Cert       : X509.Certificate;
      Sig_Scheme : Maybe_Sig_Scheme) return Boolean
   with Pre => Sig'First = 0 and Sig'Length > 0 and Sig'Last < N32'Last - 256;

   ----------------------------------------------------------------------------
   --  Credential loading helpers
   --
   --  Types (Trust_Store, Identity, Cert_Pool, etc.) are in the
   --  parent package SPARKTLS.  These procedures load data into them.
   ----------------------------------------------------------------------------

   --  Parse a DER certificate and add it to the trust store.
   --  Fails if the store is full or the cert doesn't parse.
   procedure Add_Root
     (Store : in out Trust_Store; DER : X509.Byte_Seq; OK : out Boolean)
   with
     Pre  =>
       DER'First = 0
       and DER'Last < X509.N32 (Max_Cert_DER)
       and Store.Root_Count <= Max_Root_Pool_Size,
     Post =>
       Store.Root_Count <= Max_Root_Pool_Size
       and Store.Root_Count >= Store.Root_Count'Old
       and
         (if OK
          then Store.Root_Count = Store.Root_Count'Old + 1
          else Store.Root_Count = Store.Root_Count'Old);

   --  Load all DER certificates from a concatenated blob.
   --  Each cert is a complete DER SEQUENCE (tag 0x30 + length + value).
   --  Stops when the blob is exhausted or the store is full.
   procedure Load_Roots
     (Store  : out Trust_Store;
      DER    : X509.Byte_Seq;
      Loaded : out Natural;
      OK     : out Boolean)
   with
     Pre  => DER'First = 0 and then DER'Last < X509.N32'Last,
     Post => Store.Root_Count <= Max_Root_Pool_Size
             and then Loaded = Store.Root_Count
             and then (if OK then Loaded > 0);

   function Root_Count (Store : Trust_Store) return Natural
   is (Store.Root_Count);

   --  Exact coupling between Identity.Sign_Algo and the leaf certificate's SPKI.
   function Sign_Algo_Matches_PK
     (A : Signing_Algorithm; PK : X509.Algorithm_ID) return Boolean
   is (case A is
         when Sign_Ed25519    => PK in X509.Algo_EC_Ed25519 | X509.Algo_Ed25519,
         when Sign_ECDSA_P256 => PK = X509.Algo_EC_P256,
         when Sign_ECDSA_P384 => PK = X509.Algo_EC_P384,
         when Sign_RSA_PSS    => PK = X509.Algo_RSA,
         when Sign_MLDSA_44   => PK = X509.Algo_ML_DSA_44,
         when Sign_MLDSA_65   => PK = X509.Algo_ML_DSA_65,
         when Sign_MLDSA_87   => PK = X509.Algo_ML_DSA_87,
         when Sign_None       => False);

   --  All private-key material inside an Identity is zeroed.
   function Identity_Secrets_Zeroed (Id : Identity) return Boolean
   is ((for all I in Id.Ed25519_Key'Range    => Id.Ed25519_Key (I) = 0)
       and then (for all I in Id.ECDSA_P256_Key'Range => Id.ECDSA_P256_Key (I) = 0)
       and then (for all I in Id.ECDSA_P384_Key'Range => Id.ECDSA_P384_Key (I) = 0)
       and then (for all I in Id.RSA_Priv_Exp'Range   => Id.RSA_Priv_Exp (I) = 0)
       and then (for all I in Id.RSA_CRT.P'Range      => Id.RSA_CRT.P (I) = 0)
       and then (for all I in Id.RSA_CRT.Q'Range      => Id.RSA_CRT.Q (I) = 0)
       and then (for all I in Id.RSA_CRT.DP'Range     => Id.RSA_CRT.DP (I) = 0)
       and then (for all I in Id.RSA_CRT.DQ'Range     => Id.RSA_CRT.DQ (I) = 0)
       and then (for all I in Id.RSA_CRT.QInv'Range   => Id.RSA_CRT.QInv (I) = 0)
       and then not Id.RSA_CRT.Valid
       and then Id.RSA_CRT.Prime_Len = 0
       and then (for all I in Id.MLDSA_SK'Range       => Id.MLDSA_SK (I) = 0)
       and then Id.MLDSA_SK_Len = 0)
   with Ghost;

   --  Load a leaf certificate and private key into an Identity.
   --  The signing algorithm is inferred from the certificate:
   --    Algo_EC_Ed25519 â Ed25519 (Key: 64 bytes, secret || public)
   --    Algo_EC_P256    â ECDSA P-256 (Key: 32 bytes, scalar)
   --    Algo_EC_P384    â ECDSA P-384 (Key: 48 bytes, scalar)
   --  Random feeds the blinds of the [d]G consistency check (the private
   --  scalar is multiplied once here, at load time; that multiply is
   --  blinded like every other use of the key).
   procedure Set_Identity
     (Id       : out Identity;
      Cert_DER : X509.Byte_Seq;
      Key      : Byte_Seq;
      OK       : out Boolean)
   with
     Pre  =>
       Cert_DER'First = 0
       and then Cert_DER'Last < X509.N32'Last
       and then X509.N32 (Cert_DER'Length) <= X509.N32 (Max_Cert_DER)
       and then Key'First = 0,
     Post =>
       Identity_Valid (Id)
       and then
         (if OK then
            Id.Has_Identity
            and then Id.Has_Private_Key
            and then Id.Cert_Valid
            and then Id.Int_Count = 0
            and then Sign_Algo_Matches_PK (Id.Sign_Algo, X509.PK_Algorithm (Id.Cert))
          else
            not Id.Has_Identity
            and then not Id.Has_Private_Key
            and then Id.Sign_Algo = Sign_None
            and then Identity_Secrets_Zeroed (Id));

   --  Load an identity from its certificate alone: no private key. The key
   --  kind (Sign_Algo) and, for RSA, the modulus and exponent are taken from
   --  the certificate's SubjectPublicKeyInfo. Such an identity can only sign
   --  through Config.Sign; a signing site that finds no
   --  callback fails the handshake closed.
   procedure Set_Identity_Public
     (Id       : out Identity;
      Cert_DER : X509.Byte_Seq;
      OK       : out Boolean)
   with
     Pre  =>
       Cert_DER'First = 0
       and then Cert_DER'Last < X509.N32'Last
       and then X509.N32 (Cert_DER'Length) <= X509.N32 (Max_Cert_DER),
     Post =>
       Identity_Valid (Id)
       and then Identity_Secrets_Zeroed (Id)
       and then not Id.Has_Private_Key
       and then
         (if OK then
            Id.Has_Identity
            and then Id.Cert_Valid
            and then Id.Int_Count = 0
            and then Sign_Algo_Matches_PK (Id.Sign_Algo, X509.PK_Algorithm (Id.Cert))
          else
            not Id.Has_Identity
            and then Id.Sign_Algo = Sign_None);

   --  Scrub all private key material held by an Identity using volatile
   --  zeroization and clear its active/private-key flags.
   procedure Sanitize_Identity (Id : in out Identity)
   with
     Post =>
       Identity_Valid (Id)
       and then not Id.Has_Identity
       and then not Id.Has_Private_Key
       and then Id.Sign_Algo = Sign_None
       and then Identity_Secrets_Zeroed (Id);

   --  Add an intermediate certificate to the identity's chain.
   procedure Add_Intermediate
     (Id : in out Identity; DER : X509.Byte_Seq; OK : out Boolean)
   with
     Pre  => DER'First = 0 and DER'Last < X509.N32 (Max_Cert_DER)
             and Identity_Valid (Id),
     Post =>
       Identity_Valid (Id)
       and then Id.Has_Identity = Id.Has_Identity'Old
       and then Id.Has_Private_Key = Id.Has_Private_Key'Old
       and then Id.Sign_Algo = Id.Sign_Algo'Old
       and then X509."=" (Id.Cert, Id.Cert'Old)
       and then X509.PK_Algorithm (Id.Cert) = X509.PK_Algorithm (Id.Cert'Old)
       and then (if OK then Id.Int_Count = Id.Int_Count'Old + 1
                 else Id.Int_Count = Id.Int_Count'Old);

   ----------------------------------------------------------------------------
   --  Chain building and validation
   ----------------------------------------------------------------------------

   Max_Chain_Depth : constant := 8;   --  EE + 6 sub-CAs + root
   Max_Build_Calls : constant := 1000;  --  budget to prevent DoS

   --  Build and validate a complete certificate chain.
   --
   --  Leaf_DER / Leaf: the end-entity certificate to validate.
   --  Ints / Int_Count: pool of candidate intermediates.
   --  Roots / Root_Count: pool of trust anchors.
   --  Hostname: expected peer name (empty string to skip).
   --
   --  Algorithm: recursive DFS starting from the leaf.  At each level
   --  tries roots first, then unused intermediates.  Backtracks on
   --  failure.  Validates each link via Validate_Link (proven).
   --  Budget counter prevents DoS from pathological chains.
   --  Verdict of Validate_Chain_Anchored: the result plus, when Valid, the
   --  index in Roots of the trust anchor that closed the chain (so the
   --  application hook can see which anchor vouched, e.g. for CA pinning)
   --  and the exact validated intermediate path Int_Path (0 .. Int_Path_Len - 1)
   --  ordered from the leaf's direct issuer upward toward the trust anchor.
   type Chain_Verdict is record
      Result       : Validation_Result := Err_No_Trust_Anchor;
      Anchor_Index : Natural := 0;
      Int_Path     : Validated_Int_Path := (others => 0);
      Int_Path_Len : Natural range 0 .. Max_Validated_Chain_Ints := 0;
   end record;

   --  PKIX trust-anchor, intermediate, and chain-link predicates. Completed in
   --  the body (with Ghost lemmas below) so callers of Validate_Chain_Anchored
   --  do not import nested X509/Pool_Entry quantifiers into unrelated VCs while
   --  retaining full formal proof of every PKIX property.
   function Valid_Anchor_Entry
     (E            : Pool_Entry;
      Now          : X509.Date_Time;
      Mode         : Validation_Mode;
      Purpose      : Validation_Purpose;
      Min_RSA_Bits : Natural;
      PQ_Policy    : Post_Quantum_Policy) return Boolean;

   procedure Lemma_Valid_Anchor_Entry
     (E            : Pool_Entry;
      Now          : X509.Date_Time;
      Mode         : Validation_Mode;
      Purpose      : Validation_Purpose;
      Min_RSA_Bits : Natural;
      PQ_Policy    : Post_Quantum_Policy)
   with
     Ghost,
     Pre  => Valid_Anchor_Entry (E, Now, Mode, Purpose, Min_RSA_Bits, PQ_Policy),
     Post =>
       E.Present
       and then E.DER_Len in 1 .. X509.N32 (Max_Cert_DER)
       and then X509.Spans_Valid (E.Cert, E.DER_Len - 1)
       and then Validate_Root
                  (E.Cert, E.DER (0 .. E.DER_Len - 1), Now, Mode,
                   Min_RSA_Bits, PQ_Policy) = Valid
       and then X509.Is_Valid (E.Cert)
       and then X509.Is_Structurally_Valid_Ignore_Serial (E.Cert, Now)
       and then X509.Is_Date_Valid (E.Cert, Now)
       and then X509.Is_CA (E.Cert)
       and then X509.Is_Basic_Constraints_Critical (E.Cert)
       and then not X509.Has_Unknown_Critical_Extension (E.Cert)
       and then not X509.CA_Missing_Subject_Key_ID (E.Cert)
       and then X509.Issuer_May_Sign (E.Cert)
       and then X509.Issuer_EKU_Allows_Signing (E.Cert, EKU_Purpose_Of (Purpose))
       and then (if Mode = Mode_RFC5280
                 then not X509.Has_NC_Noncritical (E.Cert))
       and then RSA_Key_Acceptable (E.Cert, Mode, Min_RSA_Bits)
       and then (if PQ_Policy = PQ_Pure_Only
                 then
                   Is_PQ_X509_Algo (X509.PK_Algorithm (E.Cert))
                   and then Is_PQ_X509_Algo (X509.Sig_Algorithm (E.Cert)));

   function Valid_Intermediate_Entry
     (E            : Pool_Entry;
      Now          : X509.Date_Time;
      Mode         : Validation_Mode;
      Purpose      : Validation_Purpose;
      Min_RSA_Bits : Natural;
      PQ_Policy    : Post_Quantum_Policy) return Boolean;

   procedure Lemma_Valid_Intermediate_Entry
     (E            : Pool_Entry;
      Now          : X509.Date_Time;
      Mode         : Validation_Mode;
      Purpose      : Validation_Purpose;
      Min_RSA_Bits : Natural;
      PQ_Policy    : Post_Quantum_Policy)
   with
     Ghost,
     Pre  => Valid_Intermediate_Entry (E, Now, Mode, Purpose, Min_RSA_Bits, PQ_Policy),
     Post =>
       E.Present
       and then X509.Is_Structurally_Valid (E.Cert, Now)
       and then X509.Is_Date_Valid (E.Cert, Now)
       and then X509.Is_CA (E.Cert)
       and then X509.Authority_Key_ID (E.Cert).Present
       and then X509.Issuer_May_Sign (E.Cert)
       and then X509.Issuer_EKU_Allows_Signing (E.Cert, EKU_Purpose_Of (Purpose))
       and then (if Mode = Mode_RFC5280
                 then not X509.Has_NC_Noncritical (E.Cert))
       and then RSA_Key_Acceptable (E.Cert, Mode, Min_RSA_Bits)
       and then (if PQ_Policy = PQ_Pure_Only
                 then
                   Is_PQ_X509_Algo (X509.PK_Algorithm (E.Cert))
                   and then Is_PQ_X509_Algo (X509.Sig_Algorithm (E.Cert)))
       and then (if PQ_Policy = PQ_Required
                 then Is_PQ_X509_Algo (X509.PK_Algorithm (E.Cert)));

   function Leaf_Satisfies_Entry_NC
     (Leaf     : X509.Certificate;
      Leaf_DER : X509.Byte_Seq;
      Issuer   : Pool_Entry) return Boolean
   with
     Pre =>
       Leaf_DER'First = 0
       and Leaf_DER'Last < X509.N32 (Max_Cert_DER)
       and X509.Spans_Valid (Leaf, Leaf_DER'Last)
       and Issuer.Present;

   function Leaf_Issuer_Matches_Entry
     (Leaf     : X509.Certificate;
      Leaf_DER : X509.Byte_Seq;
      Issuer   : Pool_Entry) return Boolean
   with
     Pre =>
       Leaf_DER'First = 0
       and Leaf_DER'Last < X509.N32 (Max_Cert_DER)
       and X509.Spans_Valid (Leaf, Leaf_DER'Last)
       and Issuer.Present;

   function Entry_Issuer_Matches
     (Child : Pool_Entry; Issuer : Pool_Entry) return Boolean
   with Pre => Child.Present and Issuer.Present;

   function Leaf_Signed_By_Entry
     (Leaf     : X509.Certificate;
      Leaf_DER : X509.Byte_Seq;
      Issuer   : Pool_Entry) return Boolean
   with
     Pre =>
       Leaf_DER'First = 0
       and Leaf_DER'Last < X509.N32 (Max_Cert_DER)
       and X509.Spans_Valid (Leaf, Leaf_DER'Last)
       and Issuer.Present;

   function Entry_Signed_By_Entry
     (Child : Pool_Entry; Issuer : Pool_Entry) return Boolean
   with Pre => Child.Present and Issuer.Present;

   function Entry_Is_Self_Issued (E : Pool_Entry) return Boolean
   with Pre => E.Present;

   function Entry_Satisfies_NC
     (Child : Pool_Entry; Issuer : Pool_Entry) return Boolean
   with Pre => Child.Present and Issuer.Present;

   --  Number of non-self-issued intermediates in Path (0 .. Count - 1),
   --  the exact count RFC 5280 6.1.4(l)/(m) compares against pathLenConstraint.
   function Non_Self_Issued_Below
     (Ints  : Cert_Pool;
      Path  : Validated_Int_Path;
      Count : Natural) return Natural
   with
     Ghost,
     Subprogram_Variant => (Decreases => Count),
     Pre  =>
       Count <= Max_Validated_Chain_Ints
       and then (for all K in 0 .. Count - 1 =>
                   Path (K) < Max_Pool_Size and then Ints (Path (K)).Present),
     Post => Non_Self_Issued_Below'Result <= Count;

   --  Opaque body-completed summary predicate proving every RFC 5280 /
   --  RFC 6125 chain property (signature linkage, monotonic pathLenConstraint,
   --  multi-level NameConstraints, acyclicity, anchor & intermediate validity).
   function Valid_Verified_Chain
     (Leaf_DER     : X509.Byte_Seq;
      Leaf         : X509.Certificate;
      Ints         : Cert_Pool;
      Int_Count    : Natural;
      Roots        : Root_Pool;
      Root_Count   : Natural;
      Verdict      : Chain_Verdict;
      Now          : X509.Date_Time;
      Hostname     : String;
      Purpose      : Validation_Purpose;
      Mode         : Validation_Mode;
      Min_RSA_Bits : Natural;
      PQ_Policy    : Post_Quantum_Policy) return Boolean
   with
     Ghost,
     Pre =>
       Leaf_DER'First = 0
       and Leaf_DER'Last < X509.N32 (Max_Cert_DER)
       and Int_Count <= Max_Pool_Size
       and Root_Count <= Max_Root_Pool_Size
       and X509.Spans_Valid (Leaf, Leaf_DER'Last);

   procedure Lemma_Valid_Verified_Chain
     (Leaf_DER     : X509.Byte_Seq;
      Leaf         : X509.Certificate;
      Ints         : Cert_Pool;
      Int_Count    : Natural;
      Roots        : Root_Pool;
      Root_Count   : Natural;
      Verdict      : Chain_Verdict;
      Now          : X509.Date_Time;
      Hostname     : String;
      Purpose      : Validation_Purpose;
      Mode         : Validation_Mode;
      Min_RSA_Bits : Natural;
      PQ_Policy    : Post_Quantum_Policy)
   with
     Ghost,
     Pre  =>
       Leaf_DER'First = 0
       and then Leaf_DER'Last < X509.N32 (Max_Cert_DER)
       and then Int_Count <= Max_Pool_Size
       and then Root_Count <= Max_Root_Pool_Size
       and then X509.Spans_Valid (Leaf, Leaf_DER'Last)
       and then Valid_Verified_Chain
                  (Leaf_DER, Leaf, Ints, Int_Count, Roots, Root_Count,
                   Verdict, Now, Hostname, Purpose, Mode, Min_RSA_Bits, PQ_Policy),
     Post =>
       Verdict.Result = Valid
       and then Verdict.Anchor_Index < Root_Count
       and then Roots (Verdict.Anchor_Index).Present
       and then Valid_Anchor_Entry
                  (Roots (Verdict.Anchor_Index), Now, Mode, Purpose,
                   Min_RSA_Bits, PQ_Policy)
       and then Leaf_Satisfies_Entry_NC
                  (Leaf, Leaf_DER, Roots (Verdict.Anchor_Index))
       and then Verdict.Int_Path_Len <= Max_Validated_Chain_Ints
       and then (for all K in 0 .. Verdict.Int_Path_Len - 1 =>
                   Verdict.Int_Path (K) < Int_Count
                   and then Ints (Verdict.Int_Path (K)).Present
                   and then Valid_Intermediate_Entry
                              (Ints (Verdict.Int_Path (K)), Now, Mode, Purpose,
                               Min_RSA_Bits, PQ_Policy)
                   and then Leaf_Satisfies_Entry_NC
                              (Leaf, Leaf_DER, Ints (Verdict.Int_Path (K))))
       --  Acyclicity: no intermediate appears twice in the verified chain
       and then (for all J in 0 .. Verdict.Int_Path_Len - 1 =>
                   (for all K in J + 1 .. Verdict.Int_Path_Len - 1 =>
                      Verdict.Int_Path (J) /= Verdict.Int_Path (K)))
       --  Monotonic RFC 5280 pathLenConstraint at every intermediate & anchor
       and then (for all K in 0 .. Verdict.Int_Path_Len - 1 =>
                   (if X509.Has_Path_Len_Constraint (Ints (Verdict.Int_Path (K)).Cert)
                    then Non_Self_Issued_Below (Ints, Verdict.Int_Path, K)
                         <= X509.Path_Len_Constraint (Ints (Verdict.Int_Path (K)).Cert)))
       and then (if X509.Has_Path_Len_Constraint (Roots (Verdict.Anchor_Index).Cert)
                 then Non_Self_Issued_Below (Ints, Verdict.Int_Path, Verdict.Int_Path_Len)
                      <= X509.Path_Len_Constraint (Roots (Verdict.Anchor_Index).Cert))
       --  Multi-level NameConstraints between intermediates and every ancestor
       and then (for all J in 0 .. Verdict.Int_Path_Len - 1 =>
                   Entry_Satisfies_NC
                     (Ints (Verdict.Int_Path (J)), Roots (Verdict.Anchor_Index))
                   and then
                     (for all K in J + 1 .. Verdict.Int_Path_Len - 1 =>
                        Entry_Satisfies_NC
                          (Ints (Verdict.Int_Path (J)),
                           Ints (Verdict.Int_Path (K)))))
       --  Full cryptographic signature chain linkage from leaf to trust anchor
       and then
         (if Verdict.Int_Path_Len = 0
          then
            Leaf_Signed_By_Entry
              (Leaf, Leaf_DER, Roots (Verdict.Anchor_Index))
          else
            Leaf_Signed_By_Entry
              (Leaf, Leaf_DER, Ints (Verdict.Int_Path (0)))
            and then
              (for all K in 0 .. Verdict.Int_Path_Len - 2 =>
                 Entry_Signed_By_Entry
                   (Ints (Verdict.Int_Path (K)),
                    Ints (Verdict.Int_Path (K + 1))))
            and then
              Entry_Signed_By_Entry
                (Ints (Verdict.Int_Path (Verdict.Int_Path_Len - 1)),
                 Roots (Verdict.Anchor_Index)));

   function Validate_Chain_Anchored
     (Leaf_DER     : X509.Byte_Seq;
      Leaf         : X509.Certificate;
      Ints         : Cert_Pool;
      Int_Count    : Natural;
      Roots        : Root_Pool;
      Root_Count   : Natural;
      Now          : X509.Date_Time;
      Hostname     : String;
      Purpose      : Validation_Purpose := Purpose_Server;
      Mode         : Validation_Mode := Mode_WebPKI;
      Min_RSA_Bits : Natural := 2048;
      PQ_Policy    : Post_Quantum_Policy := PQ_Preferred) return Chain_Verdict
   with
     Pre  =>
       Leaf_DER'First = 0
       and Leaf_DER'Last < X509.N32 (Max_Cert_DER)
       and Int_Count <= Max_Pool_Size
       and Root_Count <= Max_Root_Pool_Size
       and X509.Spans_Valid (Leaf, Leaf_DER'Last),
     Post =>
       (if Validate_Chain_Anchored'Result.Result = Valid
        then
          X509.Is_Structurally_Valid (Leaf, Now)
          and then X509.Is_Date_Valid (Leaf, Now)
          and then X509.Authority_Key_ID (Leaf).Present
          and then RSA_Key_Acceptable (Leaf, Mode, Min_RSA_Bits)
          and then (if PQ_Policy = PQ_Pure_Only
                    then
                      Is_PQ_X509_Algo (X509.PK_Algorithm (Leaf))
                      and then Is_PQ_X509_Algo (X509.Sig_Algorithm (Leaf)))
          and then (if PQ_Policy = PQ_Required
                    then Is_PQ_X509_Algo (X509.PK_Algorithm (Leaf)))
          and then Validate_Leaf_Policy
                     (Leaf, Leaf_DER, Hostname, Purpose, Mode, Min_RSA_Bits) = Valid
          and then (if Hostname'Length > 0
                    then X509.Matches_Hostname (Leaf, Leaf_DER, Hostname))
          and then Validate_Chain_Anchored'Result.Anchor_Index < Root_Count
          and then Roots (Validate_Chain_Anchored'Result.Anchor_Index).Present
          and then Valid_Anchor_Entry
                     (Roots (Validate_Chain_Anchored'Result.Anchor_Index),
                      Now, Mode, Purpose, Min_RSA_Bits, PQ_Policy)
          and then Leaf_Satisfies_Entry_NC
                     (Leaf, Leaf_DER,
                      Roots (Validate_Chain_Anchored'Result.Anchor_Index))
          and then Validate_Chain_Anchored'Result.Int_Path_Len <= Max_Validated_Chain_Ints
          and then (for all K in 0 .. Validate_Chain_Anchored'Result.Int_Path_Len - 1 =>
                      Validate_Chain_Anchored'Result.Int_Path (K) < Int_Count
                      and then Ints (Validate_Chain_Anchored'Result.Int_Path (K)).Present
                      and then Valid_Intermediate_Entry
                                 (Ints (Validate_Chain_Anchored'Result.Int_Path (K)),
                                  Now, Mode, Purpose, Min_RSA_Bits, PQ_Policy)
                      and then Leaf_Satisfies_Entry_NC
                                 (Leaf, Leaf_DER,
                                  Ints (Validate_Chain_Anchored'Result.Int_Path (K))))
          and then
            (if Validate_Chain_Anchored'Result.Int_Path_Len = 0
             then
               Leaf_Issuer_Matches_Entry
                 (Leaf, Leaf_DER,
                  Roots (Validate_Chain_Anchored'Result.Anchor_Index))
             else
               Leaf_Issuer_Matches_Entry
                 (Leaf, Leaf_DER,
                  Ints (Validate_Chain_Anchored'Result.Int_Path (0)))
               and then
                 (for all K in 0 .. Validate_Chain_Anchored'Result.Int_Path_Len - 2 =>
                    Entry_Issuer_Matches
                      (Ints (Validate_Chain_Anchored'Result.Int_Path (K)),
                       Ints (Validate_Chain_Anchored'Result.Int_Path (K + 1))))
               and then
                 Entry_Issuer_Matches
                   (Ints (Validate_Chain_Anchored'Result.Int_Path
                            (Validate_Chain_Anchored'Result.Int_Path_Len - 1)),
                    Roots (Validate_Chain_Anchored'Result.Anchor_Index)))
          and then
            Valid_Verified_Chain
              (Leaf_DER, Leaf, Ints, Int_Count, Roots, Root_Count,
               Validate_Chain_Anchored'Result, Now, Hostname, Purpose, Mode,
               Min_RSA_Bits, PQ_Policy));

   function Validate_Chain
     (Leaf_DER     : X509.Byte_Seq;
      Leaf         : X509.Certificate;
      Ints         : Cert_Pool;
      Int_Count    : Natural;
      Roots        : Root_Pool;
      Root_Count   : Natural;
      Now          : X509.Date_Time;
      Hostname     : String;
      Purpose      : Validation_Purpose := Purpose_Server;
      Mode         : Validation_Mode := Mode_WebPKI;
      Min_RSA_Bits : Natural := 2048;
      PQ_Policy    : Post_Quantum_Policy := PQ_Preferred) return Validation_Result
   is (Validate_Chain_Anchored
         (Leaf_DER, Leaf, Ints, Int_Count, Roots, Root_Count, Now, Hostname, Purpose, Mode,
          Min_RSA_Bits, PQ_Policy)
         .Result)
   with
     Pre =>
       Leaf_DER'First = 0
       and Leaf_DER'Last < X509.N32 (Max_Cert_DER)
       and Int_Count <= Max_Pool_Size
       and Root_Count <= Max_Root_Pool_Size
       and X509.Spans_Valid (Leaf, Leaf_DER'Last);

end SPARKTLS.Cert_Verify;
