--  SPARKTLS.Revocation -- certificate revocation evidence verifier
--
--  Consumes revocation evidence the TLS layer already holds and returns
--  a verdict; never fetches anything. Two sources:
--
--    * a stapled OCSP response for the leaf (RFC 6960 4.2, delivered by
--      RFC 8446 4.4.2.1 / RFC 6066 8) -- Check_Stapled_OCSP;
--    * application-supplied CRLs (RFC 5280 5)          -- Check_CRLs.
--
--  Both need the leaf's DIRECT issuer certificate: its key signs the
--  CRL and authorizes the OCSP responder (RFC 6960 4.2.2.2). The chain
--  validator reports only the trust anchor, so Find_Issuer locates the
--  issuer among the peer's intermediates and the trust store by name
--  match plus a signature check, without touching the proven chain code.
--
--  OCSP verification follows RFC 6960 3.2 the way Chromium's verifier
--  does: the SingleResponse must match the leaf by serial AND by
--  CertID issuer hashes (SHA-1 when the policy allows it, or SHA-256 /
--  384 / 512), the signer must be the issuer itself or an embedded
--  responder certificate directly issued by the issuer carrying
--  id-kp-OCSPSigning, and the signature must verify over
--  tbsResponseData. Freshness is thisUpdate .. nextUpdate widened by
--  the configured clock skew.
--
--  Verdicts:
--    Rev_Ok           positive "good" evidence.
--    Rev_Revoked      positive "revoked" evidence -- always fatal.
--    Rev_Insufficient no usable evidence (nothing stapled, responder
--                     error, stale, unknown status, CRL for another
--                     issuer, IDP scope excludes the leaf ...). The
--                     Soft_Fail / Hard_Fail policy decides.
--    Rev_Malformed    evidence was present but unparseable or fails
--                     verification (bad signature, unauthorized signer,
--                     unrecognized critical extension). Under Hard_Fail
--                     this is a bad_certificate_status_response; under
--                     Soft_Fail it is treated like Rev_Insufficient.

with Interfaces;
with X509;
with X509.CRL;
with X509.OCSP;

package SPARKTLS.Revocation with
   SPARK_Mode => On
is
   type Revocation_Result is (Rev_Ok, Rev_Revoked, Rev_Insufficient, Rev_Malformed);

   --  Longest CRL / OCSP DER the verifier will process.
   Max_Evidence_Bytes : constant := 64 * 1024 * 1024;

   ----------------------------------------------------------------------------
   --  CRL store
   ----------------------------------------------------------------------------

   --  Parse and register a CRL. OK is False (and the store unchanged)
   --  when the CRL is malformed or the store is full. The application
   --  keeps DER.all alive for as long as the store is in use.
   procedure Add_CRL
     (Store : in out CRL_Store;
      DER   : in     CRL_Bytes_Access;
      OK    :    out Boolean)
   with Pre  => DER /= null
                and then DER.all'First = 0
                and then DER.all'Last < X509.N32 (Max_Evidence_Bytes),
        Post => (if OK then Store.Count = Store.Count'Old + 1
                 else Store.Count = Store.Count'Old);

   ----------------------------------------------------------------------------
   --  Issuer discovery
   ----------------------------------------------------------------------------

   --  Locate the leaf's direct issuer: a certificate in Ints (first) or
   --  Roots whose subject matches the leaf's issuer (RFC 5280 7.1
   --  comparison) and whose key verifies the leaf's signature. Found =
   --  False when none does (a chain the validator accepted always has
   --  one, so this is defensive).
   procedure Find_Issuer
     (Leaf_DER   : in     X509.Byte_Seq;
      Leaf       : in     X509.Certificate;
      Ints       : in     Cert_Pool;
      Int_Count  : in     Natural;
      Roots      : in     Root_Pool;
      Root_Count : in     Natural;
      Found      :    out Boolean;
      In_Roots   :    out Boolean;
      Index      :    out Natural)
   with Pre  => Leaf_DER'First = 0
                and Leaf_DER'Last < X509.N32 (Max_Cert_DER)
                and X509.Spans_Valid (Leaf, Leaf_DER'Last)
                and Int_Count <= Max_Pool_Size
                and Root_Count <= Max_Root_Pool_Size,
        Post => (if Found then
                   (if In_Roots
                    then Index < Root_Count and then Roots (Index).Present
                    else Index < Int_Count and then Ints (Index).Present));

   ----------------------------------------------------------------------------
   --  Time helpers (public for tests)
   ----------------------------------------------------------------------------

   --  Seconds since 1970-01-01T00:00:00Z; 0 for dates before that or
   --  with out-of-range fields.
   function To_Seconds (T : X509.Date_Time) return Interfaces.Unsigned_64
   with Post => Interfaces."<=" (To_Seconds'Result, 300_000_000_000);

   --  True when Now lies in [From - Skew, Upper + Skew] (Upper ignored
   --  when Has_Until is False). Rejects invalid/zero dates and inverted
   --  intervals (From > Upper).
   function In_Window
     (Now       : X509.Date_Time;
      From      : X509.Date_Time;
      Has_Until : Boolean;
      Upper     : X509.Date_Time;
      Skew      : Natural) return Boolean
   with Post =>
     (if In_Window'Result then
        Interfaces.">" (To_Seconds (Now), 0)
        and then Interfaces.">" (To_Seconds (From), 0)
        and then (if Has_Until then
                    Interfaces.">" (To_Seconds (Upper), 0)
                    and then Interfaces."<=" (To_Seconds (From), To_Seconds (Upper))));

   ----------------------------------------------------------------------------
   --  Stapled OCSP
   ----------------------------------------------------------------------------

   procedure Check_Stapled_OCSP
     (Leaf_DER     : in     X509.Byte_Seq;
      Leaf         : in     X509.Certificate;
      Issuer_DER   : in     X509.Byte_Seq;
      Issuer       : in     X509.Certificate;
      Response     : in     X509.Byte_Seq;
      Now          : in     X509.Date_Time;
      Allow_SHA1   : in     Boolean;
      Skew_Seconds : in     Natural;
      Result       :    out Revocation_Result;
      Require_PQ   : in     Boolean := False;
      PQ_Policy    : in     Post_Quantum_Policy := PQ_Preferred;
      Min_RSA_Bits : in     Natural := 2048;
      CRLs         : in     CRL_Store_Access := null)
   with Pre => Leaf_DER'First = 0
               and Leaf_DER'Last < X509.N32 (Max_Cert_DER)
               and X509.Spans_Valid (Leaf, Leaf_DER'Last)
               and Issuer_DER'First = 0
               and Issuer_DER'Last < X509.N32 (Max_Cert_DER)
               and X509.Spans_Valid (Issuer, Issuer_DER'Last)
               and Response'First = 0
               and Response'Length > 0
               and Response'Last < Max_OCSP_Response
               and Skew_Seconds <= 86_400;

   ----------------------------------------------------------------------------
   --  CRLs
   ----------------------------------------------------------------------------

   --  Check one parsed CRL. Rev_Insufficient when the CRL is not the
   --  issuer's (name / AKID mismatch), stale, lacks nextUpdate, is a delta
   --  or indirect CRL, reason-partitioned, or scoped by
   --  issuingDistributionPoint to certificates of the other kind (CA vs
   --  end-entity).
   procedure Check_CRL
     (Leaf_DER     : in     X509.Byte_Seq;
      Leaf         : in     X509.Certificate;
      Issuer_DER   : in     X509.Byte_Seq;
      Issuer       : in     X509.Certificate;
      CRL_DER      : in     X509.Byte_Seq;
      CRL          : in     X509.CRL.CRL_View;
      Now          : in     X509.Date_Time;
      Skew_Seconds : in     Natural;
      Result       :    out Revocation_Result;
      Require_PQ   : in     Boolean := False;
      PQ_Policy    : in     Post_Quantum_Policy := PQ_Preferred;
      Min_RSA_Bits : in     Natural := 2048)
   with Pre  => Leaf_DER'First = 0
                and Leaf_DER'Last < X509.N32 (Max_Cert_DER)
                and X509.Spans_Valid (Leaf, Leaf_DER'Last)
                and Issuer_DER'First = 0
                and Issuer_DER'Last < X509.N32 (Max_Cert_DER)
                and X509.Spans_Valid (Issuer, Issuer_DER'Last)
                and CRL_DER'First = 0
                and CRL_DER'Last < X509.N32 (Max_Evidence_Bytes)
                and X509.CRL.Is_Valid (CRL)
                and X509.CRL.Spans_Valid (CRL, CRL_DER'Last)
                and Skew_Seconds <= 86_400,
        Post => (if Result in Rev_Ok | Rev_Revoked then
                   X509.CRL.Has_Next_Update (CRL)
                   and then In_Window (Now, X509.CRL.This_Update (CRL),
                                       X509.CRL.Has_Next_Update (CRL),
                                       X509.CRL.Next_Update (CRL), Skew_Seconds));

   --  Run Check_CRL over a store: scans all CRLs so that any revoking CRL
   --  overrides a non-revoking CRL for the same issuer. Rev_Insufficient
   --  when no CRL decides.
   --
   --  RFC 5280 6.3.3 (f): a CRL need not be signed by the key that signed
   --  the certificate -- a CA may sign CRLs with a rollover key or a
   --  dedicated CRL-signing key carried in a self-issued certificate.
   --  When the leaf's issuer certificate does not verify a CRL, every
   --  pool and root certificate is tried as the CRL signer; one is accepted
   --  only if Check_CRL reaches a verdict with it AND that certificate
   --  validates to the same trust anchors as an RFC 5280 path in its own
   --  right (PKITS 4.4.19, 4.5.1/4/6, 4.6.15/17).
   procedure Check_CRLs
     (Leaf_DER     : in     X509.Byte_Seq;
      Leaf         : in     X509.Certificate;
      Issuer_DER   : in     X509.Byte_Seq;
      Issuer       : in     X509.Certificate;
      Store        : in     CRL_Store;
      Ints         : in     Cert_Pool;
      Int_Count    : in     Natural;
      Roots        : in     Root_Pool;
      Root_Count   : in     Natural;
      Now          : in     X509.Date_Time;
      Skew_Seconds : in     Natural;
      Result       :    out Revocation_Result;
      Require_PQ   : in     Boolean := False;
      PQ_Policy    : in     Post_Quantum_Policy := PQ_Preferred;
      Min_RSA_Bits : in     Natural := 2048)
   with Pre => Leaf_DER'First = 0
               and Leaf_DER'Last < X509.N32 (Max_Cert_DER)
               and X509.Spans_Valid (Leaf, Leaf_DER'Last)
               and Issuer_DER'First = 0
               and Issuer_DER'Last < X509.N32 (Max_Cert_DER)
               and X509.Spans_Valid (Issuer, Issuer_DER'Last)
               and Int_Count <= Max_Pool_Size
               and Root_Count <= Max_Root_Pool_Size
               and Skew_Seconds <= 86_400;

   ----------------------------------------------------------------------------
   --  Policy decision
   ----------------------------------------------------------------------------

   --  Proceed          continue the handshake.
   --  Fail_Revoked     alert certificate_revoked (44).
   --  Fail_Bad_Status  alert bad_certificate_status_response (113): the
   --                   stapled response is unusable, or must-staple and
   --                   nothing good was stapled.
   --  Fail_No_Evidence alert bad_certificate (42): Hard_Fail with no
   --                   usable evidence.
   type Decision is (Proceed, Fail_Revoked, Fail_Bad_Status, Fail_No_Evidence);

   --  Apply Config's revocation policy to the evidence at hand once the
   --  chain has been validated. Stapled (0 .. Stapled_Len - 1) is the
   --  stapled OCSPResponse DER (Stapled_Len = 0: none); Stapled_Too_Big
   --  says the server stapled something over the size cap. Evidence
   --  precedence: stapled OCSP, then CRLs. Every certificate below the
   --  trust anchor is evaluated: the leaf against the staple and then the
   --  CRLs, each intermediate (found by Find_Issuer from the leaf up)
   --  against the CRLs. Under Hard_Fail every one of them needs a verdict,
   --  so a chain with intermediates needs their CRLs attached; a staple
   --  alone only ever speaks for the leaf.
   procedure Evaluate
     (Policy              : in     Revocation_Policy;
      Staple_Asked        : in     Boolean;
      Allow_SHA1          : in     Boolean;
      Skew_Seconds        : in     Natural;
      CRLs                : in     CRL_Store_Access;
      Now                 : in     X509.Date_Time;
      Leaf_DER            : in     X509.Byte_Seq;
      Leaf                : in     X509.Certificate;
      Ints                : in     Cert_Pool;
      Int_Count           : in     Natural;
      Roots               : in     Root_Pool;
      Root_Count          : in     Natural;
      Stapled             : in     X509.Byte_Seq;
      Stapled_Len         : in     X509.N32;
      Stapled_Too_Big     : in     Boolean;
      Verdict             :    out Decision;
      Require_PQ          : in     Boolean := False;
      PQ_Policy           : in     Post_Quantum_Policy := PQ_Preferred;
      Use_Validated_Chain : in     Boolean := False;
      Validated_Anchor    : in     Natural := 0;
      Validated_Ints      : in     Validated_Int_Path := (others => 0);
      Validated_Int_Len   : in     Natural := 0;
      Min_RSA_Bits        : in     Natural := 2048)
   with Pre  => Leaf_DER'First = 0
                and then Leaf_DER'Last < X509.N32 (Max_Cert_DER)
                and then X509.Spans_Valid (Leaf, Leaf_DER'Last)
                and then Int_Count <= Max_Pool_Size
                and then Root_Count <= Max_Root_Pool_Size
                and then Stapled'First = 0
                and then Stapled'Last = Max_OCSP_Response - 1
                and then Stapled_Len <= Max_OCSP_Response
                and then Skew_Seconds <= 86_400
                and then (if Use_Validated_Chain then
                            Validated_Anchor < Root_Count
                            and then Roots (Validated_Anchor).Present
                            and then Validated_Int_Len <= Max_Validated_Chain_Ints
                            and then (for all K in 0 .. Validated_Int_Len - 1 =>
                                        Validated_Ints (K) < Int_Count
                                        and then Ints (Validated_Ints (K)).Present)),
        Post => (if Policy = Ignore then Verdict = Proceed)
                and then (if Policy = Hard_Fail
                            and then not Staple_Asked
                            and then CRLs = null
                          then Verdict = Fail_No_Evidence)
                and then (if Policy /= Ignore
                            and then Staple_Asked
                            and then X509.Must_Staple (Leaf)
                            and then not Stapled_Too_Big
                            and then Stapled_Len = 0
                          then Verdict = Fail_Bad_Status);

end SPARKTLS.Revocation;
