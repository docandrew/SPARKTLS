with SPARKNaCl; use SPARKNaCl;
with Interfaces; use Interfaces;
with X509;
with SPARKTLS.HS_Pool;
with SPARKTLS.Records;
with SPARKTLS.Handshake.Server_Msgs;
with SPARKTLS.Handshake.Certs;
with SPARKTLS_Reassembly;

--  TLS 1.3-specific handshake messages (RFC 8446 Section 4).
package SPARKTLS.Handshake.TLS13
  with SPARK_Mode => On
is
   pragma Unevaluated_Use_Of_Old (Allow);

   Max_Server_Hello : constant := 2048;   --  MLKEM1024 share: body up to ~1660

   --  RFC 8446 4.1.3: SHA-256 ("HelloRetryRequest"), the Random value that
   --  marks a HelloRetryRequest. One definition for the server (the HRR
   --  builder, and the rule that a real ServerHello.Random must differ)
   --  and the client (detection).
   HRR_Sentinel : constant Bytes_32 :=
     (16#CF#, 16#21#, 16#AD#, 16#74#, 16#E5#, 16#9A#, 16#61#, 16#11#,
      16#BE#, 16#1D#, 16#8C#, 16#02#, 16#1E#, 16#65#, 16#B8#, 16#91#,
      16#C2#, 16#A2#, 16#11#, 16#16#, 16#7A#, 16#BB#, 16#8C#, 16#5E#,
      16#07#, 16#9E#, 16#09#, 16#E2#, 16#C8#, 16#A8#, 16#33#, 16#9C#);
   Max_Cert_Msg     : constant := SPARKTLS.Handshake.Certs.Max_Cert_Msg;

   --  Build a Certificate message with leaf + intermediates from an Identity.
   --  With Staple, the leaf entry carries the identity's OCSP response as a
   --  status_request extension (RFC 8446 4.4.2.1, RFC 6066 8): the server
   --  passes the client's status_request offer, the client always False.
   --  Len = 0 when the message would not fit Result or the build arena.
   procedure Build_Certificate_Chain
     (Id            : in Identity;
      Staple        : in Boolean;
      Arena_Storage : in out Arena_Bytes;
      Result        : out Byte_Seq;
      Len           : out N32)
   with
     Pre =>
       Result'First = 0
       and Result'Last in 15 .. Max_Cert_Msg - 1
       and Id.NaCl_Cert_Len <= N32 (Max_Cert_DER)
       and Id.Int_Count <= Max_Pool_Size
       and (for all I in 0 .. Max_Pool_Size - 1 => Id.Ints (I).DER_Len <= X509.N32 (Max_Cert_DER)),
     Post => Len <= N32 (Result'Length);

   --  Build a CertificateVerify handshake message.
   --  Signs the transcript hash with the identity's private key.
   procedure Build_Certificate_Verify
     (Transcript_Hash : in Byte_Seq;
      Id              : in Identity;
      Sig_Algo_Wire   : in Maybe_Sig_Scheme;
      Role            : in TLS_Role;
      Sign            : in Sign_Fn;
      Arena_Storage   : in out Arena_Bytes;
      Result          : out Byte_Seq;
      Len             : out N32)
   with
     Pre =>
       Result'First = 0
       and then Result'Last in Max_CV_Msg_Len - 1 .. Max_Cert_Msg - 1
       and then Transcript_Hash'First = 0
       and then Transcript_Hash'Last in 31 | 47
       and then (if Sig_Algo_Wire in
                      Sig_RSA_PSS_SHA256 | Sig_RSA_PSS_SHA384 | Sig_RSA_PSS_SHA512
                 then Id.RSA_Mod_Len in 64 .. 512),
     Post => Len <= N32 (Result'Length);

   --  RFC 8446 4.4.2 TLS 1.3 Certificate parser. Replaces the
   --  hand-rolled cert chain walker that previously lived (in
   --  near-identical form) at the TLS 1.3 server's Wait_Client_Certificate
   --  arm and at the TLS 1.3 client's HT_Certificate dispatch.
   --
   --  Takes the COMPLETE handshake message bytes (4-byte HS header +
   --  body). Validates the wire structure via
   --  RFLX.TLS_Handshake.Certificate (cert_request_context length-prefixed
   --  + cert_list_length + sequence of CertificateEntry, each
   --  cert_data_length + cert_data + per-cert extensions). Each cert's
   --  DER bytes are then passed to X509.Parse  the wire-parsing and
   --  cert-content-parsing layers stay distinct.
   --
   --  On success: D.Peer_Leaf.Cert holds the leaf cert (if parseable),
   --  D.Peer_Leaf.DER + D.Peer_Leaf.DER_Len hold its DER bytes,
   --  HC.Peer_Ints (0 .. HC.Peer_Int_Count - 1) hold parseable
   --  intermediates, D.Peer_Leaf.Present reflects whether the leaf
   --  parsed AND `X509.Is_Valid` is true. OK := True.
   --
   --  On any wire-format error (malformed RFLX message, length-field
   --  mismatch): OK := False. D.Peer_Leaf.Present := False.
   --
   --  Per-cert X509.Parse failures and intermediate-pool-overflow
   --  do NOT set OK := False  that matches the prior hand-rolled
   --  behavior (let the caller decide what to do with an unparseable
   --  leaf based on D.Peer_Leaf.Present + chain-validation policy).
   --  Reject_Cert_Extensions: TLS 1.3 4.4.2 / BoGo
   --  SendUnknownExtensionOnCertificate-TLS13. Set True on the client
   --  side: the server MAY echo only per-cert extensions the client
   --  requested via the matching CH extension (status_request,
   --  signed_certificate_timestamp, etc.); we request none, so any
   --  non-empty entry is a fatal `unsupported_extension`. Set False
   --  on the server side: we tolerate extensions the client may have
   --  bundled (the server doesn't currently policy them).
   --
   --  Err is meaningful only when OK = False:
   --    Decode_Error            wire format malformed
   --    Unsupported_Extension   Reject_Cert_Extensions was --                             a cert entry carried non-empty
   --                             extensions.
   procedure Parse_Certificate_Chain_13
     (HC                     : in out Engaged_Context;
      D                      : in out SPARKTLS.HS_Pool.HS_Data;
      HS_Msg                 : in Byte_Seq;
      Reject_Cert_Extensions : in Boolean;
      --  Whether a status_request (stapled OCSP) extension is SOLICITED and
      --  may appear in a CertificateEntry. True on the client (it offered
      --  status_request); FALSE on the server parsing the CLIENT's cert,
      --  which never solicits extensions -- so a client cannot smuggle its
      --  own "good" OCSP staple in (SR audit: SendExtensionOnClientCertificate).
      Want_Staple            : in Boolean;
      OK                     : out Boolean;
      Err                    : out Error_Code)
   with
     Pre => HS_Msg'First = 0 and then HS_Msg'Length >= 4 and then HS_Msg'Length <= Max_Cert_Msg,
     Post =>
       HC.Client_HS.Counter = HC.Client_HS.Counter'Old
       and then Hash_Len (HC.Neg) = Hash_Len (HC.Neg'Old)
       and then (if HC.Cfg.Local'Old /= null then HC.Cfg.Local /= null)
       and then (if HC.Cfg.Local'Old /= null and then HC.Cfg.Local'Old.Has_Identity
                 then HC.Cfg.Local /= null and then HC.Cfg.Local.Has_Identity)
       and then (if HC.Cfg.Local'Old /= null
                   and then SPARKTLS.Handshake.Server_Msgs.Local_Config_Valid (HC.Cfg.Local'Old)
                 then
                   HC.Cfg.Local /= null
                   and then SPARKTLS.Handshake.Server_Msgs.Local_Config_Valid (HC.Cfg.Local))
       and then SPARKTLS_Reassembly.Used (D.Reasm) = SPARKTLS_Reassembly.Used (D.Reasm)'Old;
   --  RFC 8446 Section 4.1.3: ServerHello with key_share and
   --  supported_versions extensions. The suite type makes the TLS 1.3
   --  ownership explicit without a separate membership precondition.
   procedure Build_Server_Hello
     (Negotiated : in TLS13_Suite;
      HC         : in out Engaged_Context;
      Arena_Storage : in out Arena_Bytes;
      Result     : out Byte_Seq;
      Len        : out N32)
   with
     Pre =>
       Result'First = 0
       and then Result'Last in Max_Server_Hello - 1 .. N32'Last - 1,
     Post =>
       Len <= N32 (Result'Length)
       and then (if Len > 0 then Len >= 4)
       and then
         (if SPARKTLS.Handshake.Server_Msgs.Local_Config_Valid (HC.Cfg.Local'Old)
          then SPARKTLS.Handshake.Server_Msgs.Local_Config_Valid (HC.Cfg.Local))
       and then (if HC.Cfg.Local'Old /= null then HC.Cfg.Local /= null)
       and then (if HC.Cfg.Local'Old /= null and then HC.Cfg.Local'Old.Has_Identity
                 then HC.Cfg.Local /= null and then HC.Cfg.Local.Has_Identity);

   --  RFC 8446 Section 4.1.4: HelloRetryRequest. ServerHello layout with the
   --  sentinel Random, the negotiated suite, the echoed legacy_session_id
   --  (its real length) and exactly two extensions: key_share carrying the
   --  selected group and supported_versions naming TLS 1.3. Built through
   --  RecordFlux's Hello_Retry_Request message. Len = 0 when Negotiated is
   --  not a TLS 1.3 suite (a HelloRetryRequest exists only in TLS 1.3).
   procedure Build_HRR_Message
     (Negotiated : in Supported_Suite;
      Group      : in ECDHE_Group;
      HC         : in Engaged_Context;
      Result     : out Byte_Seq;
      Len        : out N32)
   with
     Pre  => Result'First = 0 and then Result'Last in Max_Server_Hello - 1 .. N32'Last - 1,
     Post => Len <= Max_Server_Hello and then (if Len > 0 then Len >= 4);

   --  RFC 8446 Section 4.3.1: EncryptedExtensions, including the
   --  negotiated ALPN and optional server_name acknowledgement.
   --  S is read-only here: the only session component this builder used
   --  to update (Negotiated_ALPN) is returned instead, so no frame facts
   --  need restating in a Post -- the caller stores it.
   procedure Build_Encrypted_Extensions
     (S               : in Session;
      Negotiated_ALPN : out Hostname_Buf;
      Arena_Storage   : in out Arena_Bytes;
      Result          : out Byte_Seq;
      Len             : out N32)
   with
     Pre => Result'First = 0 and then Result'Last in 271 .. N32'Last - 1,
     Post => Len in 6 .. N32 (Result'Length);

   --  RFC 8446 Section 4.3.2: CertificateRequest with an empty context
   --  and the supported TLS 1.3 signature schemes (honoring Verify_Sig_Algos
   --  when configured, and filtering by PQ_Policy).
   procedure Build_Certificate_Request
     (Arena_Storage         : in out Arena_Bytes;
      Result                : out Byte_Seq;
      Len                   : out N32;
      PQ_Policy             : in Post_Quantum_Policy := PQ_Preferred;
      Verify_Sig_Algos      : in Sig_Algo_List := (others => Scheme_None);
      Verify_Sig_Algo_Count : in Natural := 0)
   with
     Pre => Result'First = 0 and Result'Last in 47 .. 16#FFFF#
            and Verify_Sig_Algo_Count <= Max_Sig_Algos,
     Post => Len <= N32 (Result'Length);

   --  RFC 8446 Section 4.4.4: Finished contains 32 bytes of
   --  verify_data when the negotiated transcript hash is SHA-256.
   procedure Build_Finished
     (Verify_Data : in Bytes_32;
      Result      : out Byte_Seq;
      Len         : out N32)
   with
     Pre => Result'First = 0 and Result'Last < N32'Last and Result'Last >= 35,
     Post => Len = 36;
end SPARKTLS.Handshake.TLS13;
