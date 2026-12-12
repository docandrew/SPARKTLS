with SPARKTLS.HS_Pool;
with SPARKTLS.RFLX_Borrow;
with Interfaces;                    use Interfaces;
with SPARKNaCl;                     use SPARKNaCl;
with SPARKTLS_Reassembly;           use SPARKTLS_Reassembly;
with SPARKTLS_Reassembly_G;
with SPARKTLSCrypto.Hashing.SHA256; use SPARKTLSCrypto.Hashing.SHA256;
with SPARKTLSCrypto.Hashing.SHA384;
with SPARKTLSCrypto.Hashing.SHA512;
with SPARKNaCl.Hashing.SHA384;
with SPARKNaCl.Hashing.SHA512;
with SPARKNaCl.Cryptobox;
with SPARKNaCl.Scalar;
with SPARKTLS.Records;              use SPARKTLS.Records;
with SPARKTLS.Records.TLS12;
with SPARKTLS.Handshake;
with SPARKTLS.Handshake.Certs;
with SPARKTLS.Handshake.Server_Msgs;
with SPARKTLS.Handshake.TLS12;
with SPARKTLS.Key_Schedule_12;
with SPARKTLS.Tickets;
with SPARKTLS.State_Machine;
with SPARKTLS.RFLX_Bridge;
with RFLX.RFLX_Builtin_Types;
with RFLX.TLS_Handshake.TLS_1_2_Certificate_Request;
with SPARKTLS.Cert_Verify;          use SPARKTLS.Cert_Verify;
with SPARKTLSCrypto.P256.Point;
with SPARKTLSCrypto.P384.Point;
use SPARKTLSCrypto;
with X509;
with SPARKTLS_Transcript;
use type SPARKTLS_Transcript.Transcript_State;
use type X509.Certificate;

package body SPARKTLS.Server.TLS12
  with SPARK_Mode => On
is

   pragma Unevaluated_Use_Of_Old (Allow);
   use Handshake.TLS12;

   procedure Send_Alert_And_Error (S : in out Session; Err : Error_Code; Result : out Action)
   with
     Pre  => Alert_Desc (Err) /= 0 and Alert_Desc (Err) /= 90,
     Post =>
       S.State = Error_State
       and then not Has_Plaintext (S)
       and then Result in Has_Output | Error_Alert
       and then S.Role = S.Role'Old
       and then S.Negotiated_Suite = S.Negotiated_Suite'Old
       and then Error_Has_Alert (S.State, Output_Pending (S), S.Last_Error)
       and then (if Output_Pending (S) > 0 then S.Last_Error = Err);
   --  The former "alert always fits when there was room" conjunct is gone:
   --  Abort_Flight's frame does not export Write_Pos <= Write_Pos'Old, so it
   --  was unprovable, and no caller used it (server-tls13's Post never had it).

   procedure Send_Alert_And_Error (S : in out Session; Err : Error_Code; Result : out Action) is
      Dummy : N32;
   begin
      Abort_Flight (S);
      Records.Build_Plaintext_Alert (2, Alert_Desc (Err), S.Output, Dummy);
      --  When the output buffer is full, no alert byte hit the wire;
      --  collapse the recorded error to Unexpected_Message so the
      --  Error_Has_Alert ghost remains satisfied (RFC 8446 6 lets
      --  Unexpected_Message close silently).
      Enter_Error_State (S, (if Output_Pending (S) > 0 then Err else Unexpected_Message));
      Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
   end Send_Alert_And_Error;

   --  ----- RFC 5246 7.2.1 post-CCS encrypted alert helper ---------
   --  After the client has sent ChangeCipherSpec, RFC 5246 7.2.1
   --  requires further alerts to be sent encrypted under the
   --  established traffic keys. Sending a plaintext alert at this
   --  point is a protocol violation; strict TLS 1.2 clients reject
   --  it as unexpected_message.
   --
   --  Mirrors Send_Encrypted_Alert in server.adb (TLS 1.3 path)
   --  using Build_Alert_Record_12 with TLS 1.2 implicit IV +
   --  explicit sequence number.
   procedure Send_Encrypted_Alert_12 (S : in out Session; Err : Error_Code; Result : out Action)
   with
     Pre  => Alert_Desc (Err) /= 0 and then Alert_Desc (Err) /= 90,
     Post =>
       S.State = Error_State
       and S.Role = S.Role'Old
       and S.Last_Error = Err
       and not Has_Plaintext (S)
       and Result in Has_Output | Error_Alert;
   --  Error_Has_Alert is NOT in this Post  see
   --  matching note on Send_Encrypted_Alert in
   --  sparktls-server.adb. Call sites bridge to
   --  Pending > 0 via local pragma Assert.

   procedure Send_Encrypted_Alert_12 (S : in out Session; Err : Error_Code; Result : out Action) is
      Dummy : N32;
   begin
      Abort_Flight (S);
      Records.TLS12.Build_Alert_Record_12
        (Level       => 2,
         Desc        => Alert_Desc (Err),
         Keys        => S.Server_App,
         Implicit_IV => S.HC.Server_Write_IV_12,
         Output      => S.Output,
         Bytes_Out   => Dummy);
      --  After the alert: the record above is encrypted under the keys
      --  Enter_Error_State zeroes.
      Enter_Error_State (S, Err);
      Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
   end Send_Encrypted_Alert_12;

   --  Post-handshake encrypted fatal alert. Mirrors
   --  Send_Encrypted_Alert_12 but reads IV/seq from S-level state
   --  (HC has been freed once we entered Connected). For use in
   --  Process_Connected_12. Same "alerts after CCS MUST be
   --  encrypted" RFC 5246 7.2.1 / 7.2.2 constraint that the 2.8
   --  TLS 1.3 mTLS bypass exposed: a plaintext alert here lands as
   --  a bad record type on the peer and is silently dropped.
   procedure Send_Encrypted_Alert_Connected_12
     (S : in out Session; Err : Error_Code; Result : out Action)
   with
     Pre  => S.State not in Idle | Closed | Error_State,
     Post =>
       S.State = Error_State
       and then S.Last_Error = Err
       and then not Has_Plaintext (S)
       and then Result in Has_Output | Error_Alert
   is
      Dummy : N32;
   begin
      Abort_Flight (S);
      Records.TLS12.Build_Alert_Record_12
        (Level       => 2,
         Desc        => Alert_Desc (Err),
         Keys        => S.Server_App,
         Implicit_IV => S.Server_IV_12,
         Output      => S.Output,
         Bytes_Out   => Dummy);
      --  After the alert: the record above is encrypted under the keys
      --  Enter_Error_State zeroes.
      Enter_Error_State (S, Err);
      Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
   end Send_Encrypted_Alert_Connected_12;

   procedure Append_Transcript (HC : in out Engaged_Context; Data : Byte_Seq)
   with
     Pre  =>
       Data'Length > 0
       --  transcript-append bound
       and then Data'Last < N32'Last - 256,
     Post => HC.KE = HC.KE'Old
   is
   begin
      SPARKTLS_Transcript.Append (HC.TS, Data);
   end Append_Transcript;

   procedure Set_Server_Random_12 (HC : in out Handshake_Context; Random : in Bytes_32);

   procedure Set_Server_Random_12 (HC : in out Handshake_Context; Random : in Bytes_32) is
   begin
      HC.Server_Random := Random;
   end Set_Server_Random_12;

   ------------------------------------------------------------------
   --  Forward decl: full handshake state machine entry that the resume
   --  attempt may fall through to.
   procedure Build_Server_Flight_12_Full
     (S : in out Server_Session; Cfg : in Ready_Config; Result : out Action)
   with
     Pre  => S.Version = TLS_1_2 and then S.State = Wait_Client_Hello and then S.Role = Role_Server,
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready);
   --  No Role conjunct: S is Server_Session, so
   --  S.Role = Role_Server is the discriminant -- stating it
   --  would be a tautology carried in every VC of this body.

   --  Resumed-handshake server flight (RFC 5077 3.3 abbreviated).
   --  Caller has set HC.T12.Resuming + HC.Master_Secret_12 +
   --  S.Negotiated_Suite from the decrypted ticket. Emits
   --  SH â NST â CCS â encrypted Finished as one atomic flight,
   --  then transitions to Wait_Client_Finished to receive the
   --  client's CCS + Finished.
   procedure Build_Abbreviated_Server_Flight_12
     (S : in out Server_Session; Cfg : in Ready_Config; Result : out Action)
   with
     Pre =>
       S.Version = TLS_1_2
       and then S.HC.T12.Resuming
       and then S.Auth.PSK_Resumed
       and then S.HC.Cfg.Get_Active_TEK /= null
       and then S.HC.Cfg.Get_TEK_By_Id /= null
       and then S.HC.Cfg.Get_Time /= null
       and then S.HC.Cfg.TLS12_Ticket_Lifetime > 0
       and then (not S.HC.Cfg.Require_Client_Cert or else S.Auth.Resumed_Client_Auth)
       and then S.State = Wait_Client_Hello
       and then S.Role = Role_Server
       and then
         S.Negotiated_Suite
         in Suite_ECDHE_RSA_AES128_GCM_SHA256
          | Suite_ECDHE_RSA_AES256_GCM_SHA384
          | Suite_ECDHE_ECDSA_AES128_GCM_SHA256
          | Suite_ECDHE_ECDSA_AES256_GCM_SHA384
          | Suite_ECDHE_RSA_CHACHA20_SHA256
          | Suite_ECDHE_ECDSA_CHACHA20_SHA256,
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready);

   procedure Build_Server_Flight_12
     (S : in out Server_Session; Cfg : in Ready_Config; Result : out Action) is
   begin
      --  TEK rotation is NOT performed here. The library no longer holds
      --  ticket-encryption keys -- Config.Get_Active_TEK / Get_TEK_By_Id
      --  fetch them -- so key lifetime and rotation policy belong to the
      --  callback implementation, which is also the only party that knows
      --  whether keys are shared across threads, processes or nodes.

      --  FIPS mode: the TLS 1.2 key derivation is approved only with the
      --  Extended Master Secret (RFC 7627; FIPS 140-3 IG D.Q). A client
      --  that did not offer it is refused before any flight is built.
      if S.HC.Cfg.Algorithms = FIPS and then not S.HC.Use_EMS then
         Send_Alert_And_Error (S, Handshake_Failure, Result);
         return;
      end if;

      --  RFC 5077 3.4: if the client offered a non-empty session_ticket
      --  extension AND we have configured ticket-encryption keys, try
      --  to decrypt + resume. On success we run the abbreviated flight;
      --  on any failure (unknown Key_ID, tag mismatch, expiry, suite
      --  mismatch, etc.) we silently fall through to the full handshake
      --   RFC 5077 3.4 requires this: "If the server refuses to use
      --  the ticket, it SHOULD proceed with a full handshake."
      if S.HC.T12.Ticket_Offered
        --  >= Key_ID width, not merely > 0: Ticket_Key_ID reads a 4-byte
        --  prefix, and the peer chooses this length. A 1..3 byte ticket is
        --  malformed -- fall through to a full handshake per RFC 5077 3.4.
        and then S.HC.T12.Peer_Ticket_Len >= SPARKTLS.Tickets.Ticket_Key_ID_Size
        and then S.HC.T12.Peer_Ticket_Len <= Max_TLS12_Ticket_Len
        and then S.HC.Cfg.Get_Active_TEK /= null
        and then S.HC.Cfg.Get_TEK_By_Id /= null
        --  No clock or zero ticket lifetime => refuse to resume rather than
        --  honour a ticket of unknown age. Falls through to full handshake.
        and then S.HC.Cfg.Get_Time /= null
        and then S.HC.Cfg.TLS12_Ticket_Lifetime > 0
      then
         declare
            Plain     : SPARKTLS.Tickets.Ticket_Plain;
            OK        : Boolean;
            --  RFC 5077 5.6 expiry: with a clock callback we enforce
            --  Cfg.TLS12_Ticket_Lifetime as the hard maximum age. No
            --  clock â degrade to "no expiry check" (still safe
            --  because the encrypted ticket integrity is unaffected,
            --  but operators MUST supply Cfg.Get_Time in production).
            Now       : constant Unsigned_64 :=
              SPARKTLS.Tickets.To_Unix_Seconds (S.HC.Cfg.Get_Time.all);
            Max_Age   : constant Unsigned_32 := S.HC.Cfg.TLS12_Ticket_Lifetime;
            --  Fetch exactly the key the ticket names (O(1)), rather than
            --  trying every configured key in turn. A miss is not an error:
            --  RFC 5077 3.4 says fall through to a full handshake.
            Wanted_ID : constant Byte_Seq :=
              SPARKTLS.Tickets.Ticket_Key_ID
                (S.HC.T12.Peer_Ticket (0 .. S.HC.T12.Peer_Ticket_Len - 1));
            TEK       : Byte_Seq (0 .. 31) := (others => 0);
            TEK_Found : Boolean := False;
         begin
            S.HC.Cfg.Get_TEK_By_Id.all (Wanted_ID, TEK, TEK_Found);
            if not TEK_Found then
               OK := False;
            else
               SPARKTLS.Tickets.Decrypt_Ticket
                 (Ticket      => S.HC.T12.Peer_Ticket (0 .. S.HC.T12.Peer_Ticket_Len - 1),
                  TEK         => TEK,
                  Now         => Now,
                  Max_Age     => Max_Age,
                  Expect_Kind => SPARKTLS.Tickets.Kind_TLS12,
                  Plain       => Plain,
                  Status      => OK);
            end if;
            --  The ticket key has done its work; the ring keeps the
            --  live copy.
            pragma Warnings (GNATProve, Off, "statement has no effect");
            Sanitize (TEK);
            pragma Warnings (GNATProve, On, "statement has no effect");
            if OK
              and then
                S.Negotiated_Suite
                in Suite_ECDHE_RSA_AES128_GCM_SHA256
                 | Suite_ECDHE_RSA_AES256_GCM_SHA384
                 | Suite_ECDHE_ECDSA_AES128_GCM_SHA256
                 | Suite_ECDHE_ECDSA_AES256_GCM_SHA384
                 | Suite_ECDHE_RSA_CHACHA20_SHA256
                 | Suite_ECDHE_ECDSA_CHACHA20_SHA256
              and then Plain.Suite = Wire_Of (S.Negotiated_Suite)
            then
               --  RFC 7627 5.3: the original session used the
               --  extended master secret but this ClientHello does not
               --  offer it. The client has dropped EMS between sessions;
               --  the server MUST abort rather than resume or downgrade.
               if Plain.EMS and then not S.HC.Use_EMS then
                  pragma Warnings (GNATProve, Off, "statement has no effect");
                  Sanitize (Plain.Secret);
                  pragma Warnings (GNATProve, On, "statement has no effect");
                  Send_Alert_And_Error (S, Handshake_Failure, Result);
                  return;
               end if;

               --  Resume only when EMS state is unchanged (a client that
               --  newly offers EMS gets a full handshake, RFC 7627 5.3) and,
               --  when this listener requires client auth, the ticket says
               --  the original session was client-authenticated:
               --  an abbreviated handshake skips CertificateRequest, so an
               --  unauthenticated ticket would otherwise admit the peer.
               --  Anything else falls through to a full handshake, which
               --  RFC 5077 3.4 permits and which will request the cert.
               --  RFC 6066 3: "A server ... MUST NOT accept the request
               --  to resume the session if the server_name extension contains
               --  a different name. Instead, it proceeds with a full
               --  handshake." Compare the sealed SNI hash with this
               --  ClientHello's (zeros = none on either side).
               declare
                  Cur_SNI : SPARKTLS.Tickets.Bytes_32;
               begin
                  SPARKTLS.Tickets.Hash_Server_Name (S.HC.Peer_SNI, Cur_SNI);
               if Plain.EMS = S.HC.Use_EMS
                 and then Cur_SNI = Plain.SNI_Hash
                 and then (not S.HC.Cfg.Require_Client_Cert or else Plain.Client_Auth)
               then
                  --  Resume: install ticket's master_secret + force suite,
                  --  and carry the authenticated status into the ticket we
                  --  re-issue on this flight.
                  S.HC.Master_Secret_12 := Plain.Secret;
                  pragma Warnings (GNATProve, Off, "statement has no effect");
                  Sanitize (Plain.Secret);
                  pragma Warnings (GNATProve, On, "statement has no effect");
                  S.Negotiated_Suite := To_Suite (Plain.Suite);
                  S.HC.T12.Resuming := True;
                  S.HC.T12.Client_Authed := Plain.Client_Auth;
                  S.Auth.PSK_Resumed := True;
                  S.Auth.Resumed_Client_Auth := Plain.Client_Auth;
                  Build_Abbreviated_Server_Flight_12 (S, Cfg, Result);
                  return;
               end if;
               end;
            end if;
            --  Declined: the stack copy of the sealed secret goes.
            pragma Warnings (GNATProve, Off, "statement has no effect");
            Sanitize (Plain.Secret);
            pragma Warnings (GNATProve, On, "statement has no effect");
         end;
      end if;

      Build_Server_Flight_12_Full (S, Cfg, Result);
   end Build_Server_Flight_12;

   --  CertificateRequest (RFC 5246 7.4.4), fixed shape: rsa_sign +
   --  ecdsa_sign certificate types, the modern signature-algorithm list,
   --  empty certificate_authorities. Appends to the transcript and to the
   --  scratch flight; OK is False when the record does not fit.
   procedure Append_Cert_Request_12
     (HC      : in out Handshake_Context;
      Scratch : in out IO_Buffer;
      OK      : out Boolean)
   is
      Rec_Out              : N32;
      Cert_Type_RSA_Sign   : constant Byte := 16#01#;
      Cert_Type_ECDSA_Sign : constant Byte := 16#40#;
      Certificate_Types    : constant Byte_Seq (0 .. 1) :=
        (Cert_Type_RSA_Sign, Cert_Type_ECDSA_Sign);

      Sig_RSA_PKCS1_SHA256  : constant Unsigned_16 := 16#0401#;
      Sig_RSA_PKCS1_SHA384  : constant Unsigned_16 := 16#0501#;
      Sig_RSA_PKCS1_SHA512  : constant Unsigned_16 := 16#0601#;
      Sig_ECDSA_P256_SHA256 : constant Unsigned_16 := 16#0403#;
      Sig_ECDSA_P384_SHA384 : constant Unsigned_16 := 16#0503#;
      Sig_RSA_PSS_SHA256    : constant Unsigned_16 := 16#0804#;
      Sig_RSA_PSS_SHA384    : constant Unsigned_16 := 16#0805#;
      Sig_RSA_PSS_SHA512    : constant Unsigned_16 := 16#0806#;
      Sig_Ed25519           : constant Unsigned_16 := 16#0807#;

      function U16_Bytes (V : Unsigned_16) return Byte_Seq
      is ((0 => Byte (V / 256), 1 => Byte (V mod 256)));

      Signature_Algorithms : constant Byte_Seq :=
        U16_Bytes (Sig_RSA_PKCS1_SHA256)
        & U16_Bytes (Sig_RSA_PKCS1_SHA384)
        & U16_Bytes (Sig_RSA_PKCS1_SHA512)
        & U16_Bytes (Sig_ECDSA_P256_SHA256)
        & U16_Bytes (Sig_ECDSA_P384_SHA384)
        & U16_Bytes (Sig_RSA_PSS_SHA256)
        & U16_Bytes (Sig_RSA_PSS_SHA384)
        & U16_Bytes (Sig_RSA_PSS_SHA512)
        & U16_Bytes (Sig_Ed25519);

      CR_Body_Len             : constant N32 :=
        1 + N32 (Certificate_Types'Length)
        + 2 + N32 (Signature_Algorithms'Length)
        + 2;   --  ct_len(1)+types + sa_len(2)+algs + ca_len(2)+ca(0)
      CR_Buf                  : Byte_Seq (0 .. 4 + CR_Body_Len - 1) := (others => 0);

      package RBT  renames RFLX.RFLX_Builtin_Types;
      package CR12 renames RFLX.TLS_Handshake.TLS_1_2_Certificate_Request;
      use SPARKTLS.RFLX_Bridge;
      --  Inline scratch (no heap): the body is the fixed CR_Body_Len bytes.
      CR_Scratch : aliased RBT.Bytes (1 .. RBT.Index (CR_Body_Len)) := (others => 0);
      CR_Holder  : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
      Buf : RBT.Bytes_Ptr;
      Ctx : CR12.Context;
   begin
      pragma Assert (CR_Body_Len = 25);

      --  RFC 5246 7.4.4 body via RecordFlux: certificate_types +
      --  supported_signature_algorithms + empty certificate_authorities.
      SPARKTLS.RFLX_Borrow.Borrow (CR_Scratch, CR_Scratch'First, CR_Scratch'Last, CR_Holder, Buf);
      CR12.Initialize (Ctx, Buf);
      CR12.Set_Certificate_Types_Length
        (Ctx, RFLX.TLS_Handshake.TLS_1_2_CR_Cert_Types_Length (Certificate_Types'Length));
      CR12.Set_Certificate_Types (Ctx, To_RFLX (Certificate_Types));
      CR12.Set_Signature_Algorithms_Length
        (Ctx, RFLX.TLS_Handshake.TLS_1_2_CR_Sig_Algs_Length (Signature_Algorithms'Length));
      CR12.Set_Signature_Algorithms (Ctx, To_RFLX (Signature_Algorithms));
      CR12.Set_Certificate_Authorities_Length (Ctx, 0);
      CR12.Set_Certificate_Authorities_Empty (Ctx);
      CR12.Take_Buffer (Ctx, Buf);

      CR_Buf (0) := HS_Msg_Wire (HT_Certificate_Request);
      CR_Buf (1) := Byte (CR_Body_Len / 65536);
      CR_Buf (2) := Byte ((CR_Body_Len / 256) mod 256);
      CR_Buf (3) := Byte (CR_Body_Len mod 256);
      CR_Buf (4 .. 4 + CR_Body_Len - 1) := To_NaCl (Buf.all (1 .. RBT.Index (CR_Body_Len)));
      SPARKTLS.RFLX_Borrow.Discard (Buf);

      Append_Transcript (HC, CR_Buf);
      Records.Build_Handshake_Record (CR_Buf, Scratch, Rec_Out);
      OK := Rec_Out /= 0;
   end Append_Cert_Request_12;

   --  RFC 5246 7.4.1.4.1 signature-scheme negotiation for the server
   --  flight: pick the first client-offered scheme compatible with our
   --  local key (server preference list honored when configured; SHA-256
   --  default family when the client omitted the extension). Negotiated = 0
   --  means no acceptable scheme.
   procedure Negotiate_Sig_Algo_12
     (HC : in Handshake_Context; Cfg : in Ready_Config; Negotiated : out Maybe_Sig_Scheme)
   is
      Client_Sent_Recognized_Group : constant Boolean :=
        HC.Client_Supports_X25519 or else HC.Client_Supports_P256 or else HC.Client_Supports_P384;
      --  The identity's own scheme preferences replace Config's when set.
      Use_Id_Prefs : constant Boolean := Cfg.Local.Sign_Pref_Count > 0;
      Prefs        : constant Sig_Algo_List :=
        (if Use_Id_Prefs then Cfg.Local.Sign_Prefs else Cfg.Sign_Sig_Algos);
      Pref_Count   : constant Natural :=
        (if Use_Id_Prefs then Cfg.Local.Sign_Pref_Count else Cfg.Sign_Sig_Algo_Count);

      function Compatible_Local_Sig (Scheme : Maybe_Sig_Scheme) return Boolean
      with
        Post =>
          (if Compatible_Local_Sig'Result
           then Sig_Scheme_Has_Strong_Hash_RFC_5246_7_4_1_4_1 (Scheme))
      is
      begin
         case Cfg.Local.Sign_Algo is
            when Sign_RSA_PSS    =>
               return
                 Scheme
                 in Sig_RSA_PSS_SHA256
                  | Sig_RSA_PSS_SHA384
                  | Sig_RSA_PSS_SHA512
                  | Sig_RSA_PKCS1_SHA256
                  | Sig_RSA_PKCS1_SHA384
                  | Sig_RSA_PKCS1_SHA512;

            when Sign_ECDSA_P256 =>
               return
                 Scheme = Sig_ECDSA_P256_SHA256
                 and then (not Client_Sent_Recognized_Group or else HC.Client_Supports_P256);

            when Sign_ECDSA_P384 =>
               return
                 Scheme = Sig_ECDSA_P384_SHA384
                 and then (not Client_Sent_Recognized_Group or else HC.Client_Supports_P384);

            when Sign_Ed25519    =>
               return Scheme = Sig_Ed25519;

            when Sign_None | Sign_MLDSA_44 | Sign_MLDSA_65 | Sign_MLDSA_87 =>
               return False;
         end case;
      end Compatible_Local_Sig;
   begin
      Negotiated := Scheme_None;
      if HC.Peer_Sig_Algo_Count = 0 then
         --  RFC 5246 7.4.1.4.1: when client omits the
         --  signature_algorithms extension, the server uses a
         --  default. RFC 5246 specifies SHA-1, but SHA-1 is
         --  deprecated and we don't support it. Modern practice
         --  (OpenSSL, Go) is to default to SHA-256 with the
         --  cert's algorithm; if the server configured explicit
         --  signing preferences (Identity.Sign_Prefs or
         --  Config.Sign_Sig_Algos), honour them rather than
         --  bypassing the configured allowlist.
         if Pref_Count > 0 then
            for J in Sig_Algo_Index loop
               pragma
                 Loop_Invariant
                   (Negotiated = Scheme_None
                    or else Sig_Scheme_Has_Strong_Hash_RFC_5246_7_4_1_4_1 (Negotiated));
               exit when J >= Pref_Count;
               if Compatible_Local_Sig (Prefs (J)) then
                  Negotiated := Prefs (J);
                  exit;
               end if;
            end loop;
         else
            case Cfg.Local.Sign_Algo is
               when Sign_RSA_PSS    =>
                  Negotiated := Sig_RSA_PSS_SHA256;

               when Sign_ECDSA_P256 =>
                  if not Client_Sent_Recognized_Group or else HC.Client_Supports_P256 then
                     Negotiated := Sig_ECDSA_P256_SHA256;
                  end if;

               when Sign_ECDSA_P384 =>
                  if not Client_Sent_Recognized_Group or else HC.Client_Supports_P384 then
                     Negotiated := Sig_ECDSA_P384_SHA384;
                  end if;

               when Sign_Ed25519    =>
                  Negotiated := Sig_Ed25519;

               when Sign_None | Sign_MLDSA_44 | Sign_MLDSA_65 | Sign_MLDSA_87 =>
                  null;
            end case;
         end if;
         --  RFC 5246 7.4.1.4.1 strong-hash invariant: every value
         --  selected above is a SHA-256-or-stronger scheme.
         --  This pragma Assert pins the property; a future edit
         --  that introduces a SHA-1 default (e.g. 0x0201, 0x0202)
         --  would fail SPARK proof here.
         pragma
           Assert
             (Negotiated = Scheme_None
              or else Sig_Scheme_Has_Strong_Hash_RFC_5246_7_4_1_4_1 (Negotiated));
      elsif Pref_Count > 0 then
         for J in Sig_Algo_Index loop
            pragma
              Loop_Invariant
                (Negotiated_Sig_Algo_From_Offered_RFC_5246_7_4_1_4_1
                   (Negotiated, HC.Peer_Sig_Algos, HC.Peer_Sig_Algo_Count));
            exit when J >= Pref_Count;
            if Compatible_Local_Sig (Prefs (J))
              and then Sig_Scheme_In_List (Prefs (J), HC.Peer_Sig_Algos, HC.Peer_Sig_Algo_Count)
            then
               Negotiated := Prefs (J);
               exit;
            end if;
         end loop;
         pragma
           Assert
             (Negotiated_Sig_Algo_From_Offered_RFC_5246_7_4_1_4_1
                (Negotiated, HC.Peer_Sig_Algos, HC.Peer_Sig_Algo_Count));
      else
         for I in Natural range 0 .. HC.Peer_Sig_Algo_Count - 1 loop
            pragma
              Loop_Invariant
                (Negotiated_Sig_Algo_From_Offered_RFC_5246_7_4_1_4_1
                   (Negotiated, HC.Peer_Sig_Algos, HC.Peer_Sig_Algo_Count));
            declare
               Scheme : constant Maybe_Sig_Scheme := HC.Peer_Sig_Algos (I);
            begin
               case Cfg.Local.Sign_Algo is
                  when Sign_RSA_PSS    =>
                     --  An RSA key can sign with either PSS or
                     --  PKCS#1 v1.5 padding. RFC 5246 7.4.1.4.1 +
                     --  RFC 8446 4.2.3  accept any RSA scheme the
                     --  client offered. PSS preferred where both
                     --  are offered (the picking loop selects the
                     --  first match, so client ordering wins).
                     --  PKCS#1-SHA1 (0x0201) intentionally not
                     --  accepted  SHA-1 is deprecated.
                     if Scheme
                        in Sig_RSA_PSS_SHA256
                         | Sig_RSA_PSS_SHA384
                         | Sig_RSA_PSS_SHA512
                         | Sig_RSA_PKCS1_SHA256
                         | Sig_RSA_PKCS1_SHA384
                         | Sig_RSA_PKCS1_SHA512
                     then
                        Negotiated := Scheme;
                        exit;
                     end if;

                  when Sign_ECDSA_P256 =>
                     if Scheme = Sig_ECDSA_P256_SHA256
                       and then (not Client_Sent_Recognized_Group or else HC.Client_Supports_P256)
                     then
                        Negotiated := Scheme;
                        exit;
                     end if;

                  when Sign_ECDSA_P384 =>
                     if Scheme = Sig_ECDSA_P384_SHA384
                       and then (not Client_Sent_Recognized_Group or else HC.Client_Supports_P384)
                     then
                        Negotiated := Scheme;
                        exit;
                     end if;

                  when Sign_Ed25519    =>
                     if Scheme = Sig_Ed25519 then
                        Negotiated := Scheme;
                        exit;
                     end if;

                  when Sign_None | Sign_MLDSA_44 | Sign_MLDSA_65 | Sign_MLDSA_87 =>
                     null;
               end case;
            end;
         end loop;
         --  RFC 5246 7.4.1.4.1 / RFC 8446 4.2.3: post-loop the
         --  Negotiated scheme (if non-zero) is one the client
         --  offered. The loop invariant builds this incrementally:
         --  every iteration either exits with Negotiated set to
         --  HC.Peer_Sig_Algos(I), or leaves Negotiated unchanged.
         pragma
           Assert
             (Negotiated_Sig_Algo_From_Offered_RFC_5246_7_4_1_4_1
                (Negotiated, HC.Peer_Sig_Algos, HC.Peer_Sig_Algo_Count));
      end if;
   end Negotiate_Sig_Algo_12;

   procedure Build_Server_Flight_12_Full
     (S : in out Server_Session; Cfg : in Ready_Config; Result : out Action)
   is
      procedure Flight
        (S : in out Server_Session; Cfg : in Ready_Config; Result : out Action)
      with
        Pre  => S.State = Wait_Client_Hello and then S.Role = Role_Server,
        Post =>
          S.State not in Connected | Closing
          and then (if S.State = Error_State
                    then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
      is
         Rand_OK    : Boolean;
         Rec_Out    : N32;
         CR_OK      : Boolean;
         --  Atomic flight assembly: build every record into a scratch buffer
         --  first. We commit to S.Output only when the entire flight has
         --  been built and we know it fits, so the peer never observes a
         --  partial flight. (All four records here are plaintext, so the
         --  AEAD counter doesn't need rolling back on failure.)
      begin
         --  TLS 1.2 uses supported_groups (no key_share extension)
         if (S.HC.Client_Has_X25519 or S.HC.Client_Supports_X25519)
           and then Group_Allowed (S.HC.Cfg.Algorithms, Group_X25519)
         then
            S.HC.KE.Curve := Group_X25519;
            S.HC.KE.Negotiated := True;
         elsif S.HC.Client_Has_P256 or S.HC.Client_Supports_P256 then
            S.HC.KE.Curve := Group_Secp256r1;
            S.HC.KE.Negotiated := True;
         elsif S.HC.Client_Has_P384 or S.HC.Client_Supports_P384 then
            S.HC.KE.Curve := Group_Secp384r1;
            S.HC.KE.Negotiated := True;
         else
            Send_Alert_And_Error (S, Handshake_Failure, Result);
            return;
         end if;
         pragma Assert (S.HC.KE.Negotiated);

         --  The unversioned dispatcher commits the selected TLS 1.2 suite
         --  before entering this package.
         if S.Negotiated_Suite
            not in Suite_ECDHE_RSA_AES128_GCM_SHA256
                 | Suite_ECDHE_RSA_AES256_GCM_SHA384
                 | Suite_ECDHE_ECDSA_AES128_GCM_SHA256
                 | Suite_ECDHE_ECDSA_AES256_GCM_SHA384
                 | Suite_ECDHE_RSA_CHACHA20_SHA256
                 | Suite_ECDHE_ECDSA_CHACHA20_SHA256
         then
            --  No matching TLS 1.2 ECDHE+AEAD suite
            Send_Alert_And_Error (S, Handshake_Failure, Result);
            return;
         end if;

         --  Negotiate signature scheme: pick the first client-offered
         --  scheme that is compatible with our local key's signing
         --  algorithm. RSA-PKCS#1 v1.5 schemes (0x0401/0x0501/0x0601)
         --  would be valid in TLS 1.2 but we don't yet implement
         --  v1.5 *signing* in SPARKTLSCrypto.RSA  only verify  so
         --  we offer PSS only for RSA keys. Verify is supported, so
         --  client cert sigs in v1.5 are still accepted via the
         --  cert_verify path.
         declare
            Negotiated : Maybe_Sig_Scheme;
         begin
            Negotiate_Sig_Algo_12 (S.HC, Cfg, Negotiated);
            if Negotiated = Scheme_None then
               Send_Alert_And_Error (S, Handshake_Failure, Result);
               return;
            end if;
            S.HC.Negotiated_Sig_Algo := Negotiated;
         end;

         case S.HC.KE.Curve is
            when Group_X25519    =>
               Draw (Byte_Seq (S.HC.KE.Local_SK), Rand_OK);
               if not Rand_OK then
                  Send_Alert_And_Error (S, Entropy_Failure, Result);
                  return;
               end if;

            when Group_Secp256r1 =>
               SPARKTLS.Handshake.Draw_P256_Scalar (S.HC.KE.P256_SK, Rand_OK);
               if not Rand_OK then
                  Send_Alert_And_Error (S, Entropy_Failure, Result);
                  return;
               end if;

            when Group_Secp384r1 =>
               SPARKTLS.Handshake.Draw_P384_Scalar (S.HC.KE.P384_SK, Rand_OK);
               if not Rand_OK then
                  Send_Alert_And_Error (S, Entropy_Failure, Result);
                  return;
               end if;

            when others          =>
               null;
         end case;

         if Cfg.Require_ALPN and then not SPARKTLS.Handshake.Server_Msgs.Has_ALPN_Match (S.HC) then
            Send_Alert_And_Error (S, No_Application_Protocol, Result);
            return;
         end if;

         --  Decide whether a live TEK is available BEFORE emitting ServerHello
         --  so we never advertise session_ticket without a real sealing key.
         S.HC.T12.Ticket_Will_Issue := False;
         if S.HC.T12.Ticket_Offered
           and then Cfg.Get_Active_TEK /= null
           and then Cfg.Get_Time /= null
           and then Cfg.TLS12_Ticket_Lifetime > 0
         then
            declare
               Probe_ID  : Byte_Seq (0 .. 3) := (others => 0);
               Probe_TEK : Byte_Seq (0 .. 31) := (others => 0);
               Have_TEK  : Boolean := False;
            begin
               Cfg.Get_Active_TEK.all (Probe_ID, Probe_TEK, Have_TEK);
               pragma Warnings (GNATProve, Off, "statement has no effect");
               Sanitize (Probe_TEK);
               pragma Warnings (GNATProve, On, "statement has no effect");
               S.HC.T12.Ticket_Will_Issue := Have_TEK;
            end;
         end if;

         --  1. ServerHello
         --  Re-establish S.HC.Cfg facts locally: Build_Server_Hello_12's Pre
         --  names S.HC.Cfg (Handshake.TLS12 cannot see Server's Ready_Config),
         --  and the prover cannot link the Cfg copy back to S.HC.Cfg. Three
         --  null checks, semantically unreachable, fail closed.
         if S.HC.Cfg not in Ready_Config then
            Enter_Error_State (S, Internal_Error);
            Result := Error_Alert;
            return;
         end if;
         declare
            Hello_Buf : Byte_Seq (0 .. Max_Server_Hello_12 - 1);
            Hello_Len : N32;
         begin
            Build_Server_Hello_12 (S.Negotiated_Suite, S.Negotiated_ALPN, S.HC, Hello_Buf, Hello_Len);
            pragma Assert (S.Role = Role_Server);
            if Hello_Len = 0 then
               Send_Alert_And_Error
                 (S, (if S.HC.Ext_Parse_Err = Entropy_Failure then Entropy_Failure else Internal_Error), Result);
               return;
            end if;
            Append_Transcript (S.HC, Hello_Buf (0 .. Hello_Len - 1));
            Records.Build_Handshake_Record (Hello_Buf (0 .. Hello_Len - 1), S.Output, Rec_Out);
            if Rec_Out = 0 then
               Send_Alert_And_Error (S, Insufficient_Buffer, Result);
               return;
            end if;
         end;

         --  2. Certificate (TLS 1.2 format)
         declare
            Cert_Buf : Byte_Seq (0 .. Max_Record_Plaintext - 1);
            Cert_Len : N32;
         begin
            Build_Certificate_Chain_12 (Cfg.Local.all, Cert_Buf, Cert_Len);
            if Cert_Len > 0 then
               Append_Transcript (S.HC, Cert_Buf (0 .. Cert_Len - 1));
               Records.Build_Handshake_Record (Cert_Buf (0 .. Cert_Len - 1), S.Output, Rec_Out);
               if Rec_Out = 0 then
                  Send_Alert_And_Error (S, Insufficient_Buffer, Result);
                  return;
               end if;
            end if;
         end;

         --  2b. CertificateStatus (RFC 6066 8): only when ServerHello echoed
         --  status_request, which Build_Server_Hello_12 does only for a
         --  staple that fits one handshake fragment.
         if S.HC.T12.Server_Will_Staple then
            declare
               Status_Buf : Byte_Seq (0 .. Max_Certificate_Status_12 - 1);
               Status_Len : N32;
            begin
               Build_Certificate_Status_12 (Cfg.Local.all, Status_Buf, Status_Len);
               if Status_Len = 0 or else Status_Len > Max_Fragment then
                  Send_Alert_And_Error (S, Internal_Error, Result);
                  return;
               end if;
               Append_Transcript (S.HC, Status_Buf (0 .. Status_Len - 1));
               Records.Build_Handshake_Record (Status_Buf (0 .. Status_Len - 1), S.Output, Rec_Out);
               if Rec_Out = 0 then
                  Send_Alert_And_Error (S, Insufficient_Buffer, Result);
                  return;
               end if;
            end;
         end if;

         --  3. ServerKeyExchange
         declare
            SKE_Buf : Byte_Seq (0 .. Max_Server_Key_Exchange - 1);
            SKE_Len : N32;
         begin
            pragma Assert (S.HC.KE.Negotiated);
            Build_Server_Key_Exchange (S.HC, Cfg.Local.all, Cfg.Sign, SKE_Buf, SKE_Len);
            --  An ECDHE suite was negotiated (KE.Negotiated), so a
            --  ServerKeyExchange is mandatory here. A zero length means the
            --  signature step failed closed (RSA verify-after-sign mismatch,
            --  ECDSA nonce point off-curve, identity shape mismatch). That is
            --  a local failure and must abort the handshake with our own
            --  alert; continuing the flight without the message would hand
            --  the peer a malformed flight and misattribute the fault to it.
            if SKE_Len = 0 then
               Send_Alert_And_Error (S, Internal_Error, Result);
               return;
            end if;
            Append_Transcript (S.HC, SKE_Buf (0 .. SKE_Len - 1));
            Records.Build_Handshake_Record (SKE_Buf (0 .. SKE_Len - 1), S.Output, Rec_Out);
            if Rec_Out = 0 then
               Send_Alert_And_Error (S, Insufficient_Buffer, Result);
               return;
            end if;
         end;

         --  4. CertificateRequest (optional client auth)
         if Cfg.Request_Client_Cert then
            Append_Cert_Request_12 (S.HC, S.Output, CR_OK);
            if not CR_OK then
               Send_Alert_And_Error (S, Insufficient_Buffer, Result);
               return;
            end if;
         end if;

         pragma Assert_And_Cut (S.State = Wait_Client_Hello and then S.Role = Role_Server);

         --  5. ServerHelloDone
         declare
            Done_Buf : Byte_Seq (0 .. 3);
            Done_Len : N32;
         begin
            Build_Server_Hello_Done (Done_Buf, Done_Len);
            Append_Transcript (S.HC, Done_Buf (0 .. Done_Len - 1));
            Records.Build_Handshake_Record (Done_Buf (0 .. Done_Len - 1), S.Output, Rec_Out);
            if Rec_Out = 0 then
               Send_Alert_And_Error (S, Insufficient_Buffer, Result);
               return;
            end if;
         end;

         --  Atomic commit: full flight built. If it fits in S.Output, copy
         --  in one shot; otherwise abort without touching S.Output.

         pragma Assert (S.Role = Role_Server);
         declare
            Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
              (Role        => Role_Server,
               Version     => TLS_1_2,
               PSK_Resumed => False,
               others      => <>);
            Next_St : Connection_State;
            SM_OK   : Boolean;
         begin
            SPARKTLS.State_Machine.Guard_Transition
              (From       => S.State,
               Event      => SPARKTLS.State_Machine.Ev_Client_Hello,
               Level      => S.Enc_Level,
               Ctx        => Ctx,
               Reasm_Used => 0,
               Next       => Next_St,
               OK         => SM_OK);
            if not SM_OK or else Next_St /= Server_Hello_Sent then
               Send_Alert_And_Error (S, Unexpected_Message, Result);
               return;
            end if;
         end;
         S.State := Server_Hello_Sent;
         Result := (if Output_Pending (S) > 0 then Has_Output else Need_Input);
      end Flight;

   begin
      Begin_Flight (S);
      Flight (S, Cfg, Result);
      End_Flight (S, Failed => Result = Error_Alert or else State (S) = Error_State);
   end Build_Server_Flight_12_Full;

   ------------------------------------------------------------------
   --  Derive AEAD keys / IVs from an already-set HC.Master_Secret_12.
   --  Used by the abbreviated (resumed) TLS 1.2 handshake: master_secret
   --  comes from the RFC 5077 ticket plaintext, not from ECDHE. Mirrors
   --  the back half of Derive_Keys_12 (the Expand_Keys + S.Server_App
   --  assignments) without the master-secret PRF step.
   procedure Derive_Keys_Resumed_12 (S : in out Session; Cfg : in Ready_Config)
   with
     Pre  =>
         S.Negotiated_Suite
         in Suite_ECDHE_RSA_AES128_GCM_SHA256
          | Suite_ECDHE_RSA_AES256_GCM_SHA384
          | Suite_ECDHE_ECDSA_AES128_GCM_SHA256
          | Suite_ECDHE_ECDSA_AES256_GCM_SHA384
          | Suite_ECDHE_RSA_CHACHA20_SHA256
          | Suite_ECDHE_ECDSA_CHACHA20_SHA256,
     Post =>
       S.State = S.State'Old
       and then S.Role = S.Role'Old
       and then S.Negotiated_Suite = S.Negotiated_Suite'Old
       and then S.Server_App.Counter = 0
   is
      use Key_Schedule_12;
      Use_384 : constant Boolean :=
        S.Negotiated_Suite
        in Suite_ECDHE_RSA_AES256_GCM_SHA384 | Suite_ECDHE_ECDSA_AES256_GCM_SHA384;
      Key_Len : constant N32 :=
        (if S.Negotiated_Suite
            in Suite_ECDHE_RSA_AES128_GCM_SHA256 | Suite_ECDHE_ECDSA_AES128_GCM_SHA256
         then 16
         else 32);
      IV_Len  : constant N32 :=
        (if S.Negotiated_Suite
            in Suite_ECDHE_RSA_CHACHA20_SHA256 | Suite_ECDHE_ECDSA_CHACHA20_SHA256
         then 12
         else 4);
      CK      : Byte_Seq (0 .. Key_Len - 1);
      SK      : Byte_Seq (0 .. Key_Len - 1);
      CI      : Byte_Seq (0 .. 11) := (others => 0);
      SI      : Byte_Seq (0 .. 11) := (others => 0);
   begin
      Expand_Keys_12
        (CK,
         SK,
         CI,
         SI,
         S.HC.Master_Secret_12,
         S.HC.Server_Random,
         S.HC.Client_Random,
         Key_Len,
         IV_Len,
         Use_384);
      declare
         Int_Suite : constant Supported_Suite :=
           (case S.Negotiated_Suite is
              when Suite_ECDHE_RSA_AES128_GCM_SHA256 | Suite_ECDHE_ECDSA_AES128_GCM_SHA256 =>
                Suite_AES_128_GCM_SHA256,
              when Suite_ECDHE_RSA_AES256_GCM_SHA384 | Suite_ECDHE_ECDSA_AES256_GCM_SHA384 =>
                Suite_AES_256_GCM_SHA384,
              when others                                                                  =>
                Suite_CHACHA20_POLY1305_SHA256);
      begin
         SPARKTLSCrypto.AES_GCM.Clear (S.Write_GCM);
         S.Write_GCM_Prepared := False;
         S.Write_Key_Epoch := S.Write_Key_Epoch + 1;
         S.Client_App :=
           (Key => (others => 0), IV => (others => 0), Counter => 0, Suite => Int_Suite);
         S.Client_App.Key (0 .. Key_Len - 1) := CK;
         S.Server_App :=
           (Key => (others => 0), IV => (others => 0), Counter => 0, Suite => Int_Suite);
         S.Server_App.Key (0 .. Key_Len - 1) := SK;
      end;
      S.HC.Client_Write_IV_12 := CI;
      S.HC.Server_Write_IV_12 := SI;
      S.Exporter_Secret := S.HC.Master_Secret_12;
      S.Exporter_Secret_Len := 48;
      S.Exporter_Client_Random := S.HC.Client_Random;
      S.Exporter_Server_Random := S.HC.Server_Random;
   end Derive_Keys_Resumed_12;

   ------------------------------------------------------------------
   --  Build the abbreviated (resumed) server flight: SH â NST â
   --  CCS â encrypted Finished. Caller has already restored
   --  HC.Master_Secret_12 + forced S.Negotiated_Suite from the ticket.
   ------------------------------------------------------------------
   --  Server Finished handshake message (RFC 5246 7.4.9) over the current
   --  transcript. FB must span 0 .. Finished_12_Total_Len - 1 or more.
   procedure Build_Server_Finished_12
     (TS      : in SPARKTLS_Transcript.Transcript_State;
      Master  : in Bytes_48;
      Use_384 : in Boolean;
      FB      : out Byte_Seq;
      FL      : out N32)
   is
      use Key_Schedule_12;
      TH  : Digest;
      TH4 : SPARKNaCl.Hashing.SHA384.Digest;
   begin
      if Use_384 then
         SPARKTLS_Transcript.Current_384 (TS, TH4);
         Prove_Server_Finished_Label;
         pragma Assert (Valid_Finished_Label (Label_Server_Finished));
         pragma Assert (TH4'Length = 48);
         declare
            TH_Bytes : constant Byte_Seq (0 .. 47) := Byte_Seq (TH4);
         begin
            pragma Assert (TH_Bytes'First = 0);
            pragma Assert (TH_Bytes'Last = 47);
            pragma Assert (TH_Bytes'Length = 48);
            pragma Assert (TH_Bytes'Length = 32 or else TH_Bytes'Length = 48);
            Handshake.TLS12.Build_Finished_12
              (Master, Label_Server_Finished, TH_Bytes, True, FB, FL);
         end;
      else
         SPARKTLS_Transcript.Current_256 (TS, TH);
         Prove_Server_Finished_Label;
         pragma Assert (Valid_Finished_Label (Label_Server_Finished));
         pragma Assert (TH'Length = 32);
         declare
            TH_Bytes : constant Byte_Seq (0 .. 31) := Byte_Seq (TH);
         begin
            pragma Assert (TH_Bytes'First = 0);
            pragma Assert (TH_Bytes'Last = 31);
            pragma Assert (TH_Bytes'Length = 32);
            pragma Assert (TH_Bytes'Length = 32 or else TH_Bytes'Length = 48);
            Handshake.TLS12.Build_Finished_12
              (Master, Label_Server_Finished, TH_Bytes, False, FB, FL);
         end;
      end if;
      pragma Assert (FL = Finished_12_Total_Len);
   end Build_Server_Finished_12;

   --  Resumed-flight NewSessionTicket (RFC 5077 3.3: MUST re-issue when
   --  session_ticket was advertised in the abbreviated ServerHello). Seals
   --  the restored master secret under the caller-supplied active TEK with
   --  a fresh nonce, appends to transcript and scratch flight. OK is False
   --  when the message or record does not fit.
   procedure Issue_Resumed_NST_12
     (S       : in out Session;
      Cfg     : in Ready_Config;
      Key_ID  : in SPARKTLS.Tickets.Bytes_4;
      TEK     : in SPARKTLS.Tickets.Bytes_32;
      OK      : out Boolean;
      Err     : out Error_Code)
   with
     Pre =>
       S.Negotiated_Suite in TLS12_Suite
       and then Cfg.Get_Time /= null
       and then Cfg.TLS12_Ticket_Lifetime > 0,
     Post => S.State = S.State'Old
   is
      Nonce_Buf   : Byte_Seq (0 .. 11) := (others => 0);
      Plain       : SPARKTLS.Tickets.Ticket_Plain;
      Ticket_Buf  : Byte_Seq (0 .. 255) := (others => 0);
      Ticket_Len  : N32;
      NST_Buf     : Byte_Seq (0 .. 271) := (others => 0);
      NST_Total   : N32;
      NST_Rec_Out : N32;
      Rand_OK     : Boolean;
   begin
      OK := False;
      Err := Insufficient_Buffer;   --  the only other way to fail below
      Draw (Nonce_Buf, Rand_OK);
      if not Rand_OK then
         Err := Entropy_Failure;   --  no nonce, no ticket
         return;
      end if;
      Plain.Secret := S.HC.Master_Secret_12;
      Plain.Secret_Len := 48;
      Plain.Kind := SPARKTLS.Tickets.Kind_TLS12;
      Plain.Suite := Wire_Of (S.Negotiated_Suite);
      --  Seal the session's EMS state and client-auth status. On the
      --  abbreviated path both were carried in from the ticket we resumed
      --  (the gate only resumes when EMS matches the new ClientHello).
      Plain.EMS := S.HC.Use_EMS;
      Plain.Client_Auth := S.HC.T12.Client_Authed;
      --  Bind the SNI (RFC 6066 3). TLS 1.2 never resumes across
      --  names, so Across_Names stays False; Age_Add is a 1.3 concept.
      SPARKTLS.Tickets.Hash_Server_Name (S.HC.Peer_SNI, Plain.SNI_Hash);

      Plain.Created_At :=
        (if Cfg.Get_Time /= null
         then SPARKTLS.Tickets.To_Unix_Seconds (Cfg.Get_Time.all)
         else 0);

      Plain.SID_Len := 0;
      Plain.SID := (others => 0);

      SPARKTLS.Tickets.Encrypt_Ticket
        (Plain      => Plain,
         Key_ID     => Key_ID,
         TEK        => TEK,
         Nonce      => SPARKTLS.Tickets.Bytes_12 (Nonce_Buf),
         Ticket     => Ticket_Buf,
         Ticket_Len => Ticket_Len);
      --  Sealed; the plaintext copy of the master secret goes.
      pragma Warnings (GNATProve, Off, "statement has no effect");
      Sanitize (Plain.Secret);
      pragma Warnings (GNATProve, On, "statement has no effect");

      SPARKTLS.Handshake.TLS12.Build_New_Session_Ticket_12
        (Lifetime_Hint => Cfg.TLS12_Ticket_Lifetime,
         Ticket        => Ticket_Buf (0 .. Ticket_Len - 1),
         Result        => NST_Buf,
         Len           => NST_Total);

      if NST_Total = 0 then
         return;
      end if;

      Append_Transcript (S.HC, NST_Buf (0 .. NST_Total - 1));
      Records.Build_Handshake_Record (NST_Buf (0 .. NST_Total - 1), S.Output, NST_Rec_Out);

      if NST_Rec_Out = 0 then
         return;
      end if;

      OK := True;
      Err := No_Error;
   end Issue_Resumed_NST_12;

   procedure Build_Abbreviated_Server_Flight_12
     (S : in out Server_Session; Cfg : in Ready_Config; Result : out Action)
   is
      --  Not inlined for proof (analyzed on its own): restate the outer
      --  precondition so the calls inside see the same facts.
      procedure Flight
        (S : in out Server_Session; Cfg : in Ready_Config; Result : out Action)
      with
        Pre =>
          S.State = Wait_Client_Hello
          and then S.Role = Role_Server
          and then
            S.Negotiated_Suite
            in Suite_ECDHE_RSA_AES128_GCM_SHA256
             | Suite_ECDHE_RSA_AES256_GCM_SHA384
             | Suite_ECDHE_ECDSA_AES128_GCM_SHA256
             | Suite_ECDHE_ECDSA_AES256_GCM_SHA384
             | Suite_ECDHE_RSA_CHACHA20_SHA256
             | Suite_ECDHE_ECDSA_CHACHA20_SHA256,
        Post =>
          S.State not in Connected | Closing
          and then (if S.State = Error_State
                    then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
      is
         use Key_Schedule_12;
         use type SPARKTLS.Tickets.Bytes_4;
         Rec_Out       : N32;
         Use_384       : constant Boolean :=
           S.Negotiated_Suite
           in Suite_ECDHE_RSA_AES256_GCM_SHA384 | Suite_ECDHE_ECDSA_AES256_GCM_SHA384;
         --  Sealing key comes from the caller's store, not from Config.
         --  Filled by Get_Active_TEK below; if the callback reports no key
         --  we simply do not issue a ticket.
         Active_Key_ID : Byte_Seq (0 .. 3) := (others => 0);
         Active_TEK    : Byte_Seq (0 .. 31) := (others => 0);
         Have_TEK      : Boolean := False;
         NST_OK        : Boolean;
         NST_Err       : Error_Code;
      begin
         --  Get_Time /= null for the same reason as the full flight: an
         --  unexpirable ticket is worse than no ticket. Have_TEK stays
         --  False, which gates both the SH session_ticket echo and NST.
         S.HC.T12.Ticket_Will_Issue := False;
         if Cfg.Get_Active_TEK /= null
           and then Cfg.Get_Time /= null
           and then Cfg.TLS12_Ticket_Lifetime > 0
         then
            Cfg.Get_Active_TEK.all (Active_Key_ID, Active_TEK, Have_TEK);
            S.HC.T12.Ticket_Will_Issue := Have_TEK;
         end if;
         --  Mirror the full-flight setup that Build_Server_Flight_12_Full
         --  did before we diverted. We don't pick a group (no ECDHE), we
         --  don't pick a signature scheme (no SKE), but we DO need the
         --  Negotiated_Sig_Algo to be cleared so Build_Server_Hello_12
         --  doesn't try to echo a stale value.
         S.HC.Negotiated_Sig_Algo := Scheme_None;

         --  Fresh server random (32 bytes).
         declare
            Server_Random : Bytes_32;
            Rand_OK       : Boolean;
         begin
            Draw (Byte_Seq (Server_Random), Rand_OK);
            if not Rand_OK then
               pragma Warnings (GNATProve, Off, "statement has no effect");
               Sanitize (Active_TEK);
               pragma Warnings (GNATProve, On, "statement has no effect");
               Send_Alert_And_Error (S, Entropy_Failure, Result);
               return;
            end if;
            Set_Server_Random_12 (S.HC, Server_Random);
         end;

         if Cfg.Require_ALPN and then not SPARKTLS.Handshake.Server_Msgs.Has_ALPN_Match (S.HC) then
            pragma Warnings (GNATProve, Off, "statement has no effect");
            Sanitize (Active_TEK);
            pragma Warnings (GNATProve, On, "statement has no effect");
            Send_Alert_And_Error (S, No_Application_Protocol, Result);
            return;
         end if;

         --  1. ServerHello (with empty session_ticket ext iff Have_TEK).
         declare
            Hello_Buf : Byte_Seq (0 .. Max_Server_Hello_12 - 1);
            Hello_Len : N32;
         begin
            if S.HC.Cfg not in Ready_Config then
               pragma Warnings (GNATProve, Off, "statement has no effect");
               Sanitize (Active_TEK);
               pragma Warnings (GNATProve, On, "statement has no effect");
               Enter_Error_State (S, Internal_Error);
               Result := Error_Alert;
               return;
            end if;
            Build_Server_Hello_12 (S.Negotiated_Suite, S.Negotiated_ALPN, S.HC, Hello_Buf, Hello_Len);
            if Hello_Len = 0 then
               pragma Warnings (GNATProve, Off, "statement has no effect");
               Sanitize (Active_TEK);
               pragma Warnings (GNATProve, On, "statement has no effect");
               Send_Alert_And_Error
                 (S, (if S.HC.Ext_Parse_Err = Entropy_Failure then Entropy_Failure else Internal_Error), Result);
               return;
            end if;
            Append_Transcript (S.HC, Hello_Buf (0 .. Hello_Len - 1));
            Records.Build_Handshake_Record (Hello_Buf (0 .. Hello_Len - 1), S.Output, Rec_Out);
            if Rec_Out = 0 then
               pragma Warnings (GNATProve, Off, "statement has no effect");
               Sanitize (Active_TEK);
               pragma Warnings (GNATProve, On, "statement has no effect");
               Send_Alert_And_Error (S, Insufficient_Buffer, Result);
               return;
            end if;
         end;

         --  2. Derive AEAD keys (no master-secret PRF  restored from
         --     ticket; just expand to traffic keys + IVs).
         Derive_Keys_Resumed_12 (S, Cfg);

         --  3. NewSessionTicket (re-issued under our active TEK with a
         --     fresh nonce), ONLY when Have_TEK = True (never seal under an
         --     all-zero TEK).
         if Have_TEK then
            Issue_Resumed_NST_12
              (S,
               Cfg,
               SPARKTLS.Tickets.Bytes_4 (Active_Key_ID),
               SPARKTLS.Tickets.Bytes_32 (Active_TEK),
               NST_OK,
               NST_Err);
            pragma Warnings (GNATProve, Off, "statement has no effect");
            Sanitize (Active_TEK);
            pragma Warnings (GNATProve, On, "statement has no effect");

            if not NST_OK then
               Send_Alert_And_Error (S, NST_Err, Result);
               return;
            end if;
         else
            pragma Warnings (GNATProve, Off, "statement has no effect");
            Sanitize (Active_TEK);
            pragma Warnings (GNATProve, On, "statement has no effect");
         end if;

         --  4. ChangeCipherSpec (plaintext, content type 20).
         declare
            CCS_Out : N32;
         begin
            Records.Build_CCS_Record (S.Output, CCS_Out);
            if CCS_Out = 0 then
               Send_Alert_And_Error (S, Insufficient_Buffer, Result);
               return;
            end if;
         end;

         --  5. Server Finished (encrypted with the just-derived app keys).
         declare
            FB : Byte_Seq (0 .. Finished_12_Total_Len - 1);
            FL : N32;
            EO : N32;
         begin
            Build_Server_Finished_12 (S.HC.TS, S.HC.Master_Secret_12, Use_384, FB, FL);

            --  Append server Finished plaintext to transcript so the
            --  client's expected Finished hash (which covers up to
            --  server Finished) matches.
            Append_Transcript (S.HC, FB (0 .. FL - 1));

            Records.TLS12.Build_Encrypted_Record_12
              (FB (0 .. FL - 1), 16#16#, S.Server_App, S.HC.Server_Write_IV_12, S.Output, EO);
            --  No counter rewind on the failure paths below: both are fatal
            --  (Error_State), so the advanced counter is never used again --
            --  and a burned nonce STAYS burned, rather than relying on the
            --  discarded S.Output ciphertext never leaking.
            if EO = 0 then
               Send_Alert_And_Error (S, Insufficient_Buffer, Result);
               return;
            end if;
         end;

         --  Atomic commit.

         --  Mirror state into Session record. The sequence counters no
         --  longer need mirroring: they live INSIDE S.Server_App /
         --  S.Client_App, which are already Session state -- the
         --  handshake-to-connected counter handoff is gone by construction.
         S.Client_IV_12 := S.HC.Client_Write_IV_12;
         S.Server_IV_12 := S.HC.Server_Write_IV_12;

         --  Mark CKE-received so the existing Process_Client_CCS_12 /
         --  Process_Client_Finished_12 state-check predicates don't
         --  trip on the missing ClientKeyExchange (abbreviated flow).
         S.HC.CKE_Received_12 := True;

         --  Server flight is on the wire; await client CCS + Finished.
         declare
            Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
              (Role        => Role_Server,
               Version     => TLS_1_2,
               PSK_Resumed => True,
               others      => <>);
            Next_St : Connection_State;
            SM_OK   : Boolean;
         begin
            SPARKTLS.State_Machine.Guard_Transition
              (From       => S.State,
               Event      => SPARKTLS.State_Machine.Ev_Client_Hello,
               Level      => S.Enc_Level,
               Ctx        => Ctx,
               Reasm_Used => 0,
               Next       => Next_St,
               OK         => SM_OK);
            if not SM_OK or else Next_St /= Wait_Client_Finished then
               Send_Alert_And_Error (S, Unexpected_Message, Result);
               return;
            end if;
         end;
         S.State := Wait_Client_Finished;
         Result := (if Output_Pending (S) > 0 then Has_Output else Need_Input);
      end Flight;

   begin
      Begin_Flight (S);
      Flight (S, Cfg, Result);
      End_Flight (S, Failed => Result = Error_Alert or else State (S) = Error_State);
   end Build_Abbreviated_Server_Flight_12;

   procedure Derive_Keys_12 (S : in out Session; Cfg : in Ready_Config)
   with
     Pre  =>
       S.Negotiated_Suite in TLS12_Suite
       and then (if S.HC.Use_EMS then S.HC.EMS_Hash_Taken),
     --  Frame for the client-flight message pump: key derivation touches
     --  neither the state machine, the negotiated suite nor the
     --  configuration.
     Post =>
       S.State = S.State'Old
       and then S.Negotiated_Suite = S.Negotiated_Suite'Old
       and then S.HC.CKE_Received_12 = S.HC.CKE_Received_12'Old
       and then EMS_PRF_Binding_RFC_7627_4 (S.HC)
   is
      use Key_Schedule_12;
      Use_384    : constant Boolean :=
        S.Negotiated_Suite
        in Suite_ECDHE_RSA_AES256_GCM_SHA384 | Suite_ECDHE_ECDSA_AES256_GCM_SHA384;
      Key_Len    : constant N32 :=
        (if S.Negotiated_Suite
            in Suite_ECDHE_RSA_AES128_GCM_SHA256 | Suite_ECDHE_ECDSA_AES128_GCM_SHA256
         then 16
         else 32);
      --  RFC 5288 3: AES-GCM IV salt is 4 bytes.
      --  RFC 7905 2: ChaCha20-Poly1305 IV is 12 bytes.
      IV_Len     : constant N32 :=
        (if S.Negotiated_Suite
            in Suite_ECDHE_RSA_CHACHA20_SHA256 | Suite_ECDHE_ECDSA_CHACHA20_SHA256
         then 12
         else 4);
      CK         : Byte_Seq (0 .. Key_Len - 1);
      SK         : Byte_Seq (0 .. Key_Len - 1);
      CI         : Byte_Seq (0 .. 11) := (others => 0);
      SI         : Byte_Seq (0 .. 11) := (others => 0);
      Shared_Len : constant N32 := (if S.HC.KE.Curve = Group_Secp384r1 then 48 else 32);
   begin
      --  RFC 7627 4: master_secret derivation. If the client
      --  offered the extended_master_secret extension we use the
      --  EMS PRF (label "extended master secret", seed = transcript
      --  hash). Otherwise we MUST use the original RFC 5246 8.1
      --  PRF (label "master secret", seed = client_random ||
      --  server_random). Mismatch here breaks Finished verification
      --  for any client that didn't request EMS  caught by
      --  TLS-Anvil's HappyFlow battery (12/12 fail without this).
      pragma
        Assert
          (EMS_Label_Consistent
             (S.HC.Use_EMS, (if S.HC.Use_EMS then "extended master secret" else "master secret")));

      if S.HC.Use_EMS then
         declare
            TH     : Digest;
            TH_384 : SPARKNaCl.Hashing.SHA384.Digest;
         begin
            if Use_384 then
               if S.HC.EMS_Hash_Taken then
                  TH_384 := SPARKNaCl.Hashing.SHA384.Digest (S.HC.EMS_Session_Hash);
               else
                  SPARKTLS_Transcript.Current_384 (S.HC.TS, TH_384);
               end if;
               Key_Schedule_12.Derive_Extended_Master_Secret_12
                 (S.HC.Master_Secret_12,
                  S.HC.KE.Shared (0 .. Shared_Len - 1),
                  Byte_Seq (TH_384),
                  True,
                  S.HC.MS_Derivation);
            else
               if S.HC.EMS_Hash_Taken then
                  TH := Digest (S.HC.EMS_Session_Hash (0 .. 31));
               else
                  SPARKTLS_Transcript.Current_256 (S.HC.TS, TH);
               end if;
               Key_Schedule_12.Derive_Extended_Master_Secret_12
                 (S.HC.Master_Secret_12,
                  S.HC.KE.Shared (0 .. Shared_Len - 1),
                  Byte_Seq (TH),
                  False,
                  S.HC.MS_Derivation);
            end if;
         end;
      else
         Key_Schedule_12.Derive_Master_Secret_12
           (S.HC.Master_Secret_12,
            S.HC.KE.Shared (0 .. Shared_Len - 1),
            S.HC.Client_Random,
            S.HC.Server_Random,
            Use_384);
         S.HC.MS_Derivation := Legacy;
      end if;

      Expand_Keys_12
        (CK,
         SK,
         CI,
         SI,
         S.HC.Master_Secret_12,
         S.HC.Server_Random,
         S.HC.Client_Random,
         Key_Len,
         IV_Len,
         Use_384);

      declare
         Int_Suite : constant Supported_Suite :=
           (case S.Negotiated_Suite is
              when Suite_ECDHE_RSA_AES128_GCM_SHA256 | Suite_ECDHE_ECDSA_AES128_GCM_SHA256 =>
                Suite_AES_128_GCM_SHA256,
              when Suite_ECDHE_RSA_AES256_GCM_SHA384 | Suite_ECDHE_ECDSA_AES256_GCM_SHA384 =>
                Suite_AES_256_GCM_SHA384,
              when others                                                                  =>
                Suite_CHACHA20_POLY1305_SHA256);
      begin
         --  Verify the mapping matches the ghost function

         SPARKTLSCrypto.AES_GCM.Clear (S.Write_GCM);
         S.Write_GCM_Prepared := False;
         S.Write_Key_Epoch := S.Write_Key_Epoch + 1;
         S.Client_App :=
           (Key => (others => 0), IV => (others => 0), Counter => 0, Suite => Int_Suite);
         S.Client_App.Key (0 .. Key_Len - 1) := CK;
         S.Server_App :=
           (Key => (others => 0), IV => (others => 0), Counter => 0, Suite => Int_Suite);
         S.Server_App.Key (0 .. Key_Len - 1) := SK;
      end;

      S.HC.Client_Write_IV_12 := CI;
      S.HC.Server_Write_IV_12 := SI;
      S.Exporter_Secret := S.HC.Master_Secret_12;
      S.Exporter_Secret_Len := 48;
      S.Exporter_Client_Random := S.HC.Client_Random;
      S.Exporter_Server_Random := S.HC.Server_Random;
   end Derive_Keys_12;

   ------------------------------------------------------------------
   --  Mid-handshake record consumers for the CKE phase (decomposition
   --  round 1): CCS and plaintext-alert records arriving while the
   --  server waits for ClientKeyExchange.

   --  Validates the header of a complete (reassembled or single-fragment)
   --  ClientKeyExchange message and hands the body to
   --  Parse_Client_Key_Exchange.  Sets HC.Ext_Parse_Err when the failure
   --  deserves a specific alert (otherwise the caller sends decode_error).
   procedure Parse_Complete_CKE_12
     (HC : in out Handshake_Context; Msg : in Byte_Seq; CKE_Good : out Boolean)
   with
     Pre  =>
       Msg'Length > 0
       and then Msg'Last < N32 (Natural'Last)
       and then SPARKTLS.Handshake.Server_Msgs.Local_Config_Valid (HC.Cfg.Local),
     Post => SPARKTLS.Handshake.Server_Msgs.Local_Config_Valid (HC.Cfg.Local)
   is
      Msg_Type : Maybe_HS_Msg;
      Msg_Len  : N32;
      POK      : Boolean;
   begin
      CKE_Good := False;
      Handshake.Parse_Handshake_Header (Msg, Msg_Type, Msg_Len, POK);
      if not POK or else Msg_Type /= HT_Client_Key_Exchange or else 4 + Msg_Len /= N32 (Msg'Length)
      then
         return;
      end if;
      if Msg_Len > Max_Client_Key_Exchange then
         return;
      end if;
      if Msg_Len < 4 then
         HC.Ext_Parse_Err := Illegal_Parameter;
         return;
      end if;

      declare
         Msg_Len_Const : constant N32 := Msg_Len;
         Body_Data     : Byte_Seq (0 .. Msg_Len_Const - 1);
      begin
         pragma Assert (Msg'First + 4 <= Msg'Last);
         pragma Assert (Msg'First + 4 + Msg_Len - 1 = Msg'Last);
         Body_Data := Msg (Msg'First + 4 .. Msg'First + 4 + Msg_Len - 1);
         Parse_Client_Key_Exchange (HC, Body_Data, CKE_Good);
      end;
   end Parse_Complete_CKE_12;

   --  Consumes the current record and fails the handshake with Err.
   procedure Consume_And_Alert_12
     (S : in out Session; Rec : in Records.Parse_Result; Err : in Error_Code; Result : out Action)
   with
     Pre  =>
       S.Input.Read_Pos <= N32'Last - Rec.Record_Len
       and then S.Input.Read_Pos + Rec.Record_Len <= S.Input.Write_Pos
       and then S.Input.Read_Pos + Rec.Record_Len <= IO_Buffer_Capacity,
     Post =>
       S.State = Error_State
       and then not Has_Plaintext (S)
       and then Result /= OK
       and then Result /= Plaintext_Ready
       and then S.Negotiated_Suite = S.Negotiated_Suite'Old
   is
   begin
      S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
      Send_Alert_And_Error (S, Err, Result);
   end Consume_And_Alert_12;

   --  A complete ClientKeyExchange message is in hand: parse it, extend the
   --  transcript, and draw the EMS session hash (RFC 7627) at exactly this
   --  point -- before Finished, after CKE.
   procedure Finish_CKE_12
     (S : in out Session; Rec : in Records.Parse_Result; Msg : in Byte_Seq; Result : out Action)
   with
     Pre  =>
       Msg'Length > 0
       and then Msg'Last < N32'Last - 256  --  transcript-append headroom
       and then S.Input.Read_Pos <= N32'Last - Rec.Record_Len
       and then S.Input.Read_Pos + Rec.Record_Len <= S.Input.Write_Pos
       and then S.Input.Read_Pos + Rec.Record_Len <= IO_Buffer_Capacity
       and then SPARKTLS.Handshake.Server_Msgs.Local_Config_Valid (S.HC.Cfg.Local),
     Post =>
       SPARKTLS.Handshake.Server_Msgs.Local_Config_Valid (S.HC.Cfg.Local)
       and then S.Negotiated_Suite = S.Negotiated_Suite'Old
       and then (if Result = OK then S.State = S.State'Old else S.State = Error_State)
   is
      CKE_OK                 : Boolean;
      Saved_Negotiated_Suite : constant Supported_Suite := S.Negotiated_Suite
      with Ghost;
   begin
      Parse_Complete_CKE_12 (S.HC, Msg, CKE_OK);
      if not CKE_OK then
         if S.HC.Ext_Parse_Err /= No_Error then
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_Alert_And_Error (S, S.HC.Ext_Parse_Err, Result);
            pragma Assert (S.Negotiated_Suite = Saved_Negotiated_Suite);
         else
            Consume_And_Alert_12 (S, Rec, Decode_Error, Result);
            pragma Assert (S.Negotiated_Suite = Saved_Negotiated_Suite);
         end if;
         return;
      end if;

      Append_Transcript (S.HC, Msg);
      if S.Negotiated_Suite
         in Suite_ECDHE_RSA_AES256_GCM_SHA384 | Suite_ECDHE_ECDSA_AES256_GCM_SHA384
      then
         declare
            D : SPARKNaCl.Hashing.SHA384.Digest;
         begin
            SPARKTLS_Transcript.Current_384 (S.HC.TS, D);
            S.HC.EMS_Session_Hash := Bytes_48 (D);
         end;
      else
         declare
            D : Digest;
         begin
            SPARKTLS_Transcript.Current_256 (S.HC.TS, D);
            S.HC.EMS_Session_Hash := (others => 0);
            S.HC.EMS_Session_Hash (0 .. 31) := Byte_Seq (D);
         end;
      end if;
      S.HC.EMS_Hash_Taken := True;
      S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
      Result := OK;
      pragma Assert (S.Negotiated_Suite = Saved_Negotiated_Suite);
   end Finish_CKE_12;

   --  RFC 5246 7.4.7: only one ClientKeyExchange permitted; any further
   --  handshake-content record after CKE is a state-machine violation.
   --  Classifies the offending message for the alert code the suites
   --  expect (TLS-Anvil secondClientKeyExchange, BoGo trailing-data):
   --  malformed header of a known type -> decode_error; malformed
   --  CertificateVerify length fields -> decode_error; everything
   --  else -> unexpected_message.
   procedure Reject_Post_CKE_Handshake_12
     (S : in out Session; Rec : in Records.Parse_Result; Result : out Action)
   with
     Pre =>
       Rec.OK
       and then Rec.Fragment_Pos <= N32'Last - Rec.Fragment_Len
       and then Rec.Record_Len = Rec.Fragment_Pos + Rec.Fragment_Len
       and then Rec.Record_Len <= S.Input.Write_Pos - S.Input.Read_Pos
       and then S.Input.Read_Pos <= N32'Last - Rec.Record_Len,
     Post =>
       S.State = Error_State
       and then not Has_Plaintext (S)
       and then Result /= Plaintext_Ready
   is
   begin
      if Rec.Content = Records.Content_Handshake and then Rec.Fragment_Len >= 4 then
         declare
            FS       : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
            Frag_Len : constant N32 := Rec.Fragment_Len;
         begin
            pragma Assert (FS + Frag_Len <= S.Input.Write_Pos);
            declare
               Frag     : constant Byte_Seq := Byte_Seq (S.Input.Storage (Ix (FS) .. Ix (FS + Frag_Len - 1)));
               Msg_Type : Maybe_HS_Msg;
               Msg_Len  : N32;
               Parse_OK : Boolean;
            begin
               Handshake.Parse_Handshake_Header (Frag, Msg_Type, Msg_Len, Parse_OK);
               if not Parse_OK then
                  S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
                  --  RFC 5246 7.4 / 7.2.2: any handshake-content record here
                  --  is out of sequence (ClientKeyExchange is in, the
                  --  ChangeCipherSpec is not), so it is unexpected_message
                  --  whatever its bytes look like. Until 2026-09 the alert
                  --  depended on the first byte resembling a handshake type,
                  --  which made an encrypted Finished sent without CCS
                  --  (tlsfuzzer message-skipping) draw decode_error at random.
                  Send_Alert_And_Error (S, Unexpected_Message, Result);
                  return;
               end if;

               if Msg_Type = HT_Certificate_Verify then
                  if Msg_Len < 4 or else Msg_Len + 4 /= Frag_Len then
                     S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
                     Send_Alert_And_Error (S, Decode_Error, Result);
                     return;
                  end if;

                  declare
                     F : constant N32 := Frag'First;
                  begin
                     pragma Assert (Frag_Len >= 8);
                     pragma Assert (F + 7 <= Frag'Last);
                     declare
                        Sig_Len : constant N32 := N32 (Frag (F + 6)) * 256 + N32 (Frag (F + 7));
                     begin
                        if Sig_Len /= Msg_Len - 4 then
                           S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
                           Send_Alert_And_Error (S, Decode_Error, Result);
                           return;
                        end if;
                     end;
                  end;
               end if;
            end;
         end;
      end if;
      S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
      Send_Alert_And_Error (S, Unexpected_Message, Result);
   end Reject_Post_CKE_Handshake_12;

   procedure Consume_CKE_Phase_CCS_12
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Rec    : in Records.Parse_Result;
      Result : out Action)
   with
     Pre =>
       Rec.OK
       and then Rec.Fragment_Pos <= N32'Last - Rec.Fragment_Len
       and then Rec.Record_Len = Rec.Fragment_Pos + Rec.Fragment_Len
       and then Rec.Record_Len <= S.Input.Write_Pos - S.Input.Read_Pos
       and then S.Input.Read_Pos <= N32'Last - Rec.Record_Len,
     Post =>
       (if S.HC.CCS_Received and then not S.HC.CCS_Received'Old
        then Used (D.Reasm) = 0)
       and then (S.State = S.State'Old or else S.State = Error_State)
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
   is
      CCS_Pos : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
      --  RFC 5246 7.3: the client's ChangeCipherSpec follows its
      --  ClientKeyExchange (and CertificateVerify when it sent a signing
      --  certificate); on an abbreviated handshake it follows our Finished
      --  directly. A CCS before those messages is out of sequence:
      --  unexpected_message (RFC 5246 7.2.2). Until 2026-09 it was accepted
      --  and the handshake failed later, on the undecryptable Finished
      --  (tlsfuzzer message-skipping "skip Client Key Exchange").
      CCS_OK  : constant Boolean :=
        Rec.Fragment_Len = 1
        and then S.Input.Storage (Ix (CCS_Pos)) = 16#01#
        and then not S.HC.CCS_Received
        and then S.State = Wait_Client_Finished
        and then (S.HC.CKE_Received_12 or else S.HC.T12.Resuming)
        and then Used (D.Reasm) = 0;
   begin
      S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
      if CCS_OK then
         declare
            Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
              (Role        => Role_Server,
               Version     => TLS_1_2,
               PSK_Resumed => S.HC.T12.Resuming,
               others      => <>);
            Next_St : Connection_State;
            SM_OK   : Boolean;
         begin
            SPARKTLS.State_Machine.Guard_Transition
              (From       => S.State,
               Event      => SPARKTLS.State_Machine.Ev_Change_Cipher_Spec,
               Level      => S.Enc_Level,
               Ctx        => Ctx,
               Reasm_Used => Used (D.Reasm),
               Next       => Next_St,
               OK         => SM_OK);
            if not SM_OK or else Next_St /= Wait_Client_Finished then
               Reset (D.Reasm);
               Send_Alert_And_Error (S, Unexpected_Message, Result);
               return;
            end if;
         end;
         S.HC.CCS_Received := True;
         Result := OK;
         --  RFC 5246 7.1 single-CCS invariant: future CCS records on
         --  this connection are rejected via `not S.HC.CCS_Received`.
         pragma Assert (Single_CCS_RFC_5246_7_1 (S.HC));
      else
         --  RFC 5246 7.1: CCS payload MUST be the single byte 0x01 and
         --  MUST NOT interleave a fragmented handshake message.
         Reset (D.Reasm);
         Send_Alert_And_Error (S, Unexpected_Message, Result);
      end if;
   end Consume_CKE_Phase_CCS_12;

   procedure Consume_CKE_Phase_Alert_12
     (S : in out Session; Rec : in Records.Parse_Result; Result : out Action)
   with
     Pre =>
       Rec.OK
       and then Rec.Fragment_Pos <= N32'Last - Rec.Fragment_Len
       and then Rec.Record_Len = Rec.Fragment_Pos + Rec.Fragment_Len
       and then Rec.Record_Len <= S.Input.Write_Pos - S.Input.Read_Pos
       and then S.Input.Read_Pos <= N32'Last - Rec.Record_Len,
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
   is
      --  RFC 5246 7.2.1: close_notify can arrive at any time, including
      --  mid-handshake before keys are established; reply with a
      --  plaintext close_notify and close. Other plaintext alerts
      --  during the handshake are protocol violations -- fatal.
      FS         : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
      Alert_Desc : Byte := 0;
   begin
      if Rec.Fragment_Len >= 2 then
         Alert_Desc := S.Input.Storage (Ix (FS + 1));
      end if;
      S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
      if Alert_Desc = 0 then
         declare
            A : N32;
         begin
            Abort_Flight (S);
            Records.Build_Plaintext_Alert
              (Level => 1, Desc => 0, Output => S.Output, Bytes_Out => A);
            pragma Assert (A in 0 | 7);
         end;
         S.Peer_Closed_Cleanly := True;
         Sanitize_Keys (S);
         Scrub_Ticket_Secrets (S);
         Set_State (S, Closed);
         if Output_Pending (S) > 0 then
            pragma Assert (Close_Notify_Reply_State_RFC_5246_7_2_1 (S.State, Output_Pending (S)));
            Result := Has_Output;
         else
            Result := Shutdown;
         end if;
      else
         --  Peer's alert: report its description.
         Enter_Error_State (S, Error_From_Alert (Alert_Desc));
         Result := Error_Alert;
      end if;
   end Consume_CKE_Phase_Alert_12;

   --  ECDHE shared-secret computation, one procedure per group.
   --  Split from Compute_Shared_Secret_12 (decomposition round 1):
   --  each operates on KE state alone.

   procedure Shared_Secret_X25519_12 (KE : in out KE_State; OK : out Boolean; Err : out Error_Code)
   is
   begin
      KE.Shared (0 .. 31) := SPARKNaCl.Scalar.Mult (KE.Local_SK, KE.Peer_PK);
      --  RFC 7748 6.1 / RFC 8422 5.10: reject all-zeros shared secret
      --  (small-subgroup defence). The helper's Post is formally proven.
      OK := Shared_Secret_Is_Acceptable_X25519 (KE.Shared (0 .. 31));
      Err := (if OK then No_Error else Illegal_Parameter);
   end Shared_Secret_X25519_12;

   procedure Shared_Secret_P256_12
     (KE      : in out KE_State;
      OK      : out Boolean;
      Err     : out Error_Code)
   is
      use SPARKTLSCrypto.P256.Point;
      Pt : P256_Jacobian;
      V  : SPARKNaCl.U32;
   begin
      OK := False;
      Err := Illegal_Parameter;
      P256_Decode (Pt, KE.P256_PK, V);
      if V /= 0 then
         declare
            Blind   : Byte_Seq (0 .. 39);   --  SR-62
            Rand_OK : Boolean;
         begin
            Draw (Blind, Rand_OK);
            if not Rand_OK then
               Err := Entropy_Failure;
               return;
            end if;
            P256_Mul_Blinded (Pt, KE.P256_SK, Blind);
            Sanitize (Blind);
         end;
         P256_To_Affine (Pt);
         declare
            E : Byte_Seq (0 .. 64);
         begin
            P256_Encode (E, Pt);
            KE.Shared := (others => 0);
            KE.Shared (0 .. 31) := E (1 .. 32);
         end;
         OK := True;
         Err := No_Error;
      end if;
   end Shared_Secret_P256_12;

   procedure Shared_Secret_P384_12
     (KE      : in out KE_State;
      OK      : out Boolean;
      Err     : out Error_Code)
   is
      SS      : Bytes_48;
      OK384   : Boolean;
      Blind   : Byte_Seq (0 .. 55);   --  scalar/coordinate blinding
      Rand_OK : Boolean;
   begin
      Draw (Blind, Rand_OK);
      if not Rand_OK then
         OK := False;
         Err := Entropy_Failure;
         return;
      end if;
      SPARKTLSCrypto.P384.Point.P384_ECDHE_Blinded (SS, OK384, KE.P384_SK, KE.P384_PK, Blind);
      Sanitize (Blind);
      if OK384 then
         KE.Shared := (others => 0);
         KE.Shared (0 .. 47) := SS;
         OK := True;
         Err := No_Error;
      else
         OK := False;
         Err := Illegal_Parameter;
      end if;
   end Shared_Secret_P384_12;

   procedure Handle_Client_Certificate_Msg_12
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Msg : in Byte_Seq; Result : out Action)
   with
     Pre  =>
       Msg'First = 0
       and then Msg'Length >= 4
       and then Msg'Last < N32'Last - 256
       and then S.State = Wait_Client_Certificate,
     Post =>
       S.Negotiated_Suite = S.Negotiated_Suite'Old
       and then (if Result = OK
                 then S.State in Wait_Client_Cert_Verify | Wait_Client_Finished
                 else S.State = Error_State
                   and then not Has_Plaintext (S)
                   and then Result /= Plaintext_Ready);

   procedure Handle_Client_CertVerify_Msg_12
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Msg : in Byte_Seq; Result : out Action)
   with
     Pre  =>
       Msg'First = 0
       and then Msg'Length >= 4
       and then Msg'Last < N32'Last - 256
       and then S.State = Wait_Client_Cert_Verify
       and then S.HC.CKE_Received_12,
     Post =>
       S.Negotiated_Suite = S.Negotiated_Suite'Old
       and then (if Result = OK then S.State = Wait_Client_Finished
                 else S.State = Error_State
                   and then not Has_Plaintext (S)
                   and then Result /= Plaintext_Ready);

   --  RFC 5246 7.2.2 / RFC 8446 6.2: invalid peer share is
   --  illegal_parameter; an unselectable group is the generic
   --  handshake_failure.
   procedure Compute_Shared_Secret_12
     (KE      : in out KE_State;
      OK      : out Boolean;
      Err     : out Error_Code) is
   begin
      case KE.Curve is
         when Group_X25519    =>
            Shared_Secret_X25519_12 (KE, OK, Err);

         when Group_Secp256r1 =>
            Shared_Secret_P256_12 (KE, OK, Err);

         when Group_Secp384r1 =>
            Shared_Secret_P384_12 (KE, OK, Err);

         when Group_X25519MLKEM768 | Group_MLKEM768 | Group_MLKEM1024 =>
            --  TLS 1.3 only; never negotiated by the TLS 1.2 server.
            OK := False;
            Err := Handshake_Failure;
      end case;
   end Compute_Shared_Secret_12;

   --  A complete ClientKeyExchange message (reassembled, header included):
   --  parse it, extend the transcript, take the EMS session hash (RFC 7627)
   --  at exactly this point, then derive the keys. Msg-level twin of the
   --  former record-level Finish_CKE_12 path: the caller has already
   --  consumed the record, so no Read_Pos here.
   procedure Handle_Client_Key_Exchange_Msg_12
     (S : in out Session; Msg : in Byte_Seq; Result : out Action)
   with
     Pre  =>
       Msg'First = 0
       and then Msg'Length >= 4
       and then Msg'Last < N32'Last - 256
       and then S.HC.Cfg in Ready_Config
       and then not S.HC.CKE_Received_12,
     Post =>
       S.Negotiated_Suite = S.Negotiated_Suite'Old
       and then (if Result = OK then S.State = S.State'Old and then S.HC.CKE_Received_12
                 else S.State = Error_State
                   and then not Has_Plaintext (S)
                   and then Result /= Plaintext_Ready)
   is
      CKE_OK                 : Boolean;
      Saved_Negotiated_Suite : constant Supported_Suite := S.Negotiated_Suite
      with Ghost;
   begin
      Parse_Complete_CKE_12 (S.HC, Msg, CKE_OK);
      if not CKE_OK then
         if S.HC.Ext_Parse_Err /= No_Error then
            Send_Alert_And_Error (S, S.HC.Ext_Parse_Err, Result);
         else
            Send_Alert_And_Error (S, Decode_Error, Result);
         end if;
         pragma Assert (S.Negotiated_Suite = Saved_Negotiated_Suite);
         return;
      end if;

      Append_Transcript (S.HC, Msg);
      if S.Negotiated_Suite
         in Suite_ECDHE_RSA_AES256_GCM_SHA384 | Suite_ECDHE_ECDSA_AES256_GCM_SHA384
      then
         declare
            D : SPARKNaCl.Hashing.SHA384.Digest;
         begin
            SPARKTLS_Transcript.Current_384 (S.HC.TS, D);
            S.HC.EMS_Session_Hash := Bytes_48 (D);
         end;
      else
         declare
            D : Digest;
         begin
            SPARKTLS_Transcript.Current_256 (S.HC.TS, D);
            S.HC.EMS_Session_Hash := (others => 0);
            S.HC.EMS_Session_Hash (0 .. 31) := Byte_Seq (D);
         end;
      end if;
      S.HC.EMS_Hash_Taken := True;

      --  Compute ECDHE shared secret
      declare
         SS_OK  : Boolean := False;
         SS_Err : Error_Code := Handshake_Failure;
      begin
         Compute_Shared_Secret_12 (S.HC.KE, SS_OK, SS_Err);
         if not SS_OK then
            Send_Alert_And_Error (S, SS_Err, Result);
            pragma Assert (S.Negotiated_Suite = Saved_Negotiated_Suite);
            return;
         end if;
      end;
      if S.HC.Cfg not in Ready_Config
        or else S.Negotiated_Suite not in TLS12_Suite
      then
         --  Fail closed (Init's gate makes this unreachable).
         Send_Alert_And_Error (S, Internal_Error, Result);
         return;
      end if;
      declare
         Cfg : constant Ready_Config := S.HC.Cfg;
      begin
         Derive_Keys_12 (S, Cfg);
      end;
      S.HC.CKE_Received_12 := True;
      Result := OK;
      --  RFC 5246 7.4.7: at this exit point, the single-CKE
      --  invariant MUST hold. A future edit that drops the
      --  S.HC.CKE_Received_12 := True assignment above would fail
      --  this pragma  that's the point.
      pragma Assert (Single_CKE_RFC_5246_7_4_7 (S.HC));
   end Handle_Client_Key_Exchange_Msg_12;

   --  The handshake messages of the client's flight before CCS --
   --  Certificate, ClientKeyExchange, CertificateVerify -- read as a
   --  message STREAM (RFC 5246 6.2.1: several messages per record, a
   --  message across records; BoGo PackHandshake / SplitHandshakeRecords).
   --  The record is consumed up front; D.Reasm carries an unfinished
   --  message to the next record. Each complete message is dispatched on
   --  the current state.
   procedure Process_Client_Handshake_Record_12
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Rec : in Records.Parse_Result; Result : out Action)
   with
     Pre =>
       Rec.OK
       and then Rec.Content = Records.Content_Handshake
       and then Rec.Fragment_Pos <= N32'Last - Rec.Fragment_Len
       and then Rec.Record_Len = Rec.Fragment_Pos + Rec.Fragment_Len
       and then Rec.Fragment_Len <= Records.Max_Fragment + Max_Record_Overhead
       and then S.Input.Read_Pos <= N32'Last - Rec.Record_Len
       and then S.Input.Read_Pos + Rec.Record_Len <= S.Input.Write_Pos
       and then S.Input.Read_Pos + Rec.Record_Len <= IO_Buffer_Capacity
       and then S.HC.Cfg in Ready_Config
       and then S.State in Wait_Client_Certificate | Wait_Client_Cert_Verify | Wait_Client_Finished
       and then (if S.State = Wait_Client_Finished then not S.HC.CKE_Received_12),
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
   is
      Frag_Len : constant N32 := Rec.Fragment_Len;
      FS       : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
   begin
      Result := OK;
      pragma Assert (FS + Frag_Len <= S.Input.Write_Pos);

      if Frag_Len = 0 then
         Consume_And_Alert_12 (S, Rec, Decode_Error, Result);
         return;
      end if;

      declare
         Frag : constant Byte_Seq (0 .. Frag_Len - 1) :=
           Byte_Seq (S.Input.Storage (Ix (FS) .. Ix (FS + Frag_Len - 1)));
         Pos  : N32 := 0;
      begin
         S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;

         while Pos < Frag_Len loop
            pragma Loop_Invariant (Pos <= Frag_Len);
            pragma Loop_Invariant (Result = OK);
            pragma
              Loop_Invariant
                (S.State in Wait_Client_Certificate | Wait_Client_Cert_Verify | Wait_Client_Finished);
            pragma Loop_Invariant (if S.State = Wait_Client_Finished then not S.HC.CKE_Received_12);
            pragma Loop_Variant (Increases => Pos);

            if Used (D.Reasm) = 0 then
               Reset (D.Reasm);
            end if;

            declare
               Take : constant HS_Msg_Len :=
                 N32'Min (N32'Min (Wanted (D.Reasm), Frag_Len - Pos), Free_Space (D.Reasm));
            begin
               if Take = 0 then
                  --  Nothing wanted or no room: the buffer is stuck on an
                  --  oversize message.
                  Reset (D.Reasm);
                  Send_Alert_And_Error (S, Decode_Error, Result);
                  return;
               end if;
               Append (D.Reasm, Frag (Pos .. Pos + Take - 1));
               Pos := Pos + Take;
            end;

            if Header_Ready (D.Reasm) then
               declare
                  --  The one message type the state admits.
                  Expected : constant Byte :=
                    (if S.State = Wait_Client_Certificate then HS_Msg_Wire (HT_Certificate)
                     elsif not S.HC.CKE_Received_12 then HS_Msg_Wire (HT_Client_Key_Exchange)
                     else HS_Msg_Wire (HT_Certificate_Verify));
               begin
                  if Declared_Type (D.Reasm) /= Expected then
                     Reset (D.Reasm);
                     Send_Alert_And_Error (S, Unexpected_Message, Result);
                     return;
                  end if;
                  if Expected = HS_Msg_Wire (HT_Client_Key_Exchange)
                    and then Declared_Size (D.Reasm) - 4 > Max_Client_Key_Exchange
                  then
                     Reset (D.Reasm);
                     Send_Alert_And_Error (S, Decode_Error, Result);
                     return;
                  end if;
               end;
               if Message_Too_Large (D.Reasm) then
                  Reset (D.Reasm);
                  Send_Alert_And_Error (S, Decode_Error, Result);
                  return;
               end if;
            end if;

            --  Only the header (or part of the body) so far: the rest is
            --  later in this record or in the next one.
            if Has_Message (D.Reasm) then
               declare
                  Full : constant Byte_Seq := Byte_Seq (Message (D.Reasm));
               begin
                  Reset (D.Reasm);
                  if S.State = Wait_Client_Certificate then
                     Handle_Client_Certificate_Msg_12 (S, D, Full, Result);
                  elsif not S.HC.CKE_Received_12 then
                     if S.HC.Cfg not in Ready_Config then
                        Send_Alert_And_Error (S, Internal_Error, Result);
                        return;
                     end if;
                     Handle_Client_Key_Exchange_Msg_12 (S, Full, Result);
                  else
                     Handle_Client_CertVerify_Msg_12 (S, D, Full, Result);
                  end if;
               end;
               if Result /= OK or else S.State = Error_State then
                  return;
               end if;

               --  RFC 5246 7.4.7 / 7.3: after ClientKeyExchange (with no
               --  CertificateVerify to come) the next thing on the wire is
               --  the ChangeCipherSpec record; more handshake bytes in this
               --  record are a state-machine violation.
               if S.State = Wait_Client_Finished and then S.HC.CKE_Received_12 then
                  if Pos < Frag_Len then
                     Send_Alert_And_Error (S, Unexpected_Message, Result);
                     return;
                  end if;
                  exit;
               end if;
            end if;
         end loop;
      end;

      Result := (if Input_Available (S) > 0 then OK else Need_Input);
   end Process_Client_Handshake_Record_12;

   procedure Process_Client_Key_Exchange_12
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action)
   with
     Pre  => S.State = Wait_Client_Finished,
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
   is
      Rec : Records.Parse_Result;
   begin
      if Input_Available (S) = 0 then
         Result := Need_Input;
         return;
      end if;

      Records.Parse_Record_Header
        (Byte_Seq (S.Input.Storage (Ix (S.Input.Read_Pos) .. Ix (S.Input.Write_Pos - 1))), Available (S.Input), Rec);

      if not Rec.OK then
         if Rec.Bad_Version then
            Send_Alert_And_Error (S, Protocol_Version, Result);
         elsif Rec.Overflow then
            Send_Alert_And_Error (S, Records.Overflow_Error (Rec, Read_Encrypted => False), Result);
         elsif Rec.Record_Len > 0 then
            --  A complete record with an undefined content type (RFC 5246
            --  6.2.1: ContentType is one of 20..23). Waiting for more input
            --  here left the record unread and the connection hanging
            --  (TLS-Anvil sendNotDefinedRecordTypesWithCCSAndFinished).
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_Alert_And_Error (S, Unexpected_Message, Result);
         else
            Result := Need_Input;
         end if;
         return;
      end if;

      if Rec.Content = Records.Content_Change_Cipher_Spec then
         Consume_CKE_Phase_CCS_12 (S, D, Rec, Result);
         return;
      end if;

      if Rec.Content = Records.Content_Alert then
         Consume_CKE_Phase_Alert_12 (S, Rec, Result);
         return;
      end if;

      if Rec.Content /= Records.Content_Handshake then
         S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
         Send_Alert_And_Error (S, Unexpected_Message, Result);
         return;
      end if;

      --  RFC 5246 7.4.7: only one ClientKeyExchange permitted. A
      --  second handshake-content record after we've already seen
      --  CKE is a state-machine violation  fatal alert.
      --  TLS-Anvil's secondClientKeyExchange test (XSM-zmpmr7nVki).
      if S.HC.CKE_Received_12 then
         Reject_Post_CKE_Handshake_12 (S, Rec, Result);
         return;
      end if;

      if S.HC.Cfg not in Ready_Config
        or else S.State not in Wait_Client_Certificate | Wait_Client_Cert_Verify | Wait_Client_Finished
      then
         --  Fail closed (Init's gate makes this unreachable).
         S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
         Enter_Error_State (S, Internal_Error);
         Result := Error_Alert;
         return;
      end if;

      Process_Client_Handshake_Record_12 (S, D, Rec, Result);
   end Process_Client_Key_Exchange_12;

   --  A complete client Certificate message (RFC 5246 7.4.6), header
   --  included. Parses the chain, extends the transcript and moves the
   --  state on: CertificateVerify next when a certificate was sent, else
   --  straight to the ClientKeyExchange/Finished phase.
   procedure Handle_Client_Certificate_Msg_12
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Msg : in Byte_Seq; Result : out Action)
   is
      Msg_Type : Maybe_HS_Msg;
      Msg_Len  : N32;
      Parse_OK : Boolean;
   begin
      Result := OK;
      Handshake.Parse_Handshake_Header (Msg, Msg_Type, Msg_Len, Parse_OK);

      if not Parse_OK or else Msg_Type /= HT_Certificate then
         Send_Alert_And_Error (S, Unexpected_Message, Result);
         return;
      end if;

      if Msg_Len < 3 or else Msg_Len + 4 /= N32 (Msg'Length) or else Msg'Length < 7 then
         Send_Alert_And_Error (S, Decode_Error, Result);
         return;
      end if;

      declare
         List_Len : constant N32 :=
           N32 (Msg (4)) * 65536 + N32 (Msg (5)) * 256 + N32 (Msg (6));
      begin
         if List_Len /= Msg_Len - 3 then
            Send_Alert_And_Error (S, Decode_Error, Result);
            return;
         end if;
         if List_Len = 0 and then S.HC.Cfg.Require_Client_Cert then
            Send_Alert_And_Error (S, Handshake_Failure, Result);
            return;
         end if;
      end;

      declare
         Chain_OK  : Boolean;
         Chain_Err : Error_Code;
      begin
         SPARKTLS.Handshake.Certs.Parse_Certificate_Chain_12
           (HC => S.HC, D => D, HS_Msg => Msg, OK => Chain_OK, Err => Chain_Err);

         if not Chain_OK then
            Send_Alert_And_Error (S, Chain_Err, Result);
            return;
         end if;
      end;

      Append_Transcript (S.HC, Msg);
      if D.Peer_Leaf.Present then
         --  Bounds + Spans_Valid ride Pool_Entry's predicate.
         pragma Assert (D.Peer_Leaf.Present);
         S.Auth.Client_Cert_Presented := True;
         declare
            Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
              (Role                => Role_Server,
               Version             => TLS_1_2,
               PSK_Resumed         => False,
               Cert_Requested      => S.HC.Cfg.Request_Client_Cert,
               Client_Cert_Present => True,
               others              => <>);
            Next_St : Connection_State;
            SM_OK   : Boolean;
         begin
            SPARKTLS.State_Machine.Guard_Transition
              (From       => S.State,
               Event      => SPARKTLS.State_Machine.Ev_Certificate,
               Level      => S.Enc_Level,
               Ctx        => Ctx,
               Reasm_Used => Used (D.Reasm),
               Next       => Next_St,
               OK         => SM_OK);
            if not SM_OK or else Next_St /= Wait_Client_Cert_Verify then
               Send_Alert_And_Error (S, Unexpected_Message, Result);
               return;
            end if;
         end;
         S.State := Wait_Client_Cert_Verify;
      elsif D.Peer_Leaf.DER_Len > 0 then
         Send_Alert_And_Error (S, Decode_Error, Result);
         return;
      elsif S.HC.Cfg.Require_Client_Cert then
         Send_Alert_And_Error (S, Handshake_Failure, Result);
         return;
      else
         declare
            Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
              (Role                => Role_Server,
               Version             => TLS_1_2,
               PSK_Resumed         => False,
               Cert_Requested      => S.HC.Cfg.Request_Client_Cert,
               Client_Cert_Present => False,
               others              => <>);
            Next_St : Connection_State;
            SM_OK   : Boolean;
         begin
            SPARKTLS.State_Machine.Guard_Transition
              (From       => S.State,
               Event      => SPARKTLS.State_Machine.Ev_Certificate,
               Level      => S.Enc_Level,
               Ctx        => Ctx,
               Reasm_Used => Used (D.Reasm),
               Next       => Next_St,
               OK         => SM_OK);
            if not SM_OK or else Next_St /= Wait_Client_Finished then
               Send_Alert_And_Error (S, Unexpected_Message, Result);
               return;
            end if;
         end;
         S.State := Wait_Client_Finished;
      end if;
      Result := OK;
   end Handle_Client_Certificate_Msg_12;

   --  Record-level entry for the client-authentication states: any
   --  handshake record goes through the message pump; anything else is a
   --  state-machine violation.
   procedure Process_Client_Certificate_12
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action)
   with
     Pre  => S.State in Wait_Client_Certificate | Wait_Client_Cert_Verify,
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
   is
      Rec : Records.Parse_Result;
   begin
      if Input_Available (S) = 0 then
         Result := Need_Input;
         return;
      end if;

      Records.Parse_Record_Header
        (Byte_Seq (S.Input.Storage (Ix (S.Input.Read_Pos) .. Ix (S.Input.Write_Pos - 1))), Available (S.Input), Rec);

      if not Rec.OK then
         if Rec.Bad_Version then
            Send_Alert_And_Error (S, Protocol_Version, Result);
         elsif Rec.Overflow then
            Send_Alert_And_Error (S, Records.Overflow_Error (Rec, Read_Encrypted => False), Result);
         elsif Rec.Record_Len > 0 then
            --  A complete record with an undefined content type (RFC 5246
            --  6.2.1: ContentType is one of 20..23). Waiting for more input
            --  here left the record unread and the connection hanging
            --  (TLS-Anvil sendNotDefinedRecordTypesWithCCSAndFinished).
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_Alert_And_Error (S, Unexpected_Message, Result);
         else
            Result := Need_Input;
         end if;
         return;
      end if;

      if Rec.Content /= Records.Content_Handshake then
         S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
         Send_Alert_And_Error (S, Unexpected_Message, Result);
         return;
      end if;

      if S.HC.Cfg not in Ready_Config
        or else S.State not in Wait_Client_Certificate | Wait_Client_Cert_Verify
      then
         S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
         Enter_Error_State (S, Internal_Error);
         Result := Error_Alert;
         return;
      end if;

      Process_Client_Handshake_Record_12 (S, D, Rec, Result);
   end Process_Client_Certificate_12;

   ------------------------------------------------------------------
   --  CertificateVerify signature check (RFC 5246 7.4.8): the client signs
   --  the handshake-message transcript; all three hashes are drawn and the
   --  scheme picks which one Verify uses.
   function CV_Signature_Valid_12
     (TS         : SPARKTLS_Transcript.Transcript_State;
      Sig        : Byte_Seq;
      Cert       : X509.Certificate;
      Sig_Scheme : Maybe_Sig_Scheme) return Boolean
   with Pre => Sig'First = 0 and Sig'Length > 0 and Sig'Last < N32'Last - 256
   is
      TH2 : SPARKTLSCrypto.Hashing.SHA256.Digest;
      TH3 : SPARKTLSCrypto.Hashing.SHA384.Digest;
      TH5 : SPARKTLSCrypto.Hashing.SHA512.Digest;
   begin
      SPARKTLS_Transcript.Current_256 (TS, TH2);
      SPARKTLS_Transcript.Current_384 (TS, TH3);
      SPARKTLS_Transcript.Current_512 (TS, TH5);
      return
        Cert_Verify.Verify_Signature_TLS12_Hashed
          (H256_In    => Bytes_32 (TH2),
           H384_In    => Bytes_48 (TH3),
           H512_In    => Bytes_64 (TH5),
           Sig        => Sig,
           Cert       => Cert,
           Sig_Scheme => Sig_Scheme);
   end CV_Signature_Valid_12;

   --  Client certificate policy + chain validation for TLS 1.2 mTLS.
   --  OK requires leaf policy AND (unless Skip_Verify) a full chain to a
   --  configured root; missing Trust/Get_Time callbacks fail closed.
   procedure Validate_Client_Cert_12
     (Cfg    : in Config;
      D      : in SPARKTLS.HS_Pool.HS_Data;
      OK     : out Boolean;
      Vetoed : out Boolean)
   is
      VR      : Validation_Result;
      Verdict : Chain_Verdict;
   begin
      OK := False;
      Vetoed := False;

      --  Fail closed: no presented certificate, no valid client cert. The
      --  state machine should make this unreachable (CertVerify follows a
      --  nonempty Certificate), but the guard makes absence harmless AND
      --  unlocks Pool_Entry's predicate (DER_Len > 0, Spans_Valid) for
      --  every bound below -- declarations included, hence the declare
      --  block: Leaf_Last elaborates before any statement could guard it.
      if not D.Peer_Leaf.Present then
         return;
      end if;

      --  Lemma step, not scaffolding: proves in one hop from Pool_Entry's
      --  predicate (Present holds past the guard), and both validator Pres
      --  then consume the assumed result. Without this line the prover
      --  re-derives the predicate implication inline at each Pre and
      --  exhausts (4 findings without, 0 with -- measured 2026-09-01).
      pragma
        Assert (X509.Spans_Valid (D.Peer_Leaf.Cert, D.Peer_Leaf.DER_Len - 1));

      declare
         Leaf_Last : constant X509.N32 := D.Peer_Leaf.DER_Len - 1;
         --  DER is X509.Byte_Seq now (#101): validators take it
         --  directly -- the conversion copy loop is gone, and with
         --  it the Leaf_DER bound obligations it generated.
         Cert_X    : X509.Byte_Seq renames D.Peer_Leaf.DER (0 .. Leaf_Last);
      begin
      VR :=
        Validate_Leaf_Policy
          (Leaf     => D.Peer_Leaf.Cert,
           Leaf_DER => Cert_X,
           Hostname => "",
           Purpose  => Purpose_Client,
           Mode     => Cfg.Verify_Mode,
           Min_RSA_Bits => Cfg.Min_RSA_Bits);
      if VR /= Valid then
         return;
      end if;

      if not Cfg.Skip_Verify then
         if Cfg.Trust = null or else Cfg.Get_Time = null then
            return;
         end if;

         Verdict :=
           Validate_Chain_Anchored
             (Leaf_DER   => Cert_X,
              Leaf       => D.Peer_Leaf.Cert,
              Ints       => D.Peer_Ints,
              Int_Count  => D.Peer_Int_Count,
              Roots      => Cfg.Trust.Roots,
              Root_Count => Cfg.Trust.Root_Count,
              Now        => Cfg.Get_Time.all,
              Hostname   => "",
              Purpose    => Purpose_Client,
              Mode       => Cfg.Verify_Mode,
              Min_RSA_Bits => Cfg.Min_RSA_Bits);
         --  Application veto (Config.Verify_Peer): consulted only after
         --  the core accepted the chain, never when Skip_Verify is set.
         if Verdict.Result /= Valid then
            return;
         end if;
         if Cfg.Verify_Peer /= null
           and then not Cfg.Verify_Peer
                          (Cert_X,
                           D.Peer_Leaf.Cert,
                           D.Peer_Ints,
                           D.Peer_Int_Count,
                           Cfg.Trust.Roots (Verdict.Anchor_Index).DER (0 .. Cfg.Trust.Roots (Verdict.Anchor_Index).DER_Len - 1),
                           Cfg.Trust.Roots (Verdict.Anchor_Index).Cert,
                           "",
                           Purpose_Client)
         then
            Vetoed := True;
            return;
         end if;
      end if;

         OK := True;
      end;
   end Validate_Client_Cert_12;

   --  A complete client CertificateVerify message (RFC 5246 7.4.8), header
   --  included: check the signature over the transcript so far, then
   --  validate the chain, then extend the transcript.
   procedure Handle_Client_CertVerify_Msg_12
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Msg : in Byte_Seq; Result : out Action)
   is
      Msg_Type    : Maybe_HS_Msg;
      Msg_Len     : N32;
      Parse_OK    : Boolean;
      Cert_OK     : Boolean;
      Cert_Vetoed : Boolean;
   begin
      Result := OK;
      Handshake.Parse_Handshake_Header (Msg, Msg_Type, Msg_Len, Parse_OK);

      if not Parse_OK or else Msg_Type /= HT_Certificate_Verify then
         Send_Alert_And_Error (S, Unexpected_Message, Result);
         return;
      end if;

      if Msg_Len < 4 or else Msg_Len + 4 /= N32 (Msg'Length) or else Msg'Length < 8 then
         Send_Alert_And_Error (S, Decode_Error, Result);
         return;
      end if;

      declare
         Scheme   : constant Maybe_Sig_Scheme :=
           Scheme_From_Wire (Unsigned_16 (Msg (4)) * 256 + Unsigned_16 (Msg (5)));
         Sig_Len  : constant N32 := N32 (Msg (6)) * 256 + N32 (Msg (7));
         Verified : Boolean;
      begin
         if Sig_Len = 0 or else Sig_Len /= Msg_Len - 4 or else 8 + Sig_Len - 1 > Msg'Last then
            Send_Alert_And_Error (S, Decode_Error, Result);
            return;
         end if;

         --  RFC 5246 7.4.8 / RFC 8446 4.4.3: the algorithm MUST be one we
         --  offered in CertificateRequest. A code point we do not represent
         --  at all (Scheme_None: unassigned, or SHA-1) can never have been
         --  offered: illegal_parameter, not a signature failure. Until
         --  2026-09 it fell through to verification and drew decrypt_error
         --  when no explicit Verify_Sig_Algos list was configured.
         if Scheme = Scheme_None then
            Send_Alert_And_Error (S, Illegal_Parameter, Result);
            return;
         end if;
         --  Ed25519 CertificateVerify in TLS 1.2 signs the raw handshake
         --  transcript, which the streaming transcript cannot replay, and
         --  ML-DSA is TLS 1.3 only (draft-ietf-tls-mldsa): illegal_parameter,
         --  not a signature failure (RFC 5246 7.4.8).
         if Scheme in Sig_Ed25519 | Sig_MLDSA_44 | Sig_MLDSA_65 | Sig_MLDSA_87 then
            Send_Alert_And_Error (S, Illegal_Parameter, Result);
            return;
         end if;

         if S.HC.Cfg.Verify_Sig_Algo_Count > 0
           and then
             not Sig_Scheme_In_List
                   (Scheme, S.HC.Cfg.Verify_Sig_Algos, S.HC.Cfg.Verify_Sig_Algo_Count)
         then
            Send_Alert_And_Error (S, Illegal_Parameter, Result);
            return;
         end if;

         if Sig_Len = 0 or else Sig_Len > X509.Max_Sig_Bytes then
            Send_Alert_And_Error (S, Decode_Error, Result);
            return;
         end if;

         declare
            Sig : Byte_Seq (0 .. Sig_Len - 1);
         begin
            for I in N32 range 0 .. Sig_Len - 1 loop
               Sig (I) := Msg (8 + I);
            end loop;
            Verified := CV_Signature_Valid_12 (S.HC.TS, Sig, D.Peer_Leaf.Cert, Scheme);
         end;

         if not Verified then
            Send_Alert_And_Error (S, Certificate_Verify_Failed, Result);
            return;
         end if;
         S.Auth.Client_Cert_Verify_OK := True;
         S.Auth.Client_Sig_Scheme := Scheme;
      end;

      Validate_Client_Cert_12 (S.HC.Cfg, D, Cert_OK, Cert_Vetoed);
      if not Cert_OK then
         Send_Alert_And_Error
           (S, (if Cert_Vetoed then Certificate_Unknown else Bad_Certificate), Result);
         return;
      end if;

      --  Signature verified AND cert validated -- the peer is
      --  authenticated for this session. Recorded here (not at
      --  Certificate time, which only proves the chain parsed) so the
      --  ticket we issue after Finished carries the truth.
      S.HC.T12.Client_Authed := True;
      if not S.HC.Cfg.Skip_Verify then
         S.Auth.Client_Cert_Chain_Valid := True;
      end if;

      Append_Transcript (S.HC, Msg);
      declare
         Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
           (Role                => Role_Server,
            Version             => TLS_1_2,
            PSK_Resumed         => False,
            Cert_Requested      => S.HC.Cfg.Request_Client_Cert,
            Client_Cert_Present => S.Auth.Client_Cert_Presented,
            others              => <>);
         Next_St : Connection_State;
         SM_OK   : Boolean;
      begin
         SPARKTLS.State_Machine.Guard_Transition
           (From       => S.State,
            Event      => SPARKTLS.State_Machine.Ev_Certificate_Verify,
            Level      => S.Enc_Level,
            Ctx        => Ctx,
            Reasm_Used => Used (D.Reasm),
            Next       => Next_St,
            OK         => SM_OK);
         if not SM_OK or else Next_St /= Wait_Client_Finished then
            Send_Alert_And_Error (S, Unexpected_Message, Result);
            return;
         end if;
      end;
      S.State := Wait_Client_Finished;
      Result := OK;
   end Handle_Client_CertVerify_Msg_12;

   ------------------------------------------------------------------
   ------------------------------------------------------------------
   --  Expected client Finished verify_data (RFC 5246 7.4.9) over the
   --  current transcript.
   procedure Expected_Client_Finished_12
     (TS      : in SPARKTLS_Transcript.Transcript_State;
      Master  : in Bytes_48;
      Use_384 : in Boolean;
      Exp     : out Key_Schedule_12.Verify_Data_12)
   is
      use Key_Schedule_12;
      TH  : Digest;
      TH4 : SPARKNaCl.Hashing.SHA384.Digest;
   begin
      if Use_384 then
         SPARKTLS_Transcript.Current_384 (TS, TH4);
         Prove_Client_Finished_Label;
         pragma Assert (Valid_Finished_Label (Label_Client_Finished));
         pragma Assert (TH4'Length = 48);
         declare
            TH_Bytes : constant Byte_Seq (0 .. 47) := Byte_Seq (TH4);
         begin
            pragma Assert (TH_Bytes'First = 0);
            pragma Assert (TH_Bytes'Last = 47);
            pragma Assert (TH_Bytes'Length = 48);
            pragma Assert (TH_Bytes'Length = 32 or else TH_Bytes'Length = 48);
            Compute_Finished_12 (Exp, Master, Label_Client_Finished, TH_Bytes, True);
         end;
      else
         SPARKTLS_Transcript.Current_256 (TS, TH);
         Prove_Client_Finished_Label;
         pragma Assert (Valid_Finished_Label (Label_Client_Finished));
         pragma Assert (TH'Length = 32);
         declare
            TH_Bytes : constant Byte_Seq (0 .. 31) := Byte_Seq (TH);
         begin
            pragma Assert (TH_Bytes'First = 0);
            pragma Assert (TH_Bytes'Last = 31);
            pragma Assert (TH_Bytes'Length = 32);
            pragma Assert (TH_Bytes'Length = 32 or else TH_Bytes'Length = 48);
            Compute_Finished_12 (Exp, Master, Label_Client_Finished, TH_Bytes, False);
         end;
      end if;
   end Expected_Client_Finished_12;

   ----------------------------------------------------------------------------
   --  Verify_Client_Finished_12
   --  Validates a complete decrypted Finished message (type, length header,
   --  exact record fit per RFC 5246 7.4.9) and checks verify_data in
   --  constant time. On success appends the message to the transcript and
   --  sets Verified; on failure sends the appropriate alert (encrypted in
   --  the abbreviated-resume flow, where our CCS is already out).
   ----------------------------------------------------------------------------
   procedure Verify_Client_Finished_12
     (S         : in out Session;
      Plaintext : in Byte_Seq;
      PL        : in N32;
      Use_384   : in Boolean;
      Verified  : out Boolean;
      Result    : out Action)
   with
     Pre  => Plaintext'First = 0 and then PL >= 4 and then PL - 1 <= Plaintext'Last,
     Post =>
       (if Verified
        then S.State = S.State'Old
        else S.State = Error_State and then not Has_Plaintext (S) and then Result /= Plaintext_Ready);

   procedure Verify_Client_Finished_12
     (S         : in out Session;
      Plaintext : in Byte_Seq;
      PL        : in N32;
      Use_384   : in Boolean;
      Verified  : out Boolean;
      Result    : out Action)
   is
      use Key_Schedule_12;
      Msg_Type : constant Maybe_HS_Msg := HS_Msg_From_Wire (Plaintext (0));
   begin
      Verified := False;
      if Msg_Type /= HT_Finished then
         if S.HC.T12.Resuming then
            Send_Encrypted_Alert_12 (S, Unexpected_Message, Result);
         else
            Send_Alert_And_Error (S, Unexpected_Message, Result);
         end if;
         return;
      end if;
      if Plaintext (1) /= 0
        or else Plaintext (2) /= 0
        or else Plaintext (3) /= Byte (Finished_Verify_Len)
      then
         --  Finished length mismatch RFC 8446 6.2:
         --  decrypt_error (alert 51). BoGo
         --  TrailingMessageData-ClientFinished expects this
         --  rather than decode_error.
         if S.HC.T12.Resuming then
            Send_Encrypted_Alert_12 (S, Certificate_Verify_Failed, Result);
         else
            Send_Alert_And_Error (S, Certificate_Verify_Failed, Result);
         end if;
         return;
      end if;
      --  RFC 5246 7.4.9: Finished is the last handshake
      --  message in the client's flight. Any bytes in the same
      --  record beyond `4 + Finished_Verify_Len` are excess
      --  data and therefore fatal unexpected_message. In the
      --  abbreviated resume flow, the server has already sent
      --  CCS+Finished, so the alert must use the encrypted
      --  write epoch. In the full flow, the server has not sent
      --  CCS yet, so the alert remains plaintext.
      if PL /= 4 + Finished_Verify_Len then
         if S.HC.T12.Resuming then
            Send_Encrypted_Alert_12 (S, Unexpected_Message, Result);
         else
            Send_Alert_And_Error (S, Unexpected_Message, Result);
         end if;
         return;
      end if;

      declare
         Exp : Verify_Data_12;
      begin
         Expected_Client_Finished_12 (S.HC.TS, S.HC.Master_Secret_12, Use_384, Exp);

         --  Constant-time comparison (prevents timing attacks
         --  on the verify_data). SPARKNaCl.Equal uses XOR
         --  accumulation  no early exit on mismatch.
         declare
            Received : constant Key_Schedule_12.Verify_Data_12 :=
              Key_Schedule_12.Verify_Data_12 (Plaintext (4 .. 4 + Finished_Verify_Len - 1));
         begin
            if not Equal (Byte_Seq (Received), Byte_Seq (Exp)) then
               --  RFC 5246 7.4.9 / 7.2.1: Finished verify
               --  mismatch â fatal alert. Server WRITE state
               --  Encrypted on abbreviated resume (server already sent CCS),
               --  plaintext on full handshake (server CCS not sent yet).
               if S.HC.T12.Resuming then
                  Send_Encrypted_Alert_12 (S, Handshake_Failure, Result);
               else
                  Send_Alert_And_Error (S, Handshake_Failure, Result);
               end if;
               return;
            end if;
         end;
      end;

      Append_Transcript (S.HC, Plaintext (0 .. PL - 1));
      Verified := True;
      Result := OK;
   end Verify_Client_Finished_12;

   --  RFC 5077 3.3 NewSessionTicket (full handshake): issued iff the client
   --  offered the session_ticket extension AND we have configured
   --  ticket-encryption keys. Resumed-flight NSTs (the abbreviated case) are
   --  emitted from a different code path. Appends the NST to the transcript
   --  (RFC 5077 3.5: before the server Finished hash) and to S.Output as a
   --  plaintext handshake record. On failure sets the error state; the
   --  caller aborts the flight.
   procedure Issue_NST_12 (S : in out Session; OK : out Boolean)
   with
     Post =>
       (if OK
        then S.State = S.State'Old
        else S.State = Error_State and then not Has_Plaintext (S))
   is
   begin
      OK := True;
      if S.HC.T12.Ticket_Offered
        and then S.HC.Cfg.Get_Active_TEK /= null
        --  Fail closed without a clock or when ticket issuance is disabled:
        --  Created_At would be 0 and the decrypt-side age check would pass
        --  forever, so the ticket would never expire. Issue none instead.
        and then S.HC.T12.Ticket_Will_Issue
        and then S.HC.Cfg.Get_Time /= null
        and then S.HC.Cfg.TLS12_Ticket_Lifetime > 0
      then
         declare
            use type SPARKTLS.Tickets.Bytes_4;
            --  Sealing key supplied by the caller's store.
            Key_ID_Buf  : Byte_Seq (0 .. 3) := (others => 0);
            TEK_Buf     : Byte_Seq (0 .. 31) := (others => 0);
            Have_TEK    : Boolean := False;
            Nonce_Buf   : Byte_Seq (0 .. 11);
            Plain       : SPARKTLS.Tickets.Ticket_Plain;
            Ticket_Buf  : Byte_Seq (0 .. 255);
            Ticket_Len  : N32;
            NST_Buf     : Byte_Seq (0 .. 271);
            NST_Total   : N32;
            NST_Rec_Out : N32;
            Rand_OK     : Boolean;
         begin
            S.HC.Cfg.Get_Active_TEK.all (Key_ID_Buf, TEK_Buf, Have_TEK);
            if not Have_TEK then
               pragma Warnings (GNATProve, Off, "statement has no effect");
               Sanitize (TEK_Buf);
               pragma Warnings (GNATProve, On, "statement has no effect");
               Enter_Error_State (S, Internal_Error);
               OK := False;
               return;
            end if;
            Draw (Nonce_Buf, Rand_OK);
            if not Rand_OK then
               pragma Warnings (GNATProve, Off, "statement has no effect");
               Sanitize (TEK_Buf);
               pragma Warnings (GNATProve, On, "statement has no effect");
               --  No nonce, no ticket, and the flight is aborted with the
               --  reason.
               Enter_Error_State (S, Entropy_Failure);
               OK := False;
               return;
            end if;

            --  Ticket plaintext = master_secret + suite + creation
            --  time + sid_len=0 (we don't encode the SID in the
            --  encrypted state; clients echo their own SID on
            --  resumption attempts). Created_At drives the
            --  expiry check on the decrypt side; without
            --  Cfg.Get_Time we encode 0 and Decrypt_Ticket skips
            --  the age window check (acceptable for dev / test).
            Plain.Secret := S.HC.Master_Secret_12;
            Plain.Secret_Len := 48;
            Plain.Kind := SPARKTLS.Tickets.Kind_TLS12;
            Plain.Suite := Wire_Of (S.Negotiated_Suite);
            --  Seal EMS state and whether the client authenticated
            --  (CertificateVerify + validation) in this full handshake.
            Plain.EMS := S.HC.Use_EMS;
            Plain.Client_Auth := S.HC.T12.Client_Authed;
            --  Bind the SNI this ticket is issued under (RFC 6066 3).
            SPARKTLS.Tickets.Hash_Server_Name (S.HC.Peer_SNI, Plain.SNI_Hash);
            Plain.Created_At :=
              (if S.HC.Cfg.Get_Time /= null
               then SPARKTLS.Tickets.To_Unix_Seconds (S.HC.Cfg.Get_Time.all)
               else 0);
            Plain.SID_Len := 0;
            Plain.SID := (others => 0);

            SPARKTLS.Tickets.Encrypt_Ticket
              (Plain      => Plain,
               Key_ID     => SPARKTLS.Tickets.Bytes_4 (Key_ID_Buf),
               TEK        => SPARKTLS.Tickets.Bytes_32 (TEK_Buf),
               Nonce      => SPARKTLS.Tickets.Bytes_12 (Nonce_Buf),
               Ticket     => Ticket_Buf,
               Ticket_Len => Ticket_Len);
            --  Sealed; the key and the plaintext master secret go.
            pragma Warnings (GNATProve, Off, "statement has no effect");
            Sanitize (TEK_Buf);
            Sanitize (Plain.Secret);
            pragma Warnings (GNATProve, On, "statement has no effect");

            --  Build NewSessionTicket handshake message via RFLX.
            SPARKTLS.Handshake.TLS12.Build_New_Session_Ticket_12
              (Lifetime_Hint => S.HC.Cfg.TLS12_Ticket_Lifetime,
               Ticket        => Ticket_Buf (0 .. Ticket_Len - 1),
               Result        => NST_Buf,
               Len           => NST_Total);
            if NST_Total = 0 then
               Enter_Error_State (S, Insufficient_Buffer);
               OK := False;
               return;
            end if;
            pragma Assert (NST_Total > 0);
            pragma Assert (NST_Total - 1 <= NST_Buf'Last);

            declare
               NST_Last : constant N32 := NST_Total - 1;
               NST_Data : Byte_Seq renames NST_Buf (0 .. NST_Last);
            begin
               pragma Assert (NST_Data'Length > 0);

               --  Append to transcript BEFORE server Finished hash.
               Append_Transcript (S.HC, NST_Data);

               --  Emit as plaintext handshake record (server WRITE
               --  state still pre-CCS).
               Records.Build_Handshake_Record (NST_Data, S.Output, NST_Rec_Out);
               if NST_Rec_Out = 0 then
                  Enter_Error_State (S, Insufficient_Buffer);
                  OK := False;
                  return;
               end if;
            end;
         end;
      end if;
   end Issue_NST_12;

   --  Full-handshake server flight: [NST?] + CCS + encrypted Finished,
   --  assembled in a scratch buffer and committed to S.Output atomically
   --  (all or nothing). The Finished encryption advances
   --  S.Server_App.Counter, so a commit failure after encryption is fatal:
   --  the burned nonce stays burned and the connection dies here. On any
   --  failure the error state is set and OK is False.
   --
   --  NST goes BEFORE CCS (RFC 5077 3.3): server's WRITE state is still
   --  plaintext until CCS, so NST is a plaintext handshake record.
   procedure Commit_Finished_Flight_12 (S : in out Session; Use_384 : in Boolean; OK : out Boolean)
   with
     Post =>
       (if OK
        then S.State = S.State'Old
        else S.State = Error_State and then not Has_Plaintext (S))
   is
      procedure Flight (S : in out Session; Use_384 : in Boolean; OK : out Boolean)
      with
        Post =>
          (if OK
           then S.State = S.State'Old
           else S.State = Error_State and then not Has_Plaintext (S))
      is
         NST_OK  : Boolean;
         CCS_Out : N32;
         EO      : N32;
         FB      : Byte_Seq (0 .. Finished_12_Total_Len - 1);
         FL      : N32;
      begin
         OK := False;
         Issue_NST_12 (S, NST_OK);
         if not NST_OK then
            return;
         end if;

         Records.Build_CCS_Record (S.Output, CCS_Out);
         if CCS_Out = 0 then
            Enter_Error_State (S, Insufficient_Buffer);
            return;
         end if;

         Build_Server_Finished_12 (S.HC.TS, S.HC.Master_Secret_12, Use_384, FB, FL);

         pragma Assert (FB'First = 0);
         pragma Assert (FB'Last = Finished_12_Total_Len - 1);
         pragma Assert (S.HC.Server_Write_IV_12'First = 0);
         pragma Assert (S.HC.Server_Write_IV_12'Last = 11);
         pragma Assert (S.HC.Server_Write_IV_12'Length = Records.TLS12.Implicit_IV_Len);

         Records.TLS12.Build_Encrypted_Record_12
           (FB (0 .. FL - 1), 16#16#, S.Server_App, S.HC.Server_Write_IV_12, S.Output, EO);

         if EO = 0 then
            --  Fatal path: no rewind, the burned nonce stays
            --  burned and the connection dies here.
            Enter_Error_State (S, Insufficient_Buffer);
            return;
         end if;

         --  Atomic commit
         OK := True;
      end Flight;

   begin
      Begin_Flight (S);
      Flight (S, Use_384, OK);
      End_Flight (S, Failed => not OK);
   end Commit_Finished_Flight_12;

   procedure Process_Client_Finished_12
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action)
   with
     Pre  => S.State = Wait_Client_Finished,
     Post =>
       Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready)
   is
      use SPARKTLS.Records.TLS12;
      use Key_Schedule_12;
      Rec       : Records.Parse_Result;
      Flight_OK : Boolean;
      Use_384   : constant Boolean :=
        S.Negotiated_Suite
        in Suite_ECDHE_RSA_AES256_GCM_SHA384 | Suite_ECDHE_ECDSA_AES256_GCM_SHA384;
   begin
      if Input_Available (S) = 0 then
         Result := Need_Input;
         return;
      end if;

      Records.Parse_Record_Header
        (Byte_Seq (S.Input.Storage (Ix (S.Input.Read_Pos) .. Ix (S.Input.Write_Pos - 1))), Available (S.Input), Rec);
      if not Rec.OK then
         --  RFC 5246 7.2.1: alerts are under the current write
         --  state. We're past the client's CCS (READ side encrypted)
         --  but before our own CCS (WRITE side still plaintext), so
         --  the alert MUST be plaintext.
         if Rec.Bad_Version then
            Send_Alert_And_Error (S, Protocol_Version, Result);
         elsif Rec.Overflow then
            Send_Alert_And_Error (S, Records.Overflow_Error (Rec, Read_Encrypted => True), Result);
         elsif Rec.Record_Len > 0 then
            --  A complete record with an undefined content type (RFC 5246
            --  6.2.1: ContentType is one of 20..23). Waiting for more input
            --  here left the record unread and the connection hanging
            --  (TLS-Anvil sendNotDefinedRecordTypesWithCCSAndFinished).
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_Alert_And_Error (S, Unexpected_Message, Result);
         else
            Result := Need_Input;
         end if;
         return;
      end if;

      if Rec.Content /= Records.Content_Handshake then
         S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
         Send_Alert_And_Error (S, Unexpected_Message, Result);
         return;
      end if;

      declare
         Frag_Len : constant N32 := Rec.Fragment_Len;
         FS       : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
      begin
         if Frag_Len > Max_Record_Plaintext + TLS12_Record_Overhead then
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_Alert_And_Error (S, Record_Overflow, Result);
            return;
         end if;

         declare
            Min_Frag : constant N32 :=
              (if S.Client_App.Suite = Suite_CHACHA20_POLY1305_SHA256
               then GCM_Tag_Len + 1
               else Explicit_Nonce_Len + GCM_Tag_Len + 1);
         begin
            if Frag_Len < Min_Frag then
               --  RFC 5246 6.2.3.3: a record too short to hold nonce and
               --  tag cannot decrypt, and a decryption failure is
               --  bad_record_mac.
               S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
               Send_Alert_And_Error (S, Bad_Record_MAC, Result);
               return;
            end if;
         end;

         pragma Assert (FS + Frag_Len <= S.Input.Write_Pos);

         declare
            Encrypted : Byte_Seq (0 .. Frag_Len - 1);
            Hdr       : Byte_Seq (0 .. 4);
            Plaintext : Byte_Seq (0 .. Frag_Len - 1);
            PL        : N32;
            DV        : Boolean;
            Fin_OK    : Boolean;
         begin
            for I in N32 range 0 .. Frag_Len - 1 loop
               Encrypted (I) := S.Input.Storage (Ix (FS + I));
            end loop;
            for I in N32 range 0 .. 4 loop
               Hdr (I) := S.Input.Storage (Ix (S.Input.Read_Pos + I));
            end loop;

            Decrypt_Record_12
              (Encrypted, Hdr, S.Client_App, S.HC.Client_Write_IV_12, Plaintext, PL, DV);
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;

            if not DV then
               if S.HC.T12.Resuming then
                  Send_Encrypted_Alert_12 (S, Bad_Record_MAC, Result);
               else
                  Send_Alert_And_Error (S, Bad_Record_MAC, Result);
               end if;
               return;
            end if;

            if Used (D.Reasm) > 0 or else PL < 4 then
               if Used (D.Reasm) = 0 and then PL = 0 then
                  if S.HC.T12.Resuming then
                     Send_Encrypted_Alert_12 (S, Decode_Error, Result);
                  else
                     Send_Alert_And_Error (S, Decode_Error, Result);
                  end if;
                  return;
               end if;

               --  Append ALL plaintext bytes from this record (not capped at
               --  Wanted) so a valid < 4-byte header split followed by the
               --  remaining 13..15 bytes of Finished succeeds cleanly, while
               --  any excess bytes beyond Finished_12_Total_Len are still
               --  caught immediately below as Unexpected_Message.
               if PL > Free_Space (D.Reasm) then
                  Reset (D.Reasm);
                  if S.HC.T12.Resuming then
                     Send_Encrypted_Alert_12 (S, Unexpected_Message, Result);
                  else
                     Send_Alert_And_Error (S, Unexpected_Message, Result);
                  end if;
                  return;
               end if;
               if PL > 0 then
                  Append (D.Reasm, Plaintext (0 .. PL - 1));
               end if;

               if Header_Ready (D.Reasm) then
                  if Declared_Type (D.Reasm) /= HS_Msg_Wire (HT_Finished) then
                     Reset (D.Reasm);
                     if S.HC.T12.Resuming then
                        Send_Encrypted_Alert_12 (S, Unexpected_Message, Result);
                     else
                        Send_Alert_And_Error (S, Unexpected_Message, Result);
                     end if;
                     return;
                  end if;
                  if Declared_Size (D.Reasm) /= Finished_12_Total_Len then
                     Reset (D.Reasm);
                     if S.HC.T12.Resuming then
                        Send_Encrypted_Alert_12 (S, Certificate_Verify_Failed, Result);
                     else
                        Send_Alert_And_Error (S, Certificate_Verify_Failed, Result);
                     end if;
                     return;
                  end if;
                  if Used (D.Reasm) > Finished_12_Total_Len then
                     Reset (D.Reasm);
                     if S.HC.T12.Resuming then
                        Send_Encrypted_Alert_12 (S, Unexpected_Message, Result);
                     else
                        Send_Alert_And_Error (S, Unexpected_Message, Result);
                     end if;
                     return;
                  end if;
               end if;

               if not Has_Message (D.Reasm) then
                  Result := (if Input_Available (S) > 0 then OK else Need_Input);
                  return;
               end if;

               declare
                  Full : constant Message_Bytes := Message (D.Reasm);
               begin
                  if Full'Length > N32 (Plaintext'Length) then
                     Reset (D.Reasm);
                     if S.HC.T12.Resuming then
                        Send_Encrypted_Alert_12 (S, Decode_Error, Result);
                     else
                        Send_Alert_And_Error (S, Decode_Error, Result);
                     end if;
                     return;
                  end if;

                  Plaintext (0 .. Full'Length - 1) := Byte_Seq (Full);
                  PL := Full'Length;
                  Reset (D.Reasm);
               end;
            elsif PL >= 4 then
               if Plaintext (0) = HS_Msg_Wire (HT_Finished)
                 and then Plaintext (1) = 0
                 and then Plaintext (2) = 0
                 and then Plaintext (3) = Byte (Finished_Verify_Len)
                 and then Finished_12_Total_Len > PL
               then
                  Reset (D.Reasm);
                  Append (D.Reasm, Plaintext (0 .. PL - 1));
                  Result := (if Input_Available (S) > 0 then OK else Need_Input);
                  return;
               end if;
            end if;

            if PL < 4 then
               Send_Alert_And_Error (S, Decode_Error, Result);
               return;
            end if;

            Verify_Client_Finished_12 (S, Plaintext, PL, Use_384, Fin_OK, Result);
            if not Fin_OK then
               return;
            end if;
         end;
      end;

      --  Atomic flight assembly: build [NST?] + CCS + encrypted Finished
      --  into a scratch buffer; commit only if the whole flight fits in
      --  S.Output. The Finished encryption advances S.Server_App.Counter, so
      --  we save it and roll back on commit failure to keep AEAD nonces
      --  in sync with what the peer actually sees.
      --
      --  NST goes BEFORE CCS (RFC 5077 3.3): server's WRITE state is
      --  still plaintext until CCS, so NST is a plaintext handshake
      --  record (content type 22). NST is appended to the transcript
      --  before the server's Finished hash is computed (RFC 5077 3.5).
      --
      --  SKIPPED in the resumed (abbreviated) handshake: the server
      --  already sent SH+NST+CCS+Finished before the client's
      --  Finished. RFC 5077 3.3  the abbreviated flight inverts
      --  the order so this code path must NOT re-emit.
      if not S.HC.T12.Resuming then
         Commit_Finished_Flight_12 (S, Use_384, Flight_OK);
         if not Flight_OK then
            Result := Error_Alert;
            return;
         end if;
      end if;  --  end "if not S.HC.T12.Resuming"

      S.Auth.Finished_Verified := True;

      --  Copy TLS 1.2 state to Session
      S.Client_IV_12 := S.HC.Client_Write_IV_12;
      S.Server_IV_12 := S.HC.Server_Write_IV_12;
      S.Use_EMS := S.HC.Use_EMS;
      S.Negotiated_Group :=
        (if S.HC.KE.Negotiated then S.HC.KE.Curve else Group_None);
      S.Negotiated_Sig_Scheme := S.HC.Negotiated_Sig_Algo;
      --  Counters live inside S.Client_App / S.Server_App: no mirror.

      pragma Assert (Used (D.Reasm) = 0);
      declare
         Connected_OK : Boolean;
      begin
         Commit_Connected_State (S, Connected_OK, Reasm_Used => Used (D.Reasm));
         if not Connected_OK then
            Result := Error_Alert;
            return;
         end if;
      end;
      S.Handshake_Just_Done := True;
      Result := (if Output_Pending (S) > 0 then Has_Output else Handshake_Done);
      if Result = Handshake_Done then
         S.Handshake_Just_Done := False;
      end if;
   end Process_Client_Finished_12;

   ------------------------------------------------------------------
   procedure Advance_Handshake_12
     (S : in out Server_Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action) is
   begin
      case S.State is
         when Server_Hello_Sent                                 =>
            if Output_Pending (S) > 0 then
               Result := Has_Output;
            else
               declare
                  Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
                    (Role           => Role_Server,
                     Version        => TLS_1_2,
                     PSK_Resumed    => False,
                     Cert_Requested => S.HC.Cfg.Request_Client_Cert,
                     others         => <>);
                  Next_St : Connection_State;
                  SM_OK   : Boolean;
               begin
                  SPARKTLS.State_Machine.Guard_Transition
                    (From       => S.State,
                     Event      => SPARKTLS.State_Machine.Ev_Server_Hello,
                     Level      => S.Enc_Level,
                     Ctx        => Ctx,
                     Reasm_Used => 0,
                     Next       => Next_St,
                     OK         => SM_OK);
                  if not SM_OK
                    or else (if S.HC.Cfg.Request_Client_Cert
                             then Next_St /= Wait_Client_Certificate
                             else Next_St /= Wait_Client_Finished)
                  then
                     Send_Alert_And_Error (S, Unexpected_Message, Result);
                     return;
                  end if;
               end;
               if S.HC.Cfg.Request_Client_Cert then
                  Set_State (S, Wait_Client_Certificate);
               else
                  --  Process_Client_Finished_12 first consumes the
                  --  ClientKeyExchange and CCS before the Finished.
                  Set_State (S, Wait_Client_Finished);
               end if;
               Result := (if Input_Available (S) > 0 then OK else Need_Input);
            end if;

         when Wait_Client_Certificate | Wait_Client_Cert_Verify =>
            --  Certificate, ClientKeyExchange and CertificateVerify all
            --  arrive as handshake records and go through one message pump
            --  (they may share a record or span several).
            Process_Client_Certificate_12 (S, D, Result);

         when Wait_Client_Finished                              =>
            if not S.HC.CKE_Received_12 then
               Process_Client_Key_Exchange_12 (S, D, Result);
            elsif not S.HC.CCS_Received then
               --  The CKE handler also accepts the following CCS record.
               Process_Client_Key_Exchange_12 (S, D, Result);
            else
               Process_Client_Finished_12 (S, D, Result);
            end if;

         when others                                            =>
            Enter_Error_State (S, Internal_Error);
            Result := Error_Alert;
      end case;
   end Advance_Handshake_12;

   procedure Process_Connected_12 (S : in out Session; Result : out Action) is
      use SPARKTLS.Records.TLS12;
      Rec : Records.Parse_Result;
   begin
      if Input_Available (S) = 0 then
         Result := (if Output_Pending (S) > 0 then Has_Output else Need_Input);
         return;
      end if;

      Records.Parse_Record_Header
        (Byte_Seq (S.Input.Storage (Ix (S.Input.Read_Pos) .. Ix (S.Input.Write_Pos - 1))), Available (S.Input), Rec);

      --  RFC 5246 7.2.1 / 7.2.2: post-Finished alerts MUST be
      --  encrypted under the app keys; a plaintext alert lands as a
      --  bad record type on the peer (same root cause as the 2.8
      --  TLS 1.3 mTLS bypass).
      if Rec.Overflow then
         Send_Encrypted_Alert_Connected_12 (S, Records.Overflow_Error (Rec, Read_Encrypted => True), Result);
         return;
      end if;
      if Rec.Bad_Version then
         Send_Encrypted_Alert_Connected_12 (S, Protocol_Version, Result);
         return;
      end if;
      if not Rec.OK then
         if Rec.Record_Len > 0 then
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_Encrypted_Alert_Connected_12 (S, Unexpected_Message, Result);
         else
            Result := Need_Input;
         end if;
         return;
      end if;

      pragma Assert (Rec.Record_Len <= S.Input.Write_Pos - S.Input.Read_Pos);

      --  RFC 5246 7.1: ChangeCipherSpec belongs to a handshake. After
      --  Finished it is a state-machine violation whether it arrives in
      --  plaintext or under the current keys: unexpected_message, as
      --  BoringSSL and OpenSSL answer (TLS-Anvil
      --  secondChangeCipherSpecAfterHandshake[Unencrypted]). Until
      --  2026-09 it was silently dropped.
      if Rec.Content = Records.Content_Change_Cipher_Spec then
         S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
         Send_Encrypted_Alert_Connected_12 (S, Unexpected_Message, Result);
         return;
      end if;

      --  Only app_data, alert, and (for TLS 1.2 renegotiation refusal)
      --  encrypted handshake records are valid after Connected. Every
      --  handshake record MUST be AEAD-decrypted first so S.Client_App.Counter
      --  stays synchronized and unauthenticated/forged records cannot elicit
      --  encrypted no_renegotiation alerts or burn Server_App.Counter headroom.
      if Rec.Content not in
           Records.Content_Application_Data
           | Records.Content_Alert
           | Records.Content_Handshake
      then
         S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
         Send_Encrypted_Alert_Connected_12 (S, Unexpected_Message, Result);
         return;
      end if;

      declare
         Frag_Len : constant N32 := Rec.Fragment_Len;
         FS       : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
      begin
         if Frag_Len > Max_Record_Plaintext + TLS12_Record_Overhead then
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_Encrypted_Alert_Connected_12 (S, Record_Overflow, Result);
            return;
         end if;

         pragma Assert (FS + Frag_Len <= S.Input.Write_Pos);

         declare
            Encrypted : Byte_Seq (0 .. Frag_Len - 1);
            Hdr       : Byte_Seq (0 .. 4);
            Plaintext : Byte_Seq (0 .. Frag_Len - 1);
            PL        : N32;
            DV        : Boolean;
         begin
            for I in N32 range 0 .. Frag_Len - 1 loop
               Encrypted (I) := S.Input.Storage (Ix (FS + I));
            end loop;
            for I in N32 range 0 .. 4 loop
               Hdr (I) := S.Input.Storage (Ix (S.Input.Read_Pos + I));
            end loop;

            declare
               --  ChaCha20-Poly1305 (RFC 7905) omits the on-wire
               --  explicit_nonce; AES-GCM (RFC 5288) includes it.
               Min_Frag : constant N32 :=
                 (if S.Client_App.Suite = Suite_CHACHA20_POLY1305_SHA256
                  then GCM_Tag_Len
                  else Explicit_Nonce_Len + GCM_Tag_Len);
            begin
               if Frag_Len < Min_Frag then
                  --  RFC 5246 6.2.3.3: too short to decrypt is a decryption
                  --  failure, bad_record_mac (tlsfuzzer chacha20 "N bytes
                  --  long ciphertext").
                  S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
                  Send_Encrypted_Alert_Connected_12 (S, Bad_Record_MAC, Result);
                  return;
               end if;
               if Frag_Len - Min_Frag > Max_Record_Plaintext then
                  --  RFC 5246 6.2.1: the plaintext this record carries would
                  --  exceed 2^14 bytes; record_overflow, not a MAC failure
                  --  (tlsfuzzer chacha20 "too big plaintext").
                  S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
                  Send_Encrypted_Alert_Connected_12 (S, Record_Overflow, Result);
                  return;
               end if;
            end;

            --  The old `= Unsigned_64'Last` pre-guard is gone: it was dead
            --  by type (Record_Counter tops out one below), the #46
            --  off-by-one. Counter exhaustion now fails closed INSIDE
            --  Decrypt_Record_12, once, as Valid = False.
            Decrypt_Record_12 (Encrypted, Hdr, S.Client_App, S.Client_IV_12, Plaintext, PL, DV);
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;

            if not DV then
               Send_Encrypted_Alert_Connected_12 (S, Bad_Record_MAC, Result);
               return;
            end if;

            pragma
              Assert_And_Cut
                (S.State in Connected | Closing
                 and then Session_Security_Invariant (S)
                 and then Auth_Invariant (S)
                 and then Policy_Invariant (S)
                 and then Key_Invariant (S)
                 and then Rec.Content in
                            Records.Content_Application_Data
                            | Records.Content_Alert
                            | Records.Content_Handshake
                 and then PL <= N32 (Plaintext'Length)
                 and then Plaintext'First = 0
                 and then PL <= Max_Record_Plaintext
                 and then S.App_Data_Len <= Max_Record_Plaintext
                 and then S.Empty_Records_Recvd <= Max_Empty_Records);

            case Rec.Content is
               when Records.Content_Handshake =>
                  --  RFC 5246 7.4.1.2 / RFC 5746: an authenticated ClientHello
                  --  in Connected is a renegotiation attempt -> reply with an
                  --  encrypted no_renegotiation warning alert (level 1, desc 100)
                  --  and continue (BoGo Renegotiate-Server-Forbidden). Reject
                  --  any other handshake message (including TLS 1.3 KeyUpdate)
                  --  or any handshake record while Closing as fatal
                  --  unexpected_message.
                  if S.State = Closing
                    or else PL = 0
                    or else Plaintext (0) /= HS_Msg_Wire (HT_Client_Hello)
                  then
                     Send_Encrypted_Alert_Connected_12 (S, Unexpected_Message, Result);
                  else
                     declare
                        A : N32;
                     begin
                        Abort_Flight (S);
                        Records.TLS12.Build_Alert_Record_12
                          (Level       => 1,
                           Desc        => 100,
                           Keys        => S.Server_App,
                           Implicit_IV => S.Server_IV_12,
                           Output      => S.Output,
                           Bytes_Out   => A);
                        pragma Assert (A <= N32 (S.Output.Storage'Length));
                     end;
                     pragma
                       Assert_And_Cut
                         (S.State in Connected | Closing
                          and then S.Enc_Level = Level_Application
                          and then Auth_Invariant (S)
                          and then Policy_Invariant (S)
                          and then Key_Invariant (S));
                     Result := (if Output_Pending (S) > 0 then Has_Output else OK);
                  end if;

               when Records.Content_Application_Data =>
                  if S.State = Closing and then PL > 0 then
                     Send_Encrypted_Alert_Connected_12 (S, Unexpected_Message, Result);
                  elsif PL > 0
                    and then S.App_Data_Len <= S.App_Data'Length
                    and then PL <= S.App_Data'Length - S.App_Data_Len
                  then
                     S.App_Data (S.App_Data_Len .. S.App_Data_Len + PL - 1) :=
                       Plaintext (0 .. PL - 1);
                     S.App_Data_Len := S.App_Data_Len + PL;
                     S.Empty_Records_Recvd := 0;
                     Result := Plaintext_Ready;
                  elsif PL > 0 then
                     Send_Encrypted_Alert_Connected_12 (S, Internal_Error, Result);
                  else
                     --  Check BEFORE incrementing: the counter then never exceeds the
                     --  cap, so the bound holds BY CONSTRUCTION rather than being
                     --  asserted. Behaviour is identical (the same alert/record
                     --  triggers the error either way) and it is what makes the
                     --  narrowed field subtype and its AoRTE check provable.
                     if S.Empty_Records_Recvd >= Max_Empty_Records then
                        Enter_Error_State (S, Unexpected_Message);
                        Result := Error_Alert;
                     else
                        S.Empty_Records_Recvd := S.Empty_Records_Recvd + 1;
                        Result := OK;
                     end if;
                  end if;

               when Records.Content_Alert            =>
                  if PL >= 2 and then Plaintext (1) = 0 then
                     --  RFC 8446 6.1: record the orderly close, so the
                     --  application can distinguish a finished stream
                     --  from a truncated one, and so the Closing branch
                     --  knows both directions are shut.
                     S.Peer_Closed_Cleanly := True;
                     --  close_notify received  RFC 5246 7.2.1 (and
                     --  RFC 8446 6.1) require a close_notify reply at
                     --  warning level (1) before tearing the
                     --  connection down. Without this TLS-Anvil's
                     --  closeNotify test sees a level-2 alert from us.
                     --  Reply only from Connected: in Closing ours is
                     --  already on the wire and this is the peer's answer
                     --  to it (same as the TLS 1.3 engines).
                     if S.State = Connected then
                        declare
                           A : N32;
                        begin
                           Abort_Flight (S);
                           Records.TLS12.Build_Alert_Record_12
                             (Level       => 1,
                              Desc        => 0,
                              Keys        => S.Server_App,
                              Implicit_IV => S.Server_IV_12,
                              Output      => S.Output,
                              Bytes_Out   => A);
                           pragma Assert (A <= N32 (S.Output.Storage'Length));
                        end;
                        declare
                           Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
                             (Role    => Role_Server,
                              Version => TLS_1_2,
                              others  => <>);
                           Next_St : Connection_State;
                           SM_OK   : Boolean;
                        begin
                           SPARKTLS.State_Machine.Guard_Transition
                             (From       => S.State,
                              Event      => SPARKTLS.State_Machine.Ev_Close_Notify,
                              Level      => S.Enc_Level,
                              Ctx        => Ctx,
                              Reasm_Used => 0,
                              Next       => Next_St,
                              OK         => SM_OK);
                           pragma Assert (SM_OK and then Next_St = Closing);
                        end;
                        Set_State (S, Closing);
                     end if;
                     pragma Assert_And_Cut
                       (S.State in Connected | Closing
                        and then S.Enc_Level = Level_Application
                        and then Auth_Invariant (S)
                        and then Policy_Invariant (S)
                        and then Key_Invariant (S));
                     if Output_Pending (S) > 0 then
                        Result := Has_Output;
                     else
                        Result := Shutdown;
                     end if;
                  else
                     --  Peer's fatal alert: report its description.
                     Enter_Error_State
                       (S, (if PL >= 2 then Error_From_Alert (Plaintext (1)) else Unexpected_Message));
                     Result := Error_Alert;
                  end if;

               when others                           =>
                  --  RFC 5246 6 / RFC 8446 5.1: an unrecognised record
                  --  content type is unexpected_message, not something to
                  --  skip. Silently returning OK let a peer feed us
                  --  records we neither processed nor rejected.
                  Enter_Error_State (S, Unexpected_Message);
                  Result := Error_Alert;
            end case;
         end;
      end;
   end Process_Connected_12;

end SPARKTLS.Server.TLS12;
