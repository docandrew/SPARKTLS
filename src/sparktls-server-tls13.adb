with Interfaces;                    use Interfaces;
with SPARKNaCl.Hashing.SHA384;
with SPARKTLS.RFLX_Borrow;
with SPARKTLSCrypto.Hashing.SHA256; use SPARKTLSCrypto.Hashing.SHA256;
with SPARKTLSCrypto.MAC;            use SPARKTLSCrypto.MAC;
with SPARKTLSCrypto.HKDF;           use SPARKTLSCrypto.HKDF;

with SPARKTLSCrypto.Ed25519;
with SPARKTLS_Reassembly;  use SPARKTLS_Reassembly;
with SPARKTLS.HS_Pool;
with SPARKTLS.Records;     use SPARKTLS.Records;
with SPARKTLS.Cert_Verify; use SPARKTLS.Cert_Verify;
with SPARKTLS.Handshake;
with SPARKTLS.Handshake.TLS13;
with SPARKTLS.Handshake.Server_Msgs;
with SPARKTLS.Key_Schedule;
with SPARKTLS.Key_Update;
with SPARKTLS.State_Machine;
with X509;
with SPARKTLS.RFLX_Bridge;
with RFLX.RFLX_Builtin_Types;
with RFLX.TLS_Handshake.New_Session_Ticket;
with RFLX.TLS_Handshake.NST_Extensions;
with RFLX.TLS_Handshake.NST_Extension;
with RFLX.Tls_Extensiontype_Values;
use type X509.Algorithm_ID;
use type X509.Certificate;
with SPARKTLSCrypto.HMAC384;
with SPARKTLSCrypto.HKDF384;
with SPARKTLSCrypto.P384.Field;
with SPARKTLSCrypto.P384.ECDSA;
use SPARKTLSCrypto;
with SPARKTLS.Tickets;

with SPARKTLS_Transcript;
use type SPARKTLS_Transcript.Transcript_State;
with SPARKTLSCrypto.Hashing.SHA256;
with SPARKTLSCrypto.Hashing.SHA384;

package body SPARKTLS.Server.TLS13
  with SPARK_Mode => On
is
   pragma Unevaluated_Use_Of_Old (Allow);

   --  Advertised TLS 1.3 ticket lifetime (RFC 8446 4.6.1 ticket_lifetime),
   --  in seconds. Used both when issuing the NewSessionTicket and as the
   --  Max_Age expiry window when opening a presented sealed ticket, so the
   --  two never drift apart.
   TLS13_Ticket_Lifetime_Secs : constant Unsigned_32 := 3600;

   function Server_Active (S : Session) return Boolean
   is (S.Role = Role_Server and then S.State not in Idle | Closing | Closed | Error_State)
   with Ghost;

   procedure Complete_Client_Hello_Retry
     (S                      : in out Session;
      D                      : in out SPARKTLS.HS_Pool.HS_Data;
      Msg                    : in Byte_Seq;
      Consume_Current_Record : in Boolean;
      Record_Len             : in N32;
      Ready_To_Build         : out Boolean;
      Result                 : out Action)
   with
     Pre =>
       Server_Active (S)
       and then S.Version = TLS_1_3
       and then S.State = Wait_Client_Hello_Retry
       and then S.Role = Role_Server
       and then Msg'First = 0
       and then Msg'Last <= N32 (Max_HS_Msg) - 1
       and then (if Consume_Current_Record
                 then
                   Record_Len <= Available (S.Input)
                   and then S.Input.Read_Pos <= N32'Last - Record_Len),
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then
         (if Ready_To_Build
          then
            Server_Active (S)
            and then S.Version = TLS_1_3
            and then S.State = Wait_Client_Hello_Retry
            and then S.Role = Role_Server
            and then Used (D.Reasm) = 0
            and then Result = OK);

   procedure Validate_Client_Hello_Retry
     (S     : in out Session;
      D     : in out SPARKTLS.HS_Pool.HS_Data;
      Msg   : in Byte_Seq;
      Valid : out Boolean;
      --  Alert to send when not Valid: illegal_parameter, or
      --  missing_extension when CH2 dropped CH1's pre_shared_key.
      Err   : out Error_Code)
   with
     Pre =>
       Server_Active (S)
       and then S.Version = TLS_1_3
       and then S.State = Wait_Client_Hello_Retry
       and then S.Role = Role_Server
       and then Msg'First = 0
       and then Msg'Length > 0
       and then Msg'Last <= N32 (Max_HS_Msg) - 1,
     Post =>
       Server_Active (S)
       and then S.State = Wait_Client_Hello_Retry
       and then S.Role = Role_Server
       and then S.Input.Read_Pos = S.Input.Read_Pos'Old
       and then S.Input.Write_Pos = S.Input.Write_Pos'Old
       and then S.Version = TLS_1_3
       and then not S.HC.Using_PSK
       and then not S.Auth.PSK_Resumed
       and then not S.Auth.Resumed_Client_Auth
       and then S.HC.Negotiated_Sig_Algo = Scheme_None
       and then S.HC.Local_PQ_Auth = PQ_Auth_None
       and then S.HC.Peer_PQ_Auth = PQ_Auth_None
       and then (if Valid then
                   S.Negotiated_Suite = S.Negotiated_Suite'Old
                   and then S.HC.Legacy_Session_ID_Len = S.HC.Legacy_Session_ID_Len'Old
                   and then S.HC.Legacy_Session_ID = S.HC.Legacy_Session_ID'Old
                   and then S.HC.Client_Random = S.HC.Client_Random'Old
                   and then S.HC.Has_TLS_1_3
                   and then not S.HC.Early_Data_Offered
                   and then S.HC.PSK.Offered = S.HC.PSK.Offered'Old);

   procedure Build_Server_Flight_After_Client_Hello_Retry
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg    : in Ready_Config;
      Result : out Action)
   with
     Pre  =>
       Server_Active (S)
       and then S.Version = TLS_1_3
       and then S.State = Wait_Client_Hello_Retry
       and then S.Role = Role_Server
       and then Used (D.Reasm) = 0,
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready);
   procedure Handle_Client_Hello_Retry
     (S      : in out Server_Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Result : out Action)
      --  Same shape as Handle_Wait_Client_Hello: without a state Pre the
      --  prover knows nothing about S.State on entry, so the eight
      --  Send_Alert_And_Error (S, ...) calls in the body cannot discharge
      --  that callee's one-line state precondition. Discharged by the
      --  "when Wait_Client_Hello_Retry =>" arm of Advance_Handshake.
   with
     Pre  => S.Version = TLS_1_3 and then S.State = Wait_Client_Hello_Retry,
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready);

   procedure Build_Hello_Retry_Request
     (S       : in out Session;
      Group   : in ECDHE_Group;
      Built   : out Boolean)
   with
     Pre => Server_Active (S),
     Post => S.State = S.State'Old;

   procedure Append_And_Encrypt_Server_HS
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext : in Byte_Seq;
      Result    : out Action;
      Emitted   : out Boolean)
   with
     Pre =>
       Server_Active
         (S)
         --  transcript-append bound
       and then Plaintext'Last < N32'Last - 256
       and then Plaintext'Length > 0
       and then Plaintext'Length <= Max_Fragment
       and then Plaintext'Length < Transcript_Capacity,
     Post =>
       (if Emitted
        then
          Server_Active (S)
          and then S.State = S.State'Old
          and then S.Role = S.Role'Old
          and then S.Negotiated_Suite = S.Negotiated_Suite'Old
          and then Result = OK)
       and then (if not Emitted
                 then S.State = Error_State
                   and then not Has_Plaintext (S)
                   and then Result = Error_Alert);

   procedure Append_And_Encrypt_Server_HS_Fragmented
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext : in Byte_Seq;
      Result    : out Action;
      Emitted   : out Boolean)
   with
     Pre =>
       Server_Active (S)
       and then Plaintext'First = 0
       and then Plaintext'Last in 0 .. N32 (Transcript_Capacity) - 2
       and then S.HC.Server_HS.Counter <= Unsigned_64'Last - 4,
     Post =>
       (if Emitted
        then
          Server_Active (S)
          and then S.State = S.State'Old
          and then S.Role = S.Role'Old
          and then S.Negotiated_Suite = S.Negotiated_Suite'Old
          and then Result = OK)
       and then (if not Emitted
                 then S.State = Error_State
                   and then not Has_Plaintext (S)
                   and then Result = Error_Alert);

   --  Cfg is the Ready_Config VIEW of S.HC.Cfg, established once by
   --  Advance_Handshake's membership guard and passed BY COPY (passing
   --  S.HC.Cfg directly alongside `in out HC` would alias). The configured-
   --  server fact rides the subtype; no Server_Configured contract needed
   --  anywhere in this chain.
   --  Forward: defined after Process_Client_Auth, used by its message pump.
   procedure Fail_With_App_Alert
     (S : in out Session; Desc : in Byte; Err : in Error_Code; Result : out Action)
   with
     Pre  => Desc /= 0 and then Desc /= 90,
     Post =>
       S.State = Error_State
       and then not Has_Plaintext (S)
       and then Result in Has_Output | Error_Alert;

   procedure Process_Client_Auth
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg    : in Ready_Config;
      Result : out Action)
   with
     Pre  => S.Role = Role_Server and then S.State in Wait_Client_Certificate | Wait_Client_Cert_Verify,
     Post =>
       Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready);

   procedure Process_Client_Finished
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action)
   with
     Pre  => S.Role = Role_Server and then S.State = Wait_Client_Finished,
     Post =>
       Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready);
   procedure Handle_PCF_App_Data
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Rec    : in Records.Parse_Result;
      Result : out Action)
   with
     Pre  =>
       S.State = Wait_Client_Finished
       and then S.Role = Role_Server
       and then Rec.OK
       and then Rec.Content = Records.Content_Application_Data
       and then Free_Space (S.Output) >= Records.Record_Header_Size + 3 + Records.Tag_Size
       and then Rec.Fragment_Len >= 1
       and then Rec.Fragment_Len <= Records.Max_Fragment + Max_Record_Overhead
       and then Rec.Fragment_Pos = Records.Record_Header_Size
       and then Rec.Record_Len >= Rec.Fragment_Pos
       and then Rec.Fragment_Len = Rec.Record_Len - Rec.Fragment_Pos
       and then Rec.Record_Len <= Available (S.Input),
     Post =>
       Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready);
   procedure Verify_Client_Finished
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext : in Byte_Seq;
      Plain_Len : in N32;
      Msg_Len   : in N32;
      Result    : out Action)
   with
     Pre  =>
       S.State = Wait_Client_Finished
       and then S.Role = Role_Server
       and then Used (D.Reasm) = 0
       and then Plaintext'First = 0
       and then Plain_Len > 0
       and then Plaintext'Last < N32'Last
       and then Plain_Len - 1 <= Plaintext'Last,
     Post =>
       Used (D.Reasm) = 0
       and then Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready);

   --  Takes the handshake context alone (the caller passes S.HC): the
   --  body writes nothing else, so S.State and S.Role are structurally
   --  untouched and Server_Active (S) survives the call without a
   --  restating Post. The old whole-session form lost it here.
   procedure Derive_Handshake_Keys
     (HC : in out Handshake_Context; Suite : in TLS13_Suite)
   with
     Post => HC.TS = HC.TS'Old and HC.Server_HS.Counter = 0;

   procedure Derive_App_Keys
     (S : in out Session; Suite : in TLS13_Suite)
   with
     Post =>
       S.HC.TS = S.HC.TS'Old
       and S.State = S.State'Old
       and S.Role = S.Role'Old
       and S.Negotiated_Suite = S.Negotiated_Suite'Old
       and S.Server_App.Counter = 0;

   procedure Set_Traffic_Keys
     (TK : out Traffic_Keys; Secret : in Bytes_48; Suite : in Supported_Suite)
   with Post => TK.Counter = 0 and TK.Suite = Suite;

   --  Alert_Desc / Error_Code mapping is in the parent SPARKTLS
   --  package  child-unit visibility resolves call sites here.

   --  Send a fatal alert and set error state
   procedure Send_Alert_And_Error (S : in out Session; Err : Error_Code; Result : out Action)
   with
     Pre => S.State not in Idle | Closed | Closing | Error_State,
     Post =>
       S.State = Error_State
       and then S.Last_Error = Err
       and then not Has_Plaintext (S)
       and then S.Role = S.Role'Old
       and then Result in Has_Output | Error_Alert
       and then S.Input.Read_Pos = S.Input.Read_Pos'Old
       and then S.Input.Write_Pos = S.Input.Write_Pos'Old
   is
      Dummy : N32;
   begin
      null; -- debug removed
      Enter_Error_State (S, Err);
      Abort_Flight (S);
      Records.Build_Plaintext_Alert
        (Level     => 2,  --  fatal
         Desc      => Alert_Desc (Err),
         Output    => S.Output,
         Bytes_Out => Dummy);
      --  Let caller drain the alert before seeing Error_Alert
      if Output_Pending (S) > 0 then
         Result := Has_Output;
      else
         Result := Error_Alert;
      end if;
   end Send_Alert_And_Error;
   procedure Send_Encrypted_Alert (S : in out Session; Err : Error_Code; Result : out Action)
   with
     Pre => Alert_Desc (Err) /= 0,
     Post =>
       S.State = Error_State
       and then S.Last_Error = Err
       and then not Has_Plaintext (S)
       and then Result in Has_Output | Error_Alert
   is
      Dummy : N32;
   begin
      --  RFC 8446 5.2 / RFC 5246 7.2.1: an ENCRYPTED alert needs established
      --  application keys. In Idle they do not exist yet; in Closed or
      --  Error_State the session is already torn down. Emitting a record
      --  under unestablished or retired keys is worse than staying silent,
      --  so report the error to the caller without putting bytes on the
      --  wire. This is a RUNTIME guard on purpose: shipped builds compile
      --  without -gnata, so the old precondition enforced nothing here.
      if S.State in Idle | Wait_Client_Hello | Wait_Client_Hello_Retry | Closed | Error_State then
         Enter_Error_State (S, Err);
         Result := Error_Alert;
         return;
      end if;
      Abort_Flight (S);
      Records.Build_Alert_Record
        (Level     => 2,
         Desc      => Alert_Desc (Err),
         Keys      => S.Server_App,
         Output    => S.Output,
         Bytes_Out => Dummy);
      --  After the alert: the record above is encrypted under the keys
      --  Enter_Error_State zeroes.
      Enter_Error_State (S, Err);
      if Output_Pending (S) > 0 then
         Result := Has_Output;
      else
         Result := Error_Alert;
      end if;
   end Send_Encrypted_Alert;

   --  Append handshake message bytes to the transcript.
   --  RFC 5246 7.4.9 / RFC 8446 4.4.1: append-only invariant
   --  (transcript drives Finished verify_data).
   procedure Append_Transcript (HC : in out Engaged_Context; Data : in Byte_Seq)
   with
     Post =>
       Hash_Len (HC.Neg) = Hash_Len (HC.Neg'Old)
       and HC.Legacy_Session_ID_Len = HC.Legacy_Session_ID_Len'Old,
     Pre => Data'Last < N32'Last - 256
   is
   begin
      SPARKTLS_Transcript.Append (HC.TS, Data);
   end Append_Transcript;

   function Transcript_Hash_256 (HC : Engaged_Context) return Digest is
      H : Digest;
   begin
      SPARKTLS_Transcript.Current_256 (HC.TS, H);
      return H;
   end Transcript_Hash_256;

   function Transcript_Hash_384 (HC : Engaged_Context) return SPARKNaCl.Hashing.SHA384.Digest is
      H : SPARKNaCl.Hashing.SHA384.Digest;
   begin
      SPARKTLS_Transcript.Current_384 (HC.TS, H);
      return H;
   end Transcript_Hash_384;

   procedure Validate_Client_Hello_Retry
     (S     : in out Session;
      D     : in out SPARKTLS.HS_Pool.HS_Data;
      Msg   : in Byte_Seq;
      Valid : out Boolean;
      Err   : out Error_Code)
   is
      Parse_OK          : Boolean;
      Candidate_Version : TLS_Version;
      Candidate_12      : Supported_Suite := Suite_None;
      CH1_Suite         : constant Supported_Suite := S.Negotiated_Suite;
      CH1_SID_Len       : constant Session_ID_Length := S.HC.Legacy_Session_ID_Len;
      CH1_SID           : constant Bytes_32 := S.HC.Legacy_Session_ID;
      CH1_Random        : constant Bytes_32 := S.HC.Client_Random;
      CH1_Hash          : constant Unsigned_32 := S.HC.CH_Ext_Hash;
      CH1_PSK_Offered   : constant Boolean := S.HC.PSK.Offered;
      CH1_SNI           : constant Hostname_Buf := S.HC.Peer_SNI;
      CH1_ALPN          : constant Hostname_Buf := S.HC.Client_ALPN;
      CH1_ALPN_Count    : constant Natural range 0 .. Max_Config_ALPN_Protocols :=
        S.HC.Client_ALPN_Count;
      CH1_ALPN_List     : constant ALPN_Protocol_List := S.HC.Client_ALPN_List;
   begin
      Valid := False;
      Err := Illegal_Parameter;

      --  Reset ALL CH1-derived parser fields before parsing CH2 so stale
      --  CH1 state (Has_TLS_1_3, Peer_Sig_Algos, ALPN, SNI, CA names, PSK,
      --  or Auth/PQ flags) can never leak across HelloRetryRequest.
      S.HC.Has_TLS_1_3 := False;
      S.HC.Saw_Supported_Versions := False;
      S.HC.SV_Has_Acceptable := False;
      S.HC.SV_Has_TLS_1_2 := False;
      S.HC.Peer_Sig_Algo_Count := 0;
      S.HC.Peer_Sig_Algos := (others => Scheme_None);
      S.HC.Client_ALPN := (Len => 0, Data => (others => ' '));
      S.HC.Client_ALPN_Count := 0;
      S.HC.Peer_SNI := (Len => 0, Data => (others => ' '));
      S.HC.Peer_CA_Len := 0;
      S.HC.Client_Saw_Key_Share := False;
      S.HC.Client_Has_X25519 := False;
      S.HC.Client_Has_P256 := False;
      S.HC.Client_Has_P384 := False;
      S.HC.Client_Has_X25519MLKEM768 := False;
      S.HC.Client_Has_MLKEM768 := False;
      S.HC.Client_Has_MLKEM1024 := False;
      S.HC.Client_Saw_Supported_Groups := False;
      S.HC.Client_Supports_X25519 := False;
      S.HC.Client_Supports_P256 := False;
      S.HC.Client_Supports_P384 := False;
      S.HC.Client_Supports_X25519MLKEM768 := False;
      S.HC.Client_Supports_MLKEM768 := False;
      S.HC.Client_Supports_MLKEM1024 := False;
      S.HC.Client_Wants_Staple := False;
      S.HC.CH_Ext_Hash := 0;
      S.HC.CH_Ext_Count := 0;
      S.HC.Seen_Ext_Count := 0;
      S.HC.Seen_Ext_Tags := (others => 0);
      --  The PSK decision is CH2's to make again (RFC 8446 4.1.2 lets the
      --  client update or, as BoringSSL does, drop pre_shared_key). Until
      --  2026-09 CH1's Using_PSK / PSK stayed installed, so a CH2 with a
      --  different or absent identity kept CH1's PSK and its binder length
      --  (BoGo Resume-Server-OmitAllPSKsOnSecondClientHello).
      S.HC.Using_PSK := False;
      S.Auth.PSK_Resumed := False;
      S.Auth.Resumed_Client_Auth := False;
      S.HC.Negotiated_Sig_Algo := Scheme_None;
      S.HC.Local_PQ_Auth := PQ_Auth_None;
      S.HC.Peer_PQ_Auth := PQ_Auth_None;
      S.HC.PSK.Offered := False;
      S.HC.PSK.Offer_ID_Len := 0;
      S.HC.PSK.Offer_Age := 0;
      S.HC.PSK.Age_Fresh := False;
      S.HC.PSK.Binder_Len := 0;
      S.HC.PSK.Binder_Hash_Taken := False;
      S.HC.PSK.Has_DHE_KE := False;
      S.HC.PSK.Saw_KE_Modes := False;
      S.HC.PSK.Binders_Block_Len := 0;
      pragma Warnings (GNATProve, Off, "statement has no effect");
      Sanitize (S.HC.PSK.Value);
      Sanitize (S.HC.PSK.Binder);
      pragma Warnings (GNATProve, On, "statement has no effect");
      S.HC.PSK.Value_Len := 0;
      S.HC.Early_Data_Offered := False;
      pragma Assert (S.HC.Legacy_Session_ID_Len in 0 .. 32);

      Handshake.Server_Msgs.Parse_Client_Hello
        (S.Negotiated_Suite,
         Candidate_12,
         S.Last_Error,
         S.HC,
         Msg,
         Candidate_Version,
         Parse_OK);
      --  Parse_Client_Hello only fills parser fields; re-pin CH2 reset state
      --  explicitly so GNATprove retains the postcondition frame across the call.
      S.HC.Using_PSK := False;
      S.HC.Negotiated_Sig_Algo := Scheme_None;
      S.HC.Local_PQ_Auth := PQ_Auth_None;
      S.HC.Peer_PQ_Auth := PQ_Auth_None;

      if not Parse_OK then
         --  A CH2 that fails to PARSE gets the parser's own alert, as CH1
         --  does (Dispatch_CH_Parse_Error_Alert): a truncated or empty
         --  binders list is decode_error whether it arrives in CH1 or CH2
         --  (BoGo Resume-Server-NoPSKBinder-SecondBinder). Only the
         --  CH1/CH2 consistency failures below are illegal_parameter
         --  (RFC 8446 4.1.4).
         if S.Last_Error in Decode_Error | Unexpected_Message | Protocol_Version
                            | Illegal_Parameter | Certificate_Verify_Failed
                            | Missing_Extension
         then
            Err := S.Last_Error;
         end if;
         return;
      end if;

      pragma Assert (S.State = Wait_Client_Hello_Retry);
      if Candidate_Version /= TLS_1_3
        or else S.Version /= TLS_1_3
        or else not S.HC.Has_TLS_1_3
        or else S.Negotiated_Suite not in TLS13_Suite
      then
         return;
      end if;

      --  RFC 8446 4.1.4 / 4.4.1: CH2 MUST negotiate the exact same cipher
      --  suite selected in HRR (otherwise S.HC.TS is locked to CH1's digest).
      --  RFC 8446 4.1.2: CH2 MUST carry the same legacy_session_id and
      --  client_random as CH1, and MUST remove early_data.
      if S.Negotiated_Suite /= CH1_Suite
        or else S.HC.Legacy_Session_ID_Len /= CH1_SID_Len
        or else S.HC.Legacy_Session_ID /= CH1_SID
        or else S.HC.Client_Random /= CH1_Random
        or else S.HC.Early_Data_Offered
      then
         return;
      end if;

      --  RFC 8446 4.1.2: CH2 extensions must be in the same order
      --  as CH1 (excluding cookie/early_data/psk/padding), and immutable
      --  extension values such as SNI and ALPN MUST NOT change across HRR
      --  (otherwise a hostile client could select one certificate/policy on
      --  CH1 and smuggle a different SNI/ALPN into CH2 and ticket binding).
      if S.HC.CH_Ext_Hash /= CH1_Hash
        or else S.HC.Peer_SNI /= CH1_SNI
        or else S.HC.Client_ALPN_Count /= CH1_ALPN_Count
        or else S.HC.Client_ALPN /= CH1_ALPN
      then
         return;
      end if;
      for I in ALPN_Index loop
         exit when I > CH1_ALPN_Count;
         if S.HC.Client_ALPN_List (I) /= CH1_ALPN_List (I) then
            return;
         end if;
      end loop;

      --  RFC 8446 4.1.2: CH2 may UPDATE pre_shared_key (new binders), not
      --  drop it (BoGo Resume-Server-OmitAllPSKsOnSecondClientHello expects
      --  missing_extension) and not add it if CH1 did not offer it.
      if CH1_PSK_Offered and then not S.HC.PSK.Offered then
         Err := Missing_Extension;
         return;
      end if;
      if not CH1_PSK_Offered and then S.HC.PSK.Offered then
         return;
      end if;

      --  RFC 8446 4.2.8: CH2 key_share MUST contain a single entry matching
      --  HRR_Selected_Group (illegal_parameter otherwise).
      if S.HC.HRR_Selected_Group /= Group_None then
         declare
            KS_Count : constant Natural :=
              (if S.HC.Client_Has_X25519 then 1 else 0)
              + (if S.HC.Client_Has_P256 then 1 else 0)
              + (if S.HC.Client_Has_P384 then 1 else 0)
              + (if S.HC.Client_Has_X25519MLKEM768 then 1 else 0)
              + (if S.HC.Client_Has_MLKEM768 then 1 else 0)
              + (if S.HC.Client_Has_MLKEM1024 then 1 else 0);
            Matches  : constant Boolean :=
              (case S.HC.HRR_Selected_Group is
                 when Group_X25519        => S.HC.Client_Has_X25519,
                 when Group_Secp256r1     => S.HC.Client_Has_P256,
                 when Group_Secp384r1     => S.HC.Client_Has_P384,
                 when Group_X25519MLKEM768 => S.HC.Client_Has_X25519MLKEM768,
                 when Group_MLKEM768      => S.HC.Client_Has_MLKEM768,
                 when Group_MLKEM1024     => S.HC.Client_Has_MLKEM1024,
                 when Group_None          => False);
         begin
            if KS_Count /= 1 or else not Matches then
               return;
            end if;
         end;
      end if;

      Valid := True;
   end Validate_Client_Hello_Retry;

   procedure Complete_Client_Hello_Retry
     (S                      : in out Session;
      D                      : in out SPARKTLS.HS_Pool.HS_Data;
      Msg                    : in Byte_Seq;
      Consume_Current_Record : in Boolean;
      Record_Len             : in N32;
      Ready_To_Build         : out Boolean;
      Result                 : out Action)
   is
      Valid_CH2 : Boolean;
      CH2_Err   : Error_Code;

      --  Operates on the input buffer alone (passed as S.Input): the rest of
      --  the session is structurally untouched, so no frame facts about S
      --  need restating here -- the old up-level form lost S.Version at
      --  every call, which is what kept the enclosing Post unprovable.
      procedure Consume_Record (Inp : in out IO_Buffer)
      with
        Pre =>
          (if Consume_Current_Record
           then
             Inp.Read_Pos <= N32'Last - Record_Len
             and then Inp.Read_Pos + Record_Len <= Inp.Write_Pos),
        Post =>
          (if Consume_Current_Record
           then
             Inp.Read_Pos = Inp.Read_Pos'Old + Record_Len
             and then Inp.Write_Pos = Inp.Write_Pos'Old
           else
             Inp.Read_Pos = Inp.Read_Pos'Old
             and then Inp.Write_Pos = Inp.Write_Pos'Old)
      is
      begin
         if Consume_Current_Record then
            pragma Assert (Inp.Read_Pos + Record_Len <= Inp.Write_Pos);
            Inp.Read_Pos := Inp.Read_Pos + Record_Len;
         end if;
      end Consume_Record;

      procedure Free_CH2_Reasm
      with
        Post =>
          Used (D.Reasm) = 0
          and then S.HC.Legacy_Session_ID_Len = S.HC.Legacy_Session_ID_Len'Old
      is
      begin
         Reset (D.Reasm);
      end Free_CH2_Reasm;
   begin
      Ready_To_Build := False;
      if Msg'Length = 0 or else N32 (Msg'Length) > Transcript_Capacity then
         Consume_Record (S.Input);
         Free_CH2_Reasm;
         Send_Alert_And_Error (S, Decode_Error, Result);
         return;
      end if;

      Validate_Client_Hello_Retry (S, D, Msg, Valid_CH2, CH2_Err);
      if not Valid_CH2 then
         --  After HRR, CH2 version/order failures are illegal_parameter
         --  (RFC 8446 4.1.4), a dropped pre_shared_key is
         --  missing_extension, and a parse failure carries the parser's
         --  own alert.
         Consume_Record (S.Input);
         Free_CH2_Reasm;
         Send_Alert_And_Error (S, CH2_Err, Result);
         return;
      end if;
      pragma Assert (S.State = Wait_Client_Hello_Retry);

      --  Append CH2 to transcript
      pragma Assert (Msg'First <= Msg'Last);
      --  CH2 binder hash: stream holds CH1+HRR;
      --  suffix is CH2 truncated before binders.
      if S.HC.PSK.Offered
        and then S.HC.PSK.Binder_Len > 0
        and then S.HC.PSK.Binders_Block_Len > 0
        and then N32 (Msg'Length) > S.HC.PSK.Binders_Block_Len
      then
         declare
            T : constant N32 := N32 (Msg'Length) - S.HC.PSK.Binders_Block_Len;
         begin
            if S.Negotiated_Suite = Suite_AES_256_GCM_SHA384 then
               SPARKTLS_Transcript.Suffix_384
                 (S.HC.TS,
                  Msg (Msg'First .. Msg'First + T - 1),
                  SPARKTLSCrypto.Hashing.SHA384.Digest (S.HC.PSK.Binder_Hash_384));
            else
               SPARKTLS_Transcript.Suffix_256
                 (S.HC.TS,
                  Msg (Msg'First .. Msg'First + T - 1),
                  SPARKTLSCrypto.Hashing.SHA256.Digest (S.HC.PSK.Binder_Hash_256));
            end if;
            S.HC.PSK.Binder_Hash_Taken := True;
         end;
      end if;

      Append_Transcript (S.HC, Msg);
      Consume_Record (S.Input);
      Free_CH2_Reasm;

      if not S.HC.Cfg.Local.Has_Identity
        or else S.HC.Cfg.Local.NaCl_Cert_Len > N32 (Max_Cert_DER)
        or else S.HC.Cfg.Local.Int_Count > Max_Pool_Size
        or else (for some I in 0 .. Max_Pool_Size - 1
                 => S.HC.Cfg.Local.Ints (I).DER_Len > X509.N32 (Max_Cert_DER))
        or else (S.HC.Cfg.Local.Sign_Algo = Sign_RSA_PSS
                 and then S.HC.Cfg.Local.RSA_Mod_Len not in 64 .. 512)
      then
         Send_Alert_And_Error (S, Handshake_Failure, Result);
         return;
      end if;
      pragma Assert (S.State = Wait_Client_Hello_Retry);
      pragma Assert (S.HC.Legacy_Session_ID_Len in 0 .. 32);
      Result := OK;
      Ready_To_Build := True;
   end Complete_Client_Hello_Retry;

   procedure Build_Server_Flight_After_Client_Hello_Retry
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg    : in Ready_Config;
      Result : out Action) is
   begin
      Build_Server_Flight_13 (S, D, Cfg, Result);
   end Build_Server_Flight_After_Client_Hello_Retry;

   procedure Handle_Client_Hello_Retry
     (S : in out Server_Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action) is
   begin
      --  After HRR, wait for the client's second ClientHello.
      --  Same parsing as Wait_Client_Hello but we expect the
      --  client to include key_share for our requested group.
      if Input_Available (S) = 0 then
         Result := Need_Input;
         pragma Assert (S.State = Wait_Client_Hello_Retry);
         return;
      end if;

      declare
         Rec : Records.Parse_Result;
      begin
         Records.Parse_Record_Header
           (Data   => Byte_Seq (S.Input.Storage (Ix (S.Input.Read_Pos) .. Ix (S.Input.Write_Pos - 1))),
            Avail  => Available (S.Input),
            Result => Rec);

         if Rec.Overflow then
            Send_Alert_And_Error (S, Records.Overflow_Error (Rec, Read_Encrypted => False), Result);
            return;
         end if;

         if Rec.Bad_Version then
            --  RFC 8446 5.1: legacy_record_version must lie
            --  in {3,1}..{3,4}. Out-of-band â protocol_version.
            Send_Alert_And_Error (S, Protocol_Version, Result);
            return;
         end if;

         if not Rec.OK then
            if Rec.Record_Len > 0 then
               S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
               Send_Alert_And_Error (S, Unexpected_Message, Result);
            else
               Result := Need_Input;
               pragma Assert (S.State = Wait_Client_Hello_Retry);
            end if;
            return;
         end if;

         if Rec.Content = Records.Content_Change_Cipher_Spec then
            declare
               CCS_Pos : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
               CCS_OK  : constant Boolean :=
                 Rec.Fragment_Len = 1
                 and then S.Input.Storage (Ix (CCS_Pos)) = 16#01#
                 and then not S.HC.CCS_Received
                 and then Used (D.Reasm) = 0;
            begin
               S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
               if CCS_OK then
                  S.HC.CCS_Received := True;
                  Result := OK;
               else
                  --  RFC 5246 7.1 / RFC 8446 5: CCS payload MUST be 0x01,
                  --  at most once per connection, and never interleaved
                  --  with a fragmented ClientHello2.
                  Reset (D.Reasm);
                  Send_Alert_And_Error (S, Unexpected_Message, Result);
               end if;
            end;
            return;
         end if;

         if Rec.Content /= Records.Content_Handshake then
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_Alert_And_Error (S, Unexpected_Message, Result);
            return;
         end if;

         --  Parse second ClientHello. CH2 is allowed to span
         --  multiple records just like CH1, including the
         --  pathological one-byte-record split used by BoGo.
         declare
            Frag_Start   : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
            Frag_Len     : constant N32 := Rec.Fragment_Len;
            Rec_Consumed : Boolean := False;

            procedure Consume_Record is
            begin
               if not Rec_Consumed then
                  S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
                  Rec_Consumed := True;
               end if;
            end Consume_Record;

            procedure Free_CH2_Reasm is
            begin
               Reset (D.Reasm);
            end Free_CH2_Reasm;


         begin
            if Used (D.Reasm) > 0 then
               --  A COMPLETE message sitting here means the
               --  previous call failed to dispatch it, which
               --  is a genuine protocol/state error. The old
               --  "Phase = Idle" half of this test was the
               --  unreachable contradiction again.
               if Has_Message (D.Reasm) then
                  Consume_Record;
                  Send_Alert_And_Error (S, Decode_Error, Result);
                  return;
               end if;

               declare
                  Take  : constant HS_Msg_Len :=
                    N32'Min (N32'Min (Wanted (D.Reasm), Frag_Len), Free_Space (D.Reasm));
                  Extra : HS_Msg_Len := 0;
               begin
                  if Take > 0 then
                     Append (D.Reasm, Byte_Seq (S.Input.Storage (Ix (Frag_Start) .. Ix (Frag_Start + Take - 1))));
                  end if;
                  if Take < Frag_Len
                    and then Header_Ready (D.Reasm)
                    and then not Message_Too_Large (D.Reasm)
                  then
                     declare
                        More : constant HS_Msg_Len :=
                          N32'Min
                            (N32'Min (Wanted (D.Reasm), Frag_Len - Take), Free_Space (D.Reasm));
                     begin
                        if More > 0 then
                           Append
                             (D.Reasm,
                              Byte_Seq
                                (S.Input.Storage
                                   (Ix (Frag_Start + Take) .. Ix (Frag_Start + Take + More - 1))));
                           Extra := More;
                        end if;
                     end;
                  end if;
                  Consume_Record;

                  if Message_Too_Large (D.Reasm) then
                     Free_CH2_Reasm;
                     Send_Alert_And_Error (S, Decode_Error, Result);
                     return;
                  end if;

                  if Has_Message (D.Reasm) and then Take + Extra < Frag_Len then
                     Free_CH2_Reasm;
                     Send_Alert_And_Error (S, Unexpected_Message, Result);
                     return;
                  end if;
               end;

               if not Has_Message (D.Reasm) then
                  Result := OK;
                  return;
               end if;

               declare
                  Full_Msg       : constant Byte_Seq := Byte_Seq (Message (D.Reasm));
                  Ready_To_Build : Boolean;
               begin
                  Complete_Client_Hello_Retry (S, D, Full_Msg, False, 0, Ready_To_Build, Result);
                  if Ready_To_Build then
                     if S.HC.Cfg not in Ready_Config then
                        --  Fail closed, as Advance's guard does.
                        Enter_Error_State (S, Internal_Error);
                        Result := Error_Alert;
                     else
                        declare
                           Cfg : constant Ready_Config := S.HC.Cfg;
                        begin
                           Build_Server_Flight_After_Client_Hello_Retry (S, D, Cfg, Result);
                        end;
                     end if;
                  end if;
               end;
            elsif Frag_Len = 0 then
               Consume_Record;
               Send_Alert_And_Error (S, Decode_Error, Result);
            elsif Frag_Len < 4 then
               Reset (D.Reasm);
               Append (D.Reasm, Byte_Seq (S.Input.Storage (Ix (Frag_Start) .. Ix (Frag_Start + Frag_Len - 1))));
               Consume_Record;
               Result := OK;
            else
               declare
                  HS_Msg_Len : constant N32 :=
                    N32 (S.Input.Storage (Ix (Frag_Start + 1))) * 65536
                    + N32 (S.Input.Storage (Ix (Frag_Start + 2))) * 256
                    + N32 (S.Input.Storage (Ix (Frag_Start + 3)));
                  HS_Total   : constant N32 := HS_Msg_Len + 4;
               begin
                  if HS_Total > Max_HS_Msg then
                     Consume_Record;
                     Send_Alert_And_Error (S, Decode_Error, Result);
                  elsif HS_Total > Frag_Len then
                     Reset (D.Reasm);
                     Append (D.Reasm, Byte_Seq (S.Input.Storage (Ix (Frag_Start) .. Ix (Frag_Start + Frag_Len - 1))));
                     Consume_Record;
                     Result := OK;
                  else
                     declare
                        Frag           : Byte_Seq (0 .. Frag_Len - 1);
                        Ready_To_Build : Boolean;
                     begin
                        Frag := Byte_Seq (S.Input.Storage (Ix (Frag_Start) .. Ix (Frag_Start + Frag_Len - 1)));
                        Complete_Client_Hello_Retry
                          (S, D, Frag, True, Rec.Record_Len, Ready_To_Build, Result);
                        if Ready_To_Build then
                           if S.HC.Cfg not in Ready_Config then
                              Enter_Error_State (S, Internal_Error);
                              Result := Error_Alert;
                           else
                              declare
                                 Cfg : constant Ready_Config := S.HC.Cfg;
                              begin
                                 Build_Server_Flight_After_Client_Hello_Retry (S, D, Cfg, Result);
                              end;
                           end if;
                        end if;
                     end;
                  end if;
               end;
            end if;
         end;
      end;
   end Handle_Client_Hello_Retry;

   procedure Build_Hello_Retry_Request
     (S       : in out Session;
      Group   : in ECDHE_Group;
      Built   : out Boolean)
   is
      HRR_Buf : Byte_Seq (0 .. Handshake.TLS13.Max_Server_Hello - 1);
      Msg_Len : N32;
      Rec_Out : N32;
      --  Ghost snapshot of the entry state: the Post `S.State = S.State'Old`
      --  is re-established after every whole-S call below, so each step is a
      --  small VC instead of one over the whole Session 'Old copy (a
      --  time-and-memory-limit VC when left whole).
      St0     : constant Connection_State := S.State with Ghost;
   begin
      Rec_Out := 0;
      Built := False;
      --  RFC 8446 4.1.4: the HelloRetryRequest itself is built through
      --  RecordFlux; Msg_Len = 0 means the negotiated suite was not TLS 1.3,
      --  which this path never produces -- nothing is built in that case.
      Handshake.TLS13.Build_HRR_Message (S.Negotiated_Suite, Group, S.HC, HRR_Buf, Msg_Len);
      if Msg_Len = 0 then
         return;
      end if;

      --  RFC 8446 4.4.1 via the streaming ADT: monotonic hash selection and
      --  at-most-once replacement with the synthetic message_hash of CH1.
      if SPARKTLS_Transcript."/="
           (SPARKTLS_Transcript.Selected (S.HC.TS), SPARKTLS_Transcript.Both)
        or else SPARKTLS_Transcript.HRR_Reset (S.HC.TS)
      then
         return;
      end if;
      SPARKTLS_Transcript.Select_Hash
        (S.HC.TS,
         (if S.Negotiated_Suite = Suite_AES_256_GCM_SHA384 then SPARKTLS_Transcript.Only_384
          else SPARKTLS_Transcript.Only_256));
      SPARKTLS_Transcript.Reset_For_HRR (S.HC.TS);

      --  Append HRR to transcript
      Append_Transcript (S.HC, HRR_Buf (0 .. Msg_Len - 1));
      S.HC.HRR_Selected_Group := Group;

      --  Atomic flight assembly: HRR + CCS into scratch, commit only if
      --  the whole flight fits.
      Begin_Flight (S);
      pragma Assert (S.State = St0);
      declare
         CCS_Out : N32;
      begin
         Records.Build_Handshake_Record
           (Fragment => HRR_Buf (0 .. Msg_Len - 1), Output => S.Output, Bytes_Out => Rec_Out);
         if Rec_Out = 0 then
            Abort_Flight (S);
            pragma Assert (S.State = St0);
            return;
         end if;

         --  Send CCS for middlebox compatibility
         Records.Build_CCS_Record (S.Output, CCS_Out);
         if CCS_Out = 0 then
            Abort_Flight (S);
            pragma Assert (S.State = St0);
            return;
         end if;

         End_Flight (S, Failed => False);
         pragma Assert (S.State = St0);
         S.HC.Sent_HRR_CCS := True;
         Built := True;
      end;
   end Build_Hello_Retry_Request;

   --  Build the entire server handshake flight:
   --  ServerHello (plaintext record) + CCS + encrypted(EE + Cert + CV + Finished)
   --  RFC 8446 4.2.11 server-side PSK binder verification. Looks up
   --  the cached PSK by ticket ID, recomputes the binder over the
   --  truncated ClientHello transcript, and either installs the PSK
   --  (S.HC.Using_PSK := True + S.HC.PSK.Value/Len populated) on a hash
   --  match or emits a fatal alert on mismatch (matching BoringSSL's
   --  decrypt_error convention per BoGo Resume-Server-InvalidPSKBinder).
   procedure Verify_PSK_Binder
     (S        : in out Session;
      D        : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg      : in Ready_Config;
      Rejected : out Boolean;
      Result   : out Action)
   with
     Pre =>
       S.State not in
         Idle
         | Closing
         | Closed
         | Error_State
         --  Callback facts on the FORMAL: the caller's guard tests
         --  the same object, so the discharge is local. (The old
         --  S.HC.Cfg form was unprovable across the view copy.)
       and then S.Negotiated_Suite in TLS13_Suite
       and then Cfg.Get_TEK_By_Id /= null
       and then Cfg.Get_Time /= null
       and then S.HC.PSK.Binder_Len <= Max_HS_Msg,
     Post =>
       (if not Rejected
        then
          S.State = S.State'Old
          and then S.Role = S.Role'Old
          and then S.Negotiated_Suite = S.Negotiated_Suite'Old
          and then (if S.HC.Using_PSK then
                      S.Auth.PSK_Resumed
                      and then S.HC.PSK.Has_DHE_KE
                      and then S.HC.PSK.Value_Len = Suite_Hash_Len (S.Negotiated_Suite)
                      and then S.HC.PSK.Binder_Len = S.HC.PSK.Value_Len
                      and then (not Cfg.Require_Client_Cert or else S.Auth.Resumed_Client_Auth)
                      and then PQ_Auth_Satisfies_Policy (Cfg.PQ_Policy, S.HC.Local_PQ_Auth)
                      and then (Cfg.PQ_Policy = PQ_Preferred
                                or else Is_PQ_Sig_Scheme (S.HC.Negotiated_Sig_Algo))
                      and then (if Cfg.Require_Client_Cert or else S.Auth.Resumed_Client_Auth
                                then PQ_Auth_Satisfies_Policy (Cfg.PQ_Policy, S.HC.Peer_PQ_Auth))
                    else
                      not S.Auth.PSK_Resumed and then not S.Auth.Resumed_Client_Auth))
       and then (if Rejected
                 then
                   S.State = Error_State
                   and then not Has_Plaintext (S)
                   and then Result /= Plaintext_Ready);

   procedure Verify_PSK_Binder
     (S        : in out Session;
      D        : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg      : in Ready_Config;
      Rejected : out Boolean;
      Result   : out Action)
   is
      PSK             : Bytes_48;
      PSK_Len         : N32;
      Suite           : Unsigned_16;
      Client_Auth     : Boolean;
      Ticket_Sig      : Maybe_Sig_Scheme;
      Ticket_PQ_Auth  : PQ_Auth_Level;
      Ticket_Cli_PQ   : PQ_Auth_Level;
      Found           : Boolean;
   begin
      Rejected := False;
      Result := OK;
      Found := False;
      S.HC.Using_PSK := False;
      S.Auth.PSK_Resumed := False;
      S.Auth.Resumed_Client_Auth := False;
      PSK := (others => 0);
      PSK_Len := 0;
      Suite := 0;
      Client_Auth := False;
      Ticket_Sig := Scheme_None;
      Ticket_PQ_Auth := PQ_Auth_None;
      Ticket_Cli_PQ := PQ_Auth_None;

      --  Stateless RFC 5077: the offered identity IS the sealed ticket.
      --  Read the TEK id it names (first 4 bytes), fetch that key from the
      --  ring, and AES-256-GCM-open it. Any failure -- too short, unknown
      --  key, forged/expired, or a ticket sealed for the wrong TLS version
      --  (Expect_Kind) -- is treated as a miss, and RFC 8446 4.2.11 / RFC
      --  5077 3.4 let us decline the identity and fall through to a full
      --  handshake. No server-side session state is consulted.
      if S.HC.PSK.Offer_ID_Len >= SPARKTLS.Tickets.Ticket_Key_ID_Size then
         declare
            Ticket_Bytes : constant Byte_Seq :=
              S.HC.PSK.Offer_ID (0 .. S.HC.PSK.Offer_ID_Len - 1);
            Key_ID       : constant Byte_Seq :=
              SPARKTLS.Tickets.Ticket_Key_ID (Ticket_Bytes);
            TEK          : Byte_Seq (0 .. 31) := (others => 0);
            TEK_Found    : Boolean := False;
            Now          : constant Unsigned_64 :=
              SPARKTLS.Tickets.To_Unix_Seconds (Cfg.Get_Time.all);
            Plain        : SPARKTLS.Tickets.Ticket_Plain;
            Open_OK      : Boolean := False;
         begin
            Cfg.Get_TEK_By_Id.all (Key_ID, TEK, TEK_Found);
            if TEK_Found then
               SPARKTLS.Tickets.Decrypt_Ticket
                 (Ticket      => Ticket_Bytes,
                  TEK         => TEK,
                  Now         => Now,
                  Max_Age     => TLS13_Ticket_Lifetime_Secs,
                  Expect_Kind => SPARKTLS.Tickets.Kind_TLS13,
                  Plain       => Plain,
                  Status      => Open_OK);
               if Open_OK then
                  declare
                     Cur_SNI : SPARKTLS.Tickets.Bytes_32;
                  begin
                     --  A ticket resumes only under the SNI it was
                     --  issued for (RFC 6066 3; RFC 8446 4.6.1 default),
                     --  unless BOTH the ticket AND this listener's current
                     --  policy allow resumption_across_names.
                     SPARKTLS.Tickets.Hash_Server_Name (S.HC.Peer_SNI, Cur_SNI);
                     if (Plain.Across_Names and then Cfg.TLS13_Resumption_Across_Names)
                       or else Cur_SNI = Plain.SNI_Hash
                     then
                        PSK            := Plain.Secret;
                        PSK_Len        := Plain.Secret_Len;
                        Suite          := Plain.Suite;
                        Client_Auth    := Plain.Client_Auth;
                        Ticket_Sig     := Plain.Peer_Sig_Scheme;
                        Ticket_PQ_Auth := Plain.PQ_Auth;
                        Ticket_Cli_PQ  := Plain.Client_PQ_Auth;
                        Found          := True;

                        --  RFC 8446 4.2.11: the server MUST validate the
                        --  ticket age against the time since issue. On a
                        --  mismatch it SHOULD still proceed and only reject
                        --  0-RTT, so this records the verdict rather than
                        --  declining; a future early-data path must honour
                        --  S.HC.PSK.Age_Fresh. Age in ms is recovered from
                        --  the obfuscated value with the sealed age_add
                        --  (mod 2^32); tolerance covers RTT and clock skew.
                        S.HC.PSK.Age_Fresh := False;
                        if Now >= Plain.Created_At
                          and then Now - Plain.Created_At <= 604_800
                        then
                           declare
                              Expected_MS  : constant Unsigned_64 :=
                                (Now - Plain.Created_At) * 1000;
                              Age_MS       : constant Unsigned_64 :=
                                Unsigned_64 (S.HC.PSK.Offer_Age - Plain.Age_Add);
                              Tolerance_MS : constant Unsigned_64 := 10_000;
                           begin
                              S.HC.PSK.Age_Fresh :=
                                Age_MS <= Expected_MS + Tolerance_MS
                                and then Expected_MS <= Age_MS + Tolerance_MS;
                           end;
                        end if;
                     end if;
                  end;
               end if;
            end if;
            --  The ticket key and plaintext secret have done their work;
            --  scrub both unconditionally (even if TEK_Found = False).
            pragma Warnings (GNATProve, Off, "statement has no effect");
            Sanitize (TEK);
            Sanitize (Plain.Secret);
            pragma Warnings (GNATProve, On, "statement has no effect");
         end;
      end if;

      --  The opened ticket names its own suite; decline it unless it
      --  matches what we just negotiated AND its PSK length matches the
      --  negotiated suite's hash width (RFC 8446 4.2.11 hash binding).
      if Found
        and then (Suite /= Wire_Of (S.Negotiated_Suite)
                  or else PSK_Len /= Suite_Hash_Len (S.Negotiated_Suite))
      then
         Found := False;
      end if;

      --  An mTLS-required server MUST NOT resume from a session that
      --  was not itself client-authenticated. PSK resumption skips
      --  CertificateRequest, so accepting such a ticket would admit an
      --  unauthenticated peer -- e.g. a ticket minted by a permissive
      --  listener that shares this cache. Decline the identity (RFC 8446
      --  4.2.11 lets us) and fall through to a full handshake, which will
      --  request and verify the client certificate.
      if Found and then Cfg.Require_Client_Cert and then not Client_Auth then
         Found := False;
      end if;

      --  Under PQ_Required / PQ_Pure_Only, decline any ticket whose original
      --  handshake did not satisfy this listener's PQ authentication policy
      --  (both server auth and, whenever mTLS is required OR the ticket claims
      --  client auth, client auth).
      if Found
        and then (not PQ_Auth_Satisfies_Policy (Cfg.PQ_Policy, Ticket_PQ_Auth)
                  or else (Cfg.PQ_Policy /= PQ_Preferred
                           and then not Is_PQ_Sig_Scheme (Ticket_Sig)))
      then
         Found := False;
      end if;
      if Found
        and then (Cfg.Require_Client_Cert or else Client_Auth)
        and then not PQ_Auth_Satisfies_Policy (Cfg.PQ_Policy, Ticket_Cli_PQ)
      then
         Found := False;
      end if;

      --  RFC 8446 4.2.9: resumption needs a PSK key-exchange mode we
      --  support (psk_dhe_ke). A client listing only modes we do not know
      --  gets a full handshake (and, since Has_DHE_KE stays False, no new
      --  ticket) rather than an error.
      if Found and then not S.HC.PSK.Has_DHE_KE then
         Found := False;
      end if;
      pragma Assert (if Found then Suite = Wire_Of (S.Negotiated_Suite));
      pragma Assert (if Found then PSK_Len = Suite_Hash_Len (S.Negotiated_Suite));

      --  Unresolvable identity: decline it and fall through to a full
      --  handshake (RFC 8446 4.2.11 permits declining any identity; RFC
      --  5077 3.4 requires the fall-through). This covers a stale TLS 1.2
      --  ticket offered at 1.3, an unknown TEK, a forged or expired ticket,
      --  and a suite/client-auth mismatch handled above.
      if not Found then
         pragma Warnings (GNATProve, Off, "statement has no effect");
         Sanitize (PSK);
         pragma Warnings (GNATProve, On, "statement has no effect");
         return;
      end if;

      --  Resolvable identity but binder length does not match the PSK's hash
      --  length (e.g., Binder_Len = 0 or a 48-byte binder for a 32-byte PSK):
      --  fatal decrypt_error per BoringSSL convention (BoGo
      --  Resume-Server-BinderWrongLength) and RFC 8446 4.2.11.2.
      if S.HC.PSK.Binder_Len /= PSK_Len then
         pragma Warnings (GNATProve, Off, "statement has no effect");
         Sanitize (PSK);
         pragma Warnings (GNATProve, On, "statement has no effect");
         Send_Alert_And_Error (S, Certificate_Verify_Failed, Result);
         Rejected := True;
         return;
      end if;

      declare
         Binder_OK    : Boolean := False;
         Binders_Size : constant N32 := S.HC.PSK.Binders_Block_Len;
         Trunc_Len    : N32;
      begin
         --  The binder transcript hash was drawn at CH time (before
         --  the CH entered the stream); Binders_Size is retained only
         --  for the wire-shape sanity it encodes.
         if S.HC.PSK.Binder_Hash_Taken and then Binders_Size > 0 then
            Trunc_Len := 0;  --  unused under streaming
            if PSK_Len = 48 then
               declare
                  use SPARKTLSCrypto.HKDF384;
                  Trunc_Hash   : Key_Schedule.Digest_384;
                  Binder_Key   : OKM384_Seq (0 .. 47);
                  Finished_Key : OKM384_Seq (0 .. 47);
                  Expected     : Bytes_48;
               begin
                  Trunc_Hash := Key_Schedule.Digest_384 (S.HC.PSK.Binder_Hash_384);
                  Key_Schedule.Derive_Binder_Key_384 (Binder_Key, PSK);
                  Key_Schedule.Derive_Finished_Key_384 (Finished_Key, Byte_Seq (Binder_Key));
                  HMAC384.HMAC_SHA_384
                    (Output => Expected, M => Trunc_Hash, K => Byte_Seq (Finished_Key));
                  Binder_OK := Equal (Expected, Bytes_48 (S.HC.PSK.Binder));
                  pragma Warnings (GNATProve, Off, "statement has no effect");
                  Sanitize (Byte_Seq (Binder_Key));
                  Sanitize (Byte_Seq (Finished_Key));
                  pragma Warnings (GNATProve, On, "statement has no effect");
               end;
            else
               declare
                  Trunc_Hash   : Digest;
                  Binder_Key   : OKM_Seq (0 .. 31);
                  Finished_Key : OKM_Seq (0 .. 31);
                  Expected     : Digest;
               begin
                  Trunc_Hash := Digest (S.HC.PSK.Binder_Hash_256);
                  Key_Schedule.Derive_Binder_Key (Binder_Key, Bytes_32 (PSK (0 .. 31)));
                  Key_Schedule.Derive_Finished_Key (Finished_Key, Byte_Seq (Binder_Key));
                  HMAC_SHA_256 (Output => Expected, M => Trunc_Hash, K => Byte_Seq (Finished_Key));
                  Binder_OK := Equal (Expected, Bytes_32 (S.HC.PSK.Binder (0 .. 31)));
                  pragma Warnings (GNATProve, Off, "statement has no effect");
                  Sanitize (Byte_Seq (Binder_Key));
                  Sanitize (Byte_Seq (Finished_Key));
                  pragma Warnings (GNATProve, On, "statement has no effect");
               end;
            end if;
         end if;

         if Binder_OK then
            pragma Assert (PSK_Binder_Validated_RFC_8446_4_2_11_2 (Binder_OK));
            S.HC.Using_PSK := True;
            S.Auth.PSK_Resumed := True;
            S.Auth.Resumed_Client_Auth := Client_Auth;
            S.HC.PSK.Value := PSK;
            S.HC.PSK.Value_Len := PSK_Len;
            S.HC.Negotiated_Sig_Algo := Ticket_Sig;
            S.HC.Local_PQ_Auth := Ticket_PQ_Auth;
            S.HC.Peer_PQ_Auth := Ticket_Cli_PQ;
         else
            --  BoringSSL convention: emit decrypt_error (alert 51 =
            --  Certificate_Verify_Failed in our codes) on binder fail.
            Send_Alert_And_Error (S, Certificate_Verify_Failed, Result);
            Rejected := True;
         end if;
         pragma Warnings (GNATProve, Off, "statement has no effect");
         Sanitize (PSK);
         pragma Warnings (GNATProve, On, "statement has no effect");
      end;
   end Verify_PSK_Binder;

   --  RFC 8446 4.2.3 server-side signature-algorithm negotiation.
   --  Walks S.HC.Peer_Sig_Algos in client-preferred order, picks the
   --  first entry compatible with our local identity's key type, and
   --  stores it in S.HC.Negotiated_Sig_Algo. Emits handshake_failure
   --  on no overlap.
   function Local_Sig_Compatible
     (Scheme : Maybe_Sig_Scheme; Cert : Signing_Algorithm) return Boolean is
   begin
      case Cert is
         when Sign_Ed25519 =>
            return Scheme = Sig_Ed25519;

         when Sign_ECDSA_P256 =>
            return Scheme = Sig_ECDSA_P256_SHA256;

         when Sign_ECDSA_P384 =>
            return Scheme = Sig_ECDSA_P384_SHA384;

         when Sign_RSA_PSS =>
            return Scheme in Sig_RSA_PSS_SHA256 | Sig_RSA_PSS_SHA384 | Sig_RSA_PSS_SHA512;

         when Sign_MLDSA_44 =>
            return Scheme = Sig_MLDSA_44;

         when Sign_MLDSA_65 =>
            return Scheme = Sig_MLDSA_65;

         when Sign_MLDSA_87 =>
            return Scheme = Sig_MLDSA_87;

         when Sign_None =>
            return False;
      end case;
   end Local_Sig_Compatible;

   procedure Negotiate_Sig_Algo
     (S       : in out Session;
      D       : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg     : in Ready_Config;
      Algo_OK : out Boolean;
      Result  : out Action)
      --  The identity-bounds conjuncts this contract used to carry (and the
      --  loop invariants restating them in the body) are now FREE: Cfg's
      --  Ready_Config predicate gives Local /= null, and Cfg.Local's own
      --  Valid_Identity_Access predicate carries every bound.
   with
     Pre => S.State not in Idle | Closing | Closed | Error_State,
     Post =>
       (if Algo_OK
        then
          S.State = S.State'Old
          and S.Role = S.Role'Old
          and S.Negotiated_Suite = S.Negotiated_Suite'Old
          and S.HC.Negotiated_Sig_Algo /= Scheme_None
          and Handshake.Sig_Algo_Compatible_With_Cert
                (S.HC.Negotiated_Sig_Algo, Cfg.Local.Sign_Algo))
       and then (if not Algo_OK
                 then
                   S.State = Error_State
                   and then not Has_Plaintext (S)
                   and then Result /= Plaintext_Ready);

   procedure Negotiate_Sig_Algo
     (S       : in out Session;
      D       : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg     : in Ready_Config;
      Algo_OK : out Boolean;
      Result  : out Action) is
      --  The identity's own scheme preferences replace Config's when set.
      Use_Id_Prefs : constant Boolean := Cfg.Local.Sign_Pref_Count > 0;
      Prefs        : constant Sig_Algo_List :=
        (if Use_Id_Prefs then Cfg.Local.Sign_Prefs else Cfg.Sign_Sig_Algos);
      Pref_Count   : constant Natural :=
        (if Use_Id_Prefs then Cfg.Local.Sign_Pref_Count else Cfg.Sign_Sig_Algo_Count);
   begin
      Result := OK;
      Algo_OK := False;
      if Pref_Count > 0 then
         for J in Sig_Algo_Index loop
            pragma Loop_Invariant (S.State = S.State'Loop_Entry);
            pragma Loop_Invariant (S.Role = S.Role'Loop_Entry);
            pragma Loop_Invariant (S.Negotiated_Suite = S.Negotiated_Suite'Loop_Entry);
            pragma Loop_Invariant (S.HC.TS = S.HC.TS'Loop_Entry);
            pragma Loop_Invariant (S.HC.Legacy_Session_ID_Len in 0 .. 32);
            pragma
              Loop_Invariant
                (if Algo_OK
                   then
                     S.HC.Negotiated_Sig_Algo /= Scheme_None
                     and then Handshake.Sig_Algo_Compatible_With_Cert
                                (S.HC.Negotiated_Sig_Algo, Cfg.Local.Sign_Algo));
            exit when J >= Pref_Count;
            if Local_Sig_Compatible (Prefs (J), Cfg.Local.Sign_Algo)
              and then Sig_Scheme_In_List (Prefs (J), S.HC.Peer_Sig_Algos, S.HC.Peer_Sig_Algo_Count)
            then
               S.HC.Negotiated_Sig_Algo := Prefs (J);
               Algo_OK := True;
               exit;
            end if;
         end loop;
      else
         for I in 0 .. S.HC.Peer_Sig_Algo_Count - 1 loop
            pragma Loop_Invariant (S.State = S.State'Loop_Entry);
            pragma Loop_Invariant (S.Role = S.Role'Loop_Entry);
            pragma Loop_Invariant (S.Negotiated_Suite = S.Negotiated_Suite'Loop_Entry);
            pragma Loop_Invariant (S.HC.TS = S.HC.TS'Loop_Entry);
            pragma Loop_Invariant (S.HC.Legacy_Session_ID_Len in 0 .. 32);
            pragma
              Loop_Invariant
                (if Algo_OK
                   then
                     S.HC.Negotiated_Sig_Algo /= Scheme_None
                     and then Handshake.Sig_Algo_Compatible_With_Cert
                                (S.HC.Negotiated_Sig_Algo, Cfg.Local.Sign_Algo));
            if Local_Sig_Compatible (S.HC.Peer_Sig_Algos (I), Cfg.Local.Sign_Algo) then
               S.HC.Negotiated_Sig_Algo := S.HC.Peer_Sig_Algos (I);
               Algo_OK := True;
               exit;
            end if;
         end loop;
      end if;
      if not Algo_OK then
         Send_Alert_And_Error (S, Handshake_Failure, Result);
      end if;
   end Negotiate_Sig_Algo;

   procedure Append_And_Encrypt_Server_HS
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext : in Byte_Seq;
      Result    : out Action;
      Emitted   : out Boolean)
   is
      Enc_Out : N32;
   begin
      Append_Transcript (S.HC, Plaintext);
      Records.Build_Encrypted_Record
        (Plaintext  => Plaintext,
         Inner_Type => 16#16#,
         Keys       => S.HC.Server_HS,
         Output     => S.Output,
         Bytes_Out  => Enc_Out);

      if Enc_Out = 0 then
         Enter_Error_State (S, Insufficient_Buffer);
         Result := Error_Alert;
         Emitted := False;
      else
         Result := OK;
         Emitted := True;
      end if;
   end Append_And_Encrypt_Server_HS;

   procedure Append_And_Encrypt_Server_HS_Fragmented
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext : in Byte_Seq;
      Result    : out Action;
      Emitted   : out Boolean)
   is
      Total   : constant N32 := N32 (Plaintext'Length);
      Pos     : N32 := 0;
      Chunk   : N32;
      Enc_Out : N32;
   begin
      Append_Transcript (S.HC, Plaintext);

      while Pos < Total loop
         pragma Loop_Invariant (Pos in 0 .. Total);
         pragma Loop_Invariant (Server_Active (S));
         pragma Loop_Invariant (S.State = S.State'Loop_Entry);
         pragma Loop_Invariant (S.Role = S.Role'Loop_Entry);
         pragma Loop_Invariant (S.Negotiated_Suite = S.Negotiated_Suite'Loop_Entry);
         pragma Loop_Variant (Increases => Pos);

         Chunk := N32'Min (N32 (Max_Fragment), Total - Pos);
         Records.Build_Encrypted_Record
           (Plaintext  => Plaintext (Pos .. Pos + Chunk - 1),
            Inner_Type => 16#16#,
            Keys       => S.HC.Server_HS,
            Output     => S.Output,
            Bytes_Out  => Enc_Out);

         if Enc_Out = 0 then
            Enter_Error_State (S, Insufficient_Buffer);
            Result := Error_Alert;
            Emitted := False;
            return;
         end if;
         Pos := Pos + Chunk;
      end loop;

      Result := OK;
      Emitted := True;
   end Append_And_Encrypt_Server_HS_Fragmented;

   --  Certificate message (RFC 8446 4.4.2): leaf + intermediates from the
   --  local identity, encrypted under the server HS keys, fragmented when
   --  the chain exceeds one record. Oversized/unconfigured identities fail
   --  closed with Emitted = False and the error state set.
   procedure Emit_Certificate_Chain
     (S       : in out Session;
      D       : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg     : in Ready_Config;
      Result  : out Action;
      Emitted : out Boolean)
   with
     Pre  => Server_Active (S),
     Post =>
       (if Emitted
        then
          Server_Active (S)
          and then S.State = S.State'Old
          and then S.Negotiated_Suite = S.Negotiated_Suite'Old
        else
          S.State = Error_State
          and then not Has_Plaintext (S)
          and then Result /= Plaintext_Ready)
   is
      --  Max: leaf + 8 intermediates, each up to 8 KB + 5 bytes overhead
      Cert_Buf : Byte_Seq (0 .. 9 * (Max_Cert_DER_Len + 5) + 10 + Max_OCSP_Response + 8);
      Cert_Len : N32;
   begin
      Emitted := False;
      if Cfg.Local.NaCl_Cert_Len > N32 (Max_Cert_DER)
        or else Cfg.Local.Int_Count > Max_Pool_Size
        or else (for some I in 0 .. Max_Pool_Size - 1
                 => Cfg.Local.Ints (I).DER_Len > X509.N32 (Max_Cert_DER))
      then
         Enter_Error_State (S, Internal_Error);
         Result := Error_Alert;
         return;
      end if;

      Handshake.TLS13.Build_Certificate_Chain
        (Id            => Cfg.Local.all,
         Staple        => S.HC.Client_Wants_Staple,
         Arena_Storage => D.Arena_Storage,
         Result        => Cert_Buf,
         Len           => Cert_Len);

      if Cert_Len = 0 or else Cert_Len >= Transcript_Capacity then
         Enter_Error_State (S, Internal_Error);
         Result := Error_Alert;
         return;
      end if;

      pragma Assert (Cert_Len < Transcript_Capacity);
      pragma Assert (S.HC.Server_HS.Counter <= Unsigned_64'Last - 4);
      Append_And_Encrypt_Server_HS_Fragmented
        (S         => S,
         D         => D,
         Plaintext => Cert_Buf (0 .. Cert_Len - 1),
         Result    => Result,
         Emitted   => Emitted);
   end Emit_Certificate_Chain;

   --  CertificateVerify (RFC 8446 4.4.3): sign the transcript hash with
   --  the negotiated scheme. Hash_Width is the suite hash length (the
   --  #117 type-derived dispatch: 48 selects SHA-384).
   procedure Emit_Cert_Verify
     (S          : in out Session;
      D          : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg        : in Ready_Config;
      Result     : out Action;
      Emitted    : out Boolean)
   with
     Pre  => Server_Active (S),
     Post =>
       (if Emitted
        then
          Server_Active (S)
          and then S.State = S.State'Old
          and then S.Negotiated_Suite = S.Negotiated_Suite'Old
        else
          S.State = Error_State
          and then not Has_Plaintext (S)
          and then Result /= Plaintext_Ready)
   is
      --  Derived, not threaded: H_Len from the negotiated suite makes the
      --  width Pre of the chosen transcript hash discharge locally, as the
      --  comment below always claimed.
      H_Len            : constant N32 := Hash_Len (S.HC.Neg);
      CV_Hash          : Byte_Seq (0 .. H_Len - 1);
      Client_CV_Scheme : Maybe_Sig_Scheme := Scheme_None;
      CV_Buf  : Byte_Seq (0 .. Max_CV_Msg_Len - 1);
      CV_Len  : N32;
   begin
      Emitted := False;
      --  Dispatch on the type-derived hash width (#117): H_Len is
      --  Hash_Len (S.HC.Neg) at the call site, so the width Pre of the
      --  chosen hash discharges locally.
      if H_Len = 48 then
         CV_Hash := Transcript_Hash_384 (S.HC);
      else
         declare
            H256 : constant Digest := Transcript_Hash_256 (S.HC);
         begin
            CV_Hash := H256;
         end;
      end if;

      if S.HC.Negotiated_Sig_Algo in Sig_RSA_PSS_SHA256 | Sig_RSA_PSS_SHA384 | Sig_RSA_PSS_SHA512
        and then (Cfg.Local.RSA_Mod_Len not in 64 .. 512)
      then
         Send_Alert_And_Error (S, Internal_Error, Result);
         return;
      end if;
      Handshake.TLS13.Build_Certificate_Verify
        (Transcript_Hash => CV_Hash,
         Id              => Cfg.Local.all,
         Sig_Algo_Wire   => S.HC.Negotiated_Sig_Algo,
         Role            => Role_Server,
         Sign            => Cfg.Sign,
         Arena_Storage   => D.Arena_Storage,
         Result          => CV_Buf,
         Len             => CV_Len);

      if CV_Len = 0 then
         --  The signature failed closed (external signer refused or was
         --  rejected by verify-before-wire, or a local fault check fired).
         --  The whole flight is still unpublished, so the peer has seen
         --  nothing: drop it and send a plaintext internal_error it can
         --  read, rather than an encrypted alert under keys it never got.
         Send_Alert_And_Error (S, Internal_Error, Result);
         return;
      end if;

      pragma Assert (CV_Len <= Max_Fragment);
      Append_And_Encrypt_Server_HS
        (S         => S,
         D         => D,
         Plaintext => CV_Buf (0 .. CV_Len - 1),
         Result    => Result,
         Emitted   => Emitted);
   end Emit_Cert_Verify;

   --  RFC 8446 4.1.4 HelloRetryRequest decision: pick the first mutually
   --  supported group in server preference order; if the client sent no
   --  key_share for it, send HRR requesting that group. Handled is True
   --  when this call fully disposed of the flight (HRR sent, or a fatal
   --  alert) and the caller must return with Result as set; False means
   --  no HRR was needed and the flight build continues.
   procedure Maybe_Send_HRR (S : in out Session; Handled : out Boolean; Result : out Action)
   with
     Pre  => Server_Active (S) and then S.State not in Connected | Closing,
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if not Handled then Server_Active (S) and then S.State = S.State'Old)
   is
      Need_HRR            : Boolean := False;
      HRR_Group           : Maybe_ECDHE_Group := Group_None;
      Preferred_Has_Share : Boolean := False;
   begin
      Handled := False;
      Result := OK;
      if S.HC.HRR_Sent then
         return;
      end if;

      Handled := True;
      if not S.HC.Client_Saw_Key_Share then
         Send_Alert_And_Error (S, Missing_Extension, Result);
         return;
      end if;

      --  Pick the server-preferred mutually supported group respecting PQ_Policy.
      declare
         Allow_Classical : constant Boolean := S.HC.Cfg.PQ_Policy = PQ_Preferred;
         Allow_Hybrid    : constant Boolean :=
           S.HC.Cfg.PQ_Policy /= PQ_Pure_Only and then S.HC.Cfg.Offer_Post_Quantum;
         Allow_Pure_PQ   : constant Boolean :=
           S.HC.Cfg.PQ_Policy /= PQ_Preferred or else S.HC.Cfg.Offer_Post_Quantum;
      begin
         if Allow_Hybrid and then S.HC.Client_Supports_X25519MLKEM768 then
            HRR_Group := Group_X25519MLKEM768;
            Preferred_Has_Share := S.HC.Client_Has_X25519MLKEM768;
         elsif Allow_Pure_PQ and then S.HC.Client_Supports_MLKEM1024 then
            HRR_Group := Group_MLKEM1024;
            Preferred_Has_Share := S.HC.Client_Has_MLKEM1024;
         elsif Allow_Pure_PQ and then S.HC.Client_Supports_MLKEM768 then
            HRR_Group := Group_MLKEM768;
            Preferred_Has_Share := S.HC.Client_Has_MLKEM768;
         elsif Allow_Classical and then S.HC.Client_Supports_X25519 then
            HRR_Group := Group_X25519;
            Preferred_Has_Share := S.HC.Client_Has_X25519;
         elsif Allow_Classical and then S.HC.Client_Supports_P256 then
            HRR_Group := Group_Secp256r1;
            Preferred_Has_Share := S.HC.Client_Has_P256;
         elsif Allow_Classical and then S.HC.Client_Supports_P384 then
            HRR_Group := Group_Secp384r1;
            Preferred_Has_Share := S.HC.Client_Has_P384;
         end if;
      end;

      if HRR_Group /= Group_None and then not Preferred_Has_Share then
         Need_HRR := True;
      end if;

      if Need_HRR then
         declare
            HRR_Built : Boolean;
         begin
            Build_Hello_Retry_Request (S, HRR_Group, HRR_Built);
            if not HRR_Built then
               if S.State not in Idle | Closed | Closing | Error_State then
                  Send_Alert_And_Error (S, Internal_Error, Result);
               else
                  Result := Error_Alert;
               end if;
               return;
            end if;
         end;
         declare
            Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
              (Role     => Role_Server,
               Version  => TLS_1_3,
               HRR_Done => S.HC.HRR_Sent,
               others   => <>);
            Old_Lvl : constant Encryption_Level := S.Enc_Level;
            Next_St : Connection_State;
            SM_OK   : Boolean;
         begin
            SPARKTLS.State_Machine.Guard_Transition
              (From       => S.State,
               Event      => SPARKTLS.State_Machine.Ev_Hello_Retry_Request,
               Level      => S.Enc_Level,
               Ctx        => Ctx,
               Reasm_Used => 0,
               Next       => Next_St,
               OK         => SM_OK);
            if not SM_OK or else Next_St /= Wait_Client_Hello_Retry then
               Send_Alert_And_Error (S, Unexpected_Message, Result);
               return;
            end if;
            SPARKTLS.State_Machine.Lemma_Level_Matches_RFC8446
              (S.State, SPARKTLS.State_Machine.Ev_Hello_Retry_Request, Old_Lvl, Ctx);
         end;
         Set_State (S, Wait_Client_Hello_Retry);
         S.HC.HRR_Sent := True;
         --  RFC 8446 4.1.4: at-most-one-HRR invariant. After
         --  this assignment, the outer `if not S.HC.HRR_Sent`
         --  guard prevents any further HRR from being built
         --  in this connection.
         pragma Assert (HRR_Sent_At_Most_Once_RFC_8446_4_1_4 (S.HC));
         Result := Has_Output;
         return;
      end if;
      Handled := False;
   end Maybe_Send_HRR;

   --  Server Finished (RFC 8446 4.4.4): verify_data = HMAC over the
   --  current transcript hash under the finished key derived from the
   --  server handshake-traffic secret; width follows the suite hash.
   procedure Emit_Server_Finished
     (S       : in out Session;
      D       : in out SPARKTLS.HS_Pool.HS_Data;
      Result  : out Action;
      Emitted : out Boolean)
   with
     Pre  => Server_Active (S),
     Post =>
       (if Emitted
        then Server_Active (S) and then S.State = S.State'Old
        else
          S.State = Error_State
          and then not Has_Plaintext (S)
          and then Result /= Plaintext_Ready)
   is
   begin
      case S.Negotiated_Suite is
         when Suite_AES_256_GCM_SHA384 =>
            declare
               use HKDF384;
               TS_Hash      : constant Key_Schedule.Digest_384 := Transcript_Hash_384 (S.HC);
               Fin_Key      : OKM384_Seq (0 .. 47);
               Verify_48    : Bytes_48;
               Big_Finished : Byte_Seq (0 .. 51) := (others => 0);  --  4 + 48
            begin
               Key_Schedule.Derive_Finished_Key_384 (Fin_Key, S.HC.Server_HS_Secret);
               HMAC384.HMAC_SHA_384 (Output => Verify_48, M => TS_Hash, K => Byte_Seq (Fin_Key));
               --  RFC 8446 4.4.4: TLS 1.3 verify_data length =
               --  Hash.length. SHA-384 â 48 bytes.
               pragma Assert (Verify_Data_Length_TLS13_RFC_8446_4_4_4 (Byte_Seq (Verify_48)));

               Big_Finished (0) := HS_Msg_Wire (HT_Finished);
               Big_Finished (1) := 16#00#;
               Big_Finished (2) := 16#00#;
               Big_Finished (3) := 16#30#;  --  48
               Big_Finished (4 .. 51) := Verify_48;
               Append_And_Encrypt_Server_HS
                 (S         => S,
                  D         => D,
                  Plaintext => Big_Finished,
                  Result    => Result,
                  Emitted   => Emitted);
            end;

         when others =>
            declare
               TS_Hash   : constant Digest := Transcript_Hash_256 (S.HC);
               Fin_Key   : OKM_Seq (0 .. 31);
               Verify_32 : Digest;
               Fin_Buf   : Byte_Seq (0 .. 35);
               Fin_Len   : N32;
            begin
               Key_Schedule.Derive_Finished_Key (Fin_Key, S.HC.Server_HS_Secret (0 .. 31));
               HMAC_SHA_256 (Output => Verify_32, M => TS_Hash, K => Byte_Seq (Fin_Key));
               --  RFC 8446 4.4.4: TLS 1.3 verify_data length =
               --  Hash.length. SHA-256 â 32 bytes.
               pragma Assert (Verify_Data_Length_TLS13_RFC_8446_4_4_4 (Byte_Seq (Verify_32)));

               Handshake.TLS13.Build_Finished (Verify_32, Fin_Buf, Fin_Len);
               pragma Assert (Fin_Len <= Max_Fragment);
               Append_And_Encrypt_Server_HS
                 (S         => S,
                  D         => D,
                  Plaintext => Fin_Buf (0 .. Fin_Len - 1),
                  Result    => Result,
                  Emitted   => Emitted);
            end;
      end case;
   end Emit_Server_Finished;

   --  Second half of the server flight: everything that goes out under the
   --  handshake keys (EncryptedExtensions, Certificate/CertificateVerify,
   --  Finished), then the atomic commit of S.Output to S.Output and the
   --  application-key derivation. Split out of Build_Server_Flight_13 so
   --  the prover sees this half against one precondition instead of the
   --  whole negotiation path (the plaintext half is the caller).
   procedure Emit_Encrypted_Server_Flight_13
     (S            : in out Session;
      D            : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg          : in Ready_Config;
      Flight_Suite : in Supported_Suite;
      Result       : out Action)
   with
     --  No Negotiated_Suite conjunct: the tail keys everything off the
     --  Flight_Suite snapshot and no callee's Pre reads S.Negotiated_Suite,
     --  so the equality was consumed by nothing (and was lost at
     --  Maybe_Send_HRR's boundary in the head).
     Pre  => Server_Active (S) and then Flight_Suite in TLS13_Suite,
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
   is
   begin
      --  Build EncryptedExtensions (encrypted with server HS keys)
      declare
         EE_Buf  : Byte_Seq (0 .. 271);
         EE_Len  : N32;
         EE_ALPN : Hostname_Buf;
         Emitted : Boolean;
      begin
         Handshake.TLS13.Build_Encrypted_Extensions (S, EE_ALPN, D.Arena_Storage, EE_Buf, EE_Len);
         S.Negotiated_ALPN := EE_ALPN;
         pragma Assert (EE_Len in 6 .. N32 (EE_Buf'Length));
         pragma Assert (EE_Len <= Max_Fragment);
         pragma Assert (Server_Active (S));
         Append_And_Encrypt_Server_HS
           (S         => S,
            D         => D,
            Plaintext => EE_Buf (0 .. EE_Len - 1),
            Result    => Result,
            Emitted   => Emitted);
         if not Emitted then
            return;
         end if;
      end;

      --  Skip Certificate/CertificateVerify for PSK resumption
      if not S.HC.Using_PSK then

         --  Build CertificateRequest if mTLS is configured
         if Cfg.Request_Client_Cert then
            declare
               CR_Buf  : Byte_Seq (0 .. 127);
               CR_Len  : N32;
               Emitted : Boolean;
            begin
               Handshake.TLS13.Build_Certificate_Request
                 (D.Arena_Storage,
                  CR_Buf,
                  CR_Len,
                  PQ_Policy             => Cfg.PQ_Policy,
                  Verify_Sig_Algos      => Cfg.Verify_Sig_Algos,
                  Verify_Sig_Algo_Count => Cfg.Verify_Sig_Algo_Count);
               if CR_Len > 0 then
                  pragma Assert (CR_Len <= Max_Fragment);
                  Append_And_Encrypt_Server_HS
                    (S         => S,
                     D         => D,
                     Plaintext => CR_Buf (0 .. CR_Len - 1),
                     Result    => Result,
                     Emitted   => Emitted);
                  if not Emitted then
                     return;
                  end if;
               end if;
            end;
         end if;

         --  Build Certificate chain (leaf + intermediates, encrypted)
         declare
            Emitted : Boolean;
         begin
            Emit_Certificate_Chain (S, D, Cfg, Result, Emitted);
            if not Emitted then
               return;
            end if;
         end;

          --  Build CertificateVerify (encrypted)
          declare
             Emitted : Boolean;
          begin
             Emit_Cert_Verify (S, D, Cfg, Result, Emitted);
             if not Emitted then
                return;
             end if;
          end;

          --  Record local PQ authentication level for NST ticket sealing.
          if Is_PQ_Sig_Scheme (S.HC.Negotiated_Sig_Algo) then
             if Identity_Chain_Is_Pure_PQ (Cfg.Local.all) then
                S.HC.Local_PQ_Auth := PQ_Auth_Pure;
             elsif Is_PQ_Signing_Algo (Cfg.Local.Sign_Algo) then
                S.HC.Local_PQ_Auth := PQ_Auth_Hybrid;
             else
                S.HC.Local_PQ_Auth := PQ_Auth_None;
             end if;
          else
             S.HC.Local_PQ_Auth := PQ_Auth_None;
          end if;

       end if;  --  not Using_PSK (skip cert/cert_verify for resumption)

      --  Build Finished (encrypted)
      declare
         Emitted : Boolean;
      begin
         Emit_Server_Finished (S, D, Result, Emitted);
         if not Emitted then
            return;
         end if;
      end;

      --  Atomic commit: full flight assembled in S.Output. If S.Output
      --  has room, copy in one shot; otherwise abort and roll the
      --  AEAD counter back so subsequent records (or the alert we may
      --  send) stay nonce-synchronised with the peer.

      --  Derive application keys now (using transcript through server Finished)
      Derive_App_Keys (S, TLS13_Suite (Flight_Suite));
      pragma Assert_And_Cut (Server_Active (S));

      declare
         Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
           (Role        => Role_Server,
            Version     => TLS_1_3,
            PSK_Resumed => S.HC.Using_PSK,
            HRR_Done    => S.HC.HRR_Sent,
            others      => <>);
         Old_Lvl : constant Encryption_Level := S.Enc_Level;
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
         SPARKTLS.State_Machine.Lemma_Level_Matches_RFC8446
           (S.State, SPARKTLS.State_Machine.Ev_Client_Hello, Old_Lvl, Ctx);
      end;

      Set_State (S, Server_Hello_Sent);
      Result := Has_Output;
   end Emit_Encrypted_Server_Flight_13;

   procedure Build_Server_Flight_13
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg    : in Ready_Config;
      Result : out Action)
   is
      --  Not inlined for proof (analyzed on its own): restate the outer
      --  precondition so the calls inside see the same facts.
      procedure Flight
        (S      : in out Session;
         D      : in out SPARKTLS.HS_Pool.HS_Data;
         Cfg    : in Ready_Config;
         Result : out Action)
      with
        Pre  =>
          S.Role = Role_Server
          and then S.State in Wait_Client_Hello | Wait_Client_Hello_Retry
          and then Used (D.Reasm) = 0,
        Post =>
          S.State not in Connected | Closing
          and then (if S.State = Error_State
                    then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
      is
         SH_Buf             : Byte_Seq (0 .. Handshake.TLS13.Max_Server_Hello - 1);
         SH_Len             : N32;
         Rec_Out            : N32;
         CCS_Out            : N32;
         --  Atomic flight assembly: every record goes into S.Output first.
         --  We commit to S.Output as one block at the end so the peer never
         --  observes a partial flight. Each Build_Encrypted_Record call
         --  advances S.HC.Server_HS.Counter; if the commit fails we restore
         --  the counter so the next record's AEAD nonce stays in sync with
         --  what the peer actually sees.
         Flight_Suite       : constant Supported_Suite := S.Negotiated_Suite;
         Flight_Hash_Len    : N32;
      begin
         --  Negotiation has already committed the version. Keep the suite
         --  consistency check local instead of exporting it as a caller VC.
         if Flight_Suite not in TLS13_Suite then
            Send_Alert_And_Error (S, Internal_Error, Result);
            return;
         end if;

         --  PSK resumption: verify binder, install if valid, fatal-alert
         --  on mismatch. Sets S.HC.Using_PSK on success. Fail closed without
         --  a clock (RFC 8446 4.6.1: ticket lifetime cannot be enforced).
         if S.HC.PSK.Offered
           and then Cfg.Get_TEK_By_Id /= null
           and then Cfg.Get_Time /= null
         then
            declare
               Rejected : Boolean;
            begin
               Verify_PSK_Binder (S, D, Cfg, Rejected, Result);
               if Rejected then
                  return;
               end if;
            end;
         end if;

         --  RFC 8446 4.2.3: pick a sig_algorithm compatible with our
         --  local cert. Skipped on PSK resumption (no signature in flight).
         if not S.HC.Using_PSK then
            declare
               Got_It : Boolean;
            begin
               Negotiate_Sig_Algo (S, D, Cfg, Got_It, Result);
               if not Got_It then
                  return;
               end if;
            end;
         end if;

         --  Check if HelloRetryRequest is needed.
         --
         --  RFC 8446 4.1.4: choose the first mutually supported group
         --  in server preference order. If the client did not send a
         --  key_share for that selected group, send HRR requesting it.
         declare
            HRR_Handled : Boolean;
         begin
            Maybe_Send_HRR (S, HRR_Handled, Result);
            if HRR_Handled then
               return;
            end if;
         end;

         if Cfg.Require_ALPN and then not Handshake.Server_Msgs.Has_ALPN_Match (S.HC) then
            Send_Alert_And_Error (S, No_Application_Protocol, Result);
            return;
         end if;

         Handshake.TLS13.Build_Server_Hello
           (TLS13_Suite (Flight_Suite), S.HC, D.Arena_Storage, SH_Buf, SH_Len);

         if SH_Len = 0 then
            --  RFC 7748 6.1: small-subgroup X25519 rejection sets
            --  Ext_Parse_Err := Illegal_Parameter so we don't fold it
            --  into the catch-all handshake_failure.
            if S.HC.Ext_Parse_Err /= No_Error then
               Send_Alert_And_Error (S, S.HC.Ext_Parse_Err, Result);
            else
               Send_Alert_And_Error (S, Handshake_Failure, Result);
            end if;
            return;
         end if;

         --  Add ServerHello to transcript
         Append_Transcript (S.HC, SH_Buf (0 .. SH_Len - 1));

         --  Write ServerHello record (plaintext) into S.Output
         Records.Build_Handshake_Record
           (Fragment => SH_Buf (0 .. SH_Len - 1), Output => S.Output, Bytes_Out => Rec_Out);

         if Rec_Out = 0 then
            Enter_Error_State (S, Insufficient_Buffer);
            Result := Error_Alert;
            return;
         end if;

         --  Derive handshake keys
         Derive_Handshake_Keys (S.HC, TLS13_Suite (Flight_Suite));
         Flight_Hash_Len := Hash_Len (S.HC.Neg);
         --  Restored after r67: the length checks downstream consume this
         --  fact; it proves trivially now that Flight_Hash_Len comes from
         --  Hash_Len (S.HC.Neg) (assert on the SAME object, no cross-object).
         pragma
           Assert
             (if S.HC.Neg.Suite = Suite_AES_256_GCM_SHA384 then Flight_Hash_Len = 48
                else Flight_Hash_Len = 32);
         --  Save the AEAD counter snapshot now: every Build_Encrypted_Record
         --  call below advances S.HC.Server_HS.Counter unconditionally
         --  (Post: Keys.Counter = Keys.Counter'Old + 1). If the final
         --  commit fails we restore this so the next record's nonce stays
         --  in sync with whatever the peer last saw.
         pragma Assert (S.HC.Server_HS.Counter = 0);

         --  Send CCS for middlebox compatibility unless HRR already sent it.
         if not S.HC.Sent_HRR_CCS then
            Records.Build_CCS_Record (S.Output, CCS_Out);
            if CCS_Out = 0 then
               Enter_Error_State (S, Insufficient_Buffer);
               Result := Error_Alert;
               return;
            end if;
         end if;

         Emit_Encrypted_Server_Flight_13 (S, D, Cfg, Flight_Suite, Result);
      end Flight;

   begin
      Begin_Flight (S);
      Flight (S, D, Cfg, Result);
      End_Flight (S, Failed => Result = Error_Alert or else State (S) = Error_State);
   end Build_Server_Flight_13;

   --  Derive handshake traffic keys from shared secret
   procedure Derive_Handshake_Keys
     (HC : in out Handshake_Context; Suite : in TLS13_Suite) is
   begin
      case Suite is
         when Suite_AES_256_GCM_SHA384 =>
            declare
               use HKDF384;
               Hello_Hash : Key_Schedule.Digest_384 := Transcript_Hash_384 (HC);
               Early      : Key_Schedule.Digest_384;
               HS_Secret  : Key_Schedule.Digest_384;
               Client_Sec : OKM384_Seq (0 .. 47);
               Server_Sec : OKM384_Seq (0 .. 47);
            begin
               Key_Schedule.Derive_Early_Secret_384 (Early, HC.PSK.Value);
               if HC.KE.Curve = Group_Secp384r1 then
                  Key_Schedule.Derive_Handshake_Secret_384
                    (HS_Secret, HC.KE.Shared (0 .. 47), Early);
               elsif HC.KE.Curve = Group_X25519MLKEM768 then
                  Key_Schedule.Derive_Handshake_Secret_384
                    (HS_Secret, HC.KE.Shared (0 .. 63), Early);
               else
                  Key_Schedule.Derive_Handshake_Secret_384
                    (HS_Secret, HC.KE.Shared (0 .. 31), Early);
               end if;

               HC.Handshake_Secret := Bytes_48 (HS_Secret);
               HC.Neg := (Suite => Suite);

               Key_Schedule.Derive_HS_Traffic_Secrets_384
                 (Client_Sec, Server_Sec, HS_Secret, Hello_Hash);

               HC.Client_HS_Secret := Bytes_48 (Byte_Seq (Client_Sec));
               HC.Server_HS_Secret := Bytes_48 (Byte_Seq (Server_Sec));

               Set_Traffic_Keys (HC.Client_HS, HC.Client_HS_Secret, Suite);
               Set_Traffic_Keys (HC.Server_HS, HC.Server_HS_Secret, Suite);
            end;

         when others =>
            declare
               Hello_Hash : Digest := Transcript_Hash_256 (HC);
               Early      : Digest;
               HS_Secret  : Digest;
               Client_Sec : OKM_Seq (0 .. 31);
               Server_Sec : OKM_Seq (0 .. 31);
            begin
               Key_Schedule.Derive_Early_Secret (Early, Bytes_32 (HC.PSK.Value (0 .. 31)));
               if HC.KE.Curve = Group_Secp384r1 then
                  Key_Schedule.Derive_Handshake_Secret
                    (HS_Secret, HC.KE.Shared (0 .. 47), Early);
               elsif HC.KE.Curve = Group_X25519MLKEM768 then
                  Key_Schedule.Derive_Handshake_Secret
                    (HS_Secret, HC.KE.Shared (0 .. 63), Early);
               else
                  Key_Schedule.Derive_Handshake_Secret (HS_Secret, HC.KE.Shared (0 .. 31), Early);
               end if;

               HC.Handshake_Secret := (others => 0);
               HC.Handshake_Secret (0 .. 31) := Bytes_32 (Digest (HS_Secret));
               HC.Neg := (Suite => Suite);

               Key_Schedule.Derive_HS_Traffic_Secrets
                 (Client_Sec, Server_Sec, HS_Secret, Hello_Hash);

               HC.Client_HS_Secret := (others => 0);
               HC.Client_HS_Secret (0 .. 31) := Bytes_32 (Byte_Seq (Client_Sec));
               HC.Server_HS_Secret := (others => 0);
               HC.Server_HS_Secret (0 .. 31) := Bytes_32 (Byte_Seq (Server_Sec));

               Set_Traffic_Keys (HC.Client_HS, HC.Client_HS_Secret, Suite);
               Set_Traffic_Keys (HC.Server_HS, HC.Server_HS_Secret, Suite);
            end;
      end case;
   end Derive_Handshake_Keys;

   --  Derive application keys from master secret + transcript
   procedure Derive_App_Keys
     (S : in out Session; Suite : in TLS13_Suite) is
   begin
      case Suite is
         when Suite_AES_256_GCM_SHA384 =>
            declare
               use HKDF384;
               TS_Hash        : constant Key_Schedule.Digest_384 := Transcript_Hash_384 (S.HC);
               Master         : Key_Schedule.Digest_384;
               Client_App_Sec : OKM384_Seq (0 .. 47);
               Server_App_Sec : OKM384_Seq (0 .. 47);
               Exporter       : OKM384_Seq (0 .. 47);
            begin
               Key_Schedule.Derive_Master_Secret_384
                 (Master, Key_Schedule.Digest_384 (S.HC.Handshake_Secret));

               Key_Schedule.Derive_App_Traffic_Secrets_384
                 (Client_App_Sec, Server_App_Sec, Master, TS_Hash);
               Key_Schedule.Derive_Exporter_Master_Secret_384 (Exporter, Master, TS_Hash);

               S.HC.Master_Secret := Bytes_48 (Master);
               S.Exporter_Secret := Bytes_48 (Exporter);
               S.Exporter_Secret_Len := 48;
               S.Exporter_Client_Random := S.HC.Client_Random;
               S.Exporter_Server_Random := S.HC.Server_Random;

               SPARKTLSCrypto.AES_GCM.Clear (S.Write_GCM);
               S.Write_GCM_Prepared := False;
               S.Write_Key_Epoch := S.Write_Key_Epoch + 1;
               Set_Traffic_Keys
                 (S.Client_App, Bytes_48 (Byte_Seq (Client_App_Sec)), Suite);
               Set_Traffic_Keys
                 (S.Server_App, Bytes_48 (Byte_Seq (Server_App_Sec)), Suite);

               --  RFC 8446 4.6.3: retain the secrets themselves, not just
               --  the derived key/IV, so KeyUpdate can ratchet forward.
               S.Client_App_Secret := Bytes_48 (Byte_Seq (Client_App_Sec));
               S.Server_App_Secret := Bytes_48 (Byte_Seq (Server_App_Sec));
               S.App_Secret_Len := 48;
            end;

         when others =>
            declare
               TS_Hash        : constant Digest := Transcript_Hash_256 (S.HC);
               Master         : Digest;
               Client_App_Sec : OKM_Seq (0 .. 31);
               Server_App_Sec : OKM_Seq (0 .. 31);
               Exporter       : OKM_Seq (0 .. 31);
               CS48           : Bytes_48 := (others => 0);
               SS48           : Bytes_48 := (others => 0);
            begin
               Key_Schedule.Derive_Master_Secret (Master, Digest (S.HC.Handshake_Secret (0 .. 31)));

               Key_Schedule.Derive_App_Traffic_Secrets
                 (Client_App_Sec, Server_App_Sec, Master, TS_Hash);
               Key_Schedule.Derive_Exporter_Master_Secret (Exporter, Master, TS_Hash);

               S.HC.Master_Secret := (others => 0);
               S.HC.Master_Secret (0 .. 31) := Bytes_32 (Digest (Master));
               S.Exporter_Secret := (others => 0);
               S.Exporter_Secret (0 .. 31) := Bytes_32 (Byte_Seq (Exporter));
               S.Exporter_Secret_Len := 32;
               S.Exporter_Client_Random := S.HC.Client_Random;
               S.Exporter_Server_Random := S.HC.Server_Random;

               CS48 (0 .. 31) := Bytes_32 (Byte_Seq (Client_App_Sec));
               SS48 (0 .. 31) := Bytes_32 (Byte_Seq (Server_App_Sec));
               SPARKTLSCrypto.AES_GCM.Clear (S.Write_GCM);
               S.Write_GCM_Prepared := False;
               S.Write_Key_Epoch := S.Write_Key_Epoch + 1;
               Set_Traffic_Keys (S.Client_App, CS48, Suite);
               Set_Traffic_Keys (S.Server_App, SS48, Suite);

               --  RFC 8446 4.6.3: retain the secrets for the KeyUpdate
               --  ratchet.
               S.Client_App_Secret := CS48;
               S.Server_App_Secret := SS48;
               S.App_Secret_Len := 32;
            end;
      end case;
   end Derive_App_Keys;

   --  Helper: derive key/IV and set Traffic_Keys based on suite
   procedure Set_Traffic_Keys
     (TK : out Traffic_Keys; Secret : in Bytes_48; Suite : in Supported_Suite) is
   begin
      case Suite is
         when Suite_AES_256_GCM_SHA384 =>
            declare
               K384  : HKDF384.OKM384_Seq (0 .. 31);
               IV384 : HKDF384.OKM384_Seq (0 .. 11);
            begin
               Key_Schedule.Derive_Traffic_Key_IV_256 (K384, IV384, Secret);
               TK.Key := Bytes_32 (Byte_Seq (K384));
               TK.IV := Bytes_12 (Byte_Seq (IV384));
            end;

         when Suite_AES_128_GCM_SHA256 =>
            declare
               K128 : OKM_Seq (0 .. 15);
               IV12 : OKM_Seq (0 .. 11);
            begin
               Key_Schedule.Derive_Traffic_Key_IV (K128, IV12, Secret (0 .. 31));
               TK.Key := (others => 0);
               TK.Key (0 .. 15) := Bytes_16 (Byte_Seq (K128));
               TK.IV := Bytes_12 (Byte_Seq (IV12));
            end;

         when others =>
            declare
               K32  : OKM_Seq (0 .. 31);
               IV12 : OKM_Seq (0 .. 11);
            begin
               Key_Schedule.Derive_Traffic_Key_IV (K32, IV12, Secret (0 .. 31));
               TK.Key := Bytes_32 (Byte_Seq (K32));
               TK.IV := Bytes_12 (Byte_Seq (IV12));
            end;
      end case;
      TK.Counter := 0;
      TK.Suite := Suite;
   end Set_Traffic_Keys;

   --  Process incoming records while waiting for client Finished
   --  RFC 8446 4.4.2 server-side mTLS Certificate handler. Parses
   --  the client's certificate chain via the shared RFLX-backed
   --  helper, then transitions to Wait_Client_Cert_Verify (cert
   --  present) or Wait_Client_Finished (optional-mode empty cert).
   --  Returns Result = OK on success; otherwise emits the encrypted
   --  alert and sets Result to an Error_* action.
   procedure Handle_Client_Cert_13
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg    : in Ready_Config;
      Data   : in Byte_Seq;
      Result : out Action)
   with
     Pre =>
       Data'First = 0
       and then Data'Last >= 3
       and then Data'Last < N32'Last - 4
       and then Data'Last < Transcript_Capacity
       and then S.State = Wait_Client_Certificate,
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then Used (D.Reasm) = Used (D.Reasm)'Old;

   procedure Handle_Client_Cert_13
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg    : in Ready_Config;
      Data   : in Byte_Seq;
      Result : out Action)
   is
      Parse_OK  : Boolean;
      Parse_Err : Error_Code;
   begin
      Result := OK;
      Append_Transcript (S.HC, Data);
      --  SR audit (SendExtensionOnClientCertificate): a CertificateEntry from
      --  the CLIENT must carry NO extensions -- our CertificateRequest never
      --  offers any (RFC 8446 4.4.2), so reject any that appear, and never
      --  treat a client-supplied status_request as a solicited OCSP staple.
      Handshake.TLS13.Parse_Certificate_Chain_13
        (HC                     => S.HC,
         D                      => D,
         HS_Msg                 => Data,
         Reject_Cert_Extensions => True,
         Want_Staple            => False,
         OK                     => Parse_OK,
         Err                    => Parse_Err);
      if not Parse_OK then
         Send_Encrypted_Alert (S, Parse_Err, Result);
         return;
      end if;

      if not D.Peer_Leaf.Present then
         if D.Peer_Leaf.DER_Len > 0 then
            Send_Encrypted_Alert (S, Decode_Error, Result);
            return;
         end if;
         if Cfg.Require_Client_Cert then
            --  RFC 8446 6 cert reject after server Finished  keys
            --  are live, MUST be encrypted alert.
            Send_Encrypted_Alert (S, Certificate_Required, Result);
            return;
         end if;
         declare
            Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
              (Role                => Role_Server,
               Version             => TLS_1_3,
               PSK_Resumed         => S.HC.Using_PSK,
               Cert_Requested      => S.HC.Cfg.Request_Client_Cert,
               Client_Cert_Present => False,
               others              => <>);
            Old_Lvl : constant Encryption_Level := S.Enc_Level;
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
               Send_Encrypted_Alert (S, Unexpected_Message, Result);
               return;
            end if;
            SPARKTLS.State_Machine.Lemma_Level_Matches_RFC8446
              (S.State, SPARKTLS.State_Machine.Ev_Certificate, Old_Lvl, Ctx);
         end;
         Set_State (S, Wait_Client_Finished);
      else
         S.Auth.Client_Cert_Presented := True;
         declare
            Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
              (Role                => Role_Server,
               Version             => TLS_1_3,
               PSK_Resumed         => S.HC.Using_PSK,
               Cert_Requested      => S.HC.Cfg.Request_Client_Cert,
               Client_Cert_Present => True,
               others              => <>);
            Old_Lvl : constant Encryption_Level := S.Enc_Level;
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
               Send_Encrypted_Alert (S, Unexpected_Message, Result);
               return;
            end if;
            SPARKTLS.State_Machine.Lemma_Level_Matches_RFC8446
              (S.State, SPARKTLS.State_Machine.Ev_Certificate, Old_Lvl, Ctx);
         end;
         Set_State (S, Wait_Client_Cert_Verify);
      end if;
   end Handle_Client_Cert_13;

   --  RFC 8446 4.4.3 server-side mTLS CertificateVerify handler.
   --  Reconstructs the signed Content (64 spaces || ctx_str || 0x00
   --  || transcript_hash), verifies the client's signature against
   --  its leaf cert, runs trust-store chain validation if a Trust
   --  is configured, and transitions to Wait_Client_Finished on
   --  success.
   procedure Handle_Client_CertVerify_13
     (S       : in out Session;
      D       : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg     : in Ready_Config;
      Data    : in Byte_Seq;
      Msg_Len : in N32;
      Result  : out Action)
   with
     Pre =>
       Data'First = 0
       and then Data'Last < Transcript_Capacity
       and then S.State = Wait_Client_Cert_Verify
       and then X509.Spans_Valid (D.Peer_Leaf.Cert, D.Peer_Leaf.DER_Len - 1),
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then Used (D.Reasm) = Used (D.Reasm)'Old;

   procedure Handle_Client_CertVerify_13
     (S       : in out Session;
      D       : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg     : in Ready_Config;
      Data    : in Byte_Seq;
      Msg_Len : in N32;
      Result  : out Action)
   is
      H_Len            : constant N32 := Hash_Len (S.HC.Neg);
      CV_Hash          : Byte_Seq (0 .. H_Len - 1);
      Client_CV_Scheme : Maybe_Sig_Scheme := Scheme_None;
   begin
      pragma Assert (X509.Spans_Valid (D.Peer_Leaf.Cert, D.Peer_Leaf.DER_Len - 1));
      Result := OK;
      --  Dispatch on the type-derived hash width (#117).
      if H_Len = 48 then
         CV_Hash := Transcript_Hash_384 (S.HC);
      else
         declare
            H : constant Digest := Transcript_Hash_256 (S.HC);
         begin
            CV_Hash := H;
         end;
      end if;

      Append_Transcript (S.HC, Data);

      declare
         Ctx_Str  : constant String := "TLS 1.3, client CertificateVerify";
         C_Len    : constant N32 := 64 + N32 (Ctx_Str'Length) + 1 + H_Len;
         Content  : Byte_Seq (0 .. C_Len - 1) := (others => 0);
         Verified : Boolean := False;
      begin
         Content (0 .. 63) := (others => 16#20#);
         for I in Ctx_Str'Range loop
            Content (64 + N32 (I - Ctx_Str'First)) := Byte (Character'Pos (Ctx_Str (I)));
         end loop;
         Content (64 + N32 (Ctx_Str'Length)) := 0;
         Content (64 + N32 (Ctx_Str'Length) + 1 .. 64 + N32 (Ctx_Str'Length) + H_Len) := CV_Hash;

         if Msg_Len >= 8 and then Data'Length >= 8 then
            declare
               Sig_Scheme : constant Maybe_Sig_Scheme :=
                 Scheme_From_Wire
                   (Unsigned_16 (Data (4)) * 256 + Unsigned_16 (Data (5)));
               Sig_Len    : constant N32 := N32 (Data (6)) * 256 + N32 (Data (7));
               Sig_Start  : constant N32 := 8;
            begin
               --  RFC 8446 4.4.3: the algorithm MUST be one offered in
               --  CertificateRequest. A code point we do not represent at
               --  all (Scheme_None: unassigned, SHA-1, rsa_pss_pss_*) was
               --  never offered: illegal_parameter. Until 2026-09 it fell
               --  through to verification and drew decrypt_error
               --  (tlsfuzzer tls13-certificate-verify "is refused").
               if Sig_Scheme = Scheme_None then
                  Send_Encrypted_Alert (S, Illegal_Parameter, Result);
                  return;
               end if;
               --  RFC 8446 4.2.3: rsa_pkcs1_* MUST NOT be used in
               --  TLS 1.3 CV.
               if Sig_Scheme in
                    Sig_RSA_PKCS1_SHA256 | Sig_RSA_PKCS1_SHA384 | Sig_RSA_PKCS1_SHA512
               then
                  Send_Encrypted_Alert (S, Illegal_Parameter, Result);
                  return;
               end if;

               if not Sig_Scheme_Allowed_For_PQ (Cfg.PQ_Policy, Sig_Scheme) then
                  Send_Encrypted_Alert (S, Illegal_Parameter, Result);
                  return;
               end if;

               if Cfg.Verify_Sig_Algo_Count > 0
                 and then not Sig_Scheme_In_List
                                (Sig_Scheme, Cfg.Verify_Sig_Algos, Cfg.Verify_Sig_Algo_Count)
               then
                  Send_Encrypted_Alert (S, Illegal_Parameter, Result);
                  return;
               end if;

               if Sig_Len > 0
                 and then Msg_Len = 4 + Sig_Len
                 and then Sig_Start + Sig_Len <= N32 (Data'Length)
               then
                  declare
                     Sig : Byte_Seq (0 .. Sig_Len - 1);
                  begin
                     Sig := Data (Sig_Start .. Sig_Start + Sig_Len - 1);
                     Verified :=
                       Cert_Verify.Verify_Signature
                         (Data       => Content,
                          Sig        => Sig,
                          Cert       => D.Peer_Leaf.Cert,
                          Sig_Scheme => Sig_Scheme);
                     if Verified then
                        Client_CV_Scheme := Sig_Scheme;
                     end if;
                  end;
               else
                  Send_Encrypted_Alert (S, Decode_Error, Result);
                  return;
               end if;
            end;
         end if;

         if not Verified then
            Send_Encrypted_Alert (S, Certificate_Verify_Failed, Result);
            pragma Assert (S.Last_Error /= Unexpected_Message);
            return;
         end if;
      end;

      if D.Peer_Leaf.Present then
         declare
            Leaf_Last : constant X509.N32 := D.Peer_Leaf.DER_Len - 1;
            --  DER is X509.Byte_Seq (#101): validators take it directly.
            Cert_X    : X509.Byte_Seq renames D.Peer_Leaf.DER (0 .. Leaf_Last);
            VR        : Validation_Result;
            Verdict   : Chain_Verdict;
         begin

            pragma Assert (Leaf_Last < X509.N32'Last);
            pragma Assert (D.Peer_Leaf.DER_Len - 1 < X509.N32'Last);

            VR :=
              Validate_Leaf_Policy
                (Leaf     => D.Peer_Leaf.Cert,
                 Leaf_DER => Cert_X (0 .. D.Peer_Leaf.DER_Len - 1),
                 Hostname => "",
                 Purpose  => Purpose_Client,
                 Mode     => Cfg.Verify_Mode,
                 Min_RSA_Bits => Cfg.Min_RSA_Bits);
            if VR /= Valid then
               Send_Encrypted_Alert (S, Bad_Certificate, Result);
               pragma Assert (S.Last_Error /= Unexpected_Message);
               return;
            end if;

            if Cfg.PQ_Policy /= PQ_Preferred
              and then (not X509.Is_Post_Quantum_Algorithm (X509.PK_Algorithm (D.Peer_Leaf.Cert))
                        or else (Cfg.PQ_Policy = PQ_Pure_Only
                                 and then not X509.Is_Post_Quantum_Algorithm
                                                (X509.Sig_Algorithm (D.Peer_Leaf.Cert))))
            then
               Send_Encrypted_Alert (S, Bad_Certificate, Result);
               pragma Assert (S.Last_Error /= Unexpected_Message);
               return;
            end if;

            if Is_PQ_Sig_Scheme (Client_CV_Scheme)
              and then X509.Is_Post_Quantum_Algorithm (X509.PK_Algorithm (D.Peer_Leaf.Cert))
            then
               if X509.Is_Post_Quantum_Algorithm (X509.Sig_Algorithm (D.Peer_Leaf.Cert)) then
                  S.HC.Peer_PQ_Auth := PQ_Auth_Pure;
               else
                  S.HC.Peer_PQ_Auth := PQ_Auth_Hybrid;
               end if;
            else
               S.HC.Peer_PQ_Auth := PQ_Auth_None;
            end if;

            --  Skip_Verify is the explicit "require any client
            --  certificate" mode: enforce leaf policy and proof of
            --  possession, but do not require a trusted issuer chain.
            if not Cfg.Skip_Verify then
               if Cfg.Trust = null or else Cfg.Get_Time = null then
                  Send_Encrypted_Alert (S, Bad_Certificate, Result);
                  pragma Assert (S.Last_Error /= Unexpected_Message);
                  return;
               end if;

               Verdict :=
                 Validate_Chain_Anchored
                   (Leaf_DER     => Cert_X (0 .. D.Peer_Leaf.DER_Len - 1),
                    Leaf         => D.Peer_Leaf.Cert,
                    Ints         => D.Peer_Ints,
                    Int_Count    => D.Peer_Int_Count,
                    Roots        => Cfg.Trust.Roots,
                    Root_Count   => Cfg.Trust.Root_Count,
                    Now          => Cfg.Get_Time.all,
                    Hostname     => "",
                    Purpose      => Purpose_Client,
                    Mode         => Cfg.Verify_Mode,
                    Min_RSA_Bits => Cfg.Min_RSA_Bits,
                    PQ_Policy    => Cfg.PQ_Policy);
               --  Application veto (Config.Verify_Peer): consulted only
               --  after the core accepted the chain, never when
               --  Skip_Verify is set.
               if Verdict.Result /= Valid then
                  Send_Encrypted_Alert (S, Bad_Certificate, Result);
                  pragma Assert (S.Last_Error /= Unexpected_Message);
                  return;
               end if;
               if Cfg.Verify_Peer /= null
                 and then not Cfg.Verify_Peer
                                (Cert_X (0 .. D.Peer_Leaf.DER_Len - 1),
                                 D.Peer_Leaf.Cert,
                                 D.Peer_Ints,
                                 D.Peer_Int_Count,
                                 Cfg.Trust.Roots (Verdict.Anchor_Index).DER (0 .. Cfg.Trust.Roots (Verdict.Anchor_Index).DER_Len - 1),
                                 Cfg.Trust.Roots (Verdict.Anchor_Index).Cert,
                                 "",
                                 Purpose_Client)
               then
                  Send_Encrypted_Alert (S, Certificate_Unknown, Result);
                  pragma Assert (S.Last_Error /= Unexpected_Message);
                  return;
               end if;

               if Is_PQ_Sig_Scheme (Client_CV_Scheme)
                 and then X509.Is_Post_Quantum_Algorithm (X509.PK_Algorithm (D.Peer_Leaf.Cert))
               then
                  declare
                     Chain_Pure : Boolean :=
                       X509.Is_Post_Quantum_Algorithm (X509.Sig_Algorithm (D.Peer_Leaf.Cert))
                       and then X509.Is_Post_Quantum_Algorithm
                                  (X509.PK_Algorithm (Cfg.Trust.Roots (Verdict.Anchor_Index).Cert))
                       and then X509.Is_Post_Quantum_Algorithm
                                  (X509.Sig_Algorithm (Cfg.Trust.Roots (Verdict.Anchor_Index).Cert));
                  begin
                     for K in 0 .. Verdict.Int_Path_Len - 1 loop
                        declare
                           Idx : constant Natural := Verdict.Int_Path (K);
                        begin
                           if not X509.Is_Post_Quantum_Algorithm
                                    (X509.PK_Algorithm (D.Peer_Ints (Idx).Cert))
                             or else not X509.Is_Post_Quantum_Algorithm
                                           (X509.Sig_Algorithm (D.Peer_Ints (Idx).Cert))
                           then
                              Chain_Pure := False;
                           end if;
                        end;
                     end loop;
                     S.HC.Peer_PQ_Auth := (if Chain_Pure then PQ_Auth_Pure else PQ_Auth_Hybrid);
                  end;
               else
                  S.HC.Peer_PQ_Auth := PQ_Auth_None;
               end if;
               S.Auth.Client_Cert_Chain_Valid := True;
            end if;
            S.Auth.Client_Cert_Verify_OK := True;
            S.Auth.Client_Sig_Scheme := Client_CV_Scheme;
         end;
      end if;

      declare
         Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
           (Role                => Role_Server,
            Version             => TLS_1_3,
            PSK_Resumed         => S.HC.Using_PSK,
            Cert_Requested      => S.HC.Cfg.Request_Client_Cert,
            Client_Cert_Present => S.Auth.Client_Cert_Presented,
            others              => <>);
         Old_Lvl : constant Encryption_Level := S.Enc_Level;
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
            Send_Encrypted_Alert (S, Unexpected_Message, Result);
            return;
         end if;
         SPARKTLS.State_Machine.Lemma_Level_Matches_RFC8446
           (S.State, SPARKTLS.State_Machine.Ev_Certificate_Verify, Old_Lvl, Ctx);
      end;
      Set_State (S, Wait_Client_Finished);
   end Handle_Client_CertVerify_13;

   ----------------------------------------------------------------------------
   --  Process_Client_Auth (mTLS)
   --
   --  Handles encrypted records containing the client's Certificate
   --  and CertificateVerify messages.
   ----------------------------------------------------------------------------
   procedure Process_Client_Auth
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Cfg    : in Ready_Config;
      Result : out Action)
   is
      Rec : Records.Parse_Result;

      --  RFC 8446 5.1: one record may carry several handshake messages and
      --  one message may span records. The client's authentication flight
      --  (Certificate, CertificateVerify, Finished) is therefore read as a
      --  message STREAM: complete messages in a record are dispatched in
      --  turn, an unfinished tail is parked in D.Reasm and completed by the
      --  next record (in this procedure, or -- once the state has moved to
      --  Wait_Client_Finished -- by Handle_PCF_App_Data, which drains the
      --  same buffer). BoGo PackHandshake / SplitHandshakeRecords.

      --  One complete handshake message, dispatched on the current state.
      procedure Dispatch_Client_Auth_Message (Msg : in Byte_Seq; Result : out Action)
      with
        Pre =>
          Msg'First = 0
          and then Msg'Length >= 4
          and then Msg'Last < Transcript_Capacity
          and then S.Role = Role_Server
          and then S.State in Wait_Client_Certificate | Wait_Client_Cert_Verify | Wait_Client_Finished
          and then Used (D.Reasm) = 0,
        Post =>
          Used (D.Reasm) = 0
          and then Session_Security_Invariant (S)
          and then (if S.State = Error_State then Result /= Plaintext_Ready)
      is
         Msg_Type : Maybe_HS_Msg;
         Msg_Len  : N32;
         Parse_OK : Boolean;
      begin
         Result := OK;
         Handshake.Parse_Handshake_Header (Msg, Msg_Type, Msg_Len, Parse_OK);
         if not Parse_OK then
            --  Unknown handshake type is a state-machine error
            --  (unexpected_message); malformed shape for a known type is
            --  decode_error.
            declare
               Is_Known : constant Boolean :=
                 Msg (0) in
                   16#01# | 16#02# | 16#04# | 16#08# | 16#0B# | 16#0C# | 16#0D# | 16#0E# | 16#0F#
                   | 16#10# | 16#14#;
            begin
               Send_Encrypted_Alert
                 (S, (if Is_Known then Decode_Error else Unexpected_Message), Result);
            end;
            return;
         end if;

         case S.State is
            when Wait_Client_Certificate =>
               if Msg_Type /= HT_Certificate then
                  Send_Encrypted_Alert (S, Unexpected_Message, Result);
                  return;
               end if;
               Handle_Client_Cert_13 (S, D, Cfg, Msg, Result);

            when Wait_Client_Cert_Verify =>
               if Msg_Type /= HT_Certificate_Verify then
                  Send_Encrypted_Alert (S, Unexpected_Message, Result);
                  return;
               end if;
               --  RFC 8446 4.4.3: CertificateVerify is only legal after a
               --  nonempty client Certificate. Fail closed; the guard also
               --  unlocks Pool_Entry's predicate.
               if not D.Peer_Leaf.Present then
                  Send_Encrypted_Alert (S, Unexpected_Message, Result);
                  return;
               end if;
               pragma Assert (X509.Spans_Valid (D.Peer_Leaf.Cert, D.Peer_Leaf.DER_Len - 1));
               Handle_Client_CertVerify_13 (S, D, Cfg, Msg, Msg_Len, Result);

            when Wait_Client_Finished =>
               --  Finished packed into the same record as the
               --  authentication messages.
               if Msg_Type /= HT_Finished then
                  Fail_With_App_Alert (S, AD_Unexpected_Message, Unexpected_Message, Result);
                  return;
               end if;
               Verify_Client_Finished (S, D, Msg, Msg'Length, Msg_Len, Result);

            when others =>
               Enter_Error_State (S, Internal_Error);
               Result := Error_Alert;
         end case;
      end Dispatch_Client_Auth_Message;

      --  Feed a record's plaintext into a message parked in D.Reasm; when
      --  that completes it, dispatch it. Pos = bytes of Plaintext consumed.
      procedure Continue_Client_Auth_Reasm
        (Plaintext : in Byte_Seq; Plain_Len : in N32; Pos : out N32; Result : out Action)
      with
        Pre =>
          Plaintext'First = 0
          and then Plain_Len >= 1
          and then Plaintext'Last >= Plain_Len - 1
          and then Plain_Len <= Records.Max_Fragment + Max_Record_Overhead
          and then Used (D.Reasm) > 0
          and then S.Role = Role_Server
          and then S.State in Wait_Client_Certificate | Wait_Client_Cert_Verify | Wait_Client_Finished,
        Post =>
          Pos <= Plain_Len
          and then Session_Security_Invariant (S)
          and then (if S.State = Error_State then Result /= Plaintext_Ready)
          and then (if Result = OK and then Pos < Plain_Len then Used (D.Reasm) = 0)
      is
      begin
         Result := OK;
         Pos := 0;
         --  Two rounds: the first may only complete the 4-byte header, after
         --  which the body size (and so Wanted) is known.
         for Round in 1 .. 2 loop
            pragma Loop_Invariant (Pos <= Plain_Len);
            exit when Message_Too_Large (D.Reasm) or else Has_Message (D.Reasm);
            declare
               Take : constant HS_Msg_Len :=
                 N32'Min (N32'Min (Wanted (D.Reasm), Plain_Len - Pos), Free_Space (D.Reasm));
            begin
               if Take > 0 then
                  Append (D.Reasm, Plaintext (Pos .. Pos + Take - 1));
                  Pos := Pos + Take;
               end if;
            end;
         end loop;

         if Message_Too_Large (D.Reasm) then
            Reset (D.Reasm);
            Send_Encrypted_Alert (S, Decode_Error, Result);
            Pos := Plain_Len;
            return;
         end if;

         if Has_Message (D.Reasm) then
            if Message_Length (D.Reasm) > Transcript_Capacity then
               Reset (D.Reasm);
               Send_Encrypted_Alert (S, Decode_Error, Result);
               Pos := Plain_Len;
               return;
            end if;
            declare
               Full : constant Byte_Seq := Byte_Seq (Message (D.Reasm));
            begin
               Reset (D.Reasm);
               Dispatch_Client_Auth_Message (Full, Result);
            end;
         else
            --  Still incomplete: the whole record went into the buffer.
            Pos := Plain_Len;
         end if;
      end Continue_Client_Auth_Reasm;

      --  The next message starting at Pos: dispatch it if it is complete
      --  in this record, otherwise park the tail in D.Reasm.
      procedure Process_One_Client_Auth_Message
        (Plaintext : in Byte_Seq; Plain_Len : in N32; Pos : in out N32; Result : out Action)
      with
        Pre =>
          Plaintext'First = 0
          and then Pos < Plain_Len
          and then Plaintext'Last >= Plain_Len - 1
          and then Plain_Len <= Records.Max_Fragment + Max_Record_Overhead
          and then S.Role = Role_Server
          and then S.State in Wait_Client_Certificate | Wait_Client_Cert_Verify | Wait_Client_Finished
          and then Used (D.Reasm) = 0,
        Post =>
          Pos > Pos'Old
          and then Pos <= Plain_Len
          and then Session_Security_Invariant (S)
          and then (if S.State = Error_State then Result /= Plaintext_Ready)
          and then (if Result = OK and then Pos < Plain_Len then Used (D.Reasm) = 0)
      is
      begin
         Result := OK;
         if Plain_Len - Pos < 4 then
            Reset (D.Reasm);
            Append (D.Reasm, Plaintext (Pos .. Plain_Len - 1));
            Pos := Plain_Len;
            return;
         end if;
         declare
            HS_Len    : constant N32 :=
              N32 (Plaintext (Pos + 1)) * 65536 + N32 (Plaintext (Pos + 2)) * 256
              + N32 (Plaintext (Pos + 3));
            Msg_Total : constant N32 := 4 + HS_Len;
         begin
            if Msg_Total > Transcript_Capacity then
               Send_Encrypted_Alert (S, Decode_Error, Result);
               Pos := Plain_Len;
               return;
            end if;
            if Pos + Msg_Total > Plain_Len then
               Reset (D.Reasm);
               Append (D.Reasm, Plaintext (Pos .. Plain_Len - 1));
               Pos := Plain_Len;
               return;
            end if;
            declare
               Msg : constant Byte_Seq (0 .. Msg_Total - 1) :=
                 Plaintext (Pos .. Pos + Msg_Total - 1);
            begin
               Dispatch_Client_Auth_Message (Msg, Result);
            end;
            Pos := Pos + Msg_Total;
         end;
      end Process_One_Client_Auth_Message;
   begin
      if Input_Available (S) = 0 then
         Result := Need_Input;
         return;
      end if;

      Records.Parse_Record_Header
        (Data   => Byte_Seq (S.Input.Storage (Ix (S.Input.Read_Pos) .. Ix (S.Input.Write_Pos - 1))),
         Avail  => Available (S.Input),
         Result => Rec);

      if Rec.Overflow then
         Send_Encrypted_Alert (S, Records.Overflow_Error (Rec, Read_Encrypted => True), Result);
         return;
      end if;
      --  A record-layer version outside 0x0301..0x0304 (RFC 8446 5.1 policy,
      --  BoGo CheckRecordVersion-TLS13). Parse_Record_Header reports it with
      --  Record_Len = 0, and until 2026-09 the generic not-OK branch below
      --  read that as "need more input": the record was never consumed and
      --  the connection stalled with no alert (tlsfuzzer multiple-ccs sends
      --  its post-ClientHello ChangeCipherSpec with record version 0x0300).
      if Rec.Bad_Version then
         Send_Encrypted_Alert (S, Protocol_Version, Result);
         return;
      end if;

      if not Rec.OK then
         if Rec.Record_Len > 0 then
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_Encrypted_Alert (S, Unexpected_Message, Result);
         else
            Result := Need_Input;
         end if;
         return;
      end if;

      case Rec.Content is
         when Records.Content_Change_Cipher_Spec =>
            declare
               CCS_Pos : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
               CCS_OK  : constant Boolean :=
                 Rec.Fragment_Len = 1
                 and then S.Input.Storage (Ix (CCS_Pos)) = 16#01#
                 and then not S.HC.CCS_Received
                 and then Used (D.Reasm) = 0;
            begin
               S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
               if CCS_OK then
                  S.HC.CCS_Received := True;
                  Result := OK;
               else
                  Reset (D.Reasm);
                  declare
                     Ignored_A : N32;
                  begin
                     Abort_Flight (S);
                     Records.Build_Alert_Record (2, AD_Unexpected_Message, S.Server_App, S.Output, Ignored_A);
                  end;
                  Enter_Error_State (S, Unexpected_Message);
                  if Output_Pending (S) > 0 then
                     Result := Has_Output;
                  else
                     Result := Error_Alert;
                  end if;
               end if;
            end;

         when Records.Content_Application_Data =>
            pragma Assert (Rec.Fragment_Len >= 1);
            pragma Assert (Rec.Fragment_Len <= Records.Max_Fragment + Max_Record_Overhead);
            pragma Assert (Rec.Fragment_Pos = Records.Record_Header_Size);
            pragma Assert (Rec.Record_Len >= Rec.Fragment_Pos);
            pragma Assert (Rec.Fragment_Len = Rec.Record_Len - Rec.Fragment_Pos);
            pragma Assert (Rec.Record_Len <= Available (S.Input));

            declare
               Frag_Len   : constant N32 := Rec.Fragment_Len;
               Frag_Start : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
               Encrypted  : Byte_Seq (0 .. Frag_Len - 1) :=
                 Byte_Seq (S.Input.Storage (Ix (Frag_Start) .. Ix (Frag_Start + Frag_Len - 1)));
               Hdr        : constant Byte_Seq (0 .. 4) :=
                 Byte_Seq (S.Input.Storage (Ix (S.Input.Read_Pos) .. Ix (S.Input.Read_Pos + 4)));
               Plaintext  : Byte_Seq (0 .. Frag_Len - 1);
               Plain_Len  : N32;
               Inner_Type : Byte;
               Dec_Valid  : Boolean;
            begin
               if Frag_Len < Records.Tag_Size + 1 then
                  S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
                  declare
                     Ignored_A : N32;
                  begin
                     Abort_Flight (S);
                     Records.Build_Alert_Record (2, AD_Unexpected_Message, S.Server_App, S.Output, Ignored_A);
                  end;
                  Enter_Error_State (S, Decode_Error);
                  if Output_Pending (S) > 0 then
                     Result := Has_Output;
                  else
                     Result := Error_Alert;
                  end if;
                  return;
               end if;
               if Frag_Len - Records.Tag_Size > Max_Record_Plaintext + 1 then
                  S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
                  Send_Encrypted_Alert (S, Record_Overflow, Result);
                  return;
               end if;

               Records.Decrypt_Record
                 (Encrypted  => Encrypted,
                  Record_Hdr => Hdr,
                  Keys       => S.HC.Client_HS,
                  Plaintext  => Plaintext,
                  Plain_Len  => Plain_Len,
                  Inner_Type => Inner_Type,
                  Valid      => Dec_Valid);

               S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;

               if not Dec_Valid then
                  --  RFC 8446 5.2: AEAD decryption failure MUST emit fatal
                  --  bad_record_mac.
                  Send_Encrypted_Alert (S, Bad_Record_MAC, Result);
                  return;
               end if;

               if Inner_Type /= 16#16# then
                  declare
                     Ignored_A : N32;
                  begin
                     Abort_Flight (S);
                     Records.Build_Alert_Record (2, AD_Unexpected_Message, S.Server_App, S.Output, Ignored_A);
                  end;
                  Enter_Error_State (S, Unexpected_Message);
                  if Output_Pending (S) > 0 then
                     Result := Has_Output;
                  else
                     Result := Error_Alert;
                  end if;
                  return;
               end if;

               if Plain_Len = 0 then
                  Send_Encrypted_Alert (S, Decode_Error, Result);
                  return;
               end if;

               pragma
                 Assert_And_Cut
                   (S.Role = Role_Server
                    and then S.State in Wait_Client_Certificate | Wait_Client_Cert_Verify
                    and then Session_Security_Invariant (S)
                    and then Plaintext'First = 0
                    and then Plain_Len >= 1
                    and then Plaintext'Last >= Plain_Len - 1
                    and then Plain_Len <= Records.Max_Fragment + Max_Record_Overhead);

               declare
                  Plain_Len_Const : constant N32 := Plain_Len;
                  Pos             : N32 := 0;
               begin
                  Result := OK;
                  if Used (D.Reasm) > 0 then
                     Continue_Client_Auth_Reasm (Plaintext, Plain_Len_Const, Pos, Result);
                     --  RFC 8446 4.4.4 / 5.1: if a fragmented Client Finished
                     --  completed inside Continue_Client_Auth_Reasm and moved
                     --  us to Connected, trailing bytes in this record are
                     --  excess handshake data (unexpected_message).
                     if S.State = Connected and then Pos < Plain_Len_Const then
                        Fail_With_App_Alert (S, AD_Unexpected_Message, Unexpected_Message, Result);
                        return;
                     end if;
                     if Result /= OK or else S.State = Error_State then
                        return;
                     end if;
                  end if;

                  while Pos < Plain_Len_Const loop
                     pragma Loop_Invariant (Pos <= Plain_Len_Const);
                     pragma Loop_Invariant (Result = OK);
                     pragma Loop_Invariant (S.Role = Role_Server);
                     pragma Loop_Invariant (Used (D.Reasm) = 0);
                     pragma Loop_Invariant (Session_Security_Invariant (S));
                     pragma Loop_Variant (Increases => Pos);
                     if S.State not in
                          Wait_Client_Certificate | Wait_Client_Cert_Verify | Wait_Client_Finished
                     then
                        --  Excess handshake data after the flight is complete.
                        Fail_With_App_Alert (S, AD_Unexpected_Message, Unexpected_Message, Result);
                        return;
                     end if;
                     Process_One_Client_Auth_Message (Plaintext, Plain_Len_Const, Pos, Result);
                     exit when Result /= OK or else S.State = Error_State;
                  end loop;

                  --  RFC 8446 4.4.4: Finished ends the client's flight; bytes
                  --  after it in the same record are excess handshake data
                  --  (BoGo TrailingDataWithFinished: unexpected_message).
                  if S.State = Connected and then Pos < Plain_Len_Const then
                     Fail_With_App_Alert (S, AD_Unexpected_Message, Unexpected_Message, Result);
                  end if;
                  pragma
                    Assert_And_Cut
                      (Session_Security_Invariant (S)
                       and then (if S.State = Error_State then Result /= Plaintext_Ready));
               end;
            end;

         when Records.Content_Alert =>
            --  Plaintext alert during encrypted client auth (e.g., client
            --  aborted before deriving handshake keys): close without reply.
            declare
               Alert_Pos : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
               Err_Code  : constant Error_Code :=
                 (if Rec.Fragment_Len = 2
                  then Error_From_Alert (S.Input.Storage (Ix (Alert_Pos + 1)))
                  else Unexpected_Message);
            begin
               S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
               Reset (D.Reasm);
               Enter_Error_State (S, Err_Code);
               Result := Error_Alert;
            end;

         when others =>
            --  RFC 8446 5.1: plaintext handshake or unknown record types
            --  during encrypted client authentication are forbidden.
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Reset (D.Reasm);
            Fail_With_App_Alert (S, AD_Unexpected_Message, Unexpected_Message, Result);
      end case;
   end Process_Client_Auth;

   --  Fatal failure under the application/handshake write keys: emit an
   --  encrypted alert with the EXACT wire description Desc (the BoGo-checked
   --  codes here deliberately differ from the Alert_Desc (Err) mapping --
   --  e.g. decrypt_error (51) with Last_Error = Handshake_Failure), set the
   --  error state, and let the caller drain the alert first.
   procedure Fail_With_App_Alert
     (S : in out Session; Desc : in Byte; Err : in Error_Code; Result : out Action)
   --  RFC 8446 6.1: fatal (level 2) alerts exclude close_notify (0) and
   --  user_canceled (90) -- the emission predicate's Level-2 arm (Pre on
   --  the forward declaration above).
   is
      Ignored_A : N32;
   begin
      Abort_Flight (S);
      Records.Build_Alert_Record (2, Desc, S.Server_App, S.Output, Ignored_A);
      Enter_Error_State (S, Err);
      if Output_Pending (S) > 0 then
         Result := Has_Output;
      else
         Result := Error_Alert;
      end if;
   end Fail_With_App_Alert;

   --  RFC 8446 4.4.4 client Finished check: constant-time compare of the
   --  received verify_data against HMAC (finished_key, transcript hash),
   --  widths following the suite hash.
   function Client_Finished_Verified
     (HC : in Handshake_Context; Suite : in Supported_Suite; Data : in Byte_Seq) return Boolean
   with
     Pre =>
       Data'First = 0
       and then (if Suite = Suite_AES_256_GCM_SHA384
                 then Data'Last >= 51
                 else Data'Last >= 35)
   is
      Verified : Boolean := False;
   begin
      case Suite is
         when Suite_AES_256_GCM_SHA384 =>
            declare
               use HKDF384;
               Pre_Hash : constant Key_Schedule.Digest_384 := Transcript_Hash_384 (HC);
               Fin_Key  : OKM384_Seq (0 .. 47);
               Expected : Bytes_48;
            begin
               Key_Schedule.Derive_Finished_Key_384 (Fin_Key, HC.Client_HS_Secret);
               HMAC384.HMAC_SHA_384 (Output => Expected, M => Pre_Hash, K => Byte_Seq (Fin_Key));

               if Equal (Expected, Bytes_48 (Data (4 .. 51))) then
                  Verified := True;
               end if;
            end;

         when others =>
            declare
               Pre_Hash : constant Digest := Transcript_Hash_256 (HC);
               Fin_Key  : OKM_Seq (0 .. 31);
               Expected : Digest;
            begin
               Key_Schedule.Derive_Finished_Key (Fin_Key, HC.Client_HS_Secret (0 .. 31));
               HMAC_SHA_256 (Output => Expected, M => Pre_Hash, K => Byte_Seq (Fin_Key));

               if Equal (Expected, Bytes_32 (Data (4 .. 35))) then
                  Verified := True;
               end if;
            end;
      end case;
      return Verified;
   end Client_Finished_Verified;

   --  Resumption secrets (RFC 8446 7.1): derive res_master over the full
   --  transcript (through client Finished), the PSK from it, store in the
   --  session cache when callbacks are configured, and record res_master
   --  in the Session for later key material.
   --  Derive res_master + the resumption PSK over the full transcript,
   --  record res_master in the Session, then SEAL the PSK into a stateless
   --  RFC 5077 ticket under the active TEK (Ticket / Ticket_Len out). No
   --  active key => Ticket_Len = 0 and no ticket is issued. The
   --  client-auth status is sealed into the ticket, not a shared cache.
   procedure Store_Resumption_Secrets
     (S           : in out Session;
      Nonce       : in Byte_Seq;
      Age_Add     : in Unsigned_32;
      Client_Auth : in Boolean;
      Ticket      : out Byte_Seq;
      Ticket_Len  : out N32)
   with
     Pre => Nonce'First = 0 and then Nonce'Last in 1 .. 254
            and then Ticket'First = 0
            and then Ticket'Last >= SPARKTLS.Tickets.Max_Ticket_Wire_Len - 1,
     Post =>
       Ticket_Len in 0 .. SPARKTLS.Tickets.Max_Ticket_Wire_Len
       and then (if S.HC.Cfg.Get_Time = null or else S.HC.Cfg.Get_Active_TEK = null
                 then Ticket_Len = 0)
   is
      PSK_Sealed : Bytes_48 := (others => 0);
      Sec_Len    : N32 := 32;
   begin
      Ticket := (others => 0);
      Ticket_Len := 0;
   case S.Negotiated_Suite is
      when Suite_AES_256_GCM_SHA384 =>
         declare
            use HKDF384;
            Full_Hash  : constant Key_Schedule.Digest_384 := Transcript_Hash_384 (S.HC);
            Res_Master : OKM384_Seq (0 .. 47);
            PSK_Out    : OKM384_Seq (0 .. 47);
         begin
            Key_Schedule.Derive_Resumption_Master_Secret_384
              (Res_Master, S.HC.Master_Secret (0 .. 47), Full_Hash);
            Key_Schedule.Derive_PSK_384 (PSK_Out, Byte_Seq (Res_Master), Nonce);
            pragma Warnings (Off, "value conversion implemented by copy");
            PSK_Sealed := Bytes_48 (PSK_Out);
            S.Res_Master := Bytes_48 (Res_Master);
            pragma Warnings (On, "value conversion implemented by copy");
            pragma Warnings (GNATProve, Off, "statement has no effect");
            Sanitize (Byte_Seq (Res_Master));
            Sanitize (Byte_Seq (PSK_Out));
            pragma Warnings (GNATProve, On, "statement has no effect");
            Sec_Len := 48;
            S.Res_Master_Len := 48;
         end;

      when others =>
         declare
            Full_Hash  : constant Digest := Transcript_Hash_256 (S.HC);
            Res_Master : OKM_Seq (0 .. 31);
            PSK_Out    : OKM_Seq (0 .. 31);
         begin
            Key_Schedule.Derive_Resumption_Master_Secret
              (Res_Master, Digest (S.HC.Master_Secret (0 .. 31)), Full_Hash);
            Key_Schedule.Derive_PSK (PSK_Out, Byte_Seq (Res_Master), Nonce);
            PSK_Sealed := (others => 0);
            S.Res_Master := (others => 0);
            for I in N32 range 0 .. 31 loop
               PSK_Sealed (I) := PSK_Out (I);
               S.Res_Master (I) := Res_Master (I);
            end loop;
            pragma Warnings (GNATProve, Off, "statement has no effect");
            Sanitize (Byte_Seq (Res_Master));
            Sanitize (Byte_Seq (PSK_Out));
            pragma Warnings (GNATProve, On, "statement has no effect");
            Sec_Len := 32;
            S.Res_Master_Len := 32;
         end;
   end case;

      --  Seal the PSK into a stateless ticket under the active TEK. Fail
      --  closed without a clock (RFC 8446 4.6.1: an untimestamped ticket
      --  cannot enforce its 7-day / 3600 s maximum lifetime).
      if S.HC.Cfg.Get_Active_TEK /= null and then S.HC.Cfg.Get_Time /= null then
         declare
            Key_ID     : Byte_Seq (0 .. 3) := (others => 0);
            TEK        : Byte_Seq (0 .. 31) := (others => 0);
            Have_TEK   : Boolean := False;
            AEAD_Nonce : Byte_Seq (0 .. 11) := (others => 0);
            Plain      : SPARKTLS.Tickets.Ticket_Plain;
            Rand_OK    : Boolean := False;
            Now_Sec    : constant Unsigned_64 :=
              SPARKTLS.Tickets.To_Unix_Seconds (S.HC.Cfg.Get_Time.all);
         begin
            if Now_Sec > 0 then
               S.HC.Cfg.Get_Active_TEK.all (Key_ID, TEK, Have_TEK);
               if Have_TEK then
                  --  No nonce, no ticket: a dead generator skips the NST rather
                  --  than sealing under a zero nonce (Ticket_Len stays 0).
                  Draw (AEAD_Nonce, Rand_OK);
               end if;
               if Have_TEK and then Rand_OK then
                  Plain.Secret      := PSK_Sealed;
                  Plain.Secret_Len  := Sec_Len;
                  Plain.Suite       := Wire_Of (S.Negotiated_Suite);
                  Plain.Created_At  := Now_Sec;
                  Plain.Kind            := SPARKTLS.Tickets.Kind_TLS13;
                  Plain.Client_Auth     := Client_Auth;
                  Plain.Peer_Sig_Scheme := S.HC.Negotiated_Sig_Algo;
                  Plain.PQ_Auth         := S.HC.Local_PQ_Auth;
                  Plain.Client_PQ_Auth  := (if Client_Auth then S.HC.Peer_PQ_Auth else PQ_Auth_None);
                  --  Also sealed: the NST's ticket_age_add (RFC 8446 4.2.11
                  --  age recovery on resume), the SNI this ticket is issued
                  --  under (RFC 6066 3 / RFC 8446 4.6.1), and whether the
                  --  ticket_flags resumption_across_names bit we emit lets it
                  --  resume under another name.
                  Plain.Age_Add      := Age_Add;
                  Plain.Across_Names := S.HC.Cfg.TLS13_Resumption_Across_Names;
                  SPARKTLS.Tickets.Hash_Server_Name (S.HC.Peer_SNI, Plain.SNI_Hash);
                  SPARKTLS.Tickets.Encrypt_Ticket
                    (Plain      => Plain,
                     Key_ID     => SPARKTLS.Tickets.Bytes_4 (Key_ID),
                     TEK        => SPARKTLS.Tickets.Bytes_32 (TEK),
                     Nonce      => SPARKTLS.Tickets.Bytes_12 (AEAD_Nonce),
                     Ticket     => Ticket,
                     Ticket_Len => Ticket_Len);
               end if;
            end if;
            --  Sealed: the stack copies of the key and the secret go.
            pragma Warnings (GNATProve, Off, "statement has no effect");
            Sanitize (TEK);
            Sanitize (Plain.Secret);
            pragma Warnings (GNATProve, On, "statement has no effect");
         end;
      end if;
      pragma Warnings (GNATProve, Off, "statement has no effect");
      Sanitize (PSK_Sealed);
      pragma Warnings (GNATProve, On, "statement has no effect");
   end Store_Resumption_Secrets;

   --  NewSessionTicket (RFC 8446 4.6.1): issued only when the client
   --  signalled psk_dhe_ke (RFC 8446 4.2.9) and cache callbacks exist.
   --  Best-effort: if S.Output cannot hold it, the record is skipped and
   --  the AEAD counter stays in sync by construction.
   procedure Send_New_Session_Ticket_13
     (S          : in out Session;
      Nonce      : in Byte_Seq;
      Age_Add    : in Unsigned_32;
      Ticket     : in Byte_Seq;
      Ticket_Len : in N32)
   with Pre => Nonce'First = 0 and then Nonce'Last >= 1
               and then Ticket'First = 0
               and then Ticket_Len in 1 .. SPARKTLS.Tickets.Max_Ticket_Wire_Len
               and then Ticket'Last >= Ticket_Len - 1
   is
      Enc_Out : N32;
   begin
      --  Build and send NewSessionTicket only if the
      --  client signalled psk_dhe_ke in psk_key_
      --  exchange_modes (RFC 8446 4.6.1 + 4.2.9).
      --  BoGo TLS13-ExpectNoSessionTicketOnBadKE
      --  Mode-Server checks that we DON'T issue NST
      --  when the client only offered psk_ke. (The caller only reaches
      --  here with a sealed ticket in hand, so the TEK gate is upstream.)
      if S.HC.PSK.Has_DHE_KE then
         declare
            --  NST format: type(1) + len(3) + lifetime(4) +
            --  age_add(4) + nonce_len(1) + nonce(2) +
            --  ticket_len(2) + ticket(Ticket_Len) + ext_len(2) +
            --  GREASE extension(4) + optional ticket_flags(7).
            --  The ticket is now a stateless sealed ticket (variable
            --  length) rather than a 16-byte lookup id.
            --  We never emit the early_data extension
            --  0-RTT is intentionally out of scope (see
            --  Cfg.Resume_Ticket comment in sparktls.ads).
            Include_Flags : constant Boolean := S.HC.Cfg.TLS13_Resumption_Across_Names;
            NST_Ext_Len   : constant N32 := (if Include_Flags then 11 else 4);
            NST_Body_Len  : constant N32 := 15 + Ticket_Len + NST_Ext_Len;
            NST_Total     : constant N32 := NST_Body_Len + 4;
            NST           : Byte_Seq (0 .. 285) := (others => 0);

            package RBT     renames RFLX.RFLX_Builtin_Types;
            package NST_M   renames RFLX.TLS_Handshake.New_Session_Ticket;
            package NST_Seq renames RFLX.TLS_Handshake.NST_Extensions;
            package NST_El  renames RFLX.TLS_Handshake.NST_Extension;
            use SPARKTLS.RFLX_Bridge;
            --  Inline scratch (no heap): NST_Body_Len <= 282 by construction
            --  (15 + Ticket_Len<=256 + 11).
            Scratch : aliased RBT.Bytes (1 .. 282) := (others => 0);
            Holder  : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
            Buf : RBT.Bytes_Ptr;
            Ctx : NST_M.Context;
         begin
            --  RFC 8446 4.6.1 body via RecordFlux: fixed fields, then the
            --  extensions (GREASE + optional ticket_flags).
            SPARKTLS.RFLX_Borrow.Borrow (Scratch, Scratch'First, Scratch'Last, Holder, Buf);
            NST_M.Initialize (Ctx, Buf);
            NST_M.Set_Ticket_Lifetime
              (Ctx, RFLX.TLS_Handshake.Ticket_Lifetime (TLS13_Ticket_Lifetime_Secs));
            NST_M.Set_Ticket_Age_Add
              (Ctx, RFLX.TLS_Handshake.Ticket_Age_Add (Age_Add));
            NST_M.Set_Ticket_Nonce_Length (Ctx, 2);
            NST_M.Set_Ticket_Nonce (Ctx, To_RFLX (Nonce (0 .. 1)));
            NST_M.Set_Ticket_Length
              (Ctx, RFLX.TLS_Handshake.Ticket_Length (Ticket_Len));
            NST_M.Set_Ticket (Ctx, To_RFLX (Ticket (0 .. Ticket_Len - 1)));
            NST_M.Set_Extensions_Length
              (Ctx,
               RFLX.TLS_Handshake.New_Session_Ticket_Extensions_Length (NST_Ext_Len));

            declare
               Exts : NST_Seq.Context;
            begin
               NST_M.Switch_To_Extensions (Ctx, Exts);

               --  GREASE (RFC 8701), empty body.
               declare
                  E : NST_El.Context;
               begin
                  NST_Seq.Switch (Exts, E);
                  NST_El.Set_Tag (E, RFLX.Tls_Extensiontype_Values.Grease_0A0A);
                  NST_El.Set_Data_Length (E, 0);
                  NST_El.Set_Data_Empty (E);
                  NST_Seq.Update (Exts, E);
               end;

               --  ticket_flags (draft-ietf-tls-tlsflags): flags<1..255> body
               --  02 00 01 sets bit 8 (resumption_across_names).
               if Include_Flags then
                  declare
                     E          : NST_El.Context;
                     Flags_Body : constant Byte_Seq (0 .. 2) := (2, 0, 1);
                  begin
                     NST_Seq.Switch (Exts, E);
                     NST_El.Set_Tag (E, RFLX.Tls_Extensiontype_Values.Ticket_Flags);
                     NST_El.Set_Data_Length (E, 3);
                     NST_El.Set_Data (E, To_RFLX (Flags_Body));
                     NST_Seq.Update (Exts, E);
                  end;
               end if;

               NST_M.Update_Extensions (Ctx, Exts);
            end;

            NST_M.Take_Buffer (Ctx, Buf);

            --  Handshake header (type 0x04 + 3-byte length) by hand, as the
            --  other RecordFlux builders do (task 147: outer header).
            NST (0) := 16#04#;
            NST (1) := Byte (Shift_Right (Unsigned_32 (NST_Body_Len), 16) and 16#FF#);
            NST (2) := Byte (Shift_Right (Unsigned_32 (NST_Body_Len), 8) and 16#FF#);
            NST (3) := Byte (Unsigned_32 (NST_Body_Len) and 16#FF#);
            NST (4 .. 4 + NST_Body_Len - 1) :=
              To_NaCl (Buf.all (1 .. RBT.Index (NST_Body_Len)));
            SPARKTLS.RFLX_Borrow.Discard (Buf);

            --  NewSessionTicket is a post-handshake
            --  optimisation (RFC 8446 4.6.1); it is
            --  not required for handshake completion.
            --  If S.Output is too full to hold it,
            --  skip silently and roll back the AEAD
            --  counter so the next encrypted record
            --  on these keys keeps its nonce in sync
            --  with what the peer last received.
            --  No save/restore: Build's Post already
            --  guarantees the counter is unchanged when
            --  Bytes_Out = 0 (space checked before seal).
            Records.Build_Encrypted_Record
              (Plaintext  => NST (0 .. NST_Total - 1),
               Inner_Type => 16#16#,  --  handshake
               Keys       => S.Server_App,
               Output     => S.Output,
               Bytes_Out  => Enc_Out);
         end;
      end if;
   end Send_New_Session_Ticket_13;

   procedure Verify_Client_Finished
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext : in Byte_Seq;
      Plain_Len : in N32;
      Msg_Len   : in N32;
      Result    : out Action) is
   begin
      Result := OK;
      --  Verify client Finished
      declare
         Plain_Len_Const : constant N32 := Plain_Len;
         Data            : constant Byte_Seq := Plaintext (0 .. Plain_Len_Const - 1);
         Expected_Len    : constant N32 :=
           (if S.Negotiated_Suite = Suite_AES_256_GCM_SHA384 then 48 else 32);
      begin
         --  Length must match exactly. RFC 8446 4.4.4
         --  Finished is the last handshake message in
         --  the client's first flight; any plaintext
         --  bytes after it in the same record is
         --  excess handshake data  fatal
         --  unexpected_message (BoGo
         --  TrailingDataWithFinished, expected error
         --  ":EXCESS_HANDSHAKE_DATA:" / "remote error:
         --  unexpected message"). Wrong inner Msg_Len
         --  (length declared in handshake header is too
         --  big due to trailing bytes in the message)
         --  is a Finished-verify failure â decrypt_error
         --  (BoGo TrailingMessageData-TLS13-ClientFinished
         --  expects ":DIGEST_CHECK_FAILED:" â alert 51).
         if Msg_Len /= Expected_Len then
            Fail_With_App_Alert (S, AD_Decrypt_Error, Certificate_Verify_Failed, Result);
            return;
         end if;
         if N32 (Data'Length) /= 4 + Expected_Len then
            Fail_With_App_Alert (S, AD_Unexpected_Message, Unexpected_Message, Result);
            return;
         end if;

         --  Length is correct: verify HMAC
         declare
            Verified : constant Boolean :=
              Client_Finished_Verified (S.HC, S.Negotiated_Suite, Data);
         begin
            if not Verified then
               Fail_With_App_Alert (S, AD_Decrypt_Error, Handshake_Failure, Result);
               return;
            end if;
         end;

         --  Client Finished verified.
         --  Append client Finished to transcript for res_master derivation
         Append_Transcript (S.HC, Data);

         --  Derive resumption master secret and send NewSessionTicket.
         --  A session ticket is optional, skipping it on the
         --  impossible branch fails SAFE, not closed.
         declare
            Ticket_Random : Byte_Seq (0 .. 5);
            Nonce         : Byte_Seq (0 .. 1);
            Age_Add       : Unsigned_32;
            Sealed        :
              Byte_Seq (0 .. SPARKTLS.Tickets.Max_Ticket_Wire_Len - 1) :=
                (others => 0);
            Sealed_Len    : N32 := 0;
            Rand_OK       : Boolean;
         begin
            --  A dead generator means no ticket (the handshake itself is
            --  complete).
            Draw (Ticket_Random, Rand_OK);
            if Rand_OK then
            Nonce := Ticket_Random (0 .. 1);
            Age_Add :=
              Unsigned_32 (Ticket_Random (2)) * 2 ** 24
                + Unsigned_32 (Ticket_Random (3)) * 2 ** 16
              + Unsigned_32 (Ticket_Random (4)) * 2 ** 8
              + Unsigned_32 (Ticket_Random (5));

            --  Derive res_master and seal the resumption PSK into a
            --  stateless ticket (Sealed_Len = 0 => no active TEK => no NST).
            Store_Resumption_Secrets
              (S,
               Nonce,
               Age_Add,
               D.Peer_Leaf.Present or else S.Auth.Resumed_Client_Auth,
               Sealed,
               Sealed_Len);

            if Sealed_Len > 0 then
               Send_New_Session_Ticket_13 (S, Nonce, Age_Add, Sealed, Sealed_Len);
            end if;
            end if;
         end;

         S.Auth.Finished_Verified := True;
         S.Use_EMS := False;
         S.Negotiated_Group :=
           (if S.HC.KE.Negotiated then S.HC.KE.Curve else Group_None);
         S.Negotiated_Sig_Scheme := S.HC.Negotiated_Sig_Algo;
         S.Local_PQ_Auth := S.HC.Local_PQ_Auth;
         S.Peer_PQ_Auth := S.HC.Peer_PQ_Auth;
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
         --  If there's pending output (e.g., NewSessionTicket),
         --  return Has_Output first so the caller drains it
         --  BEFORE we process any queued input records.
         if Output_Pending (S) > 0 then
            Result := Has_Output;
         else
            S.Handshake_Just_Done := False;
            Result := Handshake_Done;
         end if;
      end;
   end Verify_Client_Finished;

   procedure Handle_PCF_App_Data
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Rec    : in Records.Parse_Result;
      Result : out Action)
   is
      procedure Dispatch_Finished_Message (Data : in Byte_Seq; Len : in N32; Result : out Action)
      with
        Pre =>
          S.State = Wait_Client_Finished
          and then S.Role = Role_Server
          and then Used (D.Reasm) = 0
          and then Data'First = 0
          and then Len > 0
          and then Data'Last < N32'Last
          and then Len - 1 <= Data'Last,
        Post =>
          Used (D.Reasm) = 0
          and then Session_Security_Invariant (S)
          and then (if S.State = Error_State then Result /= Plaintext_Ready)
      is
         Msg_Type : Maybe_HS_Msg;
         Msg_Len  : N32;
         Parse_OK : Boolean;
      begin
         Handshake.Parse_Handshake_Header (Data (0 .. Len - 1), Msg_Type, Msg_Len, Parse_OK);

         if not Parse_OK then
            --  Distinguish unknown-type (BoGo WrongMessageType injects
            --  type+42) from malformed shape. Unknown type â
            --  unexpected_message; otherwise decode_error.
            declare
               Raw_Type  : constant Byte := (if Len >= 1 then Data (0) else 0);
               Is_Known  : constant Boolean :=
                 Raw_Type in
                   16#01#
                   | 16#02#
                   | 16#04#
                   | 16#08#
                   | 16#0B#
                   | 16#0C#
                   | 16#0D#
                   | 16#0E#
                   | 16#0F#
                   | 16#10#
                   | 16#14#;
               Ignored_A : N32;
            begin
               Abort_Flight (S);
               Records.Build_Alert_Record
                 (2, (if Is_Known then 50 else 10), S.Server_App, S.Output, Ignored_A);
               Enter_Error_State (S, (if Is_Known then Decode_Error else Unexpected_Message));
            end;
            if Output_Pending (S) > 0 then
               Result := Has_Output;
            else
               Result := Error_Alert;
            end if;
            return;
         end if;

         if Msg_Type /= HT_Finished then
            declare
               Ignored_A : N32;
            begin
               Abort_Flight (S);
               Records.Build_Alert_Record (2, AD_Unexpected_Message, S.Server_App, S.Output, Ignored_A);
            end;
            Enter_Error_State (S, Unexpected_Message);
            if Output_Pending (S) > 0 then
               Result := Has_Output;
            else
               Result := Error_Alert;
            end if;
            return;
         end if;

         Verify_Client_Finished (S, D, Data, Len, Msg_Len, Result);
      end Dispatch_Finished_Message;
   begin
      Result := OK;
      pragma Assert (Rec.Fragment_Len >= 1);
      pragma Assert (Rec.Fragment_Len <= Records.Max_Fragment + Max_Record_Overhead);
      pragma Assert (Rec.Fragment_Pos = Records.Record_Header_Size);
      pragma Assert (Rec.Record_Len >= Rec.Fragment_Pos);
      pragma Assert (Rec.Fragment_Len = Rec.Record_Len - Rec.Fragment_Pos);
      pragma Assert (Rec.Record_Len <= Available (S.Input));
      declare
         Frag_Len   : constant N32 := Rec.Fragment_Len;
         Frag_Start : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
         Encrypted  : Byte_Seq (0 .. Frag_Len - 1) :=
           Byte_Seq (S.Input.Storage (Ix (Frag_Start) .. Ix (Frag_Start + Frag_Len - 1)));
         Hdr        : constant Byte_Seq (0 .. 4) :=
           Byte_Seq (S.Input.Storage (Ix (S.Input.Read_Pos) .. Ix (S.Input.Read_Pos + 4)));
         Plaintext  : Byte_Seq (0 .. Frag_Len - 1);
         Plain_Len  : N32;
         Inner_Type : Byte;
         Dec_Valid  : Boolean;
         HS_Copy    : Traffic_Keys := S.HC.Client_HS;
      begin
         if Frag_Len < Records.Tag_Size + 1 then
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_Encrypted_Alert (S, Unexpected_Message, Result);
            return;
         end if;

         --  RFC 8446 5.4: TLSInnerPlaintext MUST NOT exceed
         --  2^14 + 1 octets. Check before decrypting.
         if Frag_Len - Records.Tag_Size > Records.Max_Fragment + 1 then
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_Encrypted_Alert (S, Record_Overflow, Result);
            return;
         end if;

         Records.Decrypt_Record
           (Encrypted  => Encrypted,
            Record_Hdr => Hdr,
            Keys       => HS_Copy,
            Plaintext  => Plaintext,
            Plain_Len  => Plain_Len,
            Inner_Type => Inner_Type,
            Valid      => Dec_Valid);
         --  Commit the read counter only when the record was ours. A 0-RTT
         --  record we skip (below) must NOT advance client_handshake's
         --  sequence number: the client's Finished follows at seq 0 under
         --  these keys, and up to 32 skipped records used to desynchronise it
         --  into bad_record_mac.
         if Dec_Valid then
            S.HC.Client_HS := HS_Copy;
         end if;

         S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;

         if not Dec_Valid then
            --  RFC 8446 4.2.10 / 4.6.1: 0-RTT is intentionally
            --  not supported by this stack. If a client tried
            --  it anyway (Early_Data_Offered set in CH), its
            --  records are encrypted with a key we never
            --  derived and won't decrypt with Client_HS. The
            --  RFC requires the server to silently drop those
            --  records and keep waiting for the client
            --  Finished (which uses Client_HS keys we do have).
            --  Bounded to defend against a buggy/malicious
            --  peer streaming garbage indefinitely.
            if S.HC.Early_Data_Offered
              and then S.HC.Client_HS.Counter = 0
              and then Used (D.Reasm) = 0
              and then S.HC.Skipped_Early_Data_Records < 32
            then
               S.HC.Skipped_Early_Data_Records := S.HC.Skipped_Early_Data_Records + 1;
               Result := OK;
               return;
            end if;
            --  MAC failure or empty inner plaintext.
            --  Send alert with app keys (client switched to app
            --  keys after receiving our Finished).
            --  RFC 8446 5.2: bad_record_mac (20)
            declare
               Ignored_A : N32;
            begin
               Abort_Flight (S);
               Records.Build_Alert_Record (2, AD_Bad_Record_MAC, S.Server_App, S.Output, Ignored_A);
            end;
            Enter_Error_State (S, Bad_Record_MAC);
            if Output_Pending (S) > 0 then
               Result := Has_Output;
            else
               Result := Error_Alert;
            end if;
            return;
         end if;

         if Inner_Type = 16#15# and then Plain_Len >= 2 then
            --  Peer sent alert: report its description. The old
            --  Error_Code'Val mapped the byte by enum position.
            Enter_Error_State (S, Error_From_Alert (Plaintext (1)));
            Result := Error_Alert;
            return;
         elsif Inner_Type /= 16#16# then
            --  Unexpected inner type during handshake
            declare
               Ignored_A : N32;
            begin
               Abort_Flight (S);
               Records.Build_Alert_Record (2, AD_Unexpected_Message, S.Server_App, S.Output, Ignored_A);
            end;
            Enter_Error_State (S, Unexpected_Message);
            if Output_Pending (S) > 0 then
               Result := Has_Output;
            else
               Result := Error_Alert;
            end if;
            return;
         end if;

         --  Parse handshake header
         if Plain_Len = 0 then
            Send_Encrypted_Alert (S, Decode_Error, Result);
            return;
         end if;

         if Used (D.Reasm) > 0 then
            declare
               Pos : N32 := 0;
            begin
               if not Has_Message (D.Reasm) then
                  declare
                     Take : constant HS_Msg_Len :=
                       N32'Min (N32'Min (Wanted (D.Reasm), Plain_Len), Free_Space (D.Reasm));
                  begin
                     if Take > 0 then
                        Append (D.Reasm, Plaintext (0 .. Take - 1));
                        Pos := Take;
                     end if;
                  end;
               end if;

               if Message_Too_Large (D.Reasm) then
                  Reset (D.Reasm);
                  Send_Encrypted_Alert (S, Decode_Error, Result);
                  return;
               end if;

               if not Has_Message (D.Reasm) and then Pos < Plain_Len then
                  declare
                     Take : constant HS_Msg_Len :=
                       N32'Min (N32'Min (Wanted (D.Reasm), Plain_Len - Pos), Free_Space (D.Reasm));
                  begin
                     if Take > 0 then
                        Append (D.Reasm, Plaintext (Pos .. Pos + Take - 1));
                        Pos := Pos + Take;
                     end if;
                  end;
               end if;

               if not Has_Message (D.Reasm) then
                  Result := OK;
                  return;
               end if;

               --  RFC 8446 4.4.4 / 5.1: Client Finished ends the client's
               --  handshake flight; trailing bytes coalesced behind a
               --  fragmented Client Finished span the app-key boundary and
               --  MUST be rejected with unexpected_message.
               if Pos < Plain_Len then
                  Reset (D.Reasm);
                  Fail_With_App_Alert (S, AD_Unexpected_Message, Unexpected_Message, Result);
                  return;
               end if;

               declare
                  Full     : constant Message_Bytes := Message (D.Reasm);
                  Full_Len : constant N32 := Full'Length;
               begin
                  Reset (D.Reasm);
                  Dispatch_Finished_Message (Byte_Seq (Full), Full_Len, Result);
               end;
               pragma Assert
                 (if S.State = Connected
                  then Pos = Plain_Len and then Used (D.Reasm) = 0);
               return;
            end;
         end if;

         if Plain_Len < 4 then
            Reset (D.Reasm);
            Append (D.Reasm, Plaintext (0 .. Plain_Len - 1));
            Result := OK;
            return;
         end if;

         declare
            HS_Total : constant N32 :=
              N32 (Plaintext (1)) * 65536 + N32 (Plaintext (2)) * 256 + N32 (Plaintext (3)) + 4;
         begin
            if HS_Total > Max_HS_Msg then
               Send_Encrypted_Alert (S, Decode_Error, Result);
               return;
            elsif HS_Total > Plain_Len then
               Reset (D.Reasm);
               Append (D.Reasm, Plaintext (0 .. Plain_Len - 1));
               Result := OK;
               return;
            end if;
         end;

         pragma Assert (Plain_Len > 0);
         pragma Assert (Plaintext'First = 0);
         pragma Assert (Plaintext'Last < N32'Last);
         pragma Assert (Plain_Len - 1 <= Plaintext'Last);
         Dispatch_Finished_Message (Plaintext, Plain_Len, Result);
      end;
   end Handle_PCF_App_Data;

   procedure Process_Client_Finished
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action)
   is
      Rec : Records.Parse_Result;
   begin
      if Input_Available (S) = 0 then
         Result := Need_Input;
         return;
      end if;

      Records.Parse_Record_Header
        (Data   => Byte_Seq (S.Input.Storage (Ix (S.Input.Read_Pos) .. Ix (S.Input.Write_Pos - 1))),
         Avail  => Available (S.Input),
         Result => Rec);

      if Rec.Overflow then
         Send_Encrypted_Alert (S, Records.Overflow_Error (Rec, Read_Encrypted => True), Result);
         return;
      end if;
      --  A record-layer version outside 0x0301..0x0304 (RFC 8446 5.1 policy,
      --  BoGo CheckRecordVersion-TLS13). Parse_Record_Header reports it with
      --  Record_Len = 0, and until 2026-09 the generic not-OK branch below
      --  read that as "need more input": the record was never consumed and
      --  the connection stalled with no alert (tlsfuzzer multiple-ccs sends
      --  its post-ClientHello ChangeCipherSpec with record version 0x0300).
      if Rec.Bad_Version then
         Send_Encrypted_Alert (S, Protocol_Version, Result);
         return;
      end if;

      if not Rec.OK then
         if Rec.Record_Len > 0 then
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_Encrypted_Alert (S, Unexpected_Message, Result);
         else
            Result := Need_Input;
         end if;
         return;
      end if;

      case Rec.Content is
         when Records.Content_Change_Cipher_Spec =>
            --  CCS for middlebox compatibility.
            --  RFC 8446 Section 5: MUST be a single byte 0x01, at most once,
            --  and never interleaved with a fragmented handshake message.
            declare
               CCS_Pos : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
               CCS_OK  : constant Boolean :=
                 Rec.Fragment_Len = 1
                 and then S.Input.Storage (Ix (CCS_Pos)) = 16#01#
                 and then not S.HC.CCS_Received
                 and then Used (D.Reasm) = 0;
            begin
               S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
               if CCS_OK then
                  S.HC.CCS_Received := True;
                  Result := OK;
               else
                  Reset (D.Reasm);
                  --  Invalid CCS (wrong length, bad byte, duplicate, or mid-reasm)
                  declare
                     Ignored_A : N32;
                  begin
                     Abort_Flight (S);
                     Records.Build_Alert_Record (2, AD_Unexpected_Message, S.Server_App, S.Output, Ignored_A);
                  end;
                  Enter_Error_State (S, Unexpected_Message);
                  if Output_Pending (S) > 0 then
                     Result := Has_Output;
                  else
                     Result := Error_Alert;
                  end if;
               end if;
            end;

         when Records.Content_Application_Data =>
            --  H_PCF_App_Data may need to emit one encrypted alert. If the
            --  output buffer cannot hold it, have the app drain first: the
            --  record stays buffered (Read_Pos untouched) and we re-enter.
            if Free_Space (S.Output)
              < Records.Record_Header_Size + 3 + Records.Tag_Size
            then
               Result := Has_Output;
            else
               Handle_PCF_App_Data (S, D, Rec, Result);
            end if;

         when others =>
            --  Plaintext handshake/alert records are not allowed here.
            --  RFC 8446 5.1: after ServerHello, all records MUST be
            --  encrypted (content type application_data or CCS).
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;

            if Rec.Content = Records.Content_Alert then
               --  Plaintext alert during post-ServerHello handshake.
               --  Just close  do not respond.
               Enter_Error_State (S, Unexpected_Message);
               Result := Error_Alert;
            else
               --  Send encrypted alert for other unexpected record types.
               Send_Encrypted_Alert (S, Unexpected_Message, Result);
            end if;
      end case;
   end Process_Client_Finished;

   --  Process records in Connected state
   ----------------------------------------------------------------------
   --  Post-handshake handshake messages (RFC 8446 4.6)
   --
   --  Until 2026-08-17 the server silently dropped every post-handshake
   --  handshake record ("when 16#16# => Result := OK;"). That was not
   --  merely a missing feature: a peer sending KeyUpdate would rotate its
   --  write key, the server would never rotate its matching read key, and
   --  every subsequent record failed to decrypt -- surfacing as an opaque
   --  bad_record_mac rather than anything diagnosable.
   --
   --  Messages may be fragmented across records (a hostile peer will split
   --  a 5-byte KeyUpdate deliberately), so this reassembles header-then-body
   --  exactly as the client side does.
   ----------------------------------------------------------------------

   procedure Reset_Post_HS_Reasm (S : in out Session)
   with
     Post =>
       Post_HS_Reasm.Used (S.Post_HS) = 0
       and then S.State = S.State'Old
       and then S.Enc_Level = S.Enc_Level'Old
       and then Auth_Invariant (S) = Auth_Invariant (S)'Old
       and then Policy_Invariant (S) = Policy_Invariant (S)'Old
       and then Key_Invariant (S) = Key_Invariant (S)'Old
       and then Has_Plaintext (S) = Has_Plaintext (S)'Old;

   procedure Reset_Post_HS_Reasm (S : in out Session) is
   begin
      Post_HS_Reasm.Reset (S.Post_HS);
   end Reset_Post_HS_Reasm;

   procedure Append_Post_HS_Reasm (S : in out Session; Chunk : in Post_HS_Reasm.Wire_Chunk)
   with
     Pre  =>
       Chunk'Length <= Post_HS_Reasm.Free_Space (S.Post_HS)
       and then Session_Security_Invariant (S),
     Post => Session_Security_Invariant (S);

   procedure Append_Post_HS_Reasm (S : in out Session; Chunk : in Post_HS_Reasm.Wire_Chunk) is
   begin
      Post_HS_Reasm.Append (S.Post_HS, Chunk);
   end Append_Post_HS_Reasm;

   --  RFC 8446 4.6.3. The peer's KeyUpdate rotates its WRITE key, which
   --  for a server is S.Client_App (our read direction). A request_update
   --  obliges us to rotate S.Server_App and say so before our next
   --  Application Data record.
   procedure Process_Key_Update_Message
     (S      : in out Session;
      Msg    : in Byte_Seq;
      Suite  : in TLS13_Suite;
      Result : out Action)
   with
     Pre  =>
       Msg'First = 0
       and then S.Version = TLS_1_3
       and then S.State in Connected | Closing
       and then S.Negotiated_Suite = Suite
       and then S.App_Secret_Len
                = (if Suite = Suite_AES_256_GCM_SHA384 then 48 else 32)
       and then Session_Security_Invariant (S),
     Post =>
       Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready)
       and then (if Result = OK
                 then S.Client_App.Counter = 0
                      and then S.Server_App = S.Server_App'Old
                      and then S.Server_App_Secret = S.Server_App_Secret'Old
                      and then SPARKTLSCrypto.AES_GCM."=" (S.Write_GCM, S.Write_GCM'Old));

   procedure Process_Key_Update_Message
     (S      : in out Session;
      Msg    : in Byte_Seq;
      Suite  : in TLS13_Suite;
      Result : out Action) is
      Request   : Boolean;
      KU_Status : Key_Update.Parse_Status;
   begin
      Key_Update.Parse_Key_Update (Msg, Request, KU_Status);

      --  Two distinct failures carry two distinct alerts. Exhaustive
      --  case, no `others`: adding a Parse_Status literal must not be
      --  silently absorbed here.
      case KU_Status is
         when Key_Update.Parse_OK =>
            null;

         when Key_Update.Parse_Malformed =>
            --  RFC 8446 6.2: decode_error is "the length of the message
            --  was incorrect" -- a truncated or absent request_update.
            Send_Encrypted_Alert (S, Decode_Error, Result);
            return;

         when Key_Update.Parse_Bad_Value =>
            --  RFC 8446 4.6.3: a well-formed KeyUpdate whose
            --  request_update is outside {0,1} MUST be illegal_parameter.
            Send_Encrypted_Alert (S, Illegal_Parameter, Result);
            return;
      end case;

      --  Leaky bucket, drained by work actually done under the previous
      --  key. S.Client_App.Counter is our READ counter: it counts records
      --  read since the last rotation, so a peer that rekeyed after real
      --  traffic refunds a token here and can rekey indefinitely, while a
      --  peer spamming KeyUpdates back-to-back (counter ~0) refunds
      --  nothing and drains the bucket. See Max_Key_Updates in sparktls.ads
      --  for why a lifetime cap would be an interop bug.
      if S.Client_App.Counter >= Rekey_Refill_Records and then S.Key_Updates_Recvd > 0 then
         S.Key_Updates_Recvd := S.Key_Updates_Recvd - 1;
      end if;

      if S.Key_Updates_Recvd >= Max_Key_Updates then
         Send_Encrypted_Alert (S, Unexpected_Message, Result);
         return;
      end if;
      S.Key_Updates_Recvd := S.Key_Updates_Recvd + 1;

      --  Rotate the read direction; the peer has already switched.
      Lemma_Key_Invariant_Held
        (S.Role, S.Version, S.Negotiated_Suite, S.Client_App.Suite, S.Server_App.Suite,
         S.App_Secret_Len, S.Key_Update_Pending, S.Write_GCM_Prepared,
         S.Write_Key_Epoch, S.Write_GCM_Epoch);
      Key_Update.Update_Secret
        (Secret => S.Client_App_Secret,
         Len    => S.App_Secret_Len,
         TK     => S.Client_App,
         Suite  => Suite);
      Lemma_Key_Invariant_Held
        (S.Role, S.Version, S.Negotiated_Suite, S.Client_App.Suite, S.Server_App.Suite,
         S.App_Secret_Len, S.Key_Update_Pending, S.Write_GCM_Prepared,
         S.Write_Key_Epoch, S.Write_GCM_Epoch);

      if not Request then
         Result := OK;
         return;
      end if;

      --  RFC 8446 4.6.3 requires a reply "prior to sending its next
      --  Application Data record" -- the obligation is per-write, not
      --  per-message. Defer it: a burst of requests collapses to a single
      --  KeyUpdate, which is what the peer expects. Replying inline would
      --  make every reply after the first look unsolicited.
      --  RFC 8446 4.6.3: our own KeyUpdate goes out before our next
      --  application data. It is deferred to that write (Write_Plaintext
      --  flushes it), which is what BoringSSL does and what BoGo
      --  KeyUpdate-Requested pins: a KeyUpdate sent on its own is rejected
      --  there as unsolicited. tlsfuzzer models the other legal timing
      --  (reply first, then data); see tests/protocol/run.sh keyupdate.
      Lemma_Key_Invariant_Held
        (S.Role, S.Version, S.Negotiated_Suite, S.Client_App.Suite, S.Server_App.Suite,
         S.App_Secret_Len, S.Key_Update_Pending, S.Write_GCM_Prepared,
         S.Write_Key_Epoch, S.Write_GCM_Epoch);
      S.Key_Update_Pending := True;
      Lemma_Key_Invariant_Held
        (S.Role, S.Version, S.Negotiated_Suite, S.Client_App.Suite, S.Server_App.Suite,
         S.App_Secret_Len, S.Key_Update_Pending, S.Write_GCM_Prepared,
         S.Write_Key_Epoch, S.Write_GCM_Epoch);
      Result := OK;
   end Process_Key_Update_Message;

   procedure Dispatch_Post_HS_Message
     (S : in out Session; Was_Key_Update : out Boolean; Result : out Action)
   with
     Pre  => Post_HS_Reasm.Has_Message (S.Post_HS) and then Session_Security_Invariant (S),
     Post =>
       Post_HS_Reasm.Used (S.Post_HS) = 0
       and then Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready);

   procedure Dispatch_Post_HS_Message
     (S : in out Session; Was_Key_Update : out Boolean; Result : out Action) is
      Msg_Len : constant N32 := Post_HS_Reasm.Message_Length (S.Post_HS);
      Msg     : constant Byte_Seq (0 .. Msg_Len - 1) :=
        Byte_Seq (Post_HS_Reasm.Message (S.Post_HS));
   begin
      Was_Key_Update := Msg (0) = Key_Update.HS_Key_Update;
      if Msg (0) = Key_Update.HS_Key_Update then
         if S.Version = TLS_1_3
           and then S.State in Connected | Closing
           and then S.Negotiated_Suite in TLS13_Suite
           and then S.App_Secret_Len
                    = Expected_App_Secret_Len (S.Version, S.Negotiated_Suite)
         then
            Process_Key_Update_Message
              (S, Msg, TLS13_Suite (S.Negotiated_Suite), Result);
         else
            --  TLS 1.3 only; a TLS 1.2 session has no retained secret.
            Send_Encrypted_Alert (S, Unexpected_Message, Result);
         end if;
      else
         --  RFC 8446 4.6: a server legitimately receives few
         --  post-handshake messages. NewSessionTicket is server-to-client,
         --  and post-handshake client auth is not supported here, so
         --  anything else is unexpected rather than ignorable.
         Send_Encrypted_Alert (S, Unexpected_Message, Result);
      end if;
      Reset_Post_HS_Reasm (S);
   end Dispatch_Post_HS_Message;

   procedure Process_Post_HS_Handshake_Bytes
     (S : in out Session; Plaintext : in Byte_Seq; Plain_Len : in N32; Result : out Action)
   with
     Pre  =>
       S.State in Connected | Closing
       and then Session_Security_Invariant (S)
       and then Plaintext'First = 0
       and then Plaintext'Last < IO_Buffer_Capacity
       and then Plain_Len <= N32 (Plaintext'Length),
     Post =>
       Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready);

   procedure Process_Post_HS_Handshake_Bytes
     (S : in out Session; Plaintext : in Byte_Seq; Plain_Len : in N32; Result : out Action)
   is
      Pos : N32 := 0;
   begin
      Result := OK;

      while Pos < Plain_Len loop
         pragma Loop_Invariant (Pos <= Plain_Len);
         pragma Loop_Invariant (Result = OK);
         pragma Loop_Invariant (Session_Security_Invariant (S));

         --  Same ADT idiom as the client twin: Wanted/Append derive all
         --  the old Len/Need bookkeeping; the phase flip is structural.
         declare
            use Post_HS_Reasm;
            Take : constant N32 :=
              N32'Min (N32'Min (Wanted (S.Post_HS), Free_Space (S.Post_HS)), Plain_Len - Pos);
         begin
            if Take > 0 then
               Append_Post_HS_Reasm
                 (S, Plaintext (Plaintext'First + Pos .. Plaintext'First + Pos + Take - 1));
               Pos := Pos + Take;
            end if;
            pragma Assert (Session_Security_Invariant (S));

            if Message_Too_Large (S.Post_HS) or else (Take = 0 and then not Has_Message (S.Post_HS))
            then
               Reset_Post_HS_Reasm (S);
               Send_Encrypted_Alert (S, Decode_Error, Result);
               return;
            end if;

            if Has_Message (S.Post_HS) then
               declare
                  Was_KU : Boolean;
               begin
                  Dispatch_Post_HS_Message (S, Was_KU, Result);
                  if Result /= OK then
                     return;
                  end if;
                  --  RFC 8446 5.1: handshake messages must not span a key
                  --  change, so a KeyUpdate has to be the last message in
                  --  its record; more handshake bytes after it in the same
                  --  record are unexpected_message (tlsfuzzer keyupdate "two
                  --  KeyUpdates in one record", BoGo KeyUpdate-*).
                  if Was_KU and then Pos < Plain_Len then
                     Send_Encrypted_Alert (S, Unexpected_Message, Result);
                     return;
                  end if;
               end;
            end if;
         end;
         pragma Assert_And_Cut
           (Pos <= Plain_Len
            and then Result = OK
            and then Session_Security_Invariant (S)
            and then Plaintext'First = 0
            and then Plaintext'Last < IO_Buffer_Capacity
            and then Plain_Len <= N32 (Plaintext'Length));
      end loop;
   end Process_Post_HS_Handshake_Bytes;

   procedure Process_Connected_13 (S : in out Session; Result : out Action) is
      Rec : Records.Parse_Result;
   begin
      if Input_Available (S) = 0 then
         if Output_Pending (S) > 0 then
            Result := Has_Output;
         else
            Result := Need_Input;
         end if;
         return;
      end if;

      Records.Parse_Record_Header
        (Data   => Byte_Seq (S.Input.Storage (Ix (S.Input.Read_Pos) .. Ix (S.Input.Write_Pos - 1))),
         Avail  => Available (S.Input),
         Result => Rec);

      if Rec.Overflow then
         Send_Encrypted_Alert (S, Records.Overflow_Error (Rec, Read_Encrypted => True), Result);
         return;
      end if;
      --  A record-layer version outside 0x0301..0x0304 (RFC 8446 5.1 policy,
      --  BoGo CheckRecordVersion-TLS13). Parse_Record_Header reports it with
      --  Record_Len = 0, and until 2026-09 the generic not-OK branch below
      --  read that as "need more input": the record was never consumed and
      --  the connection stalled with no alert (tlsfuzzer multiple-ccs sends
      --  its post-ClientHello ChangeCipherSpec with record version 0x0300).
      if Rec.Bad_Version then
         Send_Encrypted_Alert (S, Protocol_Version, Result);
         return;
      end if;

      if not Rec.OK then
         if Rec.Record_Len > 0 then
            --  Parsed successfully but unknown content type.
            --  RFC 8446 5: unexpected_message
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_Encrypted_Alert (S, Unexpected_Message, Result);
         else
            Result := Need_Input;
         end if;
         return;
      end if;

      if Rec.Content /= Records.Content_Application_Data then
         --  In Connected state, only application_data records are valid.
         S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;

         if Rec.Content = Records.Content_Alert then
            --  RFC 8446 5.1: unencrypted alert after handshake.
            --  Just close  do not respond with an alert.
            Enter_Error_State (S, Unexpected_Message);
            Result := Error_Alert;
         else
            --  CCS after Finished and other unexpected types get rejected.
            --  Send ENCRYPTED alert (we have application keys).
            Send_Encrypted_Alert (S, Unexpected_Message, Result);
         end if;
         return;
      end if;

      pragma Assert (Rec.Fragment_Len >= 1);
      pragma Assert (Rec.Fragment_Len <= Records.Max_Fragment + Max_Record_Overhead);
      pragma Assert (Rec.Fragment_Pos = Records.Record_Header_Size);
      pragma Assert (Rec.Record_Len >= Rec.Fragment_Pos);
      pragma Assert (Rec.Fragment_Len = Rec.Record_Len - Rec.Fragment_Pos);
      pragma Assert (Rec.Record_Len <= Available (S.Input));

      declare
         Frag_Len   : constant N32 := Rec.Fragment_Len;
         Frag_Start : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
         Encrypted  : Byte_Seq (0 .. Frag_Len - 1) :=
           Byte_Seq (S.Input.Storage (Ix (Frag_Start) .. Ix (Frag_Start + Frag_Len - 1)));
         Hdr        : constant Byte_Seq (0 .. 4) :=
           Byte_Seq (S.Input.Storage (Ix (S.Input.Read_Pos) .. Ix (S.Input.Read_Pos + 4)));
         Plaintext  : Byte_Seq (0 .. Frag_Len - 1);
         Plain_Len  : N32;
         Inner_Type : Byte;
         Dec_Valid  : Boolean;
      begin
         if Frag_Len < Records.Tag_Size + 1 then
            --  Too short for AEAD tag + at least 1 byte of ciphertext
            --  (the inner content type byte). RFC 8446 5.4.
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            declare
               Ignored_Alert_Out : N32;
            begin
               Abort_Flight (S);
               Records.Build_Alert_Record
                 (Level     => 2,
                  Desc      => 10,  --  unexpected_message
                  Keys      => S.Server_App,
                  Output    => S.Output,
                  Bytes_Out => Ignored_Alert_Out);
            end;
            Enter_Error_State (S, Unexpected_Message);
            if Output_Pending (S) > 0 then
               Result := Has_Output;
            else
               Result := Error_Alert;
            end if;
            return;
         end if;

         --  RFC 8446 5.4: TLSInnerPlaintext MUST NOT exceed
         --  2^14 + 1 octets. Check before decrypting.
         if Frag_Len - Records.Tag_Size > Records.Max_Fragment + 1 then
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            declare
               Ignored_Alert_Out : N32;
            begin
               Abort_Flight (S);
               Records.Build_Alert_Record
                 (Level     => 2,
                  Desc      => 22,  --  record_overflow
                  Keys      => S.Server_App,
                  Output    => S.Output,
                  Bytes_Out => Ignored_Alert_Out);
            end;
            Enter_Error_State (S, Record_Overflow);
            if Output_Pending (S) > 0 then
               Result := Has_Output;
            else
               Result := Error_Alert;
            end if;
            return;
         end if;

         Records.Decrypt_Record
           (Encrypted  => Encrypted,
            Record_Hdr => Hdr,
            Keys       => S.Client_App,
            Plaintext  => Plaintext,
            Plain_Len  => Plain_Len,
            Inner_Type => Inner_Type,
            Valid      => Dec_Valid);

         S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;

         if not Dec_Valid then
            --  MAC failure or empty inner plaintext (RFC 8446 5.2/5.4)
            --  Send encrypted bad_record_mac alert
            declare
               Ignored_Alert_Out : N32;
            begin
               Abort_Flight (S);
               Records.Build_Alert_Record
                 (Level     => 2,       --  fatal
                  Desc      => 20,      --  bad_record_mac
                  Keys      => S.Server_App,
                  Output    => S.Output,
                  Bytes_Out => Ignored_Alert_Out);
            end;
            Enter_Error_State (S, Bad_Record_MAC);
            --  Return Has_Output to drain the alert before Error_Alert
            if Output_Pending (S) > 0 then
               --  RFC 8446 5.2: AEAD-failure invariant: alert
               --  queued, Error_State entered, Last_Error pinned
               --  to Bad_Record_MAC. No timing oracle leaked.
               Result := Has_Output;
            else
               Result := Error_Alert;
            end if;
            return;
         end if;

         --  RFC 8446 5.4: TLSPlaintext.content after type+pad strip
         --  is at most 2^14 bytes.
         if Plain_Len > Max_Record_Plaintext then
            Send_Encrypted_Alert (S, Record_Overflow, Result);
            return;
         end if;

         pragma
           Assert_And_Cut
             (S.State in Connected | Closing
              and then Session_Security_Invariant (S)
              and then Auth_Invariant (S)
              and then Policy_Invariant (S)
              and then Key_Invariant (S)
              and then Plaintext'First = 0
              and then Plaintext'Last < IO_Buffer_Capacity
              and then Plain_Len <= Max_Record_Plaintext
              and then Plain_Len <= N32 (Plaintext'Length)
              and then S.App_Data_Len <= Max_Record_Plaintext
              and then S.Warning_Alerts_Recvd <= Max_Warning_Alerts
              and then S.Empty_Records_Recvd <= Max_Empty_Records);

         case Inner_Type is
            when 16#17# =>
               --  Application data
               if Post_HS_Reasm.Used (S.Post_HS) > 0 then
                  --  RFC 8446 5.1: "Handshake messages MUST NOT be
                  --  interleaved with other record types." A
                  --  post-handshake handshake message is mid-reassembly
                  --  (Post_HS_Need > 0), so an application_data record
                  --  arriving now splits it. Reject rather than buffer
                  --  the data and resume reassembly afterwards.
                  Send_Encrypted_Alert (S, Unexpected_Message, Result);
               elsif S.State = Closing and then Plain_Len > 0 then
                  Send_Encrypted_Alert (S, Unexpected_Message, Result);
               elsif Plain_Len > 0 and then S.App_Data_Len + Plain_Len <= S.App_Data'Length then
                  S.App_Data (S.App_Data_Len .. S.App_Data_Len + Plain_Len - 1) :=
                    Plaintext (0 .. Plain_Len - 1);
                  S.App_Data_Len := S.App_Data_Len + Plain_Len;
                  S.Empty_Records_Recvd := 0;
                  Result := Plaintext_Ready;
               elsif Plain_Len > 0 then
                  Send_Encrypted_Alert (S, Internal_Error, Result);
               else
                  --  Empty plaintext record  count + cap (BoGo
                  --  SendEmptyRecords / TOO_MANY_EMPTY_FRAGMENTS).
                  --  Check BEFORE incrementing: the counter then never exceeds the
                  --  cap, so the bound holds BY CONSTRUCTION rather than being
                  --  asserted. Behaviour is identical (the same alert/record
                  --  triggers the error either way) and it is what makes the
                  --  narrowed field subtype and its AoRTE check provable.
                  if S.Empty_Records_Recvd >= Max_Empty_Records then
                     declare
                        Ignored_A : N32;
                     begin
                        Abort_Flight (S);
                        Records.Build_Alert_Record (2, AD_Unexpected_Message, S.Server_App, S.Output, Ignored_A);
                     end;
                     Enter_Error_State (S, Unexpected_Message);
                     Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
                  else
                     S.Empty_Records_Recvd := S.Empty_Records_Recvd + 1;
                     Result := OK;
                  end if;
               end if;

            when 16#16# =>
               --  RFC 8446 4.6 post-handshake handshake message. Until
               --  2026-08-17 this was "Result := OK" -- silently dropped,
               --  which broke any peer that sent KeyUpdate: it rotated its
               --  write key, we never rotated the matching read key, and
               --  every later record failed to decrypt as bad_record_mac.
               --  MUST also run while Closing. BoGo's
               --  Shutdown-Shim-KeyUpdate is explicit about this ("test
               --  that SSL_shutdown still processes KeyUpdate"): the peer
               --  rotates its write key when it sends the KeyUpdate, so a
               --  shim that skips it can no longer decrypt anything that
               --  follows -- including the close_notify it is waiting for.
               if Plain_Len = 0 then
                  --  RFC 8446 5.4: a zero-length Handshake or Alert
                  --  content MUST be answered with unexpected_message.
                  Send_Encrypted_Alert (S, Unexpected_Message, Result);
               elsif S.State in Connected | Closing then
                  Process_Post_HS_Handshake_Bytes (S, Plaintext, Plain_Len, Result);
               else
                  Send_Encrypted_Alert (S, Unexpected_Message, Result);
               end if;

            when 16#15# =>
               --  Alert. RFC 8446 6 / RFC 5246 7.2: 2-byte payload
               --  `level | description`. Validate level, distinguish
               --  close_notify, tolerate user_canceled (with cap),
               --  reject every other warning with decode_error, and
               --  reject bogus levels with illegal_parameter.
               if Plain_Len = 0 then
                  --  RFC 8446 5.4: zero-length Alert content is
                  --  unexpected_message (tlsfuzzer empty-alert); a 1-byte
                  --  alert below is a truncated one, decode_error.
                  Send_Encrypted_Alert (S, Unexpected_Message, Result);
               elsif Plain_Len /= 2 then
                  --  RFC 8446 5.1: alert records MUST contain a single 2-byte
                  --  alert (neither fragmented nor coalesced).
                  declare
                     Ignored_A : N32;
                  begin
                     Abort_Flight (S);
                     Records.Build_Alert_Record (2, AD_Decode_Error, S.Server_App, S.Output, Ignored_A);
                  end;
                  Enter_Error_State (S, Decode_Error);
                  Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
               elsif Plaintext (0) /= 1 and Plaintext (0) /= 2 then
                  --  Bogus level (BoGo SendBogusAlertType: 0x42).
                  declare
                     Ignored_A : N32;
                  begin
                     Abort_Flight (S);
                     Records.Build_Alert_Record (2, AD_Illegal_Parameter, S.Server_App, S.Output, Ignored_A);
                  end;
                  Enter_Error_State (S, Illegal_Parameter);
                  Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
               elsif Plaintext (1) = 0 then
                  --  close_notify. RFC 8446 6.1: each side sends exactly
                  --  one. Reply in kind (warning level 1) only from
                  --  Connected; in Closing ours is already on the wire and
                  --  this is the peer's answer to it -- replying again
                  --  ping-pongs close_notify with a peer that does the
                  --  same.
                  --
                  --  Record the orderly close either way so the
                  --  application can tell a finished stream from a
                  --  truncated one.
                  S.Peer_Closed_Cleanly := True;
                  if S.State = Connected then
                     declare
                        Ignored_A : N32;
                     begin
                        Abort_Flight (S);
                        Records.Build_Alert_Record
                          (Level     => 1,
                           Desc      => 0,
                           Keys      => S.Server_App,
                           Output    => S.Output,
                           Bytes_Out => Ignored_A);
                     end;
                     declare
                        Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
                          (Role    => Role_Server,
                           Version => TLS_1_3,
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
                  pragma
                    Assert
                      (S.State in Connected | Closing
                       and then Auth_Invariant (S)
                       and then Policy_Invariant (S)
                       and then Key_Invariant (S));
                  if Output_Pending (S) > 0 then
                     Result := Has_Output;
                  else
                     Result := Shutdown;
                  end if;
               elsif Plaintext (0) = 1 then
                  --  Warning-level alert (level=1) other than
                  --  close_notify. RFC 8446 6.1 deprecates these
                  --  but keeps user_canceled for back-compat.
                  if Plaintext (1) = 90 then
                     --  RFC 8446 5.1: alerts must not interleave a fragmented
                     --  post-handshake message.
                     if Post_HS_Reasm.Used (S.Post_HS) > 0 then
                        Send_Encrypted_Alert (S, Unexpected_Message, Result);
                     elsif S.Warning_Alerts_Recvd >= Max_Warning_Alerts then
                        declare
                           Ignored_A : N32;
                        begin
                           Abort_Flight (S);
                           Records.Build_Alert_Record (2, AD_Decode_Error, S.Server_App, S.Output, Ignored_A);
                        end;
                        Enter_Error_State (S, Decode_Error);
                        Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
                     else
                        S.Warning_Alerts_Recvd := S.Warning_Alerts_Recvd + 1;
                        Result := OK;
                     end if;
                  else
                     declare
                        Ignored_A : N32;
                     begin
                        Abort_Flight (S);
                        Records.Build_Alert_Record (2, AD_Decode_Error, S.Server_App, S.Output, Ignored_A);
                     end;
                     Enter_Error_State (S, Decode_Error);
                     Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
                  end if;
               else
                  --  Fatal alert from peer (level=2): close without
                  --  reply per RFC 8446 6.2 (no alerts about alerts);
                  --  report its description.
                  Enter_Error_State (S, Error_From_Alert (Plaintext (1)));
                  Result := Error_Alert;
               end if;

            when others =>
               --  Invalid inner content type (including zero).
               --  RFC 8446 5.4: unexpected_message
               Send_Encrypted_Alert (S, Unexpected_Message, Result);
         end case;
      end;
   end Process_Connected_13;

   procedure Advance_Handshake_13
     (S      : in out Server_Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Result : out Action) is
   begin
      if S.HC.Cfg not in Ready_Config
        or else S.Negotiated_Suite not in TLS13_Suite
      then
         Enter_Error_State (S, Internal_Error);
         Result := Error_Alert;
         return;
      end if;

      case S.State is
         when Server_Hello_Sent =>
            if Output_Pending (S) > 0 then
               Result := Has_Output;
            else
               declare
                  Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
                    (Role           => Role_Server,
                     Version        => TLS_1_3,
                     PSK_Resumed    => S.HC.Using_PSK,
                     Cert_Requested => S.HC.Cfg.Request_Client_Cert,
                     others         => <>);
                  Old_Lvl : constant Encryption_Level := S.Enc_Level;
                  Next_St : Connection_State;
                  SM_OK   : Boolean;
               begin
                  SPARKTLS.State_Machine.Guard_Transition
                    (From       => S.State,
                     Event      => SPARKTLS.State_Machine.Ev_Finished,
                     Level      => S.Enc_Level,
                     Ctx        => Ctx,
                     Reasm_Used => 0,
                     Next       => Next_St,
                     OK         => SM_OK);
                  if not SM_OK
                    or else (if S.HC.Cfg.Request_Client_Cert and not S.HC.Using_PSK
                             then Next_St /= Wait_Client_Certificate
                             else Next_St /= Wait_Client_Finished)
                  then
                     Send_Encrypted_Alert (S, Unexpected_Message, Result);
                     return;
                  end if;
                  SPARKTLS.State_Machine.Lemma_Level_Matches_RFC8446
                    (S.State, SPARKTLS.State_Machine.Ev_Finished, Old_Lvl, Ctx);
               end;
               if S.HC.Cfg.Request_Client_Cert and not S.HC.Using_PSK then
                  Set_State (S, Wait_Client_Certificate);
               else
                  Set_State (S, Wait_Client_Finished);
               end if;
               Result := (if Input_Available (S) > 0 then OK else Need_Input);
            end if;

         when Wait_Client_Hello_Retry =>
            Handle_Client_Hello_Retry (S, D, Result);

         when Wait_Client_Certificate | Wait_Client_Cert_Verify =>
            declare
               C : constant Ready_Config := S.HC.Cfg;
            begin
               Process_Client_Auth (S, D, C, Result);
            end;

         when Wait_Client_Finished =>
            Process_Client_Finished (S, D, Result);

         when others =>
            Enter_Error_State (S, Internal_Error);
            Result := Error_Alert;
      end case;
   end Advance_Handshake_13;

end SPARKTLS.Server.TLS13;
