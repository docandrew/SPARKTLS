with Interfaces;                    use Interfaces;
with SPARKNaCl.Hashing.SHA384;
with SPARKTLSCrypto.Hashing.SHA256; use SPARKTLSCrypto.Hashing.SHA256;
with SPARKTLSCrypto.MAC;            use SPARKTLSCrypto.MAC;
with SPARKTLSCrypto.HKDF;           use SPARKTLSCrypto.HKDF;

with SPARKTLS_Reassembly;  use SPARKTLS_Reassembly;
with SPARKTLS.HS_Pool;
with SPARKTLS.Records;     use SPARKTLS.Records;
with SPARKTLS.Cert_Verify; use SPARKTLS.Cert_Verify;
with SPARKTLS.Handshake;
with SPARKTLS.Handshake.TLS13;
with SPARKTLS.Revocation;
with SPARKTLS.Key_Schedule;
with SPARKTLS.Key_Update;
with SPARKTLS.State_Machine;
with SPARKTLS.Tickets;
with SPARKTLSCrypto.HMAC384;
with SPARKTLSCrypto.HKDF384;
with SPARKTLSCrypto.P384.Field;
with SPARKTLSCrypto.P384.ECDSA;
use SPARKTLSCrypto;

with X509;
with SPARKTLS.RFLX_Bridge;
with SPARKTLS.RFLX_Borrow;
with RFLX.RFLX_Builtin_Types;
with RFLX.RFLX_Types;
with RFLX.TLS_Handshake.Encrypted_Extensions;
with RFLX.TLS_Handshake.EE_Extensions;
with RFLX.TLS_Handshake.EE_Extension;
with RFLX.Tls_Extensiontype_Values;
with RFLX.TLS_Handshake.New_Session_Ticket;
with RFLX.TLS_Handshake.Certificate_Request;
with RFLX.TLS_Handshake.CR_Extensions;
with RFLX.TLS_Handshake.CR_Extension;
with RFLX.TLS_Handshake.Signature_Algorithms;
with RFLX.TLS_Handshake.Certificate_Authorities;
with RFLX.TLS_Handshake.Distinguished_Names;
with RFLX.TLS_Handshake.Distinguished_Name;
with RFLX.TLS_Handshake.NST_Extensions;
with RFLX.TLS_Handshake.NST_Extension;

package body SPARKTLS.Client.TLS13
  with SPARK_Mode => On
is
   pragma Unevaluated_Use_Of_Old (Allow);

   procedure Send_HS_Encrypted_Alert
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Err    : Error_Code;
      Result : out Action)
   with
     Post =>
       S.State = Error_State
       and then S.Last_Error = Err
       and then not Has_Plaintext (S)
       and then Result in Has_Output | Error_Alert
       and then S.Negotiated_Suite = S.Negotiated_Suite'Old
       and then Used (D.Reasm) = Used (D.Reasm)'Old
   is
      A1, A2 : N32;
   begin
      --  Abort any in-progress flight BEFORE the CCS: this helper emits two
      --  records (CCS, then the encrypted alert) and both must survive.
      Abort_Flight (S);
      Records.Build_CCS_Record (S.Output, A1);
      Records.Build_Alert_Record
        (Level     => 2,
         Desc      => Alert_Desc (Err),
         Keys      => S.HC.Client_HS,
         Output    => S.Output,
         Bytes_Out => A2);
      Enter_Error_State (S, Err);
      Result :=
        (if A1 > 0 or else A2 > 0 or else Output_Pending (S) > 0 then Has_Output else Error_Alert);
   end Send_HS_Encrypted_Alert;

   --  Send a fatal alert encrypted under the client_application_
   --  traffic_secret. Used on every TLS 1.3 client reject path that
   --  fires AFTER the handshake completes (post-handshake messages,
   --  AEAD-failure on app records, bogus peer alerts). No CCS prefix
   --   the legacy middlebox-compat CCS was already emitted as part
   --  of the client flight, and a duplicate would be a protocol
   --  violation per RFC 8446 D.4.
   procedure Send_App_Encrypted_Alert (S : in out Session; Err : Error_Code; Result : out Action)
   with
     Post =>
       S.State = Error_State
       and S.Last_Error = Err
       and not Has_Plaintext (S)
       and not S.Ticket.Valid
       and Result in Has_Output | Error_Alert
   is
      A : N32;
   begin
      Abort_Flight (S);
      Records.Build_Alert_Record
        (Level     => 2,
         Desc      => Alert_Desc (Err),
         Keys      => S.Client_App,
         Output    => S.Output,
         Bytes_Out => A);
      Enter_Error_State (S, Err);
      S.Ticket.Valid := False;
      Result := (if A > 0 or else Output_Pending (S) > 0 then Has_Output else Error_Alert);
   end Send_App_Encrypted_Alert;

   --  Forward declarations for internal procedures
   procedure Derive_Handshake_Keys (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data)
   with
     Pre  => Used (D.Reasm) = 0 and then S.State = Wait_Server_Hello,
     Post => S.State = Wait_Server_Hello and then S.Version = S.Version'Old;

   --  RFC 8446 4.3.1 / RFC 7301: scan a TLS 1.3 EncryptedExtensions
   --  message for an application_layer_protocol_negotiation entry.
   --  On a well-formed entry, copy the protocol name into
   --  S.Negotiated_ALPN. On a malformed entry (empty protocol_name,
   --  list-length mismatch, truncated bytes), set OK=False so the
   --  caller can send an illegal_parameter alert. Absent ALPN ext
   --  is fine (OK=True, S.Negotiated_ALPN unchanged).
   --
   --  EE wire shape: HS_hdr(4) + ext_total_len(2) + extensions
   --  Each extension: tag(2) + len(2) + body(len)
   --  ALPN body: list_len(2) + (proto_len(1) + name)*
   procedure Extract_ALPN_From_EE
     (Data : in Byte_Seq;
      D    : in SPARKTLS.HS_Pool.HS_Data;
      S    : in out Session;
      OK   : out Boolean;
      Err  : out Error_Code)
   with
     Pre =>
       Data'Length >= 4
       and then Data'Last < N32'Last
       and then Data'Last <= N32'Last - 16#1_0004#
       --  Upper bound from the caller (Handle_EE_13): bounds Body_Len for the
       --  Written_Last arithmetic in Initialize. Ordered after the Data'Last
       --  bound so the Data'Length -> N32 conversion here is itself in range.
       and then Data'Length <= Transcript_Capacity,
     Post => S.State = S.State'Old and then S.Negotiated_Suite = S.Negotiated_Suite'Old;

   --  OK = False signals a fatal protocol error. `Err` discriminates
   --  the alert kind so the caller picks the right alert code:
   --    Unsupported_Extension : server sent an EE extension we did
   --                            not offer in CH.
   --    Illegal_Parameter     : ALPN body malformed / doesn't match
   --                            offered protocol (RFC 7301 3.2).
   procedure Send_Client_Certificate
     (S       : in out Session;
      D       : in out SPARKTLS.HS_Pool.HS_Data;
      Result  : out Action)
   with
     Post =>
       Used (D.Reasm) = Used (D.Reasm)'Old
       and then (if S.State /= Error_State then S.Auth = S.Auth'Old)
       and then (S.State = S.State'Old
                 or else (S.State = Error_State and then not Has_Plaintext (S)))
       and then
         (if Result = OK
          then
            S.State = S.State'Old
            and then S.Negotiated_Suite = S.Negotiated_Suite'Old
            and then Hash_Len (S.HC.Neg) = Hash_Len (S.HC.Neg'Old));

   procedure Derive_App_Keys_And_Send_Finished
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action)
   with
     Pre =>
       S.State = Wait_Server_Finished
       and then S.Negotiated_Suite in TLS13_Suite
       and then S.Auth.Finished_Verified
       and then Used (D.Reasm) = 0,
     Post =>
       Result in Has_Output | Error_Alert
       and then S.State not in Connected | Closing
       and then (if Result = Error_Alert then S.State = Error_State)
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if S.State = Client_Finished_Sent then S.Auth.Finished_Verified)
       and then Used (D.Reasm) = 0;

   procedure Process_Handshake_Message
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Data   : in Byte_Seq;
      Result : out Action)
   with
     Pre =>
       S.State not in Connected | Closing | Error_State
       and then Data'First = 0
       and then Data'Length >= 4
       and then Data'Last < N32'Last - 4
       and then Data'Last < Transcript_Capacity
       and then S.Negotiated_Suite in TLS13_Suite
       and then Used (D.Reasm) = 0,
     Post =>
       Result in OK | Has_Output | Error_Alert
       and then Used (D.Reasm) = 0
       and then S.State not in Connected | Closing
       and then (if Result = Error_Alert then S.State = Error_State)
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if Result = OK
                   and then S.State in
                              Wait_Encrypted_Extensions
                              | Wait_Certificate_Request
                              | Wait_Certificate
                              | Wait_Certificate_Verify
                              | Wait_Server_Finished
                 then S.Negotiated_Suite in TLS13_Suite);

   procedure Process_Encrypted_Handshake
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action)
   with
     Pre  =>
       S.Negotiated_Suite in TLS13_Suite
       and then S.State in
                  Wait_Encrypted_Extensions
                  | Wait_Certificate_Request
                  | Wait_Certificate
                  | Wait_Certificate_Verify
                  | Wait_Server_Finished,
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready);
   procedure Handle_Encrypted_App_Data
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Rec    : in Records.Parse_Result;
      Result : out Action)
   with
     Pre  =>
       S.Negotiated_Suite in TLS13_Suite
       and then S.State in
                  Wait_Encrypted_Extensions
                  | Wait_Certificate_Request
                  | Wait_Certificate
                  | Wait_Certificate_Verify
                  | Wait_Server_Finished
       and then Rec.OK
       and then Rec.Content = Records.Content_Application_Data
       and then Rec.Fragment_Pos = Records.Record_Header_Size
       and then Rec.Fragment_Len >= 1
       and then Rec.Fragment_Len <= Records.Max_Fragment + Max_Record_Overhead
       and then Rec.Record_Len = Rec.Fragment_Pos + Rec.Fragment_Len
       and then S.Input.Read_Pos <= N32'Last - Rec.Record_Len
       and then S.Input.Read_Pos + Rec.Record_Len <= S.Input.Write_Pos
       and then S.Input.Read_Pos + Rec.Record_Len <= IO_Buffer_Capacity,
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready);
   procedure Process_Decrypted_Handshake_Bytes
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext : in Byte_Seq;
      Plain_Len : in N32;
      Result    : out Action)
   with
     Pre  =>
       S.Negotiated_Suite in TLS13_Suite
       and then S.State in
                  Wait_Encrypted_Extensions
                  | Wait_Certificate_Request
                  | Wait_Certificate
                  | Wait_Certificate_Verify
                  | Wait_Server_Finished
       and then Plaintext'First = 0
       and then Plaintext'Last < IO_Buffer_Capacity
       and then Plain_Len <= N32 (Plaintext'Length),
     Post =>
       (if S.State = Client_Finished_Sent then Used (D.Reasm) = 0)
       and then S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready);

   procedure Dispatch_Decrypted_HS_Message
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Msg    : in Byte_Seq;
      Result : out Action)
   with
     Pre =>
       S.State not in Connected | Closing | Error_State
       and then Msg'First = 0
       and then Msg'Length >= 4
       and then Msg'Last < N32'Last - 4
       and then Msg'Last < Transcript_Capacity
       and then S.Negotiated_Suite in TLS13_Suite
       and then Used (D.Reasm) = 0,
     Post =>
       Used (D.Reasm) = 0
       and then S.State not in Connected | Closing
       and then (if Result = Error_Alert then S.State = Error_State)
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if Result = OK
                   and then S.State in
                              Wait_Encrypted_Extensions
                              | Wait_Certificate_Request
                              | Wait_Certificate
                              | Wait_Certificate_Verify
                              | Wait_Server_Finished
                 then S.Negotiated_Suite in TLS13_Suite)
       and then Result in OK | Has_Output | Error_Alert;

   procedure Continue_Decrypted_HS_Reassembly
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext : in Byte_Seq;
      Plain_Len : in N32;
      Pos       : out N32;
      Result    : out Action)
   with
     Pre =>
       S.Negotiated_Suite in TLS13_Suite
       and then S.State in
                  Wait_Encrypted_Extensions
                  | Wait_Certificate_Request
                  | Wait_Certificate
                  | Wait_Certificate_Verify
                  | Wait_Server_Finished
       and then Plaintext'First = 0
       and then Plaintext'Last < IO_Buffer_Capacity
       and then Plain_Len <= N32 (Plaintext'Length),
     Post =>
       Pos <= Plain_Len
       and then S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if S.State = Client_Finished_Sent then Used (D.Reasm) = 0)
       and then (if Result = OK and then Pos < Plain_Len then Used (D.Reasm) = 0)
       and then (if Result = OK
                   and then S.State in
                              Wait_Encrypted_Extensions
                              | Wait_Certificate_Request
                              | Wait_Certificate
                              | Wait_Certificate_Verify
                              | Wait_Server_Finished
                 then
                   S.Negotiated_Suite in TLS13_Suite);

   procedure Fill_Decrypted_HS_Reassembly
     (D             : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext     : in Byte_Seq;
      Plain_Len     : in N32;
      Pos           : out N32;
      Decode_Failed : out Boolean)
   with
     Pre =>
       Plaintext'First = 0
       and then Plaintext'Last < IO_Buffer_Capacity
       and then Plain_Len <= N32 (Plaintext'Length),
     Post => Pos <= Plain_Len;

   procedure Dispatch_Completed_Decrypted_Reasm
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plain_Len : in N32;
      Pos       : in out N32;
      Result    : out Action)
   with
     Pre =>
       S.State not in Connected | Closing | Error_State
       and then S.Negotiated_Suite in TLS13_Suite
       and then Plain_Len <= N32'Last
       and then Pos <= Plain_Len
       and then Has_Message (D.Reasm),
     Post =>
       Pos <= Plain_Len
       and then Used (D.Reasm) = 0
       and then S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if Result = OK
                   and then S.State in
                              Wait_Encrypted_Extensions
                              | Wait_Certificate_Request
                              | Wait_Certificate
                              | Wait_Certificate_Verify
                              | Wait_Server_Finished
                 then S.Negotiated_Suite in TLS13_Suite);

   procedure Process_Decrypted_HS_Packed_Messages
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext : in Byte_Seq;
      Plain_Len : in N32;
      Pos       : in out N32;
      Result    : in out Action)
   with
     Pre =>
       S.Negotiated_Suite in TLS13_Suite
       and then S.State in
                  Wait_Encrypted_Extensions
                  | Wait_Certificate_Request
                  | Wait_Certificate
                  | Wait_Certificate_Verify
                  | Wait_Server_Finished
       and then Plaintext'First = 0
       and then Plaintext'Last < IO_Buffer_Capacity
       and then Plain_Len <= N32 (Plaintext'Length)
       and then Pos <= Plain_Len
       and then (if Pos < Plain_Len then Used (D.Reasm) = 0),
     Post =>
       Pos <= Plain_Len
       and then S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if S.State = Client_Finished_Sent
                 then Pos = Plain_Len and then Used (D.Reasm) = 0)
       and then (if Result = OK
                   and then S.State in
                              Wait_Encrypted_Extensions
                              | Wait_Certificate_Request
                              | Wait_Certificate
                              | Wait_Certificate_Verify
                              | Wait_Server_Finished
                 then S.Negotiated_Suite in TLS13_Suite);

   procedure Process_One_Decrypted_HS_Message
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext : in Byte_Seq;
      Plain_Len : in N32;
      Pos       : in out N32;
      Result    : in out Action)
   with
     Pre =>
       Result = OK
       and then S.State in
                  Wait_Encrypted_Extensions
                  | Wait_Certificate_Request
                  | Wait_Certificate
                  | Wait_Certificate_Verify
                  | Wait_Server_Finished
       and then S.Negotiated_Suite in TLS13_Suite
       and then Used (D.Reasm) = 0
       and then Plaintext'First = 0
       and then Plaintext'Last < IO_Buffer_Capacity
       and then Plain_Len <= N32 (Plaintext'Length)
       and then Pos <= N32'Last - 4
       and then Pos + 4 <= Plain_Len,
     Post =>
       Pos <= Plain_Len
       and then S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if S.State = Client_Finished_Sent
                 then Pos = Plain_Len and then Used (D.Reasm) = 0)
       and then (if Result = OK and then Pos < Plain_Len then Used (D.Reasm) = 0)
       and then (if Result = OK
                   and then S.State in
                              Wait_Encrypted_Extensions
                              | Wait_Certificate_Request
                              | Wait_Certificate
                              | Wait_Certificate_Verify
                              | Wait_Server_Finished
                 then
                   Pos > Pos'Old
                   and then S.Negotiated_Suite in TLS13_Suite);

   procedure Handle_Connected_App_Record
     (S : in out Session; Rec : in Records.Parse_Result; Result : out Action)
   with
     Pre  =>
       S.State in Connected | Closing
       and then S.Enc_Level = Level_Application
       and then Auth_Invariant (S)
       and then Policy_Invariant (S)
       and then Key_Invariant (S)
       and then S.App_Data_Len <= Max_Record_Plaintext
       and then S.Warning_Alerts_Recvd <= Max_Warning_Alerts
       and then S.Empty_Records_Recvd <= Max_Empty_Records
       and then Rec.OK
       and then Rec.Content = Records.Content_Application_Data
       and then Rec.Fragment_Len >= 1
       and then Rec.Fragment_Len <= Records.Max_Fragment + Max_Record_Overhead
       and then Rec.Fragment_Pos = Records.Record_Header_Size
       and then Rec.Record_Len >= Rec.Fragment_Pos
       and then Rec.Fragment_Len = Rec.Record_Len - Rec.Fragment_Pos
       and then Rec.Record_Len <= Available (S.Input),
     Post =>
       Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready);
   procedure Set_Traffic_Keys
     (TK : out Traffic_Keys; Secret : in Bytes_48; Suite : in Supported_Suite)
   with Post => TK.Counter = 0 and then TK.Suite = Suite;

   --  Advance the handshake state machine (operates on dereferenced HC).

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

   ----------------------------------------------------------------------------
   --  Extract_ALPN_From_EE  see forward decl above for contract.
   --
   --  All offsets are computed against P, kept invariant by the
   --  outer guard `P + 4 <= Ext_End and P + 4 + E_Len <= Ext_End`
   --  before the inner read. Ext_End is the absolute index just
   --  past the last extension byte; computed once from the 2-byte
   --  ext_total_len read at fixed offset Body+0..1.
   ----------------------------------------------------------------------------
   --  RFC 8446 4.3.1 EncryptedExtensions body: extensions<0..2^16-1>.
   --  Parsed through RecordFlux (Encrypted_Extensions + EE_Extensions).
   --  Two passes preserve the RFC 8446 4.2 precedence the BoGo tests pin:
   --  duplicates (decode_error) are detected across the whole block before
   --  any policy check, then Validate_Server_Ext (E_EE) gates each tag and
   --  Validate_ALPN_Echo_Body reads the ALPN body.
   procedure Extract_ALPN_From_EE
     (Data : in Byte_Seq;
      D    : in SPARKTLS.HS_Pool.HS_Data;
      S    : in out Session;
      OK   : out Boolean;
      Err  : out Error_Code)
   is
      pragma Unreferenced (D);
      package EE      renames RFLX.TLS_Handshake.Encrypted_Extensions;
      package EE_Seq  renames RFLX.TLS_Handshake.EE_Extensions;
      package EE_Elem renames RFLX.TLS_Handshake.EE_Extension;
      package RBT     renames RFLX.RFLX_Builtin_Types;
      use type RBT.Length;
      use type RBT.Bit_Length;
      function Tag_Wire
        (Tg : RFLX.Tls_Extensiontype_Values.TLS_ExtensionType_Values) return Unsigned_16
      is (Unsigned_16 (RFLX.Tls_Extensiontype_Values.To_Base_Integer (Tg)))
      with Pre => (if not Tg.Known then RFLX.Tls_Extensiontype_Values.Valid_TLS_ExtensionType_Values (Tg.Raw));

      Body_Len : constant N32 := N32 (Data'Length) - 4;
      Buf      : RBT.Bytes_Ptr;
      Holder : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
      Ctx      : EE.Context;

      subtype Seen_Range is N32 range 1 .. 32;
      Seen_Tags  : array (Seen_Range) of Unsigned_16 := (others => 0);
      Seen_Count : N32 := 0;
      Dup_Found  : Boolean := False;
      Pol_Err    : Error_Code := No_Error;

      --  Isolates element field extraction + ALPN validation from Pass 1/Pass 2
      --  loop context so EE_Elem.Get_Tag / Get_Data_Length prove immediately.
      procedure Process_EE_Element
        (E       : in EE_Elem.Context;
         HC      : in Handshake_Context;
         ALPN    : in out Hostname_Buf;
         Pol_Err : in out Error_Code)
      with
        Pre =>
          EE_Elem.Has_Buffer (E)
          and then EE_Elem.Well_Formed_Message (E)
      is
         Tg    : constant Unsigned_16 := Tag_Wire (EE_Elem.Get_Tag (E));
         DLen  : constant N32 := N32 (EE_Elem.Get_Data_Length (E));
         V_OK  : Boolean;
         V_Err : Error_Code;
      begin
         Validate_Server_Ext (E_EE, Tg, DLen, HC, V_OK, V_Err);
         if not V_OK then
            Pol_Err := V_Err;
         elsif Tg = 16#0010# then
            --  RFC 7301 ALPN echo: shape check + protocol must be one we
            --  offered. A body under 4 bytes cannot hold
            --  list_len(2)+proto_len(1)+1, so it is decode_error without
            --  reading it.
            if DLen < 4 then
               Pol_Err := Decode_Error;
            else
               declare
                  L     : constant RBT.Index := RBT.Index (DLen);
                  A     : RBT.Bytes (1 .. L);
                  A_OK  : Boolean;
                  A_Err : Error_Code;
               begin
                  EE_Elem.Get_Data (E, A);
                  Validate_ALPN_Echo_Body
                    (Data       => SPARKTLS.RFLX_Bridge.To_NaCl (A),
                     Body_Start => 0,
                     E_Len      => DLen,
                     HC         => HC,
                     ALPN       => ALPN,
                     OK         => A_OK,
                     Err        => A_Err);
                  if not A_OK then
                     Pol_Err := A_Err;
                  end if;
               end;
            end if;
         end if;
      end Process_EE_Element;
   begin
      OK  := True;
      Err := Illegal_Parameter;

      --  The caller (Handle_EE_13) has already checked Data'Length >= 6 and
      --  that the declared extensions length fills the body exactly.
      if Data'Length < 6 then
         return;
      end if;

      SPARKTLS.RFLX_Borrow.Borrow_Read (Data, Data'First + 4, Body_Len, Holder, Buf);
      EE.Initialize
        (Ctx, Buf, Written_Last => RBT.Bit_Length (RBT.Length (Body_Len) * 8));
      EE.Verify_Message (Ctx);

      if not EE.Well_Formed_Message (Ctx) then
         OK  := False;
         Err := Decode_Error;
         EE.Take_Buffer (Ctx, Buf);
         SPARKTLS.RFLX_Borrow.Discard (Buf);
         return;
      end if;

      --  Pass 1: duplicate detection over the whole block.
      if EE.Present (Ctx, EE.F_Extensions) then
         declare
            Exts : EE_Seq.Context;
         begin
            EE.Switch_To_Extensions (Ctx, Exts);
            while EE_Seq.Has_Element (Exts) loop
               pragma Loop_Invariant (EE_Seq.Has_Buffer (Exts));
               pragma Loop_Invariant (EE_Seq.Valid (Exts));
               pragma Loop_Invariant (not EE.Has_Buffer (Ctx));
               pragma Loop_Invariant (EE.Present (Ctx, EE.F_Extensions));
               pragma Loop_Invariant (Ctx.Buffer_First = Exts.Buffer_First);
               pragma Loop_Invariant (Ctx.Buffer_Last = Exts.Buffer_Last);
               pragma Loop_Invariant (Exts.First = EE.Field_First (Ctx, EE.F_Extensions));
               pragma Loop_Invariant (Exts.Last = EE.Field_Last (Ctx, EE.F_Extensions));
               pragma Loop_Invariant (Seen_Count <= 32);
               declare
                  E : EE_Elem.Context;
               begin
                  EE_Seq.Switch (Exts, E);
                  EE_Elem.Verify_Message (E);
                  if EE_Elem.Well_Formed_Message (E) then
                     declare
                        Tg : constant Unsigned_16 := Tag_Wire (EE_Elem.Get_Tag (E));
                     begin
                        for I in 1 .. Seen_Count loop
                           if Seen_Tags (I) = Tg then
                              Dup_Found := True;
                           end if;
                        end loop;
                        if Seen_Count < 32 then
                           Seen_Count := Seen_Count + 1;
                           Seen_Tags (Seen_Count) := Tg;
                        else
                           --  Fail closed so >32 extensions cannot bypass
                           --  duplicate detection (RFC 8446 4.2).
                           Dup_Found := True;
                        end if;
                     end;
                  end if;
                  EE_Seq.Update (Exts, E);
               end;
            end loop;
            EE.Update_Extensions (Ctx, Exts);
         end;
      end if;

      if Dup_Found then
         OK  := False;
         Err := Decode_Error;
         EE.Take_Buffer (Ctx, Buf);
         SPARKTLS.RFLX_Borrow.Discard (Buf);
         return;
      end if;

      --  Pass 2: matrix policy + ALPN echo body.
      if EE.Present (Ctx, EE.F_Extensions) then
         declare
            Exts : EE_Seq.Context;
         begin
            EE.Switch_To_Extensions (Ctx, Exts);
            while Pol_Err = No_Error and then EE_Seq.Has_Element (Exts) loop
               pragma Loop_Invariant (EE_Seq.Has_Buffer (Exts));
               pragma Loop_Invariant (EE_Seq.Valid (Exts));
               pragma Loop_Invariant (not EE.Has_Buffer (Ctx));
               pragma Loop_Invariant (EE.Present (Ctx, EE.F_Extensions));
               pragma Loop_Invariant (Ctx.Buffer_First = Exts.Buffer_First);
               pragma Loop_Invariant (Ctx.Buffer_Last = Exts.Buffer_Last);
               pragma Loop_Invariant (Exts.First = EE.Field_First (Ctx, EE.F_Extensions));
               pragma Loop_Invariant (Exts.Last = EE.Field_Last (Ctx, EE.F_Extensions));
               declare
                  E : EE_Elem.Context;
               begin
                  EE_Seq.Switch (Exts, E);
                  EE_Elem.Verify_Message (E);
                  if EE_Elem.Well_Formed_Message (E) then
                     Process_EE_Element (E, S.HC, S.Negotiated_ALPN, Pol_Err);
                  end if;
                  EE_Seq.Update (Exts, E);
               end;
            end loop;
            --  RFC 8446 4.3.1 / 6.2: the extension list must tile its
            --  declared length; RFLX marks the sequence invalid on a
            --  malformed element and the loop above simply ends. Until
            --  2026-09 that was accepted; the server-side walker got the
            --  same check the same day (TLS-Anvil family C).
            if Pol_Err = No_Error and then not EE_Seq.Valid (Exts) then
               Pol_Err := Decode_Error;
            end if;
            EE.Update_Extensions (Ctx, Exts);
         end;
      end if;

      if Pol_Err /= No_Error then
         OK  := False;
         Err := Pol_Err;
      end if;
      EE.Take_Buffer (Ctx, Buf);
      SPARKTLS.RFLX_Borrow.Discard (Buf);
   end Extract_ALPN_From_EE;

   procedure Handle_EE_13
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Data   : in Byte_Seq;
      Result : out Action)
   with
     Pre =>
       Data'First = 0
       and then Data'Length >= 4
       and then Data'Last < N32'Last - 4
       and then Data'Length <= Transcript_Capacity
       and then S.Negotiated_Suite in TLS13_Suite,
     Post =>
       (if Result = OK then S.Negotiated_Suite in TLS13_Suite)
       and then S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if Result = OK and then S.State = Wait_Server_Finished
                 then S.Auth.PSK_Resumed)
       and then (if Result = Error_Alert then S.State = Error_State)
       and then Result in OK | Has_Output | Error_Alert
       and then Used (D.Reasm) = Used (D.Reasm)'Old;

   procedure Handle_EE_13
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Data   : in Byte_Seq;
      Result : out Action) is
   begin
      Result := OK;
      --  Defense-in-depth: EE only legal in Wait_Encrypted_Extensions.
      if S.State /= Wait_Encrypted_Extensions then
         Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
         return;
      end if;
      if N32 (Data'Length) < 6 then
         Send_HS_Encrypted_Alert (S, D, Decode_Error, Result);
         return;
      end if;
      declare
         Ext_Tot_Decl  : constant N32 :=
           N32 (Data (Data'First + 4)) * 256 + N32 (Data (Data'First + 5));
         Expected_Body : constant N32 := 2 + Ext_Tot_Decl;
      begin
         if N32 (Data'Length) - 4 /= Expected_Body then
            Send_HS_Encrypted_Alert (S, D, Decode_Error, Result);
            return;
         end if;
      end;
      SPARKTLS_Transcript.Append (S.HC.TS, Data);

      declare
         ALPN_OK  : Boolean;
         ALPN_Err : Error_Code;
      begin
         Extract_ALPN_From_EE (Data, D, S, ALPN_OK, ALPN_Err);
         if not ALPN_OK then
            Send_HS_Encrypted_Alert (S, D, ALPN_Err, Result);
            return;
         end if;
      end;

      declare
         Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
           (Role        => Role_Client,
            Version     => TLS_1_3,
            PSK_Resumed => S.HC.Using_PSK,
            others      => <>);
         Old_Lvl : constant Encryption_Level := S.Enc_Level;
         Next_St : Connection_State;
         SM_OK   : Boolean;
      begin
         SPARKTLS.State_Machine.Guard_Transition
           (From       => S.State,
            Event      => SPARKTLS.State_Machine.Ev_Encrypted_Extensions,
            Level      => S.Enc_Level,
            Ctx        => Ctx,
            Reasm_Used => Used (D.Reasm),
            Next       => Next_St,
            OK         => SM_OK);
         if not SM_OK
           or else (if S.HC.Using_PSK
                    then Next_St /= Wait_Server_Finished
                    else Next_St /= Wait_Certificate)
         then
            Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
            return;
         end if;
         SPARKTLS.State_Machine.Lemma_Level_Matches_RFC8446
           (S.State, SPARKTLS.State_Machine.Ev_Encrypted_Extensions, Old_Lvl, Ctx);
         if S.HC.Using_PSK then
            S.Auth.PSK_Resumed := True;
            Set_State (S, Wait_Server_Finished);
         else
            Set_State (S, Wait_Certificate);
         end if;
      end;
   end Handle_EE_13;

   --  RFC 8446 4.3.2 client-side CertificateRequest handler. Body
   --  length-validation (ctx_len(1) + ctx + ext_len(2) + extensions),
   --  per-RFC-4.2 extension-policy gating, signature_algorithms
   --  required, picks a compatible S.HC.Negotiated_Sig_Algo.
   procedure Handle_CertReq_13
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Data   : in Byte_Seq;
      Result : out Action)
   with
     --  The facts Handle_EE_13 requires; Process_Handshake_Message's Pre
     --  establishes them for every arm. They bound Body_Len for Borrow_Read and
     --  Initialize (Written_Last) and keep Data'First + 4 in range.
     Pre =>
       S.State not in Connected | Closing | Error_State
       and then Data'First = 0
       and then Data'Length >= 4
       and then Data'Last < N32'Last - 4
       and then Data'Length <= Transcript_Capacity,
     --  What Process_Handshake_Message's Post restates: every exit is OK or an
     --  alert (Send_HS_Encrypted_Alert publishes Has_Output | Error_Alert).
     Post =>
       Result in OK | Has_Output | Error_Alert
       and then S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if Result = Error_Alert then S.State = Error_State)
       --  Frame: the suite is never written here (the alert helper pins it), so
       --  the dispatcher keeps its TLS13_Suite fact across this arm.
       and then S.Negotiated_Suite = S.Negotiated_Suite'Old
       and then Used (D.Reasm) = Used (D.Reasm)'Old
   is
      package CR_M   renames RFLX.TLS_Handshake.Certificate_Request;
      package CR_Seq renames RFLX.TLS_Handshake.CR_Extensions;
      package CR_El  renames RFLX.TLS_Handshake.CR_Extension;
      package RBT    renames RFLX.RFLX_Builtin_Types;
      use type RBT.Length;
      use type RBT.Bit_Length;
      package SA_M   renames RFLX.TLS_Handshake.Signature_Algorithms;
      package CA_M   renames RFLX.TLS_Handshake.Certificate_Authorities;
      package DN_Seq renames RFLX.TLS_Handshake.Distinguished_Names;
      package DN_El  renames RFLX.TLS_Handshake.Distinguished_Name;
      use type RBT.Index;
      function Tag_Wire
        (Tg : RFLX.Tls_Extensiontype_Values.TLS_ExtensionType_Values) return Unsigned_16
      is (Unsigned_16 (RFLX.Tls_Extensiontype_Values.To_Base_Integer (Tg)))
      with Pre => (if not Tg.Known then RFLX.Tls_Extensiontype_Values.Valid_TLS_ExtensionType_Values (Tg.Raw));

      Body_Len : constant N32 := N32 (Data'Length) - 4;
      Buf      : RBT.Bytes_Ptr;
      Holder : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
      Ctx      : CR_M.Context;

      Picked    : Maybe_Sig_Scheme := Scheme_None;
      Sig_Found : Boolean := False;
      Fail_Err  : Error_Code := No_Error;
      --  Where the signature_algorithms list and the certificate_authorities
      --  list sit in the message body, for the selector: 1-based body byte
      --  index of the first list byte, and the list length. Both come from the
      --  RecordFlux field positions; the loop invariant keeps every recorded
      --  window inside the body (Start + Cnt - 1 <= Body_Len).
      subtype Body_Pos is N32 range 1 .. Max_HS_Msg;
      SA_Start : N32 := 1;
      SA_Cnt   : N32 := 0;
      CA_Start : N32 := 1;
      CA_Cnt   : N32 := 0;
      CA_Found : Boolean := False;
   begin
      Result := OK;
      if S.HC.Using_PSK then
         Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
         return;
      end if;

      --  Empty body: nothing for RecordFlux to verify, and Borrow_Read needs a
      --  non-empty window. Same alert as the not-well-formed path below.
      if Data'Length < 5 then
         Send_HS_Encrypted_Alert (S, D, Decode_Error, Result);
         return;
      end if;

      SPARKTLS.RFLX_Borrow.Borrow_Read (Data, Data'First + 4, Body_Len, Holder, Buf);
      CR_M.Initialize
        (Ctx, Buf, Written_Last => RBT.Bit_Length (RBT.Length (Body_Len) * 8));
      CR_M.Verify_Message (Ctx);

      if not CR_M.Well_Formed_Message (Ctx)
        or else CR_M.Message_Last (Ctx) /= RBT.Bit_Length (RBT.Length (Body_Len) * 8)
      then
         CR_M.Take_Buffer (Ctx, Buf);
         SPARKTLS.RFLX_Borrow.Discard (Buf);
         Send_HS_Encrypted_Alert (S, D, Decode_Error, Result);
         return;
      end if;

      --  RFC 8446 4.3.2: in a handshake CertificateRequest the
      --  certificate_request_context MUST be empty.
      if N32 (CR_M.Get_Certificate_Request_Context_Length (Ctx)) /= 0 then
         CR_M.Take_Buffer (Ctx, Buf);
         SPARKTLS.RFLX_Borrow.Discard (Buf);
         Send_HS_Encrypted_Alert (S, D, Decode_Error, Result);
         return;
      end if;

      SPARKTLS_Transcript.Append (S.HC.TS, Data);
      S.HC.Cert_Request_Received := True;

      --  Walk the extensions through RecordFlux. The two bodies the selector
      --  needs (signature_algorithms, certificate_authorities) are validated
      --  through the spec's own message types over a second read-only view of
      --  exactly their bytes, and recorded as windows into the body; nothing is
      --  re-parsed by hand.
      if CR_M.Present (Ctx, CR_M.F_Extensions) then
         declare
            Exts          : CR_Seq.Context;
            subtype CR_Seen_Range is N32 range 1 .. 32;
            CR_Seen_Tags  : array (CR_Seen_Range) of Unsigned_16 := (others => 0);
            CR_Seen_Count : N32 := 0;
         begin
            CR_M.Switch_To_Extensions (Ctx, Exts);
            while Fail_Err = No_Error and then CR_Seq.Has_Element (Exts) loop
               pragma Loop_Invariant (CR_Seq.Has_Buffer (Exts));
               pragma Loop_Invariant (CR_Seq.Valid (Exts));
               pragma Loop_Invariant (not CR_M.Has_Buffer (Ctx));
               pragma Loop_Invariant (CR_M.Present (Ctx, CR_M.F_Extensions));
               pragma Loop_Invariant (Ctx.Buffer_First = Exts.Buffer_First);
               pragma Loop_Invariant (Ctx.Buffer_Last = Exts.Buffer_Last);
               pragma Loop_Invariant (Exts.First = CR_M.Field_First (Ctx, CR_M.F_Extensions));
               pragma Loop_Invariant (Exts.Last = CR_M.Field_Last (Ctx, CR_M.F_Extensions));
               --  The context spans exactly the body, and every recorded
               --  window lies inside it.
               pragma Loop_Invariant (Ctx.Buffer_Last = RBT.Index (Body_Len));
               pragma Loop_Invariant (SA_Start + SA_Cnt - 1 <= Body_Len);
               pragma Loop_Invariant (CA_Start + CA_Cnt - 1 <= Body_Len);
               pragma Loop_Invariant (CR_Seen_Count <= 32);
               declare
                  E : CR_El.Context;
               begin
                  CR_Seq.Switch (Exts, E);
                  CR_El.Verify_Message (E);
                  if CR_El.Well_Formed_Message (E) then
                     pragma Assert (CR_El.Message_Last (E) <= E.Last);
                     pragma Assert (RFLX.RFLX_Types.To_Index (E.Last) <= E.Buffer_Last);
                     pragma Assert (E.Buffer_Last = RBT.Index (Body_Len));
                     declare
                        Tag   : constant Unsigned_16 := Tag_Wire (CR_El.Get_Tag (E));
                        E_Len : constant N32 := N32 (CR_El.Get_Data_Length (E));
                        Dup   : Boolean := False;
                        V_OK  : Boolean;
                        V_Err : Error_Code;
                     begin
                        --  RFC 8446 4.2: each extension type MUST appear at
                        --  most once in CertificateRequest.extensions.
                        for I in 1 .. CR_Seen_Count loop
                           if CR_Seen_Tags (I) = Tag then
                              Dup := True;
                           end if;
                        end loop;
                        if Dup then
                           Fail_Err := Decode_Error;
                        elsif CR_Seen_Count < 32 then
                           CR_Seen_Count := CR_Seen_Count + 1;
                           CR_Seen_Tags (CR_Seen_Count) := Tag;
                        else
                           Fail_Err := Decode_Error;
                        end if;
                        if Fail_Err = No_Error then
                           Validate_Server_Ext (E_CR, Tag, E_Len, S.HC, V_OK, V_Err);
                           if not V_OK then
                              Fail_Err := V_Err;
                           elsif (Tag = 16#000D# and then E_Len >= 4)
                             or else (Tag = 16#002F# and then E_Len >= 2)
                           then
                           --  The extension body as a window of the message
                           --  body: buffer bytes Off .. Off_Last (1-based), i.e.
                           --  Data (Data'First + 3 + Off .. Data'First + 3 + Off_Last).
                           --  Data is the last field of CR_Extension, so its end
                           --  is the message end, which the context keeps inside
                           --  the buffer.
                           declare
                              Off      : constant Body_Pos :=
                                Body_Pos (RFLX.RFLX_Types.To_Index (CR_El.Field_First (E, CR_El.F_Data)));
                              Off_Last : constant Body_Pos :=
                                Body_Pos (RFLX.RFLX_Types.To_Index (CR_El.Message_Last (E)));
                           begin
                              pragma Assert (Off_Last <= Body_Len);
                              if Off <= Off_Last then
                                 declare
                                    Win_Len  : constant N32 := Off_Last - Off + 1;
                                    Win_Bits : constant RBT.Bit_Length :=
                                      RBT.Bit_Length (RBT.Length (Win_Len) * 8);
                                    H2 : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
                                    B2 : RBT.Bytes_Ptr;
                                 begin
                                    SPARKTLS.RFLX_Borrow.Borrow_Read
                                      (Data, Data'First + 3 + Off, Win_Len, H2, B2);
                                    if Tag = 16#000D# then
                                       --  RFC 8446 4.2.3: 16-bit list length, then
                                       --  the list; the list is exactly the rest of
                                       --  the body. Anything else leaves Sig_Found
                                       --  clear, which is decode_error below.
                                       declare
                                          SC : SA_M.Context;
                                       begin
                                          SA_M.Initialize (SC, B2, Written_Last => Win_Bits);
                                          SA_M.Verify_Message (SC);
                                          if SA_M.Well_Formed_Message (SC)
                                            and then SA_M.Message_Last (SC) = Win_Bits
                                          then
                                             Sig_Found := True;
                                             SA_Start  := Off + 2;
                                             SA_Cnt    := Win_Len - 2;
                                             Picked :=
                                               Handshake.Pick_Sig_Algo_With_Prefs
                                                 (Data (Data'First + 3 + SA_Start
                                                        .. Data'First + 2 + SA_Start + SA_Cnt),
                                                  S.HC.Cfg.Local.Sign_Algo,
                                                  S.HC.Cfg.Sign_Sig_Algos,
                                                  S.HC.Cfg.Sign_Sig_Algo_Count);
                                          end if;
                                          SA_M.Take_Buffer (SC, B2);
                                       end;
                                    else
                                       --  RFC 8446 4.2.4: 16-bit list length, then
                                       --  DistinguishedName<1..2^16-1> entries filling
                                       --  the body exactly. Any shape fault is
                                       --  decode_error.
                                       declare
                                          CC  : CA_M.Context;
                                          Bad : Boolean := False;
                                       begin
                                          CA_M.Initialize (CC, B2, Written_Last => Win_Bits);
                                          CA_M.Verify_Message (CC);
                                          if not CA_M.Well_Formed_Message (CC)
                                            or else CA_M.Message_Last (CC) /= Win_Bits
                                          then
                                             Bad := True;
                                          elsif CA_M.Present (CC, CA_M.F_Authorities) then
                                             declare
                                                DNs : DN_Seq.Context;
                                             begin
                                                CA_M.Switch_To_Authorities (CC, DNs);
                                                while not Bad and then DN_Seq.Has_Element (DNs) loop
                                                   pragma Loop_Invariant (DN_Seq.Has_Buffer (DNs));
                                                   pragma Loop_Invariant (DN_Seq.Valid (DNs));
                                                   pragma Loop_Invariant (not CA_M.Has_Buffer (CC));
                                                   pragma Loop_Invariant
                                                     (CA_M.Present (CC, CA_M.F_Authorities));
                                                   pragma Loop_Invariant (CC.Buffer_First = DNs.Buffer_First);
                                                   pragma Loop_Invariant (CC.Buffer_Last = DNs.Buffer_Last);
                                                   pragma Loop_Invariant
                                                     (DNs.First = CA_M.Field_First (CC, CA_M.F_Authorities));
                                                   pragma Loop_Invariant
                                                     (DNs.Last = CA_M.Field_Last (CC, CA_M.F_Authorities));
                                                   declare
                                                      DN : DN_El.Context;
                                                   begin
                                                      DN_Seq.Switch (DNs, DN);
                                                      DN_El.Verify_Message (DN);
                                                      if not DN_El.Well_Formed_Message (DN) then
                                                         Bad := True;
                                                      end if;
                                                      DN_Seq.Update (DNs, DN);
                                                   end;
                                                end loop;
                                                CA_M.Update_Authorities (CC, DNs);
                                             end;
                                          end if;
                                          CA_M.Take_Buffer (CC, B2);
                                          if Bad then
                                             Fail_Err := Decode_Error;
                                          else
                                             CA_Found := True;
                                             CA_Start := Off + 2;
                                             CA_Cnt   := Win_Len - 2;
                                          end if;
                                       end;
                                    end if;
                                    SPARKTLS.RFLX_Borrow.Discard (B2);
                                 end;
                              end if;
                           end;
                           end if;
                        end if;
                     end;
                  end if;
                  CR_Seq.Update (Exts, E);
               end;
            end loop;
            --  RFC 8446 4.3.2: as for EncryptedExtensions, a malformed
            --  extension element is decode_error, not silence.
            if Fail_Err = No_Error and then not CR_Seq.Valid (Exts) then
               Fail_Err := Decode_Error;
            end if;
            CR_M.Update_Extensions (Ctx, Exts);
         end;
      end if;

      CR_M.Take_Buffer (Ctx, Buf);
      SPARKTLS.RFLX_Borrow.Discard (Buf);

      if Fail_Err /= No_Error then
         Send_HS_Encrypted_Alert (S, D, Fail_Err, Result);
         return;
      end if;

      --  RFC 5246 7.4.4 / RFC 8446 4.3.2 credential selection: the peer's
      --  certificate_authorities and signature_algorithms, as the wire lists.
      if S.HC.Cfg.Select_Client_Identity /= null then
         declare
            Picked_Id : constant Maybe_Identity_Access :=
              S.HC.Cfg.Select_Client_Identity
                ((if CA_Found
                  then Data (Data'First + 3 + CA_Start .. Data'First + 2 + CA_Start + CA_Cnt)
                  else Byte_Seq'(1 .. 0 => 0)),
                 (if Sig_Found
                  then Data (Data'First + 3 + SA_Start .. Data'First + 2 + SA_Start + SA_Cnt)
                  else Byte_Seq'(1 .. 0 => 0)),
                 Byte_Seq'(1 .. 0 => 0));
         begin
            if Picked_Id = null then
               S.HC.Cfg.Local := No_Identity'Access;
            elsif Picked_Id.Has_Identity
              and then Identity_Valid (Picked_Id.all)
              and then Identity_Can_Sign (Picked_Id.all, S.HC.Cfg.Sign)
              and then Identity_Key_Allowed
                         (Picked_Id.all, S.HC.Cfg.Algorithms, S.HC.Cfg.Min_RSA_Bits)
              and then (S.HC.Cfg.PQ_Policy = PQ_Preferred
                        or else (if S.HC.Cfg.PQ_Policy = PQ_Pure_Only
                                 then Identity_Chain_Is_Pure_PQ (Picked_Id.all)
                                 else Is_PQ_Signing_Algo (Picked_Id.Sign_Algo)))
            then
               S.HC.Cfg.Local := Valid_Identity_Access (Picked_Id);
            else
               Send_HS_Encrypted_Alert (S, D, Internal_Error, Result);
               return;
            end if;
            if Sig_Found then
               Picked :=
                 Handshake.Pick_Sig_Algo_With_Prefs
                   (Data (Data'First + 3 + SA_Start .. Data'First + 2 + SA_Start + SA_Cnt),
                    S.HC.Cfg.Local.Sign_Algo,
                    (if S.HC.Cfg.Local.Sign_Pref_Count > 0
                     then S.HC.Cfg.Local.Sign_Prefs else S.HC.Cfg.Sign_Sig_Algos),
                    (if S.HC.Cfg.Local.Sign_Pref_Count > 0
                     then S.HC.Cfg.Local.Sign_Pref_Count else S.HC.Cfg.Sign_Sig_Algo_Count));
            end if;
         end;
      end if;

      if not Sig_Found then
         Send_HS_Encrypted_Alert (S, D, Decode_Error, Result);
         return;
      end if;

      if Picked /= Scheme_None
        and then not Sig_Scheme_Allowed_For_PQ (S.HC.Cfg.PQ_Policy, Picked)
      then
         Picked := Scheme_None;
      end if;

      if S.HC.Cfg.Local.Has_Identity and then Picked /= Scheme_None then
         if Identity_Chain_Is_Pure_PQ (S.HC.Cfg.Local.all)
           and then Is_PQ_Sig_Scheme (Picked)
         then
            S.HC.Local_PQ_Auth := PQ_Auth_Pure;
         elsif Is_PQ_Signing_Algo (S.HC.Cfg.Local.Sign_Algo)
           and then Is_PQ_Sig_Scheme (Picked)
         then
            S.HC.Local_PQ_Auth := PQ_Auth_Hybrid;
         else
            S.HC.Local_PQ_Auth := PQ_Auth_None;
         end if;
      else
         S.HC.Local_PQ_Auth := PQ_Auth_None;
      end if;

      S.HC.Negotiated_Sig_Algo := Picked;
   end Handle_CertReq_13;

   --  Revocation verdict for the validated leaf (RFC 6960 stapled OCSP,
   --  RFC 5280 CRLs) under Config's policy; maps a failure to the alert
   --  code and the error state. Kept out of Handle_Cert_13 so that
   --  handler's frame postcondition stays within budget.
   procedure Check_Revocation_13
     (S       : in out Session;
      D       : in SPARKTLS.HS_Pool.HS_Data;
      Cert_X  : in X509.Byte_Seq;
      Verdict : in Chain_Verdict;
      Result  : out Action)
   with
     Pre  =>
       Cert_X'First = 0
       and then Cert_X'Last < X509.N32 (Max_Cert_DER)
       and then X509.Spans_Valid (D.Peer_Leaf.Cert, Cert_X'Last)
       and then S.HC.Cfg.Trust /= null
       and then S.HC.Cfg.Get_Time /= null
       and then Verdict.Result = Valid
       and then Verdict.Anchor_Index < S.HC.Cfg.Trust.Root_Count
       and then S.HC.Cfg.Trust.Roots (Verdict.Anchor_Index).Present
       and then Verdict.Int_Path_Len <= Max_Validated_Chain_Ints
       and then (for all K in 0 .. Verdict.Int_Path_Len - 1 =>
                   Verdict.Int_Path (K) < D.Peer_Int_Count
                   and then D.Peer_Ints (Verdict.Int_Path (K)).Present),
     Post =>
       S.Negotiated_Suite = S.Negotiated_Suite'Old
       and then Result in OK | Error_Alert
       and then (if Result = OK
                 then
                   S.State = S.State'Old
                   and then S.Client_App = S.Client_App'Old
                   and then S.HC.Cfg.Trust /= null
                   and then Verdict.Anchor_Index < S.HC.Cfg.Trust.Root_Count
                   and then S.HC.Cfg.Trust.Roots (Verdict.Anchor_Index).Present
                 else S.State = Error_State);

   procedure Check_Revocation_13
     (S       : in out Session;
      D       : in SPARKTLS.HS_Pool.HS_Data;
      Cert_X  : in X509.Byte_Seq;
      Verdict : in Chain_Verdict;
      Result  : out Action)
   is
      Rev : SPARKTLS.Revocation.Decision;
   begin
      Result := OK;
      SPARKTLS.Revocation.Evaluate
        (Policy              => S.HC.Cfg.Revocation,
         Staple_Asked        => S.HC.Cfg.Request_OCSP_Staple,
         Allow_SHA1          => S.HC.Cfg.Allow_SHA1_CertID,
         Skew_Seconds        => S.HC.Cfg.Revocation_Skew_Seconds,
         CRLs                => S.HC.Cfg.CRLs,
         Now                 => S.HC.Cfg.Get_Time.all,
         Leaf_DER            => Cert_X,
         Leaf                => D.Peer_Leaf.Cert,
         Ints                => D.Peer_Ints,
         Int_Count           => D.Peer_Int_Count,
         Roots               => S.HC.Cfg.Trust.Roots,
         Root_Count          => S.HC.Cfg.Trust.Root_Count,
         Stapled             => D.Stapled_OCSP,
         Stapled_Len         => D.Stapled_OCSP_Len,
         Stapled_Too_Big     => D.Stapled_Too_Big,
         PQ_Policy           => S.HC.Cfg.PQ_Policy,
         Use_Validated_Chain => True,
         Validated_Anchor    => Verdict.Anchor_Index,
         Validated_Ints      => Verdict.Int_Path,
         Validated_Int_Len   => Verdict.Int_Path_Len,
         Min_RSA_Bits        => S.HC.Cfg.Min_RSA_Bits,
         Verdict             => Rev);
      case Rev is
         when SPARKTLS.Revocation.Proceed =>
            null;
         when SPARKTLS.Revocation.Fail_Revoked =>
            Enter_Error_State (S, Certificate_Revoked);
            Result := Error_Alert;
         when SPARKTLS.Revocation.Fail_Bad_Status =>
            Enter_Error_State (S, Bad_Certificate_Status_Response);
            Result := Error_Alert;
         when SPARKTLS.Revocation.Fail_No_Evidence =>
            Enter_Error_State (S, Bad_Certificate);
            Result := Error_Alert;
      end case;
   end Check_Revocation_13;

   --  RFC 8446 4.4.2 client-side Certificate handler. Parses chain
   --  via Parse_Certificate_Chain_13, runs hostname binding (RFC 6125
   --  6.4) and trust-chain validation, transitions to
   --  Wait_Certificate_Verify.
   procedure Handle_Cert_13
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Data   : in Byte_Seq;
      Result : out Action)
   with
     Pre =>
       S.State = Wait_Certificate
       and then Data'First = 0
       and then Data'Length >= 4
       and then Data'Last < N32'Last - 4
       and then Data'Length <= Transcript_Capacity
       and then S.Negotiated_Suite in TLS13_Suite,
     Post =>
       (if S.State /= Error_State
        then
          S.Client_App = S.Client_App'Old
          and then S.Negotiated_Suite in TLS13_Suite)
       and then S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if Result = Error_Alert then S.State = Error_State)
       and then Result in OK | Has_Output | Error_Alert
       and then Used (D.Reasm) = Used (D.Reasm)'Old;

   procedure Handle_Cert_13
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Data   : in Byte_Seq;
      Result : out Action)
   is
      Saved_Client_App : constant Traffic_Keys := S.Client_App
      with Ghost;
      Saved_Reasm_Used : constant HS_Msg_Len := Used (D.Reasm)
      with Ghost;
   begin
      Result := OK;
      if S.HC.Using_PSK then
         Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
         return;
      end if;
      if Data'Length >= 8 then
         declare
            Ctx_Len_D : constant N32 := N32 (Data (Data'First + 4));
            List_Off  : constant N32 := Data'First + 5 + Ctx_Len_D;
            Body_OK   : Boolean := False;
         begin
            if List_Off + 2 <= Data'Last then
               declare
                  List_Len_D : constant N32 :=
                    N32 (Data (List_Off)) * 65536 + N32 (Data (List_Off + 1)) * 256
                    + N32 (Data (List_Off + 2));
                  Expected   : constant N32 := 1 + Ctx_Len_D + 3 + List_Len_D;
               begin
                  Body_OK := N32 (Data'Length) - 4 = Expected;
               end;
            end if;
            if not Body_OK then
               Send_HS_Encrypted_Alert (S, D, Decode_Error, Result);
               return;
            end if;
         end;
      end if;
      SPARKTLS_Transcript.Append (S.HC.TS, Data);

      --  A fresh Certificate message: forget any earlier staple.
      D.Stapled_OCSP_Len := 0;
      D.Stapled_Too_Big  := False;

      declare
         Parse_OK  : Boolean;
         Parse_Err : Error_Code;
      begin
         Handshake.TLS13.Parse_Certificate_Chain_13
           (HC                     => S.HC,
            D                      => D,
            HS_Msg                 => Data,
            Reject_Cert_Extensions => True,
            Want_Staple            => S.HC.Cfg.Request_OCSP_Staple,
            OK                     => Parse_OK,
            Err                    => Parse_Err);
         if not Parse_OK then
            Send_HS_Encrypted_Alert (S, D, Parse_Err, Result);
            return;
         end if;
      end;

      --  Stapled OCSP observer (RFC 8446 4.4.2.1): what arrived, before
      --  any verdict.
      if S.HC.Cfg.Observe_Staple /= null then
         if D.Stapled_OCSP_Len > 0 then
            S.HC.Cfg.Observe_Staple
              (D.Stapled_OCSP (0 .. D.Stapled_OCSP_Len - 1), D.Stapled_Too_Big);
         elsif D.Stapled_Too_Big then
            S.HC.Cfg.Observe_Staple (D.Stapled_OCSP (1 .. 0), True);
         end if;
      end if;

      --  Application verdict on the staple (Config.Verify_Staple), whenever
      --  we asked for one; Present = False when nothing usable arrived.
      if S.HC.Cfg.Request_OCSP_Staple and then S.HC.Cfg.Verify_Staple /= null then
         declare
            Accepted : Boolean;
         begin
            if D.Stapled_OCSP_Len > 0 then
               Accepted :=
                 S.HC.Cfg.Verify_Staple (D.Stapled_OCSP (0 .. D.Stapled_OCSP_Len - 1), True);
            else
               Accepted := S.HC.Cfg.Verify_Staple (D.Stapled_OCSP (1 .. 0), False);
            end if;
            if not Accepted then
               Send_HS_Encrypted_Alert (S, D, Bad_Certificate_Status_Response, Result);
               return;
            end if;
         end;
      end if;

      if S.HC.Cfg.Server_Name.Len > 0
        and then not S.HC.Cfg.Skip_Hostname_Verify
        and then D.Peer_Leaf.Present
      then
         pragma Assert (X509.Spans_Valid (D.Peer_Leaf.Cert, D.Peer_Leaf.DER_Len - 1));
         declare
            Cert_DER_Len_C : constant N32 := N32 (D.Peer_Leaf.DER_Len);
            Cert_X         : X509.Byte_Seq (0 .. X509.N32 (Cert_DER_Len_C) - 1) := (others => 0);
         begin
            for I in N32 range 0 .. Cert_DER_Len_C - 1 loop
               Cert_X (X509.N32 (I)) := D.Peer_Leaf.DER (X509.N32 (I));
            end loop;
            if not X509.Matches_Hostname
                     (D.Peer_Leaf.Cert,
                      Cert_X,
                      S.HC.Cfg.Server_Name.Data (1 .. S.HC.Cfg.Server_Name.Len))
            then
               Send_HS_Encrypted_Alert (S, D, Bad_Certificate, Result);
               return;
            end if;
         end;
      end if;

      --  Under PQ_Required / PQ_Pure_Only, even with Skip_Verify enabled,
      --  the peer leaf certificate MUST carry an ML-DSA public key (and
      --  under PQ_Pure_Only, an ML-DSA issuer signature as well).
      if S.HC.Cfg.PQ_Policy /= PQ_Preferred and then D.Peer_Leaf.Present then
         if not X509.Is_Post_Quantum_Algorithm (X509.PK_Algorithm (D.Peer_Leaf.Cert))
           or else (S.HC.Cfg.PQ_Policy = PQ_Pure_Only
                    and then not X509.Is_Post_Quantum_Algorithm
                                   (X509.Sig_Algorithm (D.Peer_Leaf.Cert)))
         then
            Send_HS_Encrypted_Alert (S, D, Bad_Certificate, Result);
            return;
         end if;
      end if;

      if D.Peer_Leaf.Present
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

      pragma Assert_And_Cut
        (Result = OK
         and then S.Client_App = Saved_Client_App
         and then S.Negotiated_Suite in TLS13_Suite
         and then S.State = Wait_Certificate
         and then Used (D.Reasm) = Saved_Reasm_Used);

      if not S.HC.Cfg.Skip_Verify and then D.Peer_Leaf.Present then
         if S.HC.Cfg.Trust = null or else S.HC.Cfg.Get_Time = null then
            Send_HS_Encrypted_Alert (S, D, Bad_Certificate, Result);
            return;
         end if;
         pragma Assert (X509.Spans_Valid (D.Peer_Leaf.Cert, D.Peer_Leaf.DER_Len - 1));
         declare
            Cert_DER_Len_Const : constant N32 := N32 (D.Peer_Leaf.DER_Len);
            Cert_X             : X509.Byte_Seq (0 .. X509.N32 (Cert_DER_Len_Const) - 1) :=
              (others => 0);
            Verdict            : Chain_Verdict;
         begin
            for I in N32 range 0 .. Cert_DER_Len_Const - 1 loop
               Cert_X (X509.N32 (I)) := D.Peer_Leaf.DER (X509.N32 (I));
            end loop;
            Verdict :=
              Validate_Chain_Anchored
                (Leaf_DER     => Cert_X,
                 Leaf         => D.Peer_Leaf.Cert,
                 Ints         => D.Peer_Ints,
                 Int_Count    => D.Peer_Int_Count,
                 Roots        => S.HC.Cfg.Trust.Roots,
                 Root_Count   => S.HC.Cfg.Trust.Root_Count,
                 Now          => S.HC.Cfg.Get_Time.all,
                 Hostname     => S.HC.Cfg.Server_Name.Data (1 .. S.HC.Cfg.Server_Name.Len),
                 Purpose      => S.HC.Cfg.Verify_Purpose,
                 Mode         => S.HC.Cfg.Verify_Mode,
                 Min_RSA_Bits => S.HC.Cfg.Min_RSA_Bits,
                 PQ_Policy    => S.HC.Cfg.PQ_Policy);
            --  Application veto (Config.Verify_Peer): consulted only after
            --  the core accepted the chain, never when Skip_Verify is set.
            if Verdict.Result /= Valid then
               Send_HS_Encrypted_Alert (S, D, Bad_Certificate, Result);
               return;
            end if;
            if S.HC.Cfg.Verify_Peer /= null then
               declare
                  Anchor_Len : constant X509.N32 :=
                    S.HC.Cfg.Trust.Roots (Verdict.Anchor_Index).DER_Len;
               begin
                  if Anchor_Len = 0
                    or else Anchor_Len > X509.N32 (Max_Cert_DER)
                    or else not S.HC.Cfg.Verify_Peer
                                  (Cert_X,
                                   D.Peer_Leaf.Cert,
                                   D.Peer_Ints,
                                   D.Peer_Int_Count,
                                   S.HC.Cfg.Trust.Roots (Verdict.Anchor_Index).DER
                                     (0 .. Anchor_Len - 1),
                                   S.HC.Cfg.Trust.Roots (Verdict.Anchor_Index).Cert,
                                   S.HC.Cfg.Server_Name.Data (1 .. S.HC.Cfg.Server_Name.Len),
                                   S.HC.Cfg.Verify_Purpose)
                  then
                     Send_HS_Encrypted_Alert (S, D, Certificate_Unknown, Result);
                     return;
                  end if;
               end;
            end if;

            --  Revocation (stapled OCSP, then configured CRLs), after the
            --  core and the application hook accepted the chain.
            Check_Revocation_13 (S, D, Cert_X, Verdict, Result);
            if Result /= OK then
               --  Check_Revocation_13 only records the verdict; put the
               --  alert on the wire (RFC 8446 6.2) under the handshake key.
               Send_HS_Encrypted_Alert (S, D, S.Last_Error, Result);
               return;
            end if;
            pragma Assert (S.Client_App = Saved_Client_App);

            --  Record exact chain PQ provenance for PSK resumption tickets.
            if X509.Is_Post_Quantum_Algorithm (X509.PK_Algorithm (D.Peer_Leaf.Cert)) then
               declare
                  Chain_Pure : Boolean :=
                    X509.Is_Post_Quantum_Algorithm (X509.Sig_Algorithm (D.Peer_Leaf.Cert))
                    and then X509.Is_Post_Quantum_Algorithm
                               (X509.PK_Algorithm (S.HC.Cfg.Trust.Roots (Verdict.Anchor_Index).Cert))
                    and then X509.Is_Post_Quantum_Algorithm
                               (X509.Sig_Algorithm (S.HC.Cfg.Trust.Roots (Verdict.Anchor_Index).Cert));
               begin
                  for K in 0 .. Verdict.Int_Path_Len - 1 loop
                     pragma Loop_Invariant (S.Client_App = Saved_Client_App);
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
            S.Auth.Cert_Chain_Verified := True;
         end;
      end if;

      pragma Assert_And_Cut
        (Result = OK
         and then S.Client_App = Saved_Client_App
         and then S.Negotiated_Suite in TLS13_Suite
         and then S.State = Wait_Certificate
         and then Used (D.Reasm) = Saved_Reasm_Used);
      declare
         Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
           (Role        => Role_Client,
            Version     => TLS_1_3,
            PSK_Resumed => S.HC.Using_PSK,
            others      => <>);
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
         if not SM_OK or else Next_St /= Wait_Certificate_Verify then
            Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
            return;
         end if;
         SPARKTLS.State_Machine.Lemma_Level_Matches_RFC8446
           (S.State, SPARKTLS.State_Machine.Ev_Certificate, Old_Lvl, Ctx);
      end;
      Set_State (S, Wait_Certificate_Verify);
   end Handle_Cert_13;

   --  RFC 8446 4.4.3 client-side CertificateVerify handler.
   --  Re-hashes the transcript (suite-dependent), verifies the
   --  signature over the canonical CV content, transitions to
   --  Wait_Server_Finished. Also enforces RFC 8446 4.2.3 (no
   --  rsa_pkcs1_* in TLS 1.3) and RFC 8446 4.4.2.2 (leaf
   --  keyUsage=digitalSignature).
   procedure Handle_CV_13
     (S       : in out Session;
      D       : in out SPARKTLS.HS_Pool.HS_Data;
      Data    : in Byte_Seq;
      Msg_Len : in N32;
      Result  : out Action)
   with
     Pre =>
       S.State = Wait_Certificate_Verify
       and then Data'First = 0
       and then Data'Length >= 4
       and then Data'Last < N32'Last - 4
       and then Data'Length <= Transcript_Capacity
       and then Msg_Len <= N32 (Data'Length) - 4
       and then True
       and then S.Negotiated_Suite in
                  Suite_AES_128_GCM_SHA256
                  | Suite_AES_256_GCM_SHA384
                  | Suite_CHACHA20_POLY1305_SHA256,
     Post =>
       (if S.State /= Error_State
        then
          S.Negotiated_Suite in
                     Suite_AES_128_GCM_SHA256
                     | Suite_AES_256_GCM_SHA384
                     | Suite_CHACHA20_POLY1305_SHA256)
       and then S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if Result = OK and then S.State = Wait_Server_Finished
                 then S.Auth.Cert_Verify_Valid
                   and then S.Negotiated_Sig_Scheme /= Scheme_None)
       and then (if Result = Error_Alert then S.State = Error_State)
       and then Result in OK | Has_Output | Error_Alert
       and then Used (D.Reasm) = Used (D.Reasm)'Old;

   procedure Handle_CV_13
     (S       : in out Session;
      D       : in out SPARKTLS.HS_Pool.HS_Data;
      Data    : in Byte_Seq;
      Msg_Len : in N32;
      Result  : out Action) is
   begin
      Result := OK;
      if Data'Length >= 8 then
         declare
            Sig_Len : constant N32 :=
              N32 (Data (Data'First + 6)) * 256 + N32 (Data (Data'First + 7));
         begin
            if N32 (Data'Length) - 4 /= 4 + Sig_Len then
               Send_HS_Encrypted_Alert (S, D, Decode_Error, Result);
               return;
            end if;
         end;
      end if;
      declare
         H_Len   : constant N32 := Hash_Len (S.HC.Neg);
         CV_Hash : Byte_Seq (0 .. H_Len - 1);
      begin
         --  Dispatch on the type-derived hash width (#117): the
         --  384 branch is exactly H_Len = 48, so the callee's
         --  width Pre discharges locally.
         if H_Len = 48 then
            CV_Hash := Transcript_Hash_384 (S.HC);
         else
            declare
               H256 : constant Digest := Transcript_Hash_256 (S.HC);
            begin
               CV_Hash := H256;
            end;
         end if;

         SPARKTLS_Transcript.Append (S.HC.TS, Data);

         if not D.Peer_Leaf.Present then
            Send_HS_Encrypted_Alert (S, D, Decode_Error, Result);
            return;
         end if;

         if X509.Has_Key_Usage (D.Peer_Leaf.Cert)
           and then not X509.KU_Digital_Signature (D.Peer_Leaf.Cert)
         then
            Send_HS_Encrypted_Alert (S, D, Bad_Certificate, Result);
            return;
         end if;

         declare
            Context_Str : constant String := "TLS 1.3, server CertificateVerify";
            Content_Len : constant N32 := 64 + N32 (Context_Str'Length) + 1 + H_Len;
            Content     : Byte_Seq (0 .. Content_Len - 1) := (others => 0);
         begin
            Content (0 .. 63) := (others => 16#20#);
            for I in Context_Str'Range loop
               Content (64 + N32 (I - Context_Str'First)) := Byte (Character'Pos (Context_Str (I)));
            end loop;
            Content (64 + N32 (Context_Str'Length)) := 16#00#;
            Content (64 + N32 (Context_Str'Length) + 1 .. 64 + N32 (Context_Str'Length) + H_Len) :=
              CV_Hash;

            if Msg_Len >= 8 then
               declare
                  Sig_Scheme : constant Maybe_Sig_Scheme :=
                    Scheme_From_Wire
                      (Unsigned_16 (Data (4)) * 256 + Unsigned_16 (Data (5)));
                  Sig_Len    : constant N32 := N32 (Data (6)) * 256 + N32 (Data (7));
                  Sig_Start  : constant N32 := 8;
               begin
                  --  RFC 8446 4.4.3: the algorithm MUST be one we offered
                  --  in signature_algorithms; a code point we do not
                  --  represent (Scheme_None) never was: illegal_parameter,
                  --  not a signature failure (2026-09; mirrors the server).
                  if Sig_Scheme = Scheme_None then
                     Send_HS_Encrypted_Alert (S, D, Illegal_Parameter, Result);
                     return;
                  end if;
                  if Sig_Scheme in
                       Sig_RSA_PKCS1_SHA256 | Sig_RSA_PKCS1_SHA384 | Sig_RSA_PKCS1_SHA512
                  then
                     Send_HS_Encrypted_Alert (S, D, Illegal_Parameter, Result);
                     return;
                  end if;

                  if not Sig_Scheme_Allowed_For_PQ (S.HC.Cfg.PQ_Policy, Sig_Scheme) then
                     Send_HS_Encrypted_Alert (S, D, Illegal_Parameter, Result);
                     return;
                  end if;

                  if S.HC.Cfg.Verify_Sig_Algo_Count > 0
                    and then not Sig_Scheme_In_List
                                   (Sig_Scheme,
                                    S.HC.Cfg.Verify_Sig_Algos,
                                    S.HC.Cfg.Verify_Sig_Algo_Count)
                  then
                     Send_HS_Encrypted_Alert (S, D, Illegal_Parameter, Result);
                     return;
                  end if;

                  if Sig_Len > 0 and then Sig_Start + Sig_Len <= N32 (Data'Length) then
                     declare
                        Sig : Byte_Seq (0 .. Sig_Len - 1);
                     begin
                        Sig := Data (Sig_Start .. Sig_Start + Sig_Len - 1);

                        if not Cert_Verify.Verify_Signature
                                 (Data       => Content,
                                  Sig        => Sig,
                                  Cert       => D.Peer_Leaf.Cert,
                                  Sig_Scheme => Sig_Scheme)
                        then
                           Send_HS_Encrypted_Alert (S, D, Certificate_Verify_Failed, Result);
                           return;
                        end if;
                        S.Negotiated_Sig_Scheme := Sig_Scheme;
                        S.Auth.Cert_Verify_Valid := True;
                        if not Is_PQ_Sig_Scheme (Sig_Scheme) then
                           S.HC.Peer_PQ_Auth := PQ_Auth_None;
                        end if;
                     end;
                  else
                     Send_HS_Encrypted_Alert (S, D, Certificate_Verify_Failed, Result);
                     return;
                  end if;
               end;
            else
               Send_HS_Encrypted_Alert (S, D, Certificate_Verify_Failed, Result);
               return;
            end if;
         end;
      end;

      declare
         Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
           (Role        => Role_Client,
            Version     => TLS_1_3,
            PSK_Resumed => S.HC.Using_PSK,
            others      => <>);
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
         if not SM_OK or else Next_St /= Wait_Server_Finished then
            Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
            return;
         end if;
         SPARKTLS.State_Machine.Lemma_Level_Matches_RFC8446
           (S.State, SPARKTLS.State_Machine.Ev_Certificate_Verify, Old_Lvl, Ctx);
      end;
      S.State := Wait_Server_Finished;
   end Handle_CV_13;

   --  RFC 8446 4.4.4 client-side Finished handler. Verifies server
   --  Finished verify_data with the suite-appropriate HMAC, then
   --  triggers app-key derivation + client Finished emission.
   procedure Handle_Finished_13
     (S       : in out Session;
      D       : in out SPARKTLS.HS_Pool.HS_Data;
      Data    : in Byte_Seq;
      Msg_Len : in N32;
      Result  : out Action)
   with
     Pre =>
       Data'First = 0
       and then Data'Length >= 4
       and then Data'Last < N32'Last - 4
       and then Data'Length <= Transcript_Capacity
       and then S.Negotiated_Suite in
                  Suite_AES_128_GCM_SHA256
                  | Suite_AES_256_GCM_SHA384
                  | Suite_CHACHA20_POLY1305_SHA256
       and then Used (D.Reasm) = 0,
     --  Handle_Finished installs the app traffic secret via
     --  Derive_App_Keys_And_Send_Finished, so S.Client_App is
     --  replaced (not pinned to 'Old). Nonce headroom is guaranteed
     --  because the new key starts with Counter = 0.
     Post =>
       Result in Has_Output | Error_Alert
       and then S.State not in Connected | Closing
       and then (if Result = Error_Alert then S.State = Error_State)
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if S.State = Client_Finished_Sent then S.Auth.Finished_Verified)
       and then Used (D.Reasm) = 0;

   procedure Handle_Finished_13
     (S       : in out Session;
      D       : in out SPARKTLS.HS_Pool.HS_Data;
      Data    : in Byte_Seq;
      Msg_Len : in N32;
      Result  : out Action)
   is
      Initial_Suite : constant Supported_Suite := S.Negotiated_Suite
      with Ghost;
   begin
      Result := OK;
      if S.State /= Wait_Server_Finished then
         Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
         return;
      end if;
      if Msg_Len /= Hash_Len (S.HC.Neg) then
         Send_HS_Encrypted_Alert (S, D, Certificate_Verify_Failed, Result);
         return;
      end if;
      declare
         Verified : Boolean := False;
      begin
         case S.Negotiated_Suite is
            when Suite_AES_256_GCM_SHA384 =>
               declare
                  use HKDF384;
                  Pre_Hash : constant Key_Schedule.Digest_384 := Transcript_Hash_384 (S.HC);
                  Fin_Key  : OKM384_Seq (0 .. 47);
                  Expected : Bytes_48;
               begin
                  SPARKTLS_Transcript.Append (S.HC.TS, Data);
                  Key_Schedule.Derive_Finished_Key_384 (Fin_Key, S.HC.Server_HS_Secret);
                  HMAC384.HMAC_SHA_384 (Output => Expected, M => Pre_Hash, K => Byte_Seq (Fin_Key));

                  if Msg_Len = 48 and then N32 (Data'Length) >= 52 then
                     if Equal (Expected, Bytes_48 (Data (4 .. 51))) then
                        Verified := True;
                     end if;
                  end if;
               end;

            when others =>
               declare
                  Pre_Hash : constant Digest := Transcript_Hash_256 (S.HC);
                  Fin_Key  : OKM_Seq (0 .. 31);
                  Expected : Digest;
               begin
                  SPARKTLS_Transcript.Append (S.HC.TS, Data);
                  Key_Schedule.Derive_Finished_Key (Fin_Key, S.HC.Server_HS_Secret (0 .. 31));
                  HMAC_SHA_256 (Output => Expected, M => Pre_Hash, K => Byte_Seq (Fin_Key));

                  if Msg_Len = 32 and then N32 (Data'Length) >= 36 then
                     if Equal (Expected, Bytes_32 (Data (4 .. 35))) then
                        Verified := True;
                     end if;
                  end if;
               end;
         end case;

         if not Verified then
            Send_HS_Encrypted_Alert (S, D, Handshake_Failure, Result);
            return;
         end if;
      end;

      S.Auth.Finished_Verified := True;
      Derive_App_Keys_And_Send_Finished (S, D, Result);
   end Handle_Finished_13;

   procedure Process_Handshake_Message
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Data   : in Byte_Seq;
      Result : out Action)
   is
      Msg_Type : Maybe_HS_Msg;
      Msg_Len  : N32;
      Parse_OK : Boolean;
   begin
      Result := OK;

      Handshake.Parse_Handshake_Header (Data, Msg_Type, Msg_Len, Parse_OK);
      if not Parse_OK then
         --  Distinguish "unknown message type" (BoGo WrongMessageType
         --  injects type+42) from "malformed length / shape" so we
         --  emit the right alert. Pre-condition: handshake records
         --  are decrypted under S.HC.Client_HS  we're post-SH.
         declare
            Raw_Type : constant Byte := (if Data'Length >= 1 then Data (Data'First) else 0);
            Is_Known : constant Boolean :=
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
         begin
            Send_HS_Encrypted_Alert
              (S, D, (if Is_Known then Decode_Error else Unexpected_Message), Result);
         end;
         return;
      end if;

      case Msg_Type is
         when HT_Encrypted_Extensions =>
            Handle_EE_13 (S, D, Data, Result);
            if Result /= OK then
               return;
            end if;

         when HT_Certificate_Request =>
            --  RFC 8446 4.3.2: CertificateRequest is legal only between
            --  EncryptedExtensions and Certificate, and at most once. The
            --  state gate also covers PSK resumption (EE moves us straight
            --  to Wait_Server_Finished), where 4.2.11 forbids it. Without
            --  the gate a repeat re-ran identity and scheme selection.
            if S.State /= Wait_Certificate or else S.HC.Cert_Request_Received then
               Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
               return;
            end if;
            declare
               Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
                 (Role           => Role_Client,
                  Version        => TLS_1_3,
                  PSK_Resumed    => S.HC.Using_PSK,
                  Cert_Requested => S.HC.Cert_Request_Received,
                  others         => <>);
               Old_Lvl : constant Encryption_Level := S.Enc_Level;
               Next_St : Connection_State;
               SM_OK   : Boolean;
            begin
               SPARKTLS.State_Machine.Guard_Transition
                 (From       => S.State,
                  Event      => SPARKTLS.State_Machine.Ev_Certificate_Request,
                  Level      => S.Enc_Level,
                  Ctx        => Ctx,
                  Reasm_Used => Used (D.Reasm),
                  Next       => Next_St,
                  OK         => SM_OK);
               if not SM_OK or else Next_St /= Wait_Certificate then
                  Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
                  return;
               end if;
               SPARKTLS.State_Machine.Lemma_Level_Matches_RFC8446
                 (S.State, SPARKTLS.State_Machine.Ev_Certificate_Request, Old_Lvl, Ctx);
            end;
            Handle_CertReq_13 (S, D, Data, Result);
            if Result /= OK then
               return;
            end if;

         when HT_Certificate =>
            if S.State /= Wait_Certificate then
               Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
               return;
            end if;
            Handle_Cert_13 (S, D, Data, Result);
            if Result /= OK then
               return;
            end if;

         when HT_Certificate_Verify =>
            if S.State /= Wait_Certificate_Verify then
               Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
               return;
            end if;
            if Msg_Len > N32 (Data'Length) - 4 then
               Send_HS_Encrypted_Alert (S, D, Decode_Error, Result);
               return;
            end if;
            Handle_CV_13 (S, D, Data, Msg_Len, Result);
            if Result /= OK then
               return;
            end if;

         when HT_Finished =>
            Handle_Finished_13 (S, D, Data, Msg_Len, Result);
            if Result /= OK then
               return;
            end if;

         when others =>
            --  RFC 8446 4: unknown handshake type -> unexpected_message.
            --  BoGo's WrongMessageType-TLS13-* injects `type + 42` here.
            Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
      end case;
   end Process_Handshake_Message;

   --  mTLS: send client Certificate + CertificateVerify if requested.
   --  Called before sending Client Finished.
   procedure Send_Client_Certificate
     (S       : in out Session;
      D       : in out SPARKTLS.HS_Pool.HS_Data;
      Result  : out Action)
   is
      Enc_Out       : N32;
      Cert_Suite    : constant Supported_Suite := S.Negotiated_Suite;
      Cert_Hash_Len : constant N32 := Hash_Len (S.HC.Neg);
   begin
      Result := OK;

      if not S.HC.Cert_Request_Received then
         return;
      end if;

      --  RFC 8446 4.4.2: when we have NO identity, send an empty
      --  Certificate. When we DO have an identity but it can't sign
      --  with any algorithm in the server's offered list, send a
      --  fatal handshake_failure alert  BoringSSL emits
      --  `:NO_COMMON_SIGNATURE_ALGORITHMS:` here, which BoGo's
      --  Client-SignDefault tests use as the expected outcome.
      if S.HC.Cfg.Local.Has_Identity and then S.HC.Negotiated_Sig_Algo = Scheme_None then
         Send_HS_Encrypted_Alert (S, D, Handshake_Failure, Result);
         return;
      end if;

      if not S.HC.Cfg.Local.Has_Identity then
         --  Server requested cert but we have none.
         --  Send empty Certificate message (allowed by RFC 8446 S.4.4.2).
         declare
            Empty_Cert : Byte_Seq (0 .. 7) := (others => 0);
         begin
            --  HS header: type=Certificate(0x0B), length=4
            Empty_Cert (0) := HS_Msg_Wire (HT_Certificate);
            Empty_Cert (1) := 0;
            Empty_Cert (2) := 0;
            Empty_Cert (3) := 4;
            --  Body: context_len=0, cert_list_len=0
            Empty_Cert (4) := 0;  --  context length
            Empty_Cert (5) := 0;  --  list length (3 bytes)
            Empty_Cert (6) := 0;
            Empty_Cert (7) := 0;

            SPARKTLS_Transcript.Append (S.HC.TS, Empty_Cert);
            Records.Build_Encrypted_Record
              (Plaintext  => Empty_Cert,
               Inner_Type => 16#16#,
               Keys       => S.HC.Client_HS,
               Output     => S.Output,
               Bytes_Out  => Enc_Out);
            if Enc_Out = 0 then
               Result := Error_Alert;
            end if;
         end;
         return;
      end if;

      if S.HC.Cfg.Local.NaCl_Cert_Len > N32 (Max_Cert_DER)
        or else S.HC.Cfg.Local.Int_Count > Max_Pool_Size
        or else (for some I in 0 .. Max_Pool_Size - 1
                 => S.HC.Cfg.Local.Ints (I).DER_Len > X509.N32 (Max_Cert_DER))
      then
         Enter_Error_State (S, Internal_Error);
         Result := Error_Alert;
         return;
      end if;

      --  Send our Certificate chain (leaf + configured intermediates).
      declare
         --  Max: leaf + 8 intermediates, each up to 8 KB + 5 bytes overhead.
         Cert_Buf : Byte_Seq (0 .. 9 * (Max_Cert_DER_Len + 5) + 10);
         Cert_Len : N32;
      begin
         Handshake.TLS13.Build_Certificate_Chain
           (Id            => S.HC.Cfg.Local.all,
            Staple        => False,
            Arena_Storage => D.Arena_Storage,
            Result        => Cert_Buf,
            Len           => Cert_Len);
         if Cert_Len = 0 or else Cert_Len >= Transcript_Capacity then
            Enter_Error_State (S, Internal_Error);
            Result := Error_Alert;
            return;
         end if;

         pragma Assert (Cert_Len < Transcript_Capacity);
         SPARKTLS_Transcript.Append (S.HC.TS, Cert_Buf (0 .. Cert_Len - 1));
         --  Fragment across <= Max_Fragment (16 KB) encrypted records so
         --  multi-cert post-quantum ML-DSA client chains work in mTLS.
         declare
            Pos   : N32 := 0;
            Chunk : N32;
         begin
            while Pos < Cert_Len loop
               pragma Loop_Invariant (Pos in 0 .. Cert_Len);
               pragma Loop_Variant (Increases => Pos);
               Chunk := N32'Min (N32 (Max_Fragment), Cert_Len - Pos);
               Records.Build_Encrypted_Record
                 (Plaintext  => Cert_Buf (Pos .. Pos + Chunk - 1),
                  Inner_Type => 16#16#,
                  Keys       => S.HC.Client_HS,
                  Output     => S.Output,
                  Bytes_Out  => Enc_Out);
               if Enc_Out = 0 then
                  Enter_Error_State (S, Insufficient_Buffer);
                  Result := Error_Alert;
                  return;
               end if;
               Pos := Pos + Chunk;
            end loop;
         end;
      end;

      --  Send CertificateVerify (RFC 8446 4.4.3).
      if S.HC.Cfg.Local.Sign_Algo in
           Sign_Ed25519 | Sign_RSA_PSS | Sign_ECDSA_P256 | Sign_ECDSA_P384
           | Sign_MLDSA_44 | Sign_MLDSA_65 | Sign_MLDSA_87
        and then Handshake.Sig_Algo_Compatible_With_Cert (S.HC.Negotiated_Sig_Algo, S.HC.Cfg.Local.Sign_Algo)
      then
         declare
            H_Len   : constant N32 := Cert_Hash_Len;
            CV_Hash : Byte_Seq (0 .. H_Len - 1);
         begin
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

            declare
               CV_Buf : Byte_Seq (0 .. Max_CV_Msg_Len - 1);
               CV_Len : N32;
            begin
               Handshake.TLS13.Build_Certificate_Verify
                 (Transcript_Hash => CV_Hash,
                  Id              => S.HC.Cfg.Local.all,
                  Sig_Algo_Wire   => S.HC.Negotiated_Sig_Algo,
                  Role            => Role_Client,
                  Sign            => S.HC.Cfg.Sign,
                  Arena_Storage   => D.Arena_Storage,
                  Result          => CV_Buf,
                  Len             => CV_Len);
               --  RFC 8446 4.4.3: a client that sent a non-empty Certificate
               --  MUST send CertificateVerify. A zero length here means the
               --  signature failed closed (RSA verify-after-sign mismatch,
               --  ECDSA nonce point off-curve). Sending Finished without the
               --  CertificateVerify would be a protocol violation the server
               --  rejects with its own alert; fail locally instead.
               if CV_Len = 0 then
                  --  Signature failed closed: tell the server with an alert
                  --  under the handshake keys (application keys are not
                  --  derived yet) instead of going silent.
                  Send_HS_Encrypted_Alert (S, D, Internal_Error, Result);
                  return;
               end if;
               SPARKTLS_Transcript.Append (S.HC.TS, CV_Buf (0 .. CV_Len - 1));
               Records.Build_Encrypted_Record
                 (Plaintext  => CV_Buf (0 .. CV_Len - 1),
                  Inner_Type => 16#16#,
                  Keys       => S.HC.Client_HS,
                  Output     => S.Output,
                  Bytes_Out  => Enc_Out);
               if Enc_Out = 0 then
                  Result := Error_Alert;
                  return;
               end if;
            end;
         end;
      end if;
   end Send_Client_Certificate;

   procedure Build_Client_Finished_384
     (S               : in out Session;
      D               : in out SPARKTLS.HS_Pool.HS_Data;
      App_TS_Hash_384 : in Key_Schedule.Digest_384;
      Result          : out Action)
   with
     Pre => S.Negotiated_Suite = Suite_AES_256_GCM_SHA384,
     Post =>
       Result in OK | Error_Alert
       and then (if S.State /= Error_State then S.Auth = S.Auth'Old)
       and then (if Result = Error_Alert
                 then S.State = Error_State and then not Has_Plaintext (S)
                 else S.State = S.State'Old)
       and then Used (D.Reasm) = Used (D.Reasm)'Old;

   procedure Build_Client_Finished_384
     (S               : in out Session;
      D               : in out SPARKTLS.HS_Pool.HS_Data;
      App_TS_Hash_384 : in Key_Schedule.Digest_384;
      Result          : out Action)
   is
      use HKDF384;
      TS_Hash          : constant Key_Schedule.Digest_384 := Transcript_Hash_384 (S.HC);
      Finished_Key_384 : OKM384_Seq (0 .. 47);
      Verify_48        : Bytes_48;
      Master           : Key_Schedule.Digest_384;
      Client_App_Sec   : OKM384_Seq (0 .. 47);
      Server_App_Sec   : OKM384_Seq (0 .. 47);
      Exporter         : OKM384_Seq (0 .. 47);
      Enc_Out          : N32;
   begin
      Result := OK;

      Key_Schedule.Derive_Finished_Key_384 (Finished_Key_384, S.HC.Client_HS_Secret);

      HMAC384.HMAC_SHA_384 (Output => Verify_48, M => TS_Hash, K => Byte_Seq (Finished_Key_384));

      declare
         Big_Finished : Byte_Seq (0 .. 51) := (others => 0);
      begin
         Big_Finished (0) := HS_Msg_Wire (HT_Finished);
         Big_Finished (1) := 16#00#;
         Big_Finished (2) := 16#00#;
         Big_Finished (3) := 16#30#;
         Big_Finished (4 .. 51) := Verify_48;

         SPARKTLS_Transcript.Append (S.HC.TS, Big_Finished);

         Records.Build_Encrypted_Record
           (Plaintext  => Big_Finished,
            Inner_Type => 16#16#,
            Keys       => S.HC.Client_HS,
            Output     => S.Output,
            Bytes_Out  => Enc_Out);
      end;

      if Enc_Out = 0 then
         Enter_Error_State (S, Insufficient_Buffer);
         Result := Error_Alert;
         return;
      end if;

      Key_Schedule.Derive_Master_Secret_384
        (Master, Key_Schedule.Digest_384 (S.HC.Handshake_Secret));

      Key_Schedule.Derive_App_Traffic_Secrets_384
        (Client_App_Sec, Server_App_Sec, Master, App_TS_Hash_384);
      Key_Schedule.Derive_Exporter_Master_Secret_384 (Exporter, Master, App_TS_Hash_384);

      S.HC.Master_Secret := Bytes_48 (Master);
      S.Exporter_Secret := Bytes_48 (Exporter);
      S.Exporter_Secret_Len := 48;
      S.Exporter_Client_Random := S.HC.Client_Random;
      S.Exporter_Server_Random := S.HC.Server_Random;
      SPARKTLSCrypto.AES_GCM.Clear (S.Write_GCM);
      S.Write_GCM_Prepared := False;
      S.Write_Key_Epoch := S.Write_Key_Epoch + 1;
      Set_Traffic_Keys (S.Client_App, Bytes_48 (Byte_Seq (Client_App_Sec)), S.Negotiated_Suite);
      Set_Traffic_Keys (S.Server_App, Bytes_48 (Byte_Seq (Server_App_Sec)), S.Negotiated_Suite);

      --  RFC 8446 4.6.3: retain the secrets themselves, not just the
      --  derived key/IV, so KeyUpdate can ratchet to the next generation.
      S.Client_App_Secret := Bytes_48 (Byte_Seq (Client_App_Sec));
      S.Server_App_Secret := Bytes_48 (Byte_Seq (Server_App_Sec));
      S.App_Secret_Len := 48;
   end Build_Client_Finished_384;

   procedure Build_Client_Finished_256
     (S               : in out Session;
      D               : in out SPARKTLS.HS_Pool.HS_Data;
      App_TS_Hash_256 : in Digest;
      Result          : out Action)
   with
     Pre => S.Negotiated_Suite in Suite_AES_128_GCM_SHA256 | Suite_CHACHA20_POLY1305_SHA256,
     Post =>
       Result in OK | Error_Alert
       and then (if S.State /= Error_State then S.Auth = S.Auth'Old)
       and then (if Result = Error_Alert
                 then S.State = Error_State and then not Has_Plaintext (S)
                 else S.State = S.State'Old)
       and then Used (D.Reasm) = Used (D.Reasm)'Old;

   procedure Build_Client_Finished_256
     (S               : in out Session;
      D               : in out SPARKTLS.HS_Pool.HS_Data;
      App_TS_Hash_256 : in Digest;
      Result          : out Action)
   is
      Finished_Buf        : Byte_Seq (0 .. 35);
      Finished_Len        : N32;
      TS_Hash             : constant Digest := Transcript_Hash_256 (S.HC);
      Client_Finished_Key : OKM_Seq (0 .. 31);
      Client_Verify       : Digest;
      Master              : Digest;
      Client_App_Sec      : OKM_Seq (0 .. 31);
      Server_App_Sec      : OKM_Seq (0 .. 31);
      Exporter            : OKM_Seq (0 .. 31);
      Enc_Out             : N32;
   begin
      Result := OK;

      Key_Schedule.Derive_Finished_Key (Client_Finished_Key, S.HC.Client_HS_Secret (0 .. 31));

      HMAC_SHA_256 (Output => Client_Verify, M => TS_Hash, K => Byte_Seq (Client_Finished_Key));

      Handshake.TLS13.Build_Finished (Client_Verify, Finished_Buf, Finished_Len);

      SPARKTLS_Transcript.Append (S.HC.TS, Finished_Buf (0 .. Finished_Len - 1));

      Records.Build_Encrypted_Record
        (Plaintext  => Finished_Buf (0 .. Finished_Len - 1),
         Inner_Type => 16#16#,
         Keys       => S.HC.Client_HS,
         Output     => S.Output,
         Bytes_Out  => Enc_Out);

      if Enc_Out = 0 then
         Enter_Error_State (S, Insufficient_Buffer);
         Result := Error_Alert;
         return;
      end if;

      Key_Schedule.Derive_Master_Secret (Master, Digest (S.HC.Handshake_Secret (0 .. 31)));

      Key_Schedule.Derive_App_Traffic_Secrets
        (Client_App_Sec, Server_App_Sec, Master, App_TS_Hash_256);
      Key_Schedule.Derive_Exporter_Master_Secret (Exporter, Master, App_TS_Hash_256);

      S.HC.Master_Secret := (others => 0);
      S.HC.Master_Secret (0 .. 31) := Bytes_32 (Digest (Master));
      S.Exporter_Secret := (others => 0);
      S.Exporter_Secret (0 .. 31) := Bytes_32 (Byte_Seq (Exporter));
      S.Exporter_Secret_Len := 32;
      S.Exporter_Client_Random := S.HC.Client_Random;
      S.Exporter_Server_Random := S.HC.Server_Random;

      declare
         CS48 : Bytes_48 := (others => 0);
         SS48 : Bytes_48 := (others => 0);
      begin
         CS48 (0 .. 31) := Bytes_32 (Byte_Seq (Client_App_Sec));
         SS48 (0 .. 31) := Bytes_32 (Byte_Seq (Server_App_Sec));
         SPARKTLSCrypto.AES_GCM.Clear (S.Write_GCM);
      S.Write_GCM_Prepared := False;
         S.Write_Key_Epoch := S.Write_Key_Epoch + 1;
         Set_Traffic_Keys (S.Client_App, CS48, S.Negotiated_Suite);
         Set_Traffic_Keys (S.Server_App, SS48, S.Negotiated_Suite);

         --  RFC 8446 4.6.3: retain the secrets for the KeyUpdate ratchet.
         S.Client_App_Secret := CS48;
         S.Server_App_Secret := SS48;
         S.App_Secret_Len := 32;
      end;
   end Build_Client_Finished_256;

   --  After verifying server Finished, derive app keys and send client Finished
   procedure Derive_App_Keys_And_Send_Finished
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action)
   is
      --  The Pre carries the suite fact the `when others` arm needs; the Post is
      --  what the enclosing Post restates (every path ends in Has_Output or an
      --  alert). Discharged from Derive_App_Keys_And_Send_Finished's own Pre
      --  across Begin_Flight, whose Post pins Negotiated_Suite.
      procedure Flight
        (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action)
      with
        Pre  =>
          S.State = Wait_Server_Finished
          and then S.Negotiated_Suite in TLS13_Suite
          and then Used (D.Reasm) = 0,
        Post =>
          Result in Has_Output | Error_Alert
          and then S.State not in Connected | Closing
          and then (if Result = Error_Alert then S.State = Error_State)
          and then (if S.State = Error_State
                    then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
          and then (if S.State /= Error_State then S.Auth = S.Auth'Old)
          and then Used (D.Reasm) = 0
      is
         Cert_Result     : Action;
         --  Atomic flight assembly: client mTLS flight is
         --  [Cert + CertVerify] (optional) + CCS + Finished. We build into
         --  S.Output and only commit once everything fits, so the peer
         --  never sees a half-flight. Each Build_Encrypted_Record call
         --  advances S.HC.Client_HS.Counter; we save it and restore on any
         --  failure to keep AEAD nonces in sync with what the peer saw.
         --  RFC 8446 7.1: client_application_traffic_secret_0 uses
         --  the transcript hash through SERVER's Finished  NOT
         --  including any subsequent client Cert/CV. Snapshot the
         --  hash BEFORE Send_Client_Certificate appends our Cert,
         --  so App keys match what the peer derives. Was: re-hashed
         --  AFTER Send_Client_Certificate had appended the empty Cert,
         --  producing keys that diverged from the peer's, leading to
         --  "bad record MAC" on the first post-handshake record.
         --  Dispatch on suite hash width so after an HRR Select_Hash we only
         --  read the active hash stream (never the dropped digest).
         App_TS_Hash_256 : constant Digest :=
           (if S.Negotiated_Suite = Suite_AES_256_GCM_SHA384
            then (others => 0)
            else Transcript_Hash_256 (S.HC));
         App_TS_Hash_384 : constant Key_Schedule.Digest_384 :=
           (if S.Negotiated_Suite = Suite_AES_256_GCM_SHA384
            then Transcript_Hash_384 (S.HC)
            else (others => 0));
      begin
         --  RFC 8446 D.4: middlebox-compatibility CCS goes FIRST
         --  in the client's post-server-Finished flight, BEFORE any
         --  encrypted record. Otherwise the runner-side Go TLS stack
         --  rejects with "invalid TLS 1.3 ChangeCipherSpec" because
         --  it expects a CCS where it sees an app_data record.
         --
         --  If we already emitted the dummy CCS between HRR and CH2
         --  (S.HC.Sent_HRR_CCS), skip  the server's
         --  expectChangeCipherSpec was cleared by that one and a
         --  second CCS would be rejected as unexpected.
         if not S.HC.Sent_HRR_CCS then
            declare
               Pre_CCS_Out : N32;
            begin
               Records.Build_CCS_Record (S.Output, Pre_CCS_Out);
               if Pre_CCS_Out = 0 then
                  Enter_Error_State (S, Insufficient_Buffer);
                  Result := Error_Alert;
                  return;
               end if;
            end;
         end if;

         --  mTLS: send client certificate before Finished if requested
         Send_Client_Certificate (S, D, Cert_Result);
         if Cert_Result /= OK then
            if S.State = Wait_Server_Finished then
               Enter_Error_State (S, Insufficient_Buffer);
            end if;
            Result := Error_Alert;
            return;
         end if;

         if S.State /= Wait_Server_Finished then
            Result := Error_Alert;
            return;
         end if;

         case S.Negotiated_Suite is
            when Suite_AES_256_GCM_SHA384 =>
               Build_Client_Finished_384 (S, D, App_TS_Hash_384, Result);
               if Result /= OK then
                  return;
               end if;

            when others =>
               pragma
                 Assert
                   (S.Negotiated_Suite in Suite_AES_128_GCM_SHA256 | Suite_CHACHA20_POLY1305_SHA256);
               Build_Client_Finished_256 (S, D, App_TS_Hash_256, Result);
               if Result /= OK then
                  return;
               end if;
         end case;

         if S.State /= Wait_Server_Finished then
            Result := Error_Alert;
            return;
         end if;

         --  Atomic commit: full client flight assembled in S.Output.
         declare
            Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
              (Role        => Role_Client,
               Version     => TLS_1_3,
               PSK_Resumed => S.HC.Using_PSK,
               others      => <>);
            Old_Lvl : constant Encryption_Level := S.Enc_Level;
            Next_St : Connection_State;
            SM_OK   : Boolean;
         begin
            SPARKTLS.State_Machine.Guard_Transition
              (From       => S.State,
               Event      => SPARKTLS.State_Machine.Ev_Finished,
               Level      => S.Enc_Level,
               Ctx        => Ctx,
               Reasm_Used => Used (D.Reasm),
               Next       => Next_St,
               OK         => SM_OK);
            if not SM_OK or else Next_St /= Client_Finished_Sent then
               Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
               return;
            end if;
            SPARKTLS.State_Machine.Lemma_Level_Matches_RFC8446
              (S.State, SPARKTLS.State_Machine.Ev_Finished, Old_Lvl, Ctx);
         end;

         Set_State (S, Client_Finished_Sent);
         Result := Has_Output;
      end Flight;

   begin
      Begin_Flight (S);
      Flight (S, D, Result);
      End_Flight (S, Failed => Result = Error_Alert or else State (S) = Error_State);
   end Derive_App_Keys_And_Send_Finished;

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
            --  ChaCha20-Poly1305: 32-byte key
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

   --  Derive handshake traffic keys from shared secret
   procedure Derive_Handshake_Keys (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data) is
   begin
      case S.Negotiated_Suite is
         when Suite_AES_256_GCM_SHA384 =>
            declare
               use HKDF384;
               Hello_Hash : Key_Schedule.Digest_384 := Transcript_Hash_384 (S.HC);
               Early      : Key_Schedule.Digest_384;
               HS_Secret  : Key_Schedule.Digest_384;
               --  RFC 8446 7.1: Early_Secret = HKDF-Extract(0, PSK).
               --  PSK = ticket-derived secret iff the server actually
               --  selected our PSK (S.HC.Using_PSK) AND the ticket was
               --  bound to the same suite (PSK_Len matches the hash
               --  output size). Otherwise PSK = all-zeros, which is
               --  the 7.1 "fresh full handshake" sentinel.
               PSK_Bytes  : Bytes_48 :=
                 (if S.HC.Using_PSK and then S.Ticket.PSK_Len = 48 then S.Ticket.PSK
                  else (others => 0));
               Client_Sec : OKM384_Seq (0 .. 47);
               Server_Sec : OKM384_Seq (0 .. 47);
            begin
               Key_Schedule.Derive_Early_Secret_384 (Early, PSK_Bytes);
               pragma Warnings (GNATProve, Off, "statement has no effect");
               Sanitize (PSK_Bytes);
               pragma Warnings (GNATProve, On, "statement has no effect");
               --  Use full 48 bytes if P-384 ECDHE, else first 32
               if (S.HC.KE.Negotiated and then S.HC.KE.Curve = Group_Secp384r1) then
                  Key_Schedule.Derive_Handshake_Secret_384
                    (HS_Secret, S.HC.KE.Shared (0 .. 47), Early);
               elsif (S.HC.KE.Negotiated and then S.HC.KE.Curve = Group_X25519MLKEM768) then
                  Key_Schedule.Derive_Handshake_Secret_384
                    (HS_Secret, S.HC.KE.Shared (0 .. 63), Early);
               else
                  Key_Schedule.Derive_Handshake_Secret_384
                    (HS_Secret, S.HC.KE.Shared (0 .. 31), Early);
               end if;

               S.HC.Handshake_Secret := Bytes_48 (HS_Secret);
               S.HC.Neg := (Suite => S.Negotiated_Suite);

               Key_Schedule.Derive_HS_Traffic_Secrets_384
                 (Client_Sec, Server_Sec, HS_Secret, Hello_Hash);

               S.HC.Client_HS_Secret := Bytes_48 (Byte_Seq (Client_Sec));
               S.HC.Server_HS_Secret := Bytes_48 (Byte_Seq (Server_Sec));

               Set_Traffic_Keys (S.HC.Client_HS, S.HC.Client_HS_Secret, S.Negotiated_Suite);
               Set_Traffic_Keys (S.HC.Server_HS, S.HC.Server_HS_Secret, S.Negotiated_Suite);
            end;

         when others =>
            --  SHA-256 suites (0x1301, 0x1303)
            declare
               Hello_Hash : Digest := Transcript_Hash_256 (S.HC);
               Early      : Digest;
               HS_Secret  : Digest;
               --  See SHA-384 branch above for PSK rationale.
               PSK_Bytes  : Bytes_32 :=
                 (if S.HC.Using_PSK and then S.Ticket.PSK_Len = 32
                  then Bytes_32 (S.Ticket.PSK (0 .. 31))
                  else (others => 0));
               Client_Sec : OKM_Seq (0 .. 31);
               Server_Sec : OKM_Seq (0 .. 31);
            begin
               Key_Schedule.Derive_Early_Secret (Early, PSK_Bytes);
               pragma Warnings (GNATProve, Off, "statement has no effect");
               Sanitize (PSK_Bytes);
               pragma Warnings (GNATProve, On, "statement has no effect");
               --  Pass full shared secret: 48 bytes for P-384, 32 for others
               if (S.HC.KE.Negotiated and then S.HC.KE.Curve = Group_Secp384r1) then
                  Key_Schedule.Derive_Handshake_Secret
                    (HS_Secret, S.HC.KE.Shared (0 .. 47), Early);
               elsif (S.HC.KE.Negotiated and then S.HC.KE.Curve = Group_X25519MLKEM768) then
                  Key_Schedule.Derive_Handshake_Secret
                    (HS_Secret, S.HC.KE.Shared (0 .. 63), Early);
               else
                  Key_Schedule.Derive_Handshake_Secret (HS_Secret, S.HC.KE.Shared (0 .. 31), Early);
               end if;

               S.HC.Handshake_Secret := (others => 0);
               S.HC.Handshake_Secret (0 .. 31) := Bytes_32 (Digest (HS_Secret));
               S.HC.Neg := (Suite => S.Negotiated_Suite);

               Key_Schedule.Derive_HS_Traffic_Secrets
                 (Client_Sec, Server_Sec, HS_Secret, Hello_Hash);

               S.HC.Client_HS_Secret := (others => 0);
               S.HC.Client_HS_Secret (0 .. 31) := Bytes_32 (Byte_Seq (Client_Sec));
               S.HC.Server_HS_Secret := (others => 0);
               S.HC.Server_HS_Secret (0 .. 31) := Bytes_32 (Byte_Seq (Server_Sec));

               Set_Traffic_Keys (S.HC.Client_HS, S.HC.Client_HS_Secret, S.Negotiated_Suite);
               Set_Traffic_Keys (S.HC.Server_HS, S.HC.Server_HS_Secret, S.Negotiated_Suite);
            end;
      end case;
   end Derive_Handshake_Keys;

   procedure Dispatch_Decrypted_HS_Message
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Msg    : in Byte_Seq;
      Result : out Action) is
   begin
      Process_Handshake_Message (S, D, Msg, Result);
   end Dispatch_Decrypted_HS_Message;

   procedure Dispatch_Completed_Decrypted_Reasm
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plain_Len : in N32;
      Pos       : in out N32;
      Result    : out Action) is
   begin
      declare
         Full : constant Message_Bytes := Message (D.Reasm);
      begin
         Reset (D.Reasm);
         --  Lemma step: free from Message_Bytes' index subtype; the
         --  dispatch Pre consumes the assumed result in one hop.
         pragma Assert (Full'Last < Transcript_Capacity);
         Dispatch_Decrypted_HS_Message (S, D, Byte_Seq (Full), Result);
      end;
      pragma
        Assert
          (if Result = OK
               and then Pos < Plain_Len
               and then S.State in
                          Wait_Encrypted_Extensions
                          | Wait_Certificate_Request
                          | Wait_Certificate
                          | Wait_Certificate_Verify
                          | Wait_Server_Finished
             then
               S.Negotiated_Suite in
                 Suite_AES_128_GCM_SHA256
                 | Suite_AES_256_GCM_SHA384
                 | Suite_CHACHA20_POLY1305_SHA256);
      pragma
        Assert
          (if Result = OK
               and then S.State in
                          Wait_Encrypted_Extensions
                          | Wait_Certificate_Request
                          | Wait_Certificate
                          | Wait_Certificate_Verify
                          | Wait_Server_Finished
             then
               S.Negotiated_Suite in
                 Suite_AES_128_GCM_SHA256
                 | Suite_AES_256_GCM_SHA384
                 | Suite_CHACHA20_POLY1305_SHA256);
      if Result = Error_Alert then
         Pos := Plain_Len;  --  skip rest

      end if;
      pragma
        Assert
          (if Result = OK
               and then S.State in
                          Wait_Encrypted_Extensions
                          | Wait_Certificate_Request
                          | Wait_Certificate
                          | Wait_Certificate_Verify
                          | Wait_Server_Finished
             then
               S.Negotiated_Suite in
                 Suite_AES_128_GCM_SHA256
                 | Suite_AES_256_GCM_SHA384
                 | Suite_CHACHA20_POLY1305_SHA256);
   end Dispatch_Completed_Decrypted_Reasm;

   procedure Fill_Decrypted_HS_Reassembly
     (D             : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext     : in Byte_Seq;
      Plain_Len     : in N32;
      Pos           : out N32;
      Decode_Failed : out Boolean) is
   begin
      Decode_Failed := False;
      Pos := 0;

      --  Two rounds, for one reason: until four bytes are in, the buffer only
      --  wants the rest of the HEADER and the body size is still unknown. The
      --  first round completes the header, the second drains body bytes from
      --  the same record. BoGo SplitHandshakeRecords (1-byte fragments)
      --  exercises that boundary.
      --
      --  No "Need - Len" and no buffer-bound asserts: Wanted computes the
      --  shortfall inside the module, where each branch makes its own
      --  subtraction safe, and Append's precondition falls out of the Min
      --  against Free_Space.
      for Round in 1 .. 2 loop
         exit when Message_Too_Large (D.Reasm);

         declare
            Take : constant HS_Msg_Len :=
              N32'Min (N32'Min (Wanted (D.Reasm), Plain_Len - Pos), Free_Space (D.Reasm));
         begin
            if Take > 0 then
               Append
                 (D.Reasm, Plaintext (Plaintext'First + Pos .. Plaintext'First + Pos + Take - 1));
               Pos := Pos + Take;
            end if;
         end;

         --  The peer's declared size becomes readable the moment the header
         --  lands, so the bound check belongs between the two rounds.
         if Round = 1
           and then Header_Ready (D.Reasm)
           and then Message_Too_Large (D.Reasm)
         then
            Reset (D.Reasm);
            Decode_Failed := True;
            return;
         end if;
      end loop;
   end Fill_Decrypted_HS_Reassembly;

   procedure Continue_Decrypted_HS_Reassembly
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext : in Byte_Seq;
      Plain_Len : in N32;
      Pos       : out N32;
      Result    : out Action) is
   begin
      Result := OK;
      Pos := 0;

      if Used (D.Reasm) > 0 then
         if not Has_Message (D.Reasm) then
            declare
               Decode_Failed : Boolean;
            begin
               Fill_Decrypted_HS_Reassembly (D, Plaintext, Plain_Len, Pos, Decode_Failed);

               if Decode_Failed then
                  Enter_Error_State (S, Decode_Error);
                  Result := Error_Alert;
                  return;
               end if;
            end;
         end if;

         if Has_Message (D.Reasm) then
            --  The message has to fit the transcript we are about to append
            --  it to. Peer-declared, so it is checked rather than trusted.
            if Message_Length (D.Reasm) > Transcript_Capacity then
               Reset (D.Reasm);
               Enter_Error_State (S, Decode_Error);
               Result := Error_Alert;
               return;
            end if;

            Dispatch_Completed_Decrypted_Reasm (S, D, Plain_Len, Pos, Result);
         else
            --  Still need more data
            Pos := Plain_Len;  --  consumed all
         end if;
      end if;
   end Continue_Decrypted_HS_Reassembly;

   procedure Process_One_Decrypted_HS_Message
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext : in Byte_Seq;
      Plain_Len : in N32;
      Pos       : in out N32;
      Result    : in out Action) is
   begin
      declare
         HS_Len    : constant N32 :=
           N32 (Plaintext (Pos + 1)) * 65536 + N32 (Plaintext (Pos + 2)) * 256
           + N32 (Plaintext (Pos + 3));
         Msg_Total : constant N32 := 4 + HS_Len;
         Msg_End   : constant N32 := Pos + Msg_Total;
      begin
         --  PHM.Pre requires Data'Length <= Transcript_Capacity.
         --  Reject oversize HS messages early so we do not allocate
         --  beyond what we can transcript.
         if Msg_Total > Transcript_Capacity then
            Enter_Error_State (S, Decode_Error);
            Result := Error_Alert;
            Pos := Plain_Len;
            return;
         end if;

         if Msg_End > Plain_Len then
            --  Message spans into the next record: keep what this
            --  one carries. The declared size comes back out of the
            --  buffer's own header, so it is not recorded twice.
            Reset (D.Reasm);
            Append (D.Reasm, Plaintext (Pos .. Plain_Len - 1));
            Pos := Plain_Len;
            return;
         end if;

         --  Complete message -- process it.
         if S.HC.Cert_Request_Received
           and then S.HC.Cfg.Local.Has_Identity
           and then (S.HC.Cfg.Local.NaCl_Cert_Len not in 1 .. N32 (Max_Cert_DER)
                     or else not (S.HC.Negotiated_Sig_Algo = Scheme_None
                                  or else (case S.HC.Cfg.Local.Sign_Algo is
                                             when Sign_Ed25519 =>
                                               S.HC.Negotiated_Sig_Algo = Sig_Ed25519,
                                             when Sign_ECDSA_P256 =>
                                               S.HC.Negotiated_Sig_Algo = Sig_ECDSA_P256_SHA256,
                                             when Sign_ECDSA_P384 =>
                                               S.HC.Negotiated_Sig_Algo = Sig_ECDSA_P384_SHA384,
                                             when Sign_RSA_PSS =>
                                               S.HC.Negotiated_Sig_Algo in
                                                 Sig_RSA_PSS_SHA256
                                                 | Sig_RSA_PSS_SHA384
                                                 | Sig_RSA_PSS_SHA512,
                                             when Sign_MLDSA_44 =>
                                               S.HC.Negotiated_Sig_Algo = Sig_MLDSA_44,
                                             when Sign_MLDSA_65 =>
                                               S.HC.Negotiated_Sig_Algo = Sig_MLDSA_65,
                                             when Sign_MLDSA_87 =>
                                               S.HC.Negotiated_Sig_Algo = Sig_MLDSA_87,
                                             when Sign_None => False))
                     or else (S.HC.Cfg.Local.Sign_Algo = Sign_RSA_PSS
                              and then S.HC.Cfg.Local.RSA_Mod_Len not in 64 .. 512)
                     or else S.HC.Client_HS.Counter > Unsigned_64'Last - 2)
         then
            Enter_Error_State (S, Internal_Error);
            Result := Error_Alert;
            Pos := Plain_Len;
            return;
         end if;

         declare
            Msg_Copy : Byte_Seq (0 .. Msg_Total - 1);
         begin
            Msg_Copy := Plaintext (Pos .. Msg_End - 1);
            Dispatch_Decrypted_HS_Message (S, D, Msg_Copy, Result);
         end;

         Pos := Msg_End;

         --  Has_Output is either a fatal alert flight or the successful
         --  client Finished flight. In either case this record must not
         --  contain another server handshake message.
         if Result /= OK then
            if Result = Has_Output
              and then S.State not in Idle | Closing | Closed | Error_State
              and then Pos < Plain_Len
            then
               Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
            end if;
            return;
         end if;

         if S.State = Error_State then
            return;
         end if;

         --  RFC 8446 4.4.4: server Finished is the last server
         --  handshake message. After dispatch moves us out of the
         --  expected server-handshake states, any trailing plaintext is
         --  excess handshake data.
         if S.State /= Wait_Server_Finished
           and S.State /= Wait_Certificate
           and S.State /= Wait_Certificate_Verify
           and S.State /= Wait_Encrypted_Extensions
           and S.State /= Wait_Certificate_Request
           and S.State /= Idle
           and S.State /= Closing
           and S.State /= Closed
           and S.State /= Error_State
           and Pos < Plain_Len
         then
            Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
         end if;
      end;
   end Process_One_Decrypted_HS_Message;

   procedure Process_Decrypted_HS_Packed_Messages
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext : in Byte_Seq;
      Plain_Len : in N32;
      Pos       : in out N32;
      Result    : in out Action) is
   begin
      --  Process complete messages in this record. Loop condition
      --  includes state sanity so the loop exits cleanly after PHM
      --  moves us to Error_State.
      while Pos + 4 <= Plain_Len
        and then Result = OK
        and then S.State in
                   Wait_Encrypted_Extensions
                   | Wait_Certificate_Request
                   | Wait_Certificate
                   | Wait_Certificate_Verify
                   | Wait_Server_Finished
      loop
         pragma
           Loop_Invariant
             (Pos >= 0
                and then Pos + 4 <= Plain_Len
                and then Result = OK
                and then Used (D.Reasm) = 0
                and then Plain_Len <= N32 (Plaintext'Length)
                and then Plaintext'First = 0
                and then Plaintext'Last < IO_Buffer_Capacity
                and then S.State in
                           Wait_Encrypted_Extensions
                           | Wait_Certificate_Request
                           | Wait_Certificate
                           | Wait_Certificate_Verify
                           | Wait_Server_Finished
                and then S.Negotiated_Suite in
                           Suite_AES_128_GCM_SHA256
                           | Suite_AES_256_GCM_SHA384
                           | Suite_CHACHA20_POLY1305_SHA256
                and then True);
         Process_One_Decrypted_HS_Message (S, D, Plaintext, Plain_Len, Pos, Result);
      end loop;
   end Process_Decrypted_HS_Packed_Messages;

   --  Process encrypted handshake records (post-ServerHello)
   procedure Process_Decrypted_Handshake_Bytes
     (S         : in out Session;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      Plaintext : in Byte_Seq;
      Plain_Len : in N32;
      Result    : out Action) is
   begin
      Result := OK;
      declare
         Pos : N32;
      begin
         Continue_Decrypted_HS_Reassembly (S, D, Plaintext, Plain_Len, Pos, Result);

         if Result = Error_Alert then
            return;
         end if;

         --  RFC 8446 5.1: if a fragmented Server Finished completed inside
         --  Continue_Decrypted_HS_Reassembly and moved us to Client_Finished_Sent
         --  (switching to app keys), any trailing bytes in this record span the
         --  key change and MUST be rejected with unexpected_message.
         if S.State = Client_Finished_Sent and then Pos < Plain_Len then
            Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
            return;
         end if;

         if Result = OK
           and then S.State in
                      Wait_Encrypted_Extensions
                      | Wait_Certificate_Request
                      | Wait_Certificate
                      | Wait_Certificate_Verify
                      | Wait_Server_Finished
         then
            Process_Decrypted_HS_Packed_Messages (S, D, Plaintext, Plain_Len, Pos, Result);
         end if;

         --  Tail handling: 1..3 stray bytes left in this
         --  record (server fragmented the 4-byte HS header
         --  itself, e.g. BoGo MaxHandshakeRecordLength=1).
         --  Start reassembly with the header-pending
         --  sentinel; the next record will fill it.
         if Result /= Error_Alert
           and Result /= Has_Output
           and Used (D.Reasm) = 0
           and Pos < Plain_Len
           and Plain_Len - Pos < 4
         then
            Reset (D.Reasm);
            Append (D.Reasm, Plaintext (Pos .. Plain_Len - 1));
         end if;

         --  RFC 8446 5.1: transitioning to Client_Finished_Sent (app keys)
         --  must leave zero trailing bytes in the record and zero buffered
         --  bytes in D.Reasm.
         pragma Assert
           (if S.State = Client_Finished_Sent
            then Pos = Plain_Len and then Used (D.Reasm) = 0);
      end;
   end Process_Decrypted_Handshake_Bytes;

   procedure Handle_Encrypted_App_Data
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Rec    : in Records.Parse_Result;
      Result : out Action) is
   begin
      --  This is an encrypted handshake record
      declare
         Frag_Len       : constant N32 := Rec.Fragment_Len;
         Frag_Start     : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
         Next_Read      : constant Buffer_Size := S.Input.Read_Pos + Rec.Record_Len;
         --  Copy to 0-indexed locals (Decrypt_Record requires
         --  0-indexed inputs)
         Encrypted      : Byte_Seq (0 .. Frag_Len - 1) :=
           Byte_Seq (S.Input.Storage (Ix (Frag_Start) .. Ix (Frag_Start + Frag_Len - 1)));
         Hdr            : Byte_Seq (0 .. 4) :=
           Byte_Seq (S.Input.Storage (Ix (S.Input.Read_Pos) .. Ix (S.Input.Read_Pos + 4)));
         Plaintext      : Byte_Seq (0 .. Frag_Len - 1);
         Plain_Len      : N32;
         Inner_Type     : Byte;
         Dec_Valid      : Boolean;
         Server_HS_Copy : Traffic_Keys := S.HC.Server_HS;
         Saved_Suite    : constant Supported_Suite := S.Negotiated_Suite;
      begin
         pragma
           Assert
             (Saved_Suite in
                Suite_AES_128_GCM_SHA256
                | Suite_AES_256_GCM_SHA384
                | Suite_CHACHA20_POLY1305_SHA256);
         if Frag_Len <= Records.Tag_Size then
            S.Input.Read_Pos := Next_Read;
            Enter_Error_State (S, Decode_Error);
            Result := Error_Alert;
            return;
         end if;
         if Frag_Len - Records.Tag_Size > Max_Record_Plaintext + 1 then
            S.Input.Read_Pos := Next_Read;
            Send_HS_Encrypted_Alert (S, D, Record_Overflow, Result);
            return;
         end if;

         Records.Decrypt_Record
           (Encrypted  => Encrypted,
            Record_Hdr => Hdr,
            Keys       => Server_HS_Copy,
            Plaintext  => Plaintext,
            Plain_Len  => Plain_Len,
            Inner_Type => Inner_Type,
            Valid      => Dec_Valid);

         if not Dec_Valid then
            S.HC.Server_HS := Server_HS_Copy;
            S.Input.Read_Pos := Next_Read;
            --  RFC 8446 5.2: AEAD decryption failure MUST emit
            --  a fatal bad_record_mac alert. Encrypted under
            --  S.HC.Client_HS via the helper.
            Send_HS_Encrypted_Alert (S, D, Bad_Record_MAC, Result);
            pragma Assert (S.Last_Error = Bad_Record_MAC);
            if Output_Pending (S) > 0 then
               pragma Assert (AEAD_Failure_Alert_Queued_RFC_8446_5_2 (S));
            end if;
            return;
         end if;
         S.Input.Read_Pos := Next_Read;
         S.Negotiated_Suite := Saved_Suite;

         --  Inner type should be handshake (0x16)
         --  A single encrypted record may contain multiple
         --  handshake messages, or a single message may span
         --  multiple records; the reassembly buffer handles both.
         if Inner_Type = 16#16# then
            if Plain_Len = 0 then
               --  RFC 8446 5.1 / 5.4: zero-length Handshake fragment MUST be
               --  rejected with unexpected_message.
               Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
            else
               Process_Decrypted_Handshake_Bytes (S, D, Plaintext, Plain_Len, Result);
            end if;
         elsif Inner_Type = 16#15# then
            --  Alert
            Enter_Error_State (S, Unexpected_Message);
            Result := Error_Alert;
         else
            --  RFC 8446 5.2: if the decrypted inner content type
            --  is not one we expect here, the receiver MUST
            --  terminate with unexpected_message. In particular a
            --  0x17 (application_data) inner type mid-handshake is
            --  not "nothing to do" -- 0-RTT is not supported, so
            --  there is no legitimate way to reach this.
            --
            --  This used to be `Result := OK`, which let a peer
            --  feed us records we neither processed nor rejected.
            Enter_Error_State (S, Unexpected_Message);
            Result := Error_Alert;
         end if;
         --  Commit the advanced read counter, unless the record failed the
         --  session: Enter_Error_State zeroed the key and it stays zeroed.
         if S.State /= Error_State then
            S.HC.Server_HS := Server_HS_Copy;
         end if;
      end;
   end Handle_Encrypted_App_Data;

   procedure Process_Encrypted_Handshake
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

      if Rec.Bad_Version then
         --  RFC 8446 5.1 / RFC 5246 6.2.1: legacy_record_version
         --  must be 0x03xx with minor in 1..4. Anything else
         --  (BoGo CheckRecordVersion: 0x03FF) -> fatal
         --  protocol_version alert.
         Enter_Error_State (S, Protocol_Version);
         Result := Error_Alert;
         return;
      end if;

      if Rec.Overflow then
         Enter_Error_State (S, Records.Overflow_Error (Rec, Read_Encrypted => True));
         Result := Error_Alert;
         return;
      end if;

      if not Rec.OK then
         --  RFC 8446 5.1: a complete record with an undefined content type
         --  is unexpected_message (Bad_Version and Overflow were handled
         --  above). Waiting for more input here left the record unread and
         --  the client hanging, the twin of the server-side gap TLS-Anvil
         --  found (2026-09).
         if Rec.Record_Len > 0 then
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
         else
            Result := Need_Input;
         end if;
         return;
      end if;

      case Rec.Content is
         when Records.Content_Change_Cipher_Spec =>
            --  CCS for middlebox compatibility. RFC 5246 7.1: the
            --  payload MUST be the single byte 0x01. RFC 8446 5
            --  permits exactly one server CCS per connection (the
            --  middlebox-compat dummy); a second one is unexpected.
            declare
               CCS_Pos : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
               CCS_OK  : constant Boolean :=
                 Rec.Fragment_Len = 1 and then S.Input.Storage (Ix (CCS_Pos)) = 16#01#;
            begin
               S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
               if CCS_OK
                 and then not S.HC.CCS_Received
                 and then Used (D.Reasm) = 0
               then
                  S.HC.CCS_Received := True;
                  Result := OK;
               else
                  Reset (D.Reasm);
                  Send_HS_Encrypted_Alert (S, D, Unexpected_Message, Result);
               end if;
            end;

         when Records.Content_Application_Data =>
            Handle_Encrypted_App_Data (S, D, Rec, Result);

         when others =>
            --  Once TLS 1.3 handshake traffic keys are active, handshake
            --  messages must arrive as encrypted application_data records.
            --  A plaintext record in this epoch is equivalent to a failed
            --  protected record.
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_HS_Encrypted_Alert (S, D, Bad_Record_MAC, Result);
      end case;
   end Process_Encrypted_Handshake;

   --  RFC 8446 4.6.1 NewSessionTicket parse. Process_NST_Message reads the
   --  fixed prefix, nonce and ticket through the RecordFlux New_Session_Ticket
   --  message, derives the PSK, then iterates the NST_Extensions sequence for
   --  ticket_flags (resumption_across_names). The Process_Connected case
   --  branch reduces to a single call.

   procedure Process_NST_Message
     (S : in out Session; Plaintext : in Byte_Seq; Plain_Len : in N32; Result : out Action)
   with
     Pre =>
       Plaintext'First = 0
       and then Plaintext'Last < IO_Buffer_Capacity
       and then Plain_Len <= Max_Record_Plaintext
       and then Plain_Len <= N32 (Plaintext'Length)
       --  Header present: Message_Length's Post gives the caller >= 4.
       and then Plain_Len >= 4
       and then Session_Security_Invariant (S),
     Post =>
       Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready)
       and then (if Session_Ticket_Well_Formed (S.Ticket)'Old
                 then Session_Ticket_Well_Formed (S.Ticket))
       and then (if Result = OK
                 then S.State = S.State'Old and then Post_HS_Reasm."=" (S.Post_HS, S.Post_HS'Old));

   procedure Process_NST_Message
     (S : in out Session; Plaintext : in Byte_Seq; Plain_Len : in N32; Result : out Action)
   is
      package NST_M   renames RFLX.TLS_Handshake.New_Session_Ticket;
      package NST_Seq renames RFLX.TLS_Handshake.NST_Extensions;
      package NST_El  renames RFLX.TLS_Handshake.NST_Extension;
      package RBT     renames RFLX.RFLX_Builtin_Types;
      use type RBT.Length;
      use type RBT.Bit_Length;

      function Tag_Wire
        (Tg : RFLX.Tls_Extensiontype_Values.TLS_ExtensionType_Values) return Unsigned_16
      is (Unsigned_16 (RFLX.Tls_Extensiontype_Values.To_Base_Integer (Tg)))
      with Pre => (if not Tg.Known then RFLX.Tls_Extensiontype_Values.Valid_TLS_ExtensionType_Values (Tg.Raw));

      Body_Len : constant N32 := Plain_Len - 4;
      Holder   : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
      Buf      : RBT.Bytes_Ptr;
      Ctx      : NST_M.Context;
   begin
      Result := OK;

      --  Minimum body to reach the ticket_length field: lifetime(4)
      --  +age_add(4)+nonce_len(1)+ticket_len(2) = 11. Shorter than that is a
      --  truncated NST; drop it silently, as the former parser did. Longer
      --  malformed shapes are decode_error via Well_Formed_Message below.
      if Plain_Len < 4 + 11 then
         return;
      end if;

      --  Read-only view of the body in place (no copy, no heap); the
      --  generated parser only reads through it.
      SPARKTLS.RFLX_Borrow.Borrow_Read (Plaintext, Plaintext'First + 4, Body_Len, Holder, Buf);
      NST_M.Initialize
        (Ctx, Buf, Written_Last => RBT.Bit_Length (RBT.Length (Body_Len) * 8));
      NST_M.Verify_Message (Ctx);

      if not NST_M.Well_Formed_Message (Ctx) then
         --  Structural failure, including a zero-length ticket
         --  (Ticket_Length is 1 .. -- BoGo SendEmptySessionTicket-TLS13).
         NST_M.Take_Buffer (Ctx, Buf);
         SPARKTLS.RFLX_Borrow.Discard (Buf);
         Send_App_Encrypted_Alert (S, Decode_Error, Result);
         return;
      end if;

      declare
         Nonce_Len : constant N32 := N32 (NST_M.Get_Ticket_Nonce_Length (Ctx));
         Tick_Len  : constant N32 := N32 (NST_M.Get_Ticket_Length (Ctx));
      begin
         --  RFC 8446 4.6.1: ticket is opaque ticket<1..2^16-1>; a zero-length
         --  ticket is decode_error (BoGo SendEmptySessionTicket-TLS13).
         if Tick_Len = 0 then
            NST_M.Take_Buffer (Ctx, Buf);
            SPARKTLS.RFLX_Borrow.Discard (Buf);
            Send_App_Encrypted_Alert (S, Decode_Error, Result);
            return;
         end if;

         --  RFC 8446 4.6.1: ticket_nonce is opaque<0..255> (0-length nonce is
         --  valid). Over-long tickets cannot be stored and are dropped silently.
         if Tick_Len > Max_Ticket_Len then
            NST_M.Take_Buffer (Ctx, Buf);
            SPARKTLS.RFLX_Borrow.Discard (Buf);
            return;
         end if;

         declare
            TL           : constant RBT.Index := RBT.Index (Tick_Len);
            Ticket_B     : RBT.Bytes (1 .. TL);
            Nonce_Buf    : Byte_Seq (0 .. 255) := (others => 0);
            Raw_Lifetime : constant Unsigned_32 :=
              Unsigned_32 (NST_M.Get_Ticket_Lifetime (Ctx));
            Age_Add      : constant Unsigned_32 :=
              Unsigned_32 (NST_M.Get_Ticket_Age_Add (Ctx));

            procedure Derive_NST_PSK
              (Suite      : in     Supported_Suite;
               Res_Master : in     Bytes_48;
               N_Buf      : in     Byte_Seq;
               N_Len      : in     N32;
               Out_PSK    :    out Bytes_48;
               Out_Len    :    out N32)
            with
              Global => null,
              Pre    => N_Buf'First = 0 and then N_Buf'Last = 255 and then N_Len <= 255,
              Post   => Out_Len in 32 | 48
            is
               Empty_Nonce : constant Byte_Seq (1 .. 0) := (others => 0);
            begin
               Out_PSK := (others => 0);
               case Suite is
                  when Suite_AES_256_GCM_SHA384 =>
                     declare
                        use SPARKTLSCrypto.HKDF384;
                        PSK_Out : OKM384_Seq (0 .. 47);
                     begin
                        if N_Len > 0 then
                           Key_Schedule.Derive_PSK_384
                             (PSK_Out, Res_Master, N_Buf (0 .. N_Len - 1));
                        else
                           Key_Schedule.Derive_PSK_384 (PSK_Out, Res_Master, Empty_Nonce);
                        end if;
                        Out_PSK := Bytes_48 (PSK_Out);
                        Out_Len := 48;
                        pragma Warnings (GNATProve, Off, "statement has no effect");
                        Sanitize (Byte_Seq (PSK_Out));
                        pragma Warnings (GNATProve, On, "statement has no effect");
                     end;

                  when others =>
                     declare
                        PSK_Out : OKM_Seq (0 .. 31);
                     begin
                        if N_Len > 0 then
                           Key_Schedule.Derive_PSK
                             (PSK_Out, Res_Master (0 .. 31), N_Buf (0 .. N_Len - 1));
                        else
                           Key_Schedule.Derive_PSK (PSK_Out, Res_Master (0 .. 31), Empty_Nonce);
                        end if;
                        for I in N32 range 0 .. 31 loop
                           Out_PSK (I) := PSK_Out (I);
                        end loop;
                        Out_Len := 32;
                        pragma Warnings (GNATProve, Off, "statement has no effect");
                        Sanitize (Byte_Seq (PSK_Out));
                        pragma Warnings (GNATProve, On, "statement has no effect");
                     end;
               end case;
            end Derive_NST_PSK;
            --  NST extensions. A duplicate extension is illegal_parameter (BoGo
            --  TLS13-DuplicateTicketEarlyDataSupport); a malformed ticket_flags
            --  body (draft-ietf-tls-tlsflags flags<1..255>) is decode_error
            --  (TLS13-Client-EmptyTicketFlags). early_data is walked past --
            --  we never offer 0-RTT. Only ticket_flags is acted on.
            Across       : Boolean := False;
            Dup          : Boolean := False;
            Bad          : Boolean := False;
            --  RFC 9149 2: the flags bit string is encoded minimally, so
            --  its last byte is never zero (illegal_parameter otherwise).
            Nonmin       : Boolean := False;
            Seen         : array (1 .. 16) of Unsigned_16 := (others => 0);
            Seen_N       : Natural := 0;
         begin
            if Nonce_Len > 0 then
               declare
                  NL      : constant RBT.Index := RBT.Index (Nonce_Len);
                  Nonce_B : RBT.Bytes (1 .. NL);
               begin
                  NST_M.Get_Ticket_Nonce (Ctx, Nonce_B);
                  Nonce_Buf (0 .. Nonce_Len - 1) := SPARKTLS.RFLX_Bridge.To_NaCl (Nonce_B);
               end;
            end if;
            NST_M.Get_Ticket (Ctx, Ticket_B);

            if NST_M.Present (Ctx, NST_M.F_Extensions) then
               declare
                  Exts : NST_Seq.Context;
               begin
                  NST_M.Switch_To_Extensions (Ctx, Exts);
                  while not Dup and then not Bad and then NST_Seq.Has_Element (Exts) loop
                     pragma Loop_Invariant (NST_Seq.Has_Buffer (Exts));
                     pragma Loop_Invariant (NST_Seq.Valid (Exts));
                     pragma Loop_Invariant (not NST_M.Has_Buffer (Ctx));
                     pragma Loop_Invariant (NST_M.Present (Ctx, NST_M.F_Extensions));
                     pragma Loop_Invariant (Ctx.Buffer_First = Exts.Buffer_First);
                     pragma Loop_Invariant (Ctx.Buffer_Last = Exts.Buffer_Last);
                     pragma Loop_Invariant (Exts.First = NST_M.Field_First (Ctx, NST_M.F_Extensions));
                     pragma Loop_Invariant (Exts.Last = NST_M.Field_Last (Ctx, NST_M.F_Extensions));
                     pragma Loop_Invariant (Seen_N <= 16);
                     pragma Loop_Invariant (Session_Security_Invariant (S));
                     declare
                        E : NST_El.Context;
                     begin
                        NST_Seq.Switch (Exts, E);
                        NST_El.Verify_Message (E);
                        if NST_El.Well_Formed_Message (E) then
                           declare
                              Tg   : constant Unsigned_16 := Tag_Wire (NST_El.Get_Tag (E));
                              DLen : constant N32 := N32 (NST_El.Get_Data_Length (E));
                           begin
                              for K in 1 .. Seen_N loop
                                 if Seen (K) = Tg then
                                    Dup := True;
                                 end if;
                              end loop;
                              if not Dup then
                                 if Seen_N < 16 then
                                    Seen_N := Seen_N + 1;
                                    Seen (Seen_N) := Tg;
                                 else
                                    --  Cap NST extensions at 16 so duplicate
                                    --  extension detection can never be
                                    --  silently bypassed by flooding.
                                    Bad := True;
                                 end if;
                                 if Tg = 16#003E# then
                                    if DLen < 2 then
                                       Bad := True;
                                    else
                                       declare
                                          FL : constant RBT.Index := RBT.Index (DLen);
                                          FB : RBT.Bytes (1 .. FL);
                                       begin
                                          NST_El.Get_Data (E, FB);
                                          declare
                                             Inner : constant N32 := N32 (FB (1));
                                          begin
                                             if Inner = 0 or else Inner /= DLen - 1 then
                                                Bad := True;
                                             elsif FB (FL) = 0 then
                                                Nonmin := True;
                                             elsif Inner >= 2
                                               and then (Byte (FB (3)) and 16#01#) /= 0
                                             then
                                                --  RFC 9149 2: flag N lives in byte N / 8, bit
                                                --  N mod 8 (LSB first). resumption_across_names
                                                --  is flag 8: byte 1 of the mask = FB (3) after
                                                --  the length byte. Reading the LAST byte instead
                                                --  only worked for a 2-byte mask and dropped the
                                                --  flag whenever unknown higher flags lengthened
                                                --  it (BoGo KnownAndUnknownTicketFlags-1..4).
                                                Across := True;
                                             end if;
                                          end;
                                       end;
                                    end if;
                                 end if;
                              end if;
                           end;
                        end if;
                        NST_Seq.Update (Exts, E);
                     end;
                  end loop;
                  --  RFC 8446 4.6.1: a malformed extension element in
                  --  NewSessionTicket is decode_error (Bad), not silence.
                  if not NST_Seq.Valid (Exts) then
                     Bad := True;
                  end if;
                  NST_M.Update_Extensions (Ctx, Exts);
               end;
            end if;

            if Dup or else Nonmin then
               Send_App_Encrypted_Alert (S, Illegal_Parameter, Result);
            elsif Bad then
               Send_App_Encrypted_Alert (S, Decode_Error, Result);
            elsif S.NSTs_Recvd >= Max_New_Session_Tickets then
               --  DoS cap: reject unbounded post-handshake NST floods.
               Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
            elsif Raw_Lifetime > 0 then
               S.NSTs_Recvd := S.NSTs_Recvd + 1;
               --  RFC 8446 4.6.1: ticket_lifetime = 0 means discard immediately
               --  (leave any previously cached valid ticket untouched); values
               --  above 7 days (604800 s) MUST be clamped to 7 days.
               S.Ticket.Ticket := (others => 0);
               S.Ticket.Ticket (0 .. Tick_Len - 1) := SPARKTLS.RFLX_Bridge.To_NaCl (Ticket_B);
               S.Ticket.Ticket_Len := Tick_Len;
               S.Ticket.Lifetime := Unsigned_32'Min (Raw_Lifetime, 604_800);
               S.Ticket.Age_Add := Age_Add;
               S.Ticket.Received_At :=
                 (if S.Get_Time /= null then SPARKTLS.Tickets.To_Unix_Seconds (S.Get_Time.all)
                  else 0);
               S.Ticket.Suite := Wire_Of (S.Negotiated_Suite);
               S.Ticket.Server_Name := S.Server_Name;
               S.Ticket.Resumption_Across_Names := Across;
               S.Ticket.Peer_Sig_Scheme := S.Negotiated_Sig_Scheme;
               S.Ticket.PQ_Auth := S.Peer_PQ_Auth;
               S.Ticket.Client_PQ_Auth := S.Local_PQ_Auth;

               Derive_NST_PSK
                 (S.Negotiated_Suite,
                  S.Res_Master,
                  Nonce_Buf,
                  Nonce_Len,
                  S.Ticket.PSK,
                  S.Ticket.PSK_Len);

               S.Ticket.Valid := True;
               pragma Assert (Session_Ticket_Well_Formed (S.Ticket));
            else
               --  Count ticket_lifetime = 0 NSTs too so a peer cannot bypass
               --  the NST flood cap with zero-lifetime tickets.
               S.NSTs_Recvd := S.NSTs_Recvd + 1;
            end if;
         end;
      end;

      pragma Assert (Session_Security_Invariant (S));
      NST_M.Take_Buffer (Ctx, Buf);
      SPARKTLS.RFLX_Borrow.Discard (Buf);
   end Process_NST_Message;

   procedure Reset_Post_HS_Reasm (S : in out Session)
   with
     Post =>
       Post_HS_Reasm.Used (S.Post_HS) = 0
       and then S.State = S.State'Old
       and then S.Enc_Level = S.Enc_Level'Old
       and then S.Client_App = S.Client_App'Old
       and then Auth_Invariant (S) = Auth_Invariant (S)'Old
       and then Policy_Invariant (S) = Policy_Invariant (S)'Old
       and then Key_Invariant (S) = Key_Invariant (S)'Old
       and then Has_Plaintext (S) = Has_Plaintext (S)'Old;

   procedure Reset_Post_HS_Reasm (S : in out Session) is
   begin
      Post_HS_Reasm.Reset (S.Post_HS);
   end Reset_Post_HS_Reasm;

   procedure Dispatch_Post_HS_Message
     (S : in out Session; Was_Key_Update : out Boolean; Result : out Action)
   with
     Pre  => Post_HS_Reasm.Has_Message (S.Post_HS) and then Session_Security_Invariant (S),
     Post =>
       Post_HS_Reasm.Used (S.Post_HS) = 0
       and then Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready);

   --  RFC 8446 4.6.3. A KeyUpdate from the peer rotates the peer's WRITE
   --  key, which is our READ key -- for a client that is S.Server_App. If
   --  the peer set request_update we must rotate our own write key
   --  (S.Client_App) and tell them, before our next Application Data
   --  record.
   procedure Process_Key_Update_Message (S : in out Session; Msg : in Byte_Seq; Result : out Action)
   with
     Pre  =>
       Msg'First = 0
       and then S.Version = TLS_1_3
       and then S.State in Connected | Closing
       and then S.App_Secret_Len in 32 | 48
       and then Session_Security_Invariant (S)
       and then S.Negotiated_Suite in
                  Suite_AES_128_GCM_SHA256
                  | Suite_AES_256_GCM_SHA384
                  | Suite_CHACHA20_POLY1305_SHA256,
     Post =>
       Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready)
       and then (if Result = OK
                 then S.Server_App.Counter = 0
                      and then S.Client_App = S.Client_App'Old
                      and then S.Client_App_Secret = S.Client_App_Secret'Old
                      and then SPARKTLSCrypto.AES_GCM."=" (S.Write_GCM, S.Write_GCM'Old));

   procedure Process_Key_Update_Message (S : in out Session; Msg : in Byte_Seq; Result : out Action)
   is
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
            Send_App_Encrypted_Alert (S, Decode_Error, Result);
            return;

         when Key_Update.Parse_Bad_Value =>
            --  RFC 8446 4.6.3: a well-formed KeyUpdate whose
            --  request_update is outside {0,1} MUST be illegal_parameter.
            Send_App_Encrypted_Alert (S, Illegal_Parameter, Result);
            return;
      end case;

      --  Leaky bucket, drained by work actually done under the previous
      --  key. S.Server_App.Counter is our READ counter: it counts records
      --  read since the last rotation, so a peer that rekeyed after real
      --  traffic refunds a token here and can rekey indefinitely, while a
      --  peer spamming KeyUpdates back-to-back (counter ~0) refunds
      --  nothing and drains the bucket. See Max_Key_Updates in sparktls.ads
      --  for why a lifetime cap would be an interop bug.
      if S.Server_App.Counter >= Rekey_Refill_Records and then S.Key_Updates_Recvd > 0 then
         S.Key_Updates_Recvd := S.Key_Updates_Recvd - 1;
      end if;

      if S.Key_Updates_Recvd >= Max_Key_Updates then
         Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
         return;
      end if;
      S.Key_Updates_Recvd := S.Key_Updates_Recvd + 1;

      --  Rotate the READ direction. The peer has already switched, so every
      --  record after this one arrives under the new key.
      if S.App_Secret_Len
        /= (if S.Negotiated_Suite = Suite_AES_256_GCM_SHA384 then 48 else 32)
      then
         Send_App_Encrypted_Alert (S, Internal_Error, Result);
         return;
      end if;
      Lemma_Key_Invariant_Held
        (S.Role, S.Version, S.Negotiated_Suite, S.Client_App.Suite, S.Server_App.Suite,
         S.App_Secret_Len, S.Key_Update_Pending, S.Write_GCM_Prepared,
         S.Write_Key_Epoch, S.Write_GCM_Epoch);
      Key_Update.Update_Secret
        (Secret => S.Server_App_Secret,
         Len    => S.App_Secret_Len,
         TK     => S.Server_App,
         Suite  => S.Negotiated_Suite);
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
      --  Deferred to the next write, as on the server side (see
      --  sparktls-server-tls13.adb Process_Key_Update_Message).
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
     (S : in out Session; Was_Key_Update : out Boolean; Result : out Action) is
      Msg_Len : constant N32 := Post_HS_Reasm.Message_Length (S.Post_HS);
      Msg     : constant Byte_Seq (0 .. Msg_Len - 1) :=
        Byte_Seq (Post_HS_Reasm.Message (S.Post_HS));
   begin
      Was_Key_Update := Msg (0) = Key_Update.HS_Key_Update;
      if Msg (0) = 16#04# then
         Process_NST_Message (S, Msg, Msg_Len, Result);
      elsif Msg (0) = Key_Update.HS_Key_Update then
         if S.Version = TLS_1_3
           and then S.State in Connected | Closing
           and then S.App_Secret_Len in 32 | 48
           and then S.Negotiated_Suite in
                      Suite_AES_128_GCM_SHA256
                      | Suite_AES_256_GCM_SHA384
                      | Suite_CHACHA20_POLY1305_SHA256
         then
            Process_Key_Update_Message (S, Msg, Result);
         else
            --  KeyUpdate is TLS 1.3 only; there is no retained secret to
            --  ratchet in a TLS 1.2 session.
            Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
         end if;
      else
         --  RFC 8446 4.6: the only post-handshake messages a client may
         --  receive are NewSessionTicket (4) and KeyUpdate (24), both
         --  handled above.
         --
         --  CertificateRequest (13) is the notable case: we never send
         --  the post_handshake_auth extension, and 4.6.2 says a client
         --  that receives CertificateRequest without having sent it
         --  MUST reply with unexpected_message. Everything else --
         --  Certificate, CertificateVerify, Finished, a second
         --  ClientHello -- is equally out of place here.
         --
         --  This used to be `Result := OK`, silently swallowing every
         --  unhandled type. The server side of this same dispatcher was
         --  corrected on 2026-08-17; the client was missed because the
         --  failing test at the time only exercised the server.
         Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
      end if;
      Reset_Post_HS_Reasm (S);
   end Dispatch_Post_HS_Message;

   procedure Process_Post_HS_Handshake_Bytes
     (S : in out Session; Plaintext : in Byte_Seq; Plain_Len : in N32; Result : out Action)
   with
     Pre  =>
       Plaintext'First = 0
       and then Plaintext'Last < IO_Buffer_Capacity
       and then Plain_Len <= Max_Record_Plaintext
       and then Plain_Len <= N32 (Plaintext'Length)
       and then Session_Security_Invariant (S),
     Post =>
       Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready);
   --  No Post_HS conjuncts: the Len/Need relation is
   --  STRUCTURAL inside Post_HS_Reasm.Buffer (#90 carve).

   procedure Process_Post_HS_Handshake_Bytes
     (S : in out Session; Plaintext : in Byte_Seq; Plain_Len : in N32; Result : out Action)
   is
      Pos : N32 := 0;
   begin
      Result := OK;

      while Pos < Plain_Len loop
         pragma Loop_Invariant (Pos <= Plain_Len);
         pragma Loop_Invariant (Result = OK);
         pragma Loop_Invariant (Plain_Len <= Max_Record_Plaintext);
         pragma Loop_Invariant (Session_Security_Invariant (S));

         --  The ADT derives everything the old Len/Need bookkeeping
         --  tracked: Wanted is header-remainder or body-remainder, and
         --  the phase flip at 4 bytes is Declared_Size becoming readable.
         declare
            use Post_HS_Reasm;
            Take : constant N32 :=
              N32'Min (N32'Min (Wanted (S.Post_HS), Free_Space (S.Post_HS)), Plain_Len - Pos);
         begin
            if Take > 0 then
               Append (S.Post_HS, Plaintext (Pos .. Pos + Take - 1));
               Pos := Pos + Take;
            end if;
            pragma Assert (Session_Security_Invariant (S));

            if Message_Too_Large (S.Post_HS) or else (Take = 0 and then not Has_Message (S.Post_HS))
            then
               --  Declared size exceeds a record plaintext: the old
               --  Msg_Total > Max_Record_Plaintext decode_error, now
               --  reported by the type (Capacity = 16_384).
               Reset (S.Post_HS);
               Send_App_Encrypted_Alert (S, Decode_Error, Result);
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
                  --  RFC 8446 5.1: a KeyUpdate must end its record (see the
                  --  server-side note in sparktls-server-tls13.adb).
                  if Was_KU and then Pos < Plain_Len then
                     Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
                     return;
                  end if;
               end;
            end if;
         end;
      end loop;
   end Process_Post_HS_Handshake_Bytes;

   --  Process records in Connected state
   procedure Handle_Connected_App_Record
     (S : in out Session; Rec : in Records.Parse_Result; Result : out Action) is
   begin
      declare
         Frag_Len   : constant N32 := Rec.Fragment_Len;
         Frag_Start : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
         Encrypted  : Byte_Seq (0 .. Frag_Len - 1) :=
           Byte_Seq (S.Input.Storage (Ix (Frag_Start) .. Ix (Frag_Start + Frag_Len - 1)));
         Hdr        : Byte_Seq (0 .. 4) := Byte_Seq (S.Input.Storage (Ix (S.Input.Read_Pos) .. Ix (S.Input.Read_Pos + 4)));
         Plaintext  : Byte_Seq (0 .. Frag_Len - 1);
         Plain_Len  : N32;
         Inner_Type : Byte;
         Dec_Valid  : Boolean;
      begin
         if Frag_Len <= Records.Tag_Size then
            --  RFC 8446 5.4: too short for the AEAD tag plus the inner
            --  content-type octet. Reject (the server does); silently
            --  skipping let a peer feed records we never processed.
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
            return;
         end if;

         --  RFC 8446 5.4: "the full encoded TLSInnerPlaintext MUST
         --  NOT exceed 2^14 + 1 octets". TLSInnerPlaintext = content
         --  + type + zero pad. After AEAD this becomes the ciphertext
         --  minus the AEAD tag. Reject early to avoid even attempting
         --  the AEAD on an oversized record. BoGo
         --  LargePlaintext-TLS13-Padded-* sends e.g. 8192 plaintext +
         --  8193 padding => inner length 16386 > 16385.
         if Frag_Len - Records.Tag_Size > Max_Record_Plaintext + 1 then
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_App_Encrypted_Alert (S, Record_Overflow, Result);
            return;
         end if;

         Records.Decrypt_Record
           (Encrypted  => Encrypted,
            Record_Hdr => Hdr,
            Keys       => S.Server_App,
            Plaintext  => Plaintext,
            Plain_Len  => Plain_Len,
            Inner_Type => Inner_Type,
            Valid      => Dec_Valid);

         S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;

         if not Dec_Valid then
            --  RFC 8446 5.2: post-handshake AEAD failure -> fatal
            --  bad_record_mac under client_application_traffic_secret.
            Send_App_Encrypted_Alert (S, Bad_Record_MAC, Result);
            return;
         end if;

         --  RFC 8446 5.4: TLSPlaintext.content after type+pad strip
         --  is at most 2^14 bytes.
         if Plain_Len > Max_Record_Plaintext then
            Send_App_Encrypted_Alert (S, Record_Overflow, Result);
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
                  --
                  --  Caught by tlsfuzzer test-tls13-keyupdate.py cases
                  --  "1/4 fragmented keyupdate msg, appdata between" and
                  --  "3/2 fragmented keyupdate msg, appdata between",
                  --  which we had never run.
                  Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
               elsif S.State = Closing and then Plain_Len > 0 then
                  Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
               elsif Plain_Len > 0 and then S.App_Data_Len + Plain_Len <= S.App_Data'Length then
                  S.App_Data (S.App_Data_Len .. S.App_Data_Len + Plain_Len - 1) :=
                    Plaintext (0 .. Plain_Len - 1);
                  S.App_Data_Len := S.App_Data_Len + Plain_Len;
                  S.Empty_Records_Recvd := 0;
                  Result := Plaintext_Ready;
               elsif Plain_Len > 0 then
                  --  Never silently drop decrypted application data or count it
                  --  as an empty record if App_Data lacks space.
                  Send_App_Encrypted_Alert (S, Internal_Error, Result);
               else
                  --  Empty plaintext record. Count + cap to limit
                  --  DoS via flood (BoGo SendEmptyRecords: 33+ ->
                  --  TOO_MANY_EMPTY_FRAGMENTS).
                  --  Check BEFORE incrementing: the counter then never exceeds the
                  --  cap, so the bound holds BY CONSTRUCTION rather than being
                  --  asserted. Behaviour is identical (the same alert/record
                  --  triggers the error either way) and it is what makes the
                  --  narrowed field subtype and its AoRTE check provable.
                  if S.Empty_Records_Recvd >= Max_Empty_Records then
                     Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
                  else
                     S.Empty_Records_Recvd := S.Empty_Records_Recvd + 1;
                     Result := OK;
                  end if;
                  --  RFC 8446 5.2 cap: <= 32 in live state, > 32
                  --  only after the alert is queued.
                  pragma Assert (Empty_Records_Bounded_RFC_8446_5_2 (S));
               end if;

            when 16#16# =>
               --  Post-handshake handshake-record: NewSessionTicket
               --  or KeyUpdate (RFC 8446 4.6). The handshake message
               --  itself may be split across multiple encrypted
               --  records, so it is reassembled before dispatch.
               --  Must also run while Closing: the peer rotates its
               --  write key when it sends a KeyUpdate, so skipping it
               --  during shutdown leaves us unable to decrypt the
               --  close_notify we are waiting for (BoGo
               --  Shutdown-Shim-KeyUpdate).
               if Plain_Len = 0 then
                  --  RFC 8446 5.4: zero-length Handshake content MUST be
                  --  answered with unexpected_message.
                  Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
               elsif S.State in Connected | Closing then
                  Process_Post_HS_Handshake_Bytes (S, Plaintext, Plain_Len, Result);
               else
                  Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
               end if;
               return;

            when 16#15# =>
               --  RFC 8446 6 / RFC 5246 7.2 alert. The 2-byte
               --  payload is `level(1) | description(1)`. The level
               --  byte MUST be 1 (warning) or 2 (fatal); any other
               --  value (e.g. BoGo SendBogusAlertType: level 0x42)
               --  is a protocol violation  we MUST reply with a
               --  fatal illegal_parameter alert (47).
               if Plain_Len = 0 then
                  --  RFC 8446 5.4: zero-length Alert content is
                  --  unexpected_message; a 1-byte alert is truncated.
                  Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
               elsif Plain_Len /= 2 then
                  --  RFC 8446 5.1: alert records MUST contain a single 2-byte
                  --  alert (neither fragmented nor coalesced).
                  Send_App_Encrypted_Alert (S, Decode_Error, Result);
               elsif Plaintext (0) /= 1 and Plaintext (0) /= 2 then
                  --  Bogus alert level -> fatal illegal_parameter.
                  Send_App_Encrypted_Alert (S, Illegal_Parameter, Result);
               elsif Plaintext (1) = 0 then
                  --  close_notify (warning, desc=0). RFC 8446 6.1: each
                  --  side sends exactly one. Reply in kind only from
                  --  Connected; in Closing ours is already on the wire and
                  --  this is the peer's answer to it -- replying again
                  --  ping-pongs close_notify with a peer that does the
                  --  same.
                  --
                  --  Record that the peer closed in an orderly way either
                  --  way. Without this the application cannot distinguish
                  --  a finished stream from one an attacker truncated by
                  --  cutting the transport.
                  S.Peer_Closed_Cleanly := True;
                  if S.State = Connected then
                     declare
                        A : N32;
                     begin
                        Abort_Flight (S);
                        Records.Build_Alert_Record
                          (Level     => 1,
                           Desc      => 0,
                           Keys      => S.Client_App,
                           Output    => S.Output,
                           Bytes_Out => A);
                     end;
                     declare
                        Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
                          (Role    => Role_Client,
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
                  --  Warning-level alert other than close_notify.
                  --  RFC 8446 6.1 deprecates TLS 1.3 warning alerts
                  --  but keeps user_canceled (90) for back-compat
                  --  (JDK11 misuses it as a half-duplex hint). Match
                  --  BoringSSL/NSS/OpenSSL: silently skip up to 4
                  --  user_canceled, fatal-decode_error every other
                  --  warning, and fatal too-many-warnings on the 5th.
                  if Plaintext (1) = 90 then
                     --  RFC 8446 5.1: alerts must not interleave a fragmented
                     --  post-handshake message.
                     if Post_HS_Reasm.Used (S.Post_HS) > 0 then
                        Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
                     elsif S.Warning_Alerts_Recvd >= Max_Warning_Alerts then
                        Send_App_Encrypted_Alert (S, Decode_Error, Result);
                     else
                        S.Warning_Alerts_Recvd := S.Warning_Alerts_Recvd + 1;
                        Result := OK;
                     end if;
                     --  RFC 8446 6.1 cap: invariant must hold on
                     --  every exit path. Either <= 4 (still tolerable)
                     --  or > 4 with State already advanced to
                     --  Error_State by the if-branch above.
                     pragma Assert (Warning_Alerts_Bounded_RFC_8446_6_1 (S));
                  else
                     Send_App_Encrypted_Alert (S, Decode_Error, Result);
                  end if;
               else
                  --  Fatal alert from peer: close without replying
                  --  (RFC 8446 6.2: don't send alerts about alerts);
                  --  report its description.
                  Enter_Error_State (S, Error_From_Alert (Plaintext (1)));
                  Result := Error_Alert;
               end if;

            when others =>
               --  RFC 8446 5.4: after decryption, the inner
               --  content type must be application_data, alert, or
               --  handshake. Encrypted CCS and any other value are
               --  unexpected post-handshake records.
               Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
         end case;
      end;
   end Handle_Connected_App_Record;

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

      if Rec.Bad_Version then
         --  RFC 8446 5.1 / RFC 5246 6.2.1: legacy_record_version
         --  must be 0x03xx with minor in 1..4. Anything else
         --  (BoGo CheckRecordVersion: 0x03FF) -> fatal
         --  protocol_version alert.
         Enter_Error_State (S, Protocol_Version);
         Result := Error_Alert;
         return;
      end if;

      if Rec.Overflow then
         Send_App_Encrypted_Alert (S, Records.Overflow_Error (Rec, Read_Encrypted => True), Result);
         return;
      end if;

      if not Rec.OK then
         --  RFC 8446 5.1: a complete record with an undefined content type
         --  is unexpected_message (Bad_Version and Overflow were handled
         --  above). Waiting for more input here left the record unread and
         --  the client hanging, the twin of the server-side gap TLS-Anvil
         --  found (2026-09).
         if Rec.Record_Len > 0 then
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
         else
            Result := Need_Input;
         end if;
         return;
      end if;

      --  RFC 8446 5: in the Connected (post-handshake) TLS 1.3
      --  state, the only valid record content type is
      --  application_data (the outer type). Encrypted handshake
      --  records (post-handshake messages like NewSessionTicket,
      --  KeyUpdate) also arrive as outer type application_data
      --  the inner type after AEAD decrypt is what distinguishes
      --  them. Anything else (CCS, alert, raw handshake) post-
      --  handshake is a state-machine violation. BoGo
      --  SendPostHandshakeChangeCipherSpec-TLS13.
      if Rec.Content /= Records.Content_Application_Data then
         S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
         if Rec.Content = Records.Content_Alert then
            --  RFC 8446 5.1: an unencrypted alert after the handshake.
            --  Close without answering (no alerts about alerts), as the
            --  server does.
            Enter_Error_State (S, Unexpected_Message);
            Result := Error_Alert;
         else
            --  CCS, plaintext handshake, or an unknown type: reject with
            --  an encrypted alert. Plaintext handshake records used to be
            --  skipped silently.
            Send_App_Encrypted_Alert (S, Unexpected_Message, Result);
         end if;
         return;
      end if;

      Handle_Connected_App_Record (S, Rec, Result);
   end Process_Connected_13;

   procedure Complete_Server_Hello_13
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data) is
   begin
      if S.Negotiated_Suite not in TLS13_Suite then
         pragma Warnings (GNATProve, Off, "statement has no effect");
         Sanitize (S.Ticket.PSK);
         pragma Warnings (GNATProve, On, "statement has no effect");
         S.Ticket := (others => <>);
         Enter_Error_State (S, Internal_Error);
         return;
      end if;

      Derive_Handshake_Keys (S, D);
      --  The offered resumption ticket has now been consumed by
      --  Derive_Handshake_Keys (or declined by the server). Scrub S.Ticket so
      --  Has_Session_Ticket / Get_Session_Ticket only ever exposes a freshly
      --  issued post-handshake NewSessionTicket and never retains the old PSK.
      pragma Warnings (GNATProve, Off, "statement has no effect");
      Sanitize (S.Ticket.PSK);
      pragma Warnings (GNATProve, On, "statement has no effect");
      S.Ticket := (others => <>);
      declare
         Ctx      : constant SPARKTLS.State_Machine.Transition_Context :=
           (Role        => Role_Client,
            Version     => TLS_1_3,
            PSK_Resumed => S.HC.Using_PSK,
            others      => <>);
         Old_Lvl  : constant Encryption_Level := S.Enc_Level;
         Next_St  : Connection_State;
         SM_OK    : Boolean;
      begin
         SPARKTLS.State_Machine.Guard_Transition
           (From       => S.State,
            Event      => SPARKTLS.State_Machine.Ev_Server_Hello,
            Level      => S.Enc_Level,
            Ctx        => Ctx,
            Reasm_Used => Used (D.Reasm),
            Next       => Next_St,
            OK         => SM_OK);
         if not SM_OK or else Next_St /= Wait_Encrypted_Extensions then
            Enter_Error_State (S, Unexpected_Message);
            return;
         end if;
         SPARKTLS.State_Machine.Lemma_Level_Matches_RFC8446
           (S.State, SPARKTLS.State_Machine.Ev_Server_Hello, Old_Lvl, Ctx);
         S.State := Wait_Encrypted_Extensions;
      end;
   end Complete_Server_Hello_13;

   procedure Advance_Handshake_13
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action) is
   begin
      --  The suite is established at the ServerHello negotiation boundary.
      --  Keep the defensive check here rather than exporting that derived
      --  fact as a precondition on every TLS 1.3 entry point.
      if S.Negotiated_Suite not in TLS13_Suite then
         Enter_Error_State (S, Internal_Error);
         Result := Error_Alert;
         return;
      end if;

      case S.State is
         when Wait_Encrypted_Extensions
            | Wait_Certificate
            | Wait_Certificate_Verify
            | Wait_Server_Finished
         =>
            Process_Encrypted_Handshake (S, D, Result);

         when Client_Finished_Sent =>
            if Output_Pending (S) > 0 then
               Result := Has_Output;
            elsif Used (D.Reasm) /= 0 then
               --  Defensive epoch-boundary guard: Connected requires empty
               --  handshake reassembly buffer (RFC 8446 5.1).
               Reset (D.Reasm);
               Enter_Error_State (S, Internal_Error);
               Result := Error_Alert;
            else
               pragma Assert (Used (D.Reasm) = 0);
               --  Derive the resumption master secret before HC is freed.
               case S.Negotiated_Suite is
                  when Suite_AES_256_GCM_SHA384 =>
                     declare
                        use SPARKTLSCrypto.HKDF384;
                        Full_Hash : constant Key_Schedule.Digest_384 := Transcript_Hash_384 (S.HC);
                        Res       : OKM384_Seq (0 .. 47);
                     begin
                        Key_Schedule.Derive_Resumption_Master_Secret_384
                          (Res, S.HC.Master_Secret (0 .. 47), Full_Hash);
                        S.Res_Master := Bytes_48 (Res);
                        S.Res_Master_Len := 48;
                     end;

                  when Suite_AES_128_GCM_SHA256 | Suite_CHACHA20_POLY1305_SHA256 =>
                     declare
                        Full_Hash : constant Digest := Transcript_Hash_256 (S.HC);
                        Res       : OKM_Seq (0 .. 31);
                     begin
                        Key_Schedule.Derive_Resumption_Master_Secret
                          (Res, Digest (S.HC.Master_Secret (0 .. 31)), Full_Hash);
                        S.Res_Master := (others => 0);
                        for I in N32 range 0 .. 31 loop
                           S.Res_Master (I) := Res (I);
                        end loop;
                        S.Res_Master_Len := 32;
                     end;

                  when others =>
                     pragma Assert (False);
               end case;

               S.Use_EMS := False;
               S.Negotiated_Group :=
                 (if S.HC.KE.Negotiated then S.HC.KE.Curve else Group_None);
               --  Restore PQ authentication provenance BEFORE Commit_Connected_State
               --  so Policy_Invariant enforces PQ auth uniformly across full and
               --  resumed TLS 1.3 handshakes.
               if S.HC.Using_PSK then
                  S.Negotiated_Sig_Scheme := S.HC.Cfg.Resume_Ticket.Peer_Sig_Scheme;
                  S.Peer_PQ_Auth := S.HC.Cfg.Resume_Ticket.PQ_Auth;
                  S.Local_PQ_Auth := S.HC.Cfg.Resume_Ticket.Client_PQ_Auth;
               else
                  S.Peer_PQ_Auth := S.HC.Peer_PQ_Auth;
                  S.Local_PQ_Auth := S.HC.Local_PQ_Auth;
               end if;
               declare
                  Connected_OK : Boolean;
               begin
                  Commit_Connected_State (S, Connected_OK, Reasm_Used => Used (D.Reasm));
                  if Connected_OK then
                     Result := Handshake_Done;
                  else
                     Result := Error_Alert;
                  end if;
               end;
            end if;

         when others =>
            Enter_Error_State (S, Internal_Error);
            Result := Error_Alert;
      end case;
   end Advance_Handshake_13;

end SPARKTLS.Client.TLS13;
