with SPARKNaCl.AES;
with SPARKTLS.Records;
with SPARKTLS.HS_Pool;
with SPARKTLS.Records.TLS12;
with SPARKTLS.Key_Schedule;
with SPARKTLS.Key_Schedule_12;
with SPARKTLSCrypto.HKDF;
with SPARKTLSCrypto.HKDF384;

with SPARKTLS.Key_Update;
with SPARKTLS.State_Machine;

with SPARKTLS.RBG;
with MLKEM;
package body SPARKTLS
  with SPARK_Mode => On
is

   function Lower_ASCII (C : Character) return Character
   is (if C in 'A' .. 'Z' then Character'Val (Character'Pos (C) + 32) else C);

   function Same_Hostname (Left, Right : Hostname_Buf) return Boolean is
   begin
      if Left.Len /= Right.Len then
         return False;
      end if;
      for I in 1 .. Left.Len loop
         if Lower_ASCII (Left.Data (I)) /= Lower_ASCII (Right.Data (I)) then
            return False;
         end if;
      end loop;
      return True;
   end Same_Hostname;
   --  RFC 7748 6.1 / RFC 8422 5.10: see the contract in the spec.
   --  The body accumulates a byte-wise OR; the loop invariant ties
   --  the accumulator to the existence of a non-zero byte seen so
   --  far, allowing gnatprove to discharge the function-level Post.
   function Shared_Secret_Is_Acceptable_X25519 (Shared_Secret : Byte_Seq) return Boolean is
      Acc : Byte := 0;
   begin
      for I in Shared_Secret'Range loop
         pragma
           Loop_Invariant
             ((Acc /= 0) = (for some J in Shared_Secret'First .. I - 1 => Shared_Secret (J) /= 0));
         Acc := Acc or Shared_Secret (I);
      end loop;
      return Acc /= 0;
   end Shared_Secret_Is_Acceptable_X25519;

   --  RFC 8422 5.1.2: see contract in spec.
   --  Returns True iff the list is non-empty AND contains at least
   --  one occurrence of 0 (uncompressed). Deprecated formats {1, 2}
   --  are silently tolerated alongside 0.
   function EC_Point_Formats_Acceptable (List : Byte_Seq) return Boolean is
   begin
      if List'Length = 0 then
         return False;
      end if;
      for I in List'Range loop
         pragma Loop_Invariant (not (for some J in List'First .. I - 1 => List (J) = 0));
         if List (I) = 0 then
            return True;
         end if;
      end loop;
      return False;
   end EC_Point_Formats_Acceptable;

   ----------------------------------------------------------------------------
   --  Set_State
   ----------------------------------------------------------------------------
   procedure Set_State (S : in out Session; To : Connection_State) is
   begin
      S.State := To;
   end Set_State;

   function PQ_Auth_Policy_Held
     (Version             : TLS_Version;
      Role                : TLS_Role;
      PQ_Policy           : Post_Quantum_Policy;
      Sig                 : Maybe_Sig_Scheme;
      Local_PQ            : PQ_Auth_Level;
      Peer_PQ             : PQ_Auth_Level;
      Resumed_Client_Auth : Boolean) return Boolean
   is (Version /= TLS_1_3
       or else PQ_Policy = PQ_Preferred
       or else (Is_PQ_Sig_Scheme (Sig)
                and then (if Role = Role_Client
                          then PQ_Auth_Satisfies_Policy (PQ_Policy, Peer_PQ)
                          else PQ_Auth_Satisfies_Policy (PQ_Policy, Local_PQ)
                            and then (if Resumed_Client_Auth
                                      then PQ_Auth_Satisfies_Policy (PQ_Policy, Peer_PQ)))));

   procedure Lemma_PQ_Auth_Policy_Held
     (Version             : TLS_Version;
      Role                : TLS_Role;
      PQ_Policy           : Post_Quantum_Policy;
      Sig                 : Maybe_Sig_Scheme;
      Local_PQ            : PQ_Auth_Level;
      Peer_PQ             : PQ_Auth_Level;
      Resumed_Client_Auth : Boolean)
   is
      pragma Unreferenced
        (Version, Role, PQ_Policy, Sig, Local_PQ, Peer_PQ, Resumed_Client_Auth);
   begin
      null;
   end Lemma_PQ_Auth_Policy_Held;

   procedure Init_Policy_Snapshot (S : in out Session; Cfg : Config) is
   begin
      S.Policy :=
        (Versions              => Cfg.Versions,
         Algorithms            => Cfg.Algorithms,
         PQ_Policy             => Cfg.PQ_Policy,
         Offer_Post_Quantum    => Cfg.Offer_Post_Quantum,
         Skip_Verify           => Cfg.Skip_Verify,
         Require_Client_Cert   => Cfg.Require_Client_Cert,
         Verify_Sig_Algos      => Cfg.Verify_Sig_Algos,
         Verify_Sig_Algo_Count => Cfg.Verify_Sig_Algo_Count);
   end Init_Policy_Snapshot;

   function Auth_Invariant_Held
     (Role        : TLS_Role;
      Auth        : Auth_Evidence;
      Skip_Verify : Boolean;
      Req_Client  : Boolean) return Boolean
   is (Auth.Finished_Verified
       and then
         (if Role = Role_Client then
            Auth.PSK_Resumed
            or else (Auth.Cert_Verify_Valid
                     and then (Auth.Cert_Chain_Verified or else Skip_Verify))
          else
            (if Req_Client then
               (Auth.PSK_Resumed and then Auth.Resumed_Client_Auth)
               or else (Auth.Client_Cert_Verify_OK
                        and then (Auth.Client_Cert_Chain_Valid or else Skip_Verify)))
            and then
              (if Auth.Client_Cert_Presented then
                 Auth.Client_Cert_Verify_OK
                 and then (Auth.Client_Cert_Chain_Valid or else Skip_Verify))));

   procedure Lemma_Auth_Invariant_Held
     (Role        : TLS_Role;
      Auth        : Auth_Evidence;
      Skip_Verify : Boolean;
      Req_Client  : Boolean) is null;

   function Policy_Invariant_Held
     (Role                  : TLS_Role;
      Version               : TLS_Version;
      Suite                 : Supported_Suite;
      Use_EMS               : Boolean;
      Negotiated_Group      : Maybe_ECDHE_Group;
      Negotiated_Sig_Scheme : Maybe_Sig_Scheme;
      Local_PQ_Auth         : PQ_Auth_Level;
      Peer_PQ_Auth          : PQ_Auth_Level;
      PSK_Resumed           : Boolean;
      Client_Cert_Presented : Boolean;
      Client_Sig_Scheme     : Maybe_Sig_Scheme;
      Resumed_Client_Auth   : Boolean;
      Policy                : Policy_Snapshot) return Boolean
   is (Version in TLS_1_2 | TLS_1_3
       and then (if Policy.Versions = TLS_1_3_Only or else Policy.PQ_Policy /= PQ_Preferred
                 then Version = TLS_1_3)
       and then (if Policy.Versions = TLS_1_2_Only
                 then Version = TLS_1_2)
       and then Suite /= Suite_None
       and then Suite_Allowed (Policy.Algorithms, Suite)
       and then (if Version = TLS_1_3
                 then Suite in TLS13_Suite
                 else Suite in TLS12_Suite)
       and then (if Version = TLS_1_2 and then Policy.Algorithms = FIPS
                 then Use_EMS)
       and then (if Version = TLS_1_3 or else not PSK_Resumed
                 then Negotiated_Group /= Group_None
                   and then Group_Allowed (Policy.Algorithms, Negotiated_Group)
                   and then Group_Allowed_For_PQ (Policy.PQ_Policy, Negotiated_Group)
                   and then (if not Policy.Offer_Post_Quantum
                             then not Is_PQ_Group (Negotiated_Group)))
       and then (if Role = Role_Client and then not PSK_Resumed
                 then Negotiated_Sig_Scheme /= Scheme_None
                   and then Sig_Scheme_Allowed_For_PQ (Policy.PQ_Policy, Negotiated_Sig_Scheme)
                   and then Verify_Sig_Allowed (Negotiated_Sig_Scheme, Policy))
       and then (if Role = Role_Server and then Client_Cert_Presented
                 then Client_Sig_Scheme /= Scheme_None
                   and then Sig_Scheme_Allowed_For_PQ (Policy.PQ_Policy, Client_Sig_Scheme)
                   and then Verify_Sig_Allowed (Client_Sig_Scheme, Policy))
       and then PQ_Auth_Policy_Held
                  (Version,
                   Role,
                   Policy.PQ_Policy,
                   Negotiated_Sig_Scheme,
                   Local_PQ_Auth,
                   Peer_PQ_Auth,
                   Resumed_Client_Auth));

   procedure Lemma_Policy_Invariant_Held
     (Role                  : TLS_Role;
      Version               : TLS_Version;
      Suite                 : Supported_Suite;
      Use_EMS               : Boolean;
      Negotiated_Group      : Maybe_ECDHE_Group;
      Negotiated_Sig_Scheme : Maybe_Sig_Scheme;
      Local_PQ_Auth         : PQ_Auth_Level;
      Peer_PQ_Auth          : PQ_Auth_Level;
      PSK_Resumed           : Boolean;
      Client_Cert_Presented : Boolean;
      Client_Sig_Scheme     : Maybe_Sig_Scheme;
      Resumed_Client_Auth   : Boolean;
      Policy                : Policy_Snapshot) is null;

   function Key_Invariant_Held
     (Role            : TLS_Role;
      Version         : TLS_Version;
      Suite           : Supported_Suite;
      Client_Suite    : Supported_Suite;
      Server_Suite    : Supported_Suite;
      App_Secret_Len  : N32;
      Key_Update_Pend : Boolean;
      Write_GCM_Prep  : Boolean;
      Write_Key_Epoch : Unsigned_64;
      Write_GCM_Epoch : Unsigned_64) return Boolean
   is (Client_Suite = Internal_AEAD_Suite (Suite)
       and then Server_Suite = Internal_AEAD_Suite (Suite)
       and then App_Secret_Len = Expected_App_Secret_Len (Version, Suite)
       and then (if Version = TLS_1_2 then not Key_Update_Pend)
       and then (if Write_GCM_Prep then
                    Version = TLS_1_3
                    and then Write_GCM_Epoch = Write_Key_Epoch
                    and then (if Role = Role_Client then Client_Suite else Server_Suite)
                               in Suite_AES_128_GCM_SHA256 | Suite_AES_256_GCM_SHA384));

   procedure Lemma_Key_Invariant_Held
     (Role            : TLS_Role;
      Version         : TLS_Version;
      Suite           : Supported_Suite;
      Client_Suite    : Supported_Suite;
      Server_Suite    : Supported_Suite;
      App_Secret_Len  : N32;
      Key_Update_Pend : Boolean;
      Write_GCM_Prep  : Boolean;
      Write_Key_Epoch : Unsigned_64;
      Write_GCM_Epoch : Unsigned_64) is null;

   procedure Commit_Connected_State
     (S          : in out Session;
      OK         :    out Boolean;
      Reasm_Used : in     N32 := 0)
   is
      Ctx      : constant SPARKTLS.State_Machine.Transition_Context :=
        (Role        => S.Role,
         Version     => S.Version,
         PSK_Resumed => S.Auth.PSK_Resumed,
         others      => <>);
      Next_St  : Connection_State;
      Next_Lvl : Encryption_Level := S.Enc_Level;
      SM_OK    : Boolean;
   begin
      SPARKTLS.State_Machine.Guard_Transition
        (From       => S.State,
         Event      => SPARKTLS.State_Machine.Ev_Finished,
         Level      => Next_Lvl,
         Ctx        => Ctx,
         Reasm_Used => Reasm_Used,
         Next       => Next_St,
         OK         => SM_OK);
      if SM_OK
        and then S.State /= Connected
        and then Next_St = Connected
        and then Next_Lvl = Level_Application
        and then Auth_Invariant (S)
        and then Policy_Invariant (S)
        and then S.Client_App.Suite = Internal_AEAD_Suite (S.Negotiated_Suite)
        and then S.Server_App.Suite = Internal_AEAD_Suite (S.Negotiated_Suite)
        and then S.App_Secret_Len = Expected_App_Secret_Len (S.Version, S.Negotiated_Suite)
        and then (S.Version /= TLS_1_2 or else not S.Key_Update_Pending)
        and then not S.Write_GCM_Prepared
        and then not SPARKTLSCrypto.AES_GCM.Is_Prepared (S.Write_GCM)
      then
         SPARKTLS.State_Machine.Lemma_No_Direct_Jump_To_Connected
           (S.State, SPARKTLS.State_Machine.Ev_Finished, S.Enc_Level, Ctx);
         pragma Assert (Key_Invariant (S));
         S.Enc_Level := Next_Lvl;
         Set_State (S, Connected);
         OK := True;
      else
         Enter_Error_State (S, Internal_Error);
         OK := False;
      end if;
   end Commit_Connected_State;

   procedure Copy_In (Dst : out RBT_A.Bytes; Src : in Byte_Seq) is
      subtype Target is RBT_A.Bytes (Dst'Range);
   begin
      Dst := Target (Src);
   end Copy_In;

   procedure Begin_Flight (S : in out Session) is
   begin
      S.Flight_Start := S.Output.Write_Pos;
      S.In_Flight := True;
   end Begin_Flight;

   procedure Abort_Flight (S : in out Session) is
   begin
      if S.In_Flight then
         --  Drop the partial flight. The mark was taken at Begin_Flight and
         --  Read_Pos only moves in Drain_Ciphertext, which cannot run
         --  mid-flight, so the mark is still inside the live window.
         if S.Flight_Start in S.Output.Read_Pos .. S.Output.Write_Pos then
            S.Output.Write_Pos := S.Flight_Start;
         end if;
         S.In_Flight := False;
      end if;
   end Abort_Flight;

   procedure End_Flight (S : in out Session; Failed : Boolean) is
   begin
      if Failed then
         Abort_Flight (S);
      else
         S.In_Flight := False;
      end if;
   end End_Flight;

   ----------------------------------------------------------------------------
   --  Compact
   --  Shift unread data to the front of the buffer to reclaim space
   ----------------------------------------------------------------------------
   procedure Compact (Buf : in out IO_Buffer)
   with Post => Buf.Read_Pos = 0 and Available (Buf) = Available (Buf)'Old
   is
      Len : constant N32 := Available (Buf);
   begin
      if Buf.Read_Pos > 0 and Len > 0 then
         Buf.Storage (Ix (0) .. Ix (Len - 1)) := Buf.Storage (Ix (Buf.Read_Pos) .. Ix (Buf.Read_Pos + Len - 1));
         Buf.Read_Pos := 0;
         Buf.Write_Pos := Len;
      elsif Len = 0 then
         Buf.Read_Pos := 0;
         Buf.Write_Pos := 0;
      end if;
   end Compact;

   ----------------------------------------------------------------------------
   --  Group_From_Wire
   ----------------------------------------------------------------------------
   function Group_From_Wire (W : Unsigned_16) return Maybe_ECDHE_Group is
   begin
      case W is
         when Group_Secp256r1_Wire      => return Group_Secp256r1;
         when Group_Secp384r1_Wire      => return Group_Secp384r1;
         when Group_X25519_Wire         => return Group_X25519;
         when Group_X25519MLKEM768_Wire => return Group_X25519MLKEM768;
         when Group_MLKEM768_Wire       => return Group_MLKEM768;
         when Group_MLKEM1024_Wire      => return Group_MLKEM1024;
         when others                    => return Group_None;
      end case;
   end;

   ----------------------------------------------------------------------------
   --  Scheme_From_Wire
   --  Wire SignatureScheme -> enum; unknown (incl. SHA-1) -> Scheme_None.
   ----------------------------------------------------------------------------
   function Scheme_From_Wire (W : Unsigned_16) return Maybe_Sig_Scheme is
   begin
      case W is
         when 16#0401# => return Sig_RSA_PKCS1_SHA256;
         when 16#0501# => return Sig_RSA_PKCS1_SHA384;
         when 16#0601# => return Sig_RSA_PKCS1_SHA512;
         when 16#0403# => return Sig_ECDSA_P256_SHA256;
         when 16#0503# => return Sig_ECDSA_P384_SHA384;
         when 16#0804# => return Sig_RSA_PSS_SHA256;
         when 16#0805# => return Sig_RSA_PSS_SHA384;
         when 16#0806# => return Sig_RSA_PSS_SHA512;
         when 16#0807# => return Sig_Ed25519;
         when 16#0904# => return Sig_MLDSA_44;
         when 16#0905# => return Sig_MLDSA_65;
         when 16#0906# => return Sig_MLDSA_87;
         when others   => return Scheme_None;
      end case;
   end Scheme_From_Wire;

   ----------------------------------------------------------------------------
   --  HS_Msg_From_Wire
   --  Wire HandshakeType byte -> enum; unknown -> HT_Unknown.
   ----------------------------------------------------------------------------
   function HS_Msg_From_Wire (W : Byte) return Maybe_HS_Msg is
   begin
      case W is
         when 16#01# => return HT_Client_Hello;
         when 16#02# => return HT_Server_Hello;
         when 16#04# => return HT_New_Session_Ticket;
         when 16#08# => return HT_Encrypted_Extensions;
         when 16#0B# => return HT_Certificate;
         when 16#0C# => return HT_Server_Key_Exchange;
         when 16#0D# => return HT_Certificate_Request;
         when 16#0E# => return HT_Server_Hello_Done;
         when 16#0F# => return HT_Certificate_Verify;
         when 16#10# => return HT_Client_Key_Exchange;
         when 16#14# => return HT_Finished;
         when 16#16# => return HT_Certificate_Status;
         when others => return HT_Unknown;
      end case;
   end HS_Msg_From_Wire;

   ----------------------------------------------------------------------------
   --  Feed_Ciphertext
   ----------------------------------------------------------------------------
   procedure Feed_Ciphertext (S : in out Session; Data : in Byte_Seq; Bytes_Fed : out N32) is
      Space : N32;
      Count : N32;
   begin
      --  Compact if we're running low on write space
      if Free_Space (S.Input) < N32 (Data'Length) then
         Compact (S.Input);
      end if;

      Space := Free_Space (S.Input);

      if Space = 0 or Data'Length = 0 then
         Bytes_Fed := 0;
         return;
      end if;

      Count := N32'Min (Space, N32 (Data'Length));
      pragma Assert (Count >= 1);
      pragma Assert (Count <= Space);
      pragma Assert (S.Input.Write_Pos + Count <= IO_Buffer_Capacity);

      Copy_In
        (S.Input.Storage (Ix (S.Input.Write_Pos) .. Ix (S.Input.Write_Pos + Count - 1)),
         Data (Data'First .. Data'First + Count - 1));
      S.Input.Write_Pos := S.Input.Write_Pos + Count;

      Bytes_Fed := Count;
   end Feed_Ciphertext;

   ----------------------------------------------------------------------------
   --  Drain_Ciphertext
   ----------------------------------------------------------------------------
   procedure Drain_Ciphertext (S : in out Session; Dest : out Byte_Seq; Bytes_Drained : out N32) is
      Avail : constant N32 := Available (S.Output);
      Count : N32;
   begin
      if Avail = 0 or Dest'Length = 0 then
         Dest := (others => 0);
         Bytes_Drained := 0;
         return;
      end if;

      Count := N32'Min (Avail, N32 (Dest'Length));
      pragma Assert (Count >= 1);
      pragma Assert (Count <= Avail);
      pragma Assert (S.Output.Read_Pos + Count <= S.Output.Write_Pos);

      --  Copy data, then zero only the unused tail
      Dest (0 .. Count - 1) := Byte_Seq (S.Output.Storage (Ix (S.Output.Read_Pos) .. Ix (S.Output.Read_Pos + Count - 1)));
      if Count < N32 (Dest'Length) then
         Dest (Count .. Dest'Last) := (others => 0);
      end if;

      S.Output.Read_Pos := S.Output.Read_Pos + Count;

      --  Compact after draining
      if Available (S.Output) = 0 then
         S.Output.Read_Pos := 0;
         S.Output.Write_Pos := 0;
      end if;

      Bytes_Drained := Count;
   end Drain_Ciphertext;

   --  Dead-store-elimination-safe byte zeroing with a formal Postcondition so
   --  GNATprove verifies zeroization contracts while RM H.3.2(9)
   --  Inspection_Point + No_Inline prevent GCC from eliding the writes.
   procedure Scrub_Bytes (R : out Byte_Seq)
   with
     Global => null,
     No_Inline,
     Post   => (for all I in R'Range => R (I) = 0);

   procedure Scrub_Bytes (R : out Byte_Seq) is
   begin
      R := (others => 0);
      pragma Inspection_Point (R);
   end Scrub_Bytes;

   ----------------------------------------------------------------------------
   --  Read_Plaintext
   ----------------------------------------------------------------------------
   procedure Read_Plaintext (S : in out Session; Dest : out Byte_Seq; Bytes_Read : out N32) is
      Count : N32;
   begin
      if S.State = Error_State or else S.App_Data_Len = 0 or else Dest'Length = 0 then
         Dest := (others => 0);
         Bytes_Read := 0;
         return;
      end if;

      pragma Assert (S.App_Data_Len <= Max_Record_Plaintext);
      Count := N32'Min (S.App_Data_Len, N32 (Dest'Length));
      pragma Assert (Count >= 1);
      pragma Assert (Count <= S.App_Data_Len);
      pragma Assert (Count <= Max_Record_Plaintext);

      Dest (0 .. Count - 1) := S.App_Data (0 .. Count - 1);
      if Count < N32 (Dest'Length) then
         Dest (Count .. Dest'Last) := (others => 0);
      end if;

      --  Shift remaining data forward and scrub vacated tail bytes.
      if Count < S.App_Data_Len then
         pragma Assert (S.App_Data_Len - Count >= 1);
         S.App_Data (0 .. S.App_Data_Len - Count - 1) := S.App_Data (Count .. S.App_Data_Len - 1);
         Scrub_Bytes (S.App_Data (S.App_Data_Len - Count .. S.App_Data_Len - 1));
      else
         Scrub_Bytes (S.App_Data (0 .. S.App_Data_Len - 1));
      end if;

      S.App_Data_Len := S.App_Data_Len - Count;
      Bytes_Read := Count;
   end Read_Plaintext;

   ----------------------------------------------------------------------------
   --  Write_Plaintext
   ----------------------------------------------------------------------------
   --  RFC 8446 4.6.3: emit the deferred KeyUpdate reply and rotate our
   --  write key. Direction depends on role -- a client writes under
   --  Client_App, a server under Server_App.
   --
   --  Ordering matters: the message is sealed under the CURRENT write key
   --  and only then is the key rotated. Rotating first would encrypt the
   --  notification under a key the peer has not adopted yet, and it would
   --  never be readable.
   --
   --  Never sets request_update -- replying with a request would be an
   --  unbounded ping-pong (RFC 8446 4.6.3).
   --  True when our own write direction is approaching the RFC 8446 5.5
   --  AEAD usage limit and should be rotated before sending more.
   function Write_Key_Exhausted (S : Session) return Boolean
   is (if S.Role = Role_Client then S.Client_App.Counter >= Rekey_After_Records - Rekey_Margin
       else S.Server_App.Counter >= Rekey_After_Records - Rekey_Margin);

   procedure Flush_Pending_Key_Update (S : in out Session)
   with
     Pre  =>
       S.State in Connected | Closing
       and then S.Version = TLS_1_3
       and then S.Negotiated_Suite in TLS13_Suite
       and then S.App_Secret_Len = Expected_App_Secret_Len (S.Version, S.Negotiated_Suite)
       and then S.Key_Update_Pending
       and then Session_Security_Invariant (S),
     Post =>
       S.Role = S.Role'Old
       and S.Version = S.Version'Old
       and S.State = S.State'Old
       and S.Negotiated_Suite = S.Negotiated_Suite'Old
       and Session_Security_Invariant (S)
       and Auth_Invariant (S) = Auth_Invariant (S)'Old
       and Policy_Invariant (S) = Policy_Invariant (S)'Old
       and (if not S.Key_Update_Pending
            then
              Write_Counter (S) = 0
              and not SPARKTLSCrypto.AES_GCM.Is_Prepared (S.Write_GCM));

   procedure Flush_Pending_Key_Update (S : in out Session) is
      KU_Buf : Byte_Seq (0 .. Key_Update.Key_Update_Msg_Len - 1);
      KU_Len : N32;
      Sent   : N32;
   begin
      Key_Update.Build_Key_Update (KU_Buf, KU_Len, Request => False);

      if S.Role = Role_Client then
         Records.Build_Encrypted_Record
           (Plaintext  => KU_Buf (0 .. KU_Len - 1),
            Inner_Type => 16#16#,
            Keys       => S.Client_App,
            Output     => S.Output,
            Bytes_Out  => Sent);
         if Sent = 0 then
            return;   --  no room; retry on the next write

         end if;
         SPARKTLSCrypto.AES_GCM.Clear (S.Write_GCM);
         S.Write_GCM_Prepared := False;
         S.Write_Key_Epoch := S.Write_Key_Epoch + 1;
         Key_Update.Update_Secret
           (S.Client_App_Secret, S.App_Secret_Len, S.Client_App, S.Negotiated_Suite);
      else
         Records.Build_Encrypted_Record
           (Plaintext  => KU_Buf (0 .. KU_Len - 1),
            Inner_Type => 16#16#,
            Keys       => S.Server_App,
            Output     => S.Output,
            Bytes_Out  => Sent);
         if Sent = 0 then
            return;
         end if;
         SPARKTLSCrypto.AES_GCM.Clear (S.Write_GCM);
         S.Write_GCM_Prepared := False;
         S.Write_Key_Epoch := S.Write_Key_Epoch + 1;
         Key_Update.Update_Secret
           (S.Server_App_Secret, S.App_Secret_Len, S.Server_App, S.Negotiated_Suite);
      end if;

      S.Key_Update_Pending := False;
      pragma Assert (Key_Invariant (S));
   end Flush_Pending_Key_Update;

   procedure Request_Key_Update (S : in out Session) is
   begin
      --  TLS 1.2 has no rekey mechanism, and without retained traffic
      --  secrets there is nothing to ratchet from.
      if S.Version /= TLS_1_3
        or else S.Negotiated_Suite not in TLS13_Suite
        or else S.App_Secret_Len /= Expected_App_Secret_Len (S.Version, S.Negotiated_Suite)
      then
         return;
      end if;

      --  Flush immediately rather than deferring to the next write. The
      --  deferred path exists to collapse a BURST of peer requests into one
      --  reply; an explicit application request should take effect when it
      --  is made, so the caller can drain and know it is done.
      S.Key_Update_Pending := True;
      Flush_Pending_Key_Update (S);
   end Request_Key_Update;

   procedure Drop (S : in out Session; Pool : in out Handshake_Pool) is
   begin
      --  A slot outside Pool belongs to another pool, which is not ours to
      --  free; the session is scrubbed and closed all the same.
      if S.Slot /= No_Slot and then S.Slot <= Pool.Size then
         SPARKTLS.HS_Pool.Release (Pool, S.Slot);
      end if;
      S.Slot := No_Slot;
      Set_State (S, Closed);
      --  Always scrub S.HC regardless of whether a pool slot was attached
      --  (e.g. a configured/errored session with resume tickets).
      Scrub_Handshake_Context (S.HC);
      Sanitize_Keys (S);
      Scrub_Ticket_Secrets (S);
   end Drop;

   procedure Write_Plaintext (S : in out Session; Plaintext : in Byte_Seq; Bytes_Written : out N32)
   is
      --  RFC 8446 5.1 caps a single TLS record at 2^14 bytes of
      --  plaintext. Larger writes are queued as multiple records.
      --
      --  Check output capacity before encryption. The record builders
      --  own nonce/sequence advancement, so this procedure only calls
      --  them when the whole record can fit in S.Output.
      Total          : constant N32 := N32 (Plaintext'Length);
      Pos            : N32 := 0;
      Chunk          : N32;
      Enc_Out        : N32;
      TLS13_Overhead : constant N32 := 22; -- header + inner type + tag
      TLS12_Overhead : constant N32 := 29; -- header + explicit nonce + tag
      Overhead       : constant N32 :=
        (if S.Version = TLS_1_2 then TLS12_Overhead else TLS13_Overhead);
   begin
      if S.Version = TLS_Undetermined then
         Bytes_Written := 0;
         return;
      end if;

      --  RFC 8446 4.6.3: if the peer asked us to rekey, we MUST send our
      --  KeyUpdate before the next Application Data record. Flushing it
      --  here -- rather than inline when the request arrived -- is what
      --  collapses a burst of requests into a single reply, and is also
      --  what makes the reply correct when it is discovered mid-write.
      --
      --  TLS 1.3 only: TLS 1.2 has no rekey mechanism.
      --  Two reasons to rotate our write key before sending, both
      --  discharged by the same mechanism:
      --
      --   1. The peer asked (RFC 8446 4.6.3 request_update). We owe them a
      --      KeyUpdate before the next Application Data record.
      --   2. We are approaching the RFC 8446 5.5 AEAD usage limit on our
      --      OWN write direction. Nobody will ask us to do this -- a
      --      KeyUpdate rotates only the sender's key, so protecting our
      --      write direction is ours alone to do. Without it a long-lived
      --      high-volume connection runs past the AEAD security margin and,
      --      eventually, toward the modular wrap that would reuse nonces.
      if S.Version = TLS_1_3
        and then (S.Key_Update_Pending or else Write_Key_Exhausted (S))
      then
         if S.Negotiated_Suite not in TLS13_Suite
           or else S.App_Secret_Len /= Expected_App_Secret_Len (S.Version, S.Negotiated_Suite)
         then
            Bytes_Written := 0;
            return;
         end if;
         S.Key_Update_Pending := True;
         Flush_Pending_Key_Update (S);
         --  RFC 8446 4.6.3 / 5.5: if Output lacked room for the KeyUpdate
         --  record (or the suite is invalid), stop immediately rather than
         --  encrypting Application Data ahead of the KeyUpdate or past the
         --  AEAD usage cap. The caller will drain S.Output and retry.
         if S.Key_Update_Pending then
            Bytes_Written := 0;
            return;
         end if;
      end if;

      if S.Key_Update_Pending or else Write_Key_Exhausted (S) then
         Bytes_Written := 0;
         return;
      end if;

      if S.Version = TLS_1_3
        and then not SPARKTLSCrypto.AES_GCM.Is_Prepared (S.Write_GCM)
      then
         declare
            Keys : constant Traffic_Keys :=
              (if S.Role = Role_Client then S.Client_App else S.Server_App);
         begin
            case Keys.Suite is
               when Suite_AES_128_GCM_SHA256 =>
                  declare
                     K : AES.AES128_Key := AES.Construct (Keys.Key (0 .. 15));
                  begin
                     SPARKTLSCrypto.AES_GCM.Prepare_128 (S.Write_GCM, K);
                     S.Write_GCM_Prepared := True;
                     S.Write_GCM_Epoch := S.Write_Key_Epoch;
                     pragma Warnings (GNATProve, Off, "statement has no effect");
                     AES.Sanitize (K);
                     pragma Warnings (GNATProve, On, "statement has no effect");
                  end;
               when Suite_AES_256_GCM_SHA384 =>
                  declare
                     K : AES.AES256_Key := AES.Construct (Keys.Key);
                  begin
                     SPARKTLSCrypto.AES_GCM.Prepare_256 (S.Write_GCM, K);
                     S.Write_GCM_Prepared := True;
                     S.Write_GCM_Epoch := S.Write_Key_Epoch;
                     pragma Warnings (GNATProve, Off, "statement has no effect");
                     AES.Sanitize (K);
                     pragma Warnings (GNATProve, On, "statement has no effect");
                  end;
               when others => null;
            end case;
         end;
      end if;

      --  Ensure the prepared schedule matches the active write suite before
      --  passing S.Write_GCM into Build_Encrypted_Record.
      if S.Version = TLS_1_3
        and then SPARKTLSCrypto.AES_GCM.Is_Prepared (S.Write_GCM)
        and then (not S.Write_GCM_Prepared
                  or else (if S.Role = Role_Client
                           then S.Client_App.Suite
                           else S.Server_App.Suite)
                          not in Suite_AES_128_GCM_SHA256 | Suite_AES_256_GCM_SHA384)
      then
         SPARKTLSCrypto.AES_GCM.Clear (S.Write_GCM);
         S.Write_GCM_Prepared := False;
      end if;

      pragma Assert_And_Cut
        (Pos = 0
         and then Total = N32 (Plaintext'Length)
         and then Overhead = (if S.Version = TLS_1_2 then TLS12_Overhead else TLS13_Overhead)
         and then S.State = Connected
         and then Session_Security_Invariant (S)
         and then Auth_Invariant (S)
         and then Policy_Invariant (S)
         and then Key_Invariant (S)
         and then not S.Key_Update_Pending
         and then Write_Counter (S) <= Rekey_After_Records - Rekey_Margin
         and then (if S.Version = TLS_1_3
                     and then SPARKTLSCrypto.AES_GCM.Is_Prepared (S.Write_GCM)
                   then (if S.Role = Role_Client
                         then S.Client_App.Suite
                         else S.Server_App.Suite)
                        in Suite_AES_128_GCM_SHA256 | Suite_AES_256_GCM_SHA384));

      while Pos < Total loop
         pragma
           Loop_Invariant
             (Pos in 0 .. Total
                and S.Role = S.Role'Loop_Entry
                and S.Version = S.Version'Loop_Entry
                and S.State = Connected
                and Session_Security_Invariant (S)
                and Auth_Invariant (S)
                and Policy_Invariant (S)
                and Key_Invariant (S)
                and not S.Key_Update_Pending
                and Write_Counter (S) <= Rekey_After_Records - Rekey_Margin
                and (if S.Version = TLS_1_3
                       and then SPARKTLSCrypto.AES_GCM.Is_Prepared (S.Write_GCM)
                     then (if S.Role = Role_Client
                           then S.Client_App.Suite
                           else S.Server_App.Suite)
                          in Suite_AES_128_GCM_SHA256 | Suite_AES_256_GCM_SHA384));
         pragma Loop_Variant (Increases => Pos);

         Chunk := N32'Min (Max_Record_Plaintext, Total - Pos);

         if Free_Space (S.Output) < Chunk + Overhead then
            exit;
         end if;

         --  Stop at the write budget (cap minus margin): TLS 1.2 cannot
         --  rekey (reserving headroom for close_notify), and TLS 1.3 will
         --  rotate keys at the top of the next Write_Plaintext call.
         if Write_Key_Exhausted (S) then
            exit;
         end if;

         if S.Version = TLS_1_2 then
            --  TLS 1.2's builder still requires a zero-based buffer.
            declare
               Frag_Len : constant N32 := Chunk;
               Frag : constant Byte_Seq (0 .. Frag_Len - 1) :=
                 Plaintext (Plaintext'First + Pos .. Plaintext'First + Pos + Chunk - 1);
            begin
               if S.Role = Role_Client then
                  Records.TLS12.Build_Encrypted_Record_12
                    (Plaintext    => Frag,
                     Content_Type => 16#17#,
                     Keys         => S.Client_App,
                     Implicit_IV  => S.Client_IV_12,
                     Output       => S.Output,
                     Bytes_Out    => Enc_Out);
               else
                  Records.TLS12.Build_Encrypted_Record_12
                    (Plaintext    => Frag,
                     Content_Type => 16#17#,
                     Keys         => S.Server_App,
                     Implicit_IV  => S.Server_IV_12,
                     Output       => S.Output,
                     Bytes_Out    => Enc_Out);
               end if;
            end;
         else
            --  TLS 1.3 accepts the original slice. The record builder
            --  copies it into Output before encrypting in place.
            if S.Role = Role_Client then
               Records.Build_Encrypted_Record
                 (Plaintext  => Plaintext (Plaintext'First + Pos .. Plaintext'First + Pos + Chunk - 1),
                  Inner_Type => 16#17#,
                  Keys       => S.Client_App,
                  Output     => S.Output,
                  Bytes_Out  => Enc_Out,
                  Prepared   => S.Write_GCM);
            else
               Records.Build_Encrypted_Record
                 (Plaintext  => Plaintext (Plaintext'First + Pos .. Plaintext'First + Pos + Chunk - 1),
                  Inner_Type => 16#17#,
                  Keys       => S.Server_App,
                  Output     => S.Output,
                  Bytes_Out  => Enc_Out,
                  Prepared   => S.Write_GCM);
            end if;
         end if;

         exit when Enc_Out = 0;
         Pos := Pos + Chunk;
      end loop;

      pragma Assert_And_Cut
        (Pos <= N32 (Plaintext'Length)
         and then S.State = Connected
         and then Session_Security_Invariant (S)
         and then Auth_Invariant (S)
         and then Policy_Invariant (S)
         and then not S.Key_Update_Pending
         and then Write_Counter (S) <= Rekey_After_Records - Rekey_Margin);

      Bytes_Written := Pos;
   end Write_Plaintext;

   function Session_Secrets_Zeroed (S : Session) return Boolean
   is (Traffic_Keys_Zeroed (S.Client_App)
       and Traffic_Keys_Zeroed (S.Server_App)
       and not SPARKTLSCrypto.AES_GCM.Is_Prepared (S.Write_GCM)
       and S.Client_App_Secret = Bytes_48'(others => 0)
       and S.Server_App_Secret = Bytes_48'(others => 0)
       and S.App_Secret_Len = 0
       and S.Res_Master = Bytes_48'(others => 0)
       and S.Res_Master_Len = 0
       and S.Exporter_Secret = Bytes_48'(others => 0)
       and S.Exporter_Secret_Len = 0
       and S.Exporter_Client_Random = Bytes_32'(others => 0)
       and S.Exporter_Server_Random = Bytes_32'(others => 0)
       and S.Client_IV_12 = Bytes_12'(others => 0)
       and S.Server_IV_12 = Bytes_12'(others => 0)
       and S.App_Data = Byte_Seq'(0 .. Max_Record_Plaintext - 1 => 0)
       and S.App_Data_Len = 0
       and Post_HS_Reasm.Used (S.Post_HS) = 0);

   function Tickets_Zeroed (S : Session) return Boolean
   is (not S.Ticket.Valid
       and S.Ticket.PSK = Bytes_48'(others => 0)
       and S.Ticket.PSK_Len = 0
       and S.Ticket.Ticket_Len = 0
       and not S.TLS12_New_Ticket.Valid
       and S.TLS12_New_Ticket.Master_Secret = Bytes_48'(others => 0)
       and S.TLS12_New_Ticket.Ticket_Len = 0);

   function Handshake_Context_Secrets_Zeroed (HC : Handshake_Context) return Boolean
   is (HC.KE.Shared = Bytes_64'(others => 0)
       and HC.KE.Local_SK = Bytes_32'(others => 0)
       and HC.KE.P256_SK = Bytes_32'(others => 0)
       and HC.KE.P384_SK = Bytes_48'(others => 0)
       and HC.KE.Hybrid_SK = Bytes_32'(others => 0)
       and (for all I in HC.KE.Hybrid_DK'Range => HC.KE.Hybrid_DK (I) = 0)
       and (for all I in HC.KE.MLKEM768_Key_DK'Range => HC.KE.MLKEM768_Key_DK (I) = 0)
       and (for all I in HC.KE.MLKEM1024_Key_DK'Range => HC.KE.MLKEM1024_Key_DK (I) = 0)
       and HC.Client_HS_Secret = Bytes_48'(others => 0)
       and HC.Server_HS_Secret = Bytes_48'(others => 0)
       and HC.Handshake_Secret = Bytes_48'(others => 0)
       and HC.Master_Secret = Bytes_48'(others => 0)
       and Traffic_Keys_Zeroed (HC.Client_HS)
       and Traffic_Keys_Zeroed (HC.Server_HS)
       and HC.Master_Secret_12 = Bytes_48'(others => 0)
       and HC.Client_Write_IV_12 = Bytes_12'(others => 0)
       and HC.Server_Write_IV_12 = Bytes_12'(others => 0)
       and HC.T12.Resumed_Master_Secret = Bytes_48'(others => 0)
       and HC.PSK.Value = Bytes_48'(others => 0)
       and HC.PSK.Binder = Bytes_48'(others => 0)
       and not HC.Cfg.Resume_Ticket.Valid
       and HC.Cfg.Resume_Ticket.PSK = Bytes_48'(others => 0)
       and not HC.Cfg.TLS12_Resume_Ticket.Valid
       and HC.Cfg.TLS12_Resume_Ticket.Master_Secret = Bytes_48'(others => 0));

   function Session_HC_Secrets_Zeroed (S : Session) return Boolean
   is (Handshake_Context_Secrets_Zeroed (S.HC));

   function Error_State_Scrubbed (S : Session) return Boolean
   is (Session_Secrets_Zeroed (S)
       and then Tickets_Zeroed (S)
       and then Handshake_Context_Secrets_Zeroed (S.HC));

   procedure Lemma_Error_State_Scrubbed (S : Session) is
   begin
      null;
   end Lemma_Error_State_Scrubbed;

   --  Zeroing bodies behind Sanitize_Keys, Scrub_Ticket_Secrets and
   --  Scrub_Handshake_Context, shared with Enter_Error_State. Their frame
   --  Posts carry the fields Enter_Error_State promises to leave alone.
   procedure Zero_Keys (S : in out Session)
   with
     Post =>
       Session_Secrets_Zeroed (S)
       and Tickets_Zeroed (S) = Tickets_Zeroed (S)'Old
       and Handshake_Context_Secrets_Zeroed (S.HC) = Handshake_Context_Secrets_Zeroed (S.HC)'Old
       and S.Client_App.Key = Bytes_32'(others => 0)
       and S.Server_App.Key = Bytes_32'(others => 0)
       and S.Client_App.IV = Bytes_12'(others => 0)
       and S.Server_App.IV = Bytes_12'(others => 0)
       and S.Res_Master = Bytes_48'(others => 0)
       and S.Exporter_Secret = Bytes_48'(others => 0)
       and S.State = S.State'Old
       and S.Last_Error = S.Last_Error'Old
       and S.Input.Read_Pos = S.Input.Read_Pos'Old
       and S.Input.Write_Pos = S.Input.Write_Pos'Old
       and S.Output.Read_Pos = S.Output.Read_Pos'Old
       and S.Output.Write_Pos = S.Output.Write_Pos'Old
       and S.Flight_Start = S.Flight_Start'Old
       and S.In_Flight = S.In_Flight'Old
       and S.Slot = S.Slot'Old
       and S.Version = S.Version'Old
       and S.Negotiated_Suite = S.Negotiated_Suite'Old;

   procedure Zero_Keys (S : in out Session) is
   begin
      SPARKTLSCrypto.AES_GCM.Clear (S.Write_GCM);
      S.Write_GCM_Prepared := False;
      S.Write_Key_Epoch := S.Write_Key_Epoch + 1;
      --  Traffic keys (both directions), counters and suites cleared
      Scrub_Bytes (S.Client_App.Key);
      Scrub_Bytes (S.Client_App.IV);
      S.Client_App.Counter := 0;
      S.Client_App.Suite := Suite_None;
      Scrub_Bytes (S.Server_App.Key);
      Scrub_Bytes (S.Server_App.IV);
      S.Server_App.Counter := 0;
      S.Server_App.Suite := Suite_None;

      --  The traffic secrets the keys above are re-derived from on
      --  KeyUpdate: strictly more valuable than the keys themselves.
      Scrub_Bytes (S.Client_App_Secret);
      Scrub_Bytes (S.Server_App_Secret);
      S.App_Secret_Len := 0;

      --  Resumption master secret
      Scrub_Bytes (S.Res_Master);
      S.Res_Master_Len := 0;

      --  Exporter material
      Scrub_Bytes (S.Exporter_Secret);
      S.Exporter_Secret_Len := 0;
      Scrub_Bytes (S.Exporter_Client_Random);
      Scrub_Bytes (S.Exporter_Server_Random);

      --  TLS 1.2 implicit IVs
      Scrub_Bytes (S.Client_IV_12);
      Scrub_Bytes (S.Server_IV_12);

      --  Buffered decrypted application plaintext & post-HS reassembly
      Scrub_Bytes (S.App_Data);
      S.App_Data_Len := 0;
      Post_HS_Reasm.Reset (S.Post_HS);
   end Zero_Keys;

   procedure Zero_Ticket_Secrets (S : in out Session)
   with
     Post =>
       Tickets_Zeroed (S)
       and Session_Secrets_Zeroed (S) = Session_Secrets_Zeroed (S)'Old
       and Handshake_Context_Secrets_Zeroed (S.HC) = Handshake_Context_Secrets_Zeroed (S.HC)'Old
       and S.Ticket.Valid = False
       and S.State = S.State'Old
       and S.Last_Error = S.Last_Error'Old
       and S.Input.Read_Pos = S.Input.Read_Pos'Old
       and S.Input.Write_Pos = S.Input.Write_Pos'Old
       and S.Output.Read_Pos = S.Output.Read_Pos'Old
       and S.Output.Write_Pos = S.Output.Write_Pos'Old
       and S.Flight_Start = S.Flight_Start'Old
       and S.In_Flight = S.In_Flight'Old
       and S.Slot = S.Slot'Old
       and S.Version = S.Version'Old
       and S.Negotiated_Suite = S.Negotiated_Suite'Old;

   procedure Zero_Ticket_Secrets (S : in out Session) is
   begin
      Scrub_Bytes (S.Ticket.PSK);
      Scrub_Bytes (S.Ticket.Ticket);
      S.Ticket.Ticket_Len := 0;
      S.Ticket.PSK_Len := 0;
      S.Ticket.Valid := False;
      Scrub_Bytes (S.TLS12_New_Ticket.Master_Secret);
      Scrub_Bytes (S.TLS12_New_Ticket.Ticket);
      S.TLS12_New_Ticket.Ticket_Len := 0;
      S.TLS12_New_Ticket.Valid := False;
   end Zero_Ticket_Secrets;

   procedure Zero_Handshake_Context (HC : in out Handshake_Context)
   with Post => Handshake_Context_Secrets_Zeroed (HC);

   procedure Zero_Handshake_Context (HC : in out Handshake_Context) is
   begin
      --  Key exchange: private scalars and the shared secret
      Scrub_Bytes (HC.KE.Shared);
      Scrub_Bytes (HC.KE.Local_SK);
      Scrub_Bytes (HC.KE.P256_SK);
      Scrub_Bytes (HC.KE.P384_SK);
      --  X25519MLKEM768 and pure ML-KEM-768/1024: the X25519 private half
      --  and all ML-KEM decapsulation keys (ciphertexts and EKs are public)
      Scrub_Bytes (HC.KE.Hybrid_SK);
      MLKEM.Sanitize (HC.KE.Hybrid_DK);
      MLKEM.Sanitize (HC.KE.MLKEM768_Key_DK);
      MLKEM.Sanitize (HC.KE.MLKEM1024_Key_DK);
      --  Key schedule
      Scrub_Bytes (HC.Client_HS_Secret);
      Scrub_Bytes (HC.Server_HS_Secret);
      Scrub_Bytes (HC.Handshake_Secret);
      Scrub_Bytes (HC.Master_Secret);
      --  Handshake traffic keys and IVs (the pre-2026-09 scrub missed
      --  these: the one category of live key material it skipped)
      Scrub_Bytes (HC.Client_HS.Key);
      Scrub_Bytes (HC.Client_HS.IV);
      HC.Client_HS.Counter := 0;
      HC.Client_HS.Suite := Suite_None;
      Scrub_Bytes (HC.Server_HS.Key);
      Scrub_Bytes (HC.Server_HS.IV);
      HC.Server_HS.Counter := 0;
      HC.Server_HS.Suite := Suite_None;
      --  TLS 1.2
      Scrub_Bytes (HC.Master_Secret_12);
      Scrub_Bytes (HC.Client_Write_IV_12);
      Scrub_Bytes (HC.Server_Write_IV_12);
      Scrub_Bytes (HC.T12.Resumed_Master_Secret);
      Scrub_Bytes (HC.T12.Peer_Ticket);
      HC.T12.Peer_Ticket_Len := 0;
      HC.T12.Client_Authed := False;
      Scrub_Bytes (HC.EMS_Session_Hash);
      --  PSK / binder and configured resumption ticket copies
      Scrub_Bytes (HC.PSK.Value);
      HC.PSK.Value_Len := 0;
      Scrub_Bytes (HC.PSK.Binder);
      HC.PSK.Binder_Len := 0;
      Scrub_Bytes (HC.PSK.Binder_Hash_256);
      Scrub_Bytes (HC.PSK.Binder_Hash_384);
      Scrub_Bytes (HC.PSK.Offer_ID);
      HC.PSK.Offer_ID_Len := 0;
      HC.PSK.Offer_Age := 0;
      HC.PSK.Age_Fresh := False;
      Scrub_Bytes (HC.Cfg.Resume_Ticket.PSK);
      Scrub_Bytes (HC.Cfg.Resume_Ticket.Ticket);
      HC.Cfg.Resume_Ticket.PSK_Len := 0;
      HC.Cfg.Resume_Ticket.Ticket_Len := 0;
      HC.Cfg.Resume_Ticket.Valid := False;
      Scrub_Bytes (HC.Cfg.TLS12_Resume_Ticket.Master_Secret);
      Scrub_Bytes (HC.Cfg.TLS12_Resume_Ticket.Ticket);
      HC.Cfg.TLS12_Resume_Ticket.Ticket_Len := 0;
      HC.Cfg.TLS12_Resume_Ticket.Valid := False;
      --  Transcript (plaintext handshake) and randoms
      SPARKTLS_Transcript.Wipe (HC.TS);
      Scrub_Bytes (HC.Client_Random);
      Scrub_Bytes (HC.Server_Random);
   end Zero_Handshake_Context;

   procedure Sanitize_Keys (S : in out Session) is
   begin
      Zero_Keys (S);
   end Sanitize_Keys;

   procedure Scrub_Ticket_Secrets (S : in out Session) is
   begin
      Zero_Ticket_Secrets (S);
   end Scrub_Ticket_Secrets;

   procedure Scrub_Handshake_Context (HC : in out Handshake_Context) is
   begin
      Zero_Handshake_Context (HC);
   end Scrub_Handshake_Context;

   procedure Enter_Error_State (S : in out Session; Err : Error_Code) is
   begin
      Zero_Keys (S);
      Zero_Ticket_Secrets (S);
      Zero_Handshake_Context (S.HC);
      S.Auth := (others => <>);
      S.Last_Error := Err;
      S.State := Error_State;
   end Enter_Error_State;

   ----------------------------------------------------------------------------
   --  RFC 8446 4.2 extension policy table
   --
   --  One row per known IANA extension type. Where_Allowed is the
   --  set of message types the extension MAY appear in (server-side;
   --  CH coverage is via Tag_Is_Offered_Static). Requires_Offer is
   --  True for everything that's a server "echo / reply"  i.e. the
   --  server may only include it if the client offered it. Empty_Echo
   --  is True for extensions whose echoed body must be zero bytes
   --  (RFC 6066 3 SNI ack, RFC 7627 EMS, etc.).
   ----------------------------------------------------------------------------
   function Ext_Policy_For (Tag : Interfaces.Unsigned_16) return Ext_Policy is
   begin
      case Tag is
         when 16#0000# =>
            --  server_name (RFC 6066)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_SH12 | E_EE => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => True,
               Always_In_CH   => False);

         when 16#000A# =>
            --  supported_groups (RFC 7919, RFC 8446)
            --  Strictly RFC 8446 4.2 only lists CH/EE, but in
            --  practice some TLS 1.2 servers echo supported_groups
            --  in SH for client-preference signaling  clients must
            --  tolerate. BoGo SupportedCurves-ServerHello-TLS12.
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_EE | E_SH12 => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => False,
               Always_In_CH   => True);

         when 16#000B# =>
            --  ec_point_formats (RFC 4492 / 8422)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_SH12 => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => False,
               Always_In_CH   => True);

         when 16#000D# =>
            --  signature_algorithms (RFC 8446 4.2.3)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_CR => True, others => False),
               Requires_Offer => False,
               Empty_Echo     => False,
               Always_In_CH   => True);

         when 16#000F# =>
            --  heartbeat (RFC 6520)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_EE => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => False,
               Always_In_CH   => False);

         when 16#0010# =>
            --  ALPN (RFC 7301)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_SH12 | E_EE => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => False,
               Always_In_CH   => False);

         when 16#0012# =>
            --  signed_certificate_timestamp (RFC 6962)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_SH12 | E_CR | E_CT => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => False,
               Always_In_CH   => False);

         when 16#0005# =>
            --  status_request (RFC 6066 8): offered by the client when
            --  Cfg.Request_OCSP_Staple; a TLS 1.2 server echoes it EMPTY
            --  in ServerHello and then sends CertificateStatus; a TLS 1.3
            --  server answers inside CertificateEntry.extensions (E_CT,
            --  body = CertificateStatus). Never in SH13 / EE (RFC 8446 4.2).
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_SH12 | E_CT => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => True,
               Always_In_CH   => False);

         when 16#0017# =>
            --  extended_master_secret (RFC 7627)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_SH12 => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => True,
               Always_In_CH   => False);

         when 16#001B# =>
            --  compress_certificate (RFC 8879)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_CR => True, others => False),
               Requires_Offer => False,
               Empty_Echo     => False,
               Always_In_CH   => False);

         when 16#001C# =>
            --  record_size_limit (RFC 8449)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_SH12 | E_EE => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => False,
               Always_In_CH   => False);

         when 16#0023# =>
            --  session_ticket (RFC 5077)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_SH12 => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => False,
               Always_In_CH   => False);

         when 16#0029# =>
            --  pre_shared_key (RFC 8446 4.2.11)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_SH13 => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => False,
               Always_In_CH   => False);

         when 16#002A# =>
            --  early_data (RFC 8446 4.2.10)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_EE | E_NST => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => False,
               Always_In_CH   => False);

         when 16#002B# =>
            --  supported_versions (RFC 8446 4.2.1)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_SH13 | E_HRR => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => False,
               Always_In_CH   => True);

         when 16#002C# =>
            --  cookie (RFC 8446 4.2.2)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_HRR => True, others => False),
               Requires_Offer => False,
               Empty_Echo     => False,
               Always_In_CH   => False);

         when 16#002D# =>
            --  psk_key_exchange_modes (RFC 8446 4.2.9)
            return
              (Known          => True,
               Where_Allowed  => (E_CH => True, others => False),
               Requires_Offer => False,
               Empty_Echo     => False,
               Always_In_CH   => False);

         when 16#002F# =>
            --  certificate_authorities (RFC 8446 4.2.4)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_CR => True, others => False),
               Requires_Offer => False,
               Empty_Echo     => False,
               Always_In_CH   => False);

         when 16#0032# =>
            --  signature_algorithms_cert (RFC 8446 4.2.3)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_CR => True, others => False),
               Requires_Offer => False,
               Empty_Echo     => False,
               Always_In_CH   => False);

         when 16#0033# =>
            --  key_share (RFC 8446 4.2.8)
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_SH13 | E_HRR => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => False,
               Always_In_CH   => True);

         when 16#FF01# =>
            --  renegotiation_info (RFC 5746). The client offers neither
            --  the extension nor the SCSV, so a server echo is unsolicited
            --  and rejected here (3.4: a client that did not offer it MUST
            --  abort on receipt). Apply_SH_Extension validates the body for
            --  the case where it is ever offered.
            return
              (Known          => True,
               Where_Allowed  => (E_CH | E_SH12 => True, others => False),
               Requires_Offer => True,
               Empty_Echo     => False,
               Always_In_CH   => False);

         when others =>
            --  Unknown / unsupported extension. Where_Allowed empty,
            --  so any appearance in a server-generated message will
            --  reject as unsupported_extension. Requires_Offer is
            --  irrelevant (default).
            return
              (Known          => False,
               Where_Allowed  => (others => False),
               Requires_Offer => True,
               Empty_Echo     => False,
               Always_In_CH   => False);
      end case;
   end Ext_Policy_For;

   procedure Validate_Server_Ext
     (Where    : in Ext_Where;
      Tag      : in Interfaces.Unsigned_16;
      Body_Len : in N32;
      HC       : in Handshake_Context;
      OK       : out Boolean;
      Err      : out Error_Code)
   is
      Policy : constant Ext_Policy := Ext_Policy_For (Tag);
   begin
      OK := True;
      Err := No_Error;

      --  Unknown extension tag. RFC 8446 4.3.2 / 4.4: clients MUST
      --  ignore unrecognised extensions in CR / CT / NST (extension
      --  points designed for forward extensibility). Elsewhere  SH,
      --  EE, HRR  unknown tags are forbidden because the server can
      --  only echo extensions the client offered, and we don't offer
      --  unknown tags. BoGo
      --  UnknownExtensionInCertificateRequest-TLS13 confirms the CR
      --  ignore behaviour.
      if not Policy.Known then
         if Where = E_CR or Where = E_CT or Where = E_NST then
            return;
         end if;
         OK := False;
         Err := Unsupported_Extension;
         return;
      end if;

      if not Policy.Where_Allowed (Where) then
         OK := False;
         Err := Unsupported_Extension;
         return;
      end if;

      if Policy.Requires_Offer and then not Tag_Is_Offered (Tag, HC) then
         OK := False;
         Err := Unsupported_Extension;
         return;
      end if;

      if Policy.Empty_Echo and then Body_Len /= 0 then
         OK := False;
         Err := Decode_Error;
         return;
      end if;
   end Validate_Server_Ext;

   procedure Validate_ALPN_Echo_Body
     (Data       : in Byte_Seq;
      Body_Start : in N32;
      E_Len      : in N32;
      HC         : in Handshake_Context;
      ALPN       : in out Hostname_Buf;
      OK         : out Boolean;
      Err        : out Error_Code) is
   begin
      OK := True;
      Err := No_Error;

      --  Smallest valid body is 4: list_len(2)+proto_len(1)+1 byte.
      if E_Len < 4 then
         OK := False;
         Err := Decode_Error;
         return;
      end if;

      declare
         List_Len  : constant N32 := N32 (Data (Body_Start)) * 256 + N32 (Data (Body_Start + 1));
         Proto_Len : constant N32 := N32 (Data (Body_Start + 2));
      begin
         if Proto_Len = 0 or List_Len /= 1 + Proto_Len or 2 + List_Len /= E_Len then
            OK := False;
            Err := Decode_Error;
            return;
         end if;

         --  RFC 7301 3.2: chosen proto MUST be one we offered.
         if Proto_Len > N32 (Max_Hostname_Len) then
            OK := False;
            Err := Illegal_Parameter;
            return;
         end if;

         declare
            Match : Boolean := False;
         begin
            if HC.Cfg.ALPN_Count > 0 then
               for P in ALPN_Index loop
                  exit when P > HC.Cfg.ALPN_Count;
                  if Proto_Len = N32 (HC.Cfg.ALPN_List (P).Len) then
                     Match := True;
                     for I in 1 .. Natural (Proto_Len) loop
                        if Character'Val (Data (Body_Start + 2 + N32 (I)))
                          /= HC.Cfg.ALPN_List (P).Data (I)
                        then
                           Match := False;
                           exit;
                        end if;
                     end loop;
                     exit when Match;
                  end if;
               end loop;
            elsif Proto_Len = N32 (HC.Cfg.ALPN.Len) then
               Match := True;
               for I in 1 .. Natural (Proto_Len) loop
                  if Character'Val (Data (Body_Start + 2 + N32 (I))) /= HC.Cfg.ALPN.Data (I) then
                     Match := False;
                     exit;
                  end if;
               end loop;
            end if;

            if not Match then
               OK := False;
               Err := Illegal_Parameter;
               return;
            end if;
         end;

         --  Match  copy into Negotiated_ALPN.
         ALPN.Len := Natural (Proto_Len);
         for I in 1 .. Natural (Proto_Len) loop
            pragma
              Loop_Invariant
                (ALPN.Len = Natural (Proto_Len) and Proto_Len <= N32 (Max_Hostname_Len));
            ALPN.Data (I) := Character'Val (Data (Body_Start + 2 + N32 (I)));
         end loop;
      end;
   end Validate_ALPN_Echo_Body;

   procedure Export_Keying_Material
     (S           : in Session;
      Label       : in String;
      Context     : in Byte_Seq;
      Use_Context : in Boolean;
      Output      : out Byte_Seq;
      OK          : out Boolean) is
   begin
      Output := (others => 0);
      OK := False;

      if S.State /= Connected or else S.Exporter_Secret_Len = 0 then
         return;
      end if;

      if S.Version = TLS_Undetermined then
         return;
      elsif S.Version = TLS_1_2 then
         if S.Exporter_Secret_Len /= 48
           or else SPARKTLS.Key_Schedule_12.Is_Reserved_TLS12_Label (Label)
         then
            return;
         end if;

         SPARKTLS.Key_Schedule_12.Export_Keying_Material_12
           (Output        => Output,
            Master        => S.Exporter_Secret,
            Client_Random => S.Exporter_Client_Random,
            Server_Random => S.Exporter_Server_Random,
            Label         => Label,
            Context       => Context,
            Use_Context   => Use_Context,
            Use_SHA384    =>
              S.Negotiated_Suite in
                Suite_ECDHE_RSA_AES256_GCM_SHA384
                | Suite_ECDHE_ECDSA_AES256_GCM_SHA384
              );
         OK := True;
      elsif Label'Length = 0 then
         return;
      elsif S.Exporter_Secret_Len = 48 then
         declare
            Empty_Ctx : constant Byte_Seq (1 .. 0) := (others => 0);
            Tmp       : SPARKTLSCrypto.HKDF384.OKM384_Seq (0 .. Output'Length - 1);
         begin
            --  RFC 8446 7.5: if no context is provided (Use_Context = False),
            --  a zero-length context value MUST be used rather than Context.
            if Use_Context then
               SPARKTLS.Key_Schedule.Export_Keying_Material_384
                 (Output          => Tmp,
                  Exporter_Master => S.Exporter_Secret,
                  Label           => Label,
                  Context         => Context);
            else
               SPARKTLS.Key_Schedule.Export_Keying_Material_384
                 (Output          => Tmp,
                  Exporter_Master => S.Exporter_Secret,
                  Label           => Label,
                  Context         => Empty_Ctx);
            end if;
            Output := Byte_Seq (Tmp);
            pragma Warnings (GNATprove, Off, "statement has no effect");
            pragma Warnings (GNATprove, Off, "*is set by*");
            Tmp := (others => 0);
            pragma Inspection_Point (Tmp);
            pragma Warnings (GNATprove, On, "*is set by*");
            pragma Warnings (GNATprove, On, "statement has no effect");
            OK := True;
         end;
      elsif S.Exporter_Secret_Len = 32 then
         declare
            Empty_Ctx : constant Byte_Seq (1 .. 0) := (others => 0);
            Tmp       : SPARKTLSCrypto.HKDF.OKM_Seq (0 .. Output'Length - 1);
         begin
            if Use_Context then
               SPARKTLS.Key_Schedule.Export_Keying_Material
                 (Output          => Tmp,
                  Exporter_Master => S.Exporter_Secret (0 .. 31),
                  Label           => Label,
                  Context         => Context);
            else
               SPARKTLS.Key_Schedule.Export_Keying_Material
                 (Output          => Tmp,
                  Exporter_Master => S.Exporter_Secret (0 .. 31),
                  Label           => Label,
                  Context         => Empty_Ctx);
            end if;
            Output := Byte_Seq (Tmp);
            pragma Warnings (GNATprove, Off, "statement has no effect");
            pragma Warnings (GNATprove, Off, "*is set by*");
            Tmp := (others => 0);
            pragma Inspection_Point (Tmp);
            pragma Warnings (GNATprove, On, "*is set by*");
            pragma Warnings (GNATprove, On, "statement has no effect");
            OK := True;
         end;
      end if;
   end Export_Keying_Material;

   --------------
   -- Describe --
   --------------

   function Describe (E : Error_Code) return String is
   begin
      --  A complete case expression: adding an Error_Code value without a
      --  description here is a compile error, not a silently wrong string.
      case E is
         when No_Error =>
            return "no error";

         when Unexpected_Message =>
            return
              "unexpected handshake message for the current state " & "(RFC 8446 6.2, alert 10)";

         when Bad_Record_MAC =>
            return "record failed AEAD authentication (RFC 8446 5.2, " & "alert 20)";

         when Record_Overflow =>
            return "record exceeded the maximum permitted length " & "(RFC 8446 5.1, alert 22)";

         when Handshake_Failure =>
            return
              "could not negotiate an acceptable set of security "
              & "parameters (RFC 8446 6.2, alert 40)";

         when Bad_Certificate =>
            return "peer certificate rejected: malformed, unparseable, or "
              & "(Hard_Fail) no usable revocation evidence (alert 42)";

         when Certificate_Unknown =>
            return
              "peer certificate was rejected by the application verification "
              & "hook, Config.Verify_Peer (alert 46)";

         when Certificate_Expired =>
            return "peer certificate is expired or not yet valid (alert 45)";

         when Certificate_Revoked =>
            return
              "peer certificate is revoked according to a stapled OCSP "
              & "response or a configured CRL (RFC 8446 6.2, alert 44)";

         when Bad_Certificate_Status_Response =>
            return
              "stapled OCSP response was missing, malformed or unverifiable "
              & "(RFC 6066 8 / RFC 7633, alert 113)";

         when Certificate_Verify_Failed =>
            return
              "peer certificate chain did not validate against the "
              & "trust store, or the hostname did not match (alert 51)";

         when Certificate_Required =>
            return
              "a client certificate was required but none was sent " & "(RFC 8446 6, alert 116)";

         when Decode_Error =>
            return
              "a message could not be decoded: a length or field was "
              & "inconsistent with the wire format (alert 50)";

         when Illegal_Parameter =>
            return "a field was syntactically correct but not permitted " & "here (alert 47)";

         when Protocol_Version =>
            return "peer offered no protocol version this configuration " & "accepts (alert 70)";

         when Unsupported_Extension =>
            return "peer sent an extension not offered in ClientHello " & "(RFC 8446 6, alert 110)";

         when Missing_Extension =>
            return "a required extension was absent (RFC 8446 6, alert 109)";

         when No_Application_Protocol =>
            return "no mutually supported ALPN protocol " & "(RFC 7301 3.2, alert 120)";

         when Internal_Error =>
            return "internal error: an invariant was violated (alert 80)";

         when Entropy_Failure =>
            return "the random generator returned nothing; the operation was abandoned (alert 80)";

         when Insufficient_Buffer =>
            return "the caller-supplied buffer was too small for the data";

         when Bad_Configuration =>
            return "the Config cannot start a handshake (missing RNG, missing server identity or " &
              "incoherent mTLS settings)";

         when No_Free_Sessions =>
            return "all handshake pool slots are in use; retry after a session completes or raise" &
              " the HS_Pool capacity";

         when Unsupported_Cipher_Suite =>
            return "peer selected a cipher suite this build does not " & "implement";
      end case;
   end Describe;

   ----------------------
   -- Error_From_Alert --
   ----------------------

   function Error_From_Alert (Description : Byte) return Error_Code is
   begin
      case Description is
         when 40 =>
            return Handshake_Failure;           --  handshake_failure

         when 42 | 43 =>
            return Bad_Certificate;             --  bad/unsupported cert

         when 44 =>
            return Certificate_Verify_Failed;   --  certificate_revoked

         when 45 =>
            return Certificate_Expired;         --  certificate_expired

         when 46 =>
            return Certificate_Unknown;         --  certificate_unknown

         when 47 =>
            return Illegal_Parameter;           --  illegal_parameter

         when 48 =>
            return Certificate_Verify_Failed;   --  unknown_ca

         when 49 =>
            return Certificate_Verify_Failed;   --  access_denied

         when 50 =>
            return Decode_Error;                --  decode_error

         when 51 =>
            return Certificate_Verify_Failed;   --  decrypt_error

         when 70 =>
            return Protocol_Version;            --  protocol_version

         when 71 =>
            return Handshake_Failure;           --  insufficient_security

         when 80 =>
            return Internal_Error;              --  internal_error

         when 109 =>
            return Missing_Extension;           --  missing_extension

         when 110 =>
            return Unsupported_Extension;       --  unsupported_extension

         when 112 =>
            return Illegal_Parameter;           --  unrecognized_name

         when 116 =>
            return Certificate_Required;        --  certificate_required

         when 120 =>
            return No_Application_Protocol;     --  no_application_protocol

         when others =>
            return Handshake_Failure;
      end case;
   end Error_From_Alert;

   ----------------------------------------------------------------------------
   --  To_Name
   ----------------------------------------------------------------------------
   function To_Name (ALPN_Str : String) return Hostname_Buf
   is
   begin
      return HB : Hostname_Buf do
         HB.Data (1 .. ALPN_Str'Length) := ALPN_Str;
         HB.Len := ALPN_Str'Length;
      end return;
   end To_Name;


   ----------------------------------------------------------------------------
   --  Draw
   ----------------------------------------------------------------------------
   procedure Draw
     (Output : out Byte_Seq;
      OK     : out Boolean)
   is
   begin
      SPARKTLS.RBG.Random (Output, OK);
      if OK and then All_Zero_Bytes (Output) then
         OK := False;
      end if;
   end Draw;



   ----------------------------------------------------------------------------
   --  Set_OCSP_Staple
   ----------------------------------------------------------------------------
   procedure Set_OCSP_Staple
     (Id : in out Identity; Response : in Byte_Seq; OK : out Boolean) is
   begin
      Id.OCSP_Staple := (others => 0);
      if Response'Length > Max_OCSP_Response then
         Id.OCSP_Staple_Len := 0;
         OK := False;
         return;
      end if;
      declare
         L : constant N32 := N32 (Response'Length);
      begin
         if L > 0 then
            Id.OCSP_Staple (0 .. L - 1) := Response (Response'First .. Response'First + L - 1);
         end if;
         Id.OCSP_Staple_Len := L;
      end;
      OK := True;
   end Set_OCSP_Staple;

   --  DER Name content bounds: SEQUENCE tag (0x30) then a short or a 1- or
   --  2-byte long-form length; False for anything else.
   procedure DN_Content
     (DN : in Byte_Seq; First : out N32; Last : out N32; OK : out Boolean)
   with
     Pre  => DN'Length in 1 .. Max_Peer_CA_Names,
     Post => (if OK then First in DN'Range and then Last in DN'Range and then First <= Last)
   is
      Hdr : N32;
      Len : N32;
   begin
      First := DN'First;
      Last := DN'First;
      OK := False;
      if DN'Length < 2 or else DN (DN'First) /= 16#30# then
         return;
      end if;
      if DN (DN'First + 1) < 16#80# then
         Hdr := 2;
         Len := N32 (DN (DN'First + 1));
      elsif DN (DN'First + 1) = 16#81# and then DN'Length >= 3 then
         Hdr := 3;
         Len := N32 (DN (DN'First + 2));
      elsif DN (DN'First + 1) = 16#82# and then DN'Length >= 4 then
         Hdr := 4;
         Len := N32 (DN (DN'First + 2)) * 256 + N32 (DN (DN'First + 3));
      else
         return;
      end if;
      if Len = 0 or else Hdr + Len /= N32 (DN'Length) then
         return;
      end if;
      --  Hdr + Len = DN'Length, so the content runs to the end of DN.
      First := DN'First + Hdr;
      Last := DN'Last;
      OK := True;
   end DN_Content;

   function Name_Equals
     (DER : X509.Byte_Seq; Sp : X509.Span; Content : Byte_Seq) return Boolean
   with Pre => Content'Length <= Max_Peer_CA_Names
   is
   begin
      if not Sp.Present or else Sp.First > Sp.Last or else Sp.Last > DER'Last
        or else Sp.First < DER'First
        or else Sp.Last - Sp.First >= X509.N32 (Max_Peer_CA_Names)
        or else N32 (Sp.Last - Sp.First) + 1 /= N32 (Content'Length)
      then
         return False;
      end if;
      for I in 0 .. N32 (Content'Length) - 1 loop
         pragma Loop_Invariant (I < N32 (Content'Length));
         if X509.Byte (Content (Content'First + I)) /= DER (Sp.First + X509.N32 (I)) then
            return False;
         end if;
      end loop;
      return True;
   end Name_Equals;

   function Identity_Issuer_In (Id : Identity; CA_Names : Byte_Seq) return Boolean is
      Total : constant N32 := N32 (CA_Names'Length);
      Pos   : N32 := 0;
   begin
      if Total < 2 then
         return False;
      end if;
      --  Tolerate the outer list length (the wire extension body form).
      if N32 (CA_Names (CA_Names'First)) * 256 + N32 (CA_Names (CA_Names'First + 1)) = Total - 2 then
         Pos := 2;
      end if;
      while Pos + 2 <= Total loop
         pragma Loop_Invariant (Pos <= Total);
         pragma Loop_Variant (Increases => Pos);
         declare
            DN_Len : constant N32 :=
              N32 (CA_Names (CA_Names'First + Pos)) * 256 + N32 (CA_Names (CA_Names'First + Pos + 1));
         begin
            if DN_Len = 0 or else Pos + 2 + DN_Len > Total then
               return False;
            end if;
            declare
               DN : constant Byte_Seq :=
                 CA_Names (CA_Names'First + Pos + 2 .. CA_Names'First + Pos + 1 + DN_Len);
               CF, CL : N32;
               C_OK   : Boolean;
            begin
               DN_Content (DN, CF, CL, C_OK);
               if C_OK then
                  if Id.Cert_Valid
                    and then Name_Equals (Id.Cert_DER, X509.Issuer_Raw (Id.Cert), DN (CF .. CL))
                  then
                     return True;
                  end if;
                  for K in 0 .. Id.Int_Count - 1 loop
                     pragma Loop_Invariant (K < Id.Int_Count);
                     if Id.Ints (K).Present
                       and then Name_Equals (Id.Ints (K).DER, X509.Issuer_Raw (Id.Ints (K).Cert), DN (CF .. CL))
                     then
                        return True;
                     end if;
                  end loop;
               end if;
            end;
            Pos := Pos + 2 + DN_Len;
         end;
      end loop;
      return False;
   end Identity_Issuer_In;

   function TLS12_Cert_Request_Types (S : Session) return Byte_Seq is
     (S.HC.T12.Peer_Cert_Types (0 .. S.HC.T12.Peer_Cert_Types_Len - 1));

   function Local_Identity (S : Session) return Maybe_Identity_Access is
     (Maybe_Identity_Access (S.HC.Cfg.Local));

   function Verify_Sig_Allowed
     (Scheme : Maybe_Sig_Scheme; Policy : Policy_Snapshot) return Boolean
   is (Policy.Verify_Sig_Algo_Count = 0
       or else Sig_Scheme_In_List
                 (Scheme, Policy.Verify_Sig_Algos, Policy.Verify_Sig_Algo_Count));

   procedure Lemma_Verify_Sig_Allowed
     (Scheme : Maybe_Sig_Scheme; Policy : Policy_Snapshot) is
   begin
      null;
   end Lemma_Verify_Sig_Allowed;

end SPARKTLS;
