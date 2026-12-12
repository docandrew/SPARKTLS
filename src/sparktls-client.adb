with Interfaces;          use Interfaces;
with SPARKTLS_Reassembly; use SPARKTLS_Reassembly;
with SPARKTLS.HS_Pool;
with SPARKTLS.RBG;
with SPARKTLS.Records;    use SPARKTLS.Records;
with SPARKTLS.Handshake;
with SPARKTLS.Handshake.Client_Msgs;
with SPARKTLS.Handshake.TLS12;
with SPARKTLS.Tickets;
with SPARKTLS.Records.TLS12;
with SPARKTLS.Client.TLS12;
with SPARKTLS.Client.TLS13;
with SPARKTLS.State_Machine;

package body SPARKTLS.Client
  with SPARK_Mode => On
is
   --  Frame conditions here guard a ghost accessor with 'Old inside an
   --  implication, e.g. "if not Handled then Has_Context (S) =
   --  Has_Context (S)'Old". A potentially unevaluated 'Old must otherwise
   --  statically name an entity, which a function call does not -- and the
   --  alternatives are worse: 'Old on the pointer itself is illegal (a move
   --  on an owning access type), and there is no entity to name for
   --  "is the context still borrowed out". Same allowance already used in
   --  sparktls.ads, handshake-server_msgs.ads, handshake-tls12.ads and
   --  handshake-client_msgs.adb.
   pragma Unevaluated_Use_Of_Old (Allow);

   --  Same_Hostname now lives in the SPARKTLS spec (shared with the TLS 1.2
   --  ticket offer in Handshake.Client_Msgs).

   procedure Check_Resume_Ticket_Usable
     (T                : Session_Ticket;
      Clock            : Get_Time_Fn;
      Server_Name      : Hostname_Buf;
      Algorithms       : FIPS_Mode;
      Versions         : Version_Policy;
      PQ_Policy        : Post_Quantum_Policy;
      Verify_Sig_Algos : Sig_Algo_List;
      Verify_Sig_Count : Natural;
      Usable           : out Boolean)
   with
     Always_Terminates => False,
     Pre               => Verify_Sig_Count <= Max_Sig_Algos,
     Post              =>
       (if Usable then
          T.Valid
          and then Versions /= TLS_1_2_Only
          and then To_Suite (T.Suite) in TLS13_Suite
          and then Suite_Allowed (Algorithms, To_Suite (T.Suite))
          and then T.PSK_Len in 32 | 48
          and then T.PSK_Len = Suite_Hash_Len (To_Suite (T.Suite))
          and then T.Ticket_Len in 1 .. Max_Ticket_Len
          and then T.Lifetime > 0
          and then T.Received_At > 0
          and then Clock /= null
          and then Ticket_Satisfies_PQ_Policy (PQ_Policy, T)
          and then (T.Resumption_Across_Names or else Same_Hostname (T.Server_Name, Server_Name))
          and then (Verify_Sig_Count = 0
                    or else Sig_Scheme_In_List
                              (T.Peer_Sig_Scheme, Verify_Sig_Algos, Verify_Sig_Count)))
   is
      Ticket_Suite : constant Supported_Suite := To_Suite (T.Suite);
   begin
      if not T.Valid
        or else Versions = TLS_1_2_Only
        or else Ticket_Suite not in TLS13_Suite
        or else not Suite_Allowed (Algorithms, Ticket_Suite)
        or else T.PSK_Len not in 32 | 48
        or else T.PSK_Len /= Suite_Hash_Len (Ticket_Suite)
        or else T.Ticket_Len not in 1 .. Max_Ticket_Len
        or else T.Lifetime = 0
      then
         Usable := False;
         return;
      end if;

      if not Ticket_Satisfies_PQ_Policy (PQ_Policy, T) then
         Usable := False;
         return;
      end if;

      if Verify_Sig_Count > 0
        and then not Sig_Scheme_In_List (T.Peer_Sig_Scheme, Verify_Sig_Algos, Verify_Sig_Count)
      then
         Usable := False;
         return;
      end if;

      if not T.Resumption_Across_Names and then not Same_Hostname (T.Server_Name, Server_Name) then
         Usable := False;
         return;
      end if;

      --  RFC 8446 4.6.1: a ticket MUST NOT be used past its lifetime, so
      --  a ticket whose age we cannot know is not usable. Received_At = 0
      --  means it was captured by a clockless client; Clock = null is a
      --  configuration error that Client_Config_Can_Start reports.
      if Clock = null or else T.Received_At = 0 then
         Usable := False;
         return;
      end if;

      declare
         Now      : constant Unsigned_64 := SPARKTLS.Tickets.To_Unix_Seconds (Clock.all);
         Cap_Life : constant Unsigned_32 := Unsigned_32'Min (T.Lifetime, 604_800);
      begin
         Usable :=
           Now >= T.Received_At
           and then Now - T.Received_At < Unsigned_64 (Cap_Life);
      end;
   end Check_Resume_Ticket_Usable;

   ----------------------------------------------------------------------------
   --  Client_Config_Can_Start
   --
   --  A RNG callback must be supplied.
   --
   --  Certificate checking ON (not Skip_Verify) requires a CLOCK, with no
   --  exception for resumption.
   --
   --  A resumption ticket requires a CLOCK too (RFC 8446 4.6.1 lifetime):
   --  configuring Resume_Ticket without Get_Time is a Bad_Configuration
   --  at Init rather than a ticket that silently never gets offered.
   --
   --  A missing TRUST STORE is deliberately NOT fatal here: a client that
   --  only ever resumes legitimately has no roots, and the second
   --  conjunct still lets it start. If such a client is forced into a
   --  full handshake it fails closed at the same runtime guard.
   ----------------------------------------------------------------------------
   function Client_Config_Can_Start (Cfg : Config; Resume_Usable : Boolean) return Boolean
   is (
       --  mTLS identity, if offered, must carry a certificate: the run-time
       --  enforcement of the Valid_Identity_Access predicate (mirrors the
       --  server's Configure check; predicates do not execute in shipped builds).
       Identity_Valid (Cfg.Local.all)
       and then Identity_Can_Sign (Cfg.Local.all, Cfg.Sign)
       and then (Cfg.Algorithms /= FIPS or else Cfg.Min_RSA_Bits >= 2048)
       and then Identity_Key_Allowed (Cfg.Local.all, Cfg.Algorithms, Cfg.Min_RSA_Bits)
       --  A key-share restriction to a group the mode forbids (X25519 in
       --  FIPS mode, or non-PQ under PQ_Required/PQ_Pure_Only) could never
       --  complete a handshake.
       and then Group_Allowed (Cfg.Algorithms, Cfg.Client_Key_Share_Group)
       and then Group_Allowed_For_PQ (Cfg.PQ_Policy, Cfg.Client_Key_Share_Group)
       and then (Cfg.PQ_Policy = PQ_Preferred
                 or else (Cfg.Versions /= TLS_1_2_Only
                          and then Cfg.Offer_Post_Quantum
                          and then (not Cfg.Local.Has_Identity
                                    or else (if Cfg.PQ_Policy = PQ_Pure_Only
                                             then Identity_Chain_Is_Pure_PQ (Cfg.Local.all)
                                             else Is_PQ_Signing_Algo (Cfg.Local.Sign_Algo)))
                          and then (Cfg.Verify_Sig_Algo_Count = 0
                                    or else (for all J in 0 .. Cfg.Verify_Sig_Algo_Count - 1 =>
                                               Is_PQ_Sig_Scheme (Cfg.Verify_Sig_Algos (J))))))
       and then (Cfg.Skip_Verify or else Cfg.Get_Time /= null)
       and then (not Cfg.Resume_Ticket.Valid or else Cfg.Get_Time /= null)
       and then
         (Cfg.Skip_Verify
          or else (Cfg.Trust /= null and then Cfg.Get_Time /= null)
          or else Resume_Usable));

   --  Advance the version-neutral ClientHello/ServerHello prefix.
   procedure Advance_Handshake
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action)
   with
     Pre  =>
       S.State in Client_Hello_Sent | Wait_Server_Hello
       and then Session_Security_Invariant (S),
     Post =>
       Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready);

   procedure Handle_WSH_Frame
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action)
   with
     Pre  =>
       S.State = Wait_Server_Hello
       and then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length),
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready);

   procedure Handle_WSH_HS_Frame
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Rec    : in Records.Parse_Result;
      Result : out Action)
   with
     Pre =>
       S.State = Wait_Server_Hello
       and then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length)

       and then Rec.OK
       and then Rec.Content = Records.Content_Handshake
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

   procedure Parse_SH_From_Reasm
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action)
   with
     Pre  =>
       S.State = Wait_Server_Hello
       and then Has_Message (D.Reasm)
       and then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length),
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if Result = OK and then S.State = Wait_Server_Hello
                 then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length));

   procedure Finalize_SH_Processing
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action)
   with
     Pre  =>
       S.State = Wait_Server_Hello
       and then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length),
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if S.State /= Error_State then not S.Ticket.Valid)
       and then (if S.State /= Error_State and then S.Version = TLS_1_2
                 then not S.HC.CCS_Received)
       and then (if S.State /= Error_State
                   and then S.Version = TLS_1_2
                   and then S.HC.T12.Resuming
                 then
                   S.HC.Cfg.TLS12_Resume_Ticket.Valid
                   and then S.HC.Cfg.TLS12_Resume_Ticket.Ticket_Len > 0
                   and then S.HC.Cfg.TLS12_Resume_Ticket.Suite = Wire_Of (S.Negotiated_Suite)
                   and then S.HC.Cfg.TLS12_Resume_Ticket.EMS
                            = (if S.HC.Use_EMS then EMS_Negotiated else EMS_Absent));

   procedure Reassemble_For_SH
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Rec    : in Records.Parse_Result;
      Result : out Action)
   with
     Pre  =>
       S.State = Wait_Server_Hello
       and then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length)
       and then Rec.OK
       and then Rec.Content = Records.Content_Handshake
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
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if Result = OK
                 then
                   S.State = Wait_Server_Hello
                   and then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length));

   procedure Reasm_Fresh_Fragment
     (S          : in out Session;
      D          : in out SPARKTLS.HS_Pool.HS_Data;
      Rec        : in Records.Parse_Result;
      Frag_Len   : in Records.Fragment_Length;
      Frag_Start : in N32;
      Result     : out Action)
   with
     Pre  =>
       S.State = Wait_Server_Hello
       and then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length)
       and then Rec.OK
       and then Rec.Content = Records.Content_Handshake
       and then Rec.Fragment_Pos = Records.Record_Header_Size
       and then Rec.Fragment_Len = Frag_Len
       and then Frag_Len >= 1
       and then Frag_Len <= Records.Max_Fragment + Max_Record_Overhead
       and then Rec.Record_Len = Rec.Fragment_Pos + Rec.Fragment_Len
       and then S.Input.Read_Pos <= N32'Last - Rec.Record_Len
       and then S.Input.Read_Pos + Rec.Record_Len <= S.Input.Write_Pos
       and then S.Input.Read_Pos + Rec.Record_Len <= IO_Buffer_Capacity
       and then Frag_Start = S.Input.Read_Pos + Rec.Fragment_Pos
       and then Frag_Start <= N32'Last - Frag_Len
       and then Frag_Start + Frag_Len <= IO_Buffer_Capacity
       and then (if Frag_Len >= 4 then Frag_Start <= IO_Buffer_Capacity - 4),
     Post =>
       S.State not in Connected | Closing
       and then (if S.State = Error_State
                 then not Has_Plaintext (S) and then Result /= Plaintext_Ready)
       and then (if Result = OK
                 then
                   S.State = Wait_Server_Hello
                   and then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length));

   procedure Initialize_Client_Handshake
     (S : in out Client_Session; D : in out SPARKTLS.HS_Pool.HS_Data; OK : out Boolean)
   with
     Pre  => S.State = Client_Hello_Sent,
     Post =>
       (if OK
        then S.State = Client_Hello_Sent
        else S.State = Error_State and then not Has_Plaintext (S))
   is
      CH_Buf  : Byte_Seq (0 .. Handshake.Client_Msgs.Max_Client_Hello - 1);
      CH_Len  : N32;
      Rec_Out : N32;
   begin
      OK := False;
      Handshake.Client_Msgs.Build_Client_Hello
        (S.Ticket, S.Get_Time, S.HC, D.Arena_Storage, CH_Buf, CH_Len);

      if CH_Len = 0 then
         Enter_Error_State (S, (if S.HC.Ext_Parse_Err = Entropy_Failure then Entropy_Failure else Internal_Error));
         return;
      end if;

      --  ENGAGE (phase carve): the client's own ClientHello starts the
      --  transcript; the context leaves Setup here and never returns.
      declare
         L : SPARKTLS_Transcript.Transcript_State;
      begin
         SPARKTLS_Transcript.Start (L);
         SPARKTLS_Transcript.Append (L, CH_Buf (0 .. CH_Len - 1));
         S.HC :=
           (TS                          => L,
            Cfg                         => S.HC.Cfg,
            Peer_SNI                    => S.HC.Peer_SNI,
            Local_PQ_Auth               => S.HC.Local_PQ_Auth,
            Peer_PQ_Auth                => S.HC.Peer_PQ_Auth,
            Client_Random               => S.HC.Client_Random,
            Server_Random               => S.HC.Server_Random,
            Client_Has_X25519           => S.HC.Client_Has_X25519,
            Client_Has_X25519MLKEM768   => S.HC.Client_Has_X25519MLKEM768,
            Client_Has_MLKEM768         => S.HC.Client_Has_MLKEM768,
            Client_Has_MLKEM1024        => S.HC.Client_Has_MLKEM1024,
            Client_Has_P256             => S.HC.Client_Has_P256,
            Client_Has_P384             => S.HC.Client_Has_P384,
            Client_Saw_Key_Share        => S.HC.Client_Saw_Key_Share,
            Client_Saw_Supported_Groups => S.HC.Client_Saw_Supported_Groups,
            Client_Supports_X25519      => S.HC.Client_Supports_X25519,
            Client_Supports_X25519MLKEM768 => S.HC.Client_Supports_X25519MLKEM768,
            Client_Supports_MLKEM768    => S.HC.Client_Supports_MLKEM768,
            Client_Supports_MLKEM1024   => S.HC.Client_Supports_MLKEM1024,
            Client_Supports_P256        => S.HC.Client_Supports_P256,
            Client_Supports_P384        => S.HC.Client_Supports_P384,
            Client_Wants_Staple        => S.HC.Client_Wants_Staple,
            Best_12_ECDSA        => S.HC.Best_12_ECDSA,
            Best_12_RSA        => S.HC.Best_12_RSA,
            Peer_CA_Names        => S.HC.Peer_CA_Names,
            Peer_CA_Len        => S.HC.Peer_CA_Len,
            KE                          => S.HC.KE,
            HRR_Sent                    => S.HC.HRR_Sent,
            Got_HRR                     => S.HC.Got_HRR,
            HRR_Cipher_Suite            => S.HC.HRR_Cipher_Suite,
            HRR_Selected_Group          => S.HC.HRR_Selected_Group,
            HRR_Cookie_Len              => S.HC.HRR_Cookie_Len,
            HRR_Cookie                  => S.HC.HRR_Cookie,
            Sent_HRR_CCS                => S.HC.Sent_HRR_CCS,
            CH_Ext_Hash                 => S.HC.CH_Ext_Hash,
            CH_Ext_Count                => S.HC.CH_Ext_Count,
            Seen_Ext_Tags               => S.HC.Seen_Ext_Tags,
            Seen_Ext_Count              => S.HC.Seen_Ext_Count,
            Client_HS                   => S.HC.Client_HS,
            Server_HS                   => S.HC.Server_HS,
            Client_HS_Secret            => S.HC.Client_HS_Secret,
            Server_HS_Secret            => S.HC.Server_HS_Secret,
            Handshake_Secret            => S.HC.Handshake_Secret,
            Master_Secret               => S.HC.Master_Secret,
            Neg                         => S.HC.Neg,
            Legacy_Session_ID           => S.HC.Legacy_Session_ID,
            Legacy_Session_ID_Len       => S.HC.Legacy_Session_ID_Len,
            Peer_Sig_Algos              => S.HC.Peer_Sig_Algos,
            Peer_Sig_Algo_Count         => S.HC.Peer_Sig_Algo_Count,
            Negotiated_Sig_Algo         => S.HC.Negotiated_Sig_Algo,
            CCS_Received                => S.HC.CCS_Received,
            T12                         => S.HC.T12,
            PSK                         => S.HC.PSK,
            Cert_Request_Received       => S.HC.Cert_Request_Received,
            Has_TLS_1_3                 => S.HC.Has_TLS_1_3,
            Saw_Supported_Versions      => S.HC.Saw_Supported_Versions,
            SV_Has_Acceptable           => S.HC.SV_Has_Acceptable,
            SV_Has_TLS_1_2              => S.HC.SV_Has_TLS_1_2,
            CKE_Received_12             => S.HC.CKE_Received_12,
            Use_EMS                     => S.HC.Use_EMS,
            EMS_Session_Hash            => S.HC.EMS_Session_Hash,
            EMS_Hash_Taken              => S.HC.EMS_Hash_Taken,
            Saw_Reneg_Info              => S.HC.Saw_Reneg_Info,
            Ext_Parse_Err               => S.HC.Ext_Parse_Err,
            Client_ALPN                 => S.HC.Client_ALPN,
            Client_ALPN_List            => S.HC.Client_ALPN_List,
            Client_ALPN_Count           => S.HC.Client_ALPN_Count,
            Master_Secret_12            => S.HC.Master_Secret_12,
            Client_Write_IV_12          => S.HC.Client_Write_IV_12,
            Server_Write_IV_12          => S.HC.Server_Write_IV_12,
            MS_Derivation               => S.HC.MS_Derivation,
            Using_PSK                   => S.HC.Using_PSK,
            Early_Data_Offered          => S.HC.Early_Data_Offered,
            Skipped_Early_Data_Records  => S.HC.Skipped_Early_Data_Records);
      end;

      --  RFC 8446 5.1: initial ClientHello uses record version 0x0301
      --  (TLS 1.0) for middlebox compatibility, even though the actual
      --  protocol is negotiated via supported_versions.
      Records.Build_Initial_ClientHello_Record
        (Fragment => CH_Buf (0 .. CH_Len - 1), Output => S.Output, Bytes_Out => Rec_Out);

      if Rec_Out = 0 then
         Enter_Error_State (S, Insufficient_Buffer);
      else
         OK := True;
      end if;
   end Initialize_Client_Handshake;

   function Configure (Cfg : in Config; Pool : in out Handshake_Pool) return Session is
      OK            : Boolean;
      Resume_Usable : Boolean := False;
      Module_Mode   : FIPS_Mode;
   begin
      if Cfg.Verify_Sig_Algo_Count <= Max_Sig_Algos then
         Check_Resume_Ticket_Usable
           (Cfg.Resume_Ticket,
            Cfg.Get_Time,
            Cfg.Server_Name,
            Cfg.Algorithms,
            Cfg.Versions,
            Cfg.PQ_Policy,
            Cfg.Verify_Sig_Algos,
            Cfg.Verify_Sig_Algo_Count,
            Resume_Usable);
      end if;
      SPARKTLS.RBG.Get_Mode (Module_Mode);

      return S : Client_Session :=
        (Role  => Role_Client,
         State => Client_Hello_Sent,
         Get_Time => Cfg.Get_Time,
         Server_Name => Cfg.Server_Name,
         HC => (Cfg => Cfg, others => <>),
         others => <>)
      do
         Init_Policy_Snapshot (S, Cfg);
         --  A module started in FIPS mode offers approved algorithms only.
         if not Client_Config_Can_Start (Cfg, Resume_Usable)
           or else (Module_Mode = FIPS and then Cfg.Algorithms = Non_FIPS)
         then
            Enter_Error_State (S, Bad_Configuration);
         else
            SPARKTLS.HS_Pool.Acquire (Pool, S.Slot);

            if S.Slot = No_Slot then
               Enter_Error_State (S, No_Free_Sessions);
            else
               --  RFC 8446 4.6.1: a usable saved ticket rides in the CH as pre_shared_key;
               --  the binder derives from its PSK. Clamp lifetime to RFC 8446 4.6.1 7-day max.
               if Resume_Usable then
                  S.Ticket := Cfg.Resume_Ticket;
                  if S.Ticket.Lifetime > 604_800 then
                     S.Ticket.Lifetime := 604_800;
                  end if;
               end if;

               declare
                  Acquired_Slot : constant Slot_Index := S.Slot;
               begin
                  Initialize_Client_Handshake (S, Pool.Slots (Acquired_Slot), OK);

                  if not OK then
                     SPARKTLS.HS_Pool.Release (Pool, Acquired_Slot);
                     S.Slot := No_Slot;
                  end if;
               end;
            end if;
         end if;
      end return;
   end Configure;

   --  Process a decrypted handshake message during the handshake
   --  RFC 8446 4.3.1 client-side EncryptedExtensions handler.
   --  Body shape check (â¥ 2-byte ext-len prefix), ALPN extraction
   --  per RFC 7301, transition to Wait_Server_Finished (PSK path)
   --  or Wait_Certificate (full handshake).
   procedure Copy_Input_Fragment
     (S : in Session; D : in out SPARKTLS.HS_Pool.HS_Data; From : in N32; Len : in N32)
   with
     Pre =>
       Len in 1 .. Max_HS_Msg
       and then From <= N32'Last - Len
       and then From + Len <= IO_Buffer_Capacity;

   procedure Copy_Input_Fragment
     (S : in Session; D : in out SPARKTLS.HS_Pool.HS_Data; From : in N32; Len : in N32) is
   begin
      --  Start a fresh reassembly from this fragment. Callers used to set the
      --  Phase/Len/Need triple themselves and then call this to move the
      --  bytes -- two half-updates that had to agree. Now the bytes ARE the
      --  state.
      Reset (D.Reasm);
      Append (D.Reasm, Byte_Seq (S.Input.Storage (Ix (From) .. Ix (From + Len - 1))));
   end Copy_Input_Fragment;

   procedure Start_Pending_SH_Reassembly
     (S          : in out Session;
      D          : in out SPARKTLS.HS_Pool.HS_Data;
      Frag_Len   : in Records.Fragment_Length;
      Frag_Start : in N32;
      Next_Read  : in Buffer_Size;
      Result     : out Action)
   with
     Pre  =>
       S.State = Wait_Server_Hello
       and then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length)
       and then Frag_Len in 1 .. 3
       and then Frag_Start <= N32'Last - Frag_Len
       and then Frag_Start + Frag_Len <= IO_Buffer_Capacity
       and then Next_Read <= S.Input.Write_Pos,
     Post =>
       Result = OK
       and then S.State = Wait_Server_Hello
       and then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length);

   procedure Start_Pending_SH_Reassembly
     (S          : in out Session;
      D          : in out SPARKTLS.HS_Pool.HS_Data;
      Frag_Len   : in Records.Fragment_Length;
      Frag_Start : in N32;
      Next_Read  : in Buffer_Size;
      Result     : out Action) is
   begin
      Copy_Input_Fragment (S, D, Frag_Start, Frag_Len);
      S.Input.Read_Pos := Next_Read;
      Result := OK;
   end Start_Pending_SH_Reassembly;

   procedure Start_Spanning_SH_Reassembly
     (S          : in out Session;
      D          : in out SPARKTLS.HS_Pool.HS_Data;
      Frag_Len   : in Records.Fragment_Length;
      Frag_Start : in N32;
      HS_Total   : in N32;
      Next_Read  : in Buffer_Size;
      Result     : out Action)
   with
     Pre  =>
       S.State = Wait_Server_Hello
       and then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length)
       and then Frag_Len >= 4
       and then HS_Total > Frag_Len
       and then HS_Total <= Max_HS_Msg
       and then HS_Total <= Transcript_Capacity
       and then Frag_Start <= N32'Last - Frag_Len
       and then Frag_Start + Frag_Len <= IO_Buffer_Capacity
       and then Next_Read <= S.Input.Write_Pos,
     Post =>
       Result = OK
       and then S.State = Wait_Server_Hello
       and then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length);

   procedure Start_Spanning_SH_Reassembly
     (S          : in out Session;
      D          : in out SPARKTLS.HS_Pool.HS_Data;
      Frag_Len   : in Records.Fragment_Length;
      Frag_Start : in N32;
      HS_Total   : in N32;
      Next_Read  : in Buffer_Size;
      Result     : out Action) is
   begin
      Copy_Input_Fragment (S, D, Frag_Start, Frag_Len);
      S.Input.Read_Pos := Next_Read;
      Result := OK;
   end Start_Spanning_SH_Reassembly;

   procedure Start_Complete_SH_Reassembly
     (S          : in out Session;
      D          : in out SPARKTLS.HS_Pool.HS_Data;
      Frag_Len   : in Records.Fragment_Length;
      Frag_Start : in N32;
      HS_Total   : in N32;
      Next_Read  : in Buffer_Size)
   with
     Pre  =>
       S.State = Wait_Server_Hello
       and then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length)
       and then Frag_Len >= 4
       and then HS_Total >= 4
       and then HS_Total <= Frag_Len
       and then HS_Total <= Transcript_Capacity
       and then Frag_Start <= N32'Last - Frag_Len
       and then Frag_Start + Frag_Len <= IO_Buffer_Capacity
       and then Next_Read <= S.Input.Write_Pos,
     Post =>
       S.State = Wait_Server_Hello
       and then S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length);

   procedure Start_Complete_SH_Reassembly
     (S          : in out Session;
      D          : in out SPARKTLS.HS_Pool.HS_Data;
      Frag_Len   : in Records.Fragment_Length;
      Frag_Start : in N32;
      HS_Total   : in N32;
      Next_Read  : in Buffer_Size) is
   begin
      Copy_Input_Fragment (S, D, Frag_Start, Frag_Len);
      S.Input.Read_Pos := Next_Read;
   end Start_Complete_SH_Reassembly;

   procedure Reasm_Fresh_Fragment
     (S          : in out Session;
      D          : in out SPARKTLS.HS_Pool.HS_Data;
      Rec        : in Records.Parse_Result;
      Frag_Len   : in Records.Fragment_Length;
      Frag_Start : in N32;
      Result     : out Action)
   is
      Next_Read : constant Buffer_Size := S.Input.Read_Pos + Rec.Record_Len;
   begin
      Result := OK;
      --  Fresh record. Frag_Len < 4 â start
      --  reassembly with Hdr_Pending sentinel.
      if Frag_Len < 4 then
         Start_Pending_SH_Reassembly (S, D, Frag_Len, Frag_Start, Next_Read, Result);
         return;
      end if;

      --  Header is in this fragment. Decode
      --  HS_Total; if msg spans, start reassembly.
      declare
         pragma Assert (Frag_Start + 3 < IO_Buffer_Capacity);
         HS_Len   : constant N32 :=
           N32 (S.Input.Storage (Ix (Frag_Start + 1))) * 65536
           + N32 (S.Input.Storage (Ix (Frag_Start + 2))) * 256
           + N32 (S.Input.Storage (Ix (Frag_Start + 3)));
         HS_Total : constant N32 := HS_Len + 4;
      begin
         if HS_Total > Max_HS_Msg or else HS_Total > Transcript_Capacity then
            S.Input.Read_Pos := Next_Read;
            Enter_Error_State (S, Decode_Error);
            Result := Error_Alert;
            return;
         end if;
         if HS_Total > Frag_Len then
            Start_Spanning_SH_Reassembly (S, D, Frag_Len, Frag_Start, HS_Total, Next_Read, Result);
            return;
         end if;
         --  Single-record happy path: buffer the
         --  WHOLE record fragment (which may include
         --  trailing packed messages per BoGo's
         --  PackHandshakeFlight). The buffer reports
         --  one message at a time, so the TLS 1.2
         --  Process_Server_Flight drains the rest.
         Start_Complete_SH_Reassembly (S, D, Frag_Len, Frag_Start, HS_Total, Next_Read);
      end;
   end Reasm_Fresh_Fragment;

   procedure Reassemble_For_SH
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Rec    : in Records.Parse_Result;
      Result : out Action)
   is
      Frag_Len   : constant N32 := Rec.Fragment_Len;
      Frag_Start : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
   begin
      Result := OK;
      if Used (D.Reasm) > 0 then
         if Has_Message (D.Reasm) then
            Result := OK;
            pragma Assert (S.State = Wait_Server_Hello);
            return;
         end if;

         --  Append ALL fragment bytes (not capped at Wanted) so both < 4-byte
         --  header splits and trailing coalesced handshake bytes at an epoch
         --  boundary are preserved for validation rather than silently dropped.
         if Frag_Len > Free_Space (D.Reasm) then
            S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
            Reset (D.Reasm);
            Enter_Error_State (S, Decode_Error);
            Result := Error_Alert;
            return;
         end if;
         if Frag_Len > 0 then
            Append
              (D.Reasm,
               Byte_Seq (S.Input.Storage (Ix (Frag_Start) .. Ix (Frag_Start + Frag_Len - 1))));
         end if;
         S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;

         --  Header just arrived: validate the peer's
         --  declared size. Nothing is stored -- the size is
         --  read from the bytes themselves.
         if Header_Ready (D.Reasm) then
            if Message_Too_Large (D.Reasm) or else Declared_Size (D.Reasm) > Transcript_Capacity
            then
               Reset (D.Reasm);
               Enter_Error_State (S, Decode_Error);
               Result := Error_Alert;
               return;
            end if;
         end if;

         if not Has_Message (D.Reasm) then
            Result := OK;
            pragma Assert (S.State = Wait_Server_Hello);
            return;  --  need more fragments

         end if;
      else
         Reasm_Fresh_Fragment (S, D, Rec, Frag_Len, Frag_Start, Result);
         pragma Assert (if Result = OK then S.State = Wait_Server_Hello);
      end if;
   end Reassemble_For_SH;

   procedure Finalize_SH_Processing
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action) is
   begin
      --  PackHandshake (TLS 1.2 PackHandshakeFlight):
      --  the record may pack SH + Cert + SKE + ... +
      --  SHD. Preserve trailing bytes so the next
      --  Process_Server_Flight call drains them via
      --  its in-progress reassembly path; otherwise
      --  free the buffer.
      if S.Version = TLS_1_2 and then Has_Message (D.Reasm) then
         --  Drop the ServerHello and keep whatever the peer
         --  packed behind it, so the next
         --  Process_Server_Flight call drains it. That is
         --  exactly Consume: the shift, the tail clear, the
         --  next header decode and the re-derivation of the
         --  following message's size were all this one
         --  operation open-coded, with nine bounds asserts
         --  to justify the arithmetic.
         Consume (D.Reasm);

         --  The NEXT message's declared size is peer data,
         --  so it is validated here rather than trusted.
         if Header_Ready (D.Reasm)
           and then
             (Message_Too_Large (D.Reasm) or else Declared_Size (D.Reasm) > Transcript_Capacity)
         then
            Reset (D.Reasm);
            Enter_Error_State (S, Decode_Error);
            Result := Error_Alert;
            return;
         end if;
      elsif Has_Message (D.Reasm) then
         --  RFC 8446 5.1: ServerHello is the last plaintext handshake message
         --  before switching to handshake traffic keys; trailing bytes
         --  coalesced in the same record span the key change and MUST be
         --  rejected with unexpected_message.
         if Used (D.Reasm) > Message_Length (D.Reasm) then
            Reset (D.Reasm);
            declare
               Ignored_A : N32;
            begin
               Abort_Flight (S);
               Records.Build_Plaintext_Alert
                 (Level     => 2,
                  Desc      => Alert_Desc (Unexpected_Message),
                  Output    => S.Output,
                  Bytes_Out => Ignored_A);
            end;
            Enter_Error_State (S, Unexpected_Message);
            Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
            return;
         end if;
         Consume (D.Reasm);
      else
         Reset (D.Reasm);
      end if;

      --  FIPS mode: the TLS 1.2 key derivation is approved only with the
      --  Extended Master Secret (RFC 7627; FIPS 140-3 IG D.Q), which we
      --  always offer. A server that did not echo it is refused.
      if S.Version = TLS_1_2
        and then S.HC.Cfg.Algorithms = FIPS
        and then not S.HC.Use_EMS
      then
         Reset (D.Reasm);
         declare
            Ignored_A : N32;
         begin
            Abort_Flight (S);
            Records.Build_Plaintext_Alert
              (Level     => 2,
               Desc      => Alert_Desc (Handshake_Failure),
               Output    => S.Output,
               Bytes_Out => Ignored_A);
         end;
         Enter_Error_State (S, Handshake_Failure);
         Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
         return;
      end if;

      if S.Version = TLS_1_3 then
         S.Auth.PSK_Resumed := S.HC.Using_PSK;
         SPARKTLS.Client.TLS13.Complete_Server_Hello_13 (S, D);
      else
         --  RFC 5077 3.4 client-side resume detection.
         --  If we sent a session_ticket ext AND the
         --  server echoed it AND we have a cached
         --  ticket AND the suites match  we're in
         --  the abbreviated handshake. Install the
         --  cached master_secret + flag for the
         --  TLS 1.2 flight machinery to skip Cert/
         --  SKE/Done waiting and route NST â server
         --  CCS+Finished â our CCS+Finished.
         --  Scrub any offered TLS 1.3 resume ticket now that we negotiated 1.2
         --  so Get_Session_Ticket never returns a stale input ticket.
         pragma Warnings (GNATProve, Off, "statement has no effect");
         Sanitize (S.Ticket.PSK);
         pragma Warnings (GNATProve, On, "statement has no effect");
         S.Ticket := (others => <>);
         S.HC.T12.Resuming := False;

         --  RFC 5246 7.1: ChangeCipherSpec is forbidden before ServerHello in
         --  TLS 1.2. Reject any pre-SH CCS that Wait_Server_Hello accepted for
         --  TLS 1.3 middlebox compatibility so it cannot skip server CCS.
         if S.HC.CCS_Received then
            declare
               Ignored_A : N32;
            begin
               Abort_Flight (S);
               Records.Build_Plaintext_Alert
                 (Level     => 2,
                  Desc      => Alert_Desc (Unexpected_Message),
                  Output    => S.Output,
                  Bytes_Out => Ignored_A);
            end;
            Enter_Error_State (S, Unexpected_Message);
            Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
            return;
         end if;

         if S.HC.T12.Sent_Ticket_Ext
           and then S.HC.T12.Server_Will_Issue
           and then S.HC.T12.Server_Echoed_SID
           and then S.HC.Cfg.TLS12_Resume_Ticket.Valid
           and then S.HC.Cfg.TLS12_Resume_Ticket.Ticket_Len > 0
           and then S.HC.Cfg.TLS12_Resume_Ticket.Suite = Wire_Of (S.Negotiated_Suite)
           --  RFC 6066 3: a TLS 1.2 ticket resumes only under the
           --  name it was issued for. The offer already applies this gate;
           --  repeat it here so a server echo cannot flip us into Resuming
           --  with another host's master secret.
           and then Same_Hostname (S.HC.Cfg.TLS12_Resume_Ticket.Server_Name, S.HC.Cfg.Server_Name)
         then
            --  RFC 7627 s5.3: the resumed session's EMS state MUST match the
            --  original session's even when the server also echoes
            --  session_ticket (abbreviated handshake with ticket renewal).
            if S.HC.Cfg.TLS12_Resume_Ticket.EMS
              /= (if S.HC.Use_EMS then EMS_Negotiated else EMS_Absent)
            then
               declare
                  Ignored_A : N32;
               begin
                  Abort_Flight (S);
                  Records.Build_Plaintext_Alert
                    (Level     => 2,
                     Desc      => Alert_Desc (Handshake_Failure),
                     Output    => S.Output,
                     Bytes_Out => Ignored_A);
               end;
               Enter_Error_State (S, Handshake_Failure);
               Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
               return;
            end if;
            S.HC.T12.Resuming := True;
            S.Auth.PSK_Resumed := True;
            S.HC.Master_Secret_12 := S.HC.Cfg.TLS12_Resume_Ticket.Master_Secret;
         end if;
         declare
            Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
              (Role        => Role_Client,
               Version     => TLS_1_2,
               PSK_Resumed => S.Auth.PSK_Resumed,
               others      => <>);
            Next_St : Connection_State;
            SM_OK   : Boolean;
         begin
            SPARKTLS.State_Machine.Guard_Transition
              (From       => S.State,
               Event      => SPARKTLS.State_Machine.Ev_Server_Hello,
               Level      => S.Enc_Level,
               Ctx        => Ctx,
               Reasm_Used => Used (D.Reasm),
               Next       => Next_St,
               OK         => SM_OK);
            if not SM_OK or else Next_St /= Wait_Server_Finished then
               Enter_Error_State (S, Unexpected_Message);
               Result := Error_Alert;
               return;
            end if;
            S.State := Wait_Server_Finished;
         end;
      end if;
      Result := OK;
   end Finalize_SH_Processing;

   procedure Parse_SH_From_Reasm
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action) is
   begin
      Result := OK;
      --  Full ServerHello reassembled.
      declare
         Frag      : constant Message_Bytes := Message (D.Reasm);
         pragma Assert (Has_Message (D.Reasm));  --  PROBE-T8
         Parse_OK  : Boolean;
         Candidate : TLS_Version;
      begin
         --  RFC 8446 4 / RFC 5246 7.4: the first
         --  message in this state MUST be ServerHello
         --  (type 2). Any other handshake type is an
         --  unexpected_message  BoGo
         --  WrongMessageType-ServerHello tests this.
         --  Fail here rather than fall through into the parser, which
         --  could overwrite the error or, for bytes that happen to parse
         --  as an HRR, reach the HRR invariants and report
         --  internal_error. The alert path below is shared.
         if Frag (Frag'First) /= HS_Msg_Wire (HT_Server_Hello) then
            S.Last_Error := Unexpected_Message;
            Parse_OK     := False;
            Candidate    := TLS_Undetermined;
         else
            Handshake.Client_Msgs.Parse_Server_Hello
              (S.Negotiated_Suite,
               S.Last_Error,
               S.Negotiated_ALPN,
               S.HC,
               Byte_Seq (Frag),
               Candidate,
               Parse_OK);
         end if;

         if not Parse_OK then
            if S.Last_Error = No_Error then
               S.Last_Error := Handshake_Failure;
            end if;
            --  Queue a plaintext alert on the wire so
            --  the peer sees a real :DECODE_ERROR: /
            --  :ILLEGAL_PARAMETER: rather than TCP RST.
            --  Pre-key state  alert is unencrypted.
            declare
               Ignored_A : N32;
            begin
               Abort_Flight (S);
               Records.Build_Plaintext_Alert
                 (Level     => 2,
                  Desc      => Alert_Desc (S.Last_Error),
                  Output    => S.Output,
                  Bytes_Out => Ignored_A);
            end;
            Enter_Error_State (S, S.Last_Error);
            Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
            Reset (D.Reasm);
            return;
         end if;

         if S.Version = TLS_Undetermined then
            S.Version := Candidate;
         elsif S.Version /= Candidate then
            Enter_Error_State (S, Illegal_Parameter);
            Result := Error_Alert;
            Reset (D.Reasm);
            return;
         end if;

         --  RFC 8446 4.1.4 HelloRetryRequest: if
         --  the SH was actually an HRR (sentinel
         --  random recognised by Parse_Server_Hello),
         --  replace the CH1 transcript with a
         --  synthetic `message_hash` (4.4.1):
         --
         --    Transcript-Hash(CH1) â 32 bytes
         --    Transcript becomes 0xFE 00 00 20 || hash
         --
         --  Then append the HRR bytes and build &
         --  send CH2. Stay in Wait_Server_Hello to
         --  receive the real SH.
         if S.HC.Got_HRR and then not S.HC.Sent_HRR_CCS then
            declare
               Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
                 (Role     => Role_Client,
                  Version  => TLS_1_3,
                  HRR_Done => S.HC.Sent_HRR_CCS,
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
               if not SM_OK or else Next_St /= Wait_Server_Hello then
                  Enter_Error_State (S, Unexpected_Message);
                  Result := Error_Alert;
                  Reset (D.Reasm);
                  return;
               end if;
               SPARKTLS.State_Machine.Lemma_Level_Matches_RFC8446
                 (S.State, SPARKTLS.State_Machine.Ev_Hello_Retry_Request, Old_Lvl, Ctx);
            end;
            if Used (D.Reasm) > Message_Length (D.Reasm) then
               pragma Assert (Has_Message (D.Reasm));  --  PROBE-T8
               declare
                  Ignored_A : N32;
               begin
                  Abort_Flight (S);
                  Records.Build_Plaintext_Alert
                    (Level     => 2,
                     Desc      => Alert_Desc (Unexpected_Message),
                     Output    => S.Output,
                     Bytes_Out => Ignored_A);
               end;
               Enter_Error_State (S, Unexpected_Message);
               Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
               Reset (D.Reasm);
               return;
            end if;

            --  RFC 8446 4.4.1 via the streaming ADT: monotonic hash selection
            --  and at-most-once synthetic message_hash replacement.
            if SPARKTLS_Transcript."/="
                 (SPARKTLS_Transcript.Selected (S.HC.TS), SPARKTLS_Transcript.Both)
              or else SPARKTLS_Transcript.HRR_Reset (S.HC.TS)
            then
               Enter_Error_State (S, Unexpected_Message);
               Result := Error_Alert;
               Reset (D.Reasm);
               return;
            end if;
            SPARKTLS_Transcript.Select_Hash
              (S.HC.TS,
               (if S.Negotiated_Suite = Suite_AES_256_GCM_SHA384
                then SPARKTLS_Transcript.Only_384
                else SPARKTLS_Transcript.Only_256));
            SPARKTLS_Transcript.Reset_For_HRR (S.HC.TS);
            SPARKTLS_Transcript.Append (S.HC.TS, Byte_Seq (Frag));

            if S.HC.HRR_Cookie_Len > N32 (S.HC.HRR_Cookie'Length)
              or else
                (S.HC.Cfg.TLS12_Resume_Ticket.Valid
                 and then S.HC.Cfg.TLS12_Resume_Ticket.Ticket_Len > Max_TLS12_Ticket_Len)
            then
               Enter_Error_State (S, Internal_Error);
               Result := Error_Alert;
               Reset (D.Reasm);
               return;
            end if;
            pragma Assert (S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length));
            --  Build and send CH2.
            declare
               CH2_Buf         : Byte_Seq (0 .. Handshake.Client_Msgs.Max_Client_Hello - 1);
               CH2_Len         : N32;
               Ignored_Rec_Out : N32;
            begin
               Handshake.Client_Msgs.Build_Client_Hello
                 (S.Ticket, S.Get_Time, S.HC, D.Arena_Storage, CH2_Buf, CH2_Len,
                  Retry_Mode => True);
               if CH2_Len = 0 or else CH2_Len > N32 (CH2_Buf'Length) then
                  Enter_Error_State (S, Internal_Error);
                  Result := Error_Alert;
                  Reset (D.Reasm);
                  return;
               end if;
               SPARKTLS_Transcript.Append (S.HC.TS, CH2_Buf (0 .. CH2_Len - 1));
               --  RFC 8446 D.4 middlebox-compat:
               --  emit dummy CCS between HRR and
               --  CH2 so the server's
               --  expectChangeCipherSpec is
               --  satisfied. This is the only CCS
               --  the client sends in the HRR
               --  flow; the post-SH flight skips
               --  the CCS emission it would
               --  normally do (handled below).
               declare
                  Ignored_CCS_Bytes : N32;
               begin
                  Records.Build_CCS_Record (S.Output, Ignored_CCS_Bytes);
               end;
               S.HC.Sent_HRR_CCS := True;
               Records.Build_Handshake_Record
                 (CH2_Buf (0 .. CH2_Len - 1), S.Output, Ignored_Rec_Out);
            end;
            --  Reset Has_TLS_1_3 so the next SH
            --  parse re-derives it; without this,
            --  the second SH's matrix lookup uses
            --  a stale Where.
            Reset (D.Reasm);
            S.HC.Has_TLS_1_3 := False;
            Result := Has_Output;
            return;
         end if;

         SPARKTLS_Transcript.Append (S.HC.TS, Byte_Seq (Frag));
         pragma Assert (S.HC.HRR_Cookie_Len <= N32 (S.HC.HRR_Cookie'Length));
      end;
   end Parse_SH_From_Reasm;

   procedure Handle_WSH_HS_Frame
     (S      : in out Session;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      Rec    : in Records.Parse_Result;
      Result : out Action) is
   begin
      --  Reassemble across records (BoGo SplitHandshakeRecords with
      --  MaxHandshakeRecordLength=1 fragments ServerHello into ~80
      --  single-byte records). Reassemble_For_SH does the heavy
      --  reassembly bookkeeping; Parse_SH_From_Reasm decodes the
      --  completed SH (and handles HRR); Finalize_SH_Processing
      --  installs handshake keys and transitions state.
      Reassemble_For_SH (S, D, Rec, Result);
      if Result /= OK then
         return;
      end if;
      if not Has_Message (D.Reasm) then
         return;
      end if;

      Parse_SH_From_Reasm (S, D, Result);
      if Result /= OK then
         return;
      end if;
      if S.State /= Wait_Server_Hello then
         return;
      end if;

      Finalize_SH_Processing (S, D, Result);
   end Handle_WSH_HS_Frame;

   procedure Handle_WSH_Frame
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action) is
   begin
      if Input_Available (S) = 0 then
         Result := Need_Input;
         return;
      end if;

      --  Parse record from input
      declare
         Rec : Records.Parse_Result;
      begin
         Records.Parse_Record_Header
           (Data   => Byte_Seq (S.Input.Storage (Ix (S.Input.Read_Pos) .. Ix (S.Input.Write_Pos - 1))),
            Avail  => Available (S.Input),
            Result => Rec);

         if Rec.Bad_Version then
            Enter_Error_State (S, Protocol_Version);
            Result := Error_Alert;
            return;
         end if;

         --  RFC 8446 5.1 / 5.2: a record whose declared
         --  fragment length exceeds the per-type cap must be
         --  rejected with `record_overflow`. Without this
         --  check the parser would loop on Need_Input
         --  forever. BoGo LargePlaintext sends maxPlaintext+1.
         if Rec.Overflow then
            Enter_Error_State (S, Records.Overflow_Error (Rec, Read_Encrypted => False));
            Result := Error_Alert;
            return;
         end if;

         if not Rec.OK then
            Result := Need_Input;
            return;
         end if;

         case Rec.Content is
            when Records.Content_Handshake          =>
               Handle_WSH_HS_Frame (S, D, Rec, Result);

            when Records.Content_Change_Cipher_Spec =>
               --  RFC 8446 5: a TLS 1.3 client may receive at
               --  most ONE CCS for middlebox-compat between
               --  ServerHello and the encrypted handshake.
               --  Subsequent CCS records are unexpected. BoGo
               --  TooManyChangeCipherSpec-Client-TLS13 forces 33
               --  CCS records and expects rejection
               --  (:TOO_MANY_EMPTY_FRAGMENTS:). Payload MUST be
               --  the single byte 0x01 (BoGo BadChangeCipherSpec).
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
                     --  Pre-key state: plaintext alert.
                     declare
                        A : N32;
                     begin
                        Abort_Flight (S);
                        Records.Build_Plaintext_Alert
                          (Level     => 2,
                           Desc      => Alert_Desc (Unexpected_Message),
                           Output    => S.Output,
                           Bytes_Out => A);
                        pragma Assert (A <= N32 (S.Output.Storage'Length));
                     end;
                     Enter_Error_State (S, Unexpected_Message);
                     Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
                  end if;
               end;

            when Records.Content_Alert              =>
               --  Plaintext alert before keys are established
               --  (e.g. server's close_notify, warning alert,
               --  or fatal alert). TLS 1.2 peers may send
               --  warning-level unrecognized_name before
               --  ServerHello; tolerate bounded warning alerts
               --  like the later TLS 1.2 alert-handling paths.
               declare
                  Alert_Pos : constant N32 := S.Input.Read_Pos + Rec.Fragment_Pos;
               begin
                  S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
                  if Rec.Fragment_Len /= 2 then
                     Enter_Error_State (S, Decode_Error);
                     Result := Error_Alert;
                   elsif S.Input.Storage (Ix (Alert_Pos)) = 1 and then S.Input.Storage (Ix (Alert_Pos + 1)) /= 0
                   then
                      --  RFC 8446 5.1 / RFC 5246 6.2.1: alerts must not
                      --  interleave a fragmented handshake message.
                      if Used (D.Reasm) /= 0 then
                         Reset (D.Reasm);
                         declare
                            A : N32;
                         begin
                            Abort_Flight (S);
                            Records.Build_Plaintext_Alert
                              (Level     => 2,
                               Desc      => Alert_Desc (Unexpected_Message),
                               Output    => S.Output,
                               Bytes_Out => A);
                            pragma Assert (A <= N32 (S.Output.Storage'Length));
                         end;
                         Enter_Error_State (S, Unexpected_Message);
                         Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);
                      elsif S.Warning_Alerts_Recvd >= Max_Warning_Alerts then
                         Enter_Error_State (S, Decode_Error);
                         Result := Error_Alert;
                      else
                         S.Warning_Alerts_Recvd := S.Warning_Alerts_Recvd + 1;
                         Result := OK;
                      end if;
                  elsif S.Input.Storage (Ix (Alert_Pos + 1)) = 0 then
                     --  close_notify before ServerHello: the peer
                     --  hung up mid-handshake. Unchanged behaviour.
                     Enter_Error_State (S, Unexpected_Message);
                     Result := Error_Alert;
                  else
                     --  Fatal alert. Reflect the peer's description
                     --  instead of discarding it: the server has
                     --  just told us why it rejected the handshake
                     --  (e.g. handshake_failure when no signature
                     --  algorithm is shared), and reporting
                     --  "unexpected message" hides that. No alert
                     --  is queued in reply -- we are reacting to
                     --  the peer's alert, not raising our own.
                     Enter_Error_State (S, Error_From_Alert (S.Input.Storage (Ix (Alert_Pos + 1))));
                     Result := Error_Alert;
                  end if;
               end;

            when others                             =>
               --  RFC 8446 6.2: any other record type  most
               --  commonly Content_Application_Data  before
               --  ServerHello is a record-layer state-machine
               --  violation. Reject with unexpected_message
               --  (BoGo AppDataBeforeHandshake, expected
               --  ":UNEXPECTED_RECORD:").
               S.Input.Read_Pos := S.Input.Read_Pos + Rec.Record_Len;
               Enter_Error_State (S, Unexpected_Message);
               Result := Error_Alert;
         end case;
      end;
   end Handle_WSH_Frame;

   procedure Advance_Handshake
     (S : in out Session; D : in out SPARKTLS.HS_Pool.HS_Data; Result : out Action) is
   begin
      --  This parent state machine owns only the version-neutral prefix.
      --  ServerHello commits S.Version before post-negotiation dispatch.
      case S.State is
         when Client_Hello_Sent =>
            if Output_Pending (S) > 0 then
               Result := Has_Output;
            else
               declare
                  Ctx     : constant SPARKTLS.State_Machine.Transition_Context :=
                    (Role    => Role_Client,
                     Version => S.Version,
                     others  => <>);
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
                  if not SM_OK or else Next_St /= Wait_Server_Hello then
                     Enter_Error_State (S, Unexpected_Message);
                     Result := Error_Alert;
                     return;
                  end if;
                  Set_State (S, Wait_Server_Hello);
                  Result := Need_Input;
               end;
            end if;

         when Wait_Server_Hello =>
            Handle_WSH_Frame (S, D, Result);

         when others            =>
            Enter_Error_State (S, Internal_Error);
            Result := Error_Alert;
      end case;
   end Advance_Handshake;

   procedure Advance_Client_Non_Handshake
     (S : in out Session; Result : out Action; Handled : out Boolean)
   with
     Pre  =>
       S.Role = Role_Client
       and then S.App_Data_Len <= Max_Record_Plaintext
       and then Warning_Alerts_Bounded_RFC_8446_6_1 (S)
       and then Empty_Records_Bounded_RFC_8446_5_2 (S)
       and then Session_Security_Invariant (S),
     --  Frame, scoped deliberately to the not-Handled path.
     --
     --  That is the only path Advance continues on, and it is the
     --  "others" branch here, which assigns nothing but Result and
     --  Handled. So this is provable locally, WITHOUT pushing frame
     --  conditions down into Process_Connected / Process_Connected_12
     --  and the rest of the TLS 1.3 handler chain -- threading frames
     --  through that chain previously turned one finding into six and
     --  had to be reverted, so it is avoided here on purpose.
     Post =>
       Session_Security_Invariant (S)
       and then (if S.State = Error_State then Result /= Plaintext_Ready)
       and then (if not Handled
                 then
                   S.State = S.State'Old
                   and then S.State not in Connected | Closing | Closed | Error_State
                   and then S.Role = S.Role'Old
                   and then Has_Context (S) = Has_Context (S)'Old)
   is
   begin
      Handled := True;
      case S.State is
         when Connected =>
            if Output_Pending (S) > 0 then
               --  Drain queued output (e.g. abbreviated TLS 1.2
               --  resumption's CCS+Finished) before handing control
               --  back to the caller.
               Result := Has_Output;
            elsif S.Handshake_Just_Done then
               --  Deliver Handshake_Done exactly once after the
               --  handshake finished AND all queued output is on the
               --  wire. The caller relies on this signal to mark the
               --  connection ready for app data.
               S.Handshake_Just_Done := False;
               Result := Handshake_Done;
            else
               case S.Version is
                  when TLS_1_2          =>
                     SPARKTLS.Client.TLS12.Process_Connected_12 (S, Result);

                  when TLS_1_3          =>
                     SPARKTLS.Client.TLS13.Process_Connected_13 (S, Result);

                  when TLS_Undetermined =>
                     Enter_Error_State (S, Internal_Error);
                     Result := Error_Alert;
               end case;
            end if;

         when Closing   =>
            if Output_Pending (S) > 0 then
               Result := Has_Output;
            elsif Input_Available (S) > 0 then
               case S.Version is
                  when TLS_1_2          =>
                     SPARKTLS.Client.TLS12.Process_Connected_12 (S, Result);

                  when TLS_1_3          =>
                     SPARKTLS.Client.TLS13.Process_Connected_13 (S, Result);

                  when TLS_Undetermined =>
                     Enter_Error_State (S, Internal_Error);
                     Result := Error_Alert;
               end case;
            elsif S.Peer_Closed_Cleanly then
               --  Both directions are closed: our close_notify is sent
               --  and the peer's has arrived. THIS -- not our own send
               --  buffer draining -- is what completes a TLS close.
               --  Zero the connection's key material here, where the
               --  connection is genuinely finished. The resumption
               --  ticket stays for the application to collect.
               declare
                  Ctx      : constant SPARKTLS.State_Machine.Transition_Context :=
                    (Role    => Role_Client,
                     Version => S.Version,
                     others  => <>);
                  Next_St  : Connection_State;
                  Next_Lvl : Encryption_Level := S.Enc_Level;
                  SM_OK    : Boolean;
               begin
                  SPARKTLS.State_Machine.Guard_Transition
                    (From       => S.State,
                     Event      => SPARKTLS.State_Machine.Ev_Close_Notify,
                     Level      => Next_Lvl,
                     Ctx        => Ctx,
                     Reasm_Used => 0,
                     Next       => Next_St,
                     OK         => SM_OK);
                  pragma Assert (SM_OK or else S.Version = TLS_Undetermined);
                  if SM_OK then
                     S.Enc_Level := Next_Lvl;
                  end if;
               end;
               Sanitize_Keys (S);
               Set_State (S, Closed);
               Result := Shutdown;
            else
               --  Half-duplex close in progress (RFC 8446 6.1). We have
               --  closed our WRITE direction; the peer has not closed
               --  theirs, so the READ direction is still open and this
               --  connection is NOT finished. Stay in Closing.
               --
               --  Critically, keep the read key: it is what authenticates
               --  a late close_notify. Zeroing it here -- which is what
               --  this branch used to do -- destroyed the only means of
               --  telling an orderly close from a truncation attack, and
               --  left Peer_Closed_Cleanly permanently False.
               --
               --  Report Shutdown, not Need_Input: an application that
               --  stops here behaves exactly as it always has and can
               --  never hang waiting for a close_notify that an attacker
               --  simply will not send. One that keeps reading until the
               --  transport ends reaches Closed via the peer's
               --  close_notify, and can then distinguish the two cases.
               --
               --  This mirrors OpenSSL's SSL_shutdown returning 0 (sent,
               --  not yet received) versus 1 (both).
               Result := Shutdown;
            end if;

         when Closed    =>
            --  The connection is finished. A peer may still have records
            --  in flight -- BoGo's Shutdown-Shim-* tests drain after
            --  close_notify with -check-close-notify, and a real
            --  application may call Advance again for the same reason.
            --  Report Shutdown idempotently and discard anything that
            --  arrives: the traffic keys have already been zeroed, so
            --  there is nothing left to decrypt with, and nothing useful
            --  a late record could tell us.
            --
            --  Before 2026-08-17 this fell through to "others", which set
            --  Handled := False and let Advance reach its "HC_Ptr = null"
            --  branch -- reporting Internal_Error for the entirely normal
            --  act of calling Advance on a closed session.
            S.Input.Read_Pos := 0;
            S.Input.Write_Pos := 0;
            Result := Shutdown;

         when Error_State =>
            --  A fatal error was already raised and its alert queued (e.g.
            --  a ServerHello that failed validation). The connection is
            --  dead: drain any pending alert, report Error_Alert, and
            --  DISCARD any further input. Without this, Error_State fell
            --  through to "others" and Advance dispatched the buffered
            --  post-ServerHello encrypted flight into the record layer with
            --  no handshake keys -- failing as bad_record_mac and
            --  OVERWRITING the real Last_Error.
            --  This is a general "reported for the wrong reason" failure
	    --  mode: a fatal state must not keep consuming the wire.
            S.Input.Read_Pos := 0;
            S.Input.Write_Pos := 0;
            Result := (if Output_Pending (S) > 0 then Has_Output else Error_Alert);

         when others    =>
            Handled := False;
            Result := Need_Input;
      end case;
   end Advance_Client_Non_Handshake;

   procedure Release_Finished_Slot
     (S : in out Session; Pool : in out Handshake_Pool; Sl : Slot_Index)
   with
     Pre  => S.Role = Role_Client and then S.State = Connected and then Sl <= Pool.Size,
     Post =>
       S.State = S.State'Old
       and then S.Enc_Level = S.Enc_Level'Old
       and then Auth_Invariant (S) = Auth_Invariant (S)'Old
       and then Policy_Invariant (S) = Policy_Invariant (S)'Old
       and then Key_Invariant (S) = Key_Invariant (S)'Old
       and then Has_Plaintext (S) = Has_Plaintext (S)'Old
   is
   begin
      Scrub_Handshake_Context (S.HC);
      SPARKTLS.HS_Pool.Release (Pool, Sl);
      S.Slot := No_Slot;
   end Release_Finished_Slot;

   procedure Release_Error_Slot
     (S : in out Session; Pool : in out Handshake_Pool; Sl : Slot_Index)
   with
     Pre  => S.Role = Role_Client and then S.State = Error_State and then Sl <= Pool.Size,
     Post => S.State = Error_State and then not Has_Plaintext (S)
   is
   begin
      Sanitize_Keys (S);
      Scrub_Ticket_Secrets (S);
      Scrub_Handshake_Context (S.HC);
      SPARKTLS.HS_Pool.Release (Pool, Sl);
      S.Slot := No_Slot;
   end Release_Error_Slot;

   procedure Advance (S : in out Session; Pool : in out Handshake_Pool; Result : out Action) is
      Handled : Boolean;
   begin
      Advance_Client_Non_Handshake (S, Result, Handled);
      if not Handled then
         --  No slot, or a slot this Pool does not have: the session was
         --  configured with a different pool.
         if S.Slot = No_Slot or else S.Slot > Pool.Size then
            Enter_Error_State (S, Internal_Error);
            Result := Error_Alert;
            return;
         end if;

         declare
            Sl : constant Slot_Index := S.Slot;
         begin
            --  ClientHello and ServerHello negotiation are version-agnostic.
            --  Once ServerHello selects a version, dispatch only to that
            --  version's state machine.
            --
            --  BORROW: the handshake handlers take both S and the context.
            --  Passing S and S.HC_Ptr.C together is aliasing (SPARK RM
            --  6.4.2, reported as "high" by flow analysis -- note that
            --  --mode=check_all does NOT catch this, since aliasing is a flow
            --  check rather than a legality one). Move the pointer out of S
            --  for the duration of the call so S no longer reaches the
            --  context, then hand ownership back.
            --  #106: state-phase coupling is now single-object (S.State vs
            --  S.HC.Phase) -- the Session predicate carries it.
            if S.State in Client_Hello_Sent | Wait_Server_Hello then
               Advance_Handshake (S, Pool.Slots (Sl), Result);
            else
               case S.Version is
                  when TLS_1_2          =>
                     SPARKTLS.Client.TLS12.Advance_Handshake_12
                       (S, Pool.Slots (Sl), Result);

                  when TLS_1_3          =>
                     SPARKTLS.Client.TLS13.Advance_Handshake_13
                       (S, Pool.Slots (Sl), Result);

                  when TLS_Undetermined =>
                     Enter_Error_State (S, Internal_Error);
                     Result := Error_Alert;
               end case;
            end if;

            pragma Assert_And_Cut
              (S.Role = Role_Client
               and then Session_Security_Invariant (S)
               and then (if S.State = Error_State then Result /= Plaintext_Ready)
               and then Sl in 1 .. Pool.Size);

            if S.State = Connected then
               S.Peer_Cert_Valid := Pool.Slots (Sl).Peer_Leaf.Present;
               --  Persist resumption flags (both TLS 1.3 PSK and TLS 1.2
               --  abbreviated ticket resumption set S.Auth.PSK_Resumed).
               S.Resumed_From_PSK := S.Auth.PSK_Resumed;
               Release_Finished_Slot (S, Pool, Sl);
            elsif S.State = Error_State then
               --  Zero ALL key material before freeing S.HC.
               Release_Error_Slot (S, Pool, Sl);
            end if;
         end;
      end if;
   end Advance;

   --  Helper: derive key/IV and set Traffic_Keys based on suite.
   --  Suite must be one of the three RFC 8446 TLS-1.3 / RFC 5288/7905
   --  TLS-1.2 negotiable AEAD suites  matches the Traffic_Keys
   --  Predicate at sparktls.ads:770.
   procedure Close_Notify (S : in out Session) is
      Ignored_Alert_Out : N32;
   begin
      --  See the server-side twin. Only a Connected session has a
      --  close_notify left to send: Closing means one is already on the
      --  wire, ours or the reply the record handlers build to the peer's
      --  (both versions answer on receipt). RFC 8446 6.1 / RFC 5246 7.2.1
      --  give each side exactly one; until 2026-09 a call in Closing sent a
      --  second. Closed and Error: Advance zeroes the traffic keys once
      --  both directions have closed but reports it with the same Shutdown
      --  result used for a half-duplex close, so an application cannot
      --  tell them apart. Encrypting here would build an alert under the
      --  all-zero scrubbed key and burn a sequence number on a dead session.
      if S.State /= Connected then
         return;
      end if;

      case S.Version is
         when TLS_1_2          =>
            Abort_Flight (S);
            Records.TLS12.Build_Alert_Record_12
              (Level       => 1,
               Desc        => 0,
               Keys        => S.Client_App,
               Implicit_IV => S.Client_IV_12,
               Output      => S.Output,
               Bytes_Out   => Ignored_Alert_Out);

         when TLS_1_3          =>
            Abort_Flight (S);
            Records.Build_Alert_Record
              (Level     => 1,
               Desc      => 0,
               Keys      => S.Client_App,
               Output    => S.Output,
               Bytes_Out => Ignored_Alert_Out);

         when TLS_Undetermined =>
            null;
      end case;

      pragma Assert
        (S.State = Connected
         and then S.Enc_Level = Level_Application
         and then Auth_Invariant (S)
         and then Policy_Invariant (S)
         and then Key_Invariant (S));
      declare
         Ctx      : constant SPARKTLS.State_Machine.Transition_Context :=
           (Role    => Role_Client,
            Version => S.Version,
            others  => <>);
         Next_St  : Connection_State;
         Next_Lvl : Encryption_Level := S.Enc_Level;
         SM_OK    : Boolean;
      begin
         SPARKTLS.State_Machine.Guard_Transition
           (From       => S.State,
            Event      => SPARKTLS.State_Machine.Ev_Close_Notify,
            Level      => Next_Lvl,
            Ctx        => Ctx,
            Reasm_Used => 0,
            Next       => Next_St,
            OK         => SM_OK);
         pragma Assert (SM_OK or else S.Version = TLS_Undetermined);
         if SM_OK and then Next_Lvl = Level_Application then
            S.Enc_Level := Next_Lvl;
         end if;
         pragma Assert (S.Enc_Level = Level_Application);
      end;
      Set_State (S, Closing);
   end Close_Notify;

end SPARKTLS.Client;
