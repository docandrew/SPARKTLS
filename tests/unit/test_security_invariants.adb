--  Belt-and-suspenders regression tests for security invariants and RFC bugs
--  exposed by formal SPARK proofs across Phases 1-3:
--
--    1. Phase 1 (Witness #1): trailing bytes after TLS 1.3 ServerHello in the
--       same plaintext record rejected with Unexpected_Message.
--    2. Phase 1 (Witness #4): TLS 1.2 server rejects ChangeCipherSpec arriving
--       mid-reassembly of ClientKeyExchange with Unexpected_Message.
--    3. Phase 1: TLS 1.2 server rejects warning alert mid-reassembly with
--       Unexpected_Message.
--    4. Phase 2 (Witness #5): Write_Plaintext with pending KeyUpdate and only
--       24 bytes free in S.Output refuses to emit AppData ahead of KeyUpdate;
--       once drained, flushes KeyUpdate first, rotates key, then writes AppData.
--    5. Phase 2 (Witness #6): Read_Plaintext and Has_Plaintext emit zero bytes
--       in Error_State even with previously buffered plaintext, and S.App_Data
--       is formally zeroed.
--    6. Phase 2: TLS 1.2 client receiving a fatal alert in Connected enters
--       Error_State (not Closing) with traffic keys and App_Data scrubbed.
--    7. Phase 3 (Witness #7): TLS 1.2 server receiving plaintext close_notify
--       in pre-Connected Wait_Client_Key_Exchange transitions directly to
--       Closed (not Closing) and releases its Handshake_Pool slot immediately
--       (verified by 5 consecutive probes against a 2-slot pool without Drop).
--    8. Phase 3: TLS 1.2 client records Get_Signature_Scheme after SKE
--       verification (no longer stuck at Scheme_None).
--    9. Phase 3: TLS 1.3 server mTLS PSK resumption preserves
--       Has_Peer_Certificate across both first and second (re-issued NST)
--       resumptions.
--
--  Usage: test_security_invariants [cert.pem key.pem]

with Ada.Command_Line;
with Ada.Text_IO;          use Ada.Text_IO;
with Interfaces;           use Interfaces;
with SPARKNaCl;            use SPARKNaCl;
with SPARKTLS;             use SPARKTLS;
with SPARKTLS.Client;
with SPARKTLS.Server;
with SPARKTLS.Credentials;
with SPARKTLS.Ticket_Keys;
with SPARKTLS.Test_Support;
with Test_Pool;
with Test_HS_Pool_Pools;
with Det_Random_Lib;
with X509;

procedure Test_Security_Invariants is
   package TS renames SPARKTLS.Test_Support;

   Total : Natural := 0;
   Pass  : Natural := 0;
   Fail  : Natural := 0;

   procedure Check (Name : String; OK : Boolean) is
   begin
      Total := Total + 1;
      if OK then
         Pass := Pass + 1;
         Put_Line ("  PASS: " & Name);
      else
         Fail := Fail + 1;
         Put_Line ("  FAIL: " & Name);
      end if;
   end Check;

   function Fixed_Now return X509.Date_Time is
     ((Year => 2026, Month => 12, Day => 5, Hour => 12, Minute => 0, Second => 0));

   Id    : aliased Identity;
   Id_OK : Boolean := False;

   procedure Feed_All (S : in out Session; Data : Byte_Seq) is
      Pos : N32 := Data'First;
      Fed : N32;
   begin
      while Pos <= Data'Last loop
         Feed_Ciphertext (S, Data (Pos .. Data'Last), Fed);
         exit when Fed = 0;
         Pos := Pos + Fed;
      end loop;
   end Feed_All;

   procedure Drain_All
     (S      : in out Session;
      Buf    : out Byte_Seq;
      Filled : out N32)
   is
      Chunk : Byte_Seq (0 .. 4095);
      N     : N32;
   begin
      Buf := (others => 0);
      Filled := 0;
      loop
         Drain_Ciphertext (S, Chunk, N);
         exit when N = 0;
         for I in N32 range 0 .. N - 1 loop
            if Filled <= Buf'Last then
               Buf (Filled) := Chunk (I);
               Filled := Filled + 1;
            end if;
         end loop;
      end loop;
   end Drain_All;

   procedure Step_Client
     (Cli  : in out Client_Session;
      Pool : in out Handshake_Pool;
      OutB : out Byte_Seq;
      OutN : out N32;
      Act  : out Action)
   is
      Chunk : Byte_Seq (0 .. 4095);
      N     : N32;
   begin
      OutB := (others => 0);
      OutN := 0;
      Act := OK;
      for Iter in 1 .. 32 loop
         SPARKTLS.Client.Advance (Cli, Pool, Act);
         while Output_Pending (Cli) > 0 loop
            Drain_Ciphertext (Cli, Chunk, N);
            exit when N = 0;
            for I in N32 range 0 .. N - 1 loop
               if OutN <= OutB'Last then
                  OutB (OutN) := Chunk (I);
                  OutN := OutN + 1;
               end if;
            end loop;
         end loop;
         exit when Act in Need_Input | Error_Alert | Shutdown;
         exit when State (Cli) in Error_State | Closed;
      end loop;
   end Step_Client;

   procedure Step_Server
     (Srv  : in out Server_Session;
      Pool : in out Handshake_Pool;
      OutB : out Byte_Seq;
      OutN : out N32;
      Act  : out Action)
   is
      Chunk : Byte_Seq (0 .. 4095);
      N     : N32;
   begin
      OutB := (others => 0);
      OutN := 0;
      Act := OK;
      for Iter in 1 .. 32 loop
         SPARKTLS.Server.Advance (Srv, Pool, Act);
         while Output_Pending (Srv) > 0 loop
            Drain_Ciphertext (Srv, Chunk, N);
            exit when N = 0;
            for I in N32 range 0 .. N - 1 loop
               if OutN <= OutB'Last then
                  OutB (OutN) := Chunk (I);
                  OutN := OutN + 1;
               end if;
            end loop;
         end loop;
         exit when Act in Need_Input | Error_Alert | Shutdown;
         exit when State (Srv) in Error_State | Closed;
      end loop;
   end Step_Server;

   function Wrap_TLS_Record (Content : Byte; Payload : Byte_Seq) return Byte_Seq is
      Rec : Byte_Seq (0 .. 4 + Payload'Length) := (others => 0);
      L   : constant N32 := N32 (Payload'Length);
   begin
      Rec (0) := Content;
      Rec (1) := 16#03#;
      Rec (2) := 16#03#;
      Rec (3) := Byte ((L / 256) mod 256);
      Rec (4) := Byte (L mod 256);
      for I in N32 range 0 .. L - 1 loop
         Rec (5 + I) := Payload (Payload'First + I);
      end loop;
      return Rec;
   end Wrap_TLS_Record;

   procedure Run_Handshake
     (Cli  : in out Client_Session;
      Srv  : in out Server_Session;
      Pool : in out Handshake_Pool)
   is
      C_Out, S_Out : Byte_Seq (0 .. 65535);
      C_N, S_N     : N32;
      C_Act, S_Act : Action;
   begin
      for Round in 1 .. 12 loop
         Step_Client (Cli, Pool, C_Out, C_N, C_Act);
         if C_N > 0 then
            Feed_All (Srv, C_Out (0 .. C_N - 1));
         end if;
         Step_Server (Srv, Pool, S_Out, S_N, S_Act);
         if S_N > 0 then
            Feed_All (Cli, S_Out (0 .. S_N - 1));
         end if;
         exit when State (Cli) = Connected and then State (Srv) = Connected;
         exit when State (Cli) in Error_State | Closed
                   or else State (Srv) in Error_State | Closed;
      end loop;
      --  Drain any post-handshake tickets already fed to client or newly emitted
      if State (Cli) = Connected and then State (Srv) = Connected then
         Step_Server (Srv, Pool, S_Out, S_N, S_Act);
         if S_N > 0 then
            Feed_All (Cli, S_Out (0 .. S_N - 1));
         end if;
         Step_Client (Cli, Pool, C_Out, C_N, C_Act);
      end if;
   end Run_Handshake;

   Cert_Path : constant String :=
     (if Ada.Command_Line.Argument_Count >= 2
      then Ada.Command_Line.Argument (1)
      else "tests/certs/p256.crt");
   Key_Path  : constant String :=
     (if Ada.Command_Line.Argument_Count >= 2
      then Ada.Command_Line.Argument (2)
      else "tests/certs/p256.key");

begin
   Put_Line ("=== test_security_invariants ===");
   Det_Random_Lib.Reset;
   SPARKTLS.Ticket_Keys.Initialize (Clock => Fixed_Now'Unrestricted_Access);
   SPARKTLS.Credentials.Load_Identity (Id, Cert_Path, Key_Path, Id_OK);
   Check ("load P-256 test identity", Id_OK);
   if not Id_OK then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
      return;
   end if;

   ---------------------------------------------------------------------------
   --  1. Witness #1 (Phase 1): trailing bytes after TLS 1.3 ServerHello
   ---------------------------------------------------------------------------
   declare
      C_Cfg, S_Cfg : Config;
      Cli          : Client_Session;
      Srv          : Server_Session;
      C_Out, S_Out : Byte_Seq (0 .. 65535);
      C_N, S_N     : N32;
      C_Act, S_Act : Action;
   begin
      C_Cfg.Versions := TLS_1_3_Only;
      C_Cfg.Skip_Verify := True;
      C_Cfg.Offer_Post_Quantum := False;
      C_Cfg.Get_Time := Fixed_Now'Unrestricted_Access;

      S_Cfg.Versions := TLS_1_3_Only;
      S_Cfg.Local := Id'Unchecked_Access;
      S_Cfg.Get_Time := Fixed_Now'Unrestricted_Access;

      Cli := SPARKTLS.Client.Configure (C_Cfg, Test_Pool.Handshakes);
      Srv := SPARKTLS.Server.Configure (S_Cfg, Test_Pool.Handshakes);

      Step_Client (Cli, Test_Pool.Handshakes, C_Out, C_N, C_Act);
      Feed_All (Srv, C_Out (0 .. C_N - 1));
      Step_Server (Srv, Test_Pool.Handshakes, S_Out, S_N, S_Act);

      --  Extract the first plaintext record (ServerHello) and append 4 stray
      --  handshake bytes inside the SAME record (RFC 8446 5.1 forbids spanning
      --  a key change).
      Check ("witness #1 setup: server emitted ServerHello record",
             S_N >= 5 and then S_Out (0) = 16#16#);
      if S_N >= 5 then
         declare
            SH_Rec_Len : constant N32 := N32 (S_Out (3)) * 256 + N32 (S_Out (4));
            Tampered   : Byte_Seq (0 .. 5 + SH_Rec_Len + 3) := (others => 0);
            New_Len    : constant N32 := SH_Rec_Len + 4;
         begin
            Tampered (0 .. 4 + SH_Rec_Len) := S_Out (0 .. 4 + SH_Rec_Len);
            Tampered (3) := Byte ((New_Len / 256) mod 256);
            Tampered (4) := Byte (New_Len mod 256);
            --  Stray trailing handshake header (4 zero bytes)
            Tampered (5 + SH_Rec_Len .. 5 + SH_Rec_Len + 3) := (16#08#, 0, 0, 0);

            Feed_All (Cli, Tampered);
            Step_Client (Cli, Test_Pool.Handshakes, C_Out, C_N, C_Act);
            Check ("witness #1: trailing bytes after TLS 1.3 ServerHello rejected",
                   State (Cli) = Error_State
                   and then Last_Error (Cli) = Unexpected_Message);
         end;
      end if;

      Drop (Cli, Test_Pool.Handshakes);
      Drop (Srv, Test_Pool.Handshakes);
   end;

   ---------------------------------------------------------------------------
   --  2 & 3. Witness #4 (Phase 1): TLS 1.2 server rejects CCS and warning
   --         alert arriving mid-reassembly of ClientKeyExchange
   ---------------------------------------------------------------------------
   for Mode in 1 .. 2 loop
      declare
         C_Cfg, S_Cfg : Config;
         Cli          : Client_Session;
         Srv          : Server_Session;
         C_Out, S_Out : Byte_Seq (0 .. 65535);
         C_N, S_N     : N32;
         C_Act, S_Act : Action;
         --  Partial ClientKeyExchange (type=0x10, declared length=66, only 8B sent)
         Partial_CKE  : constant Byte_Seq (0 .. 11) :=
           (0 => 16#10#, 1 => 0, 2 => 0, 3 => 66, others => 16#42#);
         CCS_Payload  : constant Byte_Seq (0 .. 0) := (0 => 1);
         Warn_Alert   : constant Byte_Seq (0 .. 1) := (0 => 1, 1 => 100);
      begin
         C_Cfg.Versions := TLS_1_2_Only;
         C_Cfg.Skip_Verify := True;
         C_Cfg.Get_Time := Fixed_Now'Unrestricted_Access;

         S_Cfg.Versions := TLS_1_2_Only;
         S_Cfg.Local := Id'Unchecked_Access;
         S_Cfg.Get_Time := Fixed_Now'Unrestricted_Access;

         Cli := SPARKTLS.Client.Configure (C_Cfg, Test_Pool.Handshakes);
         Srv := SPARKTLS.Server.Configure (S_Cfg, Test_Pool.Handshakes);

         Step_Client (Cli, Test_Pool.Handshakes, C_Out, C_N, C_Act);
         Feed_All (Srv, C_Out (0 .. C_N - 1));
         Step_Server (Srv, Test_Pool.Handshakes, S_Out, S_N, S_Act);

         Feed_All (Srv, Wrap_TLS_Record (16#16#, Partial_CKE));
         Step_Server (Srv, Test_Pool.Handshakes, S_Out, S_N, S_Act);
         Check ((if Mode = 1
                 then "witness #4 setup: TLS 1.2 server buffered partial CKE"
                 else "phase 1 setup: TLS 1.2 server buffered partial CKE for alert"),
                State (Srv) /= Error_State);

         if Mode = 1 then
            Feed_All (Srv, Wrap_TLS_Record (16#14#, CCS_Payload));
            Step_Server (Srv, Test_Pool.Handshakes, S_Out, S_N, S_Act);
            Check ("witness #4: TLS 1.2 server rejects CCS mid-reassembly",
                   State (Srv) = Error_State
                   and then Last_Error (Srv) = Unexpected_Message);
         else
            Feed_All (Srv, Wrap_TLS_Record (16#15#, Warn_Alert));
            Step_Server (Srv, Test_Pool.Handshakes, S_Out, S_N, S_Act);
            Check ("phase 1: TLS 1.2 server rejects warning alert mid-reassembly",
                   State (Srv) = Error_State and then S_Act = Error_Alert);
         end if;

         Drop (Cli, Test_Pool.Handshakes);
         Drop (Srv, Test_Pool.Handshakes);
      end;
   end loop;

   ---------------------------------------------------------------------------
   --  4. Witness #5 (Phase 2): Write_Plaintext with pending KeyUpdate and
   --     24 bytes free in S.Output must not emit AppData ahead of KeyUpdate
   ---------------------------------------------------------------------------
   declare
      S       : Client_Session;
      Payload : constant Byte_Seq (0 .. 0) := (0 => 16#41#);
      Written : N32;
      Drain   : Byte_Seq (0 .. 65535);
      Drained : N32;
      Key0    : Traffic_Keys;
   begin
      TS.Reset (S);
      TS.Install_Test_Traffic (S, Suite_AES_128_GCM_SHA256);
      Key0 := TS.Write_Keys (S);

      --  Leave 24 bytes free BEFORE Request_Key_Update: enough for a 1-byte
      --  AppData record (23 bytes), NOT enough for a 27-byte KeyUpdate record.
      TS.Fill_Output_Leaving (S, 24);
      Request_Key_Update (S);
      Check ("witness #5 setup: KeyUpdate pending", TS.Key_Update_Pending (S));

      Write_Plaintext (S, Payload, Written);
      Check ("witness #5: Write_Plaintext refuses AppData ahead of pending KeyUpdate",
             Written = 0 and then TS.Key_Update_Pending (S)
             and then TS.Client_App_Counter (S) = 0);

      Drain_All (S, Drain, Drained);
      Write_Plaintext (S, Payload, Written);
      Check ("witness #5: after drain, KeyUpdate flushes first and rotates write key",
             Written = 1
             and then not TS.Key_Update_Pending (S)
             and then TS.Write_Keys (S).Key /= Key0.Key
             and then TS.Client_App_Counter (S) = 1);
   end;

   ---------------------------------------------------------------------------
   --  5. Witness #6 (Phase 2): Error_State emits zero plaintext and scrubs
   --     S.App_Data even when plaintext was already buffered
   ---------------------------------------------------------------------------
   declare
      S       : Client_Session;
      Secret  : constant Byte_Seq (0 .. 15) := (others => 16#5A#);
      Forged  : constant Byte_Seq (0 .. 36) :=
        (0 => 16#17#, 1 => 16#03#, 2 => 16#03#, 3 => 16#00#, 4 => 16#20#,
         others => 16#A5#);
      Fed     : N32;
      Act     : Action;
      Out_Buf : Byte_Seq (0 .. 63) := (others => 16#EE#);
      Got     : N32 := 99;
   begin
      TS.Reset (S);
      TS.Install_Test_Traffic (S, Suite_AES_128_GCM_SHA256);
      TS.Inject_App_Data (S, Secret);
      Check ("witness #6 setup: plaintext buffered before error", Has_Plaintext (S));

      Feed_Ciphertext (S, Forged, Fed);
      SPARKTLS.Client.Advance (S, Test_Pool.Handshakes, Act);
      Check ("witness #6: forged record enters Error_State", State (S) = Error_State);
      Check ("witness #6: Has_Plaintext is False in Error_State", not Has_Plaintext (S));
      Read_Plaintext (S, Out_Buf, Got);
      Check ("witness #6: Read_Plaintext returns 0 in Error_State", Got = 0);
      Check ("witness #6: App_Data buffer formally zeroed", TS.App_Data_Zeroed (S));
   end;

   ---------------------------------------------------------------------------
   --  6 & 8. Phase 2+3: Real TLS 1.2 handshake checks Get_Signature_Scheme
   --         (non-Scheme_None) and client fatal alert -> Error_State + scrub
   ---------------------------------------------------------------------------
   declare
      C_Cfg, S_Cfg : Config;
      Cli          : Client_Session;
      Srv          : Server_Session;
      Forged       : constant Byte_Seq (0 .. 36) :=
        (0 => 16#17#, 1 => 16#03#, 2 => 16#03#, 3 => 16#00#, 4 => 16#20#,
         others => 16#BB#);
      S_Out, C_Out : Byte_Seq (0 .. 65535);
      S_N, C_N     : N32;
      S_Act, C_Act : Action;
   begin
      C_Cfg.Versions := TLS_1_2_Only;
      C_Cfg.Skip_Verify := True;
      C_Cfg.Get_Time := Fixed_Now'Unrestricted_Access;

      S_Cfg.Versions := TLS_1_2_Only;
      S_Cfg.Local := Id'Unchecked_Access;
      S_Cfg.Get_Time := Fixed_Now'Unrestricted_Access;

      Cli := SPARKTLS.Client.Configure (C_Cfg, Test_Pool.Handshakes);
      Srv := SPARKTLS.Server.Configure (S_Cfg, Test_Pool.Handshakes);
      Run_Handshake (Cli, Srv, Test_Pool.Handshakes);

      Check ("phase 3: TLS 1.2 client/server handshake reached Connected",
             State (Cli) = Connected and then State (Srv) = Connected);
      Check ("phase 3: TLS 1.2 client recorded Get_Signature_Scheme /= Scheme_None",
             Get_Signature_Scheme (Cli) = Sig_ECDSA_P256_SHA256);

      --  Buffer plaintext on client, then trigger a real encrypted fatal alert
      --  from the TLS 1.2 server and feed it to the TLS 1.2 client.
      TS.Inject_App_Data (Cli, (0 .. 7 => 16#77#));
      Feed_All (Srv, Forged);
      Step_Server (Srv, Test_Pool.Handshakes, S_Out, S_N, S_Act);
      Check ("phase 2 setup: TLS 1.2 server emitted encrypted fatal alert",
             S_N > 0 and then State (Srv) in Error_State | Closed);

      Feed_All (Cli, S_Out (0 .. S_N - 1));
      Step_Client (Cli, Test_Pool.Handshakes, C_Out, C_N, C_Act);
      Check ("phase 2: TLS 1.2 client fatal alert enters Error_State (not Closing)",
             State (Cli) = Error_State and then C_Act = Error_Alert);
      Check ("phase 2: TLS 1.2 client scrubs keys and App_Data on fatal alert",
             TS.Client_Keys (Cli).Key = Bytes_32'(others => 0)
             and then TS.Server_Keys (Cli).Key = Bytes_32'(others => 0)
             and then TS.App_Data_Zeroed (Cli));

      Drop (Cli, Test_Pool.Handshakes);
      Drop (Srv, Test_Pool.Handshakes);
   end;

   ---------------------------------------------------------------------------
   --  7. Witness #7 (Phase 3): TLS 1.2 server pre-Connected close_notify
   --     closes directly (never Closing) and releases Handshake_Pool slot
   --     (5 consecutive probes on a 2-slot pool WITHOUT calling Drop!)
   ---------------------------------------------------------------------------
   declare
      Close_Notify_Alert : constant Byte_Seq (0 .. 1) := (0 => 1, 1 => 0);
      All_OK             : Boolean := True;
   begin
      for Probe in 1 .. 5 loop
         declare
            C_Cfg, S_Cfg : Config;
            Cli          : Client_Session;
            Srv          : Server_Session;
            C_Out, S_Out : Byte_Seq (0 .. 65535);
            C_N, S_N     : N32;
            C_Act, S_Act : Action;
         begin
            C_Cfg.Versions := TLS_1_2_Only;
            C_Cfg.Skip_Verify := True;
            C_Cfg.Get_Time := Fixed_Now'Unrestricted_Access;

            S_Cfg.Versions := TLS_1_2_Only;
            S_Cfg.Local := Id'Unchecked_Access;
            S_Cfg.Get_Time := Fixed_Now'Unrestricted_Access;

            Cli := SPARKTLS.Client.Configure (C_Cfg, Test_Pool.Handshakes);
            Srv := SPARKTLS.Server.Configure (S_Cfg, Test_HS_Pool_Pools.Small);
            if State (Srv) /= Wait_Client_Hello then
               All_OK := False;
            else
               Step_Client (Cli, Test_Pool.Handshakes, C_Out, C_N, C_Act);
               Feed_All (Srv, C_Out (0 .. C_N - 1));
               Step_Server (Srv, Test_HS_Pool_Pools.Small, S_Out, S_N, S_Act);

               Feed_All (Srv, Wrap_TLS_Record (16#15#, Close_Notify_Alert));
               Step_Server (Srv, Test_HS_Pool_Pools.Small, S_Out, S_N, S_Act);
               --  Advance once more after draining the 7-byte close_notify reply
               --  to observe the settled Shutdown action.
               SPARKTLS.Server.Advance (Srv, Test_HS_Pool_Pools.Small, S_Act);

               if State (Srv) /= Closed
                 or else S_N /= 7
                 or else S_Act /= Shutdown
                 or else TS.Has_Handshake_Context (Srv)
               then
                  All_OK := False;
               end if;
            end if;
            Drop (Cli, Test_Pool.Handshakes);
            --  Deliberately do NOT call Drop (Srv, Small): Server.Advance must
            --  have already released the slot on entering Closed.
         end;
      end loop;
      Check ("witness #7: 5x TLS 1.2 pre-Connected close_notify probes leak 0 pool slots",
             All_OK);
   end;

   ---------------------------------------------------------------------------
   --  9. Phase 3: TLS 1.3 server mTLS PSK resumption preserves
   --     Has_Peer_Certificate across first AND second (re-issued NST) resumes
   ---------------------------------------------------------------------------
   declare
      C_Cfg, S_Cfg : Config;
      T1, T2       : Session_Ticket;
   begin
      C_Cfg.Versions := TLS_1_3_Only;
      C_Cfg.Server_Name := To_Name ("localhost");
      C_Cfg.Local := Id'Unchecked_Access;
      C_Cfg.Skip_Verify := True;
      C_Cfg.Get_Time := Fixed_Now'Unrestricted_Access;

      S_Cfg.Versions := TLS_1_3_Only;
      S_Cfg.Local := Id'Unchecked_Access;
      S_Cfg.Skip_Verify := True;
      S_Cfg.Verify_Mode := Mode_RFC5280;
      S_Cfg.Request_Client_Cert := True;
      S_Cfg.Require_Client_Cert := True;
      S_Cfg.Get_Active_TEK := SPARKTLS.Ticket_Keys.Get_Active_TEK'Access;
      S_Cfg.Get_TEK_By_Id  := SPARKTLS.Ticket_Keys.Get_TEK_By_Id'Access;
      S_Cfg.Get_Time := Fixed_Now'Unrestricted_Access;

      --  Handshake 1: full mTLS handshake -> issues NST T1
      declare
         Cli : Client_Session := SPARKTLS.Client.Configure (C_Cfg, Test_Pool.Handshakes);
         Srv : Server_Session := SPARKTLS.Server.Configure (S_Cfg, Test_Pool.Handshakes);
      begin
         Run_Handshake (Cli, Srv, Test_Pool.Handshakes);
         Check ("phase 3 mTLS #1: full handshake Connected with client cert",
                State (Cli) = Connected
                and then State (Srv) = Connected
                and then SPARKTLS.Server.Has_Peer_Certificate (Srv)
                and then SPARKTLS.Client.Has_Session_Ticket (Cli));
         if SPARKTLS.Client.Has_Session_Ticket (Cli) then
            T1 := SPARKTLS.Client.Get_Session_Ticket (Cli);
         end if;
         Drop (Cli, Test_Pool.Handshakes);
         Drop (Srv, Test_Pool.Handshakes);
      end;

      --  Handshake 2: resume with T1 -> preserves Has_Peer_Certificate & issues T2
      if T1.Valid then
         C_Cfg.Resume_Ticket := T1;
         declare
            Cli : Client_Session := SPARKTLS.Client.Configure (C_Cfg, Test_Pool.Handshakes);
            Srv : Server_Session := SPARKTLS.Server.Configure (S_Cfg, Test_Pool.Handshakes);
         begin
            Run_Handshake (Cli, Srv, Test_Pool.Handshakes);
            Check ("phase 3 mTLS #2: first PSK resume preserves Has_Peer_Certificate",
                   State (Cli) = Connected
                   and then State (Srv) = Connected
                   and then SPARKTLS.Client.Was_Resumed (Cli)
                   and then SPARKTLS.Server.Has_Peer_Certificate (Srv)
                   and then SPARKTLS.Client.Has_Session_Ticket (Cli));
            if SPARKTLS.Client.Has_Session_Ticket (Cli) then
               T2 := SPARKTLS.Client.Get_Session_Ticket (Cli);
            end if;
            Drop (Cli, Test_Pool.Handshakes);
            Drop (Srv, Test_Pool.Handshakes);
         end;
      end if;

      --  Handshake 3: resume with re-issued T2 -> still preserves Client_Auth
      if T2.Valid then
         C_Cfg.Resume_Ticket := T2;
         declare
            Cli : Client_Session := SPARKTLS.Client.Configure (C_Cfg, Test_Pool.Handshakes);
            Srv : Server_Session := SPARKTLS.Server.Configure (S_Cfg, Test_Pool.Handshakes);
         begin
            Run_Handshake (Cli, Srv, Test_Pool.Handshakes);
            Check ("phase 3 mTLS #3: chained re-issued NST resume preserves Has_Peer_Certificate",
                   State (Cli) = Connected
                   and then State (Srv) = Connected
                   and then SPARKTLS.Client.Was_Resumed (Cli)
                   and then SPARKTLS.Server.Has_Peer_Certificate (Srv));
            Drop (Cli, Test_Pool.Handshakes);
            Drop (Srv, Test_Pool.Handshakes);
         end;
      end if;
   end;

   Put_Line ("  test_security_invariants:" & Total'Image & " total,"
             & Pass'Image & " passed," & Fail'Image & " failed");
   if Fail > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Test_Security_Invariants;
