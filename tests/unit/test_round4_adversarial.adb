--  Round 4 adversarial regression tests for attack surfaces outside
--  black-box BoGo/tlsfuzzer/TLS-Anvil coverage:
--
--    1. TLS 1.3 post-handshake coalesced (4-byte) & truncated (1-byte) alerts
--       rejected on both client and server (RFC 8446 5.1: Plain_Len /= 2).
--    2. Post-handshake NewSessionTicket DoS cap (64 accepted, 65th rejected).
--    3. Post-handshake NewSessionTicket duplicate extension & >16 extension
--       table-overflow rejection (RFC 8446 4.2).
--    4. TLS 1.3 EncryptedExtensions >32 extension table-overflow rejection.
--    5. TLS 1.3 CertificateRequest duplicate signature_algorithms and
--       duplicate unknown extension rejection (RFC 8446 4.2).
--    6. TCB SPARK_Mode => Off OS fault-injection: System_Roots and
--       Credentials reject /dev/zero, /dev/null, and directories immediately
--       without hanging; Integrity.Check passes on stamped binary.

with Ada.Command_Line;
with Ada.Text_IO;          use Ada.Text_IO;
with Interfaces;           use Interfaces;
with SPARKNaCl;            use SPARKNaCl;
with SPARKTLS;             use SPARKTLS;
with SPARKTLS.Client;
with SPARKTLS.Server;
with SPARKTLS.Records;
with SPARKTLS.Credentials;
with SPARKTLS.System_Roots;
with SPARKTLS.Integrity;
with SPARKTLS.Test_Support;
with Test_Pool;
with Det_Random_Lib;
with X509;

procedure Test_Round4_Adversarial is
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
     ((Year => 2026, Month => 12, Day => 9, Hour => 12, Minute => 0, Second => 0));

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

   procedure Drain_All (S : in out Session; Buf : out Byte_Seq; Filled : out N32) is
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

   --  Encrypt one TLS 1.3 record using Keys and return the wire bytes.
   procedure Build_Enc
     (Keys    : in out Traffic_Keys;
      Inner   : in Records.Record_Content;
      Payload : in Byte_Seq;
      Out_Rec : out Byte_Seq;
      Out_Len : out N32)
   is
      Buf     : IO_Buffer := (others => <>);
      Inner_B : constant Byte :=
        (case Inner is
           when Records.Content_Alert            => 21,
           when Records.Content_Handshake        => 22,
           when Records.Content_Application_Data => 23,
           when others                           => 0);
      Written : N32;
   begin
      Out_Rec := (others => 0);
      Out_Len := 0;
      Records.Build_Encrypted_Record (Payload, Inner_B, Keys, Buf, Written);
      if Written > 0 then
         Out_Len := Available (Buf);
         for I in N32 range 0 .. Out_Len - 1 loop
            Out_Rec (I) := Buf.Storage (Ix (Buf.Read_Pos + I));
         end loop;
      end if;
   end Build_Enc;

   --  Build a minimal valid TLS 1.3 NewSessionTicket handshake message
   --  with optional custom extensions block.
   function Make_NST (Lifetime : Unsigned_32; Exts : Byte_Seq) return Byte_Seq is
      Exts_Len : constant N32 := N32 (Exts'Length);
      --  body: lifetime(4) + age_add(4) + nonce_len(1)+nonce(1) +
      --        ticket_len(2)+ticket(4) + ext_len(2)+exts
      Body_Len : constant N32 := 4 + 4 + 2 + 6 + 2 + Exts_Len;
      Msg      : Byte_Seq (0 .. 3 + Body_Len) := (others => 0);
      P        : N32 := 4;
   begin
      Msg (0) := 16#04#;  --  HT_New_Session_Ticket
      Msg (1) := Byte (Body_Len / 65536);
      Msg (2) := Byte ((Body_Len / 256) mod 256);
      Msg (3) := Byte (Body_Len mod 256);
      Msg (P)     := Byte ((Lifetime / 16_777_216) mod 256);
      Msg (P + 1) := Byte ((Lifetime / 65536) mod 256);
      Msg (P + 2) := Byte ((Lifetime / 256) mod 256);
      Msg (P + 3) := Byte (Lifetime mod 256);
      P := P + 4;
      --  ticket_age_add = 0x11223344
      Msg (P .. P + 3) := (16#11#, 16#22#, 16#33#, 16#44#);
      P := P + 4;
      --  nonce: len=1, 0x01
      Msg (P) := 1;
      Msg (P + 1) := 16#01#;
      P := P + 2;
      --  ticket: len=4, "TICK"
      Msg (P) := 0;
      Msg (P + 1) := 4;
      Msg (P + 2 .. P + 5) := (16#54#, 16#49#, 16#43#, 16#4B#);
      P := P + 6;
      --  extensions
      Msg (P) := Byte (Exts_Len / 256);
      Msg (P + 1) := Byte (Exts_Len mod 256);
      P := P + 2;
      if Exts_Len > 0 then
         Msg (P .. P + Exts_Len - 1) := Exts (Exts'First .. Exts'Last);
      end if;
      return Msg;
   end Make_NST;

   --  Drive a TLS 1.3 Client + Server up to ServerHello processed on Client,
   --  leaving Client in Wait_Encrypted_Extensions with Server_HS keys ready.
   procedure Setup_Client_At_Wait_EE
     (Id  : aliased in out Identity;
      Cli : out Client_Session;
      Srv : out Server_Session;
      HS  : out Traffic_Keys;
      OK  : out Boolean)
   is
      C_Cfg, S_Cfg : Config;
      C_Out, S_Out : Byte_Seq (0 .. 65535);
      C_N, S_N     : N32;
      Act          : Action;
      Off          : N32 := 0;
      Rec_Len      : N32;
   begin
      OK := False;
      C_Cfg.Versions := TLS_1_3_Only;
      C_Cfg.Skip_Verify := True;
      C_Cfg.Offer_Post_Quantum := False;
      C_Cfg.Get_Time := Fixed_Now'Unrestricted_Access;

      S_Cfg.Versions := TLS_1_3_Only;
      S_Cfg.Local := Id'Unchecked_Access;
      S_Cfg.Offer_Post_Quantum := False;
      S_Cfg.Get_Time := Fixed_Now'Unrestricted_Access;

      Cli := SPARKTLS.Client.Configure (C_Cfg, Test_Pool.Handshakes);
      Srv := SPARKTLS.Server.Configure (S_Cfg, Test_Pool.Handshakes);

      --  Client emits CH
      SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
      Drain_All (Cli, C_Out, C_N);

      --  Server processes CH and emits SH + CCS + encrypted flight
      Feed_All (Srv, C_Out (0 .. C_N - 1));
      for I in 1 .. 16 loop
         SPARKTLS.Server.Advance (Srv, Test_Pool.Handshakes, Act);
         exit when Act in Need_Input | Error_Alert | Shutdown;
      end loop;
      Drain_All (Srv, S_Out, S_N);

      --  Feed ONLY the first plaintext ServerHello record (content_type=0x16)
      --  to Client so Client stops cleanly in Wait_Encrypted_Extensions.
      if S_N >= 5 and then S_Out (0) = 16#16# then
         Rec_Len := 5 + N32 (S_Out (3)) * 256 + N32 (S_Out (4));
         if Rec_Len <= S_N then
            Feed_All (Cli, S_Out (0 .. Rec_Len - 1));
            SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
            Off := Rec_Len;
            --  Also feed optional middlebox CCS record if present
            if Off + 5 <= S_N and then S_Out (Off) = 16#14# then
               Rec_Len := 5 + N32 (S_Out (Off + 3)) * 256 + N32 (S_Out (Off + 4));
               if Off + Rec_Len <= S_N then
                  Feed_All (Cli, S_Out (Off .. Off + Rec_Len - 1));
                  SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
               end if;
            end if;
         end if;
      end if;

      HS := TS.Server_HS_Keys (Cli);
      OK := State (Cli) = Wait_Encrypted_Extensions;
   end Setup_Client_At_Wait_EE;

   Cert_Path : constant String :=
     (if Ada.Command_Line.Argument_Count >= 1
      then Ada.Command_Line.Argument (1) else "tests/certs/p256.crt");
   Key_Path  : constant String :=
     (if Ada.Command_Line.Argument_Count >= 2
      then Ada.Command_Line.Argument (2) else "tests/certs/p256.key");

   Id    : aliased Identity;
   Id_OK : Boolean := False;

begin
   Put_Line ("=== test_round4_adversarial ===");
   Det_Random_Lib.Reset;

   SPARKTLS.Credentials.Load_Identity (Id, Cert_Path, Key_Path, Id_OK);
   Check ("setup: load P-256 identity", Id_OK);

   ---------------------------------------------------------------------------
   --  1. Post-handshake coalesced (4-byte) & truncated (1-byte) TLS 1.3 alerts
   ---------------------------------------------------------------------------
   declare
      Cli     : Client_Session;
      Srv     : Server_Session;
      Keys    : Traffic_Keys;
      Rec     : Byte_Seq (0 .. 255);
      Rec_Len : N32;
      Act     : Action;
      Coal    : constant Byte_Seq (0 .. 3) := (16#01#, 16#00#, 16#01#, 16#00#);
      Trunc   : constant Byte_Seq (0 .. 0) := (0 => 16#01#);
   begin
      --  Client: coalesced 4-byte alert -> Decode_Error
      TS.Reset (Cli);
      TS.Install_Test_Traffic (Cli, Suite_AES_128_GCM_SHA256);
      Keys := TS.Server_Keys (Cli);
      Build_Enc (Keys, Records.Content_Alert, Coal, Rec, Rec_Len);
      Feed_All (Cli, Rec (0 .. Rec_Len - 1));
      SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
      Check ("T1: TLS 1.3 client rejects coalesced 4-byte alert (Decode_Error)",
             State (Cli) = Error_State and then Last_Error (Cli) = Decode_Error);

      --  Client: truncated 1-byte alert -> Decode_Error
      TS.Reset (Cli);
      TS.Install_Test_Traffic (Cli, Suite_AES_128_GCM_SHA256);
      Keys := TS.Server_Keys (Cli);
      Build_Enc (Keys, Records.Content_Alert, Trunc, Rec, Rec_Len);
      Feed_All (Cli, Rec (0 .. Rec_Len - 1));
      SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
      Check ("T1: TLS 1.3 client rejects truncated 1-byte alert (Decode_Error)",
             State (Cli) = Error_State and then Last_Error (Cli) = Decode_Error);

      --  Server: coalesced 4-byte alert -> Decode_Error
      TS.Reset (Srv);
      TS.Install_Test_Traffic (Srv, Suite_AES_128_GCM_SHA256);
      Keys := TS.Client_Keys (Srv);
      Build_Enc (Keys, Records.Content_Alert, Coal, Rec, Rec_Len);
      Feed_All (Srv, Rec (0 .. Rec_Len - 1));
      SPARKTLS.Server.Advance (Srv, Test_Pool.Handshakes, Act);
      Check ("T1: TLS 1.3 server rejects coalesced 4-byte alert (Decode_Error)",
             State (Srv) = Error_State and then Last_Error (Srv) = Decode_Error);

      --  Server: truncated 1-byte alert -> Decode_Error
      TS.Reset (Srv);
      TS.Install_Test_Traffic (Srv, Suite_AES_128_GCM_SHA256);
      Keys := TS.Client_Keys (Srv);
      Build_Enc (Keys, Records.Content_Alert, Trunc, Rec, Rec_Len);
      Feed_All (Srv, Rec (0 .. Rec_Len - 1));
      SPARKTLS.Server.Advance (Srv, Test_Pool.Handshakes, Act);
      Check ("T1: TLS 1.3 server rejects truncated 1-byte alert (Decode_Error)",
             State (Srv) = Error_State and then Last_Error (Srv) = Decode_Error);
   end;

   ---------------------------------------------------------------------------
   --  2. Post-handshake NewSessionTicket flood cap (Max_New_Session_Tickets=64)
   ---------------------------------------------------------------------------
   declare
      Cli     : Client_Session;
      Keys    : Traffic_Keys;
      Rec     : Byte_Seq (0 .. 255);
      Rec_Len : N32;
      Act     : Action;
      Empty   : constant Byte_Seq (1 .. 0) := (others => 0);
      NST_0   : constant Byte_Seq := Make_NST (0, Empty);
      All_64  : Boolean := True;
   begin
      TS.Install_Test_Traffic (Cli, Suite_AES_128_GCM_SHA256);
      Keys := TS.Server_Keys (Cli);
      for I in 1 .. 64 loop
         Build_Enc (Keys, Records.Content_Handshake, NST_0, Rec, Rec_Len);
         Feed_All (Cli, Rec (0 .. Rec_Len - 1));
         SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
         if State (Cli) /= Connected then
            All_64 := False;
            exit;
         end if;
      end loop;
      Check ("T5: 64 post-handshake NSTs (including lifetime=0) accepted", All_64);

      Build_Enc (Keys, Records.Content_Handshake, NST_0, Rec, Rec_Len);
      Feed_All (Cli, Rec (0 .. Rec_Len - 1));
      SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
      Check ("T5: 65th post-handshake NST rejected (Unexpected_Message)",
             State (Cli) = Error_State and then Last_Error (Cli) = Unexpected_Message);
   end;

   ---------------------------------------------------------------------------
   --  3. Post-handshake NST duplicate extension & >16 extension table overflow
   ---------------------------------------------------------------------------
   declare
      Cli     : Client_Session;
      Keys    : Traffic_Keys;
      Rec     : Byte_Seq (0 .. 511);
      Rec_Len : N32;
      Act     : Action;
      --  2 duplicate unknown extensions (tag 0xAA01, len 0)
      Dup_Exts : constant Byte_Seq (0 .. 7) :=
        (16#AA#, 16#01#, 16#00#, 16#00#,
         16#AA#, 16#01#, 16#00#, 16#00#);
      --  17 distinct unknown extensions (0xAA01 .. 0xAA11, len 0 each)
      Many_Exts : Byte_Seq (0 .. 17 * 4 - 1) := (others => 0);
   begin
      for I in N32 range 0 .. 16 loop
         Many_Exts (I * 4)     := 16#AA#;
         Many_Exts (I * 4 + 1) := Byte (I + 1);
      end loop;

      TS.Reset (Cli);
      TS.Install_Test_Traffic (Cli, Suite_AES_128_GCM_SHA256);
      Keys := TS.Server_Keys (Cli);
      Build_Enc (Keys, Records.Content_Handshake, Make_NST (60, Dup_Exts), Rec, Rec_Len);
      Feed_All (Cli, Rec (0 .. Rec_Len - 1));
      SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
      Check ("T5: NST with duplicate extension rejected (Illegal_Parameter)",
             State (Cli) = Error_State and then Last_Error (Cli) = Illegal_Parameter);

      TS.Reset (Cli);
      TS.Install_Test_Traffic (Cli, Suite_AES_128_GCM_SHA256);
      Keys := TS.Server_Keys (Cli);
      Build_Enc (Keys, Records.Content_Handshake, Make_NST (60, Many_Exts), Rec, Rec_Len);
      Feed_All (Cli, Rec (0 .. Rec_Len - 1));
      SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
      Check ("T5: NST with >16 extensions fails closed (Decode_Error)",
             State (Cli) = Error_State and then Last_Error (Cli) = Decode_Error);
   end;

   ---------------------------------------------------------------------------
   --  4. TLS 1.3 EncryptedExtensions with >32 extensions (table overflow)
   ---------------------------------------------------------------------------
   if Id_OK then
      declare
         Cli     : Client_Session;
         Srv     : Server_Session;
         HS      : Traffic_Keys;
         Setup   : Boolean;
         Rec     : Byte_Seq (0 .. 511);
         Rec_Len : N32;
         Act     : Action;
         --  EE: type=0x08, body_len=2+33*4=134, ext_len=132, 33 distinct unknown exts
         EE_Msg  : Byte_Seq (0 .. 4 + 2 + 33 * 4 - 1) := (others => 0);
      begin
         Setup_Client_At_Wait_EE (Id, Cli, Srv, HS, Setup);
         Check ("T3 EE setup: client at Wait_Encrypted_Extensions", Setup);
         if Setup then
            EE_Msg (0) := 16#08#;
            EE_Msg (3) := Byte (2 + 33 * 4);
            EE_Msg (4) := 0;
            EE_Msg (5) := Byte (33 * 4);
            for I in N32 range 0 .. 32 loop
               EE_Msg (6 + I * 4)     := 16#BA#;
               EE_Msg (6 + I * 4 + 1) := Byte (I + 1);
            end loop;
            Build_Enc (HS, Records.Content_Handshake, EE_Msg, Rec, Rec_Len);
            Feed_All (Cli, Rec (0 .. Rec_Len - 1));
            for Step in 1 .. 4 loop
               SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
               exit when State (Cli) = Error_State or else Act = Need_Input;
            end loop;
            Check ("T3: EE with 33 extensions fails closed (Decode_Error)",
                   State (Cli) = Error_State and then Last_Error (Cli) = Decode_Error);
         end if;
         Drop (Cli, Test_Pool.Handshakes);
         Drop (Srv, Test_Pool.Handshakes);
      end;

      ------------------------------------------------------------------------
      --  5. TLS 1.3 CertificateRequest duplicate extensions (sig_algs & unknown)
      ------------------------------------------------------------------------
      for Case_Id in 1 .. 2 loop
         declare
            Cli     : Client_Session;
            Srv     : Server_Session;
            HS      : Traffic_Keys;
            Setup   : Boolean;
            Rec     : Byte_Seq (0 .. 511);
            Rec_Len : N32;
            Act     : Action;
            --  Valid empty EncryptedExtensions: type=0x08, len=2, ext_len=0
            EE_OK   : constant Byte_Seq (0 .. 5) :=
              (16#08#, 16#00#, 16#00#, 16#02#, 16#00#, 16#00#);
            --  Case 1: CR with TWO signature_algorithms (0x000D) extensions
            --  ctx_len(1)=0, ext_len(2)=16, 2 x [00 0D 00 04 00 02 04 03]
            CR_Dup_SA : constant Byte_Seq (0 .. 22) :=
              (16#0D#, 16#00#, 16#00#, 16#13#,
               16#00#, 16#00#, 16#10#,
               16#00#, 16#0D#, 16#00#, 16#04#, 16#00#, 16#02#, 16#04#, 16#03#,
               16#00#, 16#0D#, 16#00#, 16#04#, 16#00#, 16#02#, 16#04#, 16#03#);
            --  Case 2: CR with valid sig_algs + TWO identical unknown tags (0xBEEF)
            --  ctx_len(1)=0, ext_len(2)=16, [00 0D 00 04 00 02 04 03] + 2 x [BE EF 00 00]
            CR_Dup_Unk : constant Byte_Seq (0 .. 22) :=
              (16#0D#, 16#00#, 16#00#, 16#13#,
               16#00#, 16#00#, 16#10#,
               16#00#, 16#0D#, 16#00#, 16#04#, 16#00#, 16#02#, 16#04#, 16#03#,
               16#BE#, 16#EF#, 16#00#, 16#00#,
               16#BE#, 16#EF#, 16#00#, 16#00#);
         begin
            Setup_Client_At_Wait_EE (Id, Cli, Srv, HS, Setup);
            if Setup then
               Build_Enc (HS, Records.Content_Handshake, EE_OK, Rec, Rec_Len);
               Feed_All (Cli, Rec (0 .. Rec_Len - 1));
               for Step in 1 .. 4 loop
                  SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
                  exit when State (Cli) = Error_State or else Act = Need_Input;
               end loop;
               if Case_Id = 1 then
                  Build_Enc (HS, Records.Content_Handshake, CR_Dup_SA, Rec, Rec_Len);
               else
                  Build_Enc (HS, Records.Content_Handshake, CR_Dup_Unk, Rec, Rec_Len);
               end if;
               Feed_All (Cli, Rec (0 .. Rec_Len - 1));
               for Step in 1 .. 4 loop
                  SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
                  exit when State (Cli) = Error_State or else Act = Need_Input;
               end loop;
               if Case_Id = 1 then
                  Check ("T3: CertificateRequest duplicate signature_algorithms rejected",
                         State (Cli) = Error_State and then Last_Error (Cli) = Decode_Error);
               else
                  Check ("T3: CertificateRequest duplicate unknown extension rejected",
                         State (Cli) = Error_State and then Last_Error (Cli) = Decode_Error);
               end if;
            end if;
            Drop (Cli, Test_Pool.Handshakes);
            Drop (Srv, Test_Pool.Handshakes);
         end;
      end loop;
   end if;

   ---------------------------------------------------------------------------
   --  6. TCB SPARK_Mode => Off OS fault-injection (special files & Integrity)
   ---------------------------------------------------------------------------
   declare
      Store  : Trust_Store;
      Loaded : Natural := 99;
      OK     : Boolean := True;
      Bad_Id : Identity;
      Intact : Boolean := False;
   begin
      SPARKTLS.System_Roots.Load_Bundle (Store, "/dev/zero", Loaded, OK);
      Check ("T4 TCB: System_Roots rejects /dev/zero without hanging",
             not OK and then Loaded = 0);

      SPARKTLS.System_Roots.Load_Bundle (Store, "/dev/null", Loaded, OK);
      Check ("T4 TCB: System_Roots rejects /dev/null",
             not OK and then Loaded = 0);

      SPARKTLS.System_Roots.Load_Bundle (Store, "/tmp", Loaded, OK);
      Check ("T4 TCB: System_Roots rejects directory /tmp",
             not OK and then Loaded = 0);

      SPARKTLS.Credentials.Load_Identity (Bad_Id, "/dev/zero", "/dev/zero", OK);
      Check ("T4 TCB: Credentials.Load_Identity rejects /dev/zero",
             not OK and then not Bad_Id.Has_Identity);

      SPARKTLS.Credentials.Load_Identity (Bad_Id, "/tmp", "/tmp", OK);
      Check ("T4 TCB: Credentials.Load_Identity rejects directory /tmp",
             not OK and then not Bad_Id.Has_Identity);

      SPARKTLS.Credentials.Load_Trust_Store (Store, "/dev/zero", OK);
      Check ("T4 TCB: Credentials.Load_Trust_Store rejects /dev/zero", not OK);

      SPARKTLS.Credentials.Load_Staple (Bad_Id, "/dev/zero", OK);
      Check ("T4 TCB: Credentials.Load_Staple rejects /dev/zero", not OK);

      SPARKTLS.Integrity.Check (Intact);
      Check ("T4 TCB: Integrity.Check passes on fips_inject-stamped binary", Intact);
   end;

   ---------------------------------------------------------------------------
   --  7. Feed_Ciphertext non-zero-based Ada slice (Data'First > 0) regression
   ---------------------------------------------------------------------------
   declare
      Cli     : Client_Session;
      Keys    : Traffic_Keys;
      Rec     : Byte_Seq (0 .. 255);
      Rec_Len : N32;
      Prefixed : Byte_Seq (0 .. 300) := (others => 16#AA#);
      Fed     : N32;
      Act     : Action;
      Payload : constant Byte_Seq (0 .. 3) := (16#4F#, 16#4B#, 16#21#, 16#0A#);
      Out_PT  : Byte_Seq (0 .. 15);
      Got_N   : N32;
   begin
      TS.Reset (Cli);
      TS.Install_Test_Traffic (Cli, Suite_AES_128_GCM_SHA256);
      Keys := TS.Server_Keys (Cli);
      Build_Enc (Keys, Records.Content_Application_Data, Payload, Rec, Rec_Len);
      Prefixed (10 .. 10 + Rec_Len - 1) := Rec (0 .. Rec_Len - 1);
      --  Pass slice starting at index 10 (Data'First = 10 /= 0)
      Feed_Ciphertext (Cli, Prefixed (10 .. 10 + Rec_Len - 1), Fed);
      SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
      Read_Plaintext (Cli, Out_PT, Got_N);
      Check ("R4: Feed_Ciphertext handles non-zero-based Ada slice (Data'First > 0)",
             Fed = Rec_Len and then Act = Plaintext_Ready
             and then Got_N = 4
             and then Out_PT (0 .. 3) = Payload);
   end;

   ---------------------------------------------------------------------------
   --  8. ServerHello invalid legacy_version (TLS-Anvil client finding)
   --     RFC 8446 4.1.3/4.2.1: invalid legacy_version must yield
   --     protocol_version (alert 70), not handshake_failure (alert 40).
   ---------------------------------------------------------------------------
   declare
      Cli    : Client_Session;
      Act    : Action;
      Drain  : Byte_Seq (0 .. 8191);
      DN     : N32;
      --  Minimal TLS 1.3 ServerHello with legacy_version = 0x0505 (invalid),
      --  32-byte random, 0-byte session_id, cipher=0x1301, comp=0,
      --  extensions: supported_versions (0x002B, len 2, 0x0304)
      Bad_SH : Byte_Seq (0 .. 5 + 4 + 46 - 1) := (others => 0);
   begin
      Cli := SPARKTLS.Client.Configure
        ((Server_Name          => To_Name ("localhost"),
          Skip_Verify          => True,
          Skip_Hostname_Verify => True,
          others               => <>), Test_Pool.Handshakes);
      SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
      Drain_All (Cli, Drain, DN);
      --  Transition Client_Hello_Sent -> Wait_Server_Hello
      SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
      --  Record header: Handshake (0x16), legacy_record_version 0x0303, len=50
      Bad_SH (0) := 16#16#;
      Bad_SH (1) := 16#03#;
      Bad_SH (2) := 16#03#;
      Bad_SH (3) := 16#00#;
      Bad_SH (4) := 50;
      --  Handshake header: ServerHello (0x02), body len=46
      Bad_SH (5) := 16#02#;
      Bad_SH (8) := 46;
      --  ServerHello.legacy_version = 0x0505 (invalid)
      Bad_SH (9)  := 16#05#;
      Bad_SH (10) := 16#05#;
      --  random (11..42) = zeros, sid_len (43) = 0
      --  cipher_suite (44..45) = 0x1301, comp (46) = 0
      Bad_SH (44) := 16#13#;
      Bad_SH (45) := 16#01#;
      --  ext_len (47..48) = 6; supported_versions (49..54) = 00 2B 00 02 03 04
      Bad_SH (48) := 6;
      Bad_SH (49) := 16#00#;
      Bad_SH (50) := 16#2B#;
      Bad_SH (51) := 16#00#;
      Bad_SH (52) := 16#02#;
      Bad_SH (53) := 16#03#;
      Bad_SH (54) := 16#04#;
      Feed_All (Cli, Bad_SH);
      for Step in 1 .. 4 loop
         SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
         exit when State (Cli) = Error_State or else Act = Need_Input;
      end loop;
      Check ("R4 Anvil-client: ServerHello invalid legacy_version yields Protocol_Version",
             State (Cli) = Error_State and then Last_Error (Cli) = Protocol_Version);
      Drop (Cli, Test_Pool.Handshakes);
   end;

   Put_Line ("  test_round4_adversarial:" & Total'Image & " total,"
             & Pass'Image & " passed," & Fail'Image & " failed");
   if Fail > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Test_Round4_Adversarial;
