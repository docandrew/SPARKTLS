--  Unit test for Post-Quantum TLS 1.3 (ML-KEM-768/1024 + ML-DSA-44/65/87 +
--  RFC 9881 PKCS#8 + PQ_Policy enforcement + multi-cert fragmentation).
--
--  Usage:
--    test_post_quantum                 -- runs self-contained PKCS#8 & config checks
--    test_post_quantum <cert_dir>      -- also runs full in-memory TLS 1.3 handshakes

with Ada.Calendar;
with Ada.Calendar.Formatting;
with Ada.Command_Line;
with Ada.Text_IO;                  use Ada.Text_IO;
with Interfaces;                   use Interfaces;
with SPARKNaCl;                    use SPARKNaCl;
with X509;
with MLDSA;
with MLDSA.ML_DSA_44;
with MLDSA.ML_DSA_65;
with MLDSA.ML_DSA_87;
with SPARKTLS;                     use SPARKTLS;
with SPARKTLS.Initialize;
with SPARKTLS.Client;
with SPARKTLS.Server;
with SPARKTLS.Cert_Verify;
with SPARKTLS.Ticket_Keys;
with SPARKTLS.Credentials;
with SPARKTLS.Credentials.Parsing;
with Test_Pool;

procedure Test_Post_Quantum is
   use type X509.N32;

   Total, Pass, Fail : Natural := 0;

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
      use Ada.Calendar;
      Now : constant Time := Clock;
      Y   : Year_Number;
      Mo  : Month_Number;
      D   : Day_Number;
      Hr  : Ada.Calendar.Formatting.Hour_Number;
      Mn  : Ada.Calendar.Formatting.Minute_Number;
      Sc  : Ada.Calendar.Formatting.Second_Number;
      SS  : Ada.Calendar.Formatting.Second_Duration;
   begin
      Ada.Calendar.Formatting.Split
        (Date => Now, Year => Y, Month => Mo, Day => D,
         Hour => Hr, Minute => Mn, Second => Sc, Sub_Second => SS,
         Time_Zone => 0);
      return (Year => Y, Month => Mo, Day => D,
              Hour => Hr, Minute => Mn, Second => Sc);
   end Fixed_Now;

   ----------------------------------------------------------------------------
   --  DER builders for RFC 9881 PKCS#8 testing
   ----------------------------------------------------------------------------

   procedure Append_Len (Buf : in out X509.Byte_Seq; Pos : in out X509.N32; L : Natural) is
   begin
      if L < 128 then
         Buf (Pos) := X509.Byte (L);
         Pos := Pos + 1;
      elsif L < 256 then
         Buf (Pos) := 16#81#;
         Buf (Pos + 1) := X509.Byte (L);
         Pos := Pos + 2;
      else
         Buf (Pos) := 16#82#;
         Buf (Pos + 1) := X509.Byte (L / 256);
         Buf (Pos + 2) := X509.Byte (L mod 256);
         Pos := Pos + 3;
      end if;
   end Append_Len;

   function Len_Size (L : Natural) return Natural is
     (if L < 128 then 1 elsif L < 256 then 2 else 3);

   procedure Build_PKCS8_MLDSA
     (Last_OID_Byte : X509.Byte;
      Mode          : Natural; --  0=seed, 1=expanded, 2=both, 3=both-corrupted
      Seed          : MLDSA.Bytes_32;
      SK            : MLDSA.Byte_Seq;
      Out_DER       : out X509.Byte_Seq;
      Out_Len       : out X509.N32)
   is
      Inner     : X509.Byte_Seq (0 .. 5000) := (others => 0);
      Inner_Len : X509.N32 := 0;
      Alg_Bytes : constant X509.Byte_Seq (0 .. 12) :=
        (16#30#, 16#0B#, 16#06#, 16#09#, 16#60#, 16#86#, 16#48#, 16#01#,
         16#65#, 16#03#, 16#04#, 16#03#, Last_OID_Byte);
      Body_Len  : Natural;
      Pos       : X509.N32 := 0;
   begin
      Out_DER := (others => 0);
      if Mode = 0 then
         Inner (0) := 16#80#;
         Inner (1) := 16#20#;
         for I in 0 .. 31 loop
            Inner (X509.N32 (2 + I)) := X509.Byte (Seed (MLDSA.I32 (I)));
         end loop;
         Inner_Len := 34;
      elsif Mode = 1 then
         Inner (0) := 16#04#;
         Inner_Len := 1;
         Append_Len (Inner, Inner_Len, SK'Length);
         for I in SK'Range loop
            Inner (Inner_Len) := X509.Byte (SK (I));
            Inner_Len := Inner_Len + 1;
         end loop;
      else
         declare
            Seq_Content : constant Natural := 2 + 32 + 1 + Len_Size (SK'Length) + SK'Length;
         begin
            Inner (0) := 16#30#;
            Inner_Len := 1;
            Append_Len (Inner, Inner_Len, Seq_Content);
            Inner (Inner_Len) := 16#04#;
            Inner (Inner_Len + 1) := 16#20#;
            Inner_Len := Inner_Len + 2;
            for I in 0 .. 31 loop
               Inner (Inner_Len) := X509.Byte (Seed (MLDSA.I32 (I)));
               Inner_Len := Inner_Len + 1;
            end loop;
            Inner (Inner_Len) := 16#04#;
            Inner_Len := Inner_Len + 1;
            Append_Len (Inner, Inner_Len, SK'Length);
            for I in SK'Range loop
               Inner (Inner_Len) := X509.Byte (SK (I));
               if Mode = 3 and then I = SK'First then
                  Inner (Inner_Len) := Inner (Inner_Len) xor 1;
               end if;
               Inner_Len := Inner_Len + 1;
            end loop;
         end;
      end if;

      Body_Len := 3 + Alg_Bytes'Length + 1 + Len_Size (Natural (Inner_Len)) + Natural (Inner_Len);
      Out_DER (Pos) := 16#30#;
      Pos := Pos + 1;
      Append_Len (Out_DER, Pos, Body_Len);
      Out_DER (Pos) := 16#02#;
      Out_DER (Pos + 1) := 16#01#;
      Out_DER (Pos + 2) := 16#00#;
      Pos := Pos + 3;
      for I in Alg_Bytes'Range loop
         Out_DER (Pos) := Alg_Bytes (I);
         Pos := Pos + 1;
      end loop;
      Out_DER (Pos) := 16#04#;
      Pos := Pos + 1;
      Append_Len (Out_DER, Pos, Natural (Inner_Len));
      for I in 0 .. Inner_Len - 1 loop
         Out_DER (Pos) := Inner (I);
         Pos := Pos + 1;
      end loop;
      Out_Len := Pos;
   end Build_PKCS8_MLDSA;

   procedure Test_RFC9881_Variant
     (Label         : String;
      Last_OID_Byte : X509.Byte;
      Seed          : MLDSA.Bytes_32;
      Expected_SK   : MLDSA.Byte_Seq)
   is
      DER     : X509.Byte_Seq (0 .. 5200);
      DER_Len : X509.N32;
      Key_Out : Byte_Seq (0 .. Max_MLDSA_SK_Bytes - 1);
      Key_Len : N32;
      OK      : Boolean;
      Match   : Boolean;
   begin
      for Mode in 0 .. 2 loop
         Build_PKCS8_MLDSA (Last_OID_Byte, Mode, Seed, Expected_SK, DER, DER_Len);
         SPARKTLS.Credentials.Parsing.Extract_Key (DER, DER_Len, Key_Out, Key_Len, OK);
         Match := OK and then Key_Len = N32 (Expected_SK'Length);
         if Match then
            for I in Expected_SK'Range loop
               if Key_Out (N32 (I)) /= Byte (Expected_SK (I)) then
                  Match := False;
                  exit;
               end if;
            end loop;
         end if;
         Check (Label & " PKCS#8 mode " & Natural'Image (Mode), Match);
      end loop;

      Build_PKCS8_MLDSA (Last_OID_Byte, 3, Seed, Expected_SK, DER, DER_Len);
      SPARKTLS.Credentials.Parsing.Extract_Key (DER, DER_Len, Key_Out, Key_Len, OK);
      Check (Label & " PKCS#8 corrupted both rejected", not OK);
   end Test_RFC9881_Variant;

   ----------------------------------------------------------------------------
   --  In-memory TLS 1.3 handshake pump
   ----------------------------------------------------------------------------

   procedure Pump_Wire
     (From_S : in out Session;
      To_S   : in out Session)
   is
      Buf      : Byte_Seq (0 .. 65535);
      Len      : N32;
      Consumed : N32;
   begin
      while Output_Pending (From_S) > 0 loop
         Drain_Ciphertext (From_S, Buf, Len);
         exit when Len = 0;
         declare
            Off : N32 := 0;
         begin
            while Off < Len loop
               Feed_Ciphertext (To_S, Buf (Off .. Len - 1), Consumed);
               exit when Consumed = 0;
               Off := Off + Consumed;
            end loop;
         end;
      end loop;
   end Pump_Wire;

   procedure Run_Handshake_Full
     (Client_Cfg : in  Config;
      Server_Cfg : in  Config;
      Cli_Group  : out Maybe_ECDHE_Group;
      Srv_Group  : out Maybe_ECDHE_Group;
      Cli_Sig    : out Maybe_Sig_Scheme;
      Srv_Sig    : out Maybe_Sig_Scheme;
      Cli_PQ     : out Boolean;
      Cli_Pure   : out Boolean;
      Srv_PQ     : out Boolean;
      Srv_Pure   : out Boolean;
      Resumed    : out Boolean;
      Ticket_Out : out Session_Ticket;
      Has_T12    : out Boolean;
      Success    : out Boolean)
   is
      C   : Session := SPARKTLS.Client.Configure (Client_Cfg, Test_Pool.Handshakes);
      S   : Session := SPARKTLS.Server.Configure (Server_Cfg, Test_Pool.Handshakes);
      Buf : Byte_Seq (0 .. 83_199);
      Len : N32;
      Fed : N32;
      CA  : Action;
      SA  : Action;
   begin
      Cli_Group := Group_None;
      Srv_Group := Group_None;
      Cli_Sig   := Scheme_None;
      Srv_Sig   := Scheme_None;
      Cli_PQ    := False;
      Cli_Pure  := False;
      Srv_PQ    := False;
      Srv_Pure  := False;
      Resumed   := False;
      Ticket_Out := (others => <>);
      Has_T12   := False;
      Success   := False;

      for Step in 1 .. 64 loop
         SPARKTLS.Client.Advance (C, Test_Pool.Handshakes, CA);
         while Output_Pending (C) > 0 loop
            Drain_Ciphertext (C, Buf, Len);
            if Len > 0 then
               Feed_Ciphertext (S, Buf (0 .. Len - 1), Fed);
            end if;
         end loop;

         SPARKTLS.Server.Advance (S, Test_Pool.Handshakes, SA);
         while Output_Pending (S) > 0 loop
            Drain_Ciphertext (S, Buf, Len);
            if Len > 0 then
               Feed_Ciphertext (C, Buf (0 .. Len - 1), Fed);
            end if;
         end loop;

         exit when State (C) = Error_State or else State (S) = Error_State;
         exit when State (C) = Connected and then State (S) = Connected
           and then Output_Pending (C) = 0 and then Output_Pending (S) = 0
           and then Input_Available (C) = 0 and then Input_Available (S) = 0;
      end loop;

      --  One extra round so post-handshake TLS 1.3 NewSessionTicket is delivered
      --  and parsed by the client.
      if State (C) = Connected and then State (S) = Connected then
         for Extra in 1 .. 4 loop
            SPARKTLS.Server.Advance (S, Test_Pool.Handshakes, SA);
            while Output_Pending (S) > 0 loop
               Drain_Ciphertext (S, Buf, Len);
               if Len > 0 then
                  Feed_Ciphertext (C, Buf (0 .. Len - 1), Fed);
               end if;
            end loop;
            SPARKTLS.Client.Advance (C, Test_Pool.Handshakes, CA);
         end loop;
      end if;

      if State (C) = Connected and then State (S) = Connected then
         Cli_Group  := Get_Key_Exchange_Group (C);
         Srv_Group  := Get_Key_Exchange_Group (S);
         Cli_Sig    := Get_Signature_Scheme (C);
         Srv_Sig    := Get_Signature_Scheme (S);
         Cli_PQ     := Is_Post_Quantum (C);
         Cli_Pure   := Is_Pure_Post_Quantum (C);
         Srv_PQ     := Is_Post_Quantum (S);
         Srv_Pure   := Is_Pure_Post_Quantum (S);
         Resumed    := SPARKTLS.Client.Was_Resumed (C);
         if SPARKTLS.Client.Has_Session_Ticket (C) then
            Ticket_Out := SPARKTLS.Client.Get_Session_Ticket (C);
         end if;
         Has_T12    := SPARKTLS.Client.Has_TLS12_Ticket (C);
         Success    := True;
      end if;

      Drop (C, Test_Pool.Handshakes);
      Drop (S, Test_Pool.Handshakes);
   end Run_Handshake_Full;

   procedure No_Active_TEK
     (Key_ID : out Byte_Seq; TEK : out Byte_Seq; Found : out Boolean)
   is
   begin
      Key_ID := (others => 0);
      TEK := (others => 0);
      Found := False;
   end No_Active_TEK;

   procedure Run_Handshake
     (Client_Cfg   : in     Config;
      Server_Cfg   : in     Config;
      C_Group      : out    Maybe_ECDHE_Group;
      S_Group      : out    Maybe_ECDHE_Group;
      C_Sig        : out    Maybe_Sig_Scheme;
      S_Sig        : out    Maybe_Sig_Scheme;
      C_PQ         : out    Boolean;
      C_Pure_PQ    : out    Boolean;
      Succeeded    : out    Boolean)
   is
      C_Sess : Session := SPARKTLS.Client.Configure (Client_Cfg, Test_Pool.Handshakes);
      S_Sess : Session := SPARKTLS.Server.Configure (Server_Cfg, Test_Pool.Handshakes);
      C_Act  : Action := OK;
      S_Act  : Action := OK;
      Steps  : Natural := 0;
   begin
      C_Group := Group_None;
      S_Group := Group_None;
      C_Sig := Scheme_None;
      S_Sig := Scheme_None;
      C_PQ := False;
      C_Pure_PQ := False;
      Succeeded := False;

      if State (C_Sess) = Error_State or else State (S_Sess) = Error_State then
         if not Succeeded then
         Put_Line ("    [diag] C_State=" & Connection_State'Image (State (C_Sess))
                   & " C_Err=" & Error_Code'Image (Last_Error (C_Sess))
                   & " S_State=" & Connection_State'Image (State (S_Sess))
                   & " S_Err=" & Error_Code'Image (Last_Error (S_Sess))
                   & " Steps=" & Natural'Image (Steps));
      end if;
      Drop (C_Sess, Test_Pool.Handshakes);
         Drop (S_Sess, Test_Pool.Handshakes);
         return;
      end if;

      while Steps < 60 loop
         Steps := Steps + 1;

         Pump_Wire (C_Sess, S_Sess);
         if State (S_Sess) /= Error_State and then State (S_Sess) /= Closed then
            SPARKTLS.Server.Advance (S_Sess, Test_Pool.Handshakes, S_Act);
         end if;

         Pump_Wire (S_Sess, C_Sess);
         if State (C_Sess) /= Error_State and then State (C_Sess) /= Closed then
            SPARKTLS.Client.Advance (C_Sess, Test_Pool.Handshakes, C_Act);
         end if;

         exit when State (C_Sess) = Error_State or else State (S_Sess) = Error_State;
         exit when C_Act = Error_Alert or else S_Act = Error_Alert;

         if State (C_Sess) = Connected and then State (S_Sess) = Connected then
            --  Verify bidirectional application data works
            declare
               Ping  : constant Byte_Seq (0 .. 7) := (1, 2, 3, 4, 5, 6, 7, 8);
               Recv  : Byte_Seq (0 .. 31);
               WLen  : N32;
               RLen  : N32;
            begin
               Write_Plaintext (C_Sess, Ping, WLen);
               if WLen = 8 then
                  Pump_Wire (C_Sess, S_Sess);
                  SPARKTLS.Server.Advance (S_Sess, Test_Pool.Handshakes, S_Act);
                  if S_Act = Plaintext_Ready then
                     Read_Plaintext (S_Sess, Recv, RLen);
                     if RLen = 8 and then Recv (0 .. 7) = Ping then
                        Succeeded := True;
                     end if;
                  end if;
               end if;
            end;
            exit;
         end if;
      end loop;

      C_Group := Get_Key_Exchange_Group (C_Sess);
      S_Group := Get_Key_Exchange_Group (S_Sess);
      C_Sig := Get_Signature_Scheme (C_Sess);
      S_Sig := Get_Signature_Scheme (S_Sess);
      C_PQ := Is_Post_Quantum (C_Sess);
      C_Pure_PQ := Is_Pure_Post_Quantum (C_Sess);

      Drop (C_Sess, Test_Pool.Handshakes);
      Drop (S_Sess, Test_Pool.Handshakes);
   end Run_Handshake;

   Init_OK : Boolean;
begin
   Put_Line ("=== SPARKTLS Post-Quantum Unit Tests ===");

   SPARKTLS.Initialize (Init_OK);
   Check ("SPARKTLS.Initialize.Init (including ML-KEM-1024 & ML-DSA-44/65/87 KATs)", Init_OK);

   --  1. RFC 9881 PKCS#8 parsing (seed, expandedKey, both, corrupted both)
   declare
      Seed : constant MLDSA.Bytes_32 := (others => 16#42#);
      PK44 : MLDSA.ML_DSA_44.Public_Key;
      SK44 : MLDSA.ML_DSA_44.Secret_Key;
      PK65 : MLDSA.ML_DSA_65.Public_Key;
      SK65 : MLDSA.ML_DSA_65.Secret_Key;
      PK87 : MLDSA.ML_DSA_87.Public_Key;
      SK87 : MLDSA.ML_DSA_87.Secret_Key;
   begin
      MLDSA.ML_DSA_44.KeyGen_Internal (Seed, PK44, SK44);
      Test_RFC9881_Variant ("ML-DSA-44", 16#11#, Seed, SK44);
      MLDSA.Sanitize (SK44);

      MLDSA.ML_DSA_65.KeyGen_Internal (Seed, PK65, SK65);
      Test_RFC9881_Variant ("ML-DSA-65", 16#12#, Seed, SK65);
      MLDSA.Sanitize (SK65);

      MLDSA.ML_DSA_87.KeyGen_Internal (Seed, PK87, SK87);
      Test_RFC9881_Variant ("ML-DSA-87", 16#13#, Seed, SK87);
      MLDSA.Sanitize (SK87);
   end;

   --  2. Fail-fast Config.PQ_Policy validation
   declare
      Cfg : Config;
   begin
      Cfg.Get_Time := Fixed_Now'Unrestricted_Access;
      Cfg.Skip_Verify := True;
      Cfg.PQ_Policy := PQ_Required;
      Cfg.Versions := TLS_1_2_Only;
      declare
         S : Session := SPARKTLS.Client.Configure (Cfg, Test_Pool.Handshakes);
      begin
         Check ("Client PQ_Required rejects TLS_1_2_Only", State (S) = Error_State);
         Drop (S, Test_Pool.Handshakes);
      end;

      Cfg.Versions := TLS_1_3_Only;
      Cfg.Offer_Post_Quantum := False;
      declare
         S : Session := SPARKTLS.Client.Configure (Cfg, Test_Pool.Handshakes);
      begin
         Check ("Client PQ_Required rejects Offer_Post_Quantum=False", State (S) = Error_State);
         Drop (S, Test_Pool.Handshakes);
      end;

      Cfg.Offer_Post_Quantum := True;
      declare
         S : Session := SPARKTLS.Client.Configure (Cfg, Test_Pool.Handshakes);
      begin
         Check ("Client PQ_Required accepts TLS_1_3_Only + Offer_Post_Quantum",
                State (S) /= Error_State);
         Drop (S, Test_Pool.Handshakes);
      end;

      Cfg.PQ_Policy := PQ_Pure_Only;
      declare
         S : Session := SPARKTLS.Client.Configure (Cfg, Test_Pool.Handshakes);
      begin
         Check ("Client PQ_Pure_Only accepts TLS_1_3_Only + Offer_Post_Quantum",
                State (S) /= Error_State);
         Drop (S, Test_Pool.Handshakes);
      end;
   end;

   --  3. Full in-memory TLS 1.3 handshakes when <cert_dir> is provided
   if Ada.Command_Line.Argument_Count >= 1 then
      declare
         Dir    : constant String := Ada.Command_Line.Argument (1);
         Store  : aliased Trust_Store;
         Id44   : aliased Identity;
         Id65   : aliased Identity;
         Id87   : aliased Identity;
         IdP256 : aliased Identity;
         IdChn  : aliased Identity;
         Dual   : aliased Identity_Set;
         OK     : Boolean;
         CG, SG : Maybe_ECDHE_Group;
         CS, SS : Maybe_Sig_Scheme;
         CPQ, CPure, Done : Boolean;

         function Base_Client (Pol : Post_Quantum_Policy) return Config is
            C : Config;
         begin
            C.Get_Time := Fixed_Now'Unrestricted_Access;
            C.Trust := Store'Unchecked_Access;
            C.Verify_Mode := Mode_RFC5280;
            C.PQ_Policy := Pol;
            C.Versions := (if Pol = PQ_Preferred then Allow_Both else TLS_1_3_Only);
            C.Server_Name.Data (1 .. 9) := "localhost";
            C.Server_Name.Len := 9;
            return C;
         end Base_Client;

         function Base_Server
           (Id_Acc : Valid_Identity_Access; Pol : Post_Quantum_Policy) return Config
         is
            S : Config;
         begin
            S.Get_Time := Fixed_Now'Unrestricted_Access;
            S.Local := Id_Acc;
            S.Verify_Mode := Mode_RFC5280;
            S.PQ_Policy := Pol;
            S.Versions := (if Pol = PQ_Preferred then Allow_Both else TLS_1_3_Only);
            return S;
         end Base_Server;
      begin
         SPARKTLS.Credentials.Load_Trust_Store (Store, Dir & "/ca.crt", OK);
         Check ("Load PQ CA trust store", OK);
         SPARKTLS.Credentials.Load_Identity (Id44, Dir & "/mldsa44.crt", Dir & "/mldsa44.key", OK);
         Check ("Load ML-DSA-44 identity", OK);
         SPARKTLS.Credentials.Load_Identity (Id65, Dir & "/mldsa65.crt", Dir & "/mldsa65.key", OK);
         Check ("Load ML-DSA-65 identity", OK);
         SPARKTLS.Credentials.Load_Identity (Id87, Dir & "/mldsa87.crt", Dir & "/mldsa87.key", OK);
         Check ("Load ML-DSA-87 identity", OK);
         SPARKTLS.Credentials.Load_Identity (IdP256, Dir & "/p256.crt", Dir & "/p256.key", OK);
         Check ("Load P-256 identity", OK);
         SPARKTLS.Credentials.Load_Identity (IdChn, Dir & "/chain.crt", Dir & "/chain.key", OK);
         Check ("Load multi-cert ML-DSA chain (>16 KB)", OK);

         --  3a. ML-DSA-44 + PQ_Preferred -> X25519MLKEM768 + Sig_MLDSA_44
         Run_Handshake
           (Base_Client (PQ_Preferred), Base_Server (Id44'Unchecked_Access, PQ_Preferred),
            CG, SG, CS, SS, CPQ, CPure, Done);
         Check ("ML-DSA-44 PQ_Preferred handshake",
                Done and then CG = Group_X25519MLKEM768 and then SG = Group_X25519MLKEM768
                and then CS = Sig_MLDSA_44 and then SS = Sig_MLDSA_44
                and then CPQ and then not CPure);

         --  3b. ML-DSA-65 + PQ_Pure_Only -> MLKEM1024 + Sig_MLDSA_65
         Run_Handshake
           (Base_Client (PQ_Pure_Only), Base_Server (Id65'Unchecked_Access, PQ_Pure_Only),
            CG, SG, CS, SS, CPQ, CPure, Done);
         Check ("ML-DSA-65 PQ_Pure_Only handshake",
                Done and then CG = Group_MLKEM1024 and then SG = Group_MLKEM1024
                and then CS = Sig_MLDSA_65 and then SS = Sig_MLDSA_65
                and then CPQ and then CPure);

         --  3c. ML-DSA-87 + PQ_Pure_Only -> MLKEM1024 + Sig_MLDSA_87
         Run_Handshake
           (Base_Client (PQ_Pure_Only), Base_Server (Id87'Unchecked_Access, PQ_Pure_Only),
            CG, SG, CS, SS, CPQ, CPure, Done);
         Check ("ML-DSA-87 PQ_Pure_Only handshake",
                Done and then CG = Group_MLKEM1024 and then SG = Group_MLKEM1024
                and then CS = Sig_MLDSA_87 and then SS = Sig_MLDSA_87
                and then CPQ and then CPure);

         --  3d. HRR upgrade: PQ_Preferred client -> PQ_Pure_Only server -> HRR to MLKEM1024!
         Run_Handshake
           (Base_Client (PQ_Preferred), Base_Server (Id65'Unchecked_Access, PQ_Pure_Only),
            CG, SG, CS, SS, CPQ, CPure, Done);
         Check ("HRR upgrade: PQ_Preferred client -> PQ_Pure_Only server negotiates MLKEM1024",
                Done and then CG = Group_MLKEM1024 and then SG = Group_MLKEM1024
                and then CS = Sig_MLDSA_65 and then CPQ and then CPure);

         --  3e. Dual-cert Config.Identities fallback ([ML-DSA-65, P-256])
         declare
            SC : Config := Base_Server (Id65'Unchecked_Access, PQ_Preferred);
            CC : Config := Base_Client (PQ_Preferred);
         begin
            Dual.Items (1) := Id65'Unchecked_Access;
            Dual.Items (2) := IdP256'Unchecked_Access;
            Dual.Count := 2;
            SC.Identities := Dual'Unchecked_Access;

            --  PQ client picks ML-DSA-65
            Run_Handshake (CC, SC, CG, SG, CS, SS, CPQ, CPure, Done);
            Check ("Dual-cert server serves ML-DSA-65 to PQ client",
                   Done and then CS = Sig_MLDSA_65);

            --  Classical-only client gets P-256 fallback
            CC.Verify_Sig_Algos (0) := Sig_ECDSA_P256_SHA256;
            CC.Verify_Sig_Algo_Count := 1;
            CC.Skip_Verify := True;
            Run_Handshake (CC, SC, CG, SG, CS, SS, CPQ, CPure, Done);
            Check ("Dual-cert server falls back to P-256 for classical-only client",
                   Done and then CS = Sig_ECDSA_P256_SHA256);
         end;

         --  3f. mTLS with >16 KB multi-cert ML-DSA chain fragmentation on BOTH sides!
         declare
            SC : Config := Base_Server (IdChn'Unchecked_Access, PQ_Pure_Only);
            CC : Config := Base_Client (PQ_Pure_Only);
         begin
            SC.Trust := Store'Unchecked_Access;
            SC.Request_Client_Cert := True;
            SC.Require_Client_Cert := True;
            CC.Local := IdChn'Unchecked_Access;
            Run_Handshake (CC, SC, CG, SG, CS, SS, CPQ, CPure, Done);
            Check ("mTLS with >16 KB fragmented ML-DSA cert chains on both sides",
                   Done and then CG = Group_MLKEM1024 and then CPure);
         end;

         --  3g. Negative policy gates
         declare
            SC : Config := Base_Server (IdP256'Unchecked_Access, PQ_Pure_Only);
            S  : Session := SPARKTLS.Server.Configure (SC, Test_Pool.Handshakes);
         begin
            Check ("PQ_Pure_Only server rejects P-256 identity at Configure",
                   State (S) = Error_State);
            Drop (S, Test_Pool.Handshakes);
         end;

         --  PQ_Pure_Only client rejects P-256 server (even with Skip_Verify)
         declare
            SC : Config := Base_Server (IdP256'Unchecked_Access, PQ_Preferred);
            CC : Config := Base_Client (PQ_Pure_Only);
         begin
            CC.Skip_Verify := True;
            Run_Handshake (CC, SC, CG, SG, CS, SS, CPQ, CPure, Done);
            Check ("PQ_Pure_Only client rejects P-256 server (even with Skip_Verify)", not Done);
         end;

         --  PQ_Required client rejects classical-KEX-only server
         declare
            SC : Config := Base_Server (Id65'Unchecked_Access, PQ_Preferred);
            CC : Config := Base_Client (PQ_Required);
         begin
            SC.Offer_Post_Quantum := False;
            Run_Handshake (CC, SC, CG, SG, CS, SS, CPQ, CPure, Done);
            Check ("PQ_Required client rejects Offer_Post_Quantum=False server", not Done);
         end;

         --  3h. Security Audit Regression Tests (C-1, C-2, H-4, H-6, H-9, H-10)

         --  C-1: TLS 1.3 PSK resumption preserves PQ provenance and blocks downgrade
         SPARKTLS.Ticket_Keys.Initialize (Clock => Fixed_Now'Unrestricted_Access);
         declare
            SC_Pure : Config := Base_Server (Id65'Unchecked_Access, PQ_Pure_Only);
            CC_Pure : Config := Base_Client (PQ_Pure_Only);
            SC_Pref : Config := Base_Server (IdP256'Unchecked_Access, PQ_Preferred);
            CC_Pref : Config := Base_Client (PQ_Preferred);
            PQ_Tick : Session_Ticket;
            CL_Tick : Session_Ticket;
            SPQ, SPure, Res, Has12 : Boolean;
         begin
            SC_Pure.Get_Active_TEK := SPARKTLS.Ticket_Keys.Get_Active_TEK'Access;
            SC_Pure.Get_TEK_By_Id  := SPARKTLS.Ticket_Keys.Get_TEK_By_Id'Access;
            SC_Pref.Get_Active_TEK := SPARKTLS.Ticket_Keys.Get_Active_TEK'Access;
            SC_Pref.Get_TEK_By_Id  := SPARKTLS.Ticket_Keys.Get_TEK_By_Id'Access;
            CC_Pref.Skip_Verify    := True;

            --  Full PQ_Pure_Only handshake issues a PQ_Auth_Pure ticket
            Run_Handshake_Full
              (CC_Pure, SC_Pure, CG, SG, CS, SS, CPQ, CPure, SPQ, SPure, Res, PQ_Tick, Has12, Done);
            Check ("C-1: PQ_Pure_Only full handshake issues PQ_Auth_Pure ticket",
                   Done and then PQ_Tick.Valid and then PQ_Tick.PQ_Auth = PQ_Auth_Pure
                   and then PQ_Tick.Peer_Sig_Scheme = Sig_MLDSA_65);

            --  Resume with PQ_Pure_Only ticket: Is_Post_Quantum & Is_Pure_Post_Quantum stay True!
            CC_Pure.Resume_Ticket := PQ_Tick;
            Run_Handshake_Full
              (CC_Pure, SC_Pure, CG, SG, CS, SS, CPQ, CPure, SPQ, SPure, Res, PQ_Tick, Has12, Done);
            Check ("C-1: PQ_Pure_Only PSK resumption preserves Is_Post_Quantum & Is_Pure_Post_Quantum",
                   Done and then Res and then CPQ and then CPure and then SPQ and then SPure
                   and then CS = Sig_MLDSA_65 and then SS = Sig_MLDSA_65);

            --  Full classical handshake issues a PQ_Auth_None ticket
            Run_Handshake_Full
              (CC_Pref, SC_Pref, CG, SG, CS, SS, CPQ, CPure, SPQ, SPure, Res, CL_Tick, Has12, Done);
            Check ("C-1: Classical handshake ticket has PQ_Auth_None and fails PQ_Required/PQ_Pure_Only",
                   Done and then CL_Tick.Valid and then CL_Tick.PQ_Auth = PQ_Auth_None
                   and then not Ticket_Satisfies_PQ_Policy (PQ_Required, CL_Tick)
                   and then not Ticket_Satisfies_PQ_Policy (PQ_Pure_Only, CL_Tick));

            --  Offer classical ticket to PQ_Pure_Only client -> must NOT resume, must do full PQ handshake
            CC_Pure.Resume_Ticket := CL_Tick;
            Run_Handshake_Full
              (CC_Pure, SC_Pure, CG, SG, CS, SS, CPQ, CPure, SPQ, SPure, Res, PQ_Tick, Has12, Done);
            Check ("C-1: Classical ticket is declined under PQ_Pure_Only (forces full PQ handshake)",
                   Done and then not Res and then CPure and then SPure);

            --  Force-tamper client-side metadata on classical ticket to trick client into offering it
            --  to PQ_Pure_Only server: server AEAD-sealed Ticket_Plain must still decline resumption!
            declare
               Forged_Meta : Session_Ticket := CL_Tick;
            begin
               Forged_Meta.PQ_Auth := PQ_Auth_Pure;
               Forged_Meta.Peer_Sig_Scheme := Sig_MLDSA_65;
               CC_Pure.Resume_Ticket := Forged_Meta;
               Run_Handshake_Full
                 (CC_Pure, SC_Pure, CG, SG, CS, SS, CPQ, CPure, SPQ, SPure, Res, PQ_Tick, Has12, Done);
               Check ("C-1: Server rejects classical AEAD ticket under PQ_Pure_Only even if client offers it",
                      Done and then not Res and then CPure and then SPure);
            end;
         end;

         --  C-2: TLS 1.2 server with Have_TEK = False must NOT emit NST under all-zero TEK
         declare
            SC12 : Config := Base_Server (IdP256'Unchecked_Access, PQ_Preferred);
            CC12 : Config := Base_Client (PQ_Preferred);
            Dummy_Tick : Session_Ticket;
            SPQ, SPure, Res, Has12 : Boolean;
         begin
            SC12.Versions := TLS_1_2_Only;
            SC12.Get_Active_TEK := No_Active_TEK'Unrestricted_Access;
            SC12.Get_TEK_By_Id  := SPARKTLS.Ticket_Keys.Get_TEK_By_Id'Access;
            CC12.Versions := TLS_1_2_Only;
            CC12.Skip_Verify := True;
            Run_Handshake_Full
              (CC12, SC12, CG, SG, CS, SS, CPQ, CPure, SPQ, SPure, Res, Dummy_Tick, Has12, Done);
            Check ("C-2: TLS 1.2 server with Have_TEK=False completes without issuing zero-TEK ticket",
                   Done and then not Has12);
         end;

         --  H-6: Client mTLS classical identity rejected under PQ_Required & PQ_Pure_Only
         declare
            CC_Bad : Config := Base_Client (PQ_Required);
         begin
            CC_Bad.Local := IdP256'Unchecked_Access;
            declare
               S_Bad : Session := SPARKTLS.Client.Configure (CC_Bad, Test_Pool.Handshakes);
            begin
               Check ("H-6: PQ_Required client rejects classical mTLS identity at Configure",
                      State (S_Bad) = Error_State);
               Drop (S_Bad, Test_Pool.Handshakes);
            end;
         end;

         --  H-10: Strict PQ_Policy rejects mixed classical + PQ Verify_Sig_Algos
         declare
            CC_Mix : Config := Base_Client (PQ_Required);
            SC_Mix : Config := Base_Server (Id65'Unchecked_Access, PQ_Required);
         begin
            CC_Mix.Verify_Sig_Algos (0) := Sig_MLDSA_65;
            CC_Mix.Verify_Sig_Algos (1) := Sig_ECDSA_P256_SHA256;
            CC_Mix.Verify_Sig_Algo_Count := 2;
            SC_Mix.Verify_Sig_Algos := CC_Mix.Verify_Sig_Algos;
            SC_Mix.Verify_Sig_Algo_Count := 2;
            declare
               S_C : Session := SPARKTLS.Client.Configure (CC_Mix, Test_Pool.Handshakes);
               S_S : Session := SPARKTLS.Server.Configure (SC_Mix, Test_Pool.Handshakes);
            begin
               Check ("H-10: PQ_Required client rejects mixed Verify_Sig_Algos",
                      State (S_C) = Error_State);
               Check ("H-10: PQ_Required server rejects mixed Verify_Sig_Algos",
                      State (S_S) = Error_State);
               Drop (S_C, Test_Pool.Handshakes);
               Drop (S_S, Test_Pool.Handshakes);
            end;
         end;

         --  H-9: Sanitize_Identity wipes MLDSA_SK and clears Has_Identity / Has_Private_Key
         declare
            Id_Copy  : Identity := Id65;
            All_Zero : Boolean := True;
         begin
            SPARKTLS.Cert_Verify.Sanitize_Identity (Id_Copy);
            for B of Id_Copy.MLDSA_SK loop
               if B /= 0 then
                  All_Zero := False;
               end if;
            end loop;
            Check ("H-9: Sanitize_Identity scrubs MLDSA_SK and clears flags",
                   not Id_Copy.Has_Identity and then not Id_Copy.Has_Private_Key and then All_Zero);
         end;

         --  H-4: Extract_MLDSA_Key rejects trailing garbage after PKCS#8 OneAsymmetricKey
         declare
            Bad_DER : X509.Byte_Seq (0 .. 63) :=
              (16#30#, 16#34#, 16#02#, 16#01#, 16#00#,
               16#30#, 16#0B#, 16#06#, 16#09#, 16#60#, 16#86#, 16#48#, 16#01#,
               16#65#, 16#03#, 16#04#, 16#03#, 16#11#,
               16#04#, 16#22#, 16#80#, 16#20#,
               others => 16#42#);
            Out_Buf : Byte_Seq (0 .. 4895) := (others => 0);
            Out_Len : N32 := 0;
            Ext_OK  : Boolean := False;
         begin
            --  54 bytes = valid seed PKCS#8; pass DER_Len = 56 (2 trailing bytes!)
            SPARKTLS.Credentials.Parsing.Extract_Key (Bad_DER, 54, Out_Buf, Out_Len, Ext_OK);
            Check ("H-4: Extract_Key accepts exact-length ML-DSA-44 seed PKCS#8",
                   Ext_OK and then Out_Len = 2560);
            SPARKTLS.Credentials.Parsing.Extract_Key (Bad_DER, 56, Out_Buf, Out_Len, Ext_OK);
            Check ("H-4: Extract_Key rejects ML-DSA-44 PKCS#8 with trailing garbage bytes",
                   not Ext_OK);
         end;
      end;
   end if;

   Put_Line ("=== Post-Quantum Unit Tests:" & Natural'Image (Pass) & " passed,"
             & Natural'Image (Fail) & " failed ===");
   if Fail /= 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Test_Post_Quantum;
