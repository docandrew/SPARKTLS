--  Unit test for SPARKTLS_Reassembly -- the handshake reassembly ADT.
--
--  This is the oracle for porting the old Len/Need accounting onto the new
--  Buffer. It exercises every framing shape the TLS record layer can hand us,
--  including the ones that historically broke: packed flights, headers split
--  across records, and zero-body messages.
--
--  Runs with no network and no ports, so it also executes under --checked
--  (-gnata), which BoGo and the integration suite cannot.

with Ada.Text_IO;   use Ada.Text_IO;
with Ada.Command_Line;
with Interfaces;    use Interfaces;
with SPARKNaCl;     use SPARKNaCl;
with SPARKTLS;      use SPARKTLS;
with SPARKTLS.Client;
with SPARKTLS_Reassembly;
with Test_Pool;
with Det_Random_Lib;
with X509;

procedure Test_Reassembly is

   package R renames SPARKTLS_Reassembly;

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

   --  Build a handshake message: 1-byte type, 3-byte big-endian body length,
   --  then Body_Len bytes of Filler.
   function Msg (Kind : Byte; Body_Len : N32; Filler : Byte) return Byte_Seq is
      M : Byte_Seq (0 .. Body_Len + 3) := (others => Filler);
   begin
      M (0) := Kind;
      M (1) := Byte (Body_Len / 65536);
      M (2) := Byte ((Body_Len / 256) mod 256);
      M (3) := Byte (Body_Len mod 256);
      return M;
   end Msg;

   B : R.Buffer;

   function Fixed_Now return X509.Date_Time is
     ((Year => 2026, Month => 12, Day => 4, Hour => 12, Minute => 0, Second => 0));

   --  Build a minimal valid TLS 1.2 ServerHello handshake message (body + 4B
   --  HS header) selecting TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xC02F)
   --  with the Extended Master Secret extension (0x0017).
   function Make_TLS12_ServerHello return Byte_Seq is
      --  4B HS hdr + 2B ver + 32B rand + 1B sid_len(0) + 2B suite + 1B comp
      --  + 2B ext_len(4) + 4B EMS ext = 48 bytes (body = 44 bytes).
      SH : Byte_Seq (0 .. 47) := (others => 0);
   begin
      SH (0)  := 16#02#;  --  ServerHello
      SH (3)  := 44;      --  body length
      SH (4)  := 16#03#;  --  TLS 1.2
      SH (5)  := 16#03#;
      for I in N32 range 6 .. 37 loop
         SH (I) := Byte (I);
      end loop;
      SH (38) := 0;       --  session_id length = 0
      SH (39) := 16#C0#;  --  TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
      SH (40) := 16#2F#;
      SH (41) := 0;       --  compression = null
      SH (42) := 0;       --  extensions length = 4
      SH (43) := 4;
      SH (44) := 16#00#;  --  extended_master_secret (0x0017)
      SH (45) := 16#17#;
      SH (46) := 0;
      SH (47) := 0;
      return SH;
   end Make_TLS12_ServerHello;

   function Wrap_TLS12_Record (Content : Byte; Payload : Byte_Seq) return Byte_Seq is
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
   end Wrap_TLS12_Record;

   procedure Feed_All (S : in out Client_Session; Data : Byte_Seq) is
      Pos : N32 := Data'First;
      Fed : N32;
   begin
      while Pos <= Data'Last loop
         Feed_Ciphertext (S, Data (Pos .. Data'Last), Fed);
         exit when Fed = 0;
         Pos := Pos + Fed;
      end loop;
   end Feed_All;

   procedure Drive_Client (S : in out Client_Session) is
      Act  : Action;
      Sink : Byte_Seq (0 .. 4095);
      N    : N32;
   begin
      for Step in 1 .. 16 loop
         SPARKTLS.Client.Advance (S, Test_Pool.Handshakes, Act);
         while Output_Pending (S) > 0 loop
            Drain_Ciphertext (S, Sink, N);
            exit when N = 0;
         end loop;
         exit when State (S) = Error_State or else Act in Need_Input | Error_Alert | Handshake_Done;
      end loop;
   end Drive_Client;

begin
   Put_Line ("=== test_reassembly ===");

   ---------------------------------------------------------------------
   --  Empty buffer
   ---------------------------------------------------------------------
   R.Reset (B);
   Check ("empty: no message", not R.Has_Message (B));
   Check ("empty: used = 0", R.Used (B) = 0);
   Check ("empty: full free space", R.Free_Space (B) = R.Max_HS_Msg);
   Check ("empty: header not ready", not R.Header_Ready (B));
   Check ("empty: not too large", not R.Message_Too_Large (B));

   ---------------------------------------------------------------------
   --  One whole message in one append
   ---------------------------------------------------------------------
   R.Reset (B);
   R.Append (B, Msg (16#08#, 10, 16#AA#));
   Check ("whole: has message", R.Has_Message (B));
   Check ("whole: length = 14", R.Message_Length (B) = 14);
   Check ("whole: used = 14", R.Used (B) = 14);
   Check ("whole: type byte survives", R.Message (B) (0) = 16#08#);
   Check ("whole: body byte survives", R.Message (B) (4) = 16#AA#);
   R.Consume (B);
   Check ("whole: empty after consume", R.Used (B) = 0);
   Check ("whole: no message after consume", not R.Has_Message (B));

   ---------------------------------------------------------------------
   --  Header split across records -- BoGo MaxHandshakeRecordLength=1
   ---------------------------------------------------------------------
   R.Reset (B);
   declare
      M : constant Byte_Seq := Msg (16#0B#, 6, 16#BB#);
   begin
      R.Append (B, M (0 .. 0));
      Check ("split hdr: 1 byte, header not ready", not R.Header_Ready (B));
      Check ("split hdr: 1 byte, no message", not R.Has_Message (B));
      R.Append (B, M (1 .. 2));
      Check ("split hdr: 3 bytes, header not ready", not R.Header_Ready (B));
      R.Append (B, M (3 .. 3));
      Check ("split hdr: 4 bytes, header ready", R.Header_Ready (B));
      Check ("split hdr: 4 bytes, still incomplete", not R.Has_Message (B));
      Check ("split hdr: declared size = 10", R.Declared_Size (B) = 10);
      R.Append (B, M (4 .. M'Last));
      Check ("split hdr: complete", R.Has_Message (B));
      Check ("split hdr: length = 10", R.Message_Length (B) = 10);
   end;

   ---------------------------------------------------------------------
   --  Body split across many records
   ---------------------------------------------------------------------
   R.Reset (B);
   declare
      M : constant Byte_Seq := Msg (16#0D#, 100, 16#CC#);
      P : N32 := 0;
   begin
      while P <= M'Last loop
         declare
            Last : constant N32 := N32'Min (P + 6, M'Last);
         begin
            R.Append (B, M (P .. Last));
            P := Last + 1;
         end;
         if P <= M'Last then
            Check ("split body: incomplete while filling",
                   not R.Has_Message (B));
         end if;
      end loop;
      Check ("split body: complete at end", R.Has_Message (B));
      Check ("split body: length = 104", R.Message_Length (B) = 104);
   end;

   ---------------------------------------------------------------------
   --  PACKED: three messages in one append -- the case that broke twice
   ---------------------------------------------------------------------
   R.Reset (B);
   declare
      M1 : constant Byte_Seq := Msg (16#02#, 5,  16#11#);   --  9 bytes
      M2 : constant Byte_Seq := Msg (16#0B#, 20, 16#22#);   --  24 bytes
      M3 : constant Byte_Seq := Msg (16#0E#, 0,  16#33#);   --  4 bytes, no body
      Packed : Byte_Seq (0 .. M1'Length + M2'Length + M3'Length - 1);
      I : N32 := 0;
   begin
      for K in M1'Range loop Packed (I) := M1 (K); I := I + 1; end loop;
      for K in M2'Range loop Packed (I) := M2 (K); I := I + 1; end loop;
      for K in M3'Range loop Packed (I) := M3 (K); I := I + 1; end loop;

      R.Append (B, Packed);
      Check ("packed: used = 37", R.Used (B) = 37);

      Check ("packed: msg1 present", R.Has_Message (B));
      Check ("packed: msg1 length 9", R.Message_Length (B) = 9);
      Check ("packed: msg1 type", R.Message (B) (0) = 16#02#);
      R.Consume (B);

      --  STILL true after Consume: this is the whole packed case, and it
      --  needs no separate "available" concept.
      Check ("packed: msg2 present after consume", R.Has_Message (B));
      Check ("packed: msg2 length 24", R.Message_Length (B) = 24);
      Check ("packed: msg2 type", R.Message (B) (0) = 16#0B#);
      Check ("packed: msg2 body", R.Message (B) (4) = 16#22#);
      R.Consume (B);

      --  Zero-body message: Declared_Size = 4 exactly.
      Check ("packed: msg3 present", R.Has_Message (B));
      Check ("packed: msg3 length 4 (zero body)", R.Message_Length (B) = 4);
      Check ("packed: msg3 type", R.Message (B) (0) = 16#0E#);
      R.Consume (B);

      Check ("packed: drained", R.Used (B) = 0);
      Check ("packed: no message when drained", not R.Has_Message (B));
   end;

   ---------------------------------------------------------------------
   --  PACKED + PARTIAL: whole message followed by a fragment
   ---------------------------------------------------------------------
   R.Reset (B);
   declare
      M1 : constant Byte_Seq := Msg (16#08#, 2, 16#44#);    --  6 bytes
      M2 : constant Byte_Seq := Msg (16#0F#, 50, 16#55#);   --  54 bytes
      Part : Byte_Seq (0 .. M1'Length + 9);
      I : N32 := 0;
   begin
      for K in M1'Range loop Part (I) := M1 (K); I := I + 1; end loop;
      for K in 0 .. 9 loop Part (I) := M2 (N32 (K)); I := I + 1; end loop;

      R.Append (B, Part);
      Check ("packed+partial: first complete", R.Has_Message (B));
      Check ("packed+partial: first length 6", R.Message_Length (B) = 6);
      R.Consume (B);
      Check ("packed+partial: remainder buffered", R.Used (B) = 10);
      Check ("packed+partial: header of second readable",
             R.Header_Ready (B));
      Check ("packed+partial: second incomplete", not R.Has_Message (B));
      Check ("packed+partial: second declared 54",
             R.Declared_Size (B) = 54);
      R.Append (B, M2 (10 .. M2'Last));
      Check ("packed+partial: second now complete", R.Has_Message (B));
      Check ("packed+partial: second length 54", R.Message_Length (B) = 54);
   end;

   ---------------------------------------------------------------------
   --  Oversized declaration -- peer-controlled, must be reported not trusted
   ---------------------------------------------------------------------
   R.Reset (B);
   declare
      Hdr : Byte_Seq (0 .. 3);
   begin
      Hdr (0) := 16#0B#;
      Hdr (1) := 16#FF#;      --  ~16.7 MB, far beyond Max_HS_Msg
      Hdr (2) := 16#FF#;
      Hdr (3) := 16#FF#;
      R.Append (B, Hdr);
      Check ("oversize: header ready", R.Header_Ready (B));
      Check ("oversize: flagged too large", R.Message_Too_Large (B));
      Check ("oversize: not reported complete", not R.Has_Message (B));
      --  The type byte is readable even for a message we will never buffer,
      --  which is what lets a caller reject on type before reserving space.
      Check ("oversize: type still readable", R.Declared_Type (B) = 16#0B#);
   end;

   ---------------------------------------------------------------------
   --  Declared_Type -- readable from the header alone, before the body
   ---------------------------------------------------------------------
   R.Reset (B);
   declare
      Hdr : Byte_Seq (0 .. 3);
   begin
      Hdr (0) := 16#14#;      --  Finished
      Hdr (1) := 0;
      Hdr (2) := 0;
      Hdr (3) := 12;
      R.Append (B, Hdr);
      Check ("type: readable with zero body bytes", R.Declared_Type (B) = 16#14#);
      Check ("type: message not yet complete", not R.Has_Message (B));
      Check ("type: 12 body bytes still wanted", R.Wanted (B) = 12);
      R.Append (B, Byte_Seq'(0 .. 11 => 16#AA#));
      Check ("type: unchanged once body lands", R.Declared_Type (B) = 16#14#);
      Check ("type: now complete", R.Has_Message (B));
   end;

   ---------------------------------------------------------------------
   --  Free_Space accounting -- what callers check peer lengths against
   ---------------------------------------------------------------------
   R.Reset (B);
   Check ("space: full when empty", R.Free_Space (B) = R.Max_HS_Msg);
   R.Append (B, Msg (16#08#, 96, 16#66#));
   Check ("space: reduced by 100", R.Free_Space (B) = R.Max_HS_Msg - 100);
   Check ("space: used + free = capacity",
          R.Used (B) + R.Free_Space (B) = R.Max_HS_Msg);

   ---------------------------------------------------------------------
   --  Large >16 KB multi-record reassembly (PQ certificate chains) and
   --  exact Max_HS_Msg boundary check
   ---------------------------------------------------------------------
   R.Reset (B);
   declare
      Big_Body : constant N32 := 20_000;
      Big_Msg  : Byte_Seq (0 .. Big_Body + 3);
   begin
      Big_Msg (0) := 16#0B#;  --  Certificate
      Big_Msg (1) := Byte (Big_Body / 65536);
      Big_Msg (2) := Byte ((Big_Body / 256) mod 256);
      Big_Msg (3) := Byte (Big_Body mod 256);
      for I in N32 range 0 .. Big_Body - 1 loop
         Big_Msg (4 + I) := Byte ((I * 13 + 7) mod 251);
      end loop;
      --  Record 1: 16,384 bytes (max TLS plaintext record)
      R.Append (B, Big_Msg (0 .. 16_383));
      Check ("large >16KB: header ready after record 1", R.Header_Ready (B));
      Check ("large >16KB: not too large", not R.Message_Too_Large (B));
      Check ("large >16KB: incomplete after record 1", not R.Has_Message (B));
      Check ("large >16KB: wanted = 3620", R.Wanted (B) = Big_Body + 4 - 16_384);
      --  Record 2: remaining 3,620 bytes
      R.Append (B, Big_Msg (16_384 .. Big_Msg'Last));
      Check ("large >16KB: complete after record 2", R.Has_Message (B));
      Check ("large >16KB: length = 20004", R.Message_Length (B) = Big_Body + 4);
      declare
         Got : constant R.Message_Bytes := R.Message (B);
         Match : Boolean := Got'Length = Big_Msg'Length;
      begin
         if Match then
            for I in Big_Msg'Range loop
               if Got (Got'First + I) /= Big_Msg (I) then
                  Match := False;
                  exit;
               end if;
            end loop;
         end if;
         Check ("large >16KB: payload preserved byte-for-byte across 16KB split", Match);
      end;
      R.Consume (B);
      Check ("large >16KB: drained after consume", R.Used (B) = 0);
   end;

   --  Exact Max_HS_Msg boundary: Declared_Size = Max_HS_Msg allowed, +1 too large
   R.Reset (B);
   declare
      Max_Body : constant N32 := R.Max_HS_Msg - 4;
      Hdr_OK   : Byte_Seq (0 .. 3) :=
        (16#0B#,
         Byte (Max_Body / 65536),
         Byte ((Max_Body / 256) mod 256),
         Byte (Max_Body mod 256));
      Over_Body : constant N32 := R.Max_HS_Msg - 3;
      Hdr_Over  : Byte_Seq (0 .. 3) :=
        (16#0B#,
         Byte (Over_Body / 65536),
         Byte ((Over_Body / 256) mod 256),
         Byte (Over_Body mod 256));
   begin
      R.Append (B, Hdr_OK);
      Check ("boundary: Declared_Size = Max_HS_Msg accepted", not R.Message_Too_Large (B));
      R.Reset (B);
      R.Append (B, Hdr_Over);
      Check ("boundary: Declared_Size = Max_HS_Msg + 1 rejected", R.Message_Too_Large (B));
   end;

   ---------------------------------------------------------------------
   --  TLS 1.2 state-machine fragmentation + ChangeCipherSpec hazards
   --  (RFC 5246 7.1 / BoGo FragmentAcrossChangeCipherSpec-Client-Resume*)
   ---------------------------------------------------------------------
   Det_Random_Lib.Reset;

   --  A. Resuming client: ServerHello, then partial 5B Finished fragment, then CCS
   declare
      Cfg : Config;
      Cli : Client_Session;
      SH  : constant Byte_Seq := Make_TLS12_ServerHello;
      Partial_Fin : constant Byte_Seq (0 .. 4) := (16#14#, 0, 0, 12, 16#AA#);
      CCS_Payload : constant Byte_Seq (0 .. 0) := (0 => 16#01#);
   begin
      Cfg.Versions    := TLS_1_2_Only;
      Cfg.Skip_Verify := True;
      Cfg.Get_Time    := Fixed_Now'Unrestricted_Access;
      Cfg.TLS12_Offer_Session_Ticket := True;
      Cfg.TLS12_Resume_Ticket.Valid := True;
      Cfg.TLS12_Resume_Ticket.Suite := 16#C02F#;
      Cfg.TLS12_Resume_Ticket.EMS   := EMS_Negotiated;
      Cfg.TLS12_Resume_Ticket.Ticket_Len := 16;
      Cfg.TLS12_Resume_Ticket.Ticket (0 .. 15) := (others => 16#55#);
      Cfg.TLS12_Resume_Ticket.Master_Secret := (others => 16#77#);

      Cli := SPARKTLS.Client.Configure (Cfg, Test_Pool.Handshakes);
      Drive_Client (Cli);
      Feed_All (Cli, Wrap_TLS12_Record (16#16#, SH));
      Drive_Client (Cli);
      Check ("tls12 resume frag+CCS (unpacked): alive after ServerHello",
             State (Cli) /= Error_State);
      Feed_All (Cli, Wrap_TLS12_Record (16#16#, Partial_Fin));
      Drive_Client (Cli);
      Check ("tls12 resume frag+CCS (unpacked): buffers partial Finished",
             State (Cli) /= Error_State);
      Feed_All (Cli, Wrap_TLS12_Record (16#14#, CCS_Payload));
      Drive_Client (Cli);
      Check ("tls12 resume frag+CCS (unpacked): rejects CCS mid-fragment with Unexpected_Message",
             State (Cli) = Error_State and then Last_Error (Cli) = Unexpected_Message);
      Drop (Cli, Test_Pool.Handshakes);
   end;

   --  B. Resuming client (packed): ServerHello || partial 5B Finished in ONE record, then CCS
   declare
      Cfg : Config;
      Cli : Client_Session;
      SH  : constant Byte_Seq := Make_TLS12_ServerHello;
      Partial_Fin : constant Byte_Seq (0 .. 4) := (16#14#, 0, 0, 12, 16#BB#);
      Packed      : Byte_Seq (0 .. SH'Length + Partial_Fin'Length - 1);
      CCS_Payload : constant Byte_Seq (0 .. 0) := (0 => 16#01#);
   begin
      Packed (0 .. SH'Length - 1) := SH;
      Packed (SH'Length .. Packed'Last) := Partial_Fin;

      Cfg.Versions    := TLS_1_2_Only;
      Cfg.Skip_Verify := True;
      Cfg.Get_Time    := Fixed_Now'Unrestricted_Access;
      Cfg.TLS12_Offer_Session_Ticket := True;
      Cfg.TLS12_Resume_Ticket.Valid := True;
      Cfg.TLS12_Resume_Ticket.Suite := 16#C02F#;
      Cfg.TLS12_Resume_Ticket.EMS   := EMS_Negotiated;
      Cfg.TLS12_Resume_Ticket.Ticket_Len := 16;
      Cfg.TLS12_Resume_Ticket.Ticket (0 .. 15) := (others => 16#55#);
      Cfg.TLS12_Resume_Ticket.Master_Secret := (others => 16#77#);

      Cli := SPARKTLS.Client.Configure (Cfg, Test_Pool.Handshakes);
      Drive_Client (Cli);
      Feed_All (Cli, Wrap_TLS12_Record (16#16#, Packed));
      Feed_All (Cli, Wrap_TLS12_Record (16#14#, CCS_Payload));
      Drive_Client (Cli);
      Check ("tls12 resume frag+CCS (packed): rejects CCS mid-fragment with Unexpected_Message",
             State (Cli) = Error_State and then Last_Error (Cli) = Unexpected_Message);
      Drop (Cli, Test_Pool.Handshakes);
   end;

   --  C. Non-resuming client: >16 KB Certificate header fragment buffered, then stray CCS rejected
   declare
      Cfg : Config;
      Cli : Client_Session;
      SH  : constant Byte_Seq := Make_TLS12_ServerHello;
      --  First 16 bytes of a 20,000-byte Certificate message (multi-record)
      Partial_Big_Cert : Byte_Seq (0 .. 15) := (others => 16#30#);
      CCS_Payload      : constant Byte_Seq (0 .. 0) := (0 => 16#01#);
   begin
      Partial_Big_Cert (0) := 16#0B#;  --  Certificate
      Partial_Big_Cert (1) := 16#00#;
      Partial_Big_Cert (2) := 16#4E#;  --  20000 = 0x004E20
      Partial_Big_Cert (3) := 16#20#;

      Cfg.Versions    := TLS_1_2_Only;
      Cfg.Skip_Verify := True;
      Cfg.Get_Time    := Fixed_Now'Unrestricted_Access;

      Cli := SPARKTLS.Client.Configure (Cfg, Test_Pool.Handshakes);
      Drive_Client (Cli);
      Feed_All (Cli, Wrap_TLS12_Record (16#16#, SH));
      Drive_Client (Cli);
      Feed_All (Cli, Wrap_TLS12_Record (16#16#, Partial_Big_Cert));
      Drive_Client (Cli);
      Check ("tls12 >16KB cert fragment buffered without premature reject",
             State (Cli) /= Error_State);
      Feed_All (Cli, Wrap_TLS12_Record (16#14#, CCS_Payload));
      Drive_Client (Cli);
      Check ("tls12 non-resuming stray CCS mid-fragment rejected with Unexpected_Message",
             State (Cli) = Error_State and then Last_Error (Cli) = Unexpected_Message);
      Drop (Cli, Test_Pool.Handshakes);
   end;

   --  D. Non-resuming client: mid-fragment Application_Data rejected with Unexpected_Message
   declare
      Cfg : Config;
      Cli : Client_Session;
      SH  : constant Byte_Seq := Make_TLS12_ServerHello;
      Partial_Cert : Byte_Seq (0 .. 15) := (others => 16#30#);
      App_Data     : constant Byte_Seq (0 .. 3) := (1, 2, 3, 4);
   begin
      Partial_Cert (0) := 16#0B#;
      Partial_Cert (1) := 16#00#;
      Partial_Cert (2) := 16#01#;
      Partial_Cert (3) := 16#00#;

      Cfg.Versions    := TLS_1_2_Only;
      Cfg.Skip_Verify := True;
      Cfg.Get_Time    := Fixed_Now'Unrestricted_Access;

      Cli := SPARKTLS.Client.Configure (Cfg, Test_Pool.Handshakes);
      Drive_Client (Cli);
      Feed_All (Cli, Wrap_TLS12_Record (16#16#, SH));
      Drive_Client (Cli);
      Feed_All (Cli, Wrap_TLS12_Record (16#16#, Partial_Cert));
      Drive_Client (Cli);
      Feed_All (Cli, Wrap_TLS12_Record (16#17#, App_Data));
      Drive_Client (Cli);
      Check ("tls12 stray Application_Data mid-fragment rejected with Unexpected_Message",
             State (Cli) = Error_State and then Last_Error (Cli) = Unexpected_Message);
      Drop (Cli, Test_Pool.Handshakes);
   end;

   Put_Line ("  test_reassembly:" & Total'Image & " total," &
             Pass'Image & " passed," & Fail'Image & " failed");
   if Fail > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Test_Reassembly;
