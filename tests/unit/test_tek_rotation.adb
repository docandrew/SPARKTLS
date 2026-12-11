--  Unit test for TLS 1.2 ticket-encryption-key rotation.
--
--  Rotation used to live in the library (SPARKTLS.Server.Rotate_TLS12_Ticket_Key,
--  operating on a caller-supplied key array reached through Config). It does
--  not any more: SPARKTLS holds no ticket keys, so key lifetime belongs to
--  whoever implements the Get_Active_TEK / Get_TEK_By_Id callbacks. This test
--  therefore targets the reference implementation, SPARKTLS.Ticket_Keys.
--
--  It also tests the properties through the PUBLIC surface rather than by
--  inspecting slots, because the ring is now private state inside a protected
--  object. That is a better test: it pins observable behaviour rather than
--  layout.
--
--  Verifies:
--    1. With no key installed, Get_Active_TEK reports Found => False
--       (server simply issues no ticket).
--    2. After Rotate_TEK, the active key is the one just installed.
--    3. Grace window: a key remains retrievable by its Key_ID after a
--       later rotation, so tickets already issued still resume.
--    4. After TLS12_Max_Keys rotations the oldest key is gone.
--    5. Round-trip: a ticket sealed under key A still opens after
--       rotation to key B, and fails once A has aged out of the ring.

with Ada.Text_IO;        use Ada.Text_IO;
with Ada.Command_Line;
with Interfaces;         use Interfaces;
with SPARKNaCl;          use SPARKNaCl;
with SPARKTLS;           use SPARKTLS;
with SPARKTLS.RBG;
with SPARKTLS.RBG.Testing;
with SPARKTLS.Ticket_Keys;
with SPARKTLS.Tickets;
with X509;

procedure Test_TEK_Rotation is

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

   function Key_ID_Of (N : Byte) return Byte_Seq is
     (Byte_Seq'(0 => N, 1 => N, 2 => N, 3 => N));

   function TEK_Of (N : Byte) return Byte_Seq is
      R : Byte_Seq (0 .. 31) := (others => N);
   begin
      return R;
   end TEK_Of;

   Got_ID  : Byte_Seq (0 .. 3)  := (others => 0);
   Got_TEK : Byte_Seq (0 .. 31) := (others => 0);
   Found   : Boolean;

begin
   Put_Line ("=== TLS 1.2 TEK rotation (SPARKTLS.Ticket_Keys) ===");

   SPARKTLS.Ticket_Keys.Reset;

   --  1. No key installed yet.
   SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
   Check ("no active key before first rotation", not Found);

   --  2. First key becomes active.
   SPARKTLS.Ticket_Keys.Rotate_TEK (Key_ID_Of (16#A1#), TEK_Of (16#A1#), 1000);
   SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
   Check ("first rotation installs an active key", Found);
   Check ("active key is the one installed",
          Found and then Got_ID = Key_ID_Of (16#A1#)
                 and then Got_TEK = TEK_Of (16#A1#));

   --  3. Grace window: the old key survives a rotation.
   SPARKTLS.Ticket_Keys.Rotate_TEK (Key_ID_Of (16#B2#), TEK_Of (16#B2#), 2000);
   SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
   Check ("second rotation makes the new key active",
          Found and then Got_ID = Key_ID_Of (16#B2#));

   SPARKTLS.Ticket_Keys.Get_TEK_By_Id (Key_ID_Of (16#A1#), Got_TEK, Found);
   Check ("previous key still retrievable (grace window)",
          Found and then Got_TEK = TEK_Of (16#A1#));

   --  4. Age the first key out of the ring.
   for I in 1 .. TLS12_Max_Keys loop
      SPARKTLS.Ticket_Keys.Rotate_TEK
        (Key_ID_Of (Byte (16#C0# + I)), TEK_Of (Byte (16#C0# + I)),
         Unsigned_64 (3000 + I));
   end loop;
   SPARKTLS.Ticket_Keys.Get_TEK_By_Id (Key_ID_Of (16#A1#), Got_TEK, Found);
   Check ("oldest key dropped after TLS12_Max_Keys rotations", not Found);

   --  5. Ticket round-trip across a rotation.
   SPARKTLS.Ticket_Keys.Reset;
   SPARKTLS.Ticket_Keys.Rotate_TEK (Key_ID_Of (16#D4#), TEK_Of (16#D4#), 5000);
   declare
      Plain      : SPARKTLS.Tickets.Ticket_Plain;
      Ticket_Buf : Byte_Seq (0 .. 255);
      Ticket_Len : N32;
      Nonce      : constant Byte_Seq (0 .. 11) := (others => 7);
      Out_Plain  : SPARKTLS.Tickets.Ticket_Plain;
      OK         : Boolean;
      Wanted     : Byte_Seq (0 .. 3);
      TEK_Buf    : Byte_Seq (0 .. 31) := (others => 0);
      Have       : Boolean;
   begin
      Plain.Secret := (others => 16#5A#);
      Plain.Suite         := Wire_Suite_ECDHE_RSA_AES128_GCM_SHA256;
      Plain.Created_At    := 5000;
      Plain.SID_Len       := 0;
      Plain.SID           := (others => 0);

      SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
      SPARKTLS.Tickets.Encrypt_Ticket
        (Plain      => Plain,
         Key_ID     => SPARKTLS.Tickets.Bytes_4 (Got_ID),
         TEK        => SPARKTLS.Tickets.Bytes_32 (Got_TEK),
         Nonce      => SPARKNaCl.Bytes_12 (Nonce),
         Ticket     => Ticket_Buf,
         Ticket_Len => Ticket_Len);
      Check ("ticket sealed under active key", Ticket_Len > 0);

      --  Rotate, then open the ticket via its own Key_ID.
      SPARKTLS.Ticket_Keys.Rotate_TEK
        (Key_ID_Of (16#E5#), TEK_Of (16#E5#), 6000);

      Wanted := SPARKTLS.Tickets.Ticket_Key_ID
                  (Ticket_Buf (0 .. Ticket_Len - 1));
      SPARKTLS.Ticket_Keys.Get_TEK_By_Id (Wanted, TEK_Buf, Have);
      Check ("sealing key still available after rotation", Have);

      if Have then
         SPARKTLS.Tickets.Decrypt_Ticket
           (Ticket  => Ticket_Buf (0 .. Ticket_Len - 1),
            TEK     => TEK_Buf,
            Now     => 6100,
            Max_Age => 3600,
            Expect_Kind => SPARKTLS.Tickets.Kind_TLS12,
            Plain       => Out_Plain,
            Status  => OK);
         Check ("ticket opens after rotation (grace window)", OK);
         Check ("recovered master secret matches",
                OK and then Out_Plain.Secret = Plain.Secret);
      end if;
   end;

   --  6. Round 3 hardening checks:
   --     (a) All-zero TEK is rejected by Rotate_TEK.
   SPARKTLS.Ticket_Keys.Reset;
   declare
      Zero_TEK : constant Byte_Seq (0 .. 31) := (others => 0);
   begin
      SPARKTLS.Ticket_Keys.Rotate_TEK (Key_ID_Of (16#11#), Zero_TEK, 1000);
      SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
      Check ("Rotate_TEK rejects all-zero TEK", not Found);
   end;

   --     (b) Duplicate Key_ID collapses without shadowing or evicting older keys.
   SPARKTLS.Ticket_Keys.Reset;
   SPARKTLS.Ticket_Keys.Rotate_TEK (Key_ID_Of (16#21#), TEK_Of (16#21#), 1000);
   SPARKTLS.Ticket_Keys.Rotate_TEK (Key_ID_Of (16#22#), TEK_Of (16#22#), 1100);
   SPARKTLS.Ticket_Keys.Rotate_TEK (Key_ID_Of (16#21#), TEK_Of (16#99#), 1200);
   SPARKTLS.Ticket_Keys.Get_TEK_By_Id (Key_ID_Of (16#21#), Got_TEK, Found);
   Check ("duplicate Key_ID returns updated TEK",
          Found and then Got_TEK = TEK_Of (16#99#));
   SPARKTLS.Ticket_Keys.Get_TEK_By_Id (Key_ID_Of (16#22#), Got_TEK, Found);
   Check ("duplicate Key_ID collapse preserves unrelated grace key",
          Found and then Got_TEK = TEK_Of (16#22#));

   --     (c) Retire_Key and Prune_Expired scrub and reject retired slots.
   SPARKTLS.Ticket_Keys.Retire_Key (Key_ID_Of (16#21#));
   SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
   Check ("Retire_Key on active key clears active sealing key", not Found);
   SPARKTLS.Ticket_Keys.Get_TEK_By_Id (Key_ID_Of (16#21#), Got_TEK, Found);
   Check ("Retire_Key removes key from lookup", not Found);
   SPARKTLS.Ticket_Keys.Prune_Expired (Now_Secs => 5000, Max_Age => 3600);
   SPARKTLS.Ticket_Keys.Get_TEK_By_Id (Key_ID_Of (16#22#), Got_TEK, Found);
   Check ("Prune_Expired drops keys older than Max_Age", not Found);

   --     (d) Reset clears auto-rotation config (no resurrection after Reset)
   --         and expired active key fails closed when RBG is stopped.
   declare
      Clock_Year : Natural := 2026;
      function Fake_Clock return X509.Date_Time is
        ((Year => Clock_Year, Month => 1, Day => 1,
          Hour => 0, Minute => 0, Second => 0));
      Src_Call : Natural := 0;
      procedure Dummy_Source (Output : out Byte_Seq; OK : out Boolean) is
      begin
         Src_Call := Src_Call + 1;
         for I in Output'Range loop
            Output (I) := Byte ((Natural (I) + Src_Call * 17) mod 251 + 1);
         end loop;
         OK := True;
      end Dummy_Source;
      RBG_OK : Boolean;
   begin
      SPARKTLS.RBG.Shutdown;
      SPARKTLS.RBG.Testing.Init_From (Dummy_Source'Unrestricted_Access, RBG_OK);
      SPARKTLS.Ticket_Keys.Initialize
        (Clock => Fake_Clock'Unrestricted_Access, Rotation_Interval => 3600);
      SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
      Check ("auto-rotation Initialize installs active key", Found);

      --  Advance clock past interval while RBG is stopped -> must refuse expired key.
      Clock_Year := 2027;
      SPARKTLS.RBG.Shutdown;
      SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
      Check ("expired active key refused when RBG cannot rotate", not Found);

      --  Re-enable RBG, Reset Ticket_Keys -> must NOT resurrect a key.
      SPARKTLS.RBG.Testing.Init_From (Dummy_Source'Unrestricted_Access, RBG_OK);
      SPARKTLS.Ticket_Keys.Reset;
      SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
      Check ("Reset clears clock/interval so Get_Active_TEK does not resurrect",
             not Found);

      --  7. Round 4: NIST SP 800-38D per-TEK random-nonce seal-count cap.
      --     (a) Under auto-rotation, reaching Max_Seals triggers automatic
      --         rotation to a fresh TEK on the very next Get_Active_TEK.
      Clock_Year := 2026;
      SPARKTLS.Ticket_Keys.Initialize
        (Clock             => Fake_Clock'Unrestricted_Access,
         Rotation_Interval => 3600,
         Max_Seals         => 3);
      declare
         First_ID : Byte_Seq (0 .. 3) := (others => 0);
      begin
         for I in 1 .. 3 loop
            SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
            if I = 1 then
               First_ID := Got_ID;
            end if;
            Check ("seal #" & Integer'Image (I) & " within Max_Seals succeeds",
                   Found and then Got_ID = First_ID);
         end loop;
         Check ("Active_Key_Seal_Count reaches Max_Seals",
                SPARKTLS.Ticket_Keys.Active_Key_Seal_Count = 3);

         --  4th seal must rotate automatically to a distinct Key_ID with count=1.
         SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
         Check ("4th seal auto-rotates to a fresh TEK",
                Found and then Got_ID /= First_ID
                and then SPARKTLS.Ticket_Keys.Active_Key_Seal_Count = 1);

         --  (b) If RBG fails when Max_Seals is reached, Get_Active_TEK fails closed.
         SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
         SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
         Check ("rotated TEK reached Max_Seals=3",
                Found and then SPARKTLS.Ticket_Keys.Active_Key_Seal_Count = 3);
         SPARKTLS.RBG.Shutdown;
         SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
         Check ("exhausted TEK fails closed when RBG cannot rotate",
                not Found
                and then (for all I in Got_ID'Range => Got_ID (I) = 0)
                and then (for all I in Got_TEK'Range => Got_TEK (I) = 0));

         --  (c) Under manual rotation (Rotation_Interval=0), Max_Seals STILL fails closed.
         SPARKTLS.RBG.Testing.Init_From (Dummy_Source'Unrestricted_Access, RBG_OK);
         SPARKTLS.Ticket_Keys.Reset;
         SPARKTLS.Ticket_Keys.Initialize
           (Clock => null, Rotation_Interval => 0, Max_Seals => 2);
         SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
         SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
         Check ("manual mode allows up to Max_Seals=2", Found);
         SPARKTLS.Ticket_Keys.Get_Active_TEK (Got_ID, Got_TEK, Found);
         Check ("manual mode refuses 3rd seal past Max_Seals", not Found);
      end;
      SPARKTLS.Ticket_Keys.Reset;
   end;

   Put_Line ("=== TEK rotation:" & Pass'Image & " passed," &
             Fail'Image & " failed ===");
   if Fail > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Test_TEK_Rotation;
