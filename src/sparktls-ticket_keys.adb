--  Reference implementation: a protected object guarding the
--  ticket-encryption-key ring shared by TLS 1.2 and TLS 1.3 tickets.
--
--  All mutable state — including the rotation clock callback and interval —
--  lives inside the protected object, so concurrent tasks driving separate
--  Sessions serialise cleanly without unsynchronized globals.
--
--  Critical sections are deliberately short: these operations copy or scrub
--  key material and nothing more. Key generation (SPARKTLS.RBG) and AES run
--  outside the lock, and Rotate_If_Stale re-checks freshness atomically under
--  the lock so concurrent tasks hitting a rotation boundary cannot flush the
--  entire grace-window ring.

with SPARKTLS.Tickets;

package body SPARKTLS.Ticket_Keys
  with SPARK_Mode => On
is
   subtype Key_Index is Natural range 0 .. TLS12_Max_Keys - 1;

   type Slot_State is (Empty, Live, Retired);

   type Ring_Slot is record
      Key_ID     : Byte_Seq (0 .. 3) := (others => 0);
      TEK        : Byte_Seq (0 .. 31) := (others => 0);
      State      : Slot_State := Empty;
      Created_At : Unsigned_64 := 0;
      Seal_Count : Unsigned_64 := 0;
   end record;

   type Key_Ring is array (Key_Index) of Ring_Slot;

   type Ring_State is record
      Keys       : Key_Ring :=
        (others =>
           (Key_ID     => (others => 0),
            TEK        => (others => 0),
            State      => Empty,
            Created_At => 0,
            Seal_Count => 0));
      Clock_Fn   : Get_Time_Fn := null;
      Interval   : Unsigned_64 := 0;
      Seal_Limit : Unsigned_64 := Max_Seals_Per_TEK;
   end record;

   function Has_Active (R : Ring_State) return Boolean
   is (R.Keys (0).State = Live);

   function Is_All_Zero_32 (B : Byte_Seq) return Boolean
   is (for all I in B'Range => B (I) = 0)
   with Pre => B'Length = 32;

   function Slot_Is_Zeroed (S : Ring_Slot) return Boolean
   is ((for all I in S.Key_ID'Range => S.Key_ID (I) = 0)
       and then (for all I in S.TEK'Range => S.TEK (I) = 0)
       and then S.Created_At = 0
       and then S.Seal_Count = 0);

   function Keys_Pairwise_Distinct (K : Key_Ring) return Boolean
   is (for all I in Key_Index =>
         (for all J in Key_Index =>
            (if I /= J
               and then K (I).State = Live
               and then K (J).State = Live
             then K (I).Key_ID /= K (J).Key_ID)));

   --  Security invariant enforced on every protected operation via
   --  Valid_Ring_State:
   --    1. Active slot 0 is Live iff Have_Key is True (an active slot is
   --       never Empty or Retired).
   --    2. Every non-Live slot (Empty or Retired) has its key material zeroed.
   --    3. Every Live slot holds a non-zero 32-byte TEK and a Seal_Count
   --       strictly bounded by Max_Seals_Per_TEK (NIST SP 800-38D).
   --    4. All Live slots have pairwise-distinct 4-byte Key_IDs (no duplicate
   --       Key_ID shadowing).
   --    5. Seal_Limit is always in 1 .. Max_Seals_Per_TEK.
   function Ring_Invariant (R : Ring_State) return Boolean
   is (R.Seal_Limit in 1 .. Max_Seals_Per_TEK
       and then (for all I in Key_Index =>
                   (if R.Keys (I).State = Live
                    then not Is_All_Zero_32 (R.Keys (I).TEK)
                         and then R.Keys (I).Seal_Count <= Max_Seals_Per_TEK
                    else Slot_Is_Zeroed (R.Keys (I))))
       and then Keys_Pairwise_Distinct (R.Keys));

   subtype Valid_Ring_State is Ring_State
     with Predicate => Ring_Invariant (Valid_Ring_State);

   --  Anti-DSE slot scrubber: zeroes Key_ID and TEK with a volatile
   --  Inspection_Point barrier inside a No_Inline procedure.
   procedure Scrub_Slot (S : out Ring_Slot; New_State : Slot_State)
   with
     No_Inline,
     Global => null,
     Pre    => New_State /= Live,
     Post   => S.State = New_State and then Slot_Is_Zeroed (S);

   procedure Scrub_Slot (S : out Ring_Slot; New_State : Slot_State) is
   begin
      S := (Key_ID     => (others => 0),
            TEK        => (others => 0),
            State      => New_State,
            Created_At => 0,
            Seal_Count => 0);
      pragma Inspection_Point (S);
   end Scrub_Slot;

   function Is_Stale (R : Valid_Ring_State; Now_Secs : Unsigned_64) return Boolean
   is (not Has_Active (R)
       or else R.Keys (0).Seal_Count >= R.Seal_Limit
       or else (R.Interval > 0
                and then Now_Secs >= R.Keys (0).Created_At
                and then Now_Secs - R.Keys (0).Created_At >= R.Interval));

   --  Pure state transition: install (New_Key_ID, New_TEK) at slot 0.
   --  Rejects all-zero TEKs. If New_Key_ID already exists in a Live slot Dup,
   --  shifts only 0 .. Dup - 1 into 1 .. Dup (preserving unrelated older keys
   --  and maintaining pairwise-distinct Key_IDs); otherwise scrubs the oldest
   --  evicted slot and shifts the ring right by 1.
   procedure Do_Rotate
     (R          : in out Valid_Ring_State;
      New_Key_ID : Byte_Seq;
      New_TEK    : Byte_Seq;
      Now_Secs   : Unsigned_64)
   with
     Global => null,
     Pre    => New_Key_ID'Length = 4 and then New_TEK'Length = 32
   is
      ID_Norm  : Byte_Seq (0 .. 3);
      TEK_Norm : Byte_Seq (0 .. 31);
      Shift_To : Key_Index := Key_Index'Last;
   begin
      if Is_All_Zero_32 (New_TEK) then
         return;
      end if;

      ID_Norm  := New_Key_ID;
      TEK_Norm := New_TEK;

      --  Locate any existing Live slot with the same Key_ID so we collapse
      --  duplicates rather than allowing duplicate Key_ID shadowing.
      for I in Key_Index loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 =>
              (if R.Keys (K).State = Live then R.Keys (K).Key_ID /= ID_Norm));
         if R.Keys (I).State = Live and then R.Keys (I).Key_ID = ID_Norm then
            Shift_To := I;
            exit;
         end if;
      end loop;

      declare
         Next_Keys : Key_Ring := R.Keys;
      begin
         --  Scrub the slot being overwritten/evicted before shifting.
         Scrub_Slot (Next_Keys (Shift_To), Empty);

         for I in reverse 1 .. Shift_To loop
            Next_Keys (I) := R.Keys (I - 1);
            pragma Loop_Invariant
              (for all K in Key_Index =>
                 (if Next_Keys (K).State = Live
                  then not Is_All_Zero_32 (Next_Keys (K).TEK)
                       and then Next_Keys (K).Seal_Count <= Max_Seals_Per_TEK
                  else Slot_Is_Zeroed (Next_Keys (K))));
            pragma Loop_Invariant
              (for all K in I .. Shift_To =>
                 Next_Keys (K) = R.Keys (K - 1));
            pragma Loop_Invariant
              (for all K in Shift_To + 1 .. Key_Index'Last =>
                 Next_Keys (K) = R.Keys (K));
         end loop;

         Next_Keys (0) :=
           (Key_ID     => ID_Norm,
            TEK        => TEK_Norm,
            State      => Live,
            Created_At => Now_Secs,
            Seal_Count => 0);

         pragma Assert
           (for all K in 1 .. Key_Index'Last =>
              (if Next_Keys (K).State = Live then Next_Keys (K).Key_ID /= ID_Norm));
         pragma Assert (Keys_Pairwise_Distinct (Next_Keys));

         R.Keys := Next_Keys;
      end;

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      Sanitize (ID_Norm);
      Sanitize (TEK_Norm);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Do_Rotate;

   procedure Do_Retire
     (R      : in out Valid_Ring_State;
      Key_ID : Byte_Seq)
   with
     Global => null,
     Pre    => Key_ID'Length = 4
   is
      ID_Norm : constant Byte_Seq (0 .. 3) := Key_ID;
   begin
      for I in Key_Index loop
         pragma Loop_Invariant
           (for all K in Key_Index =>
              (if R.Keys (K).State = Live
               then not Is_All_Zero_32 (R.Keys (K).TEK)
                    and then R.Keys (K).Seal_Count <= Max_Seals_Per_TEK
               else Slot_Is_Zeroed (R.Keys (K))));
         pragma Loop_Invariant (Keys_Pairwise_Distinct (R.Keys));
         if R.Keys (I).State = Live and then Equal (R.Keys (I).Key_ID, ID_Norm) then
            Scrub_Slot (R.Keys (I), Retired);
         end if;
      end loop;
   end Do_Retire;

   procedure Do_Prune
     (R        : in out Valid_Ring_State;
      Now_Secs : Unsigned_64;
      Max_Age  : Unsigned_64)
   with Global => null
   is
   begin
      if Max_Age = 0 then
         return;
      end if;
      for I in Key_Index loop
         pragma Loop_Invariant
           (for all K in Key_Index =>
              (if R.Keys (K).State = Live
               then not Is_All_Zero_32 (R.Keys (K).TEK)
                    and then R.Keys (K).Seal_Count <= Max_Seals_Per_TEK
               else Slot_Is_Zeroed (R.Keys (K))));
         pragma Loop_Invariant (Keys_Pairwise_Distinct (R.Keys));
         if R.Keys (I).State = Live
           and then Now_Secs >= R.Keys (I).Created_At
           and then Now_Secs - R.Keys (I).Created_At >= Max_Age
         then
            Scrub_Slot (R.Keys (I), Retired);
         end if;
      end loop;
   end Do_Prune;

   procedure Do_Clear (R : in out Valid_Ring_State)
   with
     Global => null,
     Post   =>
       not Has_Active (R)
       and then R.Clock_Fn = null
       and then R.Interval = 0
       and then R.Seal_Limit = Max_Seals_Per_TEK
       and then (for all I in Key_Index =>
                   R.Keys (I).State = Empty and then Slot_Is_Zeroed (R.Keys (I)))
   is
   begin
      for I in Key_Index loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 =>
              R.Keys (K).State = Empty and then Slot_Is_Zeroed (R.Keys (K)));
         pragma Loop_Invariant
           (for all K in Key_Index =>
              (if R.Keys (K).State = Live
               then not Is_All_Zero_32 (R.Keys (K).TEK)
                    and then R.Keys (K).Seal_Count <= Max_Seals_Per_TEK
               else Slot_Is_Zeroed (R.Keys (K))));
         pragma Loop_Invariant (Keys_Pairwise_Distinct (R.Keys));
         Scrub_Slot (R.Keys (I), Empty);
      end loop;
      R.Clock_Fn := null;
      R.Interval := 0;
      R.Seal_Limit := Max_Seals_Per_TEK;
   end Do_Clear;

   protected Cache is

      procedure Set_Config
        (Clock        : Get_Time_Fn;
         Rot_Interval : Unsigned_64;
         Max_Seals    : Unsigned_64)
      with Pre => Max_Seals in 1 .. Max_Seals_Per_TEK;

      procedure Get_Config
        (Clock        : out Get_Time_Fn;
         Rot_Interval : out Unsigned_64);

      procedure Active_Key_Checked
        (Now_Secs : Unsigned_64;
         Has_Now  : Boolean;
         Key_ID   : out Byte_Seq;
         TEK      : out Byte_Seq;
         Found    : out Boolean)
      with
        Pre  => Key_ID'Length = 4 and then TEK'Length = 32,
        Post =>
          (if not Found
           then (for all I in Key_ID'Range => Key_ID (I) = 0)
                and then (for all I in TEK'Range => TEK (I) = 0)
           else (for some I in TEK'Range => TEK (I) /= 0));

      procedure Key_By_Id
        (Key_ID : Byte_Seq;
         TEK    : out Byte_Seq;
         Found  : out Boolean)
      with
        Pre  => TEK'Length = 32,
        Post =>
          (if not Found
           then (for all I in TEK'Range => TEK (I) = 0)
           else Key_ID'Length = 4
                and then (for some I in TEK'Range => TEK (I) /= 0));

      procedure Rotate
        (New_Key_ID : Byte_Seq;
         New_TEK    : Byte_Seq;
         Now_Secs   : Unsigned_64)
      with Pre => New_Key_ID'Length = 4 and then New_TEK'Length = 32;

      procedure Rotate_If_Stale
        (New_Key_ID : Byte_Seq;
         New_TEK    : Byte_Seq;
         Now_Secs   : Unsigned_64;
         Installed  : out Boolean)
      with Pre => New_Key_ID'Length = 4 and then New_TEK'Length = 32;

      procedure Retire (Key_ID : Byte_Seq)
      with Pre => Key_ID'Length = 4;

      procedure Prune (Now_Secs : Unsigned_64; Max_Age : Unsigned_64);

      function Needs_Rotation (Now_Secs : Unsigned_64) return Boolean;

      function Age (Now_Secs : Unsigned_64) return Unsigned_64;

      function Seal_Count return Unsigned_64;

      procedure Clear;

   private
      State : Valid_Ring_State;
   end Cache;

   protected body Cache is

      procedure Set_Config
        (Clock        : Get_Time_Fn;
         Rot_Interval : Unsigned_64;
         Max_Seals    : Unsigned_64)
      is
      begin
         State.Clock_Fn   := Clock;
         State.Interval   := Rot_Interval;
         State.Seal_Limit := Max_Seals;
      end Set_Config;

      procedure Get_Config
        (Clock        : out Get_Time_Fn;
         Rot_Interval : out Unsigned_64)
      is
      begin
         Clock        := State.Clock_Fn;
         Rot_Interval := State.Interval;
      end Get_Config;

      procedure Active_Key_Checked
        (Now_Secs : Unsigned_64;
         Has_Now  : Boolean;
         Key_ID   : out Byte_Seq;
         TEK      : out Byte_Seq;
         Found    : out Boolean)
      is
      begin
         Key_ID := (others => 0);
         TEK    := (others => 0);
         Found  := False;
         if not Has_Active (State) then
            return;
         end if;
         --  Fail closed: refuse to seal past the NIST SP 800-38D per-TEK
         --  random-nonce seal ceiling (even under manual rotation or RBG
         --  failure), or past the time-based auto-rotation interval.
         if State.Keys (0).Seal_Count >= State.Seal_Limit then
            return;
         end if;
         if Has_Now
           and then State.Interval > 0
           and then Now_Secs >= State.Keys (0).Created_At
           and then Now_Secs - State.Keys (0).Created_At >= State.Interval
         then
            return;
         end if;
         State.Keys (0).Seal_Count := State.Keys (0).Seal_Count + 1;
         Key_ID := State.Keys (0).Key_ID;
         TEK    := State.Keys (0).TEK;
         Found  := True;
      end Active_Key_Checked;

      procedure Key_By_Id
        (Key_ID : Byte_Seq;
         TEK    : out Byte_Seq;
         Found  : out Boolean)
      is
      begin
         TEK   := (others => 0);
         Found := False;
         if Key_ID'Length /= 4 then
            return;
         end if;
         declare
            ID_Norm : constant Byte_Seq (0 .. 3) := Key_ID;
            Matched : Boolean;
         begin
            --  Scan every slot in constant time (using SPARKNaCl.Equal) so
            --  ring position does not leak via timing. Pairwise-distinct
            --  Key_IDs guarantee at most one Live slot matches.
            for I in Key_Index loop
               pragma Loop_Invariant
                 (if not Found
                  then (for all K in TEK'Range => TEK (K) = 0)
                  else (for some K in TEK'Range => TEK (K) /= 0));
               Matched :=
                 State.Keys (I).State = Live
                 and then Equal (State.Keys (I).Key_ID, ID_Norm);
               if Matched then
                  TEK   := State.Keys (I).TEK;
                  Found := True;
               end if;
            end loop;
         end;
      end Key_By_Id;

      procedure Rotate
        (New_Key_ID : Byte_Seq;
         New_TEK    : Byte_Seq;
         Now_Secs   : Unsigned_64)
      is
      begin
         Do_Rotate (State, New_Key_ID, New_TEK, Now_Secs);
      end Rotate;

      procedure Rotate_If_Stale
        (New_Key_ID : Byte_Seq;
         New_TEK    : Byte_Seq;
         Now_Secs   : Unsigned_64;
         Installed  : out Boolean)
      is
      begin
         Installed := False;
         if State.Interval = 0 or else State.Clock_Fn = null then
            return;
         end if;
         if Is_Stale (State, Now_Secs) and then not Is_All_Zero_32 (New_TEK) then
            Do_Rotate (State, New_Key_ID, New_TEK, Now_Secs);
            Installed := True;
         end if;
      end Rotate_If_Stale;

      procedure Retire (Key_ID : Byte_Seq) is
      begin
         Do_Retire (State, Key_ID);
      end Retire;

      procedure Prune (Now_Secs : Unsigned_64; Max_Age : Unsigned_64) is
      begin
         Do_Prune (State, Now_Secs, Max_Age);
      end Prune;

      function Needs_Rotation (Now_Secs : Unsigned_64) return Boolean is
      begin
         return State.Interval > 0
           and then State.Clock_Fn /= null
           and then Is_Stale (State, Now_Secs);
      end Needs_Rotation;

      function Age (Now_Secs : Unsigned_64) return Unsigned_64 is
      begin
         if not Has_Active (State) then
            return Now_Secs;
         end if;
         if Now_Secs <= State.Keys (0).Created_At then
            return 0;
         end if;
         return Now_Secs - State.Keys (0).Created_At;
      end Age;

      function Seal_Count return Unsigned_64 is
      begin
         if not Has_Active (State) then
            return 0;
         end if;
         return State.Keys (0).Seal_Count;
      end Seal_Count;

      procedure Clear is
      begin
         Do_Clear (State);
      end Clear;

   end Cache;

   ----------------------------------------------------------------------
   --  Setup and lazy rotation
   ----------------------------------------------------------------------

   procedure Initialize
     (Clock             : Get_Time_Fn;
      Rotation_Interval : Unsigned_32 := 24 * 3600;
      Max_Seals         : Unsigned_64 := Max_Seals_Per_TEK)
   is
      Key_ID  : Byte_Seq (0 .. 3) := (others => 0);
      TEK     : Byte_Seq (0 .. 31) := (others => 0);
      Now     : Unsigned_64 := 0;
      Rand_OK : Boolean;
   begin
      Cache.Set_Config (Clock, Unsigned_64 (Rotation_Interval), Max_Seals);

      if Clock /= null then
         Now := SPARKTLS.Tickets.To_Unix_Seconds (Clock.all);
      end if;

      --  Generated outside the lock, installed inside it. A generator that
      --  returned nothing is dead: install nothing, so no ticket is ever
      --  sealed under a known key.
      Draw (Key_ID, Rand_OK);
      if Rand_OK then
         Draw (TEK, Rand_OK);
      end if;
      if Rand_OK then
         Cache.Rotate (Key_ID, TEK, Now);
      end if;

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      Sanitize (Key_ID);
      Sanitize (TEK);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Initialize;

   --  Rotate if the active key has aged past Interval. Key generation runs
   --  outside the lock, and Rotate_If_Stale re-checks staleness atomically
   --  under the lock so concurrent tasks hitting a rotation boundary cannot
   --  flush the grace-window ring. Returns Now and Has_Now so Get_Active_TEK
   --  can enforce expiry even if RBG failed during rotation.
   procedure Maybe_Rotate (Now : out Unsigned_64; Has_Now : out Boolean) is
      Clock        : Get_Time_Fn;
      Rot_Interval : Unsigned_64;
      Need_Rot     : Boolean;
      Key_ID       : Byte_Seq (0 .. 3) := (others => 0);
      TEK          : Byte_Seq (0 .. 31) := (others => 0);
      Rand_OK      : Boolean;
      Installed    : Boolean;
   begin
      Now     := 0;
      Has_Now := False;
      Cache.Get_Config (Clock, Rot_Interval);
      if Rot_Interval = 0 or else Clock = null then
         return;   --  manual control, no clock, or not initialised / reset
      end if;

      Now     := SPARKTLS.Tickets.To_Unix_Seconds (Clock.all);
      Has_Now := True;

      Need_Rot := Cache.Needs_Rotation (Now);
      if not Need_Rot then
         return;
      end if;

      Draw (Key_ID, Rand_OK);
      if Rand_OK then
         Draw (TEK, Rand_OK);
      end if;
      if Rand_OK then
         Cache.Rotate_If_Stale (Key_ID, TEK, Now, Installed);
         if not Installed then
            null;
         end if;
      end if;

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      Sanitize (Key_ID);
      Sanitize (TEK);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Maybe_Rotate;

   ----------------------------------------------------------------------
   --  Callback delegates
   ----------------------------------------------------------------------

   procedure Get_Active_TEK (Key_ID : out Byte_Seq; TEK : out Byte_Seq; Found : out Boolean) is
      Now     : Unsigned_64;
      Has_Now : Boolean;
   begin
      Maybe_Rotate (Now, Has_Now);
      Cache.Active_Key_Checked (Now, Has_Now, Key_ID, TEK, Found);
   end Get_Active_TEK;

   procedure Get_TEK_By_Id (Key_ID : Byte_Seq; TEK : out Byte_Seq; Found : out Boolean) is
   begin
      Cache.Key_By_Id (Key_ID, TEK, Found);
   end Get_TEK_By_Id;

   procedure Rotate_TEK (New_Key_ID : Byte_Seq; New_TEK : Byte_Seq; Now_Secs : Unsigned_64) is
   begin
      Cache.Rotate (New_Key_ID, New_TEK, Now_Secs);
   end Rotate_TEK;

   procedure Retire_Key (Key_ID : Byte_Seq) is
   begin
      Cache.Retire (Key_ID);
   end Retire_Key;

   procedure Prune_Expired (Now_Secs : Unsigned_64; Max_Age : Unsigned_64) is
   begin
      Cache.Prune (Now_Secs, Max_Age);
   end Prune_Expired;

   function Active_Key_Age (Now_Secs : Unsigned_64) return Unsigned_64 is
      Age : constant Unsigned_64 := Cache.Age (Now_Secs);
   begin
      return Age;
   end Active_Key_Age;

   function Active_Key_Seal_Count return Unsigned_64 is
      Count : constant Unsigned_64 := Cache.Seal_Count;
   begin
      return Count;
   end Active_Key_Seal_Count;

   procedure Reset is
   begin
      Cache.Clear;
   end Reset;

end SPARKTLS.Ticket_Keys;
