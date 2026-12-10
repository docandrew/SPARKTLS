with SPARKTLSCrypto.HMAC_DRBG;
with SHAKE;
with SPARKTLS.Integrity;
with SPARKTLS.Self_Tests;

package body SPARKTLS.RBG with
   SPARK_Mode => On
is
   package DRBG renames SPARKTLSCrypto.HMAC_DRBG;
   use type SHAKE.SHAKE256.States;
   use type SPARKEntropy.Byte;

   Seed_Len    : constant := 48;   --  3s/2 bits at instantiation
   Reseed_Len  : constant := 32;   --  s bits at reseed
   Empty       : constant Byte_Seq (0 .. -1) := (others => 0);

   --  Anti-DSE scrubber for Byte_Seq with a provable all-zero postcondition.
   procedure Scrub_Byte_Seq (Buf : out Byte_Seq)
   with No_Inline,
        Global => null,
        Post   => (for all I in Buf'Range => Buf (I) = 0);

   procedure Scrub_Byte_Seq (Buf : out Byte_Seq) is
   begin
      Buf := (others => 0);
      pragma Inspection_Point (Buf);
   end Scrub_Byte_Seq;

   --  Volatile-barrier scrubber for SPARKEntropy.Byte_Seq buffers so -O3
   --  cannot dead-store-eliminate zeroization of stack entropy copies.
   procedure Scrub_Entropy_Buf (Buf : out SPARKEntropy.Byte_Seq)
   with No_Inline,
        Global => null,
        Post   => (for all I in Buf'Range => Buf (I) = 0);

   procedure Scrub_Entropy_Buf (Buf : out SPARKEntropy.Byte_Seq) is
   begin
      Buf := (others => 0);
      pragma Inspection_Point (Buf);
   end Scrub_Entropy_Buf;

   ----------------------------------------------------------------------------
   --  The entropy source: SPARKEntropy, one state for the process. Used by
   --  one task at a time (Init, Reseed, or the task Gen handed a core
   --  reseed to), never inside the protected object.
   ----------------------------------------------------------------------------

   Jitter : SPARKEntropy.Entropy_State;

   procedure Jitter_Start (OSR : Natural; OK : out Boolean) is
      Rate : constant SPARKEntropy.OSR_Range :=
        (if OSR in SPARKEntropy.OSR_Range then OSR else SPARKEntropy.Min_OSR);
   begin
      SPARKEntropy.Init (Jitter, OK, Rate);
   end Jitter_Start;

   procedure Jitter_Get (Output : out Byte_Seq; OK : out Boolean)
   with Pre  => Output'Length in 1 .. Seed_Len,
        Post => (if not OK then (for all I in Output'Range => Output (I) = 0))
   is
   begin
      Output := (others => 0);
      OK := False;
      if SHAKE.SHAKE256.State_Of (Jitter.Pool) /= SHAKE.SHAKE256.Updating then
         return;   --  never started, or not in a state that can produce
      end if;
      declare
         Raw : SPARKEntropy.Byte_Seq (0 .. Natural (Output'Length) - 1);
      begin
         SPARKEntropy.Generate (Jitter, Raw, OK);
         if OK then
            for I in Output'Range loop
               Output (I) := Byte (Raw (Natural (I - Output'First)));
            end loop;
         end if;
         pragma Warnings (GNATprove, Off, "statement has no effect");
         pragma Warnings (GNATprove, Off, "*is set by*");
         Scrub_Entropy_Buf (Raw);
         pragma Warnings (GNATprove, On, "*is set by*");
         pragma Warnings (GNATprove, On, "statement has no effect");
      end;
   end Jitter_Get;

   ----------------------------------------------------------------------------
   --  The tree's two seeding steps, each a few HMACs. Called only from
   --  inside Gen.
   ----------------------------------------------------------------------------

   --  Instantiate Serving from 48 bytes (3s/2 bits) of Core output
   --  (SP 800-90C 2.2 item 11). OK = False, Serving uninstantiated, when the
   --  core must be reseeded first.
   procedure Spawn (Core : in out DRBG.State; Serving : out DRBG.State; OK : out Boolean)
   with Global => null,
        Pre    => DRBG.Instantiated (Core),
        Post   => DRBG.Instantiated (Core)
                  and then DRBG.Instantiated (Serving) = OK
   is
      Seed    : Byte_Seq (0 .. Seed_Len - 1);
      Entropy : Byte_Seq (0 .. 31) := (others => 0);
      Nonce   : Byte_Seq (0 .. 15) := (others => 0);
   begin
      DRBG.Sanitize (Serving);
      DRBG.Generate (Core, Empty, Seed, OK);
      if OK then
         Entropy := Seed (0 .. 31);
         Nonce   := Seed (32 .. 47);
         DRBG.Instantiate (Serving, Entropy, Nonce, Empty);
      end if;
      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      Sanitize (Entropy);
      Sanitize (Nonce);
      Sanitize (Seed);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Spawn;

   --  Reseed Serving from 32 bytes (s bits) of Core output. OK = False,
   --  nothing reseeded, when the core must be reseeded first.
   procedure Refresh (Core, Serving : in out DRBG.State; OK : out Boolean)
   with Global => null,
        Pre    => DRBG.Instantiated (Core) and DRBG.Instantiated (Serving),
        Post   => DRBG.Instantiated (Core) and then DRBG.Instantiated (Serving)
                  and then (if OK then DRBG.Reseed_Counter (Serving) = 1)
   is
      Seed : Byte_Seq (0 .. Reseed_Len - 1);
   begin
      DRBG.Generate (Core, Empty, Seed, OK);
      if OK then
         DRBG.Reseed (Serving, Seed, Empty);
      end if;
      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      Sanitize (Seed);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Refresh;

   --  Reseed Core from Seed (source output), then Serving from Core.
   procedure Reseed_Tree
     (Core, Serving : in out DRBG.State;
      Seed          : Byte_Seq;
      OK            : out Boolean)
   with Global => null,
        Pre    => DRBG.Instantiated (Core) and DRBG.Instantiated (Serving)
                  and Seed'First = 0 and Seed'Length = Reseed_Len,
        Post   => DRBG.Instantiated (Core) and then DRBG.Instantiated (Serving)
                  and then (if OK then DRBG.Reseed_Counter (Serving) = 1)
   is
   begin
      DRBG.Reseed (Core, Seed, Empty);
      Refresh (Core, Serving, OK);
   end Reseed_Tree;

   ----------------------------------------------------------------------------
   --  Pure state machine + security invariant
   ----------------------------------------------------------------------------

   --  The FIPS 140-3 pre-operational and algorithm self-tests, run once per
   --  process by the first Start_Up. Failed is permanent: the module stays
   --  in its error state until the process restarts, which is the re-test
   --  (IG 10.3.E); Shutdown does not clear it.
   type Module_Test is (Untested, Passed, Failed);

   type RBG_State is record
      Core         : DRBG.State;
      Serving      : DRBG.State;
      St           : RBG_Status := Uninstantiated;
      Seeding      : Boolean := False;   --  exclusive lock on Jitter/source
      Epoch        : Unsigned_64 := 0;   --  generation tag for seeding claims
      Since_Seed   : Natural := 0;       --  serving requests since its last seed
      Interval     : Positive := Default_Reseed_Requests;
      Count        : Natural := 0;
      Notified     : Boolean := False;
      Source_Fn    : Entropy_Source_Fn := null;   --  null: SPARKEntropy (Jitter)
      Failure_Fn   : Entropy_Failure_Fn := null;
      Src_OSR      : Natural := 0;
      Src_Resets   : Natural := 0;
      Module       : Module_Test := Untested;
      Integrity_OK : Boolean := False;
      Start_Mode   : FIPS_Mode := Non_FIPS;
   end record;

   --  Core security invariant proved across every state transition of Gen:
   --   1. Ready implies both DRBGs are instantiated, module self-tests
   --      passed, and FIPS integrity was verified whenever Mode = FIPS.
   --   2. Non-Ready (Uninstantiated or Error) implies BOTH DRBGs are
   --      uninstantiated (sanitized).
   --   3. Permanent module/self-test/conditional-test failure (Module = Failed)
   --      permanently latches St = Error (even across Shutdown).
   --   4. Start_Mode = FIPS is never active without verified integrity.
   function RBG_State_Invariant (S : RBG_State) return Boolean is
     ((if S.St = Ready then
         DRBG.Instantiated (S.Core)
         and then DRBG.Instantiated (S.Serving)
         and then S.Module = Passed
         and then (if S.Start_Mode = FIPS then S.Integrity_OK))
      and then (if S.St /= Ready then
         not DRBG.Instantiated (S.Core)
         and then not DRBG.Instantiated (S.Serving))
      and then (if S.Module = Failed then S.St = Error)
      and then (if S.Start_Mode = FIPS then S.Integrity_OK));

   procedure SM_Begin_Init
     (S             : in out RBG_State;
      Mode          : in     FIPS_Mode;
      Go            :    out Boolean;
      Already_Ready :    out Boolean;
      Claim_Epoch   :    out Unsigned_64)
   with Global => null,
        Pre    => RBG_State_Invariant (S),
        Post   => RBG_State_Invariant (S)
                  and then (if S'Old.Module = Failed then
                              not Go and not Already_Ready and S.St = Error)
                  and then (if Go then
                              not Already_Ready and S.Seeding
                              and not S'Old.Seeding and Claim_Epoch = S.Epoch)
                  and then (if Already_Ready then
                              S.St = Ready
                              and (Mode = Non_FIPS or S.Start_Mode = FIPS))
   is
   begin
      Go := False;
      Already_Ready := False;
      Claim_Epoch := S.Epoch;
      if S.Module = Failed then
         return;
      end if;
      if S.St = Ready then
         --  Only report already-ready if the running mode satisfies caller's Mode:
         --  never silently return OK=True for FIPS when running Non_FIPS.
         Already_Ready := (Mode = Non_FIPS or else S.Start_Mode = FIPS);
         return;
      end if;
      if not S.Seeding then
         S.Seeding := True;
         Go := True;
         Claim_Epoch := S.Epoch;
      end if;
   end SM_Begin_Init;

   procedure SM_Note_Module_Tests
     (S  : in out RBG_State;
      OK : in     Boolean)
   with Global => null,
        Pre    => RBG_State_Invariant (S),
        Post   => RBG_State_Invariant (S)
                  and then (if S'Old.Module = Failed or not OK then
                              S.Module = Failed and S.St = Error
                              and not DRBG.Instantiated (S.Core)
                              and not DRBG.Instantiated (S.Serving))
   is
   begin
      if S.Module = Failed or else not OK then
         DRBG.Sanitize (S.Core);
         DRBG.Sanitize (S.Serving);
         S.Module := Failed;
         S.St := Error;
         S.Since_Seed := 0;
         S.Count := 0;
         S.Epoch := S.Epoch + 1;
      else
         S.Module := Passed;
      end if;
   end SM_Note_Module_Tests;

   procedure SM_Note_Integrity
     (S  : in out RBG_State;
      OK : in     Boolean)
   with Global => null,
        Pre    => RBG_State_Invariant (S),
        Post   => RBG_State_Invariant (S)
                  and then (if not OK then
                              S.Module = Failed and S.St = Error
                              and not DRBG.Instantiated (S.Core)
                              and not DRBG.Instantiated (S.Serving))
   is
   begin
      if OK and then S.Module /= Failed then
         S.Integrity_OK := True;
      else
         DRBG.Sanitize (S.Core);
         DRBG.Sanitize (S.Serving);
         S.Integrity_OK := False;
         S.Start_Mode := Non_FIPS;
         S.Module := Failed;
         S.St := Error;
         S.Since_Seed := 0;
         S.Count := 0;
         S.Epoch := S.Epoch + 1;
      end if;
   end SM_Note_Integrity;

   procedure SM_Instantiate
     (S             : in out RBG_State;
      Seed          : in     Byte_Seq;
      Source        : in     Entropy_Source_Fn;
      Failure       : in     Entropy_Failure_Fn;
      Requests      : in     Positive;
      Core_Interval : in     Unsigned_64;
      Mode          : in     FIPS_Mode;
      Claim_Epoch   : in     Unsigned_64;
      OK            :    out Boolean)
   with Global => null,
        Pre    => RBG_State_Invariant (S)
                  and Seed'First = 0 and Seed'Length = Seed_Len
                  and Core_Interval in 1 .. DRBG.Max_Reseed_Interval,
        Post   => RBG_State_Invariant (S)
                  and then not S.Seeding
                  and then (if OK then
                              S.St = Ready
                              and S.Module = Passed
                              and S.Start_Mode = Mode
                              and S.Since_Seed = 0
                              and DRBG.Instantiated (S.Core)
                              and DRBG.Instantiated (S.Serving))
   is
      Entropy : Byte_Seq (0 .. 31) := (others => 0);
      Nonce   : Byte_Seq (0 .. 15) := (others => 0);
   begin
      OK := False;
      --  Always release the seeding lock held by Start_Up.
      S.Seeding := False;

      --  If the generator is already Ready (cannot happen under normal
      --  Start_Up locking, guarded defensively), leave live DRBG state
      --  untouched and return OK = False.
      if S.St = Ready then
         return;
      end if;

      --  Reject if a concurrent Shutdown or permanent FIPS failure intervened,
      --  or if FIPS mode was requested without verified software integrity.
      if Claim_Epoch /= S.Epoch
        or else S.Module /= Passed
        or else (Mode = FIPS and then not S.Integrity_OK)
      then
         DRBG.Sanitize (S.Core);
         DRBG.Sanitize (S.Serving);
         if S.Module = Failed then
            S.St := Error;
         end if;
         return;
      end if;

      Entropy := Seed (0 .. 31);
      Nonce   := Seed (32 .. 47);
      DRBG.Instantiate (S.Core, Entropy, Nonce, Empty, Core_Interval);
      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      Sanitize (Entropy);
      Sanitize (Nonce);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");

      Spawn (S.Core, S.Serving, OK);
      if not OK then
         DRBG.Sanitize (S.Core);
         DRBG.Sanitize (S.Serving);
         return;
      end if;

      --  Atomically enter Ready with Mode set (no Start_Mode TOCTOU window).
      S.St         := Ready;
      S.Start_Mode := Mode;
      S.Since_Seed := 0;
      S.Interval   := Requests;
      S.Count      := 0;
      S.Notified   := False;
      S.Source_Fn  := Source;
      S.Failure_Fn := Failure;
      S.Epoch      := S.Epoch + 1;
   end SM_Instantiate;

   procedure SM_Draw
     (S           : in out RBG_State;
      Output      :    out Byte_Seq;
      OK          :    out Boolean;
      Need_Seed   :    out Boolean;
      Source      :    out Entropy_Source_Fn;
      Claim_Epoch :    out Unsigned_64)
   with Global => null,
        Pre    => RBG_State_Invariant (S)
                  and Output'First = 0
                  and Output'Length in 1 .. DRBG.Max_Request,
        Post   => RBG_State_Invariant (S)
                  and then (if not OK or Need_Seed then
                              (for all I in Output'Range => Output (I) = 0))
                  and then (if S'Old.St /= Ready then
                              not OK and not Need_Seed and S.St = S'Old.St)
                  and then (if OK then S.St = Ready and not Need_Seed)
                  and then (if Need_Seed then
                              not OK and S.Seeding and not S'Old.Seeding
                              and Claim_Epoch = S.Epoch)
   is
      Ref_OK : Boolean;
      Gen_OK : Boolean;
   begin
      Output := (others => 0);
      OK := False;
      Need_Seed := False;
      Source := S.Source_Fn;
      Claim_Epoch := S.Epoch;

      if S.St /= Ready then
         return;
      end if;

      if S.Since_Seed >= S.Interval then
         Refresh (S.Core, S.Serving, Ref_OK);
         if Ref_OK then
            S.Since_Seed := 0;
            if S.Count < Natural'Last then
               S.Count := S.Count + 1;
            end if;
         elsif not S.Seeding then
            --  The core is at its own limit: hand this task the core reseed.
            S.Seeding := True;
            Need_Seed := True;
            Claim_Epoch := S.Epoch;
            return;
         end if;
         --  Otherwise another task is fetching the core's seed; the serving
         --  DRBG keeps generating meanwhile (SP 800-90C 7.3.1 item 12) as
         --  long as it stays below its own 2**48 SP 800-90A limit.
      end if;

      DRBG.Generate (S.Serving, Empty, Output, Gen_OK);
      if Gen_OK then
         OK := True;
         if S.Since_Seed < Natural'Last then
            S.Since_Seed := S.Since_Seed + 1;
         end if;
      else
         Output := (others => 0);   --  past the SP 800-90A maximum
      end if;
   end SM_Draw;

   procedure SM_Begin_Reseed
     (S           : in out RBG_State;
      Go          :    out Boolean;
      Source      :    out Entropy_Source_Fn;
      Claim_Epoch :    out Unsigned_64)
   with Global => null,
        Pre    => RBG_State_Invariant (S),
        Post   => RBG_State_Invariant (S)
                  and then (if Go then
                              S.St = Ready and S.Seeding and not S'Old.Seeding
                              and Claim_Epoch = S.Epoch)
   is
   begin
      Go := S.St = Ready and then not S.Seeding;
      Source := S.Source_Fn;
      Claim_Epoch := S.Epoch;
      if Go then
         S.Seeding := True;
      end if;
   end SM_Begin_Reseed;

   procedure SM_Reseed_From
     (S           : in out RBG_State;
      Seed        : in     Byte_Seq;
      Claim_Epoch : in     Unsigned_64;
      OK          :    out Boolean)
   with Global => null,
        Pre    => RBG_State_Invariant (S)
                  and Seed'First = 0 and Seed'Length = Reseed_Len,
        Post   => RBG_State_Invariant (S)
                  and then not S.Seeding
                  and then (if OK then S.St = Ready and S.Since_Seed = 0)
   is
   begin
      OK := False;
      --  Always release the seeding lock held by the caller.
      S.Seeding := False;
      if S.St /= Ready or else Claim_Epoch /= S.Epoch then
         return;
      end if;
      Reseed_Tree (S.Core, S.Serving, Seed, OK);
      if OK then
         S.Since_Seed := 0;
         if S.Count < Natural'Last then
            S.Count := S.Count + 1;
         end if;
      end if;
   end SM_Reseed_From;

   procedure SM_Reseed_Core_And_Draw
     (S           : in out RBG_State;
      Seed        : in     Byte_Seq;
      Claim_Epoch : in     Unsigned_64;
      Output      :    out Byte_Seq;
      OK          :    out Boolean)
   with Global => null,
        Pre    => RBG_State_Invariant (S)
                  and Seed'First = 0 and Seed'Length = Reseed_Len
                  and Output'First = 0 and Output'Length in 1 .. DRBG.Max_Request,
        Post   => RBG_State_Invariant (S)
                  and then not S.Seeding
                  and then (if not OK then (for all I in Output'Range => Output (I) = 0))
                  and then (if OK then S.St = Ready and S.Since_Seed = 1)
   is
      Reseed_OK : Boolean;
      Gen_OK    : Boolean;
   begin
      Output := (others => 0);
      OK := False;
      SM_Reseed_From (S, Seed, Claim_Epoch, Reseed_OK);
      if not Reseed_OK then
         return;
      end if;
      DRBG.Generate (S.Serving, Empty, Output, Gen_OK);
      if Gen_OK then
         OK := True;
         S.Since_Seed := 1;
      else
         Output := (others => 0);
      end if;
   end SM_Reseed_Core_And_Draw;

   procedure SM_Fail
     (S            : in out RBG_State;
      Permanent    : in     Boolean;
      Release_Seed : in     Boolean;
      Notify       :    out Boolean;
      Failure      :    out Entropy_Failure_Fn)
   with Global => null,
        Pre    => RBG_State_Invariant (S),
        Post   => RBG_State_Invariant (S)
                  and then S.St = Error
                  and then not DRBG.Instantiated (S.Core)
                  and then not DRBG.Instantiated (S.Serving)
                  and then (if Permanent or S'Old.Module = Failed then S.Module = Failed)
                  and then S.Notified
                  and then (if Release_Seed then not S.Seeding
                            else S.Seeding = S'Old.Seeding)
   is
   begin
      DRBG.Sanitize (S.Core);
      DRBG.Sanitize (S.Serving);
      S.St := Error;
      if Permanent then
         S.Module := Failed;
      end if;
      if Release_Seed then
         S.Seeding := False;
      end if;
      S.Since_Seed := 0;
      S.Count := 0;
      S.Epoch := S.Epoch + 1;
      Notify := not S.Notified;
      S.Notified := True;
      Failure := S.Failure_Fn;
   end SM_Fail;

   procedure SM_Stop (S : in out RBG_State)
   with Global => null,
        Pre    => RBG_State_Invariant (S),
        Post   => RBG_State_Invariant (S)
                  and then not DRBG.Instantiated (S.Core)
                  and then not DRBG.Instantiated (S.Serving)
                  and then S.Module = S'Old.Module
                  and then (if S.Module = Failed then S.St = Error
                            else S.St = Uninstantiated)
                  and then S.Seeding = S'Old.Seeding
   is
   begin
      DRBG.Sanitize (S.Core);
      DRBG.Sanitize (S.Serving);
      if S.Module = Failed then
         --  Permanent FIPS error state survives Shutdown until process restart.
         S.St := Error;
      else
         S.St := Uninstantiated;
      end if;
      --  Do NOT clear S.Seeding: an in-flight seeder still owns Jitter until
      --  it finishes and discards its stale seed via the bumped Epoch.
      S.Epoch      := S.Epoch + 1;
      S.Since_Seed := 0;
      S.Count      := 0;
      S.Notified   := False;
      S.Source_Fn  := null;
      S.Failure_Fn := null;
      S.Src_OSR    := 0;
      S.Src_Resets := 0;
      S.Start_Mode := Non_FIPS;
   end SM_Stop;

   ----------------------------------------------------------------------------
   --  The protected generator
   ----------------------------------------------------------------------------

   subtype Valid_RBG_State is RBG_State
     with Predicate => RBG_State_Invariant (Valid_RBG_State);

   protected Gen is
      procedure Begin_Init
        (Mode          : in     FIPS_Mode;
         Go            :    out Boolean;
         Already_Ready :    out Boolean;
         Claim_Epoch   :    out Unsigned_64);

      procedure Note_Module_Tests (OK : Boolean);
      function Module_State return Module_Test;

      procedure Note_Integrity (OK : Boolean);
      function Integrity_Verified return Boolean;

      function Started_Mode return FIPS_Mode;

      procedure Instantiate
        (Seed          : Byte_Seq;
         Source        : Entropy_Source_Fn;
         Failure       : Entropy_Failure_Fn;
         Requests      : Positive;
         Core_Interval : Unsigned_64;
         Mode          : FIPS_Mode;
         Claim_Epoch   : Unsigned_64;
         OK            : out Boolean)
      with Pre => Seed'First = 0 and Seed'Length = Seed_Len
                  and Core_Interval in 1 .. DRBG.Max_Reseed_Interval;

      procedure Draw
        (Output      : out Byte_Seq;
         OK          : out Boolean;
         Need_Seed   : out Boolean;
         Source      : out Entropy_Source_Fn;
         Claim_Epoch : out Unsigned_64)
      with Pre  => Output'First = 0 and Output'Length in 1 .. DRBG.Max_Request,
           Post => (if not OK or Need_Seed then
                      (for all I in Output'Range => Output (I) = 0));

      procedure Begin_Reseed
        (Go          : out Boolean;
         Source      : out Entropy_Source_Fn;
         Claim_Epoch : out Unsigned_64);

      procedure Reseed_Core
        (Seed        : in     Byte_Seq;
         Claim_Epoch : in     Unsigned_64;
         OK          :    out Boolean)
      with Pre => Seed'First = 0 and Seed'Length = Reseed_Len;

      procedure Reseed_Core_And_Draw
        (Seed        : in     Byte_Seq;
         Claim_Epoch : in     Unsigned_64;
         Output      :    out Byte_Seq;
         OK          :    out Boolean)
      with Pre  => Seed'First = 0 and Seed'Length = Reseed_Len
                   and Output'First = 0 and Output'Length in 1 .. DRBG.Max_Request,
           Post => (if not OK then (for all I in Output'Range => Output (I) = 0));

      procedure Fail
        (Permanent    : in     Boolean;
         Release_Seed : in     Boolean;
         Notify       :    out Boolean;
         Failure      :    out Entropy_Failure_Fn);

      procedure Note_Source (OSR, Resets : Natural);

      procedure Stop;

      function Current return RBG_Status;
      function Reseed_Count return Natural;
      function Source_OSR return Natural;
      function Source_Resets return Natural;
   private
      S : Valid_RBG_State;
   end Gen;

   protected body Gen is

      --  The DRBGs hash through SPARKTLSCrypto.Hashing.SHA256, whose
      --  SHA-NI block function and its dispatcher are SPARK_Mode => Off, so
      --  gnatprove cannot see that they never block and reports each DRBG
      --  call here as potentially blocking. They are straight-line
      --  computation with no I/O, delay, entry call or task interaction.

      procedure Begin_Init
        (Mode          : in     FIPS_Mode;
         Go            :    out Boolean;
         Already_Ready :    out Boolean;
         Claim_Epoch   :    out Unsigned_64)
      is
      begin
         SM_Begin_Init (S, Mode, Go, Already_Ready, Claim_Epoch);
      end Begin_Init;

      procedure Note_Module_Tests (OK : Boolean) is
      begin
         SM_Note_Module_Tests (S, OK);
      end Note_Module_Tests;

      function Module_State return Module_Test is (S.Module);

      procedure Note_Integrity (OK : Boolean) is
      begin
         SM_Note_Integrity (S, OK);
      end Note_Integrity;

      function Integrity_Verified return Boolean is (S.Integrity_OK);

      function Started_Mode return FIPS_Mode is (S.Start_Mode);

      procedure Instantiate
        (Seed          : Byte_Seq;
         Source        : Entropy_Source_Fn;
         Failure       : Entropy_Failure_Fn;
         Requests      : Positive;
         Core_Interval : Unsigned_64;
         Mode          : FIPS_Mode;
         Claim_Epoch   : Unsigned_64;
         OK            : out Boolean)
      is
      begin
         SM_Instantiate (S, Seed, Source, Failure, Requests, Core_Interval,
                         Mode, Claim_Epoch, OK);
         pragma Annotate (GNATprove, False_Positive,
            "call to potentially blocking subprogram",
            "SHA-256 block functions are straight-line computation");
      end Instantiate;

      procedure Draw
        (Output      : out Byte_Seq;
         OK          : out Boolean;
         Need_Seed   : out Boolean;
         Source      : out Entropy_Source_Fn;
         Claim_Epoch : out Unsigned_64)
      is
      begin
         SM_Draw (S, Output, OK, Need_Seed, Source, Claim_Epoch);
         pragma Annotate (GNATprove, False_Positive,
            "call to potentially blocking subprogram",
            "SHA-256 block functions are straight-line computation");
      end Draw;

      procedure Begin_Reseed
        (Go          : out Boolean;
         Source      : out Entropy_Source_Fn;
         Claim_Epoch : out Unsigned_64)
      is
      begin
         SM_Begin_Reseed (S, Go, Source, Claim_Epoch);
      end Begin_Reseed;

      procedure Reseed_Core
        (Seed        : in     Byte_Seq;
         Claim_Epoch : in     Unsigned_64;
         OK          :    out Boolean)
      is
      begin
         SM_Reseed_From (S, Seed, Claim_Epoch, OK);
         pragma Annotate (GNATprove, False_Positive,
            "call to potentially blocking subprogram",
            "SHA-256 block functions are straight-line computation");
      end Reseed_Core;

      procedure Reseed_Core_And_Draw
        (Seed        : in     Byte_Seq;
         Claim_Epoch : in     Unsigned_64;
         Output      :    out Byte_Seq;
         OK          :    out Boolean)
      is
      begin
         SM_Reseed_Core_And_Draw (S, Seed, Claim_Epoch, Output, OK);
         pragma Annotate (GNATprove, False_Positive,
            "call to potentially blocking subprogram",
            "SHA-256 block functions are straight-line computation");
      end Reseed_Core_And_Draw;

      procedure Fail
        (Permanent    : in     Boolean;
         Release_Seed : in     Boolean;
         Notify       :    out Boolean;
         Failure      :    out Entropy_Failure_Fn)
      is
      begin
         SM_Fail (S, Permanent, Release_Seed, Notify, Failure);
      end Fail;

      procedure Note_Source (OSR, Resets : Natural) is
      begin
         S.Src_OSR := OSR;
         S.Src_Resets := Resets;
      end Note_Source;

      procedure Stop is
      begin
         SM_Stop (S);
      end Stop;

      function Current return RBG_Status is (S.St);
      function Reseed_Count return Natural is (S.Count);
      function Source_OSR return Natural is (S.Src_OSR);
      function Source_Resets return Natural is (S.Src_Resets);

   end Gen;

   --  After a use of the jitter source, record its health for logging.
   procedure Note_Jitter is
   begin
      Gen.Note_Source (SPARKEntropy.Current_OSR (Jitter),
                       SPARKEntropy.Intermittent_Resets (Jitter));
   end Note_Jitter;

   --  Reseed_Len bytes from the source: the jitter source when Source is
   --  null, else Source (tests only).
   procedure Get_Seed (Source : Entropy_Source_Fn; Seed : out Byte_Seq; OK : out Boolean)
   with Pre => Seed'First = 0 and Seed'Length = Reseed_Len
   is
   begin
      if Source = null then
         Jitter_Get (Seed, OK);
         Note_Jitter;
      else
         Source.all (Seed, OK);
      end if;
      OK := OK and then not All_Zero_Bytes (Seed);
   end Get_Seed;

   --  Latch error and notify failure callback once (outside Gen).
   procedure Latch_Failure (Permanent : Boolean; Release_Seed : Boolean) is
      Notify  : Boolean;
      Failure : Entropy_Failure_Fn;
   begin
      Gen.Fail (Permanent, Release_Seed, Notify, Failure);
      if Notify and then Failure /= null then
         Failure.all;
      end if;
   end Latch_Failure;

   procedure Conditional_Test_Failed is
   begin
      --  Atomic: latches Module = Failed AND St = Error in one protected call
      --  without clobbering any concurrent seeder's lock on Jitter.
      Latch_Failure (Permanent => True, Release_Seed => False);
   end Conditional_Test_Failed;

   --  The start-up sequence (SP 800-90C 8.1.1), on the jitter source when
   --  Injected is null, else on Injected (tests only).
   procedure Start_Up
     (Injected        : Entropy_Source_Fn;
      Injected_Start  : Boolean;
      OSR             : Natural;
      OK              : out Boolean;
      On_Failure      : Entropy_Failure_Fn;
      Reseed_Requests : Positive;
      Core_Requests   : Natural;
      Mode            : FIPS_Mode)
   is
      Seed          : Byte_Seq (0 .. Seed_Len - 1) := (others => 0);
      Go            : Boolean;
      Already_Ready : Boolean;
      Claim_Epoch   : Unsigned_64;
      Start_OK      : Boolean;
      KAT_OK        : Boolean;
      Seed_OK       : Boolean := False;
      Notify        : Boolean;
      Failure       : Entropy_Failure_Fn;
      Core_Interval : constant Unsigned_64 :=
        (if Core_Requests = 0 then DRBG.Max_Reseed_Interval else Unsigned_64 (Core_Requests));
   begin
      OK := False;
      Gen.Begin_Init (Mode, Go, Already_Ready, Claim_Epoch);
      if not Go then
         OK := Already_Ready;
         return;
      end if;
      --  0. FIPS 140-3 self-tests, once per process: HMAC-SHA-256 first, the
      --     integrity test that relies on it (IG 10.2.A), then every other
      --     approved algorithm (IG 10.3.A). They run outside the protected
      --     object; only the result is recorded there.
      declare
         Before   : constant Module_Test := Gen.Module_State;
         Verified : constant Boolean := Gen.Integrity_Verified;
         Tests_OK : Boolean;
         Intact   : Boolean;
      begin
         if Before = Untested then
            Self_Tests.HMAC_SHA256 (Tests_OK);
            if Tests_OK and then Mode = FIPS then
               Integrity.Check (Intact);
               Gen.Note_Integrity (Intact);
               Tests_OK := Intact;
            end if;
            if Tests_OK then
               Self_Tests.Remaining (Tests_OK);
            end if;
            Gen.Note_Module_Tests (Tests_OK);
         elsif Before = Passed and then Mode = FIPS and then not Verified then
            Integrity.Check (Intact);
            Gen.Note_Integrity (Intact);
         end if;
      end;
      declare
         After : constant Module_Test := Gen.Module_State;
      begin
         if After /= Passed then
            Gen.Fail (Permanent => True, Release_Seed => True,
                      Notify => Notify, Failure => Failure);
            return;
         end if;
      end;
      --  1. The DRBG's known-answer self-test (SP 800-90A 11.3).
      --     A KAT failure permanently latches Module = Failed (FIPS 140-3 IG 10.3.A).
      KAT_OK := DRBG.Self_Test;
      if not KAT_OK then
         Gen.Fail (Permanent => True, Release_Seed => True,
                   Notify => Notify, Failure => Failure);
         return;
      end if;
      --  2. The entropy source's start-up health tests.
      if Injected = null then
         Jitter_Start (OSR, Start_OK);
         Note_Jitter;
      else
         Start_OK := Injected_Start;
      end if;
      --  3. The core from 3s/2 bits of source output, the serving DRBG
      --     from the core.
      if Start_OK then
         if Injected = null then
            Jitter_Get (Seed, Seed_OK);
            Note_Jitter;
         else
            Injected.all (Seed, Seed_OK);
         end if;
         if Seed_OK
           and then not All_Zero_Bytes (Seed (0 .. 31))
           and then not All_Zero_Bytes (Seed (32 .. 47))
         then
            Gen.Instantiate
              (Seed, Injected, On_Failure, Reseed_Requests, Core_Interval,
               Mode, Claim_Epoch, OK);
            --  Gen.Instantiate already released the Seeding lock.
            if not OK then
               Gen.Fail (Permanent => False, Release_Seed => False,
                         Notify => Notify, Failure => Failure);
            end if;
         else
            Gen.Fail (Permanent => False, Release_Seed => True,
                      Notify => Notify, Failure => Failure);
         end if;
      else
         Gen.Fail (Permanent => False, Release_Seed => True,
                   Notify => Notify, Failure => Failure);
      end if;
      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      Sanitize (Seed);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Start_Up;

   procedure Init_With
     (Source          : Entropy_Source_Fn;
      Start_OK        : Boolean;
      OK              : out Boolean;
      On_Failure      : Entropy_Failure_Fn := null;
      OSR             : Natural := SPARKEntropy.Min_OSR;
      Reseed_Requests : Positive := Default_Reseed_Requests;
      Core_Requests   : Natural := 0;
      Mode            : FIPS_Mode := FIPS)
   is
   begin
      Start_Up (Source, Start_OK, OSR, OK, On_Failure, Reseed_Requests, Core_Requests, Mode);
   end Init_With;

   procedure Init
     (OK              : out Boolean;
      On_Failure      : Entropy_Failure_Fn := null;
      OSR             : SPARKEntropy.OSR_Range := SPARKEntropy.Min_OSR;
      Reseed_Requests : Positive := Default_Reseed_Requests;
      Mode            : FIPS_Mode := FIPS)
   is
   begin
      Start_Up (null, True, OSR, OK, On_Failure, Reseed_Requests, 0, Mode);
   end Init;

   procedure Get_Mode (Mode : out FIPS_Mode) is
      M : constant FIPS_Mode := Gen.Started_Mode;
   begin
      Mode := M;
   end Get_Mode;

   procedure Reseed (OK : out Boolean) is
      Go          : Boolean;
      Source      : Entropy_Source_Fn;
      Claim_Epoch : Unsigned_64;
      Seed        : Byte_Seq (0 .. Reseed_Len - 1) := (others => 0);
      Seed_OK     : Boolean;
   begin
      OK := False;
      Gen.Begin_Reseed (Go, Source, Claim_Epoch);
      if not Go then
         return;
      end if;
      Get_Seed (Source, Seed, Seed_OK);
      if Seed_OK then
         Gen.Reseed_Core (Seed, Claim_Epoch, OK);
      else
         Latch_Failure (Permanent => False, Release_Seed => True);
      end if;
      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      Sanitize (Seed);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Reseed;

   --  One request of at most Max_Request bytes, taking over a due core
   --  reseed when handed one.
   procedure Draw_Chunk (Buf : out Byte_Seq; OK : out Boolean)
   with Pre  => Buf'First = 0 and Buf'Length in 1 .. DRBG.Max_Request,
        Post => (if not OK then (for all I in Buf'Range => Buf (I) = 0))
   is
      Need_Seed   : Boolean;
      Source      : Entropy_Source_Fn;
      Claim_Epoch : Unsigned_64;
      Seed        : Byte_Seq (0 .. Reseed_Len - 1) := (others => 0);
      Seed_OK     : Boolean;
   begin
      Gen.Draw (Buf, OK, Need_Seed, Source, Claim_Epoch);
      if not Need_Seed then
         return;
      end if;
      Get_Seed (Source, Seed, Seed_OK);
      if Seed_OK then
         Gen.Reseed_Core_And_Draw (Seed, Claim_Epoch, Buf, OK);
      else
         Latch_Failure (Permanent => False, Release_Seed => True);
         Buf := (others => 0);
         OK := False;
      end if;
      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      Sanitize (Seed);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Draw_Chunk;

   procedure Random (Output : out Byte_Seq; OK : out Boolean) is
      Pos  : N32;
      Last : N32;   --  index of the last byte of the current chunk
   begin
      Output := (others => 0);
      if Output'Length = 0 then
         declare
            St_Now : constant RBG_Status := Gen.Current;
         begin
            OK := St_Now = Ready;
         end;
         return;
      end if;
      OK := True;
      Pos := Output'First;
      loop
         pragma Loop_Invariant (Pos in Output'Range);
         pragma Loop_Invariant (OK);
         pragma Loop_Variant (Increases => Pos);
         Last := Pos + N32'Min (DRBG.Max_Request - 1, Output'Last - Pos);
         declare
            Len      : constant N32 := Last - Pos + 1;
            Buf      : Byte_Seq (0 .. Len - 1);
            Chunk_OK : Boolean;
         begin
            Draw_Chunk (Buf, Chunk_OK);
            if not Chunk_OK then
               pragma Warnings (GNATprove, Off, "statement has no effect");
               pragma Warnings (GNATprove, Off, "*is set by*");
               Sanitize (Buf);
               pragma Warnings (GNATprove, On, "*is set by*");
               pragma Warnings (GNATprove, On, "statement has no effect");
               Scrub_Byte_Seq (Output);
               OK := False;
               return;
            end if;
            Output (Pos .. Last) := Buf;
            pragma Warnings (GNATprove, Off, "statement has no effect");
            pragma Warnings (GNATprove, Off, "*is set by*");
            Sanitize (Buf);
            pragma Warnings (GNATprove, On, "*is set by*");
            pragma Warnings (GNATprove, On, "statement has no effect");
         end;
         exit when Last = Output'Last;
         Pos := Last + 1;
      end loop;
   end Random;

   procedure Random (Output : out Byte_Seq) is
      OK : Boolean;
   begin
      Random (Output, OK);
      if not OK then
         null;
      end if;
   end Random;

   procedure Shutdown is
   begin
      Gen.Stop;
   end Shutdown;

   function Status return RBG_Status is (Gen.Current);
   function Reseeds return Natural is (Gen.Reseed_Count);
   function Entropy_OSR return Natural is (Gen.Source_OSR);
   function Entropy_Resets return Natural is (Gen.Source_Resets);

end SPARKTLS.RBG;
