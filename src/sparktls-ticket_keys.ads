--  SPARKTLS.Ticket_Keys (formerly Session_Cache, from the session-ID era):
--  reference thread-safe ticket-encryption-key ring behind the Config
--  callbacks Get_Active_TEK / Get_TEK_By_Id.
--
--  Session resumption is stateless (RFC 5077): the server seals each PSK and
--  its metadata into the ticket itself under a ticket-encryption key (TEK).
--  SPARKTLS holds no ticket storage -- Config carries the key callbacks
--  (Get_Active_TEK / Get_TEK_By_Id) and the application supplies them. That
--  keeps the core free of global state and of owning pointers, and leaves
--  concurrency policy where only the application can decide it.
--
--  This package is that decision made for you, for the common case: a
--  single-process server, possibly multi-threaded, that wants resumption to
--  work without writing any of it. It holds KEYS ONLY -- with stateless
--  tickets there is no per-session state anywhere on the server. It is a CHILD package, so the Ada tasking
--  runtime is linked only if you actually reference it -- an embedded caller
--  that leaves the callbacks null pays nothing.
--
--  Usage:
--
--     SPARKTLS.Ticket_Keys.Initialize
--       (Random => My_RNG'Access, Clock => My_Clock'Access);
--
--     SPARKTLS.Server.Configure
--       (S              => S,
--        Local          => Ident'Unchecked_Access,
--        Random         => My_RNG'Access,
--        Get_Active_TEK => SPARKTLS.Ticket_Keys.Get_Active_TEK'Access,
--        Get_TEK_By_Id  => SPARKTLS.Ticket_Keys.Get_TEK_By_Id'Access);
--
--  Call Initialize once at startup. It installs a first ticket key and turns
--  on rotation (every 24h by default); the library itself no longer rotates
--  keys, because it no longer holds them. Before Initialize there is no key,
--  so no tickets (TLS 1.2 or 1.3) are issued and clients do full handshakes.
--
--  DEPLOYMENT SHAPES this does and does not cover:
--
--    * EMBEDDED / single connection at a time  you do not need this. Leave
--      the callbacks null; resumption is disabled and nothing here is linked.
--
--    * MULTI-THREADED, ONE PROCESS  this package. The protected object
--      serialises access, so any number of tasks may drive sessions
--      concurrently against one cache.
--
--    * MULTI-PROCESS / MULTI-NODE / BEHIND A LOAD BALANCER -- supported, and
--      this is the point of stateless tickets: a ticket sealed on one node is
--      opened by any other node that holds the same key ring. Nothing per
--      session is shared; only the TEK ring must be identical everywhere.
--      Two ways: (a) Initialize with Rotation_Interval => 0 and feed every
--      node the same keys via Rotate_TEK from your key source (KMS, Vault,
--      Redis, an orchestrator push); (b) implement the two callbacks
--      directly against that source and do not link this package at all.
--      Rotation rule: distribute a new key to EVERY node before ANY node
--      starts sealing with it, and keep the previous key openable for at
--      least the ticket lifetime (3600 s) plus clock skew -- the key id in
--      the ticket lets Get_TEK_By_Id open tickets sealed under older ring
--      entries. Fetch keys on a background schedule; never block on the
--      handshake path (a miss simply means a full handshake).
--
--  SPARK_Mode is ON here, including the protected object.
--
--  That takes one piece of scaffolding. SPARK refuses to analyse any tasking
--  construct unless the partition commits to a concurrency profile (SPARK RM
--  9(2)), and a protected object is a tasking construct even when the program
--  contains no tasks at all. So proving this unit needs
--
--     pragma Profile (Jorvik);
--     pragma Partition_Elaboration_Policy (Sequential);
--
--  which live in ci/proof.adc and are passed to gnatprove alone, via
--  -cargs -gnatec=. They are deliberately NOT in sparktls.gpr: pragma Profile
--  is partition-wide, so in the project file it would force Ravenscar/Jorvik
--  onto every application linking this library, for the sake of one optional
--  child package. `alr build` therefore never sees them, and consumers get an
--  ordinary protected object with ordinary Ada semantics and no added
--  ordering or runtime cost.
--
--  Be precise about what the proof covers. Absence of runtime errors in the
--  protected bodies -- ranges, indices, overflow -- is profile-independent
--  and holds however the final partition is built. Freedom from data races
--  likewise comes from Ada's protected-object semantics, not from SPARK.
--  What DOES rest on the profile holding at link time is SPARK's
--  scheduling-level reasoning: priority-ceiling correctness and deadlock
--  freedom. A consumer building without Ravenscar/Jorvik does not inherit
--  those two. Since this package has no entries, no delays and no blocking
--  operations, there is nothing here to deadlock on -- but the guarantee is
--  weaker than the rest of the library's, and is stated rather than implied.

with SPARKNaCl;  use SPARKNaCl;
with Interfaces; use Interfaces;

package SPARKTLS.Ticket_Keys
  with SPARK_Mode => On
is

   ----------------------------------------------------------------------
   --  Setup
   ----------------------------------------------------------------------

   --  Seed the key ring and start rotating ticket keys.
   --
   --  Installs a first sealing key immediately, then rotates whenever the
   --  active key reaches Rotation_Interval seconds. Rotation is lazy: the
   --  age is checked when a key is next needed, so there is no timer task
   --  and an idle server does no work. Key generation happens OUTSIDE the
   --  protected object's lock, so a slow CSPRNG cannot stall other tasks.
   --
   --  Rotation is ON BY DEFAULT because a ticket key that never changes
   --  undermines the forward secrecy tickets are supposed to preserve.
   --  Pass Rotation_Interval => 0 to turn it off and drive Rotate_TEK
   --  yourself -- appropriate when keys come from an HSM, or when a fleet
   --  is kept in sync by an orchestrator pushing the same key to every
   --  node (independent per-node rotation would break cross-node resume).
   --
   --  Until this is called there is no key, so no tickets are issued and
   --  clients simply perform full handshakes.
   --
   --  Key material comes from SPARKTLS.RBG, so SPARKTLS.Initialize must have run.
   --  A draw that comes back empty (the generator has latched off)
   --  installs or rotates no key.
   --  NIST SP 800-38D 8.3: with random 96-bit AES-GCM nonces, a single TEK
   --  must not approach the 2**32 birthday collision bound. Enforcing 2**31
   --  as a hard ceiling per TEK guarantees rotation (or fail-closed refusal
   --  under manual rotation / RBG failure) well below the collision bound.
   Max_Seals_Per_TEK : constant Unsigned_64 := 2 ** 31;

   procedure Initialize
     (Clock             : Get_Time_Fn;
      Rotation_Interval : Unsigned_32 := 24 * 3600;
      Max_Seals         : Unsigned_64 := Max_Seals_Per_TEK)
   with Pre => Max_Seals in 1 .. Max_Seals_Per_TEK;

   ----------------------------------------------------------------------
   --  Callbacks  pass these to Configure/Init via 'Access.
   ----------------------------------------------------------------------

   --  The key that seals new tickets. Found => False before any
   --  Rotate_TEK call, or when auto-rotation is enabled and the active key
   --  has expired while the RBG cannot supply a replacement, which simply
   --  means no ticket is issued.
   procedure Get_Active_TEK (Key_ID : out Byte_Seq; TEK : out Byte_Seq; Found : out Boolean)
   with
     Pre  => Key_ID'Length = 4 and then TEK'Length = 32,
     Post =>
       (if not Found
        then (for all I in Key_ID'Range => Key_ID (I) = 0)
             and then (for all I in TEK'Range => TEK (I) = 0)
        else (for some I in TEK'Range => TEK (I) /= 0));

   --  The key a presented ticket names. Older keys stay usable until they
   --  age out of the ring or are explicitly retired, so tickets issued before
   --  a rotation still resume.
   procedure Get_TEK_By_Id (Key_ID : Byte_Seq; TEK : out Byte_Seq; Found : out Boolean)
   with
     Pre  => TEK'Length = 32,
     Post =>
       (if not Found
        then (for all I in TEK'Range => TEK (I) = 0)
        else Key_ID'Length = 4
             and then (for some I in TEK'Range => TEK (I) /= 0));

   ----------------------------------------------------------------------
   --  Key management  the application's job now, on its own schedule.
   ----------------------------------------------------------------------

   --  Install a new sealing key explicitly. Normally unnecessary when
   --  Initialize enabled rotation; use it for HSM- or orchestrator-supplied
   --  keys, or when Rotation_Interval => 0 puts you in manual control.
   --  The previous keys remain valid for decryption until pushed out of the
   --  ring or retired, so in-flight tickets keep resuming across a rotation.
   --  All-zero New_TEK values are rejected (ignored) so a broken key source
   --  cannot install a known key.
   procedure Rotate_TEK (New_Key_ID : Byte_Seq; New_TEK : Byte_Seq; Now_Secs : Unsigned_64)
   with Pre => New_Key_ID'Length = 4 and then New_TEK'Length = 32;

   --  Explicitly retire and zero any key matching Key_ID. Once retired, the
   --  slot is scrubbed immediately and will not be returned by Get_Active_TEK
   --  or Get_TEK_By_Id.
   procedure Retire_Key (Key_ID : Byte_Seq)
   with Pre => Key_ID'Length = 4;

   --  Retire and zero every key in the ring whose age at Now_Secs is at
   --  least Max_Age seconds (no-op when Max_Age = 0).
   procedure Prune_Expired (Now_Secs : Unsigned_64; Max_Age : Unsigned_64);

   --  Age of the active key in seconds, for callers driving their own
   --  rotation timer. Returns Now_Secs if no key has been installed.
   --
   --  Declared Volatile_Function because it reads state another task may be
   --  changing: two calls can legitimately differ. SPARK callers must bind
   --  the result to a local rather than use it inside a larger expression
   --  (write "A := Active_Key_Age (Now); if A > Limit then", not
   --  "if Active_Key_Age (Now) > Limit then"). That is not a nuisance rule
   --  -- it is the compiler insisting you decide on one observation.
   function Active_Key_Age (Now_Secs : Unsigned_64) return Unsigned_64
   with Volatile_Function;

   --  Number of tickets sealed under the currently active TEK (0 if none).
   function Active_Key_Seal_Count return Unsigned_64
   with Volatile_Function;

   --  Drop every key and clear rotation configuration. Intended for tests
   --  and for shutdown. Zeroes every key in the ring using an anti-DSE
   --  scrub barrier; after Reset, Get_Active_TEK will not auto-rotate until
   --  Initialize is called again.
   procedure Reset;

end SPARKTLS.Ticket_Keys;
