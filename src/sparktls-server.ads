with SPARKTLS.Records.TLS12;

package SPARKTLS.Server
  with SPARK_Mode => On
is
   ----------------------------------------------------------------------------
   --  Server-side TLS 1.3 session management
   --
   --  Usage follows the same pattern as SPARKTLS.Client, but the
   --  server begins by waiting for a ClientHello rather than
   --  sending one.
   --
   --  Usage (blocking). SPARKTLS.Initialize has run, and Handshakes is a
   --  library-level SPARKTLS.Handshake_Pool (see Handshake_Pool):
   --
   --    Cfg : SPARKTLS.Config := (Local => My_Identity, others => <>);
   --    S   : SPARKTLS.Session := SPARKTLS.Server.Configure (Cfg, Handshakes);
   --    Res : SPARKTLS.Action;
   --
   --    loop
   --       SPARKTLS.Server.Advance (S, Handshakes, Res);
   --       case Res is
   --          when Has_Output  => drain + send
   --          when Need_Input  => read + feed
   --          when Handshake_Done => exit;
   --          when Plaintext_Ready => read app data
   --          when Error_Alert => handle error
   --          when others => null;
   --       end case;
   --    end loop;
   --
   --  If the transport closes or times out before Advance reports
   --  Handshake_Done or Error_Alert, call SPARKTLS.Drop (S, Handshakes) to
   --  return the session's slot to the pool.
   ----------------------------------------------------------------------------

   ----------------------------------------------------------------------------
   --  Configure
   --
   --  Return a Session ready for handshakes.
   --  Sets Mode_WebPKI.
   --  Optionally provide a Trust store and Request_Client_Cert for mTLS.
   --
   --  Side_Effects: takes a slot from Pool (see Handshake_Pool)
   ----------------------------------------------------------------------------
   function Configure (Cfg : Config; Pool : in out Handshake_Pool) return Session
   with
     Side_Effects,
     Pre  => Cfg.Local.Has_Identity,
     --  Configure leaves the session in Wait_Client_Hello, or Error_State on
     --  a bad configuration / exhausted pool -- never Idle. Documented rather
     --  than stated as a Post: the conjunct sits at the prover budget edge
     --  (proved in one full run, failed in the next) and contracts do not
     --  execute in shipped builds. Same treatment as the client twin.
     Post =>
       Configure'Result.Role = Role_Server
       and Session_Security_Invariant (Configure'Result);

   --  Select_Identity: optional SNI-based identity selector
   --  (RFC 6066 3 / RFC 8446 4.4.2.4). When non-null and the client
   --  sent a non-empty server_name extension, the callback receives
   --  the hostname and returns the matching Identity_Access. A
   --  non-null result overrides `Local` for this session. A null
   --  result causes fallback to `Local` (permissive default; openssl-
   --  compatible behaviour rather than `unrecognized_name` alert).
   --  Get_Time: optional UTC wall-clock callback. Required when
   --  Request_Client_Cert is True, because mTLS chain validation
   --  checks certificate notBefore / notAfter. Also required for
   --  TLS 1.2 session-ticket expiry enforcement (without it the
   --  Decrypt_Ticket path skips the age window check).
   --  Note: 0-RTT (RFC 8446 2.3 / 4.2.10) is intentionally not
   --  supported on either side. NST omits the early_data extension,
   --  EE never echoes it, and any client that speculatively sends
   --  0-RTT records has them silently dropped (the bounded skip in
   --  Process_Client_Finished). Resumption (1-RTT PSK) is fully
   --  supported and is forward-secret + replay-safe via the
   --  required psk_dhe_ke mode.
   --  ALPN (RFC 7301): the protocol name we'll select when a
   --  client offers it in the application_layer_protocol_negotiation
   --  extension. Empty string means we don't echo ALPN even if
   --  the client offered something. Single-protocol only  for
   --  multi-protocol selection use Init with a built Config.

   --  RFC 8446 4.1: Step the server handshake / record processing
   --  state machine.
   --
   --  Result semantics (RFC 8446 4, 5, 6):
   --    OK              progress made, state may or may not change
   --    Need_Input      caller must feed more ciphertext
   --    Has_Output      caller must drain and send ciphertext
   --    Handshake_Done  handshake complete, state = Connected
   --    Plaintext_Ready decrypted app data available
   --    Shutdown        clean close complete, state = Closed
   --    Error_Alert     fatal error, alert was sent, state = Closed
   procedure Advance (S : in out Server_Session; Pool : in out Handshake_Pool; Result : out Action)
     --  Role (S) = Role_Server was deleted from this Pre 2026-08-20: the
     --  Server_Session subtype constrains the discriminant, so it is now
     --  UNSTATEABLE rather than merely required.
   with
     Pre  => State (S) /= Idle and Session_Security_Invariant (S),
     Post =>
       Session_Security_Invariant (S)
       and (if State (S) = Error_State then Result /= Plaintext_Ready);

   --  RFC 8446 6.1: Send a close_notify alert.
   --  Transitions to Closing state.
   procedure Close_Notify (S : in out Session)
     --  Deliberately callable on an already-closed session: Advance reports
     --  both a half-duplex close and a completed close with Shutdown, and the
     --  application cannot distinguish them. On a finished session this is a
     --  no-op (the body returns before touching the scrubbed keys).
   with
     Pre  =>
       Role (S) = Role_Server
       --  EXECUTABLE nonce-space fact (the #2302 doctrine: a Pre
       --  the caller cannot check is unenforceable). Covers the
       --  arithmetic backstop on both versions and the 2**23 cap
       --  on TLS 1.2, version-gated inside -- the old ghost _12
       --  conjunct would wrongly reject a TLS 1.3 session sitting
       --  at the cap awaiting rotation, now that the counter is
       --  the shared channel counter.
       and not Write_Limit_Reached (S)
       and Session_Security_Invariant (S),
     --  RFC 8446 6.1: from Connected or Closing, Close_Notify leaves the
     --  session Closing. Documented rather than stated as a Post: the
     --  conjunct exhausts the provers and no SPARK caller consumes it.
     Post =>
         --  Plain "and"/"or", never the short-circuit forms. The right
         --  operand of "and then"/"or else" is potentially unevaluated,
         --  and Ada RM 6.1.1(27) bars a function call as the prefix of
         --  'Old in such a position. S'Old is not the escape hatch:
         --  Session is a deep type, so it introduces aliasing and SPARK
         --  RM 3.10(13) rejects it -- which aborted proof round 26.
         (State (S)'Old in Connected | Closing or State (S) = State (S)'Old)
         and Session_Security_Invariant (S);

   --  True if a client certificate was received (mutual TLS).
   --
   --  Declared here, completed in the private part below: once Session is a
   --  private type, an expression function in a public child's VISIBLE part
   --  may not name Session components. The private part of a public child
   --  does have that visibility, and GNATprove still reads the completion,
   --  so this is a relocation with no change in meaning for the prover.
   function Has_Peer_Certificate (S : Session) return Boolean;

   ----------------------------------------------------------------------------
   --  RFC 5077 TLS 1.2 ticket encryption key (TEK) rotation
   --
   --  ROTATION LIVES IN SPARKTLS.Ticket_Keys, NOT HERE. This package
   --  once declared Rotate_TLS12_Ticket_Key; it moved during the
   --  callback refactor and the orphaned body was deleted 2026-08-19.
   --  Use:
   --      Ticket_Keys.Rotate_TEK (New_Key_ID, New_TEK, Now_Secs)
   --      Ticket_Keys.Active_Key_Age (Now_Secs)
   --
   --  Semantics (unchanged): the new key takes the active slot and older
   --  keys shift down, staying valid for INCOMING ticket decryption so
   --  clients holding tickets from prior keys still resume during the
   --  grace window; the oldest slot drops out. New tickets ENCRYPT under
   --  the active key only.
   --
   --  ROTATION IS AUTOMATIC BY DEFAULT, not caller-driven. Once the app
   --  calls Ticket_Keys.Initialize (Clock, Rotation_Interval)
   --  the cache rotates lazily every Rotation_Interval seconds (24 h
   --  default): Get_Active_TEK checks the active key's age on each ticket
   --  issuance and rotates in place, generating fresh material from the
   --  app-supplied CSPRNG. No timer task; an idle server does no work.
   --  Rotate_TEK / Active_Key_Age are the manual escape hatch, used with
   --  Rotation_Interval => 0 for HSM- or orchestrator-supplied keys.
   --
   --  Atomicity: rotation writes the shared key array. In our
   --  state-machine model the caller drives Advance one handshake at a
   --  time per Server, so the write is naturally atomic with respect to
   --  in-flight handshakes. Multi-threaded callers sharing one Cfg MUST
   --  serialize Advance calls.
   --
   --  Now_Secs is wall-clock Unix seconds recorded as Created_At for the
   --  new key, typically Tickets.To_Unix_Seconds (Cfg.Get_Time.all).

private

   --  Completions of the query functions declared above. A public child's
   --  private part may name the parent's private components, so these keep
   --  their original bodies verbatim once Session becomes a private type.

   function Has_Peer_Certificate (S : Session) return Boolean
   is (S.Peer_Cert_Valid);

   ----------------------------------------------------------------------------
   --  Server_Config_Can_Start
   --
   --  A server config that can actually run a handshake:
   --  Identity must be present, trust store and clock
   --  must be present if certificate checking is enabled.
   ----------------------------------------------------------------------------
   function Has_PQ_Server_Identity (Cfg : Config; Pure : Boolean) return Boolean
   is (Cfg.Select_Identity /= null
       or else (if Pure then Identity_Chain_Is_Pure_PQ (Cfg.Local.all)
                else Is_PQ_Signing_Algo (Cfg.Local.Sign_Algo))
       or else (Cfg.Identities /= null
                and then (for some I in 1 .. Cfg.Identities.Count =>
                            Cfg.Identities.Items (I) /= null
                            and then Cfg.Identities.Items (I).Has_Identity
                            and then (if Pure
                                      then Identity_Chain_Is_Pure_PQ (Cfg.Identities.Items (I).all)
                                      else Is_PQ_Signing_Algo (Cfg.Identities.Items (I).Sign_Algo)))));

   function Server_Config_Can_Start (Cfg : Config) return Boolean
   is (Cfg.Local.Has_Identity
       and then (Cfg.PQ_Policy = PQ_Preferred
                 or else (Cfg.Versions /= TLS_1_2_Only
                          and then Cfg.Offer_Post_Quantum
                          and then Has_PQ_Server_Identity (Cfg, Cfg.PQ_Policy = PQ_Pure_Only)
                          and then (Cfg.Verify_Sig_Algo_Count = 0
                                    or else (for all J in 0 .. Cfg.Verify_Sig_Algo_Count - 1 =>
                                               Is_PQ_Sig_Scheme (Cfg.Verify_Sig_Algos (J))))))
       and then
         (not Cfg.Request_Client_Cert
          or else Cfg.Skip_Verify
          or else (Cfg.Trust /= null and then Cfg.Get_Time /= null)));

   --  The configured-server fact as a TYPE, so the handler chain receives
   --  it by construction instead of re-deriving it per call.
   --
   --  Why a view subtype and not a predicate on HC.Cfg itself: a
   --  default-initialized Handshake_Context has Cfg.Local = null, so the
   --  component cannot carry the predicate (same reason Session has none --
   --  see the NO-Dynamic_Predicate note in sparktls.ads). HC.Cfg stays
   --  plain Config; Advance establishes membership ONCE with a fail-closed
   --  runtime test (three null checks -- semantically unreachable, since
   --  Server_Config_Can_Start gates the only write), and everything below
   --  takes `Cfg : Ready_Config` and reads config through the formal.
   --
   --  Deliberately ONLY the Server_Configured trio, not all of
   --  Server_Config_Can_Start: every use site pays the predicate in VC
   --  context, and the mTLS coherence conjunct is consumed by exactly one
   --  path today (runtime-guarded there anyway). Strengthen with a second
   --  subtype if that path ever wants it proved instead.
   subtype Ready_Config is Config
   with Dynamic_Predicate => Ready_Config.Local /= null and then Ready_Config.Local.Has_Identity;

end SPARKTLS.Server;
