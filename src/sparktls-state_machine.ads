--  SPARKTLS.State_Machine
--  Pure scalar TLS 1.2 / TLS 1.3 handshake and record-layer state-machine
--  transition oracle and encryption-level guard.
--
--  Deliberately depends on ZERO Session_Type components so every protocol
--  ordering, version-isolation, HRR-uniqueness, terminal-absorption, and
--  epoch-boundary invariant is stated and proved directly in milliseconds.
--
--  Covers all four protocol flows:
--    * Role_Client x TLS_1_3 (full, mTLS, PSK resume, HRR)
--    * Role_Server x TLS_1_3 (full, mTLS, PSK resume, HRR)
--    * Role_Client x TLS_1_2 (full, mTLS, RFC 5077 abbreviated resume)
--    * Role_Server x TLS_1_2 (full, mTLS, RFC 5077 abbreviated resume)

package SPARKTLS.State_Machine
  with SPARK_Mode => On
is

   --  RFC 8446 5 / RFC 5246 6.1 encryption epoch is declared as
   --  SPARKTLS.Encryption_Level so Session can carry Enc_Level directly.

   --  Protocol events routed through the state machine.
   type HS_Event is
     (Ev_Client_Hello,
      Ev_Server_Hello,
      Ev_Hello_Retry_Request,
      Ev_Encrypted_Extensions,
      Ev_Certificate_Request,
      Ev_Certificate,
      Ev_Certificate_Status,   --  TLS 1.2 only (RFC 6066 8)
      Ev_Server_Key_Exchange,  --  TLS 1.2 only
      Ev_Server_Hello_Done,    --  TLS 1.2 only
      Ev_Client_Key_Exchange,  --  TLS 1.2 only
      Ev_Certificate_Verify,
      Ev_Finished,
      Ev_Change_Cipher_Spec,
      Ev_New_Session_Ticket,
      Ev_Key_Update,           --  TLS 1.3 only (RFC 8446 4.6.3)
      Ev_Application_Data,
      Ev_Close_Notify,
      Ev_Fatal_Alert);

   --  Compact per-handshake context needed to decide legal transitions.
   type Transition_Context is record
      Role                  : TLS_Role    := Role_Client;
      Version               : TLS_Version := TLS_1_3;
      PSK_Resumed           : Boolean     := False;
      HRR_Done              : Boolean     := False;
      Cert_Requested        : Boolean     := False;
      Expecting_Cert_Status : Boolean     := False;
      Client_Cert_Present   : Boolean     := False;
   end record;

   type Step_Result is record
      Allowed    : Boolean          := False;
      Next_State : Connection_State := Error_State;
      Next_Level : Encryption_Level := Level_Initial;
   end record;

   --  Single pure transition oracle for all four protocol flows.
   function Step
     (From  : Connection_State;
      Event : HS_Event;
      Level : Encryption_Level;
      Ctx   : Transition_Context) return Step_Result
   with Global => null;

   --  Epoch-boundary and ordering guard: accepts a transition iff the pure
   --  oracle allows it AND (whenever the encryption level changes) the
   --  handshake reassembly buffer is completely empty (RFC 8446 5.1 /
   --  RFC 5246 7.1: handshake messages MUST NOT span a key change).
   procedure Guard_Transition
     (From       : in     Connection_State;
      Event      : in     HS_Event;
      Level      : in out Encryption_Level;
      Ctx        : in     Transition_Context;
      Reasm_Used : in     N32;
      Next       :    out Connection_State;
      OK         :    out Boolean)
   with
     Global => null,
     Post   =>
       (if OK
        then
          Step (From, Event, Level'Old, Ctx).Allowed
          and then Next = Step (From, Event, Level'Old, Ctx).Next_State
          and then Level = Step (From, Event, Level'Old, Ctx).Next_Level
          and then (if Level /= Level'Old then Reasm_Used = 0)
          and then (if Event /= Ev_Fatal_Alert then Next /= Error_State)
          and then (if Next = Closing then From in Connected | Closing)
          and then (if From /= Connected and then Next = Connected
                    then Event = Ev_Finished
                         and then Level = Level_Application
                         and then From in Wait_Server_Finished
                                        | Client_Finished_Sent
                                        | Wait_Client_Finished)
        else
          Next = Error_State
          and then Level = Level'Old)
       and then (if From in Connected | Closing
                    and then Event = Ev_Close_Notify
                    and then Level'Old = Level_Application
                    and then Ctx.Version in TLS_1_2 | TLS_1_3
                 then OK
                      and then Next = (if From = Connected then Closing else Closed)
                      and then Level = Level_Application);

   ----------------------------------------------------------------------------
   --  Standalone formally proved protocol security lemmas
   ----------------------------------------------------------------------------

   --  RFC 8446 5.1 / 4.6: In TLS 1.3, every handshake/post-handshake message
   --  is accepted ONLY at its mandated encryption level:
   --    * CH / SH / HRR             -> Level_Initial only
   --    * EE / CR / Cert / CV / Fin -> Level_Handshake only
   --    * NST / KeyUpdate / AppData -> Level_Application only
   procedure Lemma_Level_Matches_RFC8446
     (From  : Connection_State;
      Event : HS_Event;
      Level : Encryption_Level;
      Ctx   : Transition_Context)
   with
     Ghost,
     Global => null,
     Pre    => Ctx.Version = TLS_1_3
               and then Step (From, Event, Level, Ctx).Allowed,
     Post   =>
       (if Event in Ev_Client_Hello | Ev_Server_Hello | Ev_Hello_Retry_Request
        then Level = Level_Initial)
       and then
       (if Event in Ev_Encrypted_Extensions
                  | Ev_Certificate_Request
                  | Ev_Certificate
                  | Ev_Certificate_Verify
                  | Ev_Finished
        then Level = Level_Handshake)
       and then
       (if Event in Ev_New_Session_Ticket | Ev_Key_Update | Ev_Application_Data
        then Level = Level_Application);

   --  RFC 8446 4.1.4: A second HelloRetryRequest is strictly forbidden.
   procedure Lemma_No_Second_HRR
     (From  : Connection_State;
      Level : Encryption_Level;
      Ctx   : Transition_Context)
   with
     Ghost,
     Global => null,
     Pre    => Ctx.HRR_Done,
     Post   => not Step (From, Ev_Hello_Retry_Request, Level, Ctx).Allowed;

   --  Strict version isolation: TLS 1.2-only messages never fire in TLS 1.3;
   --  TLS 1.3-only messages never fire in TLS 1.2.
   procedure Lemma_No_Cross_Version_Event
     (From  : Connection_State;
      Event : HS_Event;
      Level : Encryption_Level;
      Ctx   : Transition_Context)
   with
     Ghost,
     Global => null,
     Pre    => Ctx.Version in TLS_1_2 | TLS_1_3
               and then Step (From, Event, Level, Ctx).Allowed,
     Post   =>
       (if Ctx.Version = TLS_1_3
        then Event not in Ev_Server_Key_Exchange
                        | Ev_Server_Hello_Done
                        | Ev_Client_Key_Exchange
                        | Ev_Certificate_Status)
       and then
       (if Ctx.Version = TLS_1_2
        then Event not in Ev_Encrypted_Extensions
                        | Ev_Hello_Retry_Request
                        | Ev_Key_Update);

   --  Terminal states (Closed, Error_State) are strictly absorbing: no event
   --  can resurrect a closed or errored session.
   procedure Lemma_Terminal_States_Absorbing
     (From  : Connection_State;
      Event : HS_Event;
      Level : Encryption_Level;
      Ctx   : Transition_Context)
   with
     Ghost,
     Global => null,
     Pre    => From in Closed | Error_State,
     Post   => not Step (From, Event, Level, Ctx).Allowed;

   --  RFC 8446 5 / RFC 5246 7.1: ChangeCipherSpec is strictly rejected in
   --  Idle, Connected, Closing, Closed, and Error_State.
   procedure Lemma_CCS_Only_In_Handshake
     (From  : Connection_State;
      Level : Encryption_Level;
      Ctx   : Transition_Context)
   with
     Ghost,
     Global => null,
     Pre    => From in Idle | Connected | Closing | Closed | Error_State,
     Post   => not Step (From, Ev_Change_Cipher_Spec, Level, Ctx).Allowed;

   --  Authentication ordering: no pre-Finished state can ever jump directly
   --  into Connected. Only Ev_Finished from a Finished-waiting/sent state
   --  establishes Connected.
   procedure Lemma_No_Direct_Jump_To_Connected
     (From  : Connection_State;
      Event : HS_Event;
      Level : Encryption_Level;
      Ctx   : Transition_Context)
   with
     Ghost,
     Global => null,
     Pre    => From /= Connected
               and then Step (From, Event, Level, Ctx).Allowed
               and then Step (From, Event, Level, Ctx).Next_State = Connected,
     Post   => Event = Ev_Finished
               and then From in Wait_Server_Finished
                              | Client_Finished_Sent
                              | Wait_Client_Finished;

end SPARKTLS.State_Machine;
