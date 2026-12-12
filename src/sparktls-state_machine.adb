package body SPARKTLS.State_Machine
  with SPARK_Mode => On
is

   Reject : constant Step_Result :=
     (Allowed => False, Next_State => Error_State, Next_Level => Level_Initial);

   function Allow
     (Next : Connection_State; Lvl : Encryption_Level) return Step_Result
   is ((Allowed => True, Next_State => Next, Next_Level => Lvl));

   ----------------------------------------------------------------------------
   --  TLS 1.3 Client transitions (expression function so SMT sees exact table)
   ----------------------------------------------------------------------------

   function Step_Client_13
     (From  : Connection_State;
      Event : HS_Event;
      Level : Encryption_Level;
      Ctx   : Transition_Context) return Step_Result
   is
     (case Event is
        when Ev_Fatal_Alert =>
          (if From in Closed | Error_State | Idle then Reject
           else Allow (Error_State, Level)),

        when Ev_Close_Notify =>
          (if From in Connected | Closing and then Level = Level_Application
           then Allow ((if From = Connected then Closing else Closed), Level_Application)
           else Reject),

        when Ev_Client_Hello =>
          (if From in Idle | Client_Hello_Sent and then Level = Level_Initial
           then Allow (Wait_Server_Hello, Level_Initial)
           else Reject),

        when Ev_Hello_Retry_Request =>
          --  RFC 8446 4.1.4: at most one HRR, only while waiting for SH at Initial.
          (if From in Client_Hello_Sent | Wait_Server_Hello
             and then Level = Level_Initial
             and then not Ctx.HRR_Done
           then Allow (Wait_Server_Hello, Level_Initial)
           else Reject),

        when Ev_Server_Hello =>
          (if From in Client_Hello_Sent | Wait_Server_Hello
             and then Level = Level_Initial
           then Allow (Wait_Encrypted_Extensions, Level_Handshake)
           else Reject),

        when Ev_Change_Cipher_Spec =>
          --  RFC 8446 D.4: middlebox compatibility CCS during handshake only.
          (if From in Client_Hello_Sent
                    | Wait_Server_Hello
                    | Wait_Encrypted_Extensions
                    | Wait_Certificate_Request
                    | Wait_Certificate
                    | Wait_Certificate_Verify
                    | Wait_Server_Finished
             and then Level in Level_Initial | Level_Handshake
           then Allow (From, Level)
           else Reject),

        when Ev_Encrypted_Extensions =>
          (if From = Wait_Encrypted_Extensions and then Level = Level_Handshake
           then Allow ((if Ctx.PSK_Resumed then Wait_Server_Finished else Wait_Certificate),
                       Level_Handshake)
           else Reject),

        when Ev_Certificate_Request =>
          --  RFC 8446 4.3.2: optional CR arrives after EE, before server Certificate,
          --  only on full (non-PSK) handshakes and at most once.
          (if From = Wait_Certificate
             and then Level = Level_Handshake
             and then not Ctx.PSK_Resumed
             and then not Ctx.Cert_Requested
           then Allow (Wait_Certificate, Level_Handshake)
           else Reject),

        when Ev_Certificate =>
          (if From in Wait_Certificate_Request | Wait_Certificate
             and then Level = Level_Handshake
             and then not Ctx.PSK_Resumed
           then Allow (Wait_Certificate_Verify, Level_Handshake)
           else Reject),

        when Ev_Certificate_Verify =>
          (if From = Wait_Certificate_Verify
             and then Level = Level_Handshake
             and then not Ctx.PSK_Resumed
           then Allow (Wait_Server_Finished, Level_Handshake)
           else Reject),

        when Ev_Finished =>
          (if From = Wait_Server_Finished and then Level = Level_Handshake
           then Allow (Client_Finished_Sent, Level_Handshake)
           elsif From = Client_Finished_Sent and then Level = Level_Handshake
           then Allow (Connected, Level_Application)
           else Reject),

        when Ev_New_Session_Ticket | Ev_Key_Update =>
          (if From in Connected | Closing and then Level = Level_Application
           then Allow (From, Level_Application)
           else Reject),

        when Ev_Application_Data =>
          (if From = Connected and then Level = Level_Application
           then Allow (Connected, Level_Application)
           else Reject),

        when Ev_Certificate_Status
           | Ev_Server_Key_Exchange
           | Ev_Server_Hello_Done
           | Ev_Client_Key_Exchange =>
          Reject);

   ----------------------------------------------------------------------------
   --  TLS 1.3 Server transitions
   ----------------------------------------------------------------------------

   function Step_Server_13
     (From  : Connection_State;
      Event : HS_Event;
      Level : Encryption_Level;
      Ctx   : Transition_Context) return Step_Result
   is
     (case Event is
        when Ev_Fatal_Alert =>
          (if From in Closed | Error_State | Idle then Reject
           else Allow (Error_State, Level)),

        when Ev_Close_Notify =>
          (if From in Connected | Closing and then Level = Level_Application
           then Allow ((if From = Connected then Closing else Closed), Level_Application)
           else Reject),

        when Ev_Client_Hello =>
          (if From = Wait_Client_Hello and then Level = Level_Initial
           then Allow (Server_Hello_Sent, Level_Handshake)
           elsif From = Wait_Client_Hello_Retry
             and then Level = Level_Initial
             and then Ctx.HRR_Done
           then Allow (Server_Hello_Sent, Level_Handshake)
           else Reject),

        when Ev_Hello_Retry_Request =>
          --  Server emits HRR at most once from Wait_Client_Hello (never from retry).
          (if From = Wait_Client_Hello
             and then Level = Level_Initial
             and then not Ctx.HRR_Done
           then Allow (Wait_Client_Hello_Retry, Level_Initial)
           else Reject),

        when Ev_Server_Hello =>
          (if From in Wait_Client_Hello | Wait_Client_Hello_Retry
             and then Level = Level_Initial
           then Allow (Server_Hello_Sent, Level_Handshake)
           else Reject),

        when Ev_Change_Cipher_Spec =>
          --  RFC 8446 D.4: client middlebox CCS before client Finished.
          (if From in Wait_Client_Hello_Retry
                    | Server_Hello_Sent
                    | Wait_Client_Certificate
                    | Wait_Client_Cert_Verify
                    | Wait_Client_Finished
             and then Level in Level_Initial | Level_Handshake
           then Allow (From, Level)
           else Reject),

        when Ev_Certificate =>
          (if From = Wait_Client_Certificate
             and then Level = Level_Handshake
             and then Ctx.Cert_Requested
             and then not Ctx.PSK_Resumed
           then Allow ((if Ctx.Client_Cert_Present
                        then Wait_Client_Cert_Verify
                        else Wait_Client_Finished),
                       Level_Handshake)
           else Reject),

        when Ev_Certificate_Verify =>
          (if From = Wait_Client_Cert_Verify
             and then Level = Level_Handshake
             and then Ctx.Cert_Requested
             and then Ctx.Client_Cert_Present
             and then not Ctx.PSK_Resumed
           then Allow (Wait_Client_Finished, Level_Handshake)
           else Reject),

        when Ev_Finished =>
          (if From = Server_Hello_Sent and then Level = Level_Handshake
           then Allow ((if Ctx.Cert_Requested and then not Ctx.PSK_Resumed
                        then Wait_Client_Certificate
                        else Wait_Client_Finished),
                       Level_Handshake)
           elsif From = Wait_Client_Finished and then Level = Level_Handshake
           then Allow (Connected, Level_Application)
           else Reject),

        when Ev_Key_Update =>
          (if From in Connected | Closing and then Level = Level_Application
           then Allow (From, Level_Application)
           else Reject),

        when Ev_Application_Data =>
          (if From = Connected and then Level = Level_Application
           then Allow (Connected, Level_Application)
           else Reject),

        when Ev_Encrypted_Extensions
           | Ev_Certificate_Request
           | Ev_New_Session_Ticket
           | Ev_Certificate_Status
           | Ev_Server_Key_Exchange
           | Ev_Server_Hello_Done
           | Ev_Client_Key_Exchange =>
          Reject);

   ----------------------------------------------------------------------------
   --  TLS 1.2 Client transitions
   ----------------------------------------------------------------------------

   function Step_Client_12
     (From  : Connection_State;
      Event : HS_Event;
      Level : Encryption_Level;
      Ctx   : Transition_Context) return Step_Result
   is
     (case Event is
        when Ev_Fatal_Alert =>
          (if From in Closed | Error_State | Idle then Reject
           else Allow (Error_State, Level)),

        when Ev_Close_Notify =>
          (if From in Connected | Closing and then Level = Level_Application
           then Allow ((if From = Connected then Closing else Closed), Level_Application)
           else Reject),

        when Ev_Client_Hello =>
          (if From in Idle | Client_Hello_Sent and then Level = Level_Initial
           then Allow (Wait_Server_Hello, Level_Initial)
           else Reject),

        when Ev_Server_Hello =>
          (if From in Client_Hello_Sent | Wait_Server_Hello
             and then Level = Level_Initial
           then Allow (Wait_Server_Finished, Level_Initial)
           else Reject),

        when Ev_Certificate
           | Ev_Server_Key_Exchange
           | Ev_Certificate_Request
           | Ev_Server_Hello_Done =>
          (if From = Wait_Server_Finished
             and then Level = Level_Initial
             and then not Ctx.PSK_Resumed
           then Allow (Wait_Server_Finished, Level_Initial)
           else Reject),

        when Ev_Certificate_Status =>
          (if From = Wait_Server_Finished
             and then Level = Level_Initial
             and then not Ctx.PSK_Resumed
             and then Ctx.Expecting_Cert_Status
           then Allow (Wait_Server_Finished, Level_Initial)
           else Reject),

        when Ev_New_Session_Ticket =>
          --  RFC 5077 3.3: TLS 1.2 NST arrives in plaintext just before server CCS.
          (if From = Wait_Server_Finished and then Level = Level_Initial
           then Allow (Wait_Server_Finished, Level_Initial)
           else Reject),

        when Ev_Change_Cipher_Spec =>
          --  RFC 5246 7.1: server CCS switches peer read keys to Level_Application.
          (if From = Wait_Server_Finished and then Level = Level_Initial
           then Allow (Wait_Server_Finished, Level_Application)
           else Reject),

        when Ev_Finished =>
          (if From = Wait_Server_Finished and then Level = Level_Application
           then Allow (Connected, Level_Application)
           else Reject),

        when Ev_Application_Data =>
          (if From = Connected and then Level = Level_Application
           then Allow (Connected, Level_Application)
           else Reject),

        when Ev_Encrypted_Extensions
           | Ev_Hello_Retry_Request
           | Ev_Key_Update
           | Ev_Client_Key_Exchange
           | Ev_Certificate_Verify =>
          Reject);

   ----------------------------------------------------------------------------
   --  TLS 1.2 Server transitions
   ----------------------------------------------------------------------------

   function Step_Server_12
     (From  : Connection_State;
      Event : HS_Event;
      Level : Encryption_Level;
      Ctx   : Transition_Context) return Step_Result
   is
     (case Event is
        when Ev_Fatal_Alert =>
          (if From in Closed | Error_State | Idle then Reject
           else Allow (Error_State, Level)),

        when Ev_Close_Notify =>
          (if From in Connected | Closing and then Level = Level_Application
           then Allow ((if From = Connected then Closing else Closed), Level_Application)
           else Reject),

        when Ev_Client_Hello =>
          (if From = Wait_Client_Hello and then Level = Level_Initial
           then Allow ((if Ctx.PSK_Resumed
                        then Wait_Client_Finished
                        else Server_Hello_Sent),
                       Level_Initial)
           else Reject),

        when Ev_Server_Hello =>
          (if From = Server_Hello_Sent and then Level = Level_Initial
           then Allow ((if Ctx.Cert_Requested and then not Ctx.PSK_Resumed
                        then Wait_Client_Certificate
                        else Wait_Client_Finished),
                       Level_Initial)
           else Reject),

        when Ev_Certificate =>
          (if From = Wait_Client_Certificate
             and then Level = Level_Initial
             and then Ctx.Cert_Requested
             and then not Ctx.PSK_Resumed
           then Allow ((if Ctx.Client_Cert_Present
                        then Wait_Client_Cert_Verify
                        else Wait_Client_Finished),
                       Level_Initial)
           else Reject),

        when Ev_Client_Key_Exchange =>
          (if From in Wait_Client_Cert_Verify | Wait_Client_Finished
             and then Level = Level_Initial
             and then not Ctx.PSK_Resumed
           then Allow (From, Level_Initial)
           else Reject),

        when Ev_Certificate_Verify =>
          (if From = Wait_Client_Cert_Verify
             and then Level = Level_Initial
             and then Ctx.Cert_Requested
             and then Ctx.Client_Cert_Present
             and then not Ctx.PSK_Resumed
           then Allow (Wait_Client_Finished, Level_Initial)
           else Reject),

        when Ev_Change_Cipher_Spec =>
          (if From = Wait_Client_Finished and then Level = Level_Initial
           then Allow (Wait_Client_Finished, Level_Application)
           else Reject),

        when Ev_Finished =>
          (if From = Wait_Client_Finished and then Level = Level_Application
           then Allow (Connected, Level_Application)
           else Reject),

        when Ev_Application_Data =>
          (if From = Connected and then Level = Level_Application
           then Allow (Connected, Level_Application)
           else Reject),

        when Ev_Encrypted_Extensions
           | Ev_Hello_Retry_Request
           | Ev_Key_Update
           | Ev_Certificate_Request
           | Ev_Certificate_Status
           | Ev_Server_Key_Exchange
           | Ev_Server_Hello_Done
           | Ev_New_Session_Ticket =>
          Reject);

   ----------------------------------------------------------------------------
   --  Public oracle and guard
   ----------------------------------------------------------------------------

   function Step
     (From  : Connection_State;
      Event : HS_Event;
      Level : Encryption_Level;
      Ctx   : Transition_Context) return Step_Result
   is
     (if From in Closed | Error_State then Reject
      else
        (case Ctx.Version is
           when TLS_1_3 =>
             (if Ctx.Role = Role_Client
              then Step_Client_13 (From, Event, Level, Ctx)
              else Step_Server_13 (From, Event, Level, Ctx)),
           when TLS_1_2 =>
             (if Ctx.Role = Role_Client
              then Step_Client_12 (From, Event, Level, Ctx)
              else Step_Server_12 (From, Event, Level, Ctx)),
           when TLS_Undetermined =>
             (if Event = Ev_Fatal_Alert and then From /= Idle
              then Allow (Error_State, Level)
              elsif Ctx.Role = Role_Client
                and then Event = Ev_Client_Hello
                and then From in Idle | Client_Hello_Sent
                and then Level = Level_Initial
              then Allow (Wait_Server_Hello, Level_Initial)
              elsif Ctx.Role = Role_Server
                and then Event = Ev_Client_Hello
                and then From = Wait_Client_Hello
                and then Level = Level_Initial
              then Allow (Server_Hello_Sent, Level_Initial)
              else Reject)));

   procedure Guard_Transition
     (From       : in     Connection_State;
      Event      : in     HS_Event;
      Level      : in out Encryption_Level;
      Ctx        : in     Transition_Context;
      Reasm_Used : in     N32;
      Next       :    out Connection_State;
      OK         :    out Boolean)
   is
      R : constant Step_Result := Step (From, Event, Level, Ctx);
   begin
      if not R.Allowed then
         Next := Error_State;
         OK   := False;
         return;
      end if;

      --  RFC 8446 5.1 / RFC 5246 7.1: a handshake message MUST NOT span an
      --  encryption-level change. Refuse any epoch transition while residual
      --  bytes remain in the handshake reassembly buffer.
      if R.Next_Level /= Level and then Reasm_Used /= 0 then
         Next := Error_State;
         OK   := False;
         return;
      end if;

      Level := R.Next_Level;
      Next  := R.Next_State;
      OK    := True;
   end Guard_Transition;

   ----------------------------------------------------------------------------
   --  Ghost protocol security lemmas
   ----------------------------------------------------------------------------

   procedure Lemma_Level_Matches_RFC8446
     (From  : Connection_State;
      Event : HS_Event;
      Level : Encryption_Level;
      Ctx   : Transition_Context)
   is
      pragma Unreferenced (From, Event, Level, Ctx);
   begin
      null;
   end Lemma_Level_Matches_RFC8446;

   procedure Lemma_No_Second_HRR
     (From  : Connection_State;
      Level : Encryption_Level;
      Ctx   : Transition_Context)
   is
      pragma Unreferenced (From, Level, Ctx);
   begin
      null;
   end Lemma_No_Second_HRR;

   procedure Lemma_No_Cross_Version_Event
     (From  : Connection_State;
      Event : HS_Event;
      Level : Encryption_Level;
      Ctx   : Transition_Context)
   is
      pragma Unreferenced (From, Event, Level, Ctx);
   begin
      null;
   end Lemma_No_Cross_Version_Event;

   procedure Lemma_Terminal_States_Absorbing
     (From  : Connection_State;
      Event : HS_Event;
      Level : Encryption_Level;
      Ctx   : Transition_Context)
   is
      pragma Unreferenced (From, Event, Level, Ctx);
   begin
      null;
   end Lemma_Terminal_States_Absorbing;

   procedure Lemma_CCS_Only_In_Handshake
     (From  : Connection_State;
      Level : Encryption_Level;
      Ctx   : Transition_Context)
   is
      pragma Unreferenced (From, Level, Ctx);
   begin
      null;
   end Lemma_CCS_Only_In_Handshake;

   procedure Lemma_No_Direct_Jump_To_Connected
     (From  : Connection_State;
      Event : HS_Event;
      Level : Encryption_Level;
      Ctx   : Transition_Context)
   is
      pragma Unreferenced (From, Event, Level, Ctx);
   begin
      null;
   end Lemma_No_Direct_Jump_To_Connected;

end SPARKTLS.State_Machine;
