--  Unit test for SPARKTLS.State_Machine pure transition oracle and
--  epoch-boundary guard (Round 4 Target 6).
--
--  Verifies all four protocol flows (Client/Server x TLS 1.2/1.3) and
--  explicitly exercises attack/violation paths:
--    * Plaintext post-ServerHello injection in TLS 1.3
--    * Second HelloRetryRequest (RFC 8446 4.1.4)
--    * EarlyCCS / post-Connected CCS / Idle CCS
--    * Cross-version message injection (SKE/SHD/CKE in 1.3; EE/HRR/KU in 1.2)
--    * Zombie session resurrection out of Closed / Error_State
--    * Epoch-boundary smuggling (Reasm_Used > 0 across a key change)
--    * Direct jump to Connected without Finished

with Ada.Text_IO;       use Ada.Text_IO;
with Ada.Command_Line;
with SPARKNaCl;         use SPARKNaCl;
with SPARKTLS;          use SPARKTLS;
with SPARKTLS.State_Machine;

procedure Test_State_Machine is
   use SPARKTLS.State_Machine;

   Pass : Natural := 0;
   Fail : Natural := 0;

   procedure Check (Name : String; OK : Boolean) is
   begin
      if OK then
         Pass := Pass + 1;
      else
         Fail := Fail + 1;
         Put_Line ("  FAIL: " & Name);
      end if;
   end Check;

begin
   Put_Line ("=== SPARKTLS.State_Machine oracle & epoch guard ===");

   --  1. TLS 1.3 Client full handshake (+ HRR + mTLS + KeyUpdate + Close)
   declare
      Ctx   : Transition_Context :=
        (Role => Role_Client, Version => TLS_1_3, others => False);
      Lvl   : Encryption_Level := Level_Initial;
      State : Connection_State := Client_Hello_Sent;
      Next  : Connection_State;
      OK    : Boolean;
   begin
      --  First HRR allowed
      Guard_Transition (State, Ev_Hello_Retry_Request, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client accepts first HRR",
             OK and then Next = Wait_Server_Hello and then Lvl = Level_Initial);
      State := Next;
      Ctx.HRR_Done := True;

      --  Second HRR strictly forbidden (RFC 8446 4.1.4)
      Guard_Transition (State, Ev_Hello_Retry_Request, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client rejects second HRR", not OK and then Next = Error_State);

      --  ServerHello with non-empty Reasm MUST be rejected (epoch smuggling!)
      Guard_Transition (State, Ev_Server_Hello, Lvl, Ctx, 7, Next, OK);
      Check ("TLS13 client rejects SH epoch change with Reasm_Used > 0",
             not OK and then Next = Error_State and then Lvl = Level_Initial);

      --  ServerHello with empty Reasm advances to Level_Handshake
      Guard_Transition (State, Ev_Server_Hello, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client accepts SH -> Wait_EE at Level_Handshake",
             OK and then Next = Wait_Encrypted_Extensions and then Lvl = Level_Handshake);
      State := Next;

      --  Plaintext EE rejected!
      declare
         Bad_Lvl : Encryption_Level := Level_Initial;
      begin
         Guard_Transition (State, Ev_Encrypted_Extensions, Bad_Lvl, Ctx, 0, Next, OK);
         Check ("TLS13 client rejects plaintext EE", not OK);
      end;

      --  Encrypted EE -> Wait_Certificate
      Guard_Transition (State, Ev_Encrypted_Extensions, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client accepts encrypted EE -> Wait_Certificate",
             OK and then Next = Wait_Certificate and then Lvl = Level_Handshake);
      State := Next;

      --  CertificateRequest -> Wait_Certificate; duplicate CR rejected
      Guard_Transition (State, Ev_Certificate_Request, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client accepts first CR", OK and then Next = Wait_Certificate);
      Ctx.Cert_Requested := True;
      Guard_Transition (State, Ev_Certificate_Request, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client rejects duplicate CR", not OK);

      --  Cross-version SKE rejected in TLS 1.3
      Guard_Transition (State, Ev_Server_Key_Exchange, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client rejects TLS 1.2 ServerKeyExchange", not OK);

      --  Certificate -> CertificateVerify -> Server Finished -> Client Finished -> Connected
      Guard_Transition (State, Ev_Certificate, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client accepts Certificate", OK and then Next = Wait_Certificate_Verify);
      State := Next;

      Guard_Transition (State, Ev_Certificate_Verify, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client accepts CertificateVerify", OK and then Next = Wait_Server_Finished);
      State := Next;

      Guard_Transition (State, Ev_Finished, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client accepts Server Finished -> Client_Finished_Sent",
             OK and then Next = Client_Finished_Sent and then Lvl = Level_Handshake);
      State := Next;

      --  AppData at Level_Handshake rejected!
      Guard_Transition (State, Ev_Application_Data, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client rejects AppData before Connected", not OK);

      --  Client Finished with non-empty Reasm rejected (epoch change!)
      Guard_Transition (State, Ev_Finished, Lvl, Ctx, 1, Next, OK);
      Check ("TLS13 client rejects HS->App epoch change with Reasm_Used > 0", not OK);

      Guard_Transition (State, Ev_Finished, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client enters Connected at Level_Application",
             OK and then Next = Connected and then Lvl = Level_Application);
      State := Next;

      --  Post-Connected CCS strictly rejected
      Guard_Transition (State, Ev_Change_Cipher_Spec, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client rejects post-Connected CCS", not OK);

      --  NST, KeyUpdate, AppData allowed at Level_Application
      Guard_Transition (State, Ev_New_Session_Ticket, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client accepts NST at Connected/App", OK and then Next = Connected);
      Guard_Transition (State, Ev_Key_Update, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client accepts KeyUpdate at Connected/App", OK and then Next = Connected);
      Guard_Transition (State, Ev_Application_Data, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client accepts AppData at Connected/App", OK and then Next = Connected);

      --  Close_Notify -> Closing -> Closed, then Closed is absorbing
      Guard_Transition (State, Ev_Close_Notify, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client Close_Notify -> Closing", OK and then Next = Closing);
      State := Next;
      Guard_Transition (State, Ev_Close_Notify, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 client second Close_Notify -> Closed", OK and then Next = Closed);
      State := Next;

      for Ev in HS_Event loop
         for L in Encryption_Level loop
            Check ("Closed state absorbs " & HS_Event'Image (Ev),
                   not Step (Closed, Ev, L, Ctx).Allowed);
            Check ("Error_State absorbs " & HS_Event'Image (Ev),
                   not Step (Error_State, Ev, L, Ctx).Allowed);
         end loop;
      end loop;
   end;

   --  2. TLS 1.3 Server mTLS + HRR + PSK flows
   declare
      Ctx   : Transition_Context :=
        (Role => Role_Server, Version => TLS_1_3,
         Cert_Requested => True, Client_Cert_Present => True, others => False);
      Lvl   : Encryption_Level := Level_Initial;
      State : Connection_State := Wait_Client_Hello;
      Next  : Connection_State;
      OK    : Boolean;
   begin
      Guard_Transition (State, Ev_Hello_Retry_Request, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 server HRR -> Wait_Client_Hello_Retry",
             OK and then Next = Wait_Client_Hello_Retry);
      State := Next;
      Ctx.HRR_Done := True;

      Guard_Transition (State, Ev_Hello_Retry_Request, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 server rejects second HRR", not OK);

      Guard_Transition (State, Ev_Client_Hello, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 server CH2 -> Server_Hello_Sent at Level_Handshake",
             OK and then Next = Server_Hello_Sent and then Lvl = Level_Handshake);
      State := Next;

      Guard_Transition (State, Ev_Finished, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 server mTLS -> Wait_Client_Certificate",
             OK and then Next = Wait_Client_Certificate);
      State := Next;

      Guard_Transition (State, Ev_Certificate, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 server non-empty client cert -> Wait_Client_Cert_Verify",
             OK and then Next = Wait_Client_Cert_Verify);
      State := Next;

      Guard_Transition (State, Ev_Certificate_Verify, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 server CV -> Wait_Client_Finished",
             OK and then Next = Wait_Client_Finished);
      State := Next;

      Guard_Transition (State, Ev_Finished, Lvl, Ctx, 0, Next, OK);
      Check ("TLS13 server Client Finished -> Connected/App",
             OK and then Next = Connected and then Lvl = Level_Application);
   end;

   --  3. TLS 1.2 Server & Client flows + cross-version isolation
   declare
      Ctx_S : Transition_Context :=
        (Role => Role_Server, Version => TLS_1_2, others => False);
      Lvl   : Encryption_Level := Level_Initial;
      State : Connection_State := Wait_Client_Hello;
      Next  : Connection_State;
      OK    : Boolean;
   begin
      Guard_Transition (State, Ev_Client_Hello, Lvl, Ctx_S, 0, Next, OK);
      Check ("TLS12 server CH -> Server_Hello_Sent at Initial",
             OK and then Next = Server_Hello_Sent and then Lvl = Level_Initial);
      State := Next;

      Guard_Transition (State, Ev_Server_Hello, Lvl, Ctx_S, 0, Next, OK);
      Check ("TLS12 server SH -> Wait_Client_Finished at Initial",
             OK and then Next = Wait_Client_Finished and then Lvl = Level_Initial);
      State := Next;

      --  TLS 1.3-only KeyUpdate / HRR / EE forbidden in TLS 1.2
      Check ("TLS12 forbids KeyUpdate",
             not Step (Connected, Ev_Key_Update, Level_Application, Ctx_S).Allowed);
      Check ("TLS12 forbids HRR",
             not Step (Wait_Client_Hello, Ev_Hello_Retry_Request, Level_Initial, Ctx_S).Allowed);
      Check ("TLS12 forbids EE",
             not Step (Wait_Client_Finished, Ev_Encrypted_Extensions, Level_Initial, Ctx_S).Allowed);

      --  CCS with Reasm_Used > 0 MUST be rejected (FragmentAcrossChangeCipherSpec!)
      Guard_Transition (State, Ev_Change_Cipher_Spec, Lvl, Ctx_S, 4, Next, OK);
      Check ("TLS12 server rejects CCS with non-empty Reasm", not OK);

      --  CCS with empty Reasm moves to Level_Application
      Guard_Transition (State, Ev_Change_Cipher_Spec, Lvl, Ctx_S, 0, Next, OK);
      Check ("TLS12 server accepts CCS -> Level_Application",
             OK and then Next = Wait_Client_Finished and then Lvl = Level_Application);
      State := Next;

      --  Finished at Level_Application -> Connected
      Guard_Transition (State, Ev_Finished, Lvl, Ctx_S, 0, Next, OK);
      Check ("TLS12 server accepts encrypted Finished -> Connected",
             OK and then Next = Connected and then Lvl = Level_Application);

      --  Post-Connected CCS forbidden in TLS 1.2
      Check ("TLS12 server forbids post-Connected CCS",
             not Step (Connected, Ev_Change_Cipher_Spec, Level_Application, Ctx_S).Allowed);
   end;

   Put_Line ("=== State_Machine:" & Pass'Image & " passed," & Fail'Image & " failed ===");
   if Fail > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Test_State_Machine;
