--  Post-Quantum TLS 1.3 Client + Server Code Example (in-memory, sans-I/O)
--
--  Demonstrates a complete Pure Post-Quantum TLS 1.3 workflow using SPARKTLS:
--    1. Initializing FIPS mode and stateless ticket encryption keys
--    2. Loading an ML-DSA server certificate/key and ML-DSA trust anchor
--    3. Configuring both client and server with PQ_Policy (default: PQ_Pure_Only)
--    4. Driving the sans-I/O TLS 1.3 handshake + inspecting negotiated PQ state
--    5. Exchanging encrypted application data
--    6. Resuming a second session via TLS 1.3 PSK (psk_dhe_ke) while preserving
--       pure post-quantum authentication provenance
--
--  Quick start:
--    bin/sparktls_cli create pki for localhost in /tmp/pq-demo
--    bin/examples/tls_pqc_demo /tmp/pq-demo/server.crt /tmp/pq-demo/server.key /tmp/pq-demo/ca.crt
--
--  Usage:
--    tls_pqc_demo <server.crt> <server.key> <ca.crt> [--policy=preferred|required|pure]

with Ada.Calendar;
with Ada.Calendar.Formatting;
with Ada.Command_Line;
with Ada.Text_IO;             use Ada.Text_IO;
with Interfaces;              use Interfaces;
with SPARKNaCl;               use SPARKNaCl;
with SPARKTLS;                use SPARKTLS;
with SPARKTLS.Client;
with SPARKTLS.Server;
with SPARKTLS.Credentials;
with SPARKTLS.Ticket_Keys;
with X509;
with Entropy_Random;
with Client_Pool;
with Server_Pool;

procedure TLS_PQC_Demo is

   function Current_Time return X509.Date_Time is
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
      Ada.Calendar.Formatting.Split (Now, Y, Mo, D, Hr, Mn, Sc, SS, Time_Zone => 0);
      return (Year => Y, Month => Mo, Day => D, Hour => Hr, Minute => Mn, Second => Sc);
   end Current_Time;

   --  Pump buffered TLS ciphertext from Src to Dst in chunks (sans-I/O bridge).
   procedure Relay (Src : in out Session; Dst : in out Session) is
      Wire : Byte_Seq (0 .. 16383);
      N, Fed : N32;
   begin
      loop
         Drain_Ciphertext (Src, Wire, N);
         exit when N = 0;
         declare
            Pos : N32 := 0;
         begin
            while Pos < N loop
               Feed_Ciphertext (Dst, Wire (Pos .. N - 1), Fed);
               exit when Fed = 0;
               Pos := Pos + Fed;
            end loop;
         end;
      end loop;
   end Relay;

   --  Drive client and server until both reach Connected (or either fails).
   procedure Run_Handshake
     (Cli : in out Client_Session;
      Srv : in out Server_Session;
      OK  : out Boolean)
   is
      C_Res, S_Res : Action;
   begin
      OK := False;
      for Round in 1 .. 64 loop
         SPARKTLS.Client.Advance (Cli, Client_Pool.Handshakes, C_Res);
         Relay (Cli, Srv);
         if C_Res = Error_Alert then
            Put_Line ("  Client error: " & Last_Error (Cli)'Image);
            return;
         end if;

         SPARKTLS.Server.Advance (Srv, Server_Pool.Handshakes, S_Res);
         Relay (Srv, Cli);
         if S_Res = Error_Alert then
            Put_Line ("  Server error: " & Last_Error (Srv)'Image);
            return;
         end if;

         if State (Cli) = Connected and then State (Srv) = Connected
           and then Output_Pending (Cli) = 0 and then Output_Pending (Srv) = 0
           and then Input_Available (Cli) = 0 and then Input_Available (Srv) = 0
         then
            --  Deliver post-handshake NewSessionTicket from server to client.
            for Extra in 1 .. 4 loop
               SPARKTLS.Server.Advance (Srv, Server_Pool.Handshakes, S_Res);
               Relay (Srv, Cli);
               SPARKTLS.Client.Advance (Cli, Client_Pool.Handshakes, C_Res);
            end loop;
            OK := True;
            return;
         end if;
      end loop;
      Put_Line ("  Handshake did not converge");
   end Run_Handshake;

   procedure Print_Status (Tag : String; S : Session) is
   begin
      Put_Line ("  " & Tag & ":");
      Put_Line ("    KEX group    : " & Get_Key_Exchange_Group (S)'Image);
      Put_Line ("    Sig scheme   : " & Get_Signature_Scheme (S)'Image);
      Put_Line ("    Post-quantum : " & Is_Post_Quantum (S)'Image);
      Put_Line ("    Pure PQ      : " & Is_Pure_Post_Quantum (S)'Image);
   end Print_Status;

   Policy : Post_Quantum_Policy := PQ_Pure_Only;
   Id     : aliased Identity;
   Store  : aliased Trust_Store;
   Id_OK, Store_OK, HS_OK : Boolean;

   Cli_Cfg, Srv_Cfg : Config;
   Cli              : Client_Session;
   Srv              : Server_Session;
   Ticket           : Session_Ticket;
   Msg              : constant String := "Hello over Pure Post-Quantum TLS 1.3!";
   Msg_B            : Byte_Seq (0 .. Msg'Length - 1);
   Plain            : Byte_Seq (0 .. 1023);
   Written, Plain_N : N32;
   Act              : Action;

begin
   if Ada.Command_Line.Argument_Count < 3 then
      Put_Line ("Usage: tls_pqc_demo <server.crt> <server.key> <ca.crt> [--policy=preferred|required|pure]");
      Ada.Command_Line.Set_Exit_Status (2);
      return;
   end if;

   for I in 4 .. Ada.Command_Line.Argument_Count loop
      declare
         Arg : constant String := Ada.Command_Line.Argument (I);
      begin
         if Arg = "--policy=preferred" then
            Policy := PQ_Preferred;
         elsif Arg = "--policy=required" then
            Policy := PQ_Required;
         elsif Arg = "--policy=pure" then
            Policy := PQ_Pure_Only;
         else
            Put_Line ("Unknown option: " & Arg);
            Ada.Command_Line.Set_Exit_Status (2);
            return;
         end if;
      end;
   end loop;

   --  1. Initialize FIPS module (self-tests + DRBG) and stateless ticket keys.
   Entropy_Random.Init (Mode => FIPS);
   SPARKTLS.Ticket_Keys.Initialize (Clock => Current_Time'Unrestricted_Access);

   --  2. Load ML-DSA server certificate/private key and CA trust anchor.
   SPARKTLS.Credentials.Load_Identity
     (Id, Ada.Command_Line.Argument (1), Ada.Command_Line.Argument (2), Id_OK);
   if not Id_OK then
      Put_Line ("Failed to load server identity");
      Ada.Command_Line.Set_Exit_Status (1);
      return;
   end if;

   SPARKTLS.Credentials.Load_Trust_Store
     (Store, Ada.Command_Line.Argument (3), Store_OK);
   if not Store_OK then
      Put_Line ("Failed to load CA trust store");
      Ada.Command_Line.Set_Exit_Status (1);
      return;
   end if;

   Put_Line ("=== SPARKTLS Post-Quantum TLS 1.3 Demo (policy: " & Policy'Image & ") ===");

   --  3. Configure client and server with matching PQ_Policy.
   Cli_Cfg.Server_Name.Data (1 .. 9) := "localhost";
   Cli_Cfg.Server_Name.Len           := 9;
   Cli_Cfg.Trust                     := Store'Unchecked_Access;
   Cli_Cfg.Versions                  := TLS_1_3_Only;
   Cli_Cfg.Offer_Post_Quantum        := True;
   Cli_Cfg.PQ_Policy                 := Policy;
   Cli_Cfg.Get_Time                  := Current_Time'Unrestricted_Access;

   Srv_Cfg.Local          := Id'Unchecked_Access;
   Srv_Cfg.Versions       := TLS_1_3_Only;
   Srv_Cfg.PQ_Policy      := Policy;
   Srv_Cfg.Get_Time       := Current_Time'Unrestricted_Access;
   Srv_Cfg.Get_Active_TEK := SPARKTLS.Ticket_Keys.Get_Active_TEK'Access;
   Srv_Cfg.Get_TEK_By_Id  := SPARKTLS.Ticket_Keys.Get_TEK_By_Id'Access;

   Cli := SPARKTLS.Client.Configure (Cli_Cfg, Client_Pool.Handshakes);
   Srv := SPARKTLS.Server.Configure (Srv_Cfg, Server_Pool.Handshakes);

   --  4. Run full PQ handshake and inspect negotiated parameters.
   Put_Line ("-- Handshake 1: Full TLS 1.3 Handshake --");
   Run_Handshake (Cli, Srv, HS_OK);
   if not HS_OK then
      Drop (Cli, Client_Pool.Handshakes);
      Drop (Srv, Server_Pool.Handshakes);
      Ada.Command_Line.Set_Exit_Status (1);
      return;
   end if;
   Print_Status ("Client", Cli);
   Print_Status ("Server", Srv);

   --  5. Send encrypted application data client -> server.
   for I in Msg'Range loop
      Msg_B (N32 (I - Msg'First)) := Character'Pos (Msg (I));
   end loop;
   Write_Plaintext (Cli, Msg_B, Written);
   Relay (Cli, Srv);
   for Step in 1 .. 8 loop
      SPARKTLS.Server.Advance (Srv, Server_Pool.Handshakes, Act);
      exit when Act = Plaintext_Ready or else Act = Need_Input or else Act = Error_Alert;
   end loop;
   Read_Plaintext (Srv, Plain, Plain_N);

   declare
      Recv : String (1 .. Natural (Plain_N));
   begin
      for I in Recv'Range loop
         Recv (I) := Character'Val (Plain (N32 (I - 1)));
      end loop;
      Put_Line ("  Server received: """ & Recv & """");
      if Recv /= Msg then
         Put_Line ("  ERROR: decrypted payload mismatch!");
         Drop (Cli, Client_Pool.Handshakes);
         Drop (Srv, Server_Pool.Handshakes);
         Ada.Command_Line.Set_Exit_Status (1);
         return;
      end if;
   end;

   --  Capture the stateless NewSessionTicket (sealing PQ auth provenance).
   if SPARKTLS.Client.Has_Session_Ticket (Cli) then
      Ticket := SPARKTLS.Client.Get_Session_Ticket (Cli);
   end if;

   Drop (Cli, Client_Pool.Handshakes);
   Drop (Srv, Server_Pool.Handshakes);

   --  6. Second connection: TLS 1.3 PSK resumption preserving PQ provenance.
   if Ticket.Valid then
      Put_Line ("-- Handshake 2: TLS 1.3 PSK Resumption --");
      Cli_Cfg.Resume_Ticket := Ticket;
      Cli := SPARKTLS.Client.Configure (Cli_Cfg, Client_Pool.Handshakes);
      Srv := SPARKTLS.Server.Configure (Srv_Cfg, Server_Pool.Handshakes);

      Run_Handshake (Cli, Srv, HS_OK);
      if not HS_OK then
         Drop (Cli, Client_Pool.Handshakes);
         Drop (Srv, Server_Pool.Handshakes);
         Ada.Command_Line.Set_Exit_Status (1);
         return;
      end if;
      Put_Line ("  Resumed      : " & SPARKTLS.Client.Was_Resumed (Cli)'Image);
      Print_Status ("Client (PSK)", Cli);
      Print_Status ("Server (PSK)", Srv);

      Drop (Cli, Client_Pool.Handshakes);
      Drop (Srv, Server_Pool.Handshakes);
   end if;

   Put_Line ("PASS: Post-Quantum TLS 1.3 demo completed.");
end TLS_PQC_Demo;
