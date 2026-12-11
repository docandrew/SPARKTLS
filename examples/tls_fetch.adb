--  tls_fetch - a toy curl/wget built on SPARKTLS
--
--  Usage:
--    tls_fetch https://example.com
--    tls_fetch https://example.com/path
--    tls_fetch https://example.com:8443/path
--
--  Performs a TLS 1.3 handshake, sends an HTTP/1.1 GET request,
--  and prints the response to stdout.

with Ada.Command_Line;
with Ada.Exceptions;
with Ada.Streams;                use Ada.Streams;
with Ada.Text_IO;                use Ada.Text_IO;
with Interfaces;                 use Interfaces;

with SPARKNaCl;                  use SPARKNaCl;

with SPARKTLS;                   use SPARKTLS;
with SPARKTLS.Client;
with SPARKTLS.Credentials;
with SPARKTLS.Revocation;
with Ada.Streams.Stream_IO;
with SPARKTLS.System_Roots;
with Client_Pool;
with Entropy_Random;

with X509;
with Ada.Calendar;
with Ada.Calendar.Formatting;
with GNAT.Sockets;               use GNAT.Sockets;

procedure TLS_Fetch is

   --  Clock callback for certificate validation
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
      --  Ada.Calendar.Split works in package Calendar's implementation-
      --  defined (local) time zone, RM 9.6. X.509 notBefore/notAfter are
      --  UTC, so a local split shifts every validity comparison by the
      --  host's UTC offset. Formatting.Split with Time_Zone => 0 is the
      --  UTC one.
      Ada.Calendar.Formatting.Split
        (Now, Y, Mo, D, Hr, Mn, Sc, SS, Time_Zone => 0);
      return (Year   => Y,
              Month  => Mo,
              Day    => D,
              Hour   => Hr,
              Minute => Mn,
              Second => Sc);
   end Current_Time;

   --  Simple URL parser for https://host[:port][/path]
   procedure Parse_URL
     (URL      : in     String;
      Host     :    out String;
      Host_Len :    out Natural;
      Port     :    out GNAT.Sockets.Port_Type;
      Path     :    out String;
      Path_Len :    out Natural;
      OK       :    out Boolean)
   is
      Pos : Natural;
      Host_Start : Natural;
      Host_End   : Natural;
   begin
      Host     := (others => ' ');
      Host_Len := 0;
      Port     := 443;
      Path     := (others => ' ');
      Path_Len := 0;
      OK       := False;

      --  Must start with "https://"
      if URL'Length < 9 then
         return;
      end if;

      if URL (URL'First .. URL'First + 7) /= "https://" then
         Put_Line ("Error: only https:// URLs are supported");
         return;
      end if;

      Host_Start := URL'First + 8;

      --  Find end of host (: or / or end of string)
      Host_End := Host_Start;
      while Host_End <= URL'Last and then
            URL (Host_End) /= ':' and then
            URL (Host_End) /= '/'
      loop
         Host_End := Host_End + 1;
      end loop;
      Host_End := Host_End - 1;

      Host_Len := Host_End - Host_Start + 1;
      if Host_Len = 0 or Host_Len > Host'Length then
         Put_Line ("Error: invalid hostname");
         return;
      end if;
      Host (Host'First .. Host'First + Host_Len - 1) :=
         URL (Host_Start .. Host_End);

      Pos := Host_End + 1;

      --  Optional port
      if Pos <= URL'Last and then URL (Pos) = ':' then
         Pos := Pos + 1;
         declare
            Port_Start : constant Natural := Pos;
            Port_Val   : Natural := 0;
         begin
            while Pos <= URL'Last and then URL (Pos) in '0' .. '9' loop
               Port_Val := Port_Val * 10 +
                  Character'Pos (URL (Pos)) - Character'Pos ('0');
               Pos := Pos + 1;
            end loop;
            if Pos = Port_Start or Port_Val > 65535 then
               Put_Line ("Error: invalid port");
               return;
            end if;
            Port := GNAT.Sockets.Port_Type (Port_Val);
         end;
      end if;

      --  Path (everything from / onwards, or "/" if none)
      if Pos <= URL'Last and then URL (Pos) = '/' then
         Path_Len := URL'Last - Pos + 1;
         if Path_Len > Path'Length then
            Path_Len := Path'Length;
         end if;
         Path (Path'First .. Path'First + Path_Len - 1) :=
            URL (Pos .. Pos + Path_Len - 1);
      else
         Path (Path'First) := '/';
         Path_Len := 1;
      end if;

      OK := True;
   end Parse_URL;

   --  Convert a String to Byte_Seq
   function To_Bytes (S : String) return Byte_Seq is
      Result : Byte_Seq (0 .. N32 (S'Length) - 1);
   begin
      for I in S'Range loop
         Result (N32 (I - S'First)) := Byte (Character'Pos (S (I)));
      end loop;
      return Result;
   end To_Bytes;

   --  Read raw TLS bytes from the socket and feed them to the session.
   --  Maintains a small pending buffer so bytes left over when Feed_Ciphertext
   --  only accepts part of a read are never dropped.
   Pending_Buf : Byte_Seq (0 .. 16644) := (others => 0);
   Pending_Pos : N32 := 0;
   Pending_Len : N32 := 0;

   procedure Read_Record
     (Sock    : GNAT.Sockets.Socket_Type;
      S       : in out Session;
      Done    :    out Boolean)
   is
      Raw  : Stream_Element_Array (1 .. 4096);
      Last : Stream_Element_Offset;
      Fed  : N32;
   begin
      Done := False;
      if Pending_Pos < Pending_Len then
         SPARKTLS.Feed_Ciphertext
           (S, Pending_Buf (Pending_Pos .. Pending_Len - 1), Fed);
         Pending_Pos := Pending_Pos + Fed;
         if Pending_Pos >= Pending_Len then
            Pending_Pos := 0;
            Pending_Len := 0;
         end if;
         if Fed > 0 then
            return;
         end if;
      end if;

      GNAT.Sockets.Receive_Socket (Sock, Raw, Last);
      if Last < Raw'First then
         Done := True;
         return;
      end if;
      declare
         Count : constant N32 := N32 (Last - Raw'First + 1);
      begin
         for I in N32 range 0 .. Count - 1 loop
            Pending_Buf (I) :=
              Byte (Raw (Raw'First + Stream_Element_Offset (I)));
         end loop;
         Pending_Pos := 0;
         Pending_Len := Count;
         SPARKTLS.Feed_Ciphertext
           (S, Pending_Buf (0 .. Pending_Len - 1), Fed);
         Pending_Pos := Fed;
         if Pending_Pos >= Pending_Len then
            Pending_Pos := 0;
            Pending_Len := 0;
         end if;
      end;
   exception
      when others =>
         Done := True;
   end Read_Record;

   --  Session and config
   S   : SPARKTLS.Client_Session;
   Res : SPARKTLS.Action;

   --  Network I/O buffer
   Net_Buf : Byte_Seq (0 .. 16644);   --  5-byte header + 2^14 + 256 (RFC 8446 5.2)
   N       : N32;

   --  URL components
   Host     : String (1 .. 255) := (others => ' ');
   Host_Len : Natural;
   Port     : GNAT.Sockets.Port_Type;
   Path     : String (1 .. 4096) := (others => ' ');
   Path_Len : Natural;
   URL_OK   : Boolean;

   --  Socket
   Sock    : GNAT.Sockets.Socket_Type;
   Channel : Stream_Access;
   Addr    : GNAT.Sockets.Sock_Addr_Type;

   --  Trust store (loaded from OS)
   Roots      : aliased SPARKTLS.Trust_Store;
   Root_Count : Natural := 0;
   Roots_OK   : Boolean := False;

   --  Revocation checking (--revocation=off|soft|hard, --crl <der>)
   Rev_Policy   : SPARKTLS.Revocation_Policy := SPARKTLS.Soft_Fail;
   CRL_Args     : array (1 .. 8) of Natural := (others => 0);
   CRL_Arg_Cnt  : Natural := 0;
   CRLs         : aliased SPARKTLS.CRL_Store;
   Have_CRL     : Boolean := False;

   --  Raw bytes of a file, heap-allocated (the CRL store keeps a pointer).
   function Read_File_Bytes (Path : String) return SPARKTLS.CRL_Bytes_Access is
      package SIO renames Ada.Streams.Stream_IO;
      File : SIO.File_Type;
   begin
      SIO.Open (File, SIO.In_File, Path);
      declare
         Size : constant Natural := Natural (SIO.Size (File));
         Raw  : Ada.Streams.Stream_Element_Array (1 .. Ada.Streams.Stream_Element_Offset (Size));
         Last : Ada.Streams.Stream_Element_Offset;
         Out_B : constant SPARKTLS.CRL_Bytes_Access :=
           new X509.Byte_Seq'(0 .. X509.N32 (Size) - 1 => 0);
      begin
         SIO.Read (File, Raw, Last);
         SIO.Close (File);
         declare
            B : X509.Byte_Seq (0 .. X509.N32 (Size) - 1);
         begin
            for I in B'Range loop
               B (I) := X509.Byte (Raw (Ada.Streams.Stream_Element_Offset (I) + 1));
            end loop;
            return new X509.Byte_Seq'(B);
         end;
      end;
   end Read_File_Bytes;

   --  Output control
   Verbose      : Boolean := False;
   Headers_Only : Boolean := False;
   Insecure     : Boolean := False;
   Use_RFC5280  : Boolean := False;
   Algorithms   : SPARKTLS.FIPS_Mode := SPARKTLS.FIPS;
   PQ_Policy    : SPARKTLS.Post_Quantum_Policy := SPARKTLS.PQ_Preferred;
   Recv_Timeout : Duration := 10.0;
   Timeout_Arg  : Natural := 0;
   URL_Arg      : Natural := 0;
   CAFile_Arg   : Natural := 0;

begin
   --  Parse arguments
   for I in 1 .. Ada.Command_Line.Argument_Count loop
      declare
         Arg : constant String := Ada.Command_Line.Argument (I);
      begin
         if Arg = "-v" or Arg = "--verbose" then
            Verbose := True;
         elsif Arg = "-I" or Arg = "--head" then
            Headers_Only := True;
         elsif Arg = "-k" or Arg = "--insecure" then
            Insecure := True;
         elsif (Arg = "--cafile" or else Arg = "--ca") and I < Ada.Command_Line.Argument_Count then
            CAFile_Arg := I + 1;
         elsif CAFile_Arg = I then
            null;  --  consumed by --cafile/--ca
         elsif Arg = "--rfc5280" then
            Use_RFC5280 := True;
         elsif Arg = "--non-fips" then
            Algorithms := SPARKTLS.Non_FIPS;
         elsif Arg = "--timeout" and I < Ada.Command_Line.Argument_Count then
            Timeout_Arg := I + 1;
         elsif Timeout_Arg = I then
            begin
               Recv_Timeout := Duration'Value (Arg);
            exception
               when others =>
                  Put_Line (Standard_Error, "Error: invalid --timeout value: " & Arg);
                  Ada.Command_Line.Set_Exit_Status (2);
                  return;
            end;
         elsif Arg = "--pq=preferred" then
            PQ_Policy := SPARKTLS.PQ_Preferred;
         elsif Arg = "--pq=required" then
            PQ_Policy := SPARKTLS.PQ_Required;
         elsif Arg = "--pq=pure" then
            PQ_Policy := SPARKTLS.PQ_Pure_Only;
         elsif Arg = "--revocation=off" then
            Rev_Policy := SPARKTLS.Ignore;
         elsif Arg = "--revocation=soft" then
            Rev_Policy := SPARKTLS.Soft_Fail;
         elsif Arg = "--revocation=hard" then
            Rev_Policy := SPARKTLS.Hard_Fail;
         elsif Arg = "--crl" and I < Ada.Command_Line.Argument_Count then
            if CRL_Arg_Cnt < CRL_Args'Last then
               CRL_Arg_Cnt := CRL_Arg_Cnt + 1;
               CRL_Args (CRL_Arg_Cnt) := I + 1;
            end if;
         elsif CRL_Arg_Cnt > 0 and then CRL_Args (CRL_Arg_Cnt) = I then
            null;  --  consumed by --crl
         elsif Arg'Length > 0 and then Arg (Arg'First) = '-' then
            Put_Line (Standard_Error, "Error: unrecognized or incomplete option: " & Arg);
            Ada.Command_Line.Set_Exit_Status (2);
            return;
         elsif Arg'Length > 0 then
            URL_Arg := I;
         end if;
      end;
   end loop;

   --  After parsing: --non-fips starts the module in Non_FIPS mode.
   Entropy_Random.Init (Mode => Algorithms);

   if URL_Arg = 0 then
      Put_Line ("Usage: tls_fetch [-v] [-I] [-k] [--cafile <pem>] [--pq=preferred|required|pure] <https://...>");
      Put_Line ("  -v, --verbose   Show handshake details");
      Put_Line ("  -I, --head      Show response headers only");
      Put_Line ("  -k, --insecure  Skip certificate verification");
      Put_Line ("  --cafile <pem>  Use specific CA certificate file (alias: --ca)");
      Put_Line ("  --pq=preferred|required|pure  Post-quantum policy (default preferred)");
      Put_Line ("  --non-fips      Also negotiate ChaCha20 and X25519");
      Put_Line ("  --revocation=off|soft|hard  Revocation policy (default soft)");
      Put_Line ("  --crl <der>     Attach a DER CRL for revocation checking (repeatable)");
      return;
   end if;

   Parse_URL (Ada.Command_Line.Argument (URL_Arg),
              Host, Host_Len, Port, Path, Path_Len, URL_OK);

   if not URL_OK then
      Ada.Command_Line.Set_Exit_Status (2);
      return;
   end if;

   declare
      Hostname : constant String := Host (1 .. Host_Len);
      Pathstr  : constant String := Path (1 .. Path_Len);
   begin
      --  These go into the request line verbatim: refuse anything that
      --  could split or forge a header.
      if (for some C of String'(Hostname & Pathstr) =>
            Character'Pos (C) < 33 or else Character'Pos (C) > 126)
      then
         Put_Line (Standard_Error, "Error: control characters or spaces in URL");
         Ada.Command_Line.Set_Exit_Status (2);
         return;
      end if;
      if Verbose then
         Put_Line ("* Host: " & Hostname);
         Put_Line ("* Port:" & Port'Image);
         Put_Line ("* Path: " & Pathstr);
      end if;

      null;  --  TLS configured below after TCP connect

      --  DNS resolve
      if Verbose then
         Put_Line ("* Resolving " & Hostname & "...");
      end if;

      GNAT.Sockets.Initialize;

      declare
         Host_Entry : constant GNAT.Sockets.Host_Entry_Type :=
            GNAT.Sockets.Get_Host_By_Name (Hostname);
      begin
         Addr := (Family => GNAT.Sockets.Family_Inet,
                  Addr   => GNAT.Sockets.Addresses (Host_Entry, 1),
                  Port   => Port);
      end;

      if Verbose then
         Put_Line ("* Connecting to " &
            GNAT.Sockets.Image (Addr) & "...");
      end if;

      --  TCP connect
      GNAT.Sockets.Create_Socket (Socket => Sock);
      GNAT.Sockets.Set_Socket_Option
        (Socket => Sock,
         Level  => GNAT.Sockets.Socket_Level,
         Option => (Name    => GNAT.Sockets.Receive_Timeout,
                    Timeout => Recv_Timeout));
      GNAT.Sockets.Connect_Socket (Socket => Sock, Server => Addr);

      Channel := GNAT.Sockets.Stream (Sock);

      if Verbose then
         Put_Line ("* Connected.");
      end if;

      --  Load trust roots (unless -k)
      if not Insecure then
         if CAFile_Arg > 0 then
            --  Load specific CA file
            SPARKTLS.Credentials.Load_Trust_Store
              (Roots, Ada.Command_Line.Argument (CAFile_Arg), Roots_OK);
            Root_Count := Roots.Root_Count;
         else
            --  Load system root CAs
            SPARKTLS.System_Roots.Load (Roots, Root_Count, Roots_OK);
         end if;
         if Verbose then
            Put_Line ("* Loaded" & Root_Count'Image & " root CAs");
         end if;
         if not Roots_OK then
            Put_Line
              (Standard_Error,
               "Error: failed to load trust roots; use --cafile or --insecure");
            Ada.Command_Line.Set_Exit_Status (1);
            SPARKTLS.Drop (S, Client_Pool.Handshakes);
            GNAT.Sockets.Close_Socket (Sock);
            return;
         end if;
      end if;

      --  Optional CRLs (in the order given)
      for K in 1 .. CRL_Arg_Cnt loop
         declare
            OK : Boolean;
         begin
            SPARKTLS.Revocation.Add_CRL
              (CRLs, Read_File_Bytes (Ada.Command_Line.Argument (CRL_Args (K))), OK);
            Have_CRL := Have_CRL or OK;
            if Verbose then
               Put_Line ("* CRL " & (if OK then "attached" else "REJECTED"));
            end if;
         end;
      end loop;

      --  TLS handshake
      S := SPARKTLS.Client.Configure
        ((Server_Name => SPARKTLS.To_Name (Hostname),
          Revocation  => Rev_Policy,
          CRLs        => (if Have_CRL then CRLs'Unchecked_Access else null),
          Trust       => (if Insecure or not Roots_OK
                          then null
                          else Roots'Unchecked_Access),
          Get_Time    => Current_Time'Unrestricted_Access,
          Verify_Mode => (if Use_RFC5280
                          then SPARKTLS.Mode_RFC5280
                          else SPARKTLS.Mode_WebPKI),
          Skip_Verify          => Insecure,
          Skip_Hostname_Verify => Insecure,
          Algorithms           => Algorithms,
          PQ_Policy   => PQ_Policy,
          others      => <>), Client_Pool.Handshakes);

      Handshake : loop
         SPARKTLS.Client.Advance (S, Client_Pool.Handshakes, Res);

         case Res is
            when SPARKTLS.Has_Output =>
               SPARKTLS.Drain_Ciphertext (S, Net_Buf, N);
               if N > 0 then
                  Byte_Seq'Write (Channel, Net_Buf (0 .. N - 1));
               end if;
               --  A queued fatal alert: report the error that caused it
               --  now. Calling Advance again in Error_State only yields
               --  a generic Internal_Error.
               if SPARKTLS.State (S) = SPARKTLS.Error_State then
                  Put_Line ("TLS error: " & SPARKTLS.Describe (SPARKTLS.Last_Error (S)));
                  Ada.Command_Line.Set_Exit_Status (1);
                  SPARKTLS.Drop (S, Client_Pool.Handshakes);
                  GNAT.Sockets.Close_Socket (Sock);
                  return;
               end if;

            when SPARKTLS.Need_Input =>
               declare
                  Done : Boolean;
               begin
                  Read_Record (Sock, S, Done);
                  if Done then
                     Put_Line ("Error: connection closed during handshake");
            Ada.Command_Line.Set_Exit_Status (1);
                     SPARKTLS.Drop (S, Client_Pool.Handshakes);
                     GNAT.Sockets.Close_Socket (Sock);
                     return;
                  end if;
               end;

            when SPARKTLS.Handshake_Done =>
               if Verbose then
                  case SPARKTLS.Get_Version (S) is
                     when SPARKTLS.TLS_1_3 => Put ("* TLS 1.3 handshake complete (");
                     when SPARKTLS.TLS_1_2 => Put ("* TLS 1.2 handshake complete (");
                     when SPARKTLS.TLS_Undetermined =>
                        Put ("* TLS handshake complete (");
                  end case;
                  case Negotiated_Suite (S) is
                     when SPARKTLS.Wire_Suite_AES_128_GCM_SHA256 =>
                        Put ("TLS_AES_128_GCM_SHA256");
                     when SPARKTLS.Wire_Suite_CHACHA20_POLY1305_SHA256 =>
                        Put ("TLS_CHACHA20_POLY1305_SHA256");
                     when SPARKTLS.Wire_Suite_AES_256_GCM_SHA384 =>
                        Put ("TLS_AES_256_GCM_SHA384");
                     when SPARKTLS.Wire_Suite_ECDHE_RSA_AES128_GCM_SHA256   => Put ("ECDHE-RSA-AES128-GCM-SHA256");
                     when SPARKTLS.Wire_Suite_ECDHE_RSA_AES256_GCM_SHA384   => Put ("ECDHE-RSA-AES256-GCM-SHA384");
                     when SPARKTLS.Wire_Suite_ECDHE_ECDSA_AES128_GCM_SHA256 => Put ("ECDHE-ECDSA-AES128-GCM-SHA256");
                     when SPARKTLS.Wire_Suite_ECDHE_ECDSA_AES256_GCM_SHA384 => Put ("ECDHE-ECDSA-AES256-GCM-SHA384");
                     when SPARKTLS.Wire_Suite_ECDHE_RSA_CHACHA20_SHA256     => Put ("ECDHE-RSA-CHACHA20-POLY1305");
                     when SPARKTLS.Wire_Suite_ECDHE_ECDSA_CHACHA20_SHA256   => Put ("ECDHE-ECDSA-CHACHA20-POLY1305");
                     when others =>
                        Put ("0x" & Negotiated_Suite (S)'Image);
                  end case;
                  Put_Line (")");
                  declare
                     KEX : constant Maybe_ECDHE_Group := Get_Key_Exchange_Group (S);
                     Sig : constant Maybe_Sig_Scheme := Get_Signature_Scheme (S);
                     KEX_Str : constant String :=
                       (case KEX is
                          when Group_X25519          => "X25519",
                          when Group_Secp256r1       => "secp256r1",
                          when Group_Secp384r1       => "secp384r1",
                          when Group_X25519MLKEM768  => "X25519MLKEM768",
                          when Group_MLKEM768        => "MLKEM768",
                          when Group_MLKEM1024       => "MLKEM1024",
                          when Group_None            => "none");
                     Sig_Str : constant String :=
                       (case Sig is
                          when Sig_MLDSA_44          => "ML-DSA-44",
                          when Sig_MLDSA_65          => "ML-DSA-65",
                          when Sig_MLDSA_87          => "ML-DSA-87",
                          when Sig_Ed25519           => "Ed25519",
                          when Sig_ECDSA_P256_SHA256 => "ECDSA-P256-SHA256",
                          when Sig_ECDSA_P384_SHA384 => "ECDSA-P384-SHA384",
                          when Sig_RSA_PSS_SHA256    => "RSA-PSS-SHA256",
                          when Sig_RSA_PSS_SHA384    => "RSA-PSS-SHA384",
                          when Sig_RSA_PSS_SHA512    => "RSA-PSS-SHA512",
                          when others                => "none");
                     Badge : constant String :=
                       (if Is_Pure_Post_Quantum (S) then " [PURE POST-QUANTUM]"
                        elsif Is_Post_Quantum (S) then " [POST-QUANTUM]"
                        else "");
                  begin
                     Put_Line ("* Key Exchange: " & KEX_Str
                               & ", Peer Auth: " & Sig_Str & Badge);
                  end;
               end if;
               exit Handshake;

            when SPARKTLS.Plaintext_Ready =>
               --  Discard early data during handshake
               SPARKTLS.Read_Plaintext (S, Net_Buf, N);

            when SPARKTLS.Error_Alert =>
               Put_Line ("TLS error: " & SPARKTLS.Describe (SPARKTLS.Last_Error (S)));
                  Ada.Command_Line.Set_Exit_Status (1);
               SPARKTLS.Drop (S, Client_Pool.Handshakes);
               GNAT.Sockets.Close_Socket (Sock);
               return;

            when SPARKTLS.Shutdown =>
               Put_Line ("Error: server closed connection during handshake");
            Ada.Command_Line.Set_Exit_Status (1);
               SPARKTLS.Drop (S, Client_Pool.Handshakes);
               GNAT.Sockets.Close_Socket (Sock);
               return;

            when SPARKTLS.OK =>
               null;
         end case;
      end loop Handshake;

      --  Build and send HTTP/1.1 GET request (post-handshake messages like
      --  NewSessionTicket are processed transparently in Receive_Loop below).
      if State (S) = SPARKTLS.Connected then
         declare
            Request : constant String :=
               "GET " & Pathstr & " HTTP/1.1" & ASCII.CR & ASCII.LF &
               "Host: " & Hostname & ASCII.CR & ASCII.LF &
               "User-Agent: tls_fetch/0.1 (SPARKTLS)" & ASCII.CR & ASCII.LF &
               "Accept: */*" & ASCII.CR & ASCII.LF &
               "Connection: close" & ASCII.CR & ASCII.LF &
               ASCII.CR & ASCII.LF;
            Req_Bytes : constant Byte_Seq := To_Bytes (Request);
            Written   : N32;
         begin
            if Verbose then
               Put_Line ("* Sending HTTP request...");
               declare
                  Lines : constant String := Request;
               begin
                  for I in Lines'Range loop
                     if Lines (I) /= ASCII.CR then
                        if Lines (I) = ASCII.LF then
                           New_Line (Standard_Error);
                        else
                           Put (Standard_Error, Lines (I));
                        end if;
                     end if;
                  end loop;
               end;
            end if;

            SPARKTLS.Write_Plaintext (S, Req_Bytes, Written);
            SPARKTLS.Drain_Ciphertext (S, Net_Buf, N);
            if N > 0 then
               Byte_Seq'Write (Channel, Net_Buf (0 .. N - 1));
            end if;
         end;

         --  Receive and print the HTTP response
         declare
            App_Buf      : Byte_Seq (0 .. 16383);
            App_N        : N32;
            In_Headers   : Boolean := True;
            Done         : Boolean := False;
            --  The peer's close_notify is the only clean end: a TCP close
            --  without it may be a truncation attack on the body.
            Clean_Close  : Boolean := False;
         begin
            Receive_Loop : loop
               exit Receive_Loop when Done;

               --  Read raw TLS bytes from socket
               Read_Record (Sock, S, Done);
               exit Receive_Loop when Done;

               --  Process it
               Process_Loop : loop
                  SPARKTLS.Client.Advance (S, Client_Pool.Handshakes, Res);

                  case Res is
                     when SPARKTLS.Plaintext_Ready =>
                        SPARKTLS.Read_Plaintext (S, App_Buf, App_N);
                        if App_N > 0 then
                           --  Print response bytes
                           for I in N32 range 0 .. App_N - 1 loop
                              declare
                                 C : constant Character :=
                                    Character'Val (App_Buf (I));
                              begin
                                 --  Track header/body boundary
                                 if In_Headers then
                                    Put (C);
                                    --  Detect end of headers (blank line)
                                    if I + 3 <= App_N - 1 and then
                                       App_Buf (I) = 16#0D# and then
                                       App_Buf (I + 1) = 16#0A# and then
                                       App_Buf (I + 2) = 16#0D# and then
                                       App_Buf (I + 3) = 16#0A#
                                    then
                                       In_Headers := False;
                                       --  Print the remaining CRLF
                                       Put (Character'Val (App_Buf (I + 1)));
                                       Put (Character'Val (App_Buf (I + 2)));
                                       Put (Character'Val (App_Buf (I + 3)));

                                       if not Headers_Only then
                                          --  Print rest of this chunk as body
                                          for J in N32 range I + 4 .. App_N - 1 loop
                                             Put (Character'Val (App_Buf (J)));
                                          end loop;
                                       end if;
                                       exit;
                                    end if;
                                 elsif not Headers_Only then
                                    Put (C);
                                 end if;
                              end;
                           end loop;
                        end if;

                     when SPARKTLS.Has_Output =>
                        SPARKTLS.Drain_Ciphertext (S, Net_Buf, N);
                        if N > 0 then
                           Byte_Seq'Write (Channel, Net_Buf (0 .. N - 1));
                        end if;
                        if State (S) = SPARKTLS.Error_State then
                           if Last_Error (S) /= SPARKTLS.No_Error then
                              Put_Line (Standard_Error,
                                 "TLS error: " & SPARKTLS.Describe (SPARKTLS.Last_Error (S)));
                           end if;
                           Ada.Command_Line.Set_Exit_Status (1);
                           Done := True;
                           exit Process_Loop;
                        end if;

                     when SPARKTLS.Shutdown =>
                        Clean_Close := True;
                        Done := True;
                        exit Process_Loop;

                     when SPARKTLS.Error_Alert =>
                        if Last_Error (S) /= SPARKTLS.No_Error then
                           Put_Line (Standard_Error,
                              "TLS error: " & SPARKTLS.Describe (SPARKTLS.Last_Error (S)));
                        end if;
                        Ada.Command_Line.Set_Exit_Status (1);
                        Done := True;
                        exit Process_Loop;

                     when SPARKTLS.Need_Input =>
                        exit Process_Loop;

                     when others =>
                        exit Process_Loop;
                  end case;
               end loop Process_Loop;
            end loop Receive_Loop;
            if not Clean_Close and then State (S) = SPARKTLS.Connected then
               Put_Line (Standard_Error,
                  "Error: connection ended without close_notify; the response may be truncated");
               Ada.Command_Line.Set_Exit_Status (1);
            end if;
         end;

         --  Clean shutdown
         if State (S) = SPARKTLS.Connected then
            SPARKTLS.Client.Close_Notify (S);
            SPARKTLS.Drain_Ciphertext (S, Net_Buf, N);
            if N > 0 then
               begin
                  Byte_Seq'Write (Channel, Net_Buf (0 .. N - 1));
               exception
                  when others => null;
               end;
            end if;
         end if;
      end if;

      SPARKTLS.Drop (S, Client_Pool.Handshakes);

      GNAT.Sockets.Close_Socket (Sock);
   end;

exception
   when E : others =>
      Put_Line (Standard_Error,
         "Fatal: " & Ada.Exceptions.Exception_Message (E));
      Ada.Command_Line.Set_Exit_Status (1);
      begin
         SPARKTLS.Drop (S, Client_Pool.Handshakes);
         GNAT.Sockets.Close_Socket (Sock);
      exception
         when others => null;
      end;
end TLS_Fetch;
