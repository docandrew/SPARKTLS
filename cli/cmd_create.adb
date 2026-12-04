with CLI_Util;
--  sparktls_cli create cert for <name> using <key> to <file> [options]
--  sparktls_cli create ca for <name> using <key> to <file> [options]

with Ada.Command_Line;
with Ada.Directories;
with Ada.Text_IO;    use Ada.Text_IO;
with X509;           use type X509.N32;
with Key_Util;
with Cert_Builder;
with PEM_Util;

package body Cmd_Create is

   procedure Print_Usage is
   begin
      Put_Line ("Usage:");
      Put_Line ("  sparktls_cli create cert for <name> using <key> to <file> [options]");
      Put_Line ("  sparktls_cli create ca for <name> using <key> to <file> [options]");
      Put_Line ("  sparktls_cli create pki for <name> in <dir> [options]");
      New_Line;
      Put_Line ("Options:");
      Put_Line ("  valid-for <days>           Validity period (default: 365; PKI CA: 3650)");
      Put_Line ("  with-san <n1,n2,...>        Subject Alt Names (DNS/IP auto-detected)");
      Put_Line ("  with-org <org>             Organization name");
      New_Line;
      Put_Line ("Examples:");
      Put_Line ("  sparktls_cli create pki for localhost in ./pq-pki");
      Put_Line ("  sparktls_cli create cert for localhost using server.key to server.crt");
      Put_Line ("  sparktls_cli create ca for ""My CA"" using ca.key to ca.crt valid-for 3650");
   end Print_Usage;

   function Is_IP_Str (S : String) return Boolean is
   begin
      if S'Length = 0 then return False; end if;
      for C of S loop
         if C not in '0' .. '9' | '.' then
            return False;
         end if;
      end loop;
      return True;
   end Is_IP_Str;

   procedure Add_SAN_Unique
     (SANs      : in out Cert_Builder.SAN_Array;
      SAN_Count : in out Natural;
      S         : String)
   is
   begin
      if SAN_Count >= Cert_Builder.Max_SANs or else S'Length = 0 then
         return;
      end if;
      for I in 1 .. SAN_Count loop
         if SANs (I).Name_Len = S'Length
           and then SANs (I).Name (1 .. SANs (I).Name_Len) = S
         then
            return;
         end if;
      end loop;
      SAN_Count := SAN_Count + 1;
      declare
         Len : constant Natural :=
           CLI_Util.Fit_Len (S'Length, SANs (SAN_Count).Name'Length, "SAN");
      begin
         SANs (SAN_Count).Name (1 .. Len) := S (S'First .. S'First + Len - 1);
         SANs (SAN_Count).Name_Len := Len;
         SANs (SAN_Count).Is_IP := Is_IP_Str (S);
      end;
   end Add_SAN_Unique;

   --  sparktls_cli create pki for <name> in <dir> [valid-for N] [with-san ...] [with-org ...]
   --  Mints a ready-to-use pure post-quantum PKI:
   --    <dir>/ca.key + <dir>/ca.crt         (ML-DSA-87 root CA)
   --    <dir>/server.key + <dir>/server.crt (ML-DSA-65 leaf signed by CA)
   procedure Run_PKI is
      use Ada.Command_Line;
      Name     : String (1 .. 128) := (others => ASCII.NUL);
      Name_Len : Natural := 0;
      Dir      : String (1 .. 256) := (others => ASCII.NUL);
      Dir_Len  : Natural := 0;
      Org      : String (1 .. 128) := (others => ASCII.NUL);
      Org_Len  : Natural := 0;
      Days     : Natural := 365;
      SANs     : Cert_Builder.SAN_Array := (others => <>);
      SAN_Count : Natural := 0;
      I        : Positive;
   begin
      --  Args: 1=create 2=pki 3=for 4=<name> 5=in 6=<dir> [7+]
      if Argument_Count < 6
        or else Argument (3) /= "for"
        or else Argument (5) /= "in"
      then
         Print_Usage;
         Set_Exit_Status (2);
         return;
      end if;

      CLI_Util.Fit (Argument (4), Name, Name_Len, "name");
      CLI_Util.Fit (Argument (6), Dir, Dir_Len, "directory");

      Add_SAN_Unique (SANs, SAN_Count, Name (1 .. Name_Len));
      Add_SAN_Unique (SANs, SAN_Count, "localhost");
      Add_SAN_Unique (SANs, SAN_Count, "127.0.0.1");

      I := 7;
      while I <= Argument_Count loop
         declare
            Arg : constant String := Argument (I);
         begin
            if Arg = "valid-for" and then I < Argument_Count then
               I := I + 1;
               begin
                  Days := Natural'Value (Argument (I));
               exception
                  when others =>
                     Put_Line (Standard_Error, "Invalid days: " & Argument (I));
                     Set_Exit_Status (1);
                     return;
               end;
            elsif Arg = "with-org" and then I < Argument_Count then
               I := I + 1;
               CLI_Util.Fit (Argument (I), Org, Org_Len, "organization");
            elsif Arg = "with-san" and then I < Argument_Count then
               I := I + 1;
               declare
                  V     : constant String := Argument (I);
                  Start : Positive := V'First;
               begin
                  for J in V'Range loop
                     if V (J) = ',' or else J = V'Last then
                        declare
                           E : constant Positive := (if V (J) = ',' then J - 1 else J);
                        begin
                           Add_SAN_Unique (SANs, SAN_Count, V (Start .. E));
                        end;
                        Start := J + 1;
                     end if;
                  end loop;
               end;
            else
               Put_Line (Standard_Error, "Unknown option: " & Arg);
               Set_Exit_Status (2);
               return;
            end if;
         end;
         I := I + 1;
      end loop;

      declare
         D_Path     : constant String := Dir (1 .. Dir_Len);
         CA_Key_P   : constant String := D_Path & "/ca.key";
         CA_Cert_P  : constant String := D_Path & "/ca.crt";
         Srv_Key_P  : constant String := D_Path & "/server.key";
         Srv_Cert_P : constant String := D_Path & "/server.crt";

         Priv_DER   : X509.Byte_Seq (0 .. Key_Util.Max_Priv_DER - 1) := (others => 0);
         Priv_Len   : X509.N32;
         SPKI_DER   : X509.Byte_Seq (0 .. Key_Util.Max_SPKI_DER - 1) := (others => 0);
         SPKI_Len   : X509.N32;
         CA_Key     : Key_Util.Private_Key;
         Srv_Key    : Key_Util.Private_Key;
         CA_DER     : Cert_Builder.Cert_DER_Buf := (others => 0);
         CA_DER_Len : X509.N32;
         CA_Cert    : X509.Certificate;
         Srv_DER    : Cert_Builder.Cert_DER_Buf := (others => 0);
         Srv_DER_Len : X509.N32;
         OK         : Boolean;
      begin
         if not Ada.Directories.Exists (D_Path) then
            Ada.Directories.Create_Path (D_Path);
         end if;

         --  1. Root CA (ML-DSA-87): keep key in memory (no write-then-reopen TOCTOU)
         Key_Util.Generate_Key (Key_Util.Algo_MLDSA87, Priv_DER, Priv_Len, SPKI_DER, SPKI_Len, OK);
         if not OK then
            Put_Line (Standard_Error, "CA key generation failed");
            Set_Exit_Status (1);
            return;
         end if;
         Key_Util.Load_Private_Key_DER (Priv_DER (0 .. Priv_Len - 1), CA_Key);
         PEM_Util.Write_PEM_File (CA_Key_P, Priv_DER (0 .. Priv_Len - 1), "PRIVATE KEY", OK);
         Key_Util.Sanitize_Bytes (Priv_DER);
         if not OK then
            Key_Util.Sanitize (CA_Key);
            Put_Line (Standard_Error, "Failed to write " & CA_Key_P);
            Set_Exit_Status (1);
            return;
         end if;
         if not CA_Key.Valid then
            Key_Util.Sanitize (CA_Key);
            Put_Line (Standard_Error, "Failed to load generated CA key");
            Set_Exit_Status (1);
            return;
         end if;

         declare
            CA_Params : Cert_Builder.Cert_Params;
            CA_CN     : constant String := Name (1 .. Name_Len) & " Post-Quantum Root CA";
            CA_CN_Len : constant Natural := Natural'Min (CA_CN'Length, CA_Params.Subject.CN'Length);
         begin
            CA_Params.Subject.CN (1 .. CA_CN_Len) := CA_CN (CA_CN'First .. CA_CN'First + CA_CN_Len - 1);
            CA_Params.Subject.CN_Len := CA_CN_Len;
            CA_Params.Subject.Org (1 .. Org_Len) := Org (1 .. Org_Len);
            CA_Params.Subject.Org_Len := Org_Len;
            CA_Params.Issuer := CA_Params.Subject;
            CA_Params.Key := CA_Key;
            CA_Params.SPKI (0 .. CA_Key.SPKI_Len - 1) := CA_Key.SPKI (0 .. CA_Key.SPKI_Len - 1);
            CA_Params.SPKI_Len := CA_Key.SPKI_Len;
            CA_Params.Is_CA := True;
            CA_Params.Valid_Days := Natural'Max (Days, 3650);
            Cert_Builder.Build_Certificate (CA_Params, CA_DER, CA_DER_Len, OK);
            if not OK then
               Put_Line (Standard_Error, "CA certificate construction failed");
               Set_Exit_Status (1);
               return;
            end if;
            PEM_Util.Write_PEM_File (CA_Cert_P, CA_DER (0 .. CA_DER_Len - 1), "CERTIFICATE", OK);
            if not OK then
               Put_Line (Standard_Error, "Failed to write " & CA_Cert_P);
               Set_Exit_Status (1);
               return;
            end if;
            X509.Parse (CA_DER (0 .. CA_DER_Len - 1), CA_Cert, OK);
            if not OK then
               Put_Line (Standard_Error, "Internal error parsing generated CA cert");
               Set_Exit_Status (1);
               return;
            end if;

            --  2. Server leaf (ML-DSA-65 signed by ML-DSA-87 CA)
            Key_Util.Generate_Key (Key_Util.Algo_MLDSA65, Priv_DER, Priv_Len, SPKI_DER, SPKI_Len, OK);
            if not OK then
               Key_Util.Sanitize (CA_Key);
               Put_Line (Standard_Error, "Server key generation failed");
               Set_Exit_Status (1);
               return;
            end if;
            Key_Util.Load_Private_Key_DER (Priv_DER (0 .. Priv_Len - 1), Srv_Key);
            PEM_Util.Write_PEM_File (Srv_Key_P, Priv_DER (0 .. Priv_Len - 1), "PRIVATE KEY", OK);
            Key_Util.Sanitize_Bytes (Priv_DER);
            if not OK then
               Key_Util.Sanitize (CA_Key);
               Key_Util.Sanitize (Srv_Key);
               Put_Line (Standard_Error, "Failed to write " & Srv_Key_P);
               Set_Exit_Status (1);
               return;
            end if;
            if not Srv_Key.Valid then
               Key_Util.Sanitize (CA_Key);
               Key_Util.Sanitize (Srv_Key);
               Put_Line (Standard_Error, "Failed to load generated server key");
               Set_Exit_Status (1);
               return;
            end if;

            declare
               Srv_Params : Cert_Builder.Cert_Params;
            begin
               Srv_Params.Subject.CN (1 .. Name_Len) := Name (1 .. Name_Len);
               Srv_Params.Subject.CN_Len := Name_Len;
               Srv_Params.Subject.Org (1 .. Org_Len) := Org (1 .. Org_Len);
               Srv_Params.Subject.Org_Len := Org_Len;
               Srv_Params.Issuer := CA_Params.Subject;
               Srv_Params.Key := CA_Key;
               Cert_Builder.Set_Issuer_Key_ID
                 (Srv_Params, CA_DER (0 .. CA_DER_Len - 1), CA_Cert);
               Srv_Params.SPKI (0 .. Srv_Key.SPKI_Len - 1) :=
                 Srv_Key.SPKI (0 .. Srv_Key.SPKI_Len - 1);
               Srv_Params.SPKI_Len := Srv_Key.SPKI_Len;
               Srv_Params.Is_CA := False;
               Srv_Params.Has_EKU_Server_Auth := True;
               Srv_Params.Valid_Days := Days;
               Srv_Params.SANs := SANs;
               Srv_Params.SAN_Count := SAN_Count;
               Cert_Builder.Build_Certificate (Srv_Params, Srv_DER, Srv_DER_Len, OK);
               if not OK then
                  Put_Line (Standard_Error, "Server certificate signing failed");
                  Set_Exit_Status (1);
                  return;
               end if;
               PEM_Util.Write_PEM_File
                 (Srv_Cert_P, Srv_DER (0 .. Srv_DER_Len - 1), "CERTIFICATE", OK);
               Key_Util.Sanitize (CA_Key);
               Key_Util.Sanitize (Srv_Key);
               if not OK then
                  Put_Line (Standard_Error, "Failed to write " & Srv_Cert_P);
                  Set_Exit_Status (1);
                  return;
               end if;
            end;
         end;

         Put_Line ("Created Post-Quantum PKI in " & D_Path & ":");
         Put_Line ("  " & CA_Key_P & " + " & CA_Cert_P & " (ML-DSA-87 Root CA [Post-Quantum])");
         Put_Line ("  " & Srv_Key_P & " + " & Srv_Cert_P & " (ML-DSA-65 Server Cert [Post-Quantum], CN="
                   & Name (1 .. Name_Len) & ")");
         New_Line;
         Put_Line ("Ready-to-run pure post-quantum TLS 1.3 commands:");
         Put_Line ("  tls_blocking_server " & Srv_Cert_P & " " & Srv_Key_P & " --pq=pure");
         Put_Line ("  tls_fetch -v --cafile " & CA_Cert_P & " --pq=pure https://"
                   & Name (1 .. Name_Len) & ":8443/");
      end;
   end Run_PKI;

   procedure Run is
      use Ada.Command_Line;

      --  Parse: create (cert|ca) for <name> using <key> to <file> [opts]
      --  Args:  1=create 2=cert|ca 3=for 4=<name> 5=using 6=<key> 7=to 8=<file>
      Is_CA    : Boolean := False;
      Name     : String (1 .. 128) := (others => ASCII.NUL);
      Name_Len : Natural := 0;
      Key_Path : String (1 .. 256) := (others => ASCII.NUL);
      Key_Len  : Natural := 0;
      Out_Path : String (1 .. 256) := (others => ASCII.NUL);
      Out_Len  : Natural := 0;
      Days     : Natural := 365;
      Org      : String (1 .. 128) := (others => ASCII.NUL);
      Org_Len  : Natural := 0;
      SANs     : Cert_Builder.SAN_Array := (others => <>);
      SAN_Count : Natural := 0;

      I : Positive;
   begin
      if Argument_Count >= 2 and then Argument (2) = "pki" then
         Run_PKI;
         return;
      end if;

      if Argument_Count < 8 then
         Print_Usage;
         Set_Exit_Status (2);
         return;
      end if;

      --  Parse cert|ca
      declare
         Kind : constant String := Argument (2);
      begin
         if Kind = "ca" then
            Is_CA := True;
         elsif Kind /= "cert" then
            Put_Line (Standard_Error, "Expected 'cert' or 'ca', got: " & Kind);
            Set_Exit_Status (2);
            return;
         end if;
      end;

      --  Validate structure words
      if Argument (3) /= "for" or else
         Argument (5) /= "using" or else
         Argument (7) /= "to"
      then
         Print_Usage;
         Set_Exit_Status (2);
         return;
      end if;

      --  Extract positional args
      declare
         N : constant String := Argument (4);
         K : constant String := Argument (6);
         O : constant String := Argument (8);
      begin
         CLI_Util.Fit (N, Name, Name_Len, "name");
         CLI_Util.Fit (K, Key_Path, Key_Len, "key path");
         CLI_Util.Fit (O, Out_Path, Out_Len, "output path");
      end;

      --  Parse optional args
      I := 9;
      while I <= Argument_Count loop
         declare
            Arg : constant String := Argument (I);
         begin
            if Arg = "valid-for" and then I < Argument_Count then
               I := I + 1;
               begin
                  Days := Natural'Value (Argument (I));
               exception
                  when others =>
                     Put_Line (Standard_Error, "Invalid days: " & Argument (I));
                     Set_Exit_Status (1);
                     return;
               end;
            elsif Arg = "with-org" and then I < Argument_Count then
               I := I + 1;
               declare
                  V : constant String := Argument (I);
               begin
                  CLI_Util.Fit (V, Org, Org_Len, "organization");
               end;
            elsif Arg = "with-san" and then I < Argument_Count then
               I := I + 1;
               --  Parse comma-separated SANs
               declare
                  V    : constant String := Argument (I);
                  Start : Positive := V'First;
               begin
                  for J in V'Range loop
                     if V (J) = ',' or J = V'Last then
                        declare
                           E : constant Positive :=
                              (if V (J) = ',' then J - 1 else J);
                           S : constant String := V (Start .. E);
                        begin
                           if SAN_Count < Cert_Builder.Max_SANs
                              and then S'Length > 0
                           then
                              SAN_Count := SAN_Count + 1;
                              declare
                                 Len : constant Natural :=
                                    CLI_Util.Fit_Len (S'Length, SANs (SAN_Count).Name'Length, "S");
                              begin
                                 SANs (SAN_Count).Name (1 .. Len) :=
                                    S (S'First .. S'First + Len - 1);
                                 SANs (SAN_Count).Name_Len := Len;
                                 --  Auto-detect IP vs DNS
                                 SANs (SAN_Count).Is_IP := False;
                                 for C of S loop
                                    if C = '.' then
                                       declare
                                          All_Digits : Boolean := True;
                                       begin
                                          for D of S loop
                                             if D not in '0'..'9' | '.' then
                                                All_Digits := False;
                                             end if;
                                          end loop;
                                          if All_Digits then
                                             SANs (SAN_Count).Is_IP := True;
                                          end if;
                                       end;
                                       exit;
                                    end if;
                                 end loop;
                              end;
                           end if;
                        end;
                        Start := J + 1;
                     end if;
                  end loop;
               end;
            else
               Put_Line (Standard_Error, "Unknown option: " & Arg);
               Set_Exit_Status (2);
               return;
            end if;
         end;
         I := I + 1;
      end loop;

      --  Load private key
      declare
         Key : Key_Util.Private_Key;
      begin
         Key_Util.Load_Private_Key (Key_Path (1 .. Key_Len), Key);
         if not Key.Valid then
            Put_Line (Standard_Error, "Failed to load key: " &
                      Key_Path (1 .. Key_Len));
            Set_Exit_Status (1);
            return;
         end if;

         --  Build certificate
         declare
            Params : Cert_Builder.Cert_Params;
            Cert_DER : Cert_Builder.Cert_DER_Buf := (others => 0);
            Cert_Len : X509.N32;
            Build_OK : Boolean;
            Write_OK : Boolean;
         begin
            Params.Subject.CN (1 .. Name_Len) := Name (1 .. Name_Len);
            Params.Subject.CN_Len := Name_Len;
            Params.Subject.Org (1 .. Org_Len) := Org (1 .. Org_Len);
            Params.Subject.Org_Len := Org_Len;

            --  Self-signed: issuer = subject
            Params.Issuer := Params.Subject;

            Params.Key := Key;
            Params.SPKI (0 .. Key.SPKI_Len - 1) :=
               Key.SPKI (0 .. Key.SPKI_Len - 1);
            Params.SPKI_Len := Key.SPKI_Len;
            Params.Is_CA := Is_CA;
            Params.Valid_Days := Days;
            Params.SANs := SANs;
            Params.SAN_Count := SAN_Count;

            Put_Line ("Creating " &
                      (if Is_CA then "CA" else "leaf") &
                      " certificate for " & Name (1 .. Name_Len) & "...");

            Cert_Builder.Build_Certificate
              (Params, Cert_DER, Cert_Len, Build_OK);

            if not Build_OK then
               Put_Line (Standard_Error, "Certificate construction failed");
               Set_Exit_Status (1);
               return;
            end if;

            PEM_Util.Write_PEM_File
              (Path  => Out_Path (1 .. Out_Len),
               DER   => Cert_DER (0 .. Cert_Len - 1),
               Label => "CERTIFICATE",
               OK    => Write_OK);

            if not Write_OK then
               Put_Line (Standard_Error, "Failed to write " &
                         Out_Path (1 .. Out_Len));
               Set_Exit_Status (1);
               return;
            end if;

            Put_Line ("Wrote " & Out_Path (1 .. Out_Len) &
                      " (" & Cert_Len'Image & " bytes DER)");
         end;
      end;
   end Run;

end Cmd_Create;
