with CLI_Util;
with Ada.Exceptions;
with Ada.Command_Line;
with Ada.Text_IO;    use Ada.Text_IO;
with Cmd_Show;
with Cmd_Verify;
with Cmd_Generate;
with Cmd_Create;
with Cmd_Sign;
with Cmd_CSR;
with Cmd_Devcert;

procedure SPARKTLS_CLI is

   procedure Print_Usage is
   begin
      Put_Line ("sparktls_cli - SPARKTLS certificate utility");
      New_Line;
      Put_Line ("Usage: sparktls_cli <command> [options]");
      New_Line;
      Put_Line ("Commands:");
      Put_Line ("  generate <algo> key to <file> [as seed|expanded|both]");
      Put_Line ("      Generate a PEM private key.");
      Put_Line ("      Post-Quantum: mldsa44, mldsa65 (post-quantum, pq), mldsa87");
      Put_Line ("      Classical:    ed25519, p256, p384");
      Put_Line ("  devcert <name> to <key-file> <cert-file> [options]");
      Put_Line ("      Generate a post-quantum ML-DSA-65 key and self-signed dev cert");
      Put_Line ("  devcert-classical <name> to <key-file> <cert-file> [options]");
      Put_Line ("      Generate a classical P-256 key and self-signed dev cert");
      Put_Line ("  create pki for <name> in <dir> [options]");
      Put_Line ("      Create a ready-to-run ML-DSA-87 CA + ML-DSA-65 server cert");
      New_Line;
      Put_Line ("  create cert for <name> using <key> to <file> [options]");
      Put_Line ("      Create a self-signed leaf certificate");
      Put_Line ("  create ca for <name> using <key> to <file> [options]");
      Put_Line ("      Create a self-signed CA certificate");
      Put_Line ("  sign <leaf-key> with-ca <ca-key> <ca-cert> for <name> to <file> [options]");
      Put_Line ("      Issue a leaf certificate from an existing CA");
      New_Line;
      Put_Line ("  create csr for <name> using <key> to <file> [with-san <names>]");
      Put_Line ("      Create a PEM certificate signing request");
      Put_Line ("  sign-csr <csr.pem> with-ca <ca-key> <ca-cert> to <file> [valid-for <days>]");
      Put_Line ("      Sign a PEM CSR with an existing CA");
      New_Line;
      Put_Line ("  show <cert.pem|cert.der> [--brief]");
      Put_Line ("      Display parsed certificate fields");
      Put_Line ("  verify <cert.pem|cert.der> --ca <ca.pem|ca.der> [--host <name>] [require-pq]");
      Put_Line ("      Validate a certificate chain, hostname, and optional PQ policy");
      New_Line;
      Put_Line ("Common options:");
      Put_Line ("  valid-for <days>         Certificate validity period");
      Put_Line ("  with-san <n1,n2,...>     DNS names or IPv4 addresses");
      Put_Line ("  with-org <org>           Organization name");
      Put_Line ("  algo <mldsa65|...|p256>  devcert key algorithm");
      New_Line;
      Put_Line ("Examples:");
      Put_Line ("  sparktls_cli devcert localhost to server.key server.crt");
      Put_Line ("  sparktls_cli create pki for localhost in ./pq-pki");
      Put_Line ("  sparktls_cli generate mldsa87 key to ca.key");
      Put_Line ("  sparktls_cli create ca for ""Local PQ CA"" using ca.key to ca.crt");
      Put_Line ("  sparktls_cli sign server.key with-ca ca.key ca.crt for localhost to server.crt");
      Put_Line ("  sparktls_cli verify server.crt --ca ca.crt --host localhost require-pq");
      New_Line;
      Put_Line ("Note: certificate inputs may be PEM or DER.");
   end Print_Usage;

begin
   if Ada.Command_Line.Argument_Count = 0 then
      Print_Usage;
      Ada.Command_Line.Set_Exit_Status (2);
      return;
   end if;

   declare
      Cmd : constant String := Ada.Command_Line.Argument (1);
   begin
      if Cmd = "show" then
         Cmd_Show.Run;
      elsif Cmd = "verify" then
         Cmd_Verify.Run;
      elsif Cmd = "generate" then
         Cmd_Generate.Run;
      elsif Cmd = "create" then
         if Ada.Command_Line.Argument_Count >= 2
            and then Ada.Command_Line.Argument (2) = "csr"
         then
            Cmd_CSR.Run_Create;
         else
            Cmd_Create.Run;
         end if;
      elsif Cmd = "sign" then
         Cmd_Sign.Run;
      elsif Cmd = "sign-csr" then
         Cmd_CSR.Run_Sign;
      elsif Cmd = "devcert" then
         Cmd_Devcert.Run (Default_PQ => True);
      elsif Cmd = "devcert-classical" then
         Cmd_Devcert.Run (Default_PQ => False);
      elsif Cmd = "help" or Cmd = "--help" or Cmd = "-h" then
         Print_Usage;
      else
         Put_Line (Standard_Error, "Unknown command: " & Cmd);
         New_Line;
         Print_Usage;
         Ada.Command_Line.Set_Exit_Status (2);
      end if;
   exception
      when E : CLI_Util.Argument_Error =>
         Put_Line (Standard_Error, "Error: " & Ada.Exceptions.Exception_Message (E));
         Ada.Command_Line.Set_Exit_Status (2);
   end;
end SPARKTLS_CLI;
