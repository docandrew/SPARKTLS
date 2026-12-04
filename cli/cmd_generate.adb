--  sparktls_cli generate <algo> key to <file> [as seed|expanded|both]

with Ada.Command_Line;
with Ada.Text_IO;    use Ada.Text_IO;
with X509; use type X509.N32;
with Key_Util;
with PEM_Util;

package body Cmd_Generate is

   procedure Print_Usage is
   begin
      Put_Line ("Usage: sparktls_cli generate <algo> key to <file> [as seed|expanded|both]");
      New_Line;
      Put_Line ("  Post-Quantum (FIPS 204 ML-DSA):");
      Put_Line ("    mldsa44, mldsa65 (alias: post-quantum, pq), mldsa87");
      Put_Line ("    Optional RFC 9881 PKCS#8 form: as seed (default), as expanded, as both");
      New_Line;
      Put_Line ("  Classical:");
      Put_Line ("    ed25519, p256, p384");
      New_Line;
      Put_Line ("Examples:");
      Put_Line ("  sparktls_cli generate mldsa65 key to server.key");
      Put_Line ("  sparktls_cli generate post-quantum key to server.key");
      Put_Line ("  sparktls_cli generate mldsa87 key to ca.key as both");
      Put_Line ("  sparktls_cli generate p256 key to legacy.key");
   end Print_Usage;

   procedure Run is
      use Ada.Command_Line;
      Algo_Str : constant String :=
        (if Argument_Count >= 2 then Argument (2) else "");
      Algo     : Key_Util.Key_Algorithm;
      Format   : Key_Util.MLDSA_Key_Format := Key_Util.Format_Seed;
      Out_Path : constant String :=
        (if Argument_Count >= 5 then Argument (5) else "");

      Priv_DER : X509.Byte_Seq (0 .. Key_Util.Max_Priv_DER - 1) := (others => 0);
      Priv_Len : X509.N32;
      SPKI_DER : X509.Byte_Seq (0 .. Key_Util.Max_SPKI_DER - 1) := (others => 0);
      SPKI_Len : X509.N32;
      Gen_OK   : Boolean;
      Write_OK : Boolean;
   begin
      --  Parse: generate <algo> key to <file> [as seed|expanded|both]
      --  Args:    1=generate  2=algo  3=key  4=to  5=file  [6=as 7=format]
      if Argument_Count < 5
         or else Argument (3) /= "key"
         or else Argument (4) /= "to"
      then
         Print_Usage;
         Set_Exit_Status (2);
         return;
      end if;

      --  Parse algorithm
      if Algo_Str = "ed25519" then
         Algo := Key_Util.Algo_Ed25519;
      elsif Algo_Str = "p256" then
         Algo := Key_Util.Algo_P256;
      elsif Algo_Str = "p384" then
         Algo := Key_Util.Algo_P384;
      elsif Algo_Str = "mldsa44" then
         Algo := Key_Util.Algo_MLDSA44;
      elsif Algo_Str = "mldsa65"
        or else Algo_Str = "post-quantum"
        or else Algo_Str = "pq"
      then
         Algo := Key_Util.Algo_MLDSA65;
      elsif Algo_Str = "mldsa87" then
         Algo := Key_Util.Algo_MLDSA87;
      else
         Put_Line (Standard_Error, "Unknown algorithm: " & Algo_Str);
         Put_Line (Standard_Error,
                   "Supported: mldsa44, mldsa65, mldsa87, post-quantum (pq), ed25519, p256, p384");
         Set_Exit_Status (1);
         return;
      end if;

      --  Optional plain-English RFC 9881 key encoding form
      if Argument_Count > 5 then
         if Argument_Count = 7 and then Argument (6) = "as" then
            if not Key_Util.Is_MLDSA (Algo) then
               Put_Line (Standard_Error,
                         "'as seed|expanded|both' only applies to ML-DSA keys");
               Set_Exit_Status (2);
               return;
            end if;
            declare
               F : constant String := Argument (7);
            begin
               if F = "seed" then
                  Format := Key_Util.Format_Seed;
               elsif F = "expanded" then
                  Format := Key_Util.Format_Expanded;
               elsif F = "both" then
                  Format := Key_Util.Format_Both;
               else
                  Put_Line (Standard_Error, "Unknown key format: " & F);
                  Put_Line (Standard_Error, "Supported: seed, expanded, both");
                  Set_Exit_Status (2);
                  return;
               end if;
            end;
         else
            Print_Usage;
            Set_Exit_Status (2);
            return;
         end if;
      end if;

      Put_Line ("Generating " & Key_Util.Algorithm_Display_Name (Algo) & " key"
                & (if Key_Util.Is_MLDSA (Algo) then " [Post-Quantum]" else "") & "...");

      Key_Util.Generate_Key
        (Algo     => Algo,
         Priv_DER => Priv_DER,
         Priv_Len => Priv_Len,
         SPKI_DER => SPKI_DER,
         SPKI_Len => SPKI_Len,
         OK       => Gen_OK,
         Format   => Format);

      if not Gen_OK then
         Put_Line (Standard_Error, "Key generation failed");
         Set_Exit_Status (1);
         return;
      end if;

      PEM_Util.Write_PEM_File
        (Path  => Out_Path,
         DER   => Priv_DER (0 .. Priv_Len - 1),
         Label => "PRIVATE KEY",
         OK    => Write_OK);

      if not Write_OK then
         Put_Line (Standard_Error, "Failed to write " & Out_Path);
         Set_Exit_Status (1);
         return;
      end if;

      Put_Line ("Wrote " & Out_Path &
                " (" & Priv_Len'Image & " bytes DER)");
   end Run;

end Cmd_Generate;
