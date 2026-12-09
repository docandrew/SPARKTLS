--  PEM Decoding (RFC 7468)
--
--  Decodes PEM-encoded data to raw DER bytes as X509.Byte_Seq.
--  Outputs into Cert_DER_Buf (8192 bytes, 0-indexed) so results
--  plug directly into Add_Root, Set_Identity, etc.

with X509;

package SPARKTLS.PEM
  with SPARK_Mode => On
is
   use type X509.N32;
   use type X509.Byte;

   Max_Label_Length : constant := 64;
   subtype Label_String is String (1 .. Max_Label_Length);

   type PEM_Label is (Label_Certificate, Label_Private_Key, Label_Public_Key, Label_Unknown);

   type Decode_Result is record
      OK        : Boolean := False;
      Oversize  : Boolean := False;  --  DER exceeded Max_Cert_DER
      Label     : PEM_Label := Label_Unknown;
      Label_Raw : Label_String := (others => ' ');
      Label_Len : Natural := 0;
      DER       : Cert_DER_Buf := (others => 0);
      DER_Len   : X509.N32 := 0;
      Next_Pos  : Natural := 0;      --  index after matching END line (0 if none)
   end record;

   Max_PEM_Input : constant := 1_048_576;  --  1 MB cap (real PEMs are ~12 KB)

   --  Decode first PEM block from Input (RFC 7468).
   --  Requires a matching "-----END <label>-----" footer, valid newline after
   --  the header, and only Base64 characters + ASCII whitespace in the body.
   --  When Expected_Label /= Label_Unknown, blocks with a different label are
   --  rejected before Base64 decoding (so private keys are never decoded into
   --  a certificate buffer).
   procedure Decode
     (Input          : String;
      Result         : out Decode_Result;
      Expected_Label : PEM_Label := Label_Unknown)
   with
     Global => null,
     Pre    => Input'Last <= Max_PEM_Input,
     Post   =>
       (if Result.OK then
          Result.DER_Len in 1 .. Max_Cert_DER
          and then Result.Label_Len in 1 .. Max_Label_Length
          and then (if Expected_Label /= Label_Unknown then Result.Label = Expected_Label)
          and then Result.Next_Pos in Input'First .. Input'Last + 1
        else
          Result.DER_Len = 0
          and then (for all I in Result.DER'Range => Result.DER (I) = 0));

end SPARKTLS.PEM;
