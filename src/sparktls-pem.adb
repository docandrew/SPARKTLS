with SPARKTLSCrypto.Base64;
use SPARKTLSCrypto;

package body SPARKTLS.PEM
  with SPARK_Mode => On
is
   Begin_Marker : constant String := "-----BEGIN ";
   End_Marker   : constant String := "-----END ";
   Dashes       : constant String := "-----";

   --  Classify a label string into a known PEM_Label
   function Classify_Label (S : String) return PEM_Label is
   begin
      if S = "CERTIFICATE" then
         return Label_Certificate;
      elsif S = "PRIVATE KEY" then
         return Label_Private_Key;
      elsif S = "PUBLIC KEY" then
         return Label_Public_Key;
      else
         return Label_Unknown;
      end if;
   end Classify_Label;

   procedure Decode (Input : String; Result : out Decode_Result) is
      --  Maximum SPARKTLSCrypto.Base64 content: (Max_Cert_DER * 4) / 3 + 4
      Max_B64 : constant := (Max_Cert_DER * 4) / 3 + 4;

      B64_Buf : String (1 .. Max_B64) := (others => 'A');
      B64_Len : Natural := 0;

      Pos         : Positive;
      Label_Start : Positive;
      Label_End   : Natural;
      Body_Start  : Positive;
   begin
      Result := (others => <>);

      if Input'Length < Begin_Marker'Length + Dashes'Length then
         return;
      end if;

      Pos := Input'First;

      --  Scan for "-----BEGIN "
      Find_Begin :
      loop
         pragma Loop_Invariant (Pos in Input'First .. Input'Last + 1);
         exit Find_Begin when Pos + Begin_Marker'Length - 1 > Input'Last;

         if Input (Pos .. Pos + Begin_Marker'Length - 1) = Begin_Marker then
            Label_Start := Pos + Begin_Marker'Length;
            Label_End := Label_Start;

            --  Find closing dashes of the header line
            Find_Label_End :
            loop
               pragma Loop_Invariant (Label_End in Label_Start .. Input'Last + 1);
               exit Find_Label_End when Label_End + Dashes'Length - 1 > Input'Last;

               if Input (Label_End .. Label_End + Dashes'Length - 1) = Dashes then
                  --  Extract label
                  declare
                     Len : constant Natural := Label_End - Label_Start;
                  begin
                     if Len > 0 and Len <= Max_Label_Length then
                        Result.Label_Raw (1 .. Len) := Input (Label_Start .. Label_End - 1);
                        Result.Label_Len := Len;
                        Result.Label := Classify_Label (Input (Label_Start .. Label_End - 1));
                     end if;
                  end;

                  --  Body starts after closing dashes + newline
                  Body_Start := Label_End + Dashes'Length;
                  while Body_Start <= Input'Last
                    and then (Input (Body_Start) = ASCII.LF or Input (Body_Start) = ASCII.CR)
                  loop
                     pragma
                       Loop_Invariant (Body_Start in Label_End + Dashes'Length .. Input'Last + 1);
                     Body_Start := Body_Start + 1;
                  end loop;

                  --  Collect SPARKTLSCrypto.Base64 characters until "-----END"
                  Pos := Body_Start;
                  Collect :
                  loop
                     pragma Loop_Invariant (Pos in Input'First .. Input'Last + 1);
                     pragma Loop_Invariant (B64_Len in 0 .. Max_B64);
                     pragma
                       Loop_Invariant
                         (for all I in 1 .. B64_Len
                          => B64_Buf (I) in 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '+' | '/' | '=');
                     exit Collect when Pos > Input'Last;
                     if Pos + End_Marker'Length - 1 <= Input'Last
                       and then Input (Pos .. Pos + End_Marker'Length - 1) = End_Marker
                     then
                        exit Collect;
                     end if;

                     if Input (Pos) in 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '+' | '/' | '=' then
                        if B64_Len < Max_B64 then
                           B64_Len := B64_Len + 1;
                           B64_Buf (B64_Len) := Input (Pos);
                        else
                           --  SPARKTLSCrypto.Base64 content exceeds buffer  cert is oversize
                           Result.Oversize := True;
                        end if;
                     end if;
                     --  Skip everything else (whitespace, stray chars, etc.)
                     Pos := Pos + 1;
                  end loop Collect;

                  if Result.Oversize then
                     B64_Buf := (others => Character'Val (0));
                     pragma Inspection_Point (B64_Buf);
                     return;
                  end if;

                  --  SPARKTLSCrypto.Base64 decode â DER as X509.Byte_Seq
                  if B64_Len > 0
                    and then B64_Len mod 4 = 0
                    and then SPARKTLSCrypto.Base64.Validate (B64_Buf (1 .. B64_Len))
                  then
                     --  Buffer-based decode: no secondary stack in library
                     --  code. The validated slice is a Base64_String by
                     --  its predicate.
                     declare
                        DER_Len : constant Natural :=
                          SPARKTLSCrypto.Base64.Decoded_Length
                            (SPARKTLSCrypto.Base64.Base64_String (B64_Buf (1 .. B64_Len)));
                     begin
                        if DER_Len > Max_Cert_DER then
                           Result.Oversize := True;
                        elsif DER_Len > 0 then
                           declare
                              DER : Byte_Seq (0 .. N32 (Max_Cert_DER) - 1);
                              Got : Natural;
                           begin
                              SPARKTLSCrypto.Base64.Decode
                                (SPARKTLSCrypto.Base64.Base64_String (B64_Buf (1 .. B64_Len)),
                                 DER, Got);
                              for I in 0 .. Got - 1 loop
                                 Result.DER (X509.N32 (I)) := X509.Byte (DER (N32 (I)));
                              end loop;
                              Sanitize (DER);
                              Result.DER_Len := X509.N32 (Got);
                              Result.OK := True;
                           end;
                        end if;
                     end;
                  end if;

                  B64_Buf := (others => Character'Val (0));
                  pragma Inspection_Point (B64_Buf);
                  return;
               end if;

               Label_End := Label_End + 1;
            end loop Find_Label_End;
         end if;

         Pos := Pos + 1;
      end loop Find_Begin;
   end Decode;

end SPARKTLS.PEM;
