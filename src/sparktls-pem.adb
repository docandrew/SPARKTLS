with SPARKTLSCrypto.Base64;
use SPARKTLSCrypto;

package body SPARKTLS.PEM
  with SPARK_Mode => On
is
   Begin_Marker : constant String := "-----BEGIN ";
   End_Marker   : constant String := "-----END ";
   Dashes       : constant String := "-----";

   --  Anti-DSE scrubber for the temporary Base64 buffer (which may hold a
   --  private key before Base64 decoding).
   procedure Scrub_B64 (Buf : out String)
   with
     No_Inline,
     Global => null,
     Post   => (for all I in Buf'Range => Buf (I) = Character'Val (0));

   procedure Scrub_B64 (Buf : out String) is
   begin
      Buf := (others => Character'Val (0));
      pragma Inspection_Point (Buf);
   end Scrub_B64;

   function Is_PEM_Whitespace (C : Character) return Boolean
   is (C = ' ' or else C = ASCII.HT or else C = ASCII.CR or else C = ASCII.LF);

   function Is_Base64_Char (C : Character) return Boolean
   is (C in 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '+' | '/' | '=');

   function Is_Valid_Label_Char (C : Character) return Boolean
   is (C in ' ' .. '~');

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

   procedure Decode
     (Input          : String;
      Result         : out Decode_Result;
      Expected_Label : PEM_Label := Label_Unknown)
   is
      --  Maximum Base64 content: (Max_Cert_DER * 4) / 3 + 4
      Max_B64 : constant := (Max_Cert_DER * 4) / 3 + 4;

      B64_Buf : String (1 .. Max_B64) := (others => 'A');
      B64_Len : Natural := 0;

      Pos         : Positive;
      Label_Start : Positive;
      Label_End   : Positive;
      Body_Start  : Positive;
      Found_End   : Boolean := False;
      Bad_Body    : Boolean := False;
   begin
      Result := (others => <>);

      if Input'Length < Begin_Marker'Length + Dashes'Length + End_Marker'Length + Dashes'Length
      then
         return;
      end if;

      Pos := Input'First;

      --  Scan for "-----BEGIN "
      Find_Begin :
      loop
         pragma Loop_Invariant (Pos in Input'First .. Input'Last + 1);
         pragma Loop_Invariant (Result.DER_Len = 0);
         pragma Loop_Invariant (for all I in Result.DER'Range => Result.DER (I) = 0);
         exit Find_Begin when Pos + Begin_Marker'Length - 1 > Input'Last;

         if Input (Pos .. Pos + Begin_Marker'Length - 1) = Begin_Marker then
            Label_Start := Pos + Begin_Marker'Length;
            Label_End   := Label_Start;

            --  Find closing dashes on the same header line (no CR/LF inside label).
            Find_Label_End :
            loop
               pragma Loop_Invariant (Label_End in Label_Start .. Input'Last + 1);
               pragma Loop_Invariant (Label_End - Label_Start <= Max_Label_Length);
               exit Find_Label_End when Label_End + Dashes'Length - 1 > Input'Last;

               if Input (Label_End .. Label_End + Dashes'Length - 1) = Dashes then
                  declare
                     Len : constant Natural := Label_End - Label_Start;
                  begin
                     if Len = 0 or else Len > Max_Label_Length then
                        return;
                     end if;
                     Result.Label_Raw (1 .. Len) := Input (Label_Start .. Label_End - 1);
                     Result.Label_Len            := Len;
                     Result.Label                :=
                       Classify_Label (Input (Label_Start .. Label_End - 1));
                  end;

                  --  RFC 7468: header line must terminate with optional SP/HT
                  --  followed by CR or LF before the Base64 body begins.
                  Body_Start := Label_End + Dashes'Length;
                  while Body_Start <= Input'Last
                    and then (Input (Body_Start) = ' ' or else Input (Body_Start) = ASCII.HT)
                  loop
                     pragma Loop_Invariant
                       (Body_Start in Label_End + Dashes'Length .. Input'Last + 1);
                     Body_Start := Body_Start + 1;
                  end loop;

                  if Body_Start > Input'Last
                    or else (Input (Body_Start) /= ASCII.LF and then Input (Body_Start) /= ASCII.CR)
                  then
                     return;
                  end if;

                  while Body_Start <= Input'Last
                    and then (Input (Body_Start) = ASCII.LF or else Input (Body_Start) = ASCII.CR)
                  loop
                     pragma Loop_Invariant
                       (Body_Start in Label_End + Dashes'Length .. Input'Last + 1);
                     Body_Start := Body_Start + 1;
                  end loop;

                  --  Collect Base64 characters until "-----END <label>-----".
                  --  Reject any character outside Base64 + ASCII whitespace.
                  Pos := Body_Start;
                  Collect :
                  loop
                     pragma Loop_Invariant (Pos in Input'First .. Input'Last + 1);
                     pragma Loop_Invariant (B64_Len in 0 .. Max_B64);
                     pragma Loop_Invariant
                       (for all I in 1 .. B64_Len => Is_Base64_Char (B64_Buf (I)));
                     exit Collect when Pos > Input'Last;

                     if Pos + End_Marker'Length - 1 <= Input'Last
                       and then Input (Pos .. Pos + End_Marker'Length - 1) = End_Marker
                     then
                        --  Verify exact footer match: "-----END <Label_Raw>-----"
                        declare
                           End_Label_Start : constant Natural := Pos + End_Marker'Length;
                           End_Dash_Start  : constant Natural :=
                             End_Label_Start + Result.Label_Len;
                           After_End       : Natural;
                        begin
                           if End_Dash_Start + Dashes'Length - 1 <= Input'Last
                             and then Input (End_Label_Start .. End_Dash_Start - 1)
                                      = Result.Label_Raw (1 .. Result.Label_Len)
                             and then Input (End_Dash_Start .. End_Dash_Start + Dashes'Length - 1)
                                      = Dashes
                           then
                              After_End := End_Dash_Start + Dashes'Length;
                              --  Consume optional trailing SP/HT and single line ending
                              while After_End <= Input'Last
                                and then (Input (After_End) = ' '
                                          or else Input (After_End) = ASCII.HT)
                              loop
                                 pragma Loop_Invariant
                                   (After_End in End_Dash_Start + Dashes'Length .. Input'Last + 1);
                                 After_End := After_End + 1;
                              end loop;
                              if After_End <= Input'Last
                                and then Input (After_End) = ASCII.CR
                              then
                                 After_End := After_End + 1;
                              end if;
                              if After_End <= Input'Last
                                and then Input (After_End) = ASCII.LF
                              then
                                 After_End := After_End + 1;
                              end if;
                              Result.Next_Pos := After_End;
                              Found_End       := True;
                           end if;
                        end;
                        exit Collect;
                     end if;

                     if Is_Base64_Char (Input (Pos)) then
                        if Expected_Label = Label_Unknown
                          or else Result.Label = Expected_Label
                        then
                           if B64_Len < Max_B64 then
                              B64_Len           := B64_Len + 1;
                              B64_Buf (B64_Len) := Input (Pos);
                           else
                              Result.Oversize := True;
                           end if;
                        end if;
                     elsif not Is_PEM_Whitespace (Input (Pos)) then
                        Bad_Body := True;
                     end if;

                     Pos := Pos + 1;
                  end loop Collect;

                  if not Found_End
                    or else Bad_Body
                    or else Result.Oversize
                    or else (Expected_Label /= Label_Unknown
                             and then Result.Label /= Expected_Label)
                  then
                     pragma Warnings (GNATprove, Off, "statement has no effect");
                     pragma Warnings (GNATprove, Off, "*is set by*");
                     Scrub_B64 (B64_Buf);
                     pragma Warnings (GNATprove, On, "*is set by*");
                     pragma Warnings (GNATprove, On, "statement has no effect");
                     return;
                  end if;

                  --  Base64 decode -> DER as X509.Byte_Seq
                  if B64_Len > 0
                    and then B64_Len mod 4 = 0
                    and then SPARKTLSCrypto.Base64.Validate (B64_Buf (1 .. B64_Len))
                  then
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
                              pragma Warnings (GNATprove, Off, "statement has no effect");
                              pragma Warnings (GNATprove, Off, "*is set by*");
                              Sanitize (DER);
                              pragma Warnings (GNATprove, On, "*is set by*");
                              pragma Warnings (GNATprove, On, "statement has no effect");
                              Result.DER_Len := X509.N32 (Got);
                              Result.OK      := True;
                           end;
                        end if;
                     end;
                  end if;

                  pragma Warnings (GNATprove, Off, "statement has no effect");
                  pragma Warnings (GNATprove, Off, "*is set by*");
                  Scrub_B64 (B64_Buf);
                  pragma Warnings (GNATprove, On, "*is set by*");
                  pragma Warnings (GNATprove, On, "statement has no effect");
                  return;
               end if;

               if not Is_Valid_Label_Char (Input (Label_End))
                 or else Label_End - Label_Start >= Max_Label_Length
               then
                  exit Find_Label_End;
               end if;
               Label_End := Label_End + 1;
            end loop Find_Label_End;
         end if;

         Pos := Pos + 1;
      end loop Find_Begin;
   end Decode;

end SPARKTLS.PEM;
