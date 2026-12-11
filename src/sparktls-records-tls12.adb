with Interfaces;     use Interfaces;
with SPARKNaCl.AES;
with SPARKNaCl.Core; use SPARKNaCl.Core;
with SPARKNaCl.MAC;
with SPARKNaCl.Secretbox;
with SPARKNaCl.Stream;
with SPARKTLSCrypto.AES_GCM;
use SPARKTLSCrypto;
with SPARKTLS.RFLX_Bridge; use SPARKTLS.RFLX_Bridge;

--  TLS 1.2 Record Layer  AEAD (GCM + ChaCha20-Poly1305)
--
--  Key differences from TLS 1.3 (sparktls-records.adb):
--
--    Nonce:   TLS 1.2 = implicit_IV[4] || seq_num[8]
--             TLS 1.3 = IV[12] XOR counter
--
--    AAD:     TLS 1.2 = seq_num[8] || type[1] || version[2] || plaintext_len[2]
--             TLS 1.3 = record header (type[1] || version[2] || ciphertext_len[2])
--
--    Record:  TLS 1.2 = header[5] || explicit_nonce[8] || ciphertext || tag[16]
--             TLS 1.3 = header[5] || ciphertext || tag[16]
--
--    Content: TLS 1.2 = no inner content type, no zero padding
--             TLS 1.3 = inner content type byte + optional zero padding

package body SPARKTLS.Records.TLS12
  with SPARK_Mode => On
is
   use SPARKNaCl.AES;

   --  Helper: 2-byte big-endian encoding
   function TS16 (U : Unsigned_16) return Byte_Seq
   with Post => TS16'Result'First = 0 and TS16'Result'Length = 2
   is
      X : Byte_Seq (0 .. 1) := (others => 0);
   begin
      X (0) := Byte (U / 256);
      X (1) := Byte (U mod 256);
      return X;
   end TS16;

   --  Helper: write bytes into output buffer
   procedure Write_To_Output (Output : in out IO_Buffer; Data : in Byte_Seq; OK : out Boolean)
   with
     Pre  => Data'First = 0 and Data'Last < N32'Last,
     --  Monotone growth + strictly-positive after a nonempty write: what
     --  Build_Encrypted_Record_12's Post needs to promise Write_Pos > 0.
     Post =>
       (if OK
        then
          Output.Write_Pos >= Output.Write_Pos'Old
          and (if Data'Length > 0 then Output.Write_Pos > 0))
   is
   begin
      if Data'Length = 0 then
         OK := True;
         return;
      end if;

      declare
         Len : constant N32 := N32 (Data'Length);
      begin
         if Free_Space (Output) >= Len then
            Copy_In (Output.Storage (Ix (Output.Write_Pos) .. Ix (Output.Write_Pos + Len - 1)), Data);
            Output.Write_Pos := Output.Write_Pos + Len;
            OK := True;
         else
            OK := False;
         end if;
      end;
   end Write_To_Output;

   procedure Scrub_Local_12 (R : out Byte_Seq)
   with
     Global => null,
     No_Inline,
     Post   => (for all I in R'Range => R (I) = 0);

   procedure Scrub_Local_12 (R : out Byte_Seq) is
   begin
      R := (others => 0);
      pragma Inspection_Point (R);
   end Scrub_Local_12;

   --  RFC 5288 3: Construct 12-byte GCM nonce from 4-byte implicit IV
   --  and 8-byte sequence number (big-endian).
   --  nonce = implicit_IV[4] || seq_num[8]
   function Make_Nonce_12 (Implicit_IV : Byte_Seq; Seq_Num : Record_Counter) return Bytes_12
   is
     (0  => Implicit_IV (Implicit_IV'First),
      1  => Implicit_IV (Implicit_IV'First + 1),
      2  => Implicit_IV (Implicit_IV'First + 2),
      3  => Implicit_IV (Implicit_IV'First + 3),
      4  => Byte (Shift_Right (Seq_Num, 56) and 16#FF#),
      5  => Byte (Shift_Right (Seq_Num, 48) and 16#FF#),
      6  => Byte (Shift_Right (Seq_Num, 40) and 16#FF#),
      7  => Byte (Shift_Right (Seq_Num, 32) and 16#FF#),
      8  => Byte (Shift_Right (Seq_Num, 24) and 16#FF#),
      9  => Byte (Shift_Right (Seq_Num, 16) and 16#FF#),
      10 => Byte (Shift_Right (Seq_Num, 8) and 16#FF#),
      11 => Byte (Seq_Num and 16#FF#))
   with Pre => Implicit_IV'Length >= 4 and then Implicit_IV'First <= N32'Last - 3;

   --  RFC 7905 2 (ChaCha20-Poly1305 in TLS 1.2):
   --    pad seq_num to 96 bits on the left, XOR with the 12-byte
   --    implicit IV. No on-wire `explicit_nonce` field.
   function Make_Nonce_ChaCha20 (Implicit_IV : Byte_Seq; Seq_Num : Record_Counter) return Bytes_12
   is
     (0  => Implicit_IV (Implicit_IV'First),
      1  => Implicit_IV (Implicit_IV'First + 1),
      2  => Implicit_IV (Implicit_IV'First + 2),
      3  => Implicit_IV (Implicit_IV'First + 3),
      4  => Implicit_IV (Implicit_IV'First + 4) xor Byte (Shift_Right (Seq_Num, 56) and 16#FF#),
      5  => Implicit_IV (Implicit_IV'First + 5) xor Byte (Shift_Right (Seq_Num, 48) and 16#FF#),
      6  => Implicit_IV (Implicit_IV'First + 6) xor Byte (Shift_Right (Seq_Num, 40) and 16#FF#),
      7  => Implicit_IV (Implicit_IV'First + 7) xor Byte (Shift_Right (Seq_Num, 32) and 16#FF#),
      8  => Implicit_IV (Implicit_IV'First + 8) xor Byte (Shift_Right (Seq_Num, 24) and 16#FF#),
      9  => Implicit_IV (Implicit_IV'First + 9) xor Byte (Shift_Right (Seq_Num, 16) and 16#FF#),
      10 => Implicit_IV (Implicit_IV'First + 10) xor Byte (Shift_Right (Seq_Num, 8) and 16#FF#),
      11 => Implicit_IV (Implicit_IV'First + 11) xor Byte (Seq_Num and 16#FF#))
   with Pre => Implicit_IV'Length >= 12 and then Implicit_IV'First <= N32'Last - 11;

   --  Formal injectivity lemmas (RFC 5288 3 / RFC 7905 2): distinct sequence
   --  numbers yield distinct AEAD nonces for a fixed implicit IV.
   procedure Lemma_Nonce_12_Injective
     (Implicit_IV : Byte_Seq; C1, C2 : Record_Counter)
   with
     Ghost,
     Pre  => Implicit_IV'Length >= 4 and then Implicit_IV'First <= N32'Last - 3 and then C1 /= C2,
     Post => Make_Nonce_12 (Implicit_IV, C1) /= Make_Nonce_12 (Implicit_IV, C2);

   procedure Lemma_Nonce_12_Injective
     (Implicit_IV : Byte_Seq; C1, C2 : Record_Counter) is
   begin
      null;
   end Lemma_Nonce_12_Injective;

   procedure Lemma_Nonce_ChaCha20_Injective
     (Implicit_IV : Byte_Seq; C1, C2 : Record_Counter)
   with
     Ghost,
     Pre  => Implicit_IV'Length >= 12 and then Implicit_IV'First <= N32'Last - 11 and then C1 /= C2,
     Post => Make_Nonce_ChaCha20 (Implicit_IV, C1) /= Make_Nonce_ChaCha20 (Implicit_IV, C2);

   procedure Lemma_Nonce_ChaCha20_Injective
     (Implicit_IV : Byte_Seq; C1, C2 : Record_Counter)
   is
      F  : constant N32 := Implicit_IV'First;
      N1 : constant Bytes_12 := Make_Nonce_ChaCha20 (Implicit_IV, C1);
      N2 : constant Bytes_12 := Make_Nonce_ChaCha20 (Implicit_IV, C2);
   begin
      pragma Assert
        ((N1 (4) xor Implicit_IV (F + 4)) = Byte (Shift_Right (C1, 56) and 16#FF#)
         and (N2 (4) xor Implicit_IV (F + 4)) = Byte (Shift_Right (C2, 56) and 16#FF#));
      pragma Assert
        ((N1 (5) xor Implicit_IV (F + 5)) = Byte (Shift_Right (C1, 48) and 16#FF#)
         and (N2 (5) xor Implicit_IV (F + 5)) = Byte (Shift_Right (C2, 48) and 16#FF#));
      pragma Assert
        ((N1 (6) xor Implicit_IV (F + 6)) = Byte (Shift_Right (C1, 40) and 16#FF#)
         and (N2 (6) xor Implicit_IV (F + 6)) = Byte (Shift_Right (C2, 40) and 16#FF#));
      pragma Assert
        ((N1 (7) xor Implicit_IV (F + 7)) = Byte (Shift_Right (C1, 32) and 16#FF#)
         and (N2 (7) xor Implicit_IV (F + 7)) = Byte (Shift_Right (C2, 32) and 16#FF#));
      pragma Assert
        ((N1 (8) xor Implicit_IV (F + 8)) = Byte (Shift_Right (C1, 24) and 16#FF#)
         and (N2 (8) xor Implicit_IV (F + 8)) = Byte (Shift_Right (C2, 24) and 16#FF#));
      pragma Assert
        ((N1 (9) xor Implicit_IV (F + 9)) = Byte (Shift_Right (C1, 16) and 16#FF#)
         and (N2 (9) xor Implicit_IV (F + 9)) = Byte (Shift_Right (C2, 16) and 16#FF#));
      pragma Assert
        ((N1 (10) xor Implicit_IV (F + 10)) = Byte (Shift_Right (C1, 8) and 16#FF#)
         and (N2 (10) xor Implicit_IV (F + 10)) = Byte (Shift_Right (C2, 8) and 16#FF#));
      pragma Assert
        ((N1 (11) xor Implicit_IV (F + 11)) = Byte (C1 and 16#FF#)
         and (N2 (11) xor Implicit_IV (F + 11)) = Byte (C2 and 16#FF#));
   end Lemma_Nonce_ChaCha20_Injective;

   --  RFC 5246 6.2.3.3: Build the 13-byte AAD for AEAD.
   --  additional_data = seq_num[8] || type[1] || version[2] || length[2]
   --  where length = PLAINTEXT length (not ciphertext)
   function Build_AAD
     (Seq_Num : Record_Counter; Content_Type : Byte; Plaintext_Len : N32) return Byte_Seq
   with
     Pre  => Plaintext_Len <= Max_Record_Plaintext,
     Post =>
       Build_AAD'Result'First = 0
       and then Build_AAD'Result'Last = AAD_Len - 1
       and then (for all I in 0 .. 7 =>
                   Build_AAD'Result (N32 (I))
                     = Byte (Shift_Right (Seq_Num, (7 - I) * 8) and 16#FF#))
       and then Build_AAD'Result (8) = Content_Type
       and then Build_AAD'Result (9) = TLS12_Version_Major
       and then Build_AAD'Result (10) = TLS12_Version_Minor
       and then Build_AAD'Result (11) = Byte (Plaintext_Len / 256)
       and then Build_AAD'Result (12) = Byte (Plaintext_Len mod 256)
   is
      AAD : Byte_Seq (0 .. AAD_Len - 1) := (others => 0);
   begin
      --  Bytes 0..7: sequence number (big-endian)
      for I in 0 .. 7 loop
         AAD (N32 (I)) := Byte (Shift_Right (Seq_Num, (7 - I) * 8) and 16#FF#);
         pragma Loop_Invariant
           (for all J in 0 .. I =>
              AAD (N32 (J)) = Byte (Shift_Right (Seq_Num, (7 - J) * 8) and 16#FF#));
      end loop;

      --  Byte 8: content type
      AAD (8) := Content_Type;

      --  Bytes 9..10: version (0x0303 = TLS 1.2)
      AAD (9) := TLS12_Version_Major;
      AAD (10) := TLS12_Version_Minor;

      --  Bytes 11..12: plaintext length (big-endian)
      AAD (11) := Byte (Plaintext_Len / 256);
      AAD (12) := Byte (Plaintext_Len mod 256);

      return AAD;
   end Build_AAD;

   procedure Verify_ChaCha20_Empty_Ciphertext
     (Tag   : Bytes_16;
      N     : ChaCha20_IETF_Nonce;
      K     : ChaCha20_Key;
      AAD   : Byte_Seq;
      Valid : out Boolean)
   with
     Pre => AAD'First = 0 and AAD'Length = AAD_Len and AAD'Last < N32'Last,
     Always_Terminates => False
   is
      OTK_Bytes : Bytes_32;
      OTK       : SPARKNaCl.MAC.Poly_1305_Key;
      Auth      : Byte_Seq (0 .. 31) := (others => 0);
      L         : Unsigned_64 := Unsigned_64 (AAD'Length);
   begin
      SPARKNaCl.Stream.ChaCha20_IETF (OTK_Bytes, N, K, 0);
      SPARKNaCl.MAC.Construct (OTK, OTK_Bytes);
      Scrub_Local_12 (OTK_Bytes);

      Auth (0 .. AAD_Len - 1) := AAD;

      for I in N32 range 16 .. 23 loop
         Auth (I) := Byte (L and 16#FF#);
         L := Shift_Right (L, 8);
      end loop;

      Valid := SPARKNaCl.MAC.Onetimeauth_Verify (Tag, Auth, OTK);
      pragma Warnings (GNATprove, Off, "statement has no effect");
      SPARKNaCl.MAC.Sanitize (OTK);
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Verify_ChaCha20_Empty_Ciphertext;

   --  Encode sequence number as 8-byte big-endian explicit nonce
   function Seq_To_Bytes (Seq : Unsigned_64) return Byte_Seq
   with Post => Seq_To_Bytes'Result'First = 0 and Seq_To_Bytes'Result'Last = 7;

   function Seq_To_Bytes (Seq : Unsigned_64) return Byte_Seq is
      B : Byte_Seq (0 .. 7) := (others => 0);
   begin
      for I in 0 .. 7 loop
         B (N32 (I)) := Byte (Shift_Right (Seq, (7 - I) * 8) and 16#FF#);
      end loop;
      return B;
   end Seq_To_Bytes;

   ------------------------------------------------------------------
   --  Build_Encrypted_Record_12
   ------------------------------------------------------------------

   procedure Build_Encrypted_Record_12
     (Plaintext    : in Byte_Seq;
      Content_Type : in Byte;
      Keys         : in out Traffic_Keys;
      Implicit_IV  : in Byte_Seq;
      Output       : in out IO_Buffer;
      Bytes_Out    : out N32)
   is
      pragma Assert (Plaintext'Last < Max_Record_Plaintext);
      PT_Len : constant N32 := N32 (Plaintext'Length);

      --  The sequence number this record is sealed under. Snapshotted so
      --  every use below is unambiguous; the channel counter advances
      --  exactly once, at the end. Space_Left (the Pre) bounds it below
      --  2**23, so the increment is trivially inside Record_Counter.
      Seq_Num : constant Record_Counter := Keys.Counter;

      --  RFC 7905 2: ChaCha20-Poly1305 omits the on-wire explicit
      --  nonce. AES-GCM (RFC 5288 3) includes it.
      Is_ChaCha20        : constant Boolean := Keys.Suite = Suite_CHACHA20_POLY1305_SHA256;
      Wire_Exp_Nonce_Len : constant N32 := (if Is_ChaCha20 then 0 else Explicit_Nonce_Len);

      --  Output = header[5] + [explicit_nonce[8] for GCM] +
      --           ciphertext[PT_Len] + tag[16]
      Total : constant N32 := Record_Header_Size + Wire_Exp_Nonce_Len + PT_Len + GCM_Tag_Len;

      --  Record header: fragment_length = [explicit_nonce] + cipher + tag
      Frag_Len : constant N32 := Wire_Exp_Nonce_Len + PT_Len + GCM_Tag_Len;

      Nonce      : Bytes_12;
      AAD        : Byte_Seq (0 .. AAD_Len - 1);
      Ciphertext : Byte_Seq (0 .. Plaintext'Last);
      Tag        : Bytes_16;
      Exp_Nonce  : Byte_Seq (0 .. 7);
      OK         : Boolean;
   begin
      --  Refuse uninitialized or scrubbed keys (Suite_None / non-AEAD suite).
      if Keys.Suite not in TLS13_Suite then
         Bytes_Out := 0;
         return;
      end if;

      --  The channel defends itself: refuse an exhausted budget before
      --  the AEAD below burns a nonce. Executes in every build.
      if not Space_Left (Keys) then
         Bytes_Out := 0;
         return;
      end if;

      Bytes_Out := 0;

      --  Atomic record emission: refuse up front if the WHOLE record does
      --  not fit, BEFORE the AEAD consumes a nonce -- the TLS 1.3 builder's
      --  order. Until 2026-09 this check sat after the seal, so an
      --  output-full refusal burned a sequence number (latent: every
      --  caller treats Bytes_Out = 0 as fatal or pre-checks the space).
      if Free_Space (Output) < Total then
         return;
      end if;

      --  Construct the AEAD nonce per suite (see helpers above).
      if Is_ChaCha20 then
         Nonce := Make_Nonce_ChaCha20 (Implicit_IV, Seq_Num);
      else
         Nonce := Make_Nonce_12 (Implicit_IV, Seq_Num);
      end if;

      --  Build 13-byte AAD with PLAINTEXT length (not ciphertext!)
      AAD := Build_AAD (Seq_Num, Content_Type, PT_Len);

      pragma Assert (Ciphertext'First = 0);
      pragma Assert (Ciphertext'Last = Plaintext'Last);

      --  Encrypt
      case Keys.Suite is
         when Suite_AES_128_GCM_SHA256 =>
            declare
               AES_Key : constant AES128_Key := Construct (Keys.Key (0 .. 15));
            begin
               AES_GCM.Encrypt
                 (C   => Ciphertext,
                  Tag => Tag,
                  M   => Plaintext,
                  N   => Nonce,
                  K   => AES_Key,
                  AAD => AAD);
            end;

         when Suite_AES_256_GCM_SHA384 =>
            declare
               AES_Key : constant AES256_Key := Construct (Keys.Key);
            begin
               AES_GCM.Encrypt_256
                 (C   => Ciphertext,
                  Tag => Tag,
                  M   => Plaintext,
                  N   => Nonce,
                  K   => AES_Key,
                  AAD => AAD);
            end;

         when others =>
            --  ChaCha20-Poly1305
            declare
               Key : constant ChaCha20_Key := Construct (Keys.Key);
            begin
               SPARKNaCl.Secretbox.Create
                 (C   => Ciphertext,
                  Tag => Tag,
                  M   => Plaintext,
                  N   => ChaCha20_IETF_Nonce (Nonce),
                  K   => Key,
                  AAD => AAD);
            end;
      end case;

      --  The nonce is consumed: advance the channel. Nothing below can
      --  refuse any more (space was checked before the seal).
      Keys.Counter := Keys.Counter + 1;

      --  Build record header: content_type || 0x0303 || fragment_length.
      --  RFC 5246 6.2.1: version = negotiated (0x0303 for TLS 1.2).
      pragma Assert (SPARKTLS.Record_Version_RFC_8446_5_1 (TLS12_Version_Major, TLS12_Version_Minor));

      --  Write: header || [explicit_nonce for GCM] || ciphertext || tag
      Put_Record_Header
        (Output, Content_Type,
         N32 (TLS12_Version_Major) * 256 + N32 (TLS12_Version_Minor), Frag_Len, OK);
      if not OK then
         return;
      end if;

      if not Is_ChaCha20 then
         Exp_Nonce := Seq_To_Bytes (Seq_Num);  --  the snapshot we sealed with
         Write_To_Output (Output, Exp_Nonce, OK);
         if not OK then
            return;
         end if;
      end if;

      Write_To_Output (Output, Ciphertext, OK);
      if not OK then
         return;
      end if;

      Write_To_Output (Output, Tag, OK);
      if not OK then
         return;
      end if;

      Bytes_Out := Total;
   end Build_Encrypted_Record_12;

   ------------------------------------------------------------------
   --  Decrypt_Record_12
   ------------------------------------------------------------------

   procedure Decrypt_Record_12
     (Encrypted   : in Byte_Seq;
      Record_Hdr  : in Byte_Seq;
      Keys        : in out Traffic_Keys;
      Implicit_IV : in Byte_Seq;
      Plaintext   : out Byte_Seq;
      Plain_Len   : out N32;
      Valid       : out Boolean)
   is
      --  RFC 5288 3 (AES-GCM): record body = explicit_nonce[8] +
      --  ciphertext + tag[16]. RFC 7905 2 (ChaCha20-Poly1305): no
      --  explicit nonce, record body = ciphertext + tag[16].
      Is_ChaCha20        : constant Boolean := Keys.Suite = Suite_CHACHA20_POLY1305_SHA256;
      Wire_Exp_Nonce_Len : constant N32 := (if Is_ChaCha20 then 0 else Explicit_Nonce_Len);

      Original_Seq : constant Unsigned_64 := Keys.Counter;
   begin
      Plaintext := (others => 0);
      Plain_Len := 0;
      Valid := False;

      --  Refuse uninitialized or scrubbed keys (Suite_None / non-AEAD suite).
      if Keys.Suite not in TLS13_Suite then
         return;
      end if;

      --  The arithmetic limit (2**62; ~73,000 years at 2M records/s;
      --  see Max_Record_Counter and task #115). Fail closed
      --  rather than wrap: a wrapped counter would reuse a nonce. The ONE
      --  place this is checked, for every caller.
      if Keys.Counter = Record_Counter'Last then
         return;
      end if;

      --  RFC 5246 6.1: the counter MUST advance even on failure. Do this
      --  up front so every early-return path satisfies the Post and the
      --  runtime invariant.
      Keys.Counter := Original_Seq + 1;

      --  Defense-in-depth: verify input is large enough for [nonce] + tag,
      --  and (for ChaCha20-Poly1305 per RFC 7905 2, body = ct + tag[16])
      --  reject records whose ciphertext would exceed Max_Record_Plaintext.
      if N32 (Encrypted'Length) < Wire_Exp_Nonce_Len + GCM_Tag_Len
        or else N32 (Encrypted'Length) > Max_Record_Plaintext + Wire_Exp_Nonce_Len + GCM_Tag_Len
      then
         return;
      end if;

      declare
         CT_Len    : constant N32 := N32 (Encrypted'Length) - Wire_Exp_Nonce_Len - GCM_Tag_Len;
         Exp_Nonce : Byte_Seq (0 .. 7) := (others => 0);
         Nonce     : Bytes_12 := (others => 0);
         AAD       : Byte_Seq (0 .. AAD_Len - 1);
         Tag       : Bytes_16;
      begin
         --  Extract explicit nonce (GCM only), ciphertext, and tag.
         if not Is_ChaCha20 then
            for I in N32 range 0 .. 7 loop
               Exp_Nonce (I) := Encrypted (I);
            end loop;
         end if;
         for I in N32 range 0 .. 15 loop
            Tag (I) := Encrypted (Wire_Exp_Nonce_Len + CT_Len + I);
         end loop;

         --  Build the AEAD nonce per suite.
         if Is_ChaCha20 then
            Nonce := Make_Nonce_ChaCha20 (Implicit_IV, Original_Seq);
         else
            --  GCM nonce: implicit_IV[4] || explicit_nonce[8]
            Nonce (0) := Implicit_IV (Implicit_IV'First);
            Nonce (1) := Implicit_IV (Implicit_IV'First + 1);
            Nonce (2) := Implicit_IV (Implicit_IV'First + 2);
            Nonce (3) := Implicit_IV (Implicit_IV'First + 3);
            for I in N32 range 0 .. 7 loop
               Nonce (4 + I) := Exp_Nonce (I);
            end loop;
         end if;

         --  Build AAD: seq_num || content_type || version || plaintext_length
         --  Content type from record header byte 0
         --  Plaintext length = ciphertext length (no inner type byte in 1.2)
         AAD := Build_AAD (Original_Seq, Record_Hdr (Record_Hdr'First), CT_Len);

         if CT_Len = 0 then
            case Keys.Suite is
               when Suite_AES_128_GCM_SHA256 =>
                  declare
                     AES_Key : constant AES128_Key := Construct (Keys.Key (0 .. 15));
                  begin
                     AES_GCM.Verify_Empty_Ciphertext
                       (Status => Valid, Tag => Tag, N => Nonce, K => AES_Key, AAD => AAD);
                  end;

               when Suite_AES_256_GCM_SHA384 =>
                  declare
                     AES_Key : constant AES256_Key := Construct (Keys.Key);
                  begin
                     AES_GCM.Verify_Empty_Ciphertext_256
                       (Status => Valid, Tag => Tag, N => Nonce, K => AES_Key, AAD => AAD);
                  end;

               when others =>
                  declare
                     Key : constant ChaCha20_Key := Construct (Keys.Key);
                  begin
                     Verify_ChaCha20_Empty_Ciphertext
                       (Tag   => Tag,
                        N     => ChaCha20_IETF_Nonce (Nonce),
                        K     => Key,
                        AAD   => AAD,
                        Valid => Valid);
                  end;
            end case;
            return;
         end if;

         --  Decrypt
         declare
            --  0-based copy of ciphertext for AEAD (requires First = 0).
            CT_Copy   : Byte_Seq (0 .. CT_Len - 1);
            Decrypted : Byte_Seq (0 .. CT_Len - 1);
         begin
            for I in N32 range 0 .. CT_Len - 1 loop
               CT_Copy (I) := Encrypted (Wire_Exp_Nonce_Len + I);
            end loop;

            case Keys.Suite is
               when Suite_AES_128_GCM_SHA256 =>
                  declare
                     AES_Key : constant AES128_Key := Construct (Keys.Key (0 .. 15));
                  begin
                     AES_GCM.Decrypt
                       (M      => Decrypted,
                        Status => Valid,
                        Tag    => Tag,
                        C      => CT_Copy,
                        N      => Nonce,
                        K      => AES_Key,
                        AAD    => AAD);
                  end;

               when Suite_AES_256_GCM_SHA384 =>
                  declare
                     AES_Key : constant AES256_Key := Construct (Keys.Key);
                  begin
                     AES_GCM.Decrypt_256
                       (M      => Decrypted,
                        Status => Valid,
                        Tag    => Tag,
                        C      => CT_Copy,
                        N      => Nonce,
                        K      => AES_Key,
                        AAD    => AAD);
                  end;

               when others =>
                  declare
                     Key : constant ChaCha20_Key := Construct (Keys.Key);
                  begin
                     SPARKNaCl.Secretbox.Open
                       (M      => Decrypted,
                        Status => Valid,
                        Tag    => Tag,
                        C      => CT_Copy,
                        N      => ChaCha20_IETF_Nonce (Nonce),
                        K      => Key,
                        AAD    => AAD);
                  end;
            end case;

            if not Valid then
               Scrub_Local_12 (Decrypted);
               return;
            end if;

            --  TLS 1.2: no inner content type, no zero padding.
            --  The decrypted data IS the plaintext directly.
            Plain_Len := CT_Len;
            Plaintext (0 .. CT_Len - 1) := Decrypted;
            Scrub_Local_12 (Decrypted);
         end;
      end;
   end Decrypt_Record_12;

   ------------------------------------------------------------------
   --  Build_Alert_Record_12
   ------------------------------------------------------------------

   procedure Build_Alert_Record_12
     (Level       : in Byte;
      Desc        : in Byte;
      Keys        : in out Traffic_Keys;
      Implicit_IV : in Byte_Seq;
      Output      : in out IO_Buffer;
      Bytes_Out   : out N32)
   is
      --  Alert payload: level[1] || description[1] = 2 bytes
      Alert : constant Byte_Seq (0 .. 1) := (0 => Level, 1 => Desc);
   begin
      if not Space_Left (Keys) then
         Bytes_Out := 0;
         return;
      end if;
      Build_Encrypted_Record_12
        (Plaintext    => Alert,
         Content_Type => 16#15#,  --  alert
         Keys         => Keys,
         Implicit_IV  => Implicit_IV,
         Output       => Output,
         Bytes_Out    => Bytes_Out);
   end Build_Alert_Record_12;

end SPARKTLS.Records.TLS12;
