with Interfaces;           use Interfaces;
with SPARKNaCl.AES;
with SPARKTLSCrypto.AES_GCM;
with SPARKTLSCrypto.ChaCha20_Poly1305;
use SPARKTLSCrypto;
with SPARKTLS.RFLX_Bridge; use SPARKTLS.RFLX_Bridge;
with RFLX.RFLX_Builtin_Types;
with RFLX.RFLX_Types;
with RFLX.TLS_Alert;
with RFLX.TLS_Alert.Alert;
with RFLX.Tls_Parameters;
with RFLX.TLS_Record.TLS_Record_Header;
with RFLX.TLS_Record;
with RFLX.TLS_Common;
with SPARKTLS.RFLX_Borrow;
with SPARKTLS.AEAD_InPlace;

package body SPARKTLS.Records
  with SPARK_Mode => On
is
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

   procedure Scrub_Local (R : out Byte_Seq)
   with
     Global => null,
     No_Inline,
     Post   => (for all I in R'Range => R (I) = 0);

   procedure Scrub_Local (R : out Byte_Seq) is
   begin
      R := (others => 0);
      pragma Inspection_Point (R);
   end Scrub_Local;

   --  Helper: compute nonce by XOR-ing IV with 64-bit sequence number
   --  RFC 8446 5.3: nonce = IV xor (0^32 || BE64(Counter)).
   function Make_Nonce (IV : Bytes_12; Counter : Unsigned_64) return Bytes_12 is
     (0  => IV (0),
      1  => IV (1),
      2  => IV (2),
      3  => IV (3),
      4  => IV (4) xor Byte (Shift_Right (Counter, 56) and 16#FF#),
      5  => IV (5) xor Byte (Shift_Right (Counter, 48) and 16#FF#),
      6  => IV (6) xor Byte (Shift_Right (Counter, 40) and 16#FF#),
      7  => IV (7) xor Byte (Shift_Right (Counter, 32) and 16#FF#),
      8  => IV (8) xor Byte (Shift_Right (Counter, 24) and 16#FF#),
      9  => IV (9) xor Byte (Shift_Right (Counter, 16) and 16#FF#),
      10 => IV (10) xor Byte (Shift_Right (Counter, 8) and 16#FF#),
      11 => IV (11) xor Byte (Counter and 16#FF#));

   --  Formal injectivity lemma (RFC 8446 5.3): for a fixed traffic IV,
   --  strictly distinct sequence numbers produce strictly distinct AEAD nonces.
   procedure Lemma_Nonce_Injective (IV : Bytes_12; C1, C2 : Unsigned_64)
   with
     Ghost,
     Pre  => C1 /= C2,
     Post => Make_Nonce (IV, C1) /= Make_Nonce (IV, C2);

   procedure Lemma_Nonce_Injective (IV : Bytes_12; C1, C2 : Unsigned_64) is
      N1 : constant Bytes_12 := Make_Nonce (IV, C1);
      N2 : constant Bytes_12 := Make_Nonce (IV, C2);
   begin
      pragma Assert
        ((N1 (4) xor IV (4)) = Byte (Shift_Right (C1, 56) and 16#FF#)
         and (N2 (4) xor IV (4)) = Byte (Shift_Right (C2, 56) and 16#FF#));
      pragma Assert
        ((N1 (5) xor IV (5)) = Byte (Shift_Right (C1, 48) and 16#FF#)
         and (N2 (5) xor IV (5)) = Byte (Shift_Right (C2, 48) and 16#FF#));
      pragma Assert
        ((N1 (6) xor IV (6)) = Byte (Shift_Right (C1, 40) and 16#FF#)
         and (N2 (6) xor IV (6)) = Byte (Shift_Right (C2, 40) and 16#FF#));
      pragma Assert
        ((N1 (7) xor IV (7)) = Byte (Shift_Right (C1, 32) and 16#FF#)
         and (N2 (7) xor IV (7)) = Byte (Shift_Right (C2, 32) and 16#FF#));
      pragma Assert
        ((N1 (8) xor IV (8)) = Byte (Shift_Right (C1, 24) and 16#FF#)
         and (N2 (8) xor IV (8)) = Byte (Shift_Right (C2, 24) and 16#FF#));
      pragma Assert
        ((N1 (9) xor IV (9)) = Byte (Shift_Right (C1, 16) and 16#FF#)
         and (N2 (9) xor IV (9)) = Byte (Shift_Right (C2, 16) and 16#FF#));
      pragma Assert
        ((N1 (10) xor IV (10)) = Byte (Shift_Right (C1, 8) and 16#FF#)
         and (N2 (10) xor IV (10)) = Byte (Shift_Right (C2, 8) and 16#FF#));
      pragma Assert
        ((N1 (11) xor IV (11)) = Byte (C1 and 16#FF#)
         and (N2 (11) xor IV (11)) = Byte (C2 and 16#FF#));
   end Lemma_Nonce_Injective;

   --  Write bytes into output buffer
   procedure Write_To_Output (Output : in out IO_Buffer; Data : in Byte_Seq; OK : out Boolean)
   with
     Pre => Data'First = 0 and Data'Last < N32'Last,
     --  Relates success to the buffer. Without this nothing downstream
     --  can conclude that a successful write left anything pending, so
     --  callers cannot prove Available (Output) > 0 after writing.
     --  Holds on all three paths: empty Data (no change, Length = 0),
     --  successful append (Write_Pos advances by Len, Read_Pos fixed),
     --  and refusal for want of space (no change).
     --  Written as one equation rather than "if OK then ..." so the
     --  'Old is evaluated unconditionally -- a potentially unevaluated
     --  'Old would need its prefix to statically name an entity, which
     --  a function call does not, and would otherwise force either
     --  Unevaluated_Use_Of_Old or an 'Old copy of the whole buffer.
     Post =>
       Output.Read_Pos = Output.Read_Pos'Old
       and OK = (Free_Space (Output)'Old >= N32 (Data'Length))
       and Available (Output) = Available (Output)'Old + (if OK then N32 (Data'Length) else 0)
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


   --  Build a 5-byte record header directly into Output.Storage at byte
   --  position Pos (a 0-based count), in place via Borrow. Does NOT advance
   --  Write_Pos -- for callers (Build_Encrypted_Record) that place records at
   --  explicit offsets and manage Write_Pos themselves.
   procedure Put_Header_At
     (Output       : in out IO_Buffer;
      Pos          : in N32;
      Content_Type : in Byte;
      Version      : in N32;
      Length       : in N32)
   with
     Pre  => Pos <= IO_Buffer_Capacity - Record_Header_Size
             and then Version <= 65535 and then Length <= 65535,
     Post => Output.Write_Pos = Output.Write_Pos'Old
             and then Output.Read_Pos = Output.Read_Pos'Old
   is
      package RH renames RFLX.TLS_Record.TLS_Record_Header;
      Ctx    : RH.Context;
      P      : RBT.Bytes_Ptr;
      Holder : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
   begin
      SPARKTLS.RFLX_Borrow.Borrow
        (Output.Storage,
         Ix (Pos),
         Ix (Pos + Record_Header_Size - 1),
         Holder, P);
      RH.Initialize (Ctx, P);
      RH.Set_Content_Type
        (Ctx, RFLX.TLS_Record.Record_Content_Type_Any (Content_Type));
      RH.Set_Legacy_Record_Version
        (Ctx, RFLX.TLS_Record.Record_Version_Any (Version));
      RH.Set_Length (Ctx, RFLX.TLS_Record.Record_Length_Any (Length));
      RH.Take_Buffer (Ctx, P);
      SPARKTLS.RFLX_Borrow.Discard (P);
   end Put_Header_At;

   --  RFC 8446 5.1 ContentType, shared by the accept path and the
   --  empty-record path of Parse_Record_Header.
   function Content_Of (CT : Byte) return Record_Content is
     (case CT is
        when 16#14# => Content_Change_Cipher_Spec,
        when 16#15# => Content_Alert,
        when 16#16# => Content_Handshake,
        when 16#17# => Content_Application_Data,
        when others => Content_Unknown);

   procedure Parse_Record_Header
     (Data          : in Byte_Seq;
      Avail         : in N32;
      Result        : out Parse_Result;
      Loose_Initial : in Boolean := False)
   is
      --  TLS record header: content_type(1) + version(2) + length(2) = 5
      --  bytes, decoded through the RecordFlux TLS_Record_Header message on a
      --  read-only borrow of the I/O buffer's header window (in place, no
      --  copy; sound because RFLX parse never writes its buffer). All three
      --  fields are tolerant in the spec, so the RFC policy below runs in the
      --  RFC-mandated order and each fault keeps its alert: version, then
      --  length, then type.
      package RH renames RFLX.TLS_Record.TLS_Record_Header;
      Ctx      : RH.Context;
      P        : RBT.Bytes_Ptr;
      Holder   : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
      B        : N32;
      V        : N32;
      CT       : Byte;
      Major    : Byte;
      Minor    : Byte;
      Frag_Len : N32;
   begin
      Result := (OK => False, others => <>);

      if Avail < Record_Header_Size then
         return;
      end if;

      B := Data'First;

      SPARKTLS.RFLX_Borrow.Borrow_Read (Data, B, Record_Header_Size, Holder, P);

      --  Written_Last is mandatory for a parse: the default (0) means
      --  "nothing written yet" (First - 1), which is right for a build but
      --  leaves a parse context empty. All five header bytes are data.
      RH.Initialize
        (Ctx, P, Written_Last => RBT.Bit_Length (Record_Header_Size * 8));
      RH.Verify_Message (Ctx);
      if not RH.Well_Formed_Message (Ctx) then
         --  Unreachable while Written_Last covers all five bytes (tolerant
         --  fields cannot fail). If it ever fires, EVERY record is rejected
         --  and connections stall with no alert (the 2026-09-05 regression:
         --  a bare Initialize left the context empty). Keep the buffer
         --  discipline and report "not a record" exactly as before.
         RH.Take_Buffer (Ctx, P);
         SPARKTLS.RFLX_Borrow.Discard (P);
         return;
      end if;
      CT       := Byte (RH.Get_Content_Type (Ctx));
      V        := N32 (RH.Get_Legacy_Record_Version (Ctx));
      Major    := Byte (V / 256);
      Minor    := Byte (V mod 256);
      Frag_Len := N32 (RH.Get_Length (Ctx));
      RH.Take_Buffer (Ctx, P);
      SPARKTLS.RFLX_Borrow.Discard (P);

      --  RFC 8446 5.1 / RFC 5246 6.2.1: the record-layer version
      --  must encode some TLS version. The major byte must be 0x03;
      --  the minor byte one of 0x01 (TLS 1.0) .. 0x04 (TLS 1.3) for
      --  every record except the very first ClientHello (where
      --  Loose_Initial relaxes the minor-byte check -- RFC 8446 5.1
      --  / RFC 5246 E.1 / BoGo LooseInitialRecordVersion).
      if Major /= 16#03# then
         Result.Bad_Version := True;
         return;
      end if;
      if not Loose_Initial and then Minor not in 16#01# .. 16#04# then
         Result.Bad_Version := True;
         return;
      end if;
      --  Pin the field-level invariant for downstream proofs.
      pragma Assert (Loose_Initial or else Record_Version_Valid_RFC_8446_5_1 (Major, Minor));

      --  RFC 8446 5.1: plaintext fragment <= 2^14
      --  RFC 8446 5.2: encrypted fragment <= 2^14 + 256
      declare
         Max_Len : constant N32 := (if CT = 16#17# then Max_Fragment + 256 else Max_Fragment);
      begin
         if Frag_Len = 0 or else Frag_Len > Max_Len then
            --  Both faults raise Overflow, so every consumer fails closed
            --  on one flag. Empty and Content let the consumer choose the
            --  RFC alert through Overflow_Error: a zero-length record is
            --  not an overflow (tlsfuzzer chacha20 "0 bytes long
            --  ciphertext" expects bad_record_mac).
            Result.Overflow := True;
            Result.Empty    := Frag_Len = 0;
            Result.Content  := Content_Of (CT);
            return;
         end if;
      end;

      if Avail < Record_Header_Size + Frag_Len then
         return;  --  need more data
      end if;

      Result.Fragment_Pos := Record_Header_Size;
      Result.Fragment_Len := Frag_Len;
      --  RFC 8446 5.1/5.2: any fragment that survived the length
      --  check above satisfies the per-type max. The pragma pins the
      --  invariant -- a future loosening of Max_Len (e.g., dropping
      --  the type-conditioned cap) would break SPARK proof here.
      pragma Assert (Record_Length_Bound_RFC_8446_5_1 (CT, Result.Fragment_Len));
      Result.Record_Len := Record_Header_Size + Frag_Len;

      case CT is
         when 16#16# =>
            Result.Content := Content_Handshake;
            Result.OK := True;

         when 16#15# =>
            Result.Content := Content_Alert;
            Result.OK := True;

         when 16#17# =>
            Result.Content := Content_Application_Data;
            Result.OK := True;

         when 16#14# =>
            Result.Content := Content_Change_Cipher_Spec;
            Result.OK := True;

         when others =>
            null;  --  unknown content type, OK stays False
      end case;
      --  RFC 8446 5.1: every accepted record matches one of the
      --  RFC-recognized types. Pin the property; a future edit that
      --  added 0x18 or similar must update both the case AND the
      --  predicate, otherwise SPARK proof fails here.
      pragma Assert (if Result.OK then Outer_Content_Type_Valid_RFC_8446_5_1 (CT));
   end Parse_Record_Header;

   procedure Build_Handshake_Record
     (Fragment  : in Byte_Seq;
      Output    : in out IO_Buffer;
      Bytes_Out : out N32)
   is
      --  TLS record: type(1) + version(2) + length(2) + fragment
      --  Manual construction replaces RFLX to eliminate 'Unrestricted_Access.
      Frag_Len : constant N32 := N32 (Fragment'Length);
      OK       : Boolean;
   begin
      Bytes_Out := 0;

      --  Atomic emission: refuse up front if header + fragment do not both fit,
      --  so Put_Record_Header never leaves an orphaned 5-byte header in Output.
      if Free_Space (Output) < Record_Header_Size + Frag_Len then
         return;
      end if;

      --  Build 5-byte header: Handshake (0x16) + TLS 1.2 (0x0303) + length
      --  RFC 8446 5.1: SHOULD be 0x0303 for all records after ClientHello.
      --  RFC 5246 6.2.1: record version = negotiated version (0x0303).
      pragma Assert (Record_Version_RFC_8446_5_1 (16#03#, 16#03#));
      Put_Record_Header (Output, 16#16#, 16#0303#, Frag_Len, OK);
      if not OK then
         return;
      end if;

      Write_To_Output (Output, Fragment, OK);
      if not OK then
         return;
      end if;

      Bytes_Out := Record_Header_Size + Frag_Len;
   end Build_Handshake_Record;

   procedure Build_Initial_ClientHello_Record
     (Fragment  : in Byte_Seq;
      Output    : in out IO_Buffer;
      Bytes_Out : out N32)
   is
      Frag_Len : constant N32 := N32 (Fragment'Length);
      OK       : Boolean;
   begin
      Bytes_Out := 0;

      --  Atomic emission: refuse up front if header + fragment do not both fit.
      if Free_Space (Output) < Record_Header_Size + Frag_Len then
         return;
      end if;

      --  RFC 8446 5.1: legacy_record_version = 0x0301 (TLS 1.0) for
      --  the initial ClientHello. Middleboxes more reliably forward
      --  the record when it claims TLS 1.0 than TLS 1.2.
      Put_Record_Header (Output, 16#16#, 16#0301#, Frag_Len, OK);
      if not OK then
         return;
      end if;

      Write_To_Output (Output, Fragment, OK);
      if not OK then
         return;
      end if;

      Bytes_Out := Record_Header_Size + Frag_Len;
   end Build_Initial_ClientHello_Record;

   procedure Build_Encrypted_Record
     (Plaintext  : in Byte_Seq;
      Inner_Type : in Byte;
      Keys       : in out Traffic_Keys;
      Output     : in out IO_Buffer;
      Bytes_Out  : out N32;
      Prepared   : in SPARKTLSCrypto.AES_GCM.Prepared_Key :=
        SPARKTLSCrypto.AES_GCM.Unprepared_Key)
   is
      Inner_Len : constant N32 := N32 (Plaintext'Length) + 1;
      Enc_Len   : constant N32 := Inner_Len + Tag_Size;
      Total     : constant N32 := Record_Header_Size + Enc_Len;
      Hdr       : Byte_Seq (0 .. 4) := (others => 0);
      Tag       : Bytes_16;
      Nonce     : Bytes_12;
   begin
      Bytes_Out := 0;

      --  Refuse uninitialized or scrubbed keys (Suite_None / non-AEAD suite).
      if Keys.Suite not in TLS13_Suite then
         return;
      end if;

      --  Bail if Output can't fit the whole record (header + ciphertext
      --  + tag). The atomic-flight callers gate on this too, but we
      --  need to know before reserving slice positions below.
      if Free_Space (Output) < Total then
         return;
      end if;

      pragma Assert (Record_Version_RFC_8446_5_1 (16#03#, 16#03#));

      --  RFC 8446 5.3 / 5.5 + NIST SP 800-38D: enforce the write-side AEAD
      --  confidentiality cap (Space_Left => Counter < Rekey_After_Records = 2**23)
      --  directly in the channel builder so no caller -- including alerts or
      --  direct callers outside Write_Plaintext -- can ever encrypt past the
      --  AEAD usage limit or wrap Unsigned_64 into nonce reuse. Matches
      --  Records.TLS12.Build_Encrypted_Record_12.
      if not Space_Left (Keys) then
         Bytes_Out := 0;
         return;
      end if;

      Nonce := Make_Nonce (Keys.IV, Keys.Counter);
      Keys.Counter := Keys.Counter + 1;

      declare
         Hdr_Pos : constant N32 := Output.Write_Pos;
         CT_Pos  : constant N32 := Hdr_Pos + Record_Header_Size;
         Tag_Pos : constant N32 := CT_Pos + Inner_Len;
      begin
         --  Header at [Hdr_Pos .. Hdr_Pos + 4], built in place; keep a copy
         --  in Hdr (5 bytes) for the AEAD AAD, which must be a non-aliased value.
         Put_Header_At (Output, Hdr_Pos, 16#17#, 16#0303#, Enc_Len);
         Hdr := To_NaCl (Output.Storage (Ix (Hdr_Pos) .. Ix (Hdr_Pos + 4)));

         --  Plaintext + content_type byte at [CT_Pos .. Tag_Pos - 1].
         --  This single Plaintext-into-Output copy is the only data
         --  movement at this layer; the prior code did Plaintext ->
         --  Inner -> Ciphertext -> Output (3 copies, ~48 KB extra
         --  shuffle per 16 KB record).
         if Plaintext'Length > 0 then
            for I in N32 range 0 .. N32 (Plaintext'Length) - 1 loop
               Output.Storage (Ix (CT_Pos + I)) := Plaintext (Plaintext'First + I);
            end loop;
         end if;
         Output.Storage (Ix (Tag_Pos - 1)) := Inner_Type;

         --  Encrypt in place + compute tag, slice-aware.
         pragma Assert (Ix (Tag_Pos - 1) <= RBT.Index (N32'Last));
         pragma Assert (N32 (Ix (Tag_Pos - 1)) - N32 (Ix (CT_Pos)) < N32'Last);
         if SPARKTLSCrypto.AES_GCM.Is_Prepared (Prepared) then
            SPARKTLS.AEAD_InPlace.GCM_Encrypt_Prepared
              (Storage  => Output.Storage,
               CT_First => Ix (CT_Pos),
               CT_Last  => Ix (Tag_Pos - 1),
               Tag      => Tag,
               Nonce    => Nonce,
               Context  => Prepared,
               AAD      => Hdr);
         else
         case Keys.Suite is
            when Suite_AES_128_GCM_SHA256 =>
               declare
                  AES_Key : constant AES.AES128_Key := AES.Construct (Keys.Key (0 .. 15));
               begin
                  SPARKTLS.AEAD_InPlace.GCM_Encrypt_128
                    (Storage  => Output.Storage,
                     CT_First => Ix (CT_Pos),
                     CT_Last  => Ix (Tag_Pos - 1),
                     Tag      => Tag,
                     Nonce    => Nonce,
                     Key      => AES_Key,
                     AAD      => Hdr);
               end;

            when Suite_AES_256_GCM_SHA384 =>
               declare
                  AES_Key : constant AES.AES256_Key := AES.Construct (Keys.Key);
               begin
                  SPARKTLS.AEAD_InPlace.GCM_Encrypt_256
                    (Storage  => Output.Storage,
                     CT_First => Ix (CT_Pos),
                     CT_Last  => Ix (Tag_Pos - 1),
                     Tag      => Tag,
                     Nonce    => Nonce,
                     Key      => AES_Key,
                     AAD      => Hdr);
               end;

            when others =>
               --  ChaCha20-Poly1305 (RFC 8439), in place on the storage window
               --  like the AES arms: the plaintext and inner type are already
               --  there, so no separate buffers and no copy back.
               SPARKTLS.AEAD_InPlace.ChaCha20_Poly1305_Encrypt
                 (Storage  => Output.Storage,
                  CT_First => Ix (CT_Pos),
                  CT_Last  => Ix (Tag_Pos - 1),
                  Tag      => Tag,
                  Nonce    => Nonce,
                  Key      => SPARKNaCl.Core.Construct (Keys.Key),
                  AAD      => Hdr);
         end case;
         end if;

         --  Tag at [Tag_Pos .. Tag_Pos + 15]
         for I in 0 .. 15 loop
            Output.Storage (Ix (Tag_Pos + N32 (I))) := Tag (N32 (I));
         end loop;

         Output.Write_Pos := Output.Write_Pos + Total;
      end;
      Bytes_Out := Total;
   end Build_Encrypted_Record;

   procedure Decrypt_Record
     (Encrypted  : in Byte_Seq;
      Record_Hdr : in Byte_Seq;
      Keys       : in out Traffic_Keys;
      Plaintext  : out Byte_Seq;
      Plain_Len  : out N32;
      Inner_Type : out Byte;
      Valid      : out Boolean)
   is
      Cipher_Len : constant N32 := N32 (Encrypted'Length) - Tag_Size;
      Tag        : Bytes_16;
      Nonce      : Bytes_12;
      Decrypted  : Byte_Seq (0 .. Cipher_Len - 1);
   begin
      Plaintext := (others => 0);
      Plain_Len := 0;
      Inner_Type := 0;
      Valid := False;

      --  Defense-in-depth: verify precondition at runtime.
      --  Encrypted must be at least Tag_Size + 1 bytes.
      if N32 (Encrypted'Length) <= Tag_Size then
         return;
      end if;

      --  Extract tag (last 16 bytes)
      Tag := Bytes_16 (Encrypted (Cipher_Len .. Cipher_Len + 15));

      --  Refuse uninitialized or scrubbed keys (Suite_None / non-AEAD suite).
      if Keys.Suite not in TLS13_Suite then
         return;
      end if;

      --  Same fail-closed bound on the receive side. A peer that never
      --  rekeys cannot walk us off the end of the sequence space; Valid
      --  stays False and the caller raises bad_record_mac, which is the
      --  correct outcome -- we genuinely cannot authenticate anything more
      --  under this key.
      if Keys.Counter >= Record_Counter'Last then
         return;
      end if;

      --  Compute nonce
      Nonce := Make_Nonce (Keys.IV, Keys.Counter);
      Keys.Counter := Keys.Counter + 1;

      --  Decrypt with the negotiated AEAD
      case Keys.Suite is
         when Suite_AES_128_GCM_SHA256 =>
            declare
               AES_Key : constant AES.AES128_Key := AES.Construct (Keys.Key (0 .. 15));
            begin
               AES_GCM.Decrypt
                 (M      => Decrypted,
                  Status => Valid,
                  Tag    => Tag,
                  C      => Encrypted (0 .. Cipher_Len - 1),
                  N      => Nonce,
                  K      => AES_Key,
                  AAD    => Record_Hdr);
            end;

         when Suite_AES_256_GCM_SHA384 =>
            declare
               AES_Key : constant AES.AES256_Key := AES.Construct (Keys.Key);
            begin
               AES_GCM.Decrypt_256
                 (M      => Decrypted,
                  Status => Valid,
                  Tag    => Tag,
                  C      => Encrypted (0 .. Cipher_Len - 1),
                  N      => Nonce,
                  K      => AES_Key,
                  AAD    => Record_Hdr);
            end;

         when others =>
            declare
               Key : constant ChaCha20_Key := SPARKNaCl.Core.Construct (Keys.Key);
            begin
               SPARKNaCl.Secretbox.Open
                 (M      => Decrypted,
                  Status => Valid,
                  Tag    => Tag,
                  C      => Encrypted (0 .. Cipher_Len - 1),
                  N      => ChaCha20_IETF_Nonce (Nonce),
                  K      => Key,
                  AAD    => Record_Hdr);
            end;
      end case;

      if not Valid then
         Scrub_Local (Decrypted);
         return;
      end if;

      --  RFC 8446 Section 5.4: Strip trailing zero padding, then
      --  extract the content type byte. The remaining bytes are the
      --  actual plaintext. If no non-zero byte is found, the record
      --  is invalid (zero-length inner plaintext).
      --  Constant-time padding removal: scan ALL bytes to find
      --  the last non-zero byte (content type). No early exit
      --  prevents timing leaks of the padding length.
      --  Branch-free: the position of the last non-zero octet and the
      --  octet itself are selected with masks, so neither the padding
      --  length nor the content type steers a branch or an index (the
      --  old scan branched per octet and then indexed Decrypted by the
      --  secret position).
      declare
         Last_Nonzero : Unsigned_32 := 0;
         CT_Byte      : Unsigned_32 := 0;
         Found_Mask   : Unsigned_32 := 0;
      begin
         for I in N32 range 0 .. Cipher_Len - 1 loop
            pragma Loop_Invariant (Last_Nonzero <= Unsigned_32 (Cipher_Len - 1));
            pragma Loop_Invariant (CT_Byte <= 255);
            pragma Loop_Invariant
              ((Found_Mask = 0 and then CT_Byte = 0)
               or else (Found_Mask = 16#FFFF_FFFF# and then CT_Byte in 1 .. 255));
            declare
               V    : constant Unsigned_32 := Unsigned_32 (Decrypted (I));
               Prev : constant Unsigned_32 := Last_Nonzero with Ghost;
               --  All-ones iff V /= 0: (V or -V) has its top bit set
               --  exactly when V is non-zero.
               NZ   : constant Unsigned_32 := 0 - Shift_Right (V or (0 - V), 31);
            begin
               pragma Assert
                 ((V = 0 and then NZ = 0)
                  or else (V in 1 .. 255 and then NZ = 16#FFFF_FFFF#));
               Last_Nonzero := (Last_Nonzero and not NZ) or (Unsigned_32 (I) and NZ);
               pragma Assert (Last_Nonzero = (if NZ = 0 then Prev else Unsigned_32 (I)));
               CT_Byte      := (CT_Byte and not NZ) or (V and NZ);
               Found_Mask   := Found_Mask or NZ;
            end;
         end loop;

         if Found_Mask = 0 then
            --  All zeros  content type is zero (invalid per RFC 8446 5.4).
            --  AEAD succeeded but inner plaintext is all zeros.
            --  Return Valid = True, Inner_Type = 0, Plain_Len = 0.
            --  Caller checks Inner_Type and sends unexpected_message.
            Inner_Type := 0;
            Plain_Len := 0;
            Scrub_Local (Decrypted);
            --  Copy nothing to Plaintext (Plain_Len = 0)
            return;
         end if;

         Inner_Type := Byte (CT_Byte);
         Plain_Len := N32 (Last_Nonzero);
         --  Last_Nonzero < Cipher_Len <= Encrypted'Length - Tag_Size
         --  Plaintext has same bounds as Encrypted
         pragma Assert (Plain_Len < Cipher_Len);

         if Plain_Len > 0 and then Plain_Len - 1 <= Plaintext'Last then
            Plaintext (0 .. Plain_Len - 1) := Decrypted (0 .. Plain_Len - 1);
         end if;
         Scrub_Local (Decrypted);
      end;
   end Decrypt_Record;

   procedure Put_Record_Header
     (Output       : in out IO_Buffer;
      Content_Type : in Byte;
      Version      : in N32;
      Length       : in N32;
      OK           : out Boolean)
   is
   begin
      if Free_Space (Output) < Record_Header_Size then
         OK := False;
         return;
      end if;
      Put_Header_At (Output, Output.Write_Pos, Content_Type, Version, Length);
      Output.Write_Pos := Output.Write_Pos + Record_Header_Size;
      OK := True;
   end Put_Record_Header;

   procedure Build_CCS_Record
     (Output : in out IO_Buffer; Bytes_Out : out N32)
   is
      OK : Boolean;
   begin
      --  Header in place through RecordFlux; the body is the single fixed
      --  octet 0x01 (RFC 5246 7.1), the same one-byte class as KeyUpdate.
      --  Guarded on 6 bytes so header and body commit together.
      Bytes_Out := 0;
      if Free_Space (Output) < 6 then
         return;
      end if;
      Put_Record_Header (Output, 16#14#, 16#0303#, 1, OK);
      if OK then
         Write_To_Output (Output, (0 => 16#01#), OK);
         if OK then
            Bytes_Out := 6;
         end if;
      end if;
   end Build_CCS_Record;

   procedure Build_Alert_Record
     (Level     : in Byte;
      Desc      : in Byte;
      Keys      : in out Traffic_Keys;
      Output    : in out IO_Buffer;
      Bytes_Out : out N32)
   is
      Alert_Plaintext : Byte_Seq (0 .. 1) := (Level, Desc);
   begin
      Build_Encrypted_Record
        (Plaintext  => Alert_Plaintext,
         Inner_Type => 16#15#,
         Keys       => Keys,
         Output     => Output,
         Bytes_Out  => Bytes_Out);
   end Build_Alert_Record;

   procedure Build_Plaintext_Alert
     (Level     : in Byte;
      Desc      : in Byte;
      Output    : in out IO_Buffer;
      Bytes_Out : out N32)
   is
      use RFLX.TLS_Alert;
      use RFLX.TLS_Alert.Alert;
      use RFLX.Tls_Parameters;

      Alert_Lvl  : RFLX.TLS_Alert.Alert_Level;
      Alert_Desc : RFLX.Tls_Parameters.TLS_Alerts_Enum;
   begin
      Bytes_Out := 0;

      if Level = 1 then
         Alert_Lvl := Warning;
      else
         Alert_Lvl := Fatal;
      end if;

      declare
         Base_Val : constant RFLX.RFLX_Types.Base_Integer := RFLX.RFLX_Types.Base_Integer (Desc);
      begin
         if RFLX.Tls_Parameters.Valid_TLS_Alerts (Base_Val) then
            declare
               A : constant RFLX.Tls_Parameters.TLS_Alerts :=
                 RFLX.Tls_Parameters.To_Actual (Base_Val);
            begin
               if A.Known then
                  Alert_Desc := A.Enum;
               else
                  Alert_Desc := RFLX.Tls_Parameters.Internal_Error;
               end if;
            end;
         else
            Alert_Desc := RFLX.Tls_Parameters.Internal_Error;
         end if;
      end;

      if Free_Space (Output) >= 7 then
         --  Alert body (level, description) built in place at [Wp+5 .. Wp+6]
         --  through the RecordFlux Alert message -- no scratch, no copy.
         declare
            Ctx    : RFLX.TLS_Alert.Alert.Context;
            P      : RBT.Bytes_Ptr;
            Holder : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
         begin
            SPARKTLS.RFLX_Borrow.Borrow
              (Output.Storage,
               Ix (Output.Write_Pos + 5),
               Ix (Output.Write_Pos + 6),
               Holder, P);
            Initialize (Ctx, P);
            Set_Level (Ctx, Alert_Lvl);
            pragma
              Assert
                (RFLX.Tls_Parameters.Valid_TLS_Alerts
                   (RFLX.Tls_Parameters.To_Base_Integer (Alert_Desc)));
            Set_Description (Ctx, Alert_Desc);
            Take_Buffer (Ctx, P);
            SPARKTLS.RFLX_Borrow.Discard (P);
         end;

         --  Record header (alert = 0x15, TLS 1.2, length 2) in place at [Wp .. Wp+4].
         Put_Header_At (Output, Output.Write_Pos, 16#15#, 16#0303#, 2);

         Output.Write_Pos := Output.Write_Pos + 7;
         Bytes_Out := 7;
      end if;

   end Build_Plaintext_Alert;

end SPARKTLS.Records;
