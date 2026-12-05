with SPARKTLSCrypto.Ed25519;
with MLDSA;
with MLDSA.ML_DSA_44;
with MLDSA.ML_DSA_65;
with MLDSA.ML_DSA_87;
use SPARKTLSCrypto;
with SPARKTLS.PEM; use SPARKTLS.PEM;
with SPARKTLS.Cert_Verify;

package body SPARKTLS.Credentials.Parsing
  with SPARK_Mode => On
is
   use type X509.N32;
   use type X509.Byte;
   use type X509.Byte_Seq;

   --  Parse ASN.1 length at Pos, return length value and advance Pos
   procedure Parse_ASN1_Length
     (Buf : X509.Byte_Seq; Pos : in out X509.N32; Len : out X509.N32; P_OK : out Boolean)
   with
     Pre => Buf'First = 0 and Buf'Last < X509.N32'Last,
     Post => (if P_OK then Pos in Pos'Old + 1 .. Buf'Last + 1 and Len <= 65535)
   is
   begin
      Len := 0;
      P_OK := False;
      if Pos > Buf'Last then
         return;
      end if;

      if Buf (Pos) < 16#80# then
         Len := X509.N32 (Buf (Pos));
         Pos := Pos + 1;
         P_OK := True;
      elsif Buf (Pos) = 16#81# then
         if Buf'Last - Pos < 1 then
            return;
         end if;
         Len := X509.N32 (Buf (Pos + 1));
         if Len < 128 then
            Len := 0;
            return;
         end if;
         Pos := Pos + 2;
         P_OK := True;
      elsif Buf (Pos) = 16#82# then
         if Buf'Last - Pos < 2 then
            return;
         end if;
         Len := X509.N32 (Buf (Pos + 1)) * 256 + X509.N32 (Buf (Pos + 2));
         if Len < 256 then
            Len := 0;
            return;
         end if;
         Pos := Pos + 3;
         P_OK := True;
      end if;
   end Parse_ASN1_Length;

   --  Parse ASN.1 INTEGER, return pointer to value bytes and length.
   --  Strips leading zero byte if present (sign padding).
   procedure Parse_ASN1_Integer
     (Buf     : X509.Byte_Seq;
      Pos     : in out X509.N32;
      Val_Pos : out X509.N32;
      Val_Len : out X509.N32;
      P_OK    : out Boolean)
   with
     Pre => Buf'First = 0 and Buf'Last < X509.N32'Last,
     Post =>
       (if P_OK
        then
          Val_Len > 0
          and Val_Pos in 0 .. Buf'Last
          and Val_Len <= Buf'Last - Val_Pos + 1
          and Pos <= Buf'Last + 1)
   is
      Raw_Len : X509.N32;
   begin
      Val_Pos := 0;
      Val_Len := 0;
      P_OK := False;
      if Pos > Buf'Last or else Buf (Pos) /= 16#02# then
         return;
      end if;
      Pos := Pos + 1;
      Parse_ASN1_Length (Buf, Pos, Raw_Len, P_OK);
      if not P_OK or else Raw_Len = 0 then
         P_OK := False;
         return;
      end if;
      if Pos > Buf'Last or else Buf'Last - Pos < Raw_Len - 1 then
         P_OK := False;
         return;
      end if;
      pragma Assert (Pos + Raw_Len <= Buf'Last + 1);
      Val_Pos := Pos;
      Val_Len := Raw_Len;
      --  Strip leading zero (sign padding); reject non-canonical leading 0x00
      if Raw_Len > 1 and then Buf (Pos) = 0 then
         if Buf (Pos + 1) < 16#80# then
            P_OK := False;
            Val_Pos := 0;
            Val_Len := 0;
            return;
         end if;
         Val_Pos := Pos + 1;
         Val_Len := Raw_Len - 1;
      end if;
      Pos := Pos + Raw_Len;
      P_OK := True;
   end Parse_ASN1_Integer;

   --  Extract RSA key from PKCS#8 DER starting at OID match position.
   --  Separated to avoid goto  returns on any parse failure.
   procedure Extract_RSA_Key
     (DER     : X509.Byte_Seq;
      Start   : X509.N32;
      Key_Out : in out Byte_Seq;
      Key_Len : out N32;
      OK      : out Boolean)
   with
     Pre =>
       DER'First = 0
       and DER'Last < X509.N32'Last
       and Key_Out'First = 0
       and Key_Out'Last < N32'Last
       and Start + 9 <= DER'Last,
     Post => (if OK then Key_Len in 1 .. Key_Out'Last + 1)
   is
      Pos          : X509.N32 := Start + 9;
      Len          : X509.N32;
      P_OK         : Boolean;
      N_Pos, N_Len : X509.N32;
      E_Pos, E_Len : X509.N32;
      D_Pos, D_Len : X509.N32;
      V_Pos, V_Len : X509.N32;
      type Five_Idx is array (1 .. 5) of X509.N32;
      Has_CRT      : Boolean;
      CRT_Pos      : Five_Idx;
      CRT_Len      : Five_Idx;
      CRT_K        : X509.N32;
   begin
      Key_Len := 0;
      OK := False;

      --  Skip NULL parameter (05 00) if present
      if Pos + 1 <= DER'Last and then DER (Pos) = 16#05# and then DER (Pos + 1) = 16#00# then
         Pos := Pos + 2;
      end if;

      --  OCTET STRING tag (04)
      if Pos > DER'Last or else DER (Pos) /= 16#04# then
         return;
      end if;
      Pos := Pos + 1;
      Parse_ASN1_Length (DER, Pos, Len, P_OK);
      if not P_OK then
         return;
      end if;
      if Len = 0 or else Pos > DER'Last or else Len > DER'Last - Pos + 1 then
         return;
      end if;

      --  Inner SEQUENCE tag (30)
      if Pos > DER'Last or else DER (Pos) /= 16#30# then
         return;
      end if;
      Pos := Pos + 1;
      Parse_ASN1_Length (DER, Pos, Len, P_OK);
      if not P_OK then
         return;
      end if;
      if Len = 0 or else Pos > DER'Last or else Len > DER'Last - Pos + 1 then
         return;
      end if;

      --  version INTEGER (should be 0)
      Parse_ASN1_Integer (DER, Pos, V_Pos, V_Len, P_OK);
      if not P_OK or else V_Len /= 1 or else DER (V_Pos) /= 0 then
         return;
      end if;

      --  modulus n
      Parse_ASN1_Integer (DER, Pos, N_Pos, N_Len, P_OK);
      if not P_OK or else N_Len < 64 or else N_Len > 512 then
         return;
      end if;

      --  public exponent e
      Parse_ASN1_Integer (DER, Pos, E_Pos, E_Len, P_OK);
      if not P_OK or else E_Len = 0 or else E_Len > 4 then
         return;
      end if;

      --  private exponent d
      Parse_ASN1_Integer (DER, Pos, D_Pos, D_Len, P_OK);
      if not P_OK or else D_Len < 64 or else D_Len > 512 then
         return;
      end if;

      --  CRT components p, q, dP, dQ, qInv (RFC 8017 A.1.2). Optional:
      --  a key without them (or with oversized ones) still loads, it
      --  just signs with d.
      declare
         K       : constant X509.N32 := (N_Len + 1) / 2;
         C_Pos   : Five_Idx := (others => 0);
         C_Len   : Five_Idx := (others => 0);
         Cur     : X509.N32 := Pos;
         Have    : Boolean := True;
      begin
         for I in 1 .. 5 loop
            if Have then
               Parse_ASN1_Integer (DER, Cur, C_Pos (I), C_Len (I), P_OK);
               Have := P_OK;
            end if;
         end loop;
         --  Everything the packing loop indexes with, stated once here so
         --  it holds by construction (K is 32 .. 256 from the modulus
         --  bounds; each component fits its field and lies inside DER).
         Has_CRT := Have
           and then K in 32 .. 256
           and then (for all J in 1 .. 5 =>
                       C_Len (J) <= K
                       and then C_Pos (J) <= DER'Last
                       and then C_Len (J) <= DER'Last - C_Pos (J) + 1);
         CRT_Pos := C_Pos;
         CRT_Len := C_Len;
         CRT_K   := K;
      end;

      --  Pack output: n_len(2) || n || d_len(2) || d || e(4)
      --    [ || k(2) || p(k) || q(k) || dP(k) || dQ(k) || qInv(k) ]
      --  with every CRT component right-aligned in its k-byte field.
      declare
         Base    : constant N32 := 2 + N32 (N_Len) + 2 + N32 (D_Len) + 4;
         Total   : constant N32 :=
           (if Has_CRT then Base + 2 + 5 * N32 (CRT_K) else Base);
         Out_Pos : N32 := Key_Out'First;
      begin
         if Total > N32 (Key_Out'Length) then
            return;
         end if;

         --  n_len (2 bytes big-endian)
         Key_Out (Out_Pos) := SPARKNaCl.Byte (N_Len / 256);
         Key_Out (Out_Pos + 1) := SPARKNaCl.Byte (N_Len mod 256);
         Out_Pos := Out_Pos + 2;

         --  n bytes
         for I in X509.N32 range 0 .. N_Len - 1 loop
            Key_Out (Out_Pos + N32 (I)) := SPARKNaCl.Byte (DER (N_Pos + I));
         end loop;
         Out_Pos := Out_Pos + N32 (N_Len);

         --  d_len (2 bytes big-endian)
         Key_Out (Out_Pos) := SPARKNaCl.Byte (D_Len / 256);
         Key_Out (Out_Pos + 1) := SPARKNaCl.Byte (D_Len mod 256);
         Out_Pos := Out_Pos + 2;

         --  d bytes
         for I in X509.N32 range 0 .. D_Len - 1 loop
            Key_Out (Out_Pos + N32 (I)) := SPARKNaCl.Byte (DER (D_Pos + I));
         end loop;
         Out_Pos := Out_Pos + N32 (D_Len);

         --  e (4 bytes big-endian, zero-padded)
         Key_Out (Out_Pos .. Out_Pos + 3) := (others => 0);
         for I in X509.N32 range 0 .. E_Len - 1 loop
            Key_Out (Out_Pos + N32 (4 - E_Len) + N32 (I)) := SPARKNaCl.Byte (DER (E_Pos + I));
         end loop;
         Out_Pos := Out_Pos + 4;

         if Has_CRT then
            Key_Out (Out_Pos) := SPARKNaCl.Byte (CRT_K / 256);
            Key_Out (Out_Pos + 1) := SPARKNaCl.Byte (CRT_K mod 256);
            Out_Pos := Out_Pos + 2;
            for C in 1 .. 5 loop
               pragma Loop_Invariant
                 (Out_Pos = Key_Out'First + Base + 2 + N32 (C - 1) * N32 (CRT_K));
               Key_Out (Out_Pos .. Out_Pos + N32 (CRT_K) - 1) := (others => 0);
               if CRT_Len (C) <= CRT_K
                 and then CRT_Pos (C) <= DER'Last
                 and then CRT_Len (C) <= DER'Last - CRT_Pos (C) + 1
               then
                  for I in X509.N32 range 0 .. CRT_Len (C) - 1 loop
                     Key_Out (Out_Pos + N32 (CRT_K - CRT_Len (C)) + N32 (I)) :=
                       SPARKNaCl.Byte (DER (CRT_Pos (C) + I));
                  end loop;
               end if;
               Out_Pos := Out_Pos + N32 (CRT_K);
            end loop;
         end if;

         Key_Len := N32 (Total);
         OK := True;
      end;
   end Extract_RSA_Key;

   --  RFC 9881 Section 6 ML-DSA PKCS#8 OneAsymmetricKey parser.
   --  Supports all three ASN.1 CHOICE forms inside privateKey OCTET STRING:
   --    1. [0] IMPLICIT OCTET STRING (32-byte seed) -> KeyGen_Internal -> SK
   --    2. OCTET STRING (2560/4032/4896-byte expandedKey) -> SK_Valid -> SK
   --    3. SEQUENCE { seed OCTET STRING (32), expandedKey OCTET STRING }
   --       -> expand seed and verify equality with expandedKey -> SK
   --  Strictly requires absent AlgorithmIdentifier.parameters.
   procedure Extract_MLDSA_Key
     (DER     : X509.Byte_Seq;
      DER_Len : X509.N32;
      Variant : Natural;   --  44, 65, or 87
      Key_Out : out Byte_Seq;
      Key_Len : out N32;
      OK      : out Boolean)
   with
     Pre  =>
       DER'First = 0
       and then DER'Last < X509.N32'Last
       and then DER_Len <= DER'Last + 1
       and then Key_Out'First = 0
       and then Key_Out'Last < N32'Last
       and then Variant in 44 | 65 | 87,
     Post =>
       (if OK then Key_Len in 1 .. Key_Out'Last + 1)
   is
      SK_Len : constant X509.N32 :=
        (case Variant is
           when 44     => 2560,
           when 65     => 4032,
           when others => 4896);
      Pos       : X509.N32 := 0;
      Outer_Len : X509.N32;
      Outer_End : X509.N32;
      Ver_Pos   : X509.N32;
      Ver_Len   : X509.N32;
      Ver_Val   : X509.Byte;
      Alg_Len   : X509.N32;
      PK_Len    : X509.N32;
      PK_End    : X509.N32;
      P_OK      : Boolean;
      PK_Bytes  : constant X509.N32 :=
        (case Variant is
           when 44     => 1312,
           when 65     => 1952,
           when others => 2592);
      Last_Byte : constant X509.Byte :=
        (case Variant is
           when 44     => 16#11#,
           when 65     => 16#12#,
           when others => 16#13#);
      Expected_OID : constant X509.Byte_Seq (0 .. 10) :=
        (16#06#, 16#09#, 16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#03#,
         Last_Byte);

      procedure Expand_And_Store
        (Seed_Start : X509.N32;
         Has_Exp    : Boolean;
         Exp_Start  : X509.N32;
         Exp_OK     : out Boolean)
      with
        Pre  =>
          DER'First = 0
          and then DER'Last < X509.N32'Last
          and then Key_Out'First = 0
          and then Key_Out'Last < N32'Last
          and then Variant in 44 | 65 | 87
          and then Seed_Start <= DER'Last
          and then DER'Last - Seed_Start >= 31
          and then (not Has_Exp or else (Exp_Start <= DER'Last
                                         and then DER'Last - Exp_Start >= SK_Len - 1))
          and then Key_Out'Last >= N32 (SK_Len) - 1,
        Post =>
          (if Exp_OK then Key_Len = N32 (SK_Len))
      is
         Seed : MLDSA.Bytes_32 := (others => 0);
      function CT_Equal (A, B : MLDSA.Byte_Seq) return Boolean
      with Pre => A'First = B'First and then A'Last = B'Last
      is
         Diff : Unsigned_8 := 0;
      begin
         for I in A'Range loop
            Diff := Diff or (Unsigned_8 (A (I)) xor Unsigned_8 (B (I)));
         end loop;
         return Diff = 0;
      end CT_Equal;

      begin
         Exp_OK := False;
         for I in Seed'Range loop
            Seed (I) := MLDSA.Byte (DER (Seed_Start + X509.N32 (I)));
         end loop;
         case Variant is
            when 44 =>
               declare
                  PK_M  : MLDSA.ML_DSA_44.Public_Key;
                  SK_M  : MLDSA.ML_DSA_44.Secret_Key;
                  Ref_M : MLDSA.ML_DSA_44.Secret_Key := (others => 0);
               begin
                  MLDSA.ML_DSA_44.KeyGen_Internal (Seed, PK_M, SK_M);
                  if Has_Exp then
                     for I in Ref_M'Range loop
                        Ref_M (I) := MLDSA.Byte (DER (Exp_Start + X509.N32 (I)));
                     end loop;
                     if not CT_Equal (SK_M, Ref_M) then
                        MLDSA.Sanitize (SK_M);
                        MLDSA.Sanitize (Ref_M);
                        MLDSA.Sanitize (Seed);
                        return;
                     end if;
                     MLDSA.Sanitize (Ref_M);
                  end if;
                  for I in SK_M'Range loop
                     Key_Out (N32 (I)) := Byte (SK_M (I));
                  end loop;
                  MLDSA.Sanitize (SK_M);
                  Key_Len := 2560;
                  Exp_OK := True;
               end;
            when 65 =>
               declare
                  PK_M  : MLDSA.ML_DSA_65.Public_Key;
                  SK_M  : MLDSA.ML_DSA_65.Secret_Key;
                  Ref_M : MLDSA.ML_DSA_65.Secret_Key := (others => 0);
               begin
                  MLDSA.ML_DSA_65.KeyGen_Internal (Seed, PK_M, SK_M);
                  if Has_Exp then
                     for I in Ref_M'Range loop
                        Ref_M (I) := MLDSA.Byte (DER (Exp_Start + X509.N32 (I)));
                     end loop;
                     if not CT_Equal (SK_M, Ref_M) then
                        MLDSA.Sanitize (SK_M);
                        MLDSA.Sanitize (Ref_M);
                        MLDSA.Sanitize (Seed);
                        return;
                     end if;
                     MLDSA.Sanitize (Ref_M);
                  end if;
                  for I in SK_M'Range loop
                     Key_Out (N32 (I)) := Byte (SK_M (I));
                  end loop;
                  MLDSA.Sanitize (SK_M);
                  Key_Len := 4032;
                  Exp_OK := True;
               end;
            when others =>
               declare
                  PK_M  : MLDSA.ML_DSA_87.Public_Key;
                  SK_M  : MLDSA.ML_DSA_87.Secret_Key;
                  Ref_M : MLDSA.ML_DSA_87.Secret_Key := (others => 0);
               begin
                  MLDSA.ML_DSA_87.KeyGen_Internal (Seed, PK_M, SK_M);
                  if Has_Exp then
                     for I in Ref_M'Range loop
                        Ref_M (I) := MLDSA.Byte (DER (Exp_Start + X509.N32 (I)));
                     end loop;
                     if not CT_Equal (SK_M, Ref_M) then
                        MLDSA.Sanitize (SK_M);
                        MLDSA.Sanitize (Ref_M);
                        MLDSA.Sanitize (Seed);
                        return;
                     end if;
                     MLDSA.Sanitize (Ref_M);
                  end if;
                  for I in SK_M'Range loop
                     Key_Out (N32 (I)) := Byte (SK_M (I));
                  end loop;
                  MLDSA.Sanitize (SK_M);
                  Key_Len := 4896;
                  Exp_OK := True;
               end;
         end case;
         MLDSA.Sanitize (Seed);
      end Expand_And_Store;
   begin
      Key_Out := (others => 0);
      Key_Len := 0;
      OK := False;

      if Key_Out'Last < N32 (SK_Len) - 1 or else DER_Len < 24 then
         return;
      end if;

      --  Outer OneAsymmetricKey SEQUENCE
      if DER (0) /= 16#30# then
         return;
      end if;
      Pos := 1;
      Parse_ASN1_Length (DER, Pos, Outer_Len, P_OK);
      if not P_OK or else Outer_Len > DER_Len or else Pos > DER_Len - Outer_Len
        or else Pos + Outer_Len /= DER_Len
      then
         return;
      end if;
      Outer_End := Pos + Outer_Len;

      --  Version INTEGER (0 = v1 or 1 = v2)
      Parse_ASN1_Integer (DER, Pos, Ver_Pos, Ver_Len, P_OK);
      if not P_OK or else Ver_Len /= 1 or else DER (Ver_Pos) > 1 or else Pos > Outer_End then
         return;
      end if;
      Ver_Val := DER (Ver_Pos);

      --  AlgorithmIdentifier SEQUENCE { OID } (MUST have absent parameters!)
      if Pos >= Outer_End or else DER (Pos) /= 16#30# then
         return;
      end if;
      Pos := Pos + 1;
      Parse_ASN1_Length (DER, Pos, Alg_Len, P_OK);
      if not P_OK or else Alg_Len /= 11 or else Pos >= Outer_End
        or else Outer_End - Pos < 11
      then
         return;
      end if;
      if DER (Pos .. Pos + 10) /= Expected_OID then
         return;
      end if;
      Pos := Pos + 11;

      --  privateKey OCTET STRING
      if Pos >= Outer_End or else DER (Pos) /= 16#04# then
         return;
      end if;
      Pos := Pos + 1;
      Parse_ASN1_Length (DER, Pos, PK_Len, P_OK);
      if not P_OK or else PK_Len < 2 or else Pos >= Outer_End
        or else Outer_End - Pos < PK_Len
      then
         return;
      end if;
      PK_End := Pos + PK_Len;

      --  Validate optional RFC 5958 trailer inside OneAsymmetricKey before
      --  doing any key expansion: [0] IMPLICIT Attributes OPTIONAL, followed
      --  (only when version = 1) by [1] IMPLICIT BIT STRING publicKey OPTIONAL.
      --  Reject any unexpected tag, non-zero unused bits, wrong PK length, or
      --  trailing garbage past Outer_End.
      declare
         Tail : X509.N32 := PK_End;
         TLen : X509.N32;
      begin
         if Tail < Outer_End and then DER (Tail) = 16#A0# then
            Tail := Tail + 1;
            Parse_ASN1_Length (DER, Tail, TLen, P_OK);
            if not P_OK or else Tail > Outer_End or else Outer_End - Tail < TLen then
               return;
            end if;
            Tail := Tail + TLen;
         end if;
         if Tail < Outer_End and then DER (Tail) = 16#81# then
            if Ver_Val /= 1 then
               return;
            end if;
            Tail := Tail + 1;
            Parse_ASN1_Length (DER, Tail, TLen, P_OK);
            if not P_OK or else TLen /= PK_Bytes + 1 or else Tail >= Outer_End
              or else Outer_End - Tail < TLen or else DER (Tail) /= 0
            then
               return;
            end if;
            Tail := Tail + TLen;
         end if;
         if Tail /= Outer_End then
            return;
         end if;
      end;

      --  RFC 9881 CHOICE inside privateKey:
      if DER (Pos) = 16#80# then
         --  Form 1: [0] IMPLICIT OCTET STRING (32-byte seed)
         declare
            Seed_Len : X509.N32;
         begin
            Pos := Pos + 1;
            Parse_ASN1_Length (DER, Pos, Seed_Len, P_OK);
            if not P_OK or else Seed_Len /= 32 or else Pos >= PK_End
              or else PK_End - Pos /= 32
            then
               return;
            end if;
            Expand_And_Store (Pos, False, 0, OK);
         end;
      elsif DER (Pos) = 16#04# then
         --  Form 2: OCTET STRING (expandedKey)
         declare
            Exp_Len : X509.N32;
         begin
            Pos := Pos + 1;
            Parse_ASN1_Length (DER, Pos, Exp_Len, P_OK);
            if not P_OK or else Exp_Len /= SK_Len or else Pos >= PK_End
              or else PK_End - Pos /= SK_Len
            then
               return;
            end if;
            case Variant is
               when 44 =>
                  declare
                     SK_M  : MLDSA.ML_DSA_44.Secret_Key := (others => 0);
                     Valid : Boolean;
                  begin
                     for I in SK_M'Range loop
                        SK_M (I) := MLDSA.Byte (DER (Pos + X509.N32 (I)));
                     end loop;
                     Valid := MLDSA.ML_DSA_44.SK_Valid (SK_M);
                     if Valid then
                        for I in SK_M'Range loop
                           Key_Out (N32 (I)) := Byte (SK_M (I));
                        end loop;
                        Key_Len := 2560;
                        OK := True;
                     end if;
                     MLDSA.Sanitize (SK_M);
                  end;
               when 65 =>
                  declare
                     SK_M  : MLDSA.ML_DSA_65.Secret_Key := (others => 0);
                     Valid : Boolean;
                  begin
                     for I in SK_M'Range loop
                        SK_M (I) := MLDSA.Byte (DER (Pos + X509.N32 (I)));
                     end loop;
                     Valid := MLDSA.ML_DSA_65.SK_Valid (SK_M);
                     if Valid then
                        for I in SK_M'Range loop
                           Key_Out (N32 (I)) := Byte (SK_M (I));
                        end loop;
                        Key_Len := 4032;
                        OK := True;
                     end if;
                     MLDSA.Sanitize (SK_M);
                  end;
               when others =>
                  declare
                     SK_M  : MLDSA.ML_DSA_87.Secret_Key := (others => 0);
                     Valid : Boolean;
                  begin
                     for I in SK_M'Range loop
                        SK_M (I) := MLDSA.Byte (DER (Pos + X509.N32 (I)));
                     end loop;
                     Valid := MLDSA.ML_DSA_87.SK_Valid (SK_M);
                     if Valid then
                        for I in SK_M'Range loop
                           Key_Out (N32 (I)) := Byte (SK_M (I));
                        end loop;
                        Key_Len := 4896;
                        OK := True;
                     end if;
                     MLDSA.Sanitize (SK_M);
                  end;
            end case;
         end;
      elsif DER (Pos) = 16#30# then
         --  Form 3: SEQUENCE { seed OCTET STRING (32), expandedKey OCTET STRING }
         declare
            Seq_Len  : X509.N32;
            Seed_Len : X509.N32;
            Seed_Pos : X509.N32;
            Exp_Len  : X509.N32;
         begin
            Pos := Pos + 1;
            Parse_ASN1_Length (DER, Pos, Seq_Len, P_OK);
            if not P_OK or else Pos > PK_End or else Seq_Len /= PK_End - Pos then
               return;
            end if;
            if Pos >= PK_End or else DER (Pos) /= 16#04# then
               return;
            end if;
            Pos := Pos + 1;
            Parse_ASN1_Length (DER, Pos, Seed_Len, P_OK);
            if not P_OK or else Seed_Len /= 32 or else Pos >= PK_End
              or else PK_End - Pos < 32
            then
               return;
            end if;
            Seed_Pos := Pos;
            Pos := Pos + 32;
            if Pos >= PK_End or else DER (Pos) /= 16#04# then
               return;
            end if;
            Pos := Pos + 1;
            Parse_ASN1_Length (DER, Pos, Exp_Len, P_OK);
            if not P_OK or else Exp_Len /= SK_Len or else Pos >= PK_End
              or else PK_End - Pos /= SK_Len
            then
               return;
            end if;
            Expand_And_Store (Seed_Pos, True, Pos, OK);
         end;
      end if;
   end Extract_MLDSA_Key;

   ----------------------------------------------------------------------------
   --  Extract_Key
   ----------------------------------------------------------------------------

   procedure Extract_Key
     (DER     : X509.Byte_Seq;
      DER_Len : X509.N32;
      Key_Out : out Byte_Seq;
      Key_Len : out N32;
      OK      : out Boolean) is
   begin
      Key_Out := (others => 0);
      Key_Len := 0;
      OK := False;

      if DER_Len < 20 then
         return;
      end if;

      --  RFC 9881 ML-DSA-44 / ML-DSA-65 / ML-DSA-87 OIDs:
      --  2.16.840.1.101.3.4.3.{17,18,19} = 06 09 60 86 48 01 65 03 04 03 {11,12,13}
      if DER_Len >= 24 then
         declare
            MLDSA_Prefix : constant X509.Byte_Seq (0 .. 9) :=
              (16#06#, 16#09#, 16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#03#);
         begin
            for Start in X509.N32 range 0 .. X509.N32'Min (DER_Len - 11, 20) loop
               if DER (Start .. Start + 9) = MLDSA_Prefix then
                  if DER (Start + 10) = 16#11# then
                     Extract_MLDSA_Key (DER, DER_Len, 44, Key_Out, Key_Len, OK);
                     return;
                  elsif DER (Start + 10) = 16#12# then
                     Extract_MLDSA_Key (DER, DER_Len, 65, Key_Out, Key_Len, OK);
                     return;
                  elsif DER (Start + 10) = 16#13# then
                     Extract_MLDSA_Key (DER, DER_Len, 87, Key_Out, Key_Len, OK);
                     return;
                  end if;
               end if;
            end loop;
         end;
      end if;

      --  Ed25519 OID: 06 03 2B 65 70
      if DER_Len >= 48
        and then DER (7) = 16#06#
        and then DER (8) = 16#03#
        and then DER (9) = 16#2B#
        and then DER (10) = 16#65#
        and then DER (11) = 16#70#
      then
         declare
            Seed       : Bytes_32;
            SK         : Bytes_64;
            Ignored_PK : Bytes_32;
         begin
            for I in N32 range 0 .. 31 loop
               Seed (I) := SPARKNaCl.Byte (DER (16 + X509.N32 (I)));
            end loop;
            SPARKTLSCrypto.Ed25519.Keypair (Seed, Ignored_PK, SK);
            if Key_Out'Length >= 64 then
               Key_Out (Key_Out'First .. Key_Out'First + 63) := SK;
               Key_Len := 64;
               OK := True;
            end if;
            Sanitize (Byte_Seq (Seed));
            Sanitize (Byte_Seq (SK));
         end;
         return;
      end if;

      --  P-256 OID: 06 08 2A 86 48 CE 3D 03 01 07
      if DER_Len >= 34 then
         declare
            P256_OID : constant X509.Byte_Seq (0 .. 7) :=
              (16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#03#, 16#01#, 16#07#);
         begin
            for Start in X509.N32 range 0 .. DER_Len - 8 loop
               if DER (Start .. Start + 7) = P256_OID then
                  for J in Start + 8 .. DER_Len - 34 loop
                     if DER (J) = 16#04# and then DER (J + 1) = 16#20# then
                        if Key_Out'Length >= 32 then
                           for K in N32 range 0 .. 31 loop
                              Key_Out (Key_Out'First + K) :=
                                SPARKNaCl.Byte (DER (J + 2 + X509.N32 (K)));
                           end loop;
                           Key_Len := 32;
                           OK := True;
                        end if;
                        return;
                     end if;
                  end loop;
               end if;
            end loop;
         end;
      end if;

      --  P-384 OID: 06 05 2B 81 04 00 22
      if DER_Len >= 50 then
         declare
            P384_OID : constant X509.Byte_Seq (0 .. 4) := (16#2B#, 16#81#, 16#04#, 16#00#, 16#22#);
         begin
            for Start in X509.N32 range 0 .. DER_Len - 5 loop
               if DER (Start .. Start + 4) = P384_OID then
                  for J in Start + 5 .. DER_Len - 50 loop
                     if DER (J) = 16#04# and then DER (J + 1) = 16#30# then
                        if Key_Out'Length >= 48 then
                           for K in N32 range 0 .. 47 loop
                              Key_Out (Key_Out'First + K) :=
                                SPARKNaCl.Byte (DER (J + 2 + X509.N32 (K)));
                           end loop;
                           Key_Len := 48;
                           OK := True;
                        end if;
                        return;
                     end if;
                  end loop;
               end if;
            end loop;
         end;
      end if;

      --  RSA OID: 06 09 2A 86 48 86 F7 0D 01 01 01
      declare
         RSA_OID : constant X509.Byte_Seq (0 .. 8) :=
           (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#01#);
      begin
         for Start in X509.N32 range 0 .. DER_Len - 9 loop
            if DER (Start .. Start + 8) = RSA_OID then
               if Start + 9 <= DER'Last then
                  Extract_RSA_Key (DER, Start, Key_Out, Key_Len, OK);
               end if;
               return;
            end if;
         end loop;
      end;
   end Extract_Key;

   ----------------------------------------------------------------------------
   --  Load_Identity_PEM
   ----------------------------------------------------------------------------

   procedure Scrub_DER (B : out X509.Byte_Seq)
   with
     Global => null,
     No_Inline,
     Post   => (for all I in B'Range => B (I) = 0);

   procedure Scrub_DER (B : out X509.Byte_Seq) is
   begin
      B := (others => 0);
      pragma Inspection_Point (B);
   end Scrub_DER;

   procedure Load_Identity_PEM
     (Id          : out Identity;
      Cert_PEM    : String;
      Key_PEM     : String;
      OK          : out Boolean;
      Public_Only : Boolean := False)
   is
      Cert_Result : PEM.Decode_Result;
      Key_Result  : PEM.Decode_Result;
      Key_Buf     : Byte_Seq (0 .. Max_MLDSA_SK_Bytes - 1);   --  ML-DSA-87 SK = 4896
      Key_Len     : N32;
      Key_OK      : Boolean;
      Set_OK      : Boolean;
      Pos         : Positive;
   begin
      --  Set_Identity is the only entry point that fully initializes Id.
      --  We must call it BEFORE any Add_Intermediate so SPARK sees Id
      --  as initialized for the rest of the procedure. To do that we
      --  parse + decode in this order:
      --    1. Decode private key from Key_PEM
      --    2. Extract raw key bytes
      --    3. Decode the leaf cert (first PEM block) from Cert_PEM
      --    4. Set_Identity (Id, leaf_DER, key)  Id now Initialized
      --    5. Walk Cert_PEM picking up additional cert blocks and
      --       passing each to Add_Intermediate.
      OK := False;
      --  Initialize a fresh Identity locally and assign so SPARK sees
      --  every field as set on every return path.
      declare
         Default_Id : Identity;
      begin
         Id := Default_Id;
      end;

      if Cert_PEM'Length = 0 or (not Public_Only and Key_PEM'Length = 0) then
         return;
      end if;

      --  1+2: Decode key, extract raw bytes (skipped for a public-only
      --  identity: there is no key, and Key_Buf stays zero)
      Key_Buf := (others => 0);
      Key_Len := 0;
      if not Public_Only then
         PEM.Decode (Key_PEM, Key_Result);
         if not Key_Result.OK or else Key_Result.Label /= PEM.Label_Private_Key then
            Scrub_DER (Key_Result.DER);
            return;
         end if;
         Extract_Key (Key_Result.DER, Key_Result.DER_Len, Key_Buf, Key_Len, Key_OK);
         Scrub_DER (Key_Result.DER);
         if not Key_OK or Key_Len = 0 then
            Sanitize (Key_Buf);
            return;
         end if;
      end if;

      --  3: Decode leaf cert (first PEM block of Cert_PEM)
      PEM.Decode (Cert_PEM, Cert_Result);
      if not Cert_Result.OK or else Cert_Result.Label /= PEM.Label_Certificate then
         Sanitize (Key_Buf);
         return;
      end if;

      --  4: Initialize Id with leaf cert and key (or the cert alone)
      if Public_Only then
         Cert_Verify.Set_Identity_Public
           (Id, Cert_Result.DER (0 .. Cert_Result.DER_Len - 1), Set_OK);
      else
         Cert_Verify.Set_Identity
           (Id, Cert_Result.DER (0 .. Cert_Result.DER_Len - 1), Key_Buf (0 .. Key_Len - 1),
            Set_OK);
      end if;
      Sanitize (Key_Buf);
      if not Set_OK then
         return;
      end if;

      --  5: Walk remaining cert blocks â Add_Intermediate.
      --  Find the first END marker so we skip the leaf cert we already
      --  consumed, then iterate.
      Pos := Cert_PEM'First;
      declare
         End_Marker : constant String := "-----END ";
      begin
         --  Skip past leaf's END marker line
         while Pos + End_Marker'Length - 1 <= Cert_PEM'Last loop
            pragma Loop_Invariant (Pos in Cert_PEM'First .. Cert_PEM'Last);
            if Cert_PEM (Pos .. Pos + End_Marker'Length - 1) = End_Marker then
               --  Skip to end of this line
               while Pos <= Cert_PEM'Last and then Cert_PEM (Pos) /= ASCII.LF loop
                  pragma Loop_Invariant (Pos in Cert_PEM'First .. Cert_PEM'Last);
                  if Pos = Cert_PEM'Last then
                     exit;
                  end if;
                  Pos := Pos + 1;
               end loop;
               exit;
            end if;
            if Pos = Cert_PEM'Last then
               exit;
            end if;
            Pos := Pos + 1;
         end loop;
      end;

      while Pos < Cert_PEM'Last loop
         pragma Loop_Invariant (Pos in Cert_PEM'First .. Cert_PEM'Last);
         Pos := Pos + 1;
         declare
            Begin_Marker : constant String := "-----BEGIN ";
            Found        : Boolean := False;
         begin
            while Pos + Begin_Marker'Length - 1 <= Cert_PEM'Last loop
               pragma Loop_Invariant (Pos in Cert_PEM'First .. Cert_PEM'Last);
               if Cert_PEM (Pos .. Pos + Begin_Marker'Length - 1) = Begin_Marker then
                  Found := True;
                  exit;
               end if;
               if Pos = Cert_PEM'Last then
                  exit;
               end if;
               Pos := Pos + 1;
            end loop;
            exit when not Found;
         end;

         PEM.Decode (Cert_PEM (Pos .. Cert_PEM'Last), Cert_Result);
         if Cert_Result.OK and then Cert_Result.Label = PEM.Label_Certificate then
            declare
               Ignored_Int_OK : Boolean;
            begin
               Cert_Verify.Add_Intermediate
                 (Id, Cert_Result.DER (0 .. Cert_Result.DER_Len - 1), Ignored_Int_OK);
            end;
         end if;

         --  Advance past this cert's END marker
         declare
            End_Marker : constant String := "-----END ";
         begin
            while Pos + End_Marker'Length - 1 <= Cert_PEM'Last loop
               pragma Loop_Invariant (Pos in Cert_PEM'First .. Cert_PEM'Last);
               if Cert_PEM (Pos .. Pos + End_Marker'Length - 1) = End_Marker then
                  while Pos <= Cert_PEM'Last and then Cert_PEM (Pos) /= ASCII.LF loop
                     pragma Loop_Invariant (Pos in Cert_PEM'First .. Cert_PEM'Last);
                     if Pos = Cert_PEM'Last then
                        exit;
                     end if;
                     Pos := Pos + 1;
                  end loop;
                  exit;
               end if;
               if Pos = Cert_PEM'Last then
                  exit;
               end if;
               Pos := Pos + 1;
            end loop;
         end;
      end loop;

      OK := True;
   end Load_Identity_PEM;

end SPARKTLS.Credentials.Parsing;
