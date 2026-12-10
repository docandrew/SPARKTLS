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

   --  Parse ASN.1 DER length at Pos, return length value and advance Pos.
   procedure Parse_ASN1_Length
     (Buf : X509.Byte_Seq; Pos : in out X509.N32; Len : out X509.N32; P_OK : out Boolean)
   with
     Global => null,
     Pre    => Buf'First = 0 and then Buf'Last < X509.N32'Last,
     Post   => (if P_OK then Pos in Pos'Old + 1 .. Buf'Last + 1 and then Len <= 65535)
   is
   begin
      Len  := 0;
      P_OK := False;
      if Pos > Buf'Last then
         return;
      end if;

      if Buf (Pos) < 16#80# then
         Len  := X509.N32 (Buf (Pos));
         Pos  := Pos + 1;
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
         Pos  := Pos + 2;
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
         Pos  := Pos + 3;
         P_OK := True;
      end if;
   end Parse_ASN1_Length;

   --  Parse a non-negative ASN.1 DER INTEGER, stripping the canonical leading
   --  0x00 sign-padding byte when present. Rejects negative integers (high bit
   --  set on first content byte) and non-minimal encodings.
   procedure Parse_ASN1_Integer
     (Buf     : X509.Byte_Seq;
      Pos     : in out X509.N32;
      Val_Pos : out X509.N32;
      Val_Len : out X509.N32;
      P_OK    : out Boolean)
   with
     Global => null,
     Pre    => Buf'First = 0 and then Buf'Last < X509.N32'Last,
     Post   =>
       (if P_OK then
          Val_Len > 0
          and then Val_Pos in 0 .. Buf'Last
          and then Val_Len <= Buf'Last - Val_Pos + 1
          and then Pos <= Buf'Last + 1)
   is
      Raw_Len : X509.N32;
   begin
      Val_Pos := 0;
      Val_Len := 0;
      P_OK    := False;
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
      --  Reject negative ASN.1 INTEGERs (two's-complement sign bit set).
      if Buf (Pos) >= 16#80# then
         P_OK := False;
         return;
      end if;
      pragma Assert (Pos + Raw_Len <= Buf'Last + 1);
      Val_Pos := Pos;
      Val_Len := Raw_Len;
      --  Strip leading zero (sign padding); reject non-canonical leading 0x00
      if Raw_Len > 1 and then Buf (Pos) = 0 then
         if Buf (Pos + 1) < 16#80# then
            P_OK    := False;
            Val_Pos := 0;
            Val_Len := 0;
            return;
         end if;
         Val_Pos := Pos + 1;
         Val_Len := Raw_Len - 1;
      end if;
      Pos  := Pos + Raw_Len;
      P_OK := True;
   end Parse_ASN1_Integer;

   --  Extract RSA key from the inner RSAPrivateKey SEQUENCE inside the
   --  already-validated PKCS#8 privateKey OCTET STRING (PK_Start .. PK_End - 1).
   procedure Extract_RSA_Body
     (DER      : X509.Byte_Seq;
      PK_Start : X509.N32;
      PK_End   : X509.N32;
      Key_Out  : out Byte_Seq;
      Key_Len  : out N32;
      OK       : out Boolean)
   with
     Global => null,
     Pre    =>
       DER'First = 0
       and then DER'Last < X509.N32'Last
       and then PK_Start < PK_End
       and then PK_End <= DER'Last + 1
       and then Key_Out'First = 0
       and then Key_Out'Last < N32'Last,
     Post   =>
       (if OK then Key_Len in 1 .. Key_Out'Last + 1
        else Key_Len = 0 and then (for all I in Key_Out'Range => Key_Out (I) = 0))
   is
      Pos          : X509.N32 := PK_Start;
      Seq_Len      : X509.N32;
      Inner_End    : X509.N32;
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
      Key_Out := (others => 0);
      Key_Len := 0;
      OK      := False;

      --  Inner RSAPrivateKey SEQUENCE must consume exact PK_Start .. PK_End - 1
      if DER (Pos) /= 16#30# then
         return;
      end if;
      Pos := Pos + 1;
      Parse_ASN1_Length (DER, Pos, Seq_Len, P_OK);
      if not P_OK or else Seq_Len = 0 or else Pos > PK_End or else Seq_Len /= PK_End - Pos then
         return;
      end if;
      Inner_End := PK_End;

      --  version INTEGER (must be 0 = two-prime RSA)
      Parse_ASN1_Integer (DER, Pos, V_Pos, V_Len, P_OK);
      if not P_OK or else V_Len /= 1 or else DER (V_Pos) /= 0 or else Pos > Inner_End then
         return;
      end if;

      --  modulus n
      Parse_ASN1_Integer (DER, Pos, N_Pos, N_Len, P_OK);
      if not P_OK or else N_Len < 64 or else N_Len > 512 or else Pos > Inner_End then
         return;
      end if;

      --  public exponent e
      Parse_ASN1_Integer (DER, Pos, E_Pos, E_Len, P_OK);
      if not P_OK or else E_Len = 0 or else E_Len > 4 or else Pos > Inner_End then
         return;
      end if;

      --  private exponent d
      Parse_ASN1_Integer (DER, Pos, D_Pos, D_Len, P_OK);
      if not P_OK or else D_Len < 64 or else D_Len > 512 or else Pos > Inner_End then
         return;
      end if;

      --  CRT components p, q, dP, dQ, qInv (RFC 8017 A.1.2).
      --  Either absent (Pos = Inner_End) or all 5 valid INTEGERs consuming
      --  exactly up to Inner_End (no trailing garbage).
      declare
         K     : constant X509.N32 := (N_Len + 1) / 2;
         C_Pos : Five_Idx := (others => 0);
         C_Len : Five_Idx := (others => 0);
         Cur   : X509.N32 := Pos;
         Have  : Boolean := False;
      begin
         if Cur < Inner_End then
            Have := True;
            for I in 1 .. 5 loop
               if Have then
                  Parse_ASN1_Integer (DER, Cur, C_Pos (I), C_Len (I), P_OK);
                  Have := P_OK and then Cur <= Inner_End;
               end if;
            end loop;
            if not Have or else Cur /= Inner_End then
               return;
            end if;
         end if;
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
      declare
         Base    : constant N32 := 2 + N32 (N_Len) + 2 + N32 (D_Len) + 4;
         Total   : constant N32 :=
           (if Has_CRT then Base + 2 + 5 * N32 (CRT_K) else Base);
         Out_Pos : N32 := Key_Out'First;
      begin
         if Total > N32 (Key_Out'Length) then
            return;
         end if;

         Key_Out (Out_Pos)     := SPARKNaCl.Byte (N_Len / 256);
         Key_Out (Out_Pos + 1) := SPARKNaCl.Byte (N_Len mod 256);
         Out_Pos               := Out_Pos + 2;

         for I in X509.N32 range 0 .. N_Len - 1 loop
            Key_Out (Out_Pos + N32 (I)) := SPARKNaCl.Byte (DER (N_Pos + I));
         end loop;
         Out_Pos := Out_Pos + N32 (N_Len);

         Key_Out (Out_Pos)     := SPARKNaCl.Byte (D_Len / 256);
         Key_Out (Out_Pos + 1) := SPARKNaCl.Byte (D_Len mod 256);
         Out_Pos               := Out_Pos + 2;

         for I in X509.N32 range 0 .. D_Len - 1 loop
            Key_Out (Out_Pos + N32 (I)) := SPARKNaCl.Byte (DER (D_Pos + I));
         end loop;
         Out_Pos := Out_Pos + N32 (D_Len);

         Key_Out (Out_Pos .. Out_Pos + 3) := (others => 0);
         for I in X509.N32 range 0 .. E_Len - 1 loop
            Key_Out (Out_Pos + N32 (4 - E_Len) + N32 (I)) := SPARKNaCl.Byte (DER (E_Pos + I));
         end loop;
         Out_Pos := Out_Pos + 4;

         if Has_CRT then
            Key_Out (Out_Pos)     := SPARKNaCl.Byte (CRT_K / 256);
            Key_Out (Out_Pos + 1) := SPARKNaCl.Byte (CRT_K mod 256);
            Out_Pos               := Out_Pos + 2;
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

         Key_Len := Total;
         OK      := True;
      end;
   end Extract_RSA_Body;

   --  Extract RFC 5915 ECPrivateKey from the already-validated PKCS#8
   --  privateKey OCTET STRING (PK_Start .. PK_End - 1).
   procedure Extract_EC_Body
     (DER        : X509.Byte_Seq;
      PK_Start   : X509.N32;
      PK_End     : X509.N32;
      Scalar_Len : X509.N32;
      Key_Out    : out Byte_Seq;
      Key_Len    : out N32;
      OK         : out Boolean)
   with
     Global => null,
     Pre    =>
       DER'First = 0
       and then DER'Last < X509.N32'Last
       and then PK_Start < PK_End
       and then PK_End <= DER'Last + 1
       and then Scalar_Len in 32 | 48
       and then Key_Out'First = 0
       and then Key_Out'Last < N32'Last,
     Post   =>
       (if OK then Key_Len = N32 (Scalar_Len) and then Key_Len <= Key_Out'Last + 1
        else Key_Len = 0 and then (for all I in Key_Out'Range => Key_Out (I) = 0))
   is
      Pos      : X509.N32 := PK_Start;
      Seq_Len  : X509.N32;
      Ver_Pos  : X509.N32;
      Ver_Len  : X509.N32;
      Priv_Len : X509.N32;
      Priv_Pos : X509.N32;
      TLen     : X509.N32;
      P_OK     : Boolean;
   begin
      Key_Out := (others => 0);
      Key_Len := 0;
      OK      := False;

      if Key_Out'Length < N32 (Scalar_Len) then
         return;
      end if;

      --  ECPrivateKey ::= SEQUENCE {
      --    version        INTEGER { ecPrivkeyVer1(1) },
      --    privateKey     OCTET STRING,
      --    parameters [0] ECParameters OPTIONAL,
      --    publicKey  [1] BIT STRING OPTIONAL }
      if DER (Pos) /= 16#30# then
         return;
      end if;
      Pos := Pos + 1;
      Parse_ASN1_Length (DER, Pos, Seq_Len, P_OK);
      if not P_OK or else Seq_Len = 0 or else Pos > PK_End or else Seq_Len /= PK_End - Pos then
         return;
      end if;

      --  version = 1
      Parse_ASN1_Integer (DER, Pos, Ver_Pos, Ver_Len, P_OK);
      if not P_OK or else Ver_Len /= 1 or else DER (Ver_Pos) /= 1 or else Pos >= PK_End then
         return;
      end if;

      --  privateKey OCTET STRING (exact curve scalar length)
      if DER (Pos) /= 16#04# then
         return;
      end if;
      Pos := Pos + 1;
      Parse_ASN1_Length (DER, Pos, Priv_Len, P_OK);
      if not P_OK
        or else Priv_Len /= Scalar_Len
        or else Pos > PK_End
        or else PK_End - Pos < Scalar_Len
      then
         return;
      end if;
      Priv_Pos := Pos;
      Pos      := Pos + Scalar_Len;

      --  Optional [0] parameters and [1] publicKey; reject anything else
      if Pos < PK_End and then DER (Pos) = 16#A0# then
         Pos := Pos + 1;
         Parse_ASN1_Length (DER, Pos, TLen, P_OK);
         if not P_OK or else Pos > PK_End or else PK_End - Pos < TLen then
            return;
         end if;
         Pos := Pos + TLen;
      end if;
      if Pos < PK_End and then DER (Pos) = 16#A1# then
         Pos := Pos + 1;
         Parse_ASN1_Length (DER, Pos, TLen, P_OK);
         if not P_OK or else Pos > PK_End or else PK_End - Pos < TLen then
            return;
         end if;
         Pos := Pos + TLen;
      end if;
      if Pos /= PK_End then
         return;
      end if;

      for K in N32 range 0 .. N32 (Scalar_Len) - 1 loop
         Key_Out (Key_Out'First + K) := SPARKNaCl.Byte (DER (Priv_Pos + X509.N32 (K)));
      end loop;
      Key_Len := N32 (Scalar_Len);
      OK      := True;
   end Extract_EC_Body;

   --  RFC 9881 Section 6 ML-DSA PKCS#8 privateKey CHOICE parser.
   --  Also checks optional RFC 5958 v2 [1] publicKey against derived PK_M
   --  when seed expansion runs.
   procedure Extract_MLDSA_Body
     (DER          : X509.Byte_Seq;
      PK_Start     : X509.N32;
      PK_End       : X509.N32;
      Variant      : Natural;   --  44, 65, or 87
      Has_V2_Pub   : Boolean;
      V2_Pub_Start : X509.N32;
      V2_Pub_Len   : X509.N32;
      Key_Out      : out Byte_Seq;
      Key_Len      : out N32;
      OK           : out Boolean)
   with
     Global => null,
     Pre    =>
       DER'First = 0
       and then DER'Last < X509.N32'Last
       and then PK_Start < PK_End
       and then PK_End <= DER'Last + 1
       and then Variant in 44 | 65 | 87
       and then (not Has_V2_Pub
                 or else (V2_Pub_Len = (case Variant is
                                          when 44     => 1312,
                                          when 65     => 1952,
                                          when others => 2592)
                          and then V2_Pub_Start <= DER'Last
                          and then DER'Last - V2_Pub_Start >= V2_Pub_Len - 1))
       and then Key_Out'First = 0
       and then Key_Out'Last < N32'Last,
     Post   =>
       (if OK then Key_Len in 1 .. Key_Out'Last + 1
        else Key_Len = 0 and then (for all I in Key_Out'Range => Key_Out (I) = 0))
   is
      SK_Len : constant X509.N32 :=
        (case Variant is
           when 44     => 2560,
           when 65     => 4032,
           when others => 4896);
      Pos  : X509.N32 := PK_Start;
      P_OK : Boolean;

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

      function V2_PK_Matches (PK_M : MLDSA.Byte_Seq) return Boolean
      with Pre =>
        DER'First = 0
        and then DER'Last < X509.N32'Last
        and then (not Has_V2_Pub
                  or else (PK_M'First = 0
                           and then PK_M'Last in 0 .. 4095
                           and then V2_Pub_Len = X509.N32 (PK_M'Last) + 1
                           and then V2_Pub_Start <= DER'Last
                           and then DER'Last - V2_Pub_Start >= V2_Pub_Len - 1))
      is
         Diff : Unsigned_8 := 0;
      begin
         if not Has_V2_Pub then
            return True;
         end if;
         for K in X509.N32 range 0 .. V2_Pub_Len - 1 loop
            pragma Assert (K <= DER'Last - V2_Pub_Start);
            Diff := Diff
              or (Unsigned_8 (PK_M (MLDSA.N32 (K))) xor Unsigned_8 (DER (V2_Pub_Start + K)));
         end loop;
         return Diff = 0;
      end V2_PK_Matches;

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
          and then (not Has_Exp
                    or else (Exp_Start <= DER'Last
                             and then DER'Last - Exp_Start >= SK_Len - 1))
          and then (not Has_V2_Pub
                    or else (V2_Pub_Len = (case Variant is
                                             when 44     => 1312,
                                             when 65     => 1952,
                                             when others => 2592)
                             and then V2_Pub_Start <= DER'Last
                             and then DER'Last - V2_Pub_Start >= V2_Pub_Len - 1))
          and then Key_Out'Last >= N32 (SK_Len) - 1,
        Post =>
          (if Exp_OK then Key_Len = N32 (SK_Len)
           else Key_Len = 0 and then (for all I in Key_Out'Range => Key_Out (I) = 0))
      is
         Seed : MLDSA.Bytes_32 := (others => 0);
      begin
         Key_Out := (others => 0);
         Key_Len := 0;
         Exp_OK  := False;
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
                  if not V2_PK_Matches (PK_M) then
                     MLDSA.Sanitize (SK_M);
                     MLDSA.Sanitize (Seed);
                     return;
                  end if;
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
                  Exp_OK  := True;
               end;
            when 65 =>
               declare
                  PK_M  : MLDSA.ML_DSA_65.Public_Key;
                  SK_M  : MLDSA.ML_DSA_65.Secret_Key;
                  Ref_M : MLDSA.ML_DSA_65.Secret_Key := (others => 0);
               begin
                  MLDSA.ML_DSA_65.KeyGen_Internal (Seed, PK_M, SK_M);
                  if not V2_PK_Matches (PK_M) then
                     MLDSA.Sanitize (SK_M);
                     MLDSA.Sanitize (Seed);
                     return;
                  end if;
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
                  Exp_OK  := True;
               end;
            when others =>
               declare
                  PK_M  : MLDSA.ML_DSA_87.Public_Key;
                  SK_M  : MLDSA.ML_DSA_87.Secret_Key;
                  Ref_M : MLDSA.ML_DSA_87.Secret_Key := (others => 0);
               begin
                  MLDSA.ML_DSA_87.KeyGen_Internal (Seed, PK_M, SK_M);
                  if not V2_PK_Matches (PK_M) then
                     MLDSA.Sanitize (SK_M);
                     MLDSA.Sanitize (Seed);
                     return;
                  end if;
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
                  Exp_OK  := True;
               end;
         end case;
         MLDSA.Sanitize (Seed);
      end Expand_And_Store;
   begin
      Key_Out := (others => 0);
      Key_Len := 0;
      OK      := False;

      if Key_Out'Last < N32 (SK_Len) - 1 then
         return;
      end if;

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
                        OK      := True;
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
                        OK      := True;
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
                        OK      := True;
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
            Pos      := Pos + 32;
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
   end Extract_MLDSA_Body;

   ----------------------------------------------------------------------------
   --  Extract_Key — Strict RFC 5958 PKCS#8 OneAsymmetricKey parser
   ----------------------------------------------------------------------------

   procedure Extract_Key
     (DER     : X509.Byte_Seq;
      DER_Len : X509.N32;
      Key_Out : out Byte_Seq;
      Key_Len : out N32;
      OK      : out Boolean)
   is
      --  DER-encoded OID TLVs
      OID_Ed25519 : constant X509.Byte_Seq (0 .. 4) :=
        (16#06#, 16#03#, 16#2B#, 16#65#, 16#70#);
      OID_EC_Pub  : constant X509.Byte_Seq (0 .. 8) :=
        (16#06#, 16#07#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#02#, 16#01#);
      OID_P256    : constant X509.Byte_Seq (0 .. 9) :=
        (16#06#, 16#08#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#03#, 16#01#, 16#07#);
      OID_P384    : constant X509.Byte_Seq (0 .. 6) :=
        (16#06#, 16#05#, 16#2B#, 16#81#, 16#04#, 16#00#, 16#22#);
      OID_RSA     : constant X509.Byte_Seq (0 .. 10) :=
        (16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#01#);
      OID_MLDSA_Prefix : constant X509.Byte_Seq (0 .. 9) :=
        (16#06#, 16#09#, 16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#03#);

      type Key_Kind is
        (Kind_Unknown, Kind_Ed25519, Kind_P256, Kind_P384, Kind_RSA,
         Kind_MLDSA44, Kind_MLDSA65, Kind_MLDSA87);

      Pos          : X509.N32 := 0;
      Outer_Len    : X509.N32;
      Outer_End    : X509.N32;
      Ver_Pos      : X509.N32;
      Ver_Len      : X509.N32;
      Ver_Val      : X509.Byte;
      Alg_Len      : X509.N32;
      Alg_Start    : X509.N32;
      Alg_End      : X509.N32;
      PK_Len       : X509.N32;
      PK_Start     : X509.N32;
      PK_End       : X509.N32;
      P_OK         : Boolean;
      Kind         : Key_Kind := Kind_Unknown;
      Has_V2_Pub   : Boolean := False;
      V2_Pub_Start : X509.N32 := 0;
      V2_Pub_Len   : X509.N32 := 0;
   begin
      Key_Out := (others => 0);
      Key_Len := 0;
      OK      := False;

      if DER_Len < 20 then
         return;
      end if;

      --  1. Outer OneAsymmetricKey SEQUENCE consuming exact DER_Len bytes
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

      --  2. version INTEGER (0 = v1 or 1 = v2)
      Parse_ASN1_Integer (DER, Pos, Ver_Pos, Ver_Len, P_OK);
      if not P_OK or else Ver_Len /= 1 or else DER (Ver_Pos) > 1 or else Pos >= Outer_End then
         return;
      end if;
      Ver_Val := DER (Ver_Pos);

      --  3. privateKeyAlgorithm AlgorithmIdentifier SEQUENCE
      if DER (Pos) /= 16#30# then
         return;
      end if;
      Pos := Pos + 1;
      Parse_ASN1_Length (DER, Pos, Alg_Len, P_OK);
      if not P_OK or else Alg_Len < 5 or else Pos >= Outer_End or else Outer_End - Pos < Alg_Len
      then
         return;
      end if;
      Alg_Start := Pos;
      Alg_End   := Pos + Alg_Len;
      Pos       := Alg_End;

      --  Classify algorithm OID + validate AlgorithmIdentifier.parameters strictly
      if Alg_Len = 5 and then DER (Alg_Start .. Alg_Start + 4) = OID_Ed25519 then
         --  RFC 8410 3: Ed25519 parameters MUST be absent.
         Kind := Kind_Ed25519;
      elsif Alg_Len = 19
        and then DER (Alg_Start .. Alg_Start + 8) = OID_EC_Pub
        and then DER (Alg_Start + 9 .. Alg_Start + 18) = OID_P256
      then
         Kind := Kind_P256;
      elsif Alg_Len = 16
        and then DER (Alg_Start .. Alg_Start + 8) = OID_EC_Pub
        and then DER (Alg_Start + 9 .. Alg_Start + 15) = OID_P384
      then
         Kind := Kind_P384;
      elsif Alg_Len in 11 | 13
        and then DER (Alg_Start .. Alg_Start + 10) = OID_RSA
        and then (Alg_Len = 11
                  or else (DER (Alg_Start + 11) = 16#05#
                           and then DER (Alg_Start + 12) = 16#00#))
      then
         Kind := Kind_RSA;
      elsif Alg_Len = 11
        and then DER (Alg_Start .. Alg_Start + 9) = OID_MLDSA_Prefix
      then
         --  RFC 9881 6: ML-DSA parameters MUST be absent.
         if DER (Alg_Start + 10) = 16#11# then
            Kind := Kind_MLDSA44;
         elsif DER (Alg_Start + 10) = 16#12# then
            Kind := Kind_MLDSA65;
         elsif DER (Alg_Start + 10) = 16#13# then
            Kind := Kind_MLDSA87;
         else
            return;
         end if;
      else
         return;
      end if;

      --  4. privateKey OCTET STRING
      if Pos >= Outer_End or else DER (Pos) /= 16#04# then
         return;
      end if;
      Pos := Pos + 1;
      Parse_ASN1_Length (DER, Pos, PK_Len, P_OK);
      if not P_OK or else PK_Len < 2 or else Pos >= Outer_End or else Outer_End - Pos < PK_Len
      then
         return;
      end if;
      PK_Start := Pos;
      PK_End   := Pos + PK_Len;

      --  5. Optional RFC 5958 trailer: [0] IMPLICIT Attributes OPTIONAL,
      --     followed (only when version = 1) by [1] IMPLICIT BIT STRING publicKey.
      --     Reject any unknown tags or trailing garbage past Outer_End.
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
            if not P_OK or else TLen < 2 or else Tail >= Outer_End
              or else Outer_End - Tail < TLen or else DER (Tail) /= 0
            then
               return;
            end if;
            Has_V2_Pub   := True;
            V2_Pub_Start := Tail + 1;
            V2_Pub_Len   := TLen - 1;
            Tail         := Tail + TLen;
         end if;
         if Tail /= Outer_End then
            return;
         end if;
      end;

      --  6. Dispatch strictly by parsed AlgorithmIdentifier
      case Kind is
         when Kind_Ed25519 =>
            --  RFC 8410 7: CurvePrivateKey ::= OCTET STRING (32 bytes)
            if PK_Len /= 34
              or else DER (PK_Start) /= 16#04#
              or else DER (PK_Start + 1) /= 16#20#
              or else Key_Out'Length < 64
            then
               return;
            end if;
            if Has_V2_Pub and then V2_Pub_Len /= 32 then
               return;
            end if;
            declare
               Seed       : Bytes_32;
               SK         : Bytes_64;
               Derived_PK : Bytes_32;
               V2_OK      : Boolean := True;
            begin
               for I in N32 range 0 .. 31 loop
                  Seed (I) := SPARKNaCl.Byte (DER (PK_Start + 2 + X509.N32 (I)));
               end loop;
               SPARKTLSCrypto.Ed25519.Keypair (Seed, Derived_PK, SK);
               if Has_V2_Pub then
                  declare
                     Ref_PK : Bytes_32;
                  begin
                     for I in N32 range 0 .. 31 loop
                        Ref_PK (I) := SPARKNaCl.Byte (DER (V2_Pub_Start + X509.N32 (I)));
                     end loop;
                     V2_OK := Equal (Derived_PK, Ref_PK);
                  end;
               end if;
               if V2_OK then
                  Key_Out (Key_Out'First .. Key_Out'First + 63) := SK;
                  Key_Len := 64;
                  OK      := True;
               end if;
               pragma Warnings (GNATprove, Off, "statement has no effect");
               pragma Warnings (GNATprove, Off, "*is set by*");
               Sanitize (Byte_Seq (Seed));
               Sanitize (Byte_Seq (SK));
               pragma Warnings (GNATprove, On, "*is set by*");
               pragma Warnings (GNATprove, On, "statement has no effect");
            end;

         when Kind_P256 =>
            Extract_EC_Body (DER, PK_Start, PK_End, 32, Key_Out, Key_Len, OK);

         when Kind_P384 =>
            Extract_EC_Body (DER, PK_Start, PK_End, 48, Key_Out, Key_Len, OK);

         when Kind_RSA =>
            Extract_RSA_Body (DER, PK_Start, PK_End, Key_Out, Key_Len, OK);

         when Kind_MLDSA44 =>
            if Has_V2_Pub and then V2_Pub_Len /= 1312 then
               return;
            end if;
            Extract_MLDSA_Body
              (DER, PK_Start, PK_End, 44, Has_V2_Pub, V2_Pub_Start, V2_Pub_Len,
               Key_Out, Key_Len, OK);

         when Kind_MLDSA65 =>
            if Has_V2_Pub and then V2_Pub_Len /= 1952 then
               return;
            end if;
            Extract_MLDSA_Body
              (DER, PK_Start, PK_End, 65, Has_V2_Pub, V2_Pub_Start, V2_Pub_Len,
               Key_Out, Key_Len, OK);

         when Kind_MLDSA87 =>
            if Has_V2_Pub and then V2_Pub_Len /= 2592 then
               return;
            end if;
            Extract_MLDSA_Body
              (DER, PK_Start, PK_End, 87, Has_V2_Pub, V2_Pub_Start, V2_Pub_Len,
               Key_Out, Key_Len, OK);

         when Kind_Unknown =>
            return;
      end case;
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

   --  Check whether Input (Start .. Input'Last) contains another "-----BEGIN "
   --  marker. Used to reject extra PEM blocks in Key_PEM and locate
   --  intermediate certificates in Cert_PEM.
   procedure Find_Next_Begin
     (Input : String;
      Start : Positive;
      Pos   : out Positive;
      Found : out Boolean)
   with
     Global => null,
     Pre    => Input'Last <= PEM.Max_PEM_Input and then Start in Input'First .. Input'Last + 1,
     Post   => (if Found then Pos in Start .. Input'Last)
   is
      Begin_Marker : constant String := "-----BEGIN ";
      Cur          : Positive := Start;
   begin
      Pos   := Input'First;
      Found := False;
      if Input'Length = 0 or else Start > Input'Last then
         return;
      end if;
      while Cur + Begin_Marker'Length - 1 <= Input'Last loop
         pragma Loop_Invariant (Cur in Start .. Input'Last);
         pragma Loop_Variant (Increases => Cur);
         if Input (Cur .. Cur + Begin_Marker'Length - 1) = Begin_Marker then
            Pos   := Cur;
            Found := True;
            return;
         end if;
         exit when Cur = Input'Last;
         Cur := Cur + 1;
      end loop;
   end Find_Next_Begin;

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
      Block_Pos   : Positive;
      Found_More  : Boolean;
   begin
      OK := False;
      declare
         Default_Id : Identity;
      begin
         Id := Default_Id;
      end;
      Cert_Verify.Sanitize_Identity (Id);

      if Cert_PEM'Length = 0 or else (not Public_Only and then Key_PEM'Length = 0) then
         return;
      end if;

      --  1+2: Decode private key (requiring PRIVATE KEY label) and reject
      --  trailing extra PEM blocks in Key_PEM.
      Key_Buf := (others => 0);
      Key_Len := 0;
      if not Public_Only then
         PEM.Decode (Key_PEM, Key_Result, Expected_Label => PEM.Label_Private_Key);
         if not Key_Result.OK then
            Scrub_DER (Key_Result.DER);
            return;
         end if;
         --  Reject multiple PEM blocks inside Key_PEM
         Find_Next_Begin (Key_PEM, Key_Result.Next_Pos, Block_Pos, Found_More);
         if Found_More then
            Scrub_DER (Key_Result.DER);
            return;
         end if;
         Extract_Key (Key_Result.DER, Key_Result.DER_Len, Key_Buf, Key_Len, Key_OK);
         Scrub_DER (Key_Result.DER);
         if not Key_OK or else Key_Len = 0 then
            Sanitize (Key_Buf);
            return;
         end if;
      end if;

      --  3: Decode leaf cert (requiring CERTIFICATE label so an accidental
      --  PRIVATE KEY in Cert_PEM is never Base64-decoded into Cert_Result).
      PEM.Decode (Cert_PEM, Cert_Result, Expected_Label => PEM.Label_Certificate);
      if not Cert_Result.OK then
         Sanitize (Key_Buf);
         return;
      end if;

      --  4: Initialize Id with leaf cert and key (or cert alone)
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

      --  5: Walk remaining cert blocks deterministically via Next_Pos.
      --  Fail closed (sanitizing Id) if any intermediate block is malformed,
      --  non-certificate, oversize, or overflows the intermediate pool.
      Pos := Cert_Result.Next_Pos;
      while Pos <= Cert_PEM'Last loop
         pragma Loop_Invariant (Pos in Cert_PEM'First .. Cert_PEM'Last);
         pragma Loop_Invariant (Identity_Valid (Id));
         pragma Loop_Invariant (Id.Has_Identity);
         pragma Loop_Invariant (Id.Has_Private_Key = (not Public_Only));
         pragma Loop_Invariant
           (Cert_Verify.Sign_Algo_Matches_PK (Id.Sign_Algo, X509.PK_Algorithm (Id.Cert)));
         pragma Loop_Variant (Increases => Pos);

         Find_Next_Begin (Cert_PEM, Pos, Block_Pos, Found_More);
         exit when not Found_More;

         PEM.Decode
           (Cert_PEM (Block_Pos .. Cert_PEM'Last),
            Cert_Result,
            Expected_Label => PEM.Label_Certificate);
         if not Cert_Result.OK then
            Cert_Verify.Sanitize_Identity (Id);
            return;
         end if;

         declare
            Int_OK : Boolean;
         begin
            Cert_Verify.Add_Intermediate
              (Id, Cert_Result.DER (0 .. Cert_Result.DER_Len - 1), Int_OK);
            if not Int_OK then
               Cert_Verify.Sanitize_Identity (Id);
               return;
            end if;
         end;

         exit when Cert_Result.Next_Pos <= Block_Pos;
         Pos := Cert_Result.Next_Pos;
      end loop;

      OK := True;
   end Load_Identity_PEM;

end SPARKTLS.Credentials.Parsing;
