with Interfaces; use Interfaces;
with SPARKTLSCrypto.Hashing.SHA256;
with SPARKTLSCrypto.Hashing.SHA384;
with SPARKTLSCrypto.Hashing.SHA512;
with SPARKNaCl.Hashing.SHA384;
with SPARKNaCl.Hashing.SHA512;
with SPARKTLSCrypto.Ed25519;
with SPARKTLSCrypto.BigNat64;
with SPARKTLSCrypto.RSA;
with SPARKTLSCrypto.P256.ECDSA;
with SPARKTLSCrypto.P384.ECDSA;
with SPARKTLSCrypto.P256.Point;
with SPARKTLSCrypto.P384.Point;
with MLDSA;
with MLDSA.ML_DSA_44;
with MLDSA.ML_DSA_65;
with MLDSA.ML_DSA_87;
use SPARKTLSCrypto;

package body SPARKTLS.Cert_Verify
  with SPARK_Mode => On
is
   use type X509.N32;
   use type X509.Algorithm_ID;

   Max_Stack_Ed25519_Bytes : constant := 512 * 1024;
   Max_Stack_MLDSA_Bytes   : constant := 1_048_576;

   function Verify_MLDSA_Raw
     (Data     : Byte_Seq;
      Sig_Algo : X509.Algorithm_ID;
      Sig      : Byte_Seq;
      PK_Algo  : X509.Algorithm_ID;
      PK_Data  : X509.Byte_Seq) return Boolean
   with
     Pre =>
       Data'Last < N32'Last - 256
       and then Sig'First = 0
       and then Sig'Last < N32'Last - 256
       and then PK_Data'First = 0
       and then PK_Data'Length <= X509.Max_PK_Bytes
   is
   begin
      if Data'Length > Max_Stack_MLDSA_Bytes then
         return False;
      end if;
      declare
         Msg : MLDSA.Byte_Seq (1 .. MLDSA.N32 (Data'Length)) := (others => 0);
      begin
         if Data'Length > 0 then
            for I in N32 range 0 .. N32 (Data'Length) - 1 loop
               Msg (MLDSA.N32 (I) + 1) := MLDSA.Byte (Data (Data'First + I));
            end loop;
         end if;

         case Sig_Algo is
            when X509.Algo_ML_DSA_44 =>
               if PK_Algo /= X509.Algo_ML_DSA_44
                 or else PK_Data'Length /= MLDSA.ML_DSA_44.Public_Key_Bytes
                 or else Sig'Length /= MLDSA.ML_DSA_44.Signature_Bytes
               then
                  return False;
               end if;
               declare
                  PK : MLDSA.ML_DSA_44.Public_Key := (others => 0);
                  S  : MLDSA.ML_DSA_44.Signature := (others => 0);
               begin
                  for I in PK'Range loop
                     PK (I) := MLDSA.Byte (PK_Data (X509.N32 (I)));
                  end loop;
                  for I in S'Range loop
                     S (I) := MLDSA.Byte (Sig (N32 (I)));
                  end loop;
                  return MLDSA.ML_DSA_44.Verify (PK, Msg, MLDSA.ML_DSA_44.Empty_Context, S);
               end;

            when X509.Algo_ML_DSA_65 =>
               if PK_Algo /= X509.Algo_ML_DSA_65
                 or else PK_Data'Length /= MLDSA.ML_DSA_65.Public_Key_Bytes
                 or else Sig'Length /= MLDSA.ML_DSA_65.Signature_Bytes
               then
                  return False;
               end if;
               declare
                  PK : MLDSA.ML_DSA_65.Public_Key := (others => 0);
                  S  : MLDSA.ML_DSA_65.Signature := (others => 0);
               begin
                  for I in PK'Range loop
                     PK (I) := MLDSA.Byte (PK_Data (X509.N32 (I)));
                  end loop;
                  for I in S'Range loop
                     S (I) := MLDSA.Byte (Sig (N32 (I)));
                  end loop;
                  return MLDSA.ML_DSA_65.Verify (PK, Msg, MLDSA.ML_DSA_65.Empty_Context, S);
               end;

            when X509.Algo_ML_DSA_87 =>
               if PK_Algo /= X509.Algo_ML_DSA_87
                 or else PK_Data'Length /= MLDSA.ML_DSA_87.Public_Key_Bytes
                 or else Sig'Length /= MLDSA.ML_DSA_87.Signature_Bytes
               then
                  return False;
               end if;
               declare
                  PK : MLDSA.ML_DSA_87.Public_Key := (others => 0);
                  S  : MLDSA.ML_DSA_87.Signature := (others => 0);
               begin
                  for I in PK'Range loop
                     PK (I) := MLDSA.Byte (PK_Data (X509.N32 (I)));
                  end loop;
                  for I in S'Range loop
                     S (I) := MLDSA.Byte (Sig (N32 (I)));
                  end loop;
                  return MLDSA.ML_DSA_87.Verify (PK, Msg, MLDSA.ML_DSA_87.Empty_Context, S);
               end;

            when others =>
               return False;
         end case;
      end;
   end Verify_MLDSA_Raw;

   --  NOTE: This package copies bytes between X509.Byte_Seq and
   --  SPARKNaCl.Byte_Seq because they are distinct Ada types despite
   --  identical layouts (both are Unsigned_8 arrays).  X509 uses
   --  Unsigned_32 indices; SPARKNaCl uses Integer_32 range 0..2^31-1.
   --  Unifying them causes 30+ overflow proof failures in x509.adb
   --  because the prover can't guarantee arithmetic stays in the
   --  smaller signed range.  Unchecked_Conversion isn't SPARK-legal.
   --  So we copy.  Sorry.

   ----------------------------------------------------------------------------
   --  DER ECDSA Signature Parser
   --  Parses: SEQUENCE { INTEGER r, INTEGER s }
   --  Outputs r and s as fixed-length big-endian byte arrays,
   --  right-aligned and zero-padded.
   ----------------------------------------------------------------------------

   procedure Parse_DER_ECDSA_Sig
     (Sig : in X509.Byte_Seq; R_Out : out Byte_Seq; S_Out : out Byte_Seq; OK : out Boolean)
   with
     Pre =>
       R_Out'First = 0
       and S_Out'First = 0
       and R_Out'Length = S_Out'Length
       and R_Out'Length > 0
       and R_Out'Last < N32'Last
   is
      Coord_Len : constant N32 := R_Out'Last + 1;
      Idx       : X509.N32 := Sig'First;
      R_Len     : X509.N32;
      S_Len     : X509.N32;
      R_Off     : X509.N32;
      S_Off     : X509.N32;
      Outer_Len : X509.N32;
      Outer_End : X509.N32;
   begin
      R_Out := (others => 0);
      S_Out := (others => 0);
      OK := False;

      --  SEQUENCE tag.  DER ECDSA sigs are always < 200 bytes;
      --  bound Sig'Last to prevent overflow in index arithmetic.
      if Sig'Length < 8 or else Sig'Last > 512 or else Sig (Idx) /= 16#30# then
         return;
      end if;
      Idx := Idx + 1;  --  skip SEQUENCE tag

      --  Parse SEQUENCE length. Supports short-form (single byte 0..127)
      --  and long-form 0x81 (one length byte 128..255). Reject 0x82+
      --  (longer payloads)  DER ECDSA sigs for P-256/P-384/P-521 fit
      --  in <= 200 bytes, so any longer encoding is malformed.
      if Idx > Sig'Last then
         return;
      end if;
      --  Strict DER: 0x81 long-form is permitted only when the value
      --  is >= 128. Anything < 128 must use short form (a single byte).
      if Sig (Idx) < 16#80# then
         Outer_Len := X509.N32 (Sig (Idx));
         Idx := Idx + 1;
      elsif Sig (Idx) = 16#81# and then Idx + 1 <= Sig'Last and then Sig (Idx + 1) >= 16#80# then
         Outer_Len := X509.N32 (Sig (Idx + 1));
         Idx := Idx + 2;
      else
         return;
      end if;
      if Outer_Len = 0 or else Outer_Len > X509.N32 (Sig'Last - Idx + 1) then
         return;
      end if;
      Outer_End := Idx + Outer_Len;
      --  Strict-DER: outer SEQUENCE must consume the full input. No
      --  trailing data after (r, s).
      if Outer_End - 1 /= Sig'Last then
         return;
      end if;

      --  First INTEGER (r). Length is short-form; INTEGERs in
      --  P-256/P-384/P-521 sigs are at most 66 bytes (< 128).
      if Idx > Sig'Last or else Sig (Idx) /= 16#02# then
         return;
      end if;
      Idx := Idx + 1;
      if Idx > Sig'Last then
         return;
      end if;
      if Sig (Idx) >= 16#80# then
         return;
      end if;  -- reject long-form
      R_Len := X509.N32 (Sig (Idx));
      Idx := Idx + 1;

      --  Strict DER for the INTEGER value:
      --   - byte 0 with high bit set requires a leading 0x00 (otherwise
      --     the encoding would denote a negative value)
      --   - leading 0x00 followed by byte < 0x80 is superfluous (would
      --     shrink to one fewer byte)  also non-canonical
      R_Off := 0;
      if R_Len > 0 and then Idx <= Sig'Last and then Sig (Idx) = 0 then
         if R_Len < 2 or else Idx + 1 > Sig'Last or else Sig (Idx + 1) < 16#80# then
            return;
         end if;
         R_Off := 1;
         R_Len := R_Len - 1;
      elsif R_Len > 0 and then Idx <= Sig'Last and then Sig (Idx) >= 16#80# then
         return;  -- positive INTEGER missing required leading 0x00
      end if;

      --  Copy r, right-aligned
      if R_Len > 0
        and then R_Len <= X509.N32 (Coord_Len)
        and then R_Len <= X509.N32 (N32'Last)
        and then Idx + R_Off + R_Len - 1 <= Sig'Last
      then
         for I in X509.N32 range 0 .. R_Len - 1 loop
            R_Out (Coord_Len - N32 (R_Len) + N32 (I)) := Byte (Sig (Idx + R_Off + I));
         end loop;
      else
         return;
      end if;
      if Idx > Sig'Last - R_Off - R_Len then
         return;
      end if;
      Idx := Idx + R_Off + R_Len;

      --  Second INTEGER (s)
      if Idx > Sig'Last or else Sig (Idx) /= 16#02# then
         return;
      end if;
      Idx := Idx + 1;
      if Idx > Sig'Last then
         return;
      end if;
      if Sig (Idx) >= 16#80# then
         return;
      end if;  -- reject long-form
      S_Len := X509.N32 (Sig (Idx));
      Idx := Idx + 1;

      S_Off := 0;
      if S_Len > 0 and then Idx <= Sig'Last and then Sig (Idx) = 0 then
         if S_Len < 2 or else Idx + 1 > Sig'Last or else Sig (Idx + 1) < 16#80# then
            return;
         end if;
         S_Off := 1;
         S_Len := S_Len - 1;
      elsif S_Len > 0 and then Idx <= Sig'Last and then Sig (Idx) >= 16#80# then
         return;  -- positive INTEGER missing required leading 0x00
      end if;

      if S_Len > 0
        and then S_Len <= X509.N32 (Coord_Len)
        and then S_Len <= X509.N32 (N32'Last)
        and then Idx + S_Off + S_Len - 1 <= Sig'Last
      then
         for I in X509.N32 range 0 .. S_Len - 1 loop
            S_Out (Coord_Len - N32 (S_Len) + N32 (I)) := Byte (Sig (Idx + S_Off + I));
         end loop;
      else
         return;
      end if;

      --  Strict-DER: after consuming s, the cursor must land exactly
      --  on the SEQUENCE end (no trailing bytes inside the SEQUENCE).
      if Idx + S_Off + S_Len /= Outer_End then
         return;
      end if;

      OK := True;
   end Parse_DER_ECDSA_Sig;

   ----------------------------------------------------------------------------
   --  Verify Certificate Signature
   ----------------------------------------------------------------------------

   ----------------------------------------------------------------------------
   --  Verify Signature (primitive): the algorithm dispatch, verbatim from
   --  the former body of Verify_Cert_Signature, over caller-supplied bytes.
   ----------------------------------------------------------------------------

   function Dispatch_Signature
     (TBS_Bytes : Byte_Seq;
      Sig_Algo  : X509.Algorithm_ID;
      Sig       : X509.Byte_Seq;
      Issuer    : X509.Certificate) return Boolean
   with Pre => TBS_Bytes'Last < N32'Last - 256
               and Sig'First = 0
               and Sig'Length > 0
               and Sig'Length <= X509.Max_Sig_Bytes
               and X509.PK_Length (Issuer) > 0
               and X509.PK_Length (Issuer) <= X509.Max_PK_Bytes
   is
   begin
      declare
         Sig_Data  : constant X509.Byte_Seq := Sig;
         Sig_Len   : constant X509.N32 := X509.N32 (Sig'Length);
         PK_Data   : constant X509.Byte_Seq := X509.PK_Data (Issuer);
         PK_Len    : constant X509.N32 := X509.PK_Length (Issuer);
      begin
         case Sig_Algo is

            --  RSA PKCS#1 v1.5 or RSA-PSS with SHA-256 (RSASSA-PSS-params
            --  validated strictly by X509.DER.Parse_RSA_PSS_Params).

            when X509.Algo_RSA_PKCS1_SHA256 | X509.Algo_RSA_PSS            =>
               if X509.PK_Algorithm (Issuer) /= X509.Algo_RSA
                 or else PK_Len < 64
                 or else N32 (PK_Len) > RSA.Max_RSA_Bytes
                 or else PK_Len /= Sig_Len
               then
                  return False;
               end if;
               declare
                  H         : SPARKTLSCrypto.Hashing.SHA256.Digest;
                  Mod_Bytes : Byte_Seq (0 .. N32 (PK_Len) - 1) := (others => 0);
                  Sig_Bytes : Byte_Seq (0 .. N32 (Sig_Len) - 1) := (others => 0);
               begin
                  SPARKTLSCrypto.Hashing.SHA256.Hash (H, TBS_Bytes);
                  for I in N32 range 0 .. N32 (PK_Len) - 1 loop
                     Mod_Bytes (I) := Byte (PK_Data (X509.N32 (I)));
                  end loop;
                  for I in N32 range 0 .. N32 (Sig_Len) - 1 loop
                     Sig_Bytes (I) := Byte (Sig_Data (X509.N32 (I)));
                  end loop;
                  if Sig_Algo = X509.Algo_RSA_PSS then
                     return
                       RSA.Verify_PSS_SHA256
                         (Hash      => Bytes_32 (Byte_Seq (H)),
                          Modulus   => Mod_Bytes,
                          Mod_Len   => N32 (PK_Len),
                          Exponent  => Unsigned_32 (X509.RSA_Exponent (Issuer)),
                          Signature => Sig_Bytes,
                          Sig_Len   => N32 (Sig_Len));
                  else
                     return
                       RSA.Verify_PKCS1_v1_5_SHA256
                         (Hash      => Bytes_32 (Byte_Seq (H)),
                          Modulus   => Mod_Bytes,
                          Mod_Len   => N32 (PK_Len),
                          Exponent  => Unsigned_32 (X509.RSA_Exponent (Issuer)),
                          Signature => Sig_Bytes,
                          Sig_Len   => N32 (Sig_Len));
                  end if;
               end;

            --  RSA PKCS#1 v1.5 or RSA-PSS with SHA-384

            when X509.Algo_RSA_PKCS1_SHA384 | X509.Algo_RSA_PSS_SHA384     =>
               if X509.PK_Algorithm (Issuer) /= X509.Algo_RSA
                 or else PK_Len < 64
                 or else N32 (PK_Len) > RSA.Max_RSA_Bytes
                 or else PK_Len /= Sig_Len
               then
                  return False;
               end if;
               declare
                  H         : SPARKNaCl.Hashing.SHA384.Digest;
                  Mod_Bytes : Byte_Seq (0 .. N32 (PK_Len) - 1) := (others => 0);
                  Sig_Bytes : Byte_Seq (0 .. N32 (Sig_Len) - 1) := (others => 0);
               begin
                  SPARKNaCl.Hashing.SHA384.Hash (H, TBS_Bytes);
                  for I in N32 range 0 .. N32 (PK_Len) - 1 loop
                     Mod_Bytes (I) := Byte (PK_Data (X509.N32 (I)));
                  end loop;
                  for I in N32 range 0 .. N32 (Sig_Len) - 1 loop
                     Sig_Bytes (I) := Byte (Sig_Data (X509.N32 (I)));
                  end loop;
                  if Sig_Algo = X509.Algo_RSA_PSS_SHA384 then
                     return
                       RSA.Verify_PSS_SHA384
                         (Hash      => Bytes_48 (Byte_Seq (H)),
                          Modulus   => Mod_Bytes,
                          Mod_Len   => N32 (PK_Len),
                          Exponent  => Unsigned_32 (X509.RSA_Exponent (Issuer)),
                          Signature => Sig_Bytes,
                          Sig_Len   => N32 (Sig_Len));
                  else
                     return
                       RSA.Verify_PKCS1_v1_5_SHA384
                         (Hash      => Bytes_48 (Byte_Seq (H)),
                          Modulus   => Mod_Bytes,
                          Mod_Len   => N32 (PK_Len),
                          Exponent  => Unsigned_32 (X509.RSA_Exponent (Issuer)),
                          Signature => Sig_Bytes,
                          Sig_Len   => N32 (Sig_Len));
                  end if;
               end;

            --  RSA PKCS#1 v1.5 or RSA-PSS with SHA-512

            when X509.Algo_RSA_PKCS1_SHA512 | X509.Algo_RSA_PSS_SHA512     =>
               if X509.PK_Algorithm (Issuer) /= X509.Algo_RSA
                 or else PK_Len < 64
                 or else N32 (PK_Len) > RSA.Max_RSA_Bytes
                 or else PK_Len /= Sig_Len
               then
                  return False;
               end if;
               declare
                  H         : SPARKNaCl.Hashing.SHA512.Digest;
                  Mod_Bytes : Byte_Seq (0 .. N32 (PK_Len) - 1) := (others => 0);
                  Sig_Bytes : Byte_Seq (0 .. N32 (Sig_Len) - 1) := (others => 0);
               begin
                  SPARKNaCl.Hashing.SHA512.Hash (H, TBS_Bytes);
                  for I in N32 range 0 .. N32 (PK_Len) - 1 loop
                     Mod_Bytes (I) := Byte (PK_Data (X509.N32 (I)));
                  end loop;
                  for I in N32 range 0 .. N32 (Sig_Len) - 1 loop
                     Sig_Bytes (I) := Byte (Sig_Data (X509.N32 (I)));
                  end loop;
                  if Sig_Algo = X509.Algo_RSA_PSS_SHA512 then
                     return
                       RSA.Verify_PSS_SHA512
                         (Hash      => Bytes_64 (Byte_Seq (H)),
                          Modulus   => Mod_Bytes,
                          Mod_Len   => N32 (PK_Len),
                          Exponent  => Unsigned_32 (X509.RSA_Exponent (Issuer)),
                          Signature => Sig_Bytes,
                          Sig_Len   => N32 (Sig_Len));
                  else
                     return
                       RSA.Verify_PKCS1_v1_5_SHA512
                         (Hash      => Bytes_64 (Byte_Seq (H)),
                          Modulus   => Mod_Bytes,
                          Mod_Len   => N32 (PK_Len),
                          Exponent  => Unsigned_32 (X509.RSA_Exponent (Issuer)),
                          Signature => Sig_Bytes,
                          Sig_Len   => N32 (Sig_Len));
                  end if;
               end;

            --  ECDSA with SHA-384 or SHA-256
            --  The sig algo determines the hash; the issuer's PK determines the curve.

            when X509.Algo_ECDSA_P384_SHA384 | X509.Algo_ECDSA_P256_SHA256 =>
               --  P-384 key (SEC1 uncompressed 0x04 || x || y)
               if X509.PK_Algorithm (Issuer) = X509.Algo_EC_P384
                 and then PK_Len = 97
                 and then PK_Data (0) = 16#04#
               then
                  declare
                     H      : Bytes_48;
                     H32    : Bytes_32;
                     Qx     : Byte_Seq (0 .. 47) := (others => 0);
                     Qy     : Byte_Seq (0 .. 47) := (others => 0);
                     R_Val  : Byte_Seq (0 .. 47);
                     S_Val  : Byte_Seq (0 .. 47);
                     Sig_OK : Boolean;
                  begin
                     --  Hash with the algorithm specified by the signature
                     if Sig_Algo = X509.Algo_ECDSA_P384_SHA384 then
                        SPARKNaCl.Hashing.SHA384.Hash (H, TBS_Bytes);
                     else
                        --  SHA-256 under a P-384 key: e = OS2IP (H), the
                        --  32-byte digest right-aligned in the 48-byte
                        --  scalar (FIPS 186-4 6.4 / RFC 6979 2.3.2: the
                        --  leftmost min (hashlen, qlen) bits become the
                        --  integer). Left-aligning it multiplied e by 2^128
                        --  and rejected every conforming signature.
                        SPARKTLSCrypto.Hashing.SHA256.Hash (H32, TBS_Bytes);
                        H := (others => 0);
                        for I in N32 range 0 .. 31 loop
                           H (16 + I) := H32 (I);
                        end loop;
                     end if;

                     for I in 0 .. 47 loop
                        Qx (N32 (I)) := Byte (PK_Data (X509.N32 (1 + I)));
                        Qy (N32 (I)) := Byte (PK_Data (X509.N32 (49 + I)));
                     end loop;

                     Parse_DER_ECDSA_Sig (Sig_Data, R_Val, S_Val, Sig_OK);
                     if not Sig_OK then
                        return False;
                     end if;

                     return
                       P384.ECDSA.Verify (Hash => H, Qx => Qx, Qy => Qy, R => R_Val, S => S_Val);
                  end;

               --  P-256 key (SEC1 uncompressed 0x04 || x || y)
               elsif X509.PK_Algorithm (Issuer) = X509.Algo_EC_P256
                 and then PK_Len = 65
                 and then PK_Data (0) = 16#04#
               then
                  declare
                     H      : Bytes_32;
                     H384   : SPARKNaCl.Hashing.SHA384.Digest;
                     Qx     : Byte_Seq (0 .. 31) := (others => 0);
                     Qy     : Byte_Seq (0 .. 31) := (others => 0);
                     R_Val  : Byte_Seq (0 .. 31);
                     S_Val  : Byte_Seq (0 .. 31);
                     Sig_OK : Boolean;
                  begin
                     if Sig_Algo = X509.Algo_ECDSA_P384_SHA384 then
                        SPARKNaCl.Hashing.SHA384.Hash (H384, TBS_Bytes);
                        for I in N32 range 0 .. 31 loop
                           H (I) := Byte_Seq (H384) (I);
                        end loop;
                     else
                        SPARKTLSCrypto.Hashing.SHA256.Hash (H, TBS_Bytes);
                     end if;

                     for I in 0 .. 31 loop
                        Qx (N32 (I)) := Byte (PK_Data (X509.N32 (1 + I)));
                        Qy (N32 (I)) := Byte (PK_Data (X509.N32 (33 + I)));
                     end loop;

                     Parse_DER_ECDSA_Sig (Sig_Data, R_Val, S_Val, Sig_OK);
                     if not Sig_OK then
                        return False;
                     end if;

                     return
                       P256.ECDSA.Verify (Hash => H, Qx => Qx, Qy => Qy, R => R_Val, S => S_Val);
                  end;

               else
                  --  Unknown EC key type for ECDSA
                  return False;
               end if;

            --  Ed25519

            when X509.Algo_Ed25519                                         =>
               if X509.PK_Algorithm (Issuer) not in X509.Algo_Ed25519 | X509.Algo_EC_Ed25519
                 or else PK_Len /= 32
               then
                  return False;
               end if;
               if TBS_Bytes'Length > Max_Stack_Ed25519_Bytes then
                  return False;
               end if;
               declare
                  --  Ed25519 sig = 64 bytes, verify via Sign.Open
                  SM_Len             : constant N32 := 64 + N32 (TBS_Bytes'Length);
                  SM                 : Byte_Seq (0 .. SM_Len - 1) := (others => 0);
                  Ignored_M          : Byte_Seq (0 .. SM_Len - 1);
                  PK_B               : Bytes_32 := (others => 0);
                  Verify_OK          : Boolean;
                  Ignored_Verify_Len : I32;
               begin
                  if Sig_Len /= 64 then
                     return False;
                  end if;

                  --  Build signed message: sig(64) || message
                  for I in 0 .. 63 loop
                     SM (N32 (I)) := Byte (Sig_Data (X509.N32 (I)));
                  end loop;
                  SM (64 .. SM_Len - 1) := TBS_Bytes;

                  --  Extract public key
                  for I in 0 .. 31 loop
                     PK_B (N32 (I)) := Byte (PK_Data (X509.N32 (I)));
                  end loop;

                  SPARKTLSCrypto.Ed25519.Open
                    (M       => Ignored_M,
                     Valid   => Verify_OK,
                     Msg_Len => Ignored_Verify_Len,
                     SM      => SM,
                     PK      => PK_B);

                  return Verify_OK;
               end;

            --  ML-DSA (FIPS 204 / RFC 9881, pure mode with empty context)

            when X509.Algo_ML_DSA_44 | X509.Algo_ML_DSA_65 | X509.Algo_ML_DSA_87 =>
               declare
                  Sig_Bytes : Byte_Seq (0 .. N32 (Sig_Len) - 1) := (others => 0);
               begin
                  for I in N32 range 0 .. N32 (Sig_Len) - 1 loop
                     Sig_Bytes (I) := Byte (Sig_Data (X509.N32 (I)));
                  end loop;
                  return
                    Verify_MLDSA_Raw
                      (Data     => TBS_Bytes,
                       Sig_Algo => Sig_Algo,
                       Sig      => Sig_Bytes,
                       PK_Algo  => X509.PK_Algorithm (Issuer),
                       PK_Data  => PK_Data);
               end;

            --  SHA-1 with RSA (legacy, needed for PKITS tests)

            when X509.Algo_RSA_PKCS1_SHA1                                  =>
               --  We don't support SHA-1 verification (insecure)
               return False;

            when others                                                    =>
               return False;
         end case;
      end;
   end Dispatch_Signature;

   function Verify_Raw_Signature
     (Data     : Byte_Seq;
      Sig_Algo : X509.Algorithm_ID;
      Sig      : X509.Byte_Seq;
      Signer   : X509.Certificate) return Boolean
   is
   begin
      if X509.PK_Length (Signer) = 0
        or else X509.PK_Length (Signer) > X509.Max_PK_Bytes
      then
         return False;
      end if;
      return Dispatch_Signature (Data, Sig_Algo, Sig, Signer);
   end Verify_Raw_Signature;

   function Verify_Raw_Signature_X509
     (Data     : X509.Byte_Seq;
      Sig_Algo : X509.Algorithm_ID;
      Sig      : X509.Byte_Seq;
      Signer   : X509.Certificate) return Boolean
   is
      PK_Len    : constant X509.N32 := X509.PK_Length (Signer);
      Sig_Len   : constant X509.N32 := X509.N32 (Sig'Length);
      Chunk_Max : constant X509.N32 := 4096;

      procedure Hash_SHA256_X509 (H : out SPARKTLSCrypto.Hashing.SHA256.Digest) is
         Ctx : SPARKTLSCrypto.Hashing.SHA256.Context;
         Pos : X509.N32 := Data'First;
      begin
         SPARKTLSCrypto.Hashing.SHA256.Init (Ctx);
         while Pos <= Data'Last loop
            pragma Loop_Invariant (Pos >= Data'First and Pos <= Data'Last);
            pragma Loop_Variant (Increases => Pos);
            declare
               Rem_Len : constant X509.N32 := Data'Last - Pos + 1;
               Take    : constant X509.N32 := (if Rem_Len > Chunk_Max then Chunk_Max else Rem_Len);
               Buf     : Byte_Seq (0 .. N32 (Take) - 1) := (others => 0);
            begin
               for I in X509.N32 range 0 .. Take - 1 loop
                  Buf (N32 (I)) := Byte (Data (Pos + I));
               end loop;
               SPARKTLSCrypto.Hashing.SHA256.Update (Ctx, Buf);
               exit when Take = Rem_Len;
               Pos := Pos + Take;
            end;
         end loop;
         SPARKTLSCrypto.Hashing.SHA256.Final (Ctx, H);
      end Hash_SHA256_X509;

      procedure Hash_SHA384_X509 (H : out Bytes_48) is
         Ctx : SPARKTLSCrypto.Hashing.SHA384.Context;
         Pos : X509.N32 := Data'First;
      begin
         SPARKTLSCrypto.Hashing.SHA384.Init (Ctx);
         while Pos <= Data'Last loop
            pragma Loop_Invariant (Pos >= Data'First and Pos <= Data'Last);
            pragma Loop_Variant (Increases => Pos);
            declare
               Rem_Len : constant X509.N32 := Data'Last - Pos + 1;
               Take    : constant X509.N32 := (if Rem_Len > Chunk_Max then Chunk_Max else Rem_Len);
               Buf     : Byte_Seq (0 .. N32 (Take) - 1) := (others => 0);
            begin
               for I in X509.N32 range 0 .. Take - 1 loop
                  Buf (N32 (I)) := Byte (Data (Pos + I));
               end loop;
               SPARKTLSCrypto.Hashing.SHA384.Update (Ctx, Buf);
               exit when Take = Rem_Len;
               Pos := Pos + Take;
            end;
         end loop;
         SPARKTLSCrypto.Hashing.SHA384.Final (Ctx, H);
      end Hash_SHA384_X509;

      procedure Hash_SHA512_X509 (H : out Bytes_64) is
         Ctx : SPARKTLSCrypto.Hashing.SHA512.Context;
         Pos : X509.N32 := Data'First;
      begin
         SPARKTLSCrypto.Hashing.SHA512.Init (Ctx);
         while Pos <= Data'Last loop
            pragma Loop_Invariant (Pos >= Data'First and Pos <= Data'Last);
            pragma Loop_Variant (Increases => Pos);
            declare
               Rem_Len : constant X509.N32 := Data'Last - Pos + 1;
               Take    : constant X509.N32 := (if Rem_Len > Chunk_Max then Chunk_Max else Rem_Len);
               Buf     : Byte_Seq (0 .. N32 (Take) - 1) := (others => 0);
            begin
               for I in X509.N32 range 0 .. Take - 1 loop
                  Buf (N32 (I)) := Byte (Data (Pos + I));
               end loop;
               SPARKTLSCrypto.Hashing.SHA512.Update (Ctx, Buf);
               exit when Take = Rem_Len;
               Pos := Pos + Take;
            end;
         end loop;
         SPARKTLSCrypto.Hashing.SHA512.Final (Ctx, H);
      end Hash_SHA512_X509;
   begin
      if PK_Len = 0 or else PK_Len > X509.Max_PK_Bytes then
         return False;
      end if;

      declare
         PK_Data : constant X509.Byte_Seq := X509.PK_Data (Signer);
      begin
      case Sig_Algo is
         when X509.Algo_RSA_PKCS1_SHA256 | X509.Algo_RSA_PSS =>
            if X509.PK_Algorithm (Signer) /= X509.Algo_RSA
              or else PK_Len < 64
              or else N32 (PK_Len) > RSA.Max_RSA_Bytes
              or else PK_Len /= Sig_Len
            then
               return False;
            end if;
            declare
               H         : SPARKTLSCrypto.Hashing.SHA256.Digest;
               Mod_Bytes : Byte_Seq (0 .. N32 (PK_Len) - 1) := (others => 0);
               Sig_Bytes : Byte_Seq (0 .. N32 (Sig_Len) - 1) := (others => 0);
            begin
               Hash_SHA256_X509 (H);
               for I in N32 range 0 .. N32 (PK_Len) - 1 loop
                  Mod_Bytes (I) := Byte (PK_Data (X509.N32 (I)));
               end loop;
               for I in N32 range 0 .. N32 (Sig_Len) - 1 loop
                  Sig_Bytes (I) := Byte (Sig (X509.N32 (I)));
               end loop;
               if Sig_Algo = X509.Algo_RSA_PSS then
                  return RSA.Verify_PSS_SHA256
                    (Hash      => Bytes_32 (Byte_Seq (H)),
                     Modulus   => Mod_Bytes,
                     Mod_Len   => N32 (PK_Len),
                     Exponent  => Unsigned_32 (X509.RSA_Exponent (Signer)),
                     Signature => Sig_Bytes,
                     Sig_Len   => N32 (Sig_Len));
               else
                  return RSA.Verify_PKCS1_v1_5_SHA256
                    (Hash      => Bytes_32 (Byte_Seq (H)),
                     Modulus   => Mod_Bytes,
                     Mod_Len   => N32 (PK_Len),
                     Exponent  => Unsigned_32 (X509.RSA_Exponent (Signer)),
                     Signature => Sig_Bytes,
                     Sig_Len   => N32 (Sig_Len));
               end if;
            end;

         when X509.Algo_RSA_PKCS1_SHA384 | X509.Algo_RSA_PSS_SHA384 =>
            if X509.PK_Algorithm (Signer) /= X509.Algo_RSA
              or else PK_Len < 64
              or else N32 (PK_Len) > RSA.Max_RSA_Bytes
              or else PK_Len /= Sig_Len
            then
               return False;
            end if;
            declare
               H         : Bytes_48;
               Mod_Bytes : Byte_Seq (0 .. N32 (PK_Len) - 1) := (others => 0);
               Sig_Bytes : Byte_Seq (0 .. N32 (Sig_Len) - 1) := (others => 0);
            begin
               Hash_SHA384_X509 (H);
               for I in N32 range 0 .. N32 (PK_Len) - 1 loop
                  Mod_Bytes (I) := Byte (PK_Data (X509.N32 (I)));
               end loop;
               for I in N32 range 0 .. N32 (Sig_Len) - 1 loop
                  Sig_Bytes (I) := Byte (Sig (X509.N32 (I)));
               end loop;
               if Sig_Algo = X509.Algo_RSA_PSS_SHA384 then
                  return RSA.Verify_PSS_SHA384
                    (Hash      => H,
                     Modulus   => Mod_Bytes,
                     Mod_Len   => N32 (PK_Len),
                     Exponent  => Unsigned_32 (X509.RSA_Exponent (Signer)),
                     Signature => Sig_Bytes,
                     Sig_Len   => N32 (Sig_Len));
               else
                  return RSA.Verify_PKCS1_v1_5_SHA384
                    (Hash      => H,
                     Modulus   => Mod_Bytes,
                     Mod_Len   => N32 (PK_Len),
                     Exponent  => Unsigned_32 (X509.RSA_Exponent (Signer)),
                     Signature => Sig_Bytes,
                     Sig_Len   => N32 (Sig_Len));
               end if;
            end;

         when X509.Algo_RSA_PKCS1_SHA512 | X509.Algo_RSA_PSS_SHA512 =>
            if X509.PK_Algorithm (Signer) /= X509.Algo_RSA
              or else PK_Len < 64
              or else N32 (PK_Len) > RSA.Max_RSA_Bytes
              or else PK_Len /= Sig_Len
            then
               return False;
            end if;
            declare
               H         : Bytes_64;
               Mod_Bytes : Byte_Seq (0 .. N32 (PK_Len) - 1) := (others => 0);
               Sig_Bytes : Byte_Seq (0 .. N32 (Sig_Len) - 1) := (others => 0);
            begin
               Hash_SHA512_X509 (H);
               for I in N32 range 0 .. N32 (PK_Len) - 1 loop
                  Mod_Bytes (I) := Byte (PK_Data (X509.N32 (I)));
               end loop;
               for I in N32 range 0 .. N32 (Sig_Len) - 1 loop
                  Sig_Bytes (I) := Byte (Sig (X509.N32 (I)));
               end loop;
               if Sig_Algo = X509.Algo_RSA_PSS_SHA512 then
                  return RSA.Verify_PSS_SHA512
                    (Hash      => H,
                     Modulus   => Mod_Bytes,
                     Mod_Len   => N32 (PK_Len),
                     Exponent  => Unsigned_32 (X509.RSA_Exponent (Signer)),
                     Signature => Sig_Bytes,
                     Sig_Len   => N32 (Sig_Len));
               else
                  return RSA.Verify_PKCS1_v1_5_SHA512
                    (Hash      => H,
                     Modulus   => Mod_Bytes,
                     Mod_Len   => N32 (PK_Len),
                     Exponent  => Unsigned_32 (X509.RSA_Exponent (Signer)),
                     Signature => Sig_Bytes,
                     Sig_Len   => N32 (Sig_Len));
               end if;
            end;

         when X509.Algo_ECDSA_P384_SHA384 | X509.Algo_ECDSA_P256_SHA256 =>
            if X509.PK_Algorithm (Signer) = X509.Algo_EC_P384
              and then PK_Len = 97
              and then PK_Data (0) = 16#04#
            then
               declare
                  H      : Bytes_48 := (others => 0);
                  H32    : SPARKTLSCrypto.Hashing.SHA256.Digest;
                  Qx     : Byte_Seq (0 .. 47) := (others => 0);
                  Qy     : Byte_Seq (0 .. 47) := (others => 0);
                  R_Val  : Byte_Seq (0 .. 47);
                  S_Val  : Byte_Seq (0 .. 47);
                  Sig_OK : Boolean;
               begin
                  if Sig_Algo = X509.Algo_ECDSA_P384_SHA384 then
                     Hash_SHA384_X509 (H);
                  else
                     Hash_SHA256_X509 (H32);
                     for I in N32 range 0 .. 31 loop
                        H (16 + I) := H32 (I);
                     end loop;
                  end if;
                  for I in 0 .. 47 loop
                     Qx (N32 (I)) := Byte (PK_Data (X509.N32 (1 + I)));
                     Qy (N32 (I)) := Byte (PK_Data (X509.N32 (49 + I)));
                  end loop;
                  Parse_DER_ECDSA_Sig (Sig, R_Val, S_Val, Sig_OK);
                  if not Sig_OK then
                     return False;
                  end if;
                  return P384.ECDSA.Verify (Hash => H, Qx => Qx, Qy => Qy, R => R_Val, S => S_Val);
               end;
            elsif X509.PK_Algorithm (Signer) = X509.Algo_EC_P256
              and then PK_Len = 65
              and then PK_Data (0) = 16#04#
            then
               declare
                  H      : Bytes_32 := (others => 0);
                  H384   : Bytes_48;
                  Qx     : Byte_Seq (0 .. 31) := (others => 0);
                  Qy     : Byte_Seq (0 .. 31) := (others => 0);
                  R_Val  : Byte_Seq (0 .. 31);
                  S_Val  : Byte_Seq (0 .. 31);
                  Sig_OK : Boolean;
               begin
                  if Sig_Algo = X509.Algo_ECDSA_P384_SHA384 then
                     Hash_SHA384_X509 (H384);
                     for I in N32 range 0 .. 31 loop
                        H (I) := H384 (I);
                     end loop;
                  else
                     Hash_SHA256_X509 (H);
                  end if;
                  for I in 0 .. 31 loop
                     Qx (N32 (I)) := Byte (PK_Data (X509.N32 (1 + I)));
                     Qy (N32 (I)) := Byte (PK_Data (X509.N32 (33 + I)));
                  end loop;
                  Parse_DER_ECDSA_Sig (Sig, R_Val, S_Val, Sig_OK);
                  if not Sig_OK then
                     return False;
                  end if;
                  return P256.ECDSA.Verify (Hash => H, Qx => Qx, Qy => Qy, R => R_Val, S => S_Val);
               end;
            else
               return False;
            end if;

         when X509.Algo_Ed25519 =>
            if Data'Length > Max_Stack_Ed25519_Bytes then
               return False;
            end if;
            declare
               NaCl_Data : Byte_Seq (0 .. N32 (Data'Length) - 1) := (others => 0);
            begin
               for I in N32 range 0 .. N32 (Data'Length) - 1 loop
                  NaCl_Data (I) := Byte (Data (Data'First + X509.N32 (I)));
               end loop;
               return Dispatch_Signature (NaCl_Data, Sig_Algo, Sig, Signer);
            end;

         when X509.Algo_ML_DSA_44 | X509.Algo_ML_DSA_65 | X509.Algo_ML_DSA_87 =>
            if Data'Length > Max_Stack_MLDSA_Bytes then
               return False;
            end if;
            declare
               NaCl_Data : Byte_Seq (0 .. N32 (Data'Length) - 1) := (others => 0);
            begin
               for I in N32 range 0 .. N32 (Data'Length) - 1 loop
                  NaCl_Data (I) := Byte (Data (Data'First + X509.N32 (I)));
               end loop;
               return Dispatch_Signature (NaCl_Data, Sig_Algo, Sig, Signer);
            end;

         when others =>
            return False;
      end case;
      end;
   end Verify_Raw_Signature_X509;

   function Verify_Cert_Signature
     (Cert_DER : Byte_Seq; Cert : X509.Certificate; Issuer : X509.Certificate) return Boolean
   is
      Sig_Algo : constant X509.Algorithm_ID := X509.Sig_Algorithm (Cert);
      TBS_Span : constant X509.Span := X509.TBS (Cert);
   begin
      if not TBS_Span.Present or else X509.Sig_Length (Cert) = 0 then
         return False;
      end if;

      if X509.PK_Length (Issuer) = 0 then
         return False;
      end if;

      --  Guard TBS span fits in SPARKNaCl N32 range and in Cert_DER
      if TBS_Span.First > TBS_Span.Last
        or else TBS_Span.Last > X509.N32 (N32'Last)
        or else TBS_Span.First > X509.N32 (N32'Last)
      then
         return False;
      end if;
      if N32 (TBS_Span.Last) > Cert_DER'Last then
         return False;
      end if;

      if Sig_Algo in X509.Algo_Unknown | X509.Algo_RSA_PKCS1_SHA1 then
         return False;
      end if;

      --  Guard PK/Sig lengths fit preconditions and N32 range
      if X509.Sig_Length (Cert) > X509.Max_Sig_Bytes
        or else X509.PK_Length (Issuer) > X509.Max_PK_Bytes
      then
         return False;
      end if;
      if X509.Sig_Length (Cert) > X509.N32 (N32'Last)
        or else X509.PK_Length (Issuer) > X509.N32 (N32'Last)
      then
         return False;
      end if;

      return Dispatch_Signature
        (Cert_DER (N32 (TBS_Span.First) .. N32 (TBS_Span.Last)),
         Sig_Algo, X509.Sig_Data (Cert), Issuer);
   end Verify_Cert_Signature;

   ----------------------------------------------------------------------------
   --  Validate a trust anchor (root CA)
   ----------------------------------------------------------------------------

   --  RSA modulus size in bits from the parsed key (leading zero octet
   --  already stripped by the parser, so the top octet is non-zero).
   function RSA_Modulus_Bits (Cert : X509.Certificate) return Natural
   with Pre => X509.PK_Length (Cert) > 0 and X509.PK_Length (Cert) <= X509.Max_PK_Bytes
   is
      Lead : Natural := 0;
      T    : X509.Byte := X509.PK_Data (Cert) (0);
   begin
      --  Count the leading zero bits of the top octet (8 when it is 0).
      while T < 16#80# and then Lead < 8 loop
         pragma Loop_Invariant (Lead < 8);
         pragma Loop_Variant (Increases => Lead);
         T := T * 2;
         Lead := Lead + 1;
      end loop;
      return Natural (X509.PK_Length (Cert)) * 8 - Lead;
   end RSA_Modulus_Bits;

   --  Config.Min_RSA_Bits floor, every mode; the CA/Browser Forum's
   --  "multiple of 8 bits" rule additionally in WebPKI mode (the old
   --  test was on the octet count, i.e. multiples of 64 bits).
   function RSA_Key_Acceptable
     (Cert : X509.Certificate; Mode : Validation_Mode; Min_RSA_Bits : Natural) return Boolean
   is
   begin
      if X509.PK_Algorithm (Cert) /= X509.Algo_RSA then
         return True;
      end if;
      if X509.PK_Length (Cert) = 0 or else X509.PK_Length (Cert) > X509.Max_PK_Bytes then
         return False;
      end if;
      declare
         Bits : constant Natural := RSA_Modulus_Bits (Cert);
      begin
         return Bits >= Min_RSA_Bits and then (Mode /= Mode_WebPKI or else Bits mod 8 = 0);
      end;
   end RSA_Key_Acceptable;

   function Validate_Root
     (Root         : X509.Certificate;
      Root_DER     : X509.Byte_Seq;
      Now          : X509.Date_Time;
      Mode         : Validation_Mode := Mode_WebPKI;
      Min_RSA_Bits : Natural := 2048;
      PQ_Policy    : Post_Quantum_Policy := PQ_Preferred) return Validation_Result is
   begin
      --  RFC 5280 6.1: Structural validation of trust anchor.
      --  Exception: tolerate ONLY Bad_Serial because legacy roots
      --  (Starfield G2, serial=0) violate RFC 5280 4.1.2.2 but
      --  ship in every major trust store; every other structural check
      --  (including all 13 previously-omitted flags) is enforced.
      if not X509.Is_Structurally_Valid_Ignore_Serial (Root, Now) then
         if not X509.Is_Valid (Root) then
            return Err_Parse_Failed;
         elsif not X509.Is_Date_Valid (Root, Now) then
            return Err_Expired;
         elsif X509.Has_Unknown_Critical_Extension (Root) then
            return Err_Unknown_Critical;
         else
            return Err_Parse_Failed;
         end if;
      end if;

      --  RFC 5280 4.2.1.9: Trust anchors must be CAs
      if not X509.Is_CA (Root) then
         return Err_Not_CA;
      end if;

      --  RFC 5280 4.2.1.9: CA certs MUST mark BC as critical
      if not X509.Is_Basic_Constraints_Critical (Root) then
         return Err_Not_CA;
      end if;

      --  RFC 5280 4.2.1.2: CA certs MUST have SKI
      if X509.CA_Missing_Subject_Key_ID (Root) then
         return Err_Structural;
      end if;

      --  RFC 5280 4.2.1.1: non-self-issued certs MUST have AKI
      if not X509.Is_Self_Issued (Root, Root_DER) and then not X509.Authority_Key_ID (Root).Present
      then
         return Err_Missing_AKI;
      end if;

      if Mode = Mode_WebPKI then
         --  CABF: roots must not have EKU extension
         if X509.Has_EKU (Root) then
            return Err_Forbidden_EKU;
         end if;

         --  CABF 7.1.2.1.3: root AKI constraints
         --  Must not have authorityCertIssuer/Serial
         if X509.AKID_Serial (Root).Present then
            return Err_Missing_AKI;
         end if;
         if X509.Has_AKID_Issuer (Root) then
            return Err_Missing_AKI;
         end if;
         --  If AKI present, must have keyIdentifier
         if X509.Has_AKID_Missing_Key_ID (Root) then
            return Err_Missing_AKI;
         end if;
         --  CABF 7.1.2.1.3: AKI keyIdentifier must match SKI
         if not X509.AKI_Matches_SKI (Root, Root_DER) then
            return Err_Missing_AKI;
         end if;

      end if;

      --  RSA key size: Config.Min_RSA_Bits in every mode (CABF 6.1.5's
      --  2048 by default), plus the WebPKI multiple-of-8 rule.
      if not RSA_Key_Acceptable (Root, Mode, Min_RSA_Bits) then
         return Err_Weak_Key;
      end if;

      --  PQ_Pure_Only: trust anchor itself must be post-quantum ML-DSA.
      if PQ_Policy = PQ_Pure_Only
        and then (not Is_PQ_X509_Algo (X509.PK_Algorithm (Root))
                  or else not Is_PQ_X509_Algo (X509.Sig_Algorithm (Root)))
      then
         return Err_Weak_Key;
      end if;

      return Valid;
   end Validate_Root;

   ----------------------------------------------------------------------------
   --  Verify Certificate Signature (X509.Byte_Seq overload)
   --  Copies DER to SPARKNaCl.Byte_Seq and delegates.
   ----------------------------------------------------------------------------

   function Verify_Cert_Signature
     (Cert_DER : X509.Byte_Seq; Cert : X509.Certificate; Issuer : X509.Certificate) return Boolean
   is
   begin
      --  Guard: X509 uses Unsigned_32 indices, SPARKNaCl uses Integer_32.
      --  Reject DER that exceeds SPARKNaCl's index range.
      if Cert_DER'Last >= X509.N32 (N32'Last) then
         return False;
      end if;
      declare
         NaCl_DER : Byte_Seq (0 .. N32 (Cert_DER'Last)) := (others => 0);
      begin
         for I in Cert_DER'Range loop
            NaCl_DER (N32 (I)) := Byte (Cert_DER (I));
         end loop;
         return Verify_Cert_Signature (NaCl_DER, Cert, Issuer);
      end;
   end Verify_Cert_Signature;

   ----------------------------------------------------------------------------
   --  Validate one link in the chain
   ----------------------------------------------------------------------------

   function Validate_Link
     (Cert_DER         : X509.Byte_Seq;
      Cert             : X509.Certificate;
      Issuer_DER       : X509.Byte_Seq;
      Issuer           : X509.Certificate;
      Now              : X509.Date_Time;
      Must_Be_CA       : Boolean;
      CAs_Below_Issuer : Natural;
      Mode             : Validation_Mode := Mode_WebPKI;
      Purpose          : Validation_Purpose := Purpose_Any;
      Min_RSA_Bits     : Natural := 2048;
      PQ_Policy        : Post_Quantum_Policy := PQ_Preferred) return Validation_Result is
   begin
      --  1. Full structural validation (parse, dates, extensions, encoding).
      if not X509.Is_Structurally_Valid (Cert, Now) then
         if not X509.Is_Valid (Cert) then
            return Err_Parse_Failed;
         elsif not X509.Is_Date_Valid (Cert, Now) then
            return Err_Expired;
         elsif X509.Has_Unknown_Critical_Extension (Cert) then
            return Err_Unknown_Critical;
         else
            return Err_Structural;
         end if;
      end if;

      --  2. CA constraint (subject when intermediate, and ALWAYS issuer)
      if Must_Be_CA and then not X509.Is_CA (Cert) then
         return Err_Not_CA;
      end if;
      if not X509.Is_CA (Issuer) then
         return Err_Not_CA;
      end if;

      --  3. RFC 5280 4.2.1.1: non-root certs MUST have AKI
      if not X509.Authority_Key_ID (Cert).Present then
         return Err_Missing_AKI;
      end if;

      --  4. Issuer DN must match
      if not X509.Issuer_Matches (Cert, Cert_DER, Issuer, Issuer_DER) then
         return Err_Issuer_Mismatch;
      end if;

      --  5. Issuer Key Usage must allow cert signing
      if not X509.Issuer_May_Sign (Issuer) then
         return Err_Signature_Invalid;
      end if;

      --  6. Issuer EKU must allow signing for this purpose (if present)
      if not X509.Issuer_EKU_Allows_Signing (Issuer, EKU_Purpose_Of (Purpose)) then
         return Err_Forbidden_EKU;
      end if;

      --  7. Name constraints
      --  RFC 5280 4.2.1.10: NC MUST be critical.
      --  CABF BRs explicitly allow non-critical NC for legacy compat.
      if Mode = Mode_RFC5280 and then X509.Has_NC_Noncritical (Issuer) then
         return Err_Name_Constraint;
      end if;
      --  RFC 5280 4.2.1.10: NC do not apply to self-issued intermediates
      --  (but always apply to the leaf, i.e. when Must_Be_CA = False;
      --  Force_Check_CN ensures CA-as-leaf CN fallback is bound by permitted NC)
      if not (Must_Be_CA and then X509.Is_Self_Issued (Cert, Cert_DER)) then
         if not X509.Satisfies_Name_Constraints
                  (Cert, Cert_DER, Issuer, Issuer_DER,
                   Force_Check_CN => not Must_Be_CA)
         then
            return Err_Name_Constraint;
         end if;
      end if;

      --  8. Path length constraint on the issuer
      if X509.Has_Path_Len_Constraint (Issuer)
        and then CAs_Below_Issuer > X509.Path_Len_Constraint (Issuer)
      then
         return Err_Path_Length_Exceeded;
      end if;

      --  9. Cryptographic signature verification
      if not Verify_Cert_Signature (Cert_DER, Cert, Issuer) then
         return Err_Signature_Invalid;
      end if;

      --  10. RSA key size: Config.Min_RSA_Bits in every mode, plus the
      --  WebPKI multiple-of-8 rule (CABF 6.1.5), for both Cert and Issuer.
      if not RSA_Key_Acceptable (Cert, Mode, Min_RSA_Bits)
        or else not RSA_Key_Acceptable (Issuer, Mode, Min_RSA_Bits)
      then
         return Err_Weak_Key;
      end if;

      --  11. PQ policy: under PQ_Pure_Only, every cert and signature in the
      --  chain must use ML-DSA; under PQ_Required, leaf and every intermediate
      --  below the trust anchor must carry an ML-DSA key (permitting a legacy
      --  trust anchor during migration).
      if PQ_Policy = PQ_Pure_Only
        and then (not Is_PQ_X509_Algo (X509.PK_Algorithm (Cert))
                  or else not Is_PQ_X509_Algo (X509.Sig_Algorithm (Cert))
                  or else not Is_PQ_X509_Algo (X509.PK_Algorithm (Issuer)))
      then
         return Err_Weak_Key;
      elsif PQ_Policy = PQ_Required
        and then not Is_PQ_X509_Algo (X509.PK_Algorithm (Cert))
      then
         return Err_Weak_Key;
      end if;

      return Valid;
   end Validate_Link;

   ----------------------------------------------------------------------------
   --  Validate leaf-specific policy
   ----------------------------------------------------------------------------

   function Validate_Leaf_Policy
     (Leaf     : X509.Certificate;
      Leaf_DER : X509.Byte_Seq;
      Hostname : String;
      Purpose  : Validation_Purpose := Purpose_Server;
      Mode     : Validation_Mode := Mode_WebPKI;
      Min_RSA_Bits : Natural := 2048) return Validation_Result is
   begin
      --  1. EKU check: if present, must match purpose (RFC 5280 4.2.1.12).
      --  In Mode_RFC5280, anyExtendedKeyUsage satisfies serverAuth/clientAuth;
      --  Mode_WebPKI rejects anyExtendedKeyUsage below per CABF 7.1.2.7.10.
      if X509.Has_EKU (Leaf) then
         case Purpose is
            when Purpose_Server =>
               if not X509.Has_EKU_Server_Auth (Leaf)
                 and then not (Mode = Mode_RFC5280 and then X509.Has_EKU_Any_Purpose (Leaf))
               then
                  return Err_Wrong_EKU;
               end if;

            when Purpose_Client =>
               if not X509.Has_EKU_Client_Auth (Leaf)
                 and then not (Mode = Mode_RFC5280 and then X509.Has_EKU_Any_Purpose (Leaf))
               then
                  return Err_Wrong_EKU;
               end if;

            when Purpose_Any    =>
               if Mode = Mode_WebPKI
                 and then not X509.Has_EKU_Server_Auth (Leaf)
                 and then not X509.Has_EKU_Client_Auth (Leaf)
               then
                  return Err_Wrong_EKU;
               end if;
         end case;
      end if;

      --  2. WebPKI mode (CABF Baseline Requirements)
      if Mode = Mode_WebPKI then
         --  CABF BRs: leaf must have EKU with serverAuth.
         --  RFC 5280: EKU is optional. Mode_WebPKI enforces CABF.
         if Purpose = Purpose_Server and then not X509.Has_EKU (Leaf) then
            return Err_Wrong_EKU;
         end if;

         --  CABF 7.1.2.7.10: anyExtendedKeyUsage forbidden on leaf
         if X509.Has_EKU_Any_Purpose (Leaf) then
            return Err_Wrong_EKU;
         end if;

         --  CABF TLS BR 7.1.2.7.10: no codeSigning, emailProtection,
         --  timeStamping, OCSPSigning or precertificate signing beside
         --  serverAuth. The section is the Subscriber (TLS server)
         --  Certificate profile; the TLS BRs do not govern client
         --  certificates, so Purpose_Client and Purpose_Any leaves keep
         --  RFC 5280's rule, which allows any extra purpose.
         if Purpose = Purpose_Server and then Has_BR_Forbidden_Leaf_EKU (Leaf)
         then
            return Err_Wrong_EKU;
         end if;

         --  EKU must not be critical on leaf
         if X509.Is_EKU_Critical (Leaf) then
            return Err_Wrong_EKU;
         end if;

         --  CABF TLS BR 7.1.2.7.12: server leaf must have SAN (DNS or IP).
         --  mTLS client certificates (Purpose_Client) are not governed by
         --  the TLS Server BRs and may use Subject DN or rfc822Name SAN.
         if Purpose = Purpose_Server
           and then X509.SAN_Count (Leaf) = 0
           and then X509.IP_SAN_Count (Leaf) = 0
         then
            return Err_Missing_SAN;
         end if;

         --  Note: CABF BR 7.1.4.3 requires CN to match a SAN entry,
         --  but this is a CA issuance requirement. Validators do not
         --  enforce this  it would reject many valid certificates
         --  already in the wild.

         --  CABF BRs: leaf must not be a CA.
         --  RFC 5280: allows CA in leaf position.
         if X509.Is_CA (Leaf) then
            return Err_Not_CA;
         end if;

      end if;

      --  RSA key size: Config.Min_RSA_Bits in every mode, plus the WebPKI
      --  multiple-of-8 rule (CABF 6.1.5).
      if not RSA_Key_Acceptable (Leaf, Mode, Min_RSA_Bits) then
         return Err_Weak_Key;
      end if;
      --  RFC 9881 Section 5: ML-DSA certs must not set keyAgreement,
      --  keyEncipherment, dataEncipherment, or undefined KU bits.
      if X509.Has_Bad_MLDSA_Key_Usage (Leaf) then
         return Err_Wrong_EKU;
      end if;

      --  RFC 8446 4.4.2.2 + RFC 5246 7.4.2 + RFC 5280 4.2.1.3:
      --  when the leaf's keyUsage extension is present, it MUST allow
      --  digitalSignature for the negotiated certificate role. Server
      --  certs sign ServerKeyExchange/CertificateVerify; client certs
      --  sign CertificateVerify.
      if Purpose in Purpose_Server | Purpose_Client
        and then X509.Has_Key_Usage (Leaf)
        and then not X509.KU_Digital_Signature (Leaf)
      then
         return Err_Wrong_EKU;
      end if;

      --  3. Hostname matching
      if Hostname'Length > 0 then
         if not X509.Matches_Hostname (Leaf, Leaf_DER, Hostname) then
            return Err_Hostname_Mismatch;
         end if;
      end if;

      return Valid;
   end Validate_Leaf_Policy;

   ----------------------------------------------------------------------------
   --  Trust Store helpers
   ----------------------------------------------------------------------------

   --  Internal: parse DER and add to a pool at a given index.
   procedure Add_To_Pool
     (Pool : in out Cert_Pool; Index : Natural; DER : X509.Byte_Seq; OK : out Boolean)
   with Pre => DER'First = 0 and DER'Last < X509.N32'Last;

   procedure Add_To_Pool
     (Pool : in out Cert_Pool; Index : Natural; DER : X509.Byte_Seq; OK : out Boolean)
   is
      C    : X509.Certificate;
      P_OK : Boolean;
   begin
      OK := False;
      if DER'Length = 0
        or else X509.N32 (DER'Length) > X509.N32 (Max_Cert_DER)
        or else Index > Pool'Last
      then
         return;
      end if;

      X509.Parse (DER, C, P_OK);
      if not P_OK or else not X509.Is_Valid (C) then
         return;
      end if;

      Pool (Index).Present := False;
      Pool (Index).Cert := C;
      Pool (Index).DER (0 .. X509.N32 (DER'Length) - 1) := DER;
      Pool (Index).DER_Len := X509.N32 (DER'Length);
      pragma Assert (Pool (Index).DER_Len - 1 = DER'Last);
      Pool (Index).Present := True;
      OK := True;
   end Add_To_Pool;

   procedure Add_Root (Store : in out Trust_Store; DER : X509.Byte_Seq; OK : out Boolean) is
      C    : X509.Certificate;
      P_OK : Boolean;
      Idx  : Natural;
   begin
      OK := False;
      if Store.Root_Count >= Max_Root_Pool_Size then
         return;
      end if;
      if DER'Length = 0 or else X509.N32 (DER'Length) > X509.N32 (Max_Cert_DER) then
         return;
      end if;

      X509.Parse (DER, C, P_OK);
      if not P_OK or else not X509.Is_Valid (C) then
         return;
      end if;

      Idx := Store.Root_Count;
      --  Clear Present first so partial-update predicate checks are vacuous.
      Store.Roots (Idx).Present := False;
      Store.Roots (Idx).Cert := C;
      Store.Roots (Idx).DER (0 .. X509.N32 (DER'Length) - 1) := DER;
      Store.Roots (Idx).DER_Len := X509.N32 (DER'Length);
      pragma Assert (Store.Roots (Idx).DER_Len - 1 = DER'Last);
      Store.Roots (Idx).Present := True;
      Store.Root_Count := Store.Root_Count + 1;
      OK := True;
   end Add_Root;

   procedure Load_Roots
     (Store : out Trust_Store; DER : X509.Byte_Seq; Loaded : out Natural; OK : out Boolean)
   is
      use type X509.N32;
      Pos : X509.N32 := DER'First;
   begin
      --  Fully initialize Store so 'Initialized holds on every path.
      Store.Roots := (others => <>);
      Store.Root_Count := 0;
      Loaded := 0;
      OK := True;

      while Pos <= DER'Last and Store.Root_Count < Max_Root_Pool_Size loop
         pragma Loop_Invariant (Loaded = Store.Root_Count);
         pragma Loop_Invariant (Store.Root_Count <= Max_Root_Pool_Size);
         --  Each cert starts with SEQUENCE tag (0x30)
         if DER (Pos) /= 16#30# then
            OK := Loaded > 0;
            return;
         end if;

         --  Parse DER length to find the end of this certificate
         declare
            Len_Pos  : constant X509.N32 := Pos + 1;
            Cert_Len : X509.N32;
            Hdr_Len  : X509.N32;
         begin
            if Pos >= DER'Last then
               OK := Loaded > 0;
               return;
            end if;
            --  Now Len_Pos <= DER'Last (Pos < DER'Last so Pos + 1 <= DER'Last).

            if DER (Len_Pos) < 16#80# then
               --  Short form length
               Cert_Len := X509.N32 (DER (Len_Pos));
               Hdr_Len := 2;
            elsif DER (Len_Pos) = 16#81# then
               --  Long form, 1 byte
               if DER'Last - Len_Pos < 1 then
                  OK := Loaded > 0;
                  return;
               end if;
               Cert_Len := X509.N32 (DER (Len_Pos + 1));
               Hdr_Len := 3;
            elsif DER (Len_Pos) = 16#82# then
               --  Long form, 2 bytes
               if DER'Last - Len_Pos < 2 then
                  OK := Loaded > 0;
                  return;
               end if;
               Cert_Len := X509.N32 (DER (Len_Pos + 1)) * 256 + X509.N32 (DER (Len_Pos + 2));
               Hdr_Len := 4;
            elsif DER (Len_Pos) = 16#83# then
               --  Long form, 3 bytes
               if DER'Last - Len_Pos < 3 then
                  OK := Loaded > 0;
                  return;
               end if;
               Cert_Len :=
                 X509.N32 (DER (Len_Pos + 1)) * 65536
                 + X509.N32 (DER (Len_Pos + 2)) * 256
                 + X509.N32 (DER (Len_Pos + 3));
               Hdr_Len := 5;
            else
               OK := Loaded > 0;
               return;
            end if;

            declare
               Total : constant X509.N32 := Hdr_Len + Cert_Len;
            begin
               if Total = 0
                 or else Total > X509.N32 (Max_Cert_DER)
                 or else DER'Last - Pos < Total - 1
               then
                  OK := Loaded > 0;
                  return;
               end if;

               declare
                  One_DER : X509.Byte_Seq (0 .. Total - 1);
                  One_OK  : Boolean;
               begin
                  --  Copy to 0-indexed slice (Add_Root requires DER'First = 0)
                  for I in X509.N32 range 0 .. Total - 1 loop
                     One_DER (I) := DER (Pos + I);
                  end loop;
                  Add_Root (Store, One_DER, One_OK);
                  if One_OK then
                     Loaded := Loaded + 1;
                  end if;
               end;

               Pos := Pos + Total;
            end;
         end;
      end loop;
      OK := Loaded > 0;
   end Load_Roots;

   ----------------------------------------------------------------------------
   --  Identity helpers
   ----------------------------------------------------------------------------

   --  Big-endian A < B over equal-length byte strings (private-key range
   --  checks at configuration time; not on any per-connection path).
   function Bytes_Below (A, B : Byte_Seq) return Boolean
   with Pre => A'First = 0 and B'First = 0 and A'Length = B'Length and A'Length > 0
   is
   begin
      for I in A'Range loop
         if A (I) < B (I) then
            return True;
         elsif A (I) > B (I) then
            return False;
         end if;
      end loop;
      return False;
   end Bytes_Below;

   --  Byte-for-byte equality between a SPARKNaCl string and the parsed
   --  certificate's public key bytes.
   function Matches_PK (A : Byte_Seq; C : X509.Certificate) return Boolean
   with Pre => A'First = 0 and X509.PK_Length (C) > 0 and X509.PK_Length (C) <= X509.Max_PK_Bytes
   is
      PK : constant X509.Byte_Seq := X509.PK_Data (C);
   begin
      if PK'Length /= A'Length then
         return False;
      end if;
      for I in A'Range loop
         if Unsigned_8 (A (I)) /= Unsigned_8 (PK (X509.N32 (I))) then
            return False;
         end if;
      end loop;
      return True;
   end Matches_PK;

   --  Group orders, big-endian, for 1 <= d < n.
   P256_Order : constant Bytes_32 :=
     (16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#00#, 16#00#, 16#00#, 16#00#,
      16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
      16#BC#, 16#E6#, 16#FA#, 16#AD#, 16#A7#, 16#17#, 16#9E#, 16#84#,
      16#F3#, 16#B9#, 16#CA#, 16#C2#, 16#FC#, 16#63#, 16#25#, 16#51#);
   P384_Order : constant Bytes_48 :=
     (16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
      16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
      16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
      16#C7#, 16#63#, 16#4D#, 16#81#, 16#F4#, 16#37#, 16#2D#, 16#DF#,
      16#58#, 16#1A#, 16#0D#, 16#B2#, 16#48#, 16#B0#, 16#A7#, 16#7A#,
      16#EC#, 16#EC#, 16#19#, 16#6A#, 16#CC#, 16#C5#, 16#29#, 16#73#);

   procedure Set_Identity
     (Id       : out Identity;
      Cert_DER : X509.Byte_Seq;
      Key      : Byte_Seq;
      OK       : out Boolean)
   is
      C    : X509.Certificate;
      P_OK : Boolean;
      Zero_32 : constant Bytes_32 := (others => 0);
      Zero_48 : constant Bytes_48 := (others => 0);
   begin
      OK := False;
      --  Initialize all Id fields explicitly so SPARK flow analysis
      --  sees a fully-set 'out' parameter on every return path.
      Id.Int_Count := 0;
      Id.Ints := (others => <>);
      Id.Cert_DER := (others => 0);
      Id.Cert_DER_Len := 0;
      Id.Cert := C;  --  defaults
      Id.Cert_Valid := False;
      Id.NaCl_Cert_DER := (others => 0);
      Id.NaCl_Cert_Len := 0;
      Id.Sign_Algo := Sign_None;
      Id.Ed25519_Key := (others => 0);
      Id.ECDSA_P256_Key := (others => 0);
      Id.ECDSA_P384_Key := (others => 0);
      Id.RSA_Modulus := (others => 0);
      Id.RSA_Mod_Len := 0;
      Id.RSA_Priv_Exp := (others => 0);
      Id.RSA_Pub_Exp := 0;
      Id.RSA_CRT := SPARKTLSCrypto.RSA.No_CRT;
      Id.MLDSA_SK := (others => 0);
      Id.MLDSA_SK_Len := 0;
      Id.OCSP_Staple := (others => 0);
      Id.OCSP_Staple_Len := 0;
      Id.Must_Match_Issuer := False;
      Id.Sign_Prefs := (others => Scheme_None);
      Id.Sign_Pref_Count := 0;
      Id.Has_Identity := False;
      Id.Has_Private_Key := False;

      if Cert_DER'Length = 0 then
         return;
      end if;

      X509.Parse (Cert_DER, C, P_OK);
      if not P_OK
        or else not X509.Is_Valid (C)
        or else X509.Has_Bad_DER (C)
        or else X509.Has_Bad_PubKey (C)
        or else X509.Has_Bad_MLDSA_Key_Usage (C)
      then
         return;
      end if;

      --  Infer signing algorithm from certificate's public key
      case X509.PK_Algorithm (C) is
         when X509.Algo_EC_Ed25519 | X509.Algo_Ed25519 =>
            if Key'Length /= 64 then
               return;
            end if;
            Id.Sign_Algo := Sign_Ed25519;
            for I in N32 range 0 .. 63 loop
               Id.Ed25519_Key (I) := Key (Key'First + I);
            end loop;
            --  Recompute the Ed25519 public key from the 32-byte seed so a
            --  caller cannot pair a wrong seed with the certificate's public
            --  half, and verify it matches both Key (32 .. 63) and Cert SPKI.
            declare
               Seed       : Bytes_32 := Id.Ed25519_Key (0 .. 31);
               Supplied   : constant Bytes_32 := Id.Ed25519_Key (32 .. 63);
               Derived_PK : Bytes_32;
               Derived_SK : Bytes_64;
               Key_Match  : Boolean;
            begin
               SPARKTLSCrypto.Ed25519.Keypair (Seed, Derived_PK, Derived_SK);
               Key_Match :=
                 Derived_PK = Supplied
                 and then X509.PK_Length (C) = 32
                 and then Matches_PK (Byte_Seq (Derived_PK), C);
               Sanitize (Seed);
               Sanitize (Derived_SK);
               if not Key_Match then
                  Sanitize_Identity (Id);
                  return;
               end if;
            end;

         when X509.Algo_EC_P256                        =>
            if Key'Length /= 32 then
               return;
            end if;
            Id.Sign_Algo := Sign_ECDSA_P256;
            for I in N32 range 0 .. 31 loop
               Id.ECDSA_P256_Key (I) := Key (Key'First + I);
            end loop;
            --  1 <= d < n, and [d]G MUST be the certificate's public point.
            --  (Sign does not validate d -- that early return was a timing
            --  leak -- so this is the one gate.)
            if Id.ECDSA_P256_Key = Zero_32
              or else not Bytes_Below (Byte_Seq (Id.ECDSA_P256_Key), Byte_Seq (P256_Order))
            then
               Sanitize_Identity (Id);
               return;
            end if;
            declare
               Pt      : SPARKTLSCrypto.P256.Point.P256_Jacobian;
               Enc     : Byte_Seq (0 .. 64);
               Blind   : Byte_Seq (0 .. 39);   --  scalar/coordinate blinding
               Rand_OK : Boolean;
            begin
               Draw (Blind, Rand_OK);
               if not Rand_OK then
                  Sanitize (Blind);
                  Sanitize_Identity (Id);
                  return;   --  no generator, no identity
               end if;
               SPARKTLSCrypto.P256.Point.P256_Mulgen_Blinded (Pt, Id.ECDSA_P256_Key, Blind);
               Sanitize (Blind);
               SPARKTLSCrypto.P256.Point.P256_To_Affine (Pt);
               SPARKTLSCrypto.P256.Point.P256_Encode (Enc, Pt);
               if X509.PK_Length (C) /= 65 or else not Matches_PK (Enc, C) then
                  Sanitize_Identity (Id);
                  return;
               end if;
            end;

         when X509.Algo_EC_P384                        =>
            if Key'Length /= 48 then
               return;
            end if;
            Id.Sign_Algo := Sign_ECDSA_P384;
            for I in N32 range 0 .. 47 loop
               Id.ECDSA_P384_Key (I) := Key (Key'First + I);
            end loop;
            if Id.ECDSA_P384_Key = Zero_48
              or else not Bytes_Below (Byte_Seq (Id.ECDSA_P384_Key), Byte_Seq (P384_Order))
            then
               Sanitize_Identity (Id);
               return;
            end if;
            declare
               Enc     : Byte_Seq (0 .. 96);
               Blind   : Byte_Seq (0 .. 55);   --  scalar/coordinate blinding
               Rand_OK : Boolean;
            begin
               Draw (Blind, Rand_OK);
               if not Rand_OK then
                  Sanitize (Blind);
                  Sanitize_Identity (Id);
                  return;   --  no generator, no identity
               end if;
               SPARKTLSCrypto.P384.Point.P384_Mulgen_Blinded
                 (Enc, Byte_Seq (Id.ECDSA_P384_Key), Blind);
               Sanitize (Blind);
               if X509.PK_Length (C) /= 97 or else not Matches_PK (Enc, C) then
                  Sanitize_Identity (Id);
                  return;
               end if;
            end;

         when X509.Algo_RSA                            =>
            --  Key is packed: n_len(2) || n || d_len(2) || d || e(4)
            if Key'Length < 8 then
               return;
            end if;
            declare
               KF    : constant N32 := Key'First;
               N_Len : constant N32 := N32 (Key (KF)) * 256 + N32 (Key (KF + 1));
               D_Off : N32;
               D_Len : N32;
               E_Off : N32;
            begin
               if N_Len < 64 or N_Len > Max_RSA_Key_Bytes then
                  return;
               end if;
               if KF + 2 + N_Len + 5 > Key'Last then
                  return;
               end if;

               D_Off := KF + 2 + N_Len;
               D_Len := N32 (Key (D_Off)) * 256 + N32 (Key (D_Off + 1));
               if D_Len < 64 or D_Len > Max_RSA_Key_Bytes then
                  return;
               end if;
               if D_Len > N_Len then
                  return;
               end if;
               if D_Off + 2 + D_Len + 3 > Key'Last then
                  return;
               end if;

               E_Off := D_Off + 2 + D_Len;

               Id.Sign_Algo := Sign_RSA_PSS;
               Id.RSA_Mod_Len := N_Len;

               Id.RSA_Modulus := (others => 0);
               for I in N32 range 0 .. N_Len - 1 loop
                  Id.RSA_Modulus (I) := Key (KF + 2 + I);
               end loop;

               Id.RSA_Priv_Exp := (others => 0);
               for I in N32 range 0 .. D_Len - 1 loop
                  Id.RSA_Priv_Exp (N_Len - D_Len + I) := Key (D_Off + 2 + I);
               end loop;

               Id.RSA_Pub_Exp :=
                 Unsigned_32 (Key (E_Off)) * 2 ** 24 + Unsigned_32 (Key (E_Off + 1)) * 2 ** 16
                 + Unsigned_32 (Key (E_Off + 2)) * 2 ** 8
                 + Unsigned_32 (Key (E_Off + 3));

               --  The modulus and public exponent MUST be the certificate's.
               if X509.PK_Length (C) /= X509.N32 (N_Len)
                 or else X509.PK_Length (C) > X509.Max_PK_Bytes
                 or else not Matches_PK (Id.RSA_Modulus (0 .. N_Len - 1), C)
                 or else Id.RSA_Pub_Exp /= X509.RSA_Exponent (C)
               then
                  Sanitize_Identity (Id);
                  return;
               end if;

               --  Optional CRT trailer: k(2) || p || q || dP || dQ || qInv,
               --  each k bytes. Absent or malformed => plain-d signing.
               if E_Off + 5 <= Key'Last then
                  declare
                     K_Off : constant N32 := E_Off + 4;
                     K     : constant N32 := N32 (Key (K_Off)) * 256 + N32 (Key (K_Off + 1));
                  begin
                     if K in 32 .. SPARKTLSCrypto.RSA.Max_RSA_Prime_Bytes
                       and then 2 * K = N_Len
                       and then K_Off + 1 + 5 * K <= Key'Last
                     then
                        Id.RSA_CRT.Prime_Len := K;
                        for I in N32 range 0 .. K - 1 loop
                           Id.RSA_CRT.P (I)    := Key (K_Off + 2 + I);
                           Id.RSA_CRT.Q (I)    := Key (K_Off + 2 + K + I);
                           Id.RSA_CRT.DP (I)   := Key (K_Off + 2 + 2 * K + I);
                           Id.RSA_CRT.DQ (I)   := Key (K_Off + 2 + 3 * K + I);
                           Id.RSA_CRT.QInv (I) := Key (K_Off + 2 + 4 * K + I);
                        end loop;
                        Id.RSA_CRT.Valid := True;
                     end if;
                  end;
               end if;

               --  Cryptographic pairwise consistency check: verify private
               --  exponent d (and CRT parameters, when present) actually
               --  invert e mod n before accepting the identity.
               declare
                  Test_Hash : constant Bytes_32 := (others => 16#5A#);
                  Zero_16   : constant Bytes_16 := (others => 0);
                  Test_Sig  : Byte_Seq (0 .. Max_RSA_Key_Bytes - 1) := (others => 0);
                  Test_Len  : N32 := 0;
                  Sign_OK   : Boolean := False;
                  Verify_OK : Boolean := False;
               begin
                  SPARKTLSCrypto.RSA.Sign_PKCS1_v1_5
                    (M_Hash    => Byte_Seq (Test_Hash),
                     Hash_Len  => 32,
                     Modulus   => Id.RSA_Modulus,
                     Mod_Len   => N_Len,
                     Priv_Exp  => Id.RSA_Priv_Exp,
                     Signature => Test_Sig,
                     Sig_Len   => Test_Len,
                     OK        => Sign_OK,
                     Blind     => Zero_16,
                     Pub_Exp   => 0,
                     CRT       => SPARKTLSCrypto.RSA.No_CRT);
                  if Sign_OK and then Test_Len = N_Len then
                     Verify_OK :=
                       SPARKTLSCrypto.RSA.Verify_PKCS1_v1_5_SHA256
                         (Hash      => Test_Hash,
                          Modulus   => Id.RSA_Modulus,
                          Mod_Len   => N_Len,
                          Exponent  => Id.RSA_Pub_Exp,
                          Signature => Test_Sig,
                          Sig_Len   => Test_Len);
                  end if;
                  Sanitize (Test_Sig);
                  if not Verify_OK then
                     Sanitize_Identity (Id);
                     return;
                  end if;
               end;

               if Id.RSA_CRT.Valid then
                  declare
                     X            : Byte_Seq (0 .. Max_RSA_Key_Bytes - 1) := (others => 0);
                     Blind        : Bytes_16 := (others => 0);
                     Rand_OK      : Boolean := False;
                     CRT_OK       : Boolean := False;
                     Pub_OK       : Boolean := False;
                     Ignored_SOK  : Boolean := False;
                     Ignored_Mask : SPARKTLSCrypto.BigNat64.Word := 0;
                     Match_Two    : Boolean := False;
                  begin
                     Draw (Byte_Seq (Blind), Rand_OK);
                     if Rand_OK then
                        X (N_Len - 1) := 2;
                        SPARKTLSCrypto.RSA.RSA_Private_CRT
                          (X       => X,
                           X_Len   => Natural (N_Len),
                           Modulus => Id.RSA_Modulus,
                           Mod_Len => Natural (N_Len),
                           CRT     => Id.RSA_CRT,
                           Blind   => Blind,
                           OK      => CRT_OK);
                        if CRT_OK then
                           SPARKTLSCrypto.RSA.RSA_Public
                             (X             => X,
                              X_Len         => Natural (N_Len),
                              Modulus       => Id.RSA_Modulus,
                              Mod_Len       => Natural (N_Len),
                              Exp           => Id.RSA_Pub_Exp,
                              OK            => Pub_OK,
                              Structural_OK => Ignored_SOK,
                              Reduced_Mask  => Ignored_Mask);
                           if Pub_OK and then X (N_Len - 1) = 2 then
                              Match_Two := True;
                              for I in N32 range 0 .. N_Len - 2 loop
                                 if X (I) /= 0 then
                                    Match_Two := False;
                                 end if;
                              end loop;
                           end if;
                        end if;
                     end if;
                     Sanitize (Blind);
                     Sanitize (X);
                     if not Match_Two then
                        --  Invalid CRT parameters (or dead RBG): reject
                        Sanitize_Identity (Id);
                        return;
                     end if;
                  end;
               end if;
            end;

         when X509.Algo_ML_DSA_44                      =>
            if Key'Last < Key'First
              or else Key'Last - Key'First /= N32 (MLDSA.ML_DSA_44.Secret_Key_Bytes) - 1
              or else X509.PK_Length (C) /= X509.N32 (MLDSA.ML_DSA_44.Public_Key_Bytes)
            then
               return;
            end if;
            declare
               PK      : MLDSA.ML_DSA_44.Public_Key := (others => 0);
               SK      : MLDSA.ML_DSA_44.Secret_Key := (others => 0);
               PK_Data : constant X509.Byte_Seq := X509.PK_Data (C);
               Match   : Boolean;
            begin
               for I in PK'Range loop
                  PK (I) := MLDSA.Byte (PK_Data (X509.N32 (I)));
               end loop;
               for I in SK'Range loop
                  SK (I) := MLDSA.Byte (Key (Key'First + N32 (I)));
               end loop;
               Match := MLDSA.ML_DSA_44.Public_Key_Matches_SK (PK, SK);
               MLDSA.Sanitize (SK);
               if not Match then
                  return;
               end if;
            end;
            Id.Sign_Algo := Sign_MLDSA_44;
            Id.MLDSA_SK_Len := MLDSA.ML_DSA_44.Secret_Key_Bytes;
            for I in N32 range 0 .. MLDSA.ML_DSA_44.Secret_Key_Bytes - 1 loop
               Id.MLDSA_SK (I) := Key (Key'First + I);
            end loop;

         when X509.Algo_ML_DSA_65                      =>
            if Key'Last < Key'First
              or else Key'Last - Key'First /= N32 (MLDSA.ML_DSA_65.Secret_Key_Bytes) - 1
              or else X509.PK_Length (C) /= X509.N32 (MLDSA.ML_DSA_65.Public_Key_Bytes)
            then
               return;
            end if;
            declare
               PK      : MLDSA.ML_DSA_65.Public_Key := (others => 0);
               SK      : MLDSA.ML_DSA_65.Secret_Key := (others => 0);
               PK_Data : constant X509.Byte_Seq := X509.PK_Data (C);
               Match   : Boolean;
            begin
               for I in PK'Range loop
                  PK (I) := MLDSA.Byte (PK_Data (X509.N32 (I)));
               end loop;
               for I in SK'Range loop
                  SK (I) := MLDSA.Byte (Key (Key'First + N32 (I)));
               end loop;
               Match := MLDSA.ML_DSA_65.Public_Key_Matches_SK (PK, SK);
               MLDSA.Sanitize (SK);
               if not Match then
                  return;
               end if;
            end;
            Id.Sign_Algo := Sign_MLDSA_65;
            Id.MLDSA_SK_Len := MLDSA.ML_DSA_65.Secret_Key_Bytes;
            for I in N32 range 0 .. MLDSA.ML_DSA_65.Secret_Key_Bytes - 1 loop
               Id.MLDSA_SK (I) := Key (Key'First + I);
            end loop;

         when X509.Algo_ML_DSA_87                      =>
            if Key'Last < Key'First
              or else Key'Last - Key'First /= N32 (MLDSA.ML_DSA_87.Secret_Key_Bytes) - 1
              or else X509.PK_Length (C) /= X509.N32 (MLDSA.ML_DSA_87.Public_Key_Bytes)
            then
               return;
            end if;
            declare
               PK      : MLDSA.ML_DSA_87.Public_Key := (others => 0);
               SK      : MLDSA.ML_DSA_87.Secret_Key := (others => 0);
               PK_Data : constant X509.Byte_Seq := X509.PK_Data (C);
               Match   : Boolean;
            begin
               for I in PK'Range loop
                  PK (I) := MLDSA.Byte (PK_Data (X509.N32 (I)));
               end loop;
               for I in SK'Range loop
                  SK (I) := MLDSA.Byte (Key (Key'First + N32 (I)));
               end loop;
               Match := MLDSA.ML_DSA_87.Public_Key_Matches_SK (PK, SK);
               MLDSA.Sanitize (SK);
               if not Match then
                  return;
               end if;
            end;
            Id.Sign_Algo := Sign_MLDSA_87;
            Id.MLDSA_SK_Len := MLDSA.ML_DSA_87.Secret_Key_Bytes;
            for I in N32 range 0 .. MLDSA.ML_DSA_87.Secret_Key_Bytes - 1 loop
               Id.MLDSA_SK (I) := Key (Key'First + I);
            end loop;

         when others                                   =>
            return;
      end case;

      Id.Cert := C;
      Id.Cert_DER (0 .. X509.N32 (Cert_DER'Length) - 1) := Cert_DER;
      Id.Cert_DER_Len := X509.N32 (Cert_DER'Length);

      --  Also store SPARKNaCl copy for handshake message building
      if Cert_DER'Length <= N32'Last then
         Id.NaCl_Cert_Len := N32 (Cert_DER'Length);
         for I in X509.N32 range 0 .. X509.N32 (Cert_DER'Length) - 1 loop
            Id.NaCl_Cert_DER (N32 (I)) := Byte (Cert_DER (I));
         end loop;
      end if;

      Id.Cert_Valid := True;
      Id.Has_Identity := True;
      Id.Has_Private_Key := True;
      OK := True;
   end Set_Identity;

   procedure Set_Identity_Public
     (Id : out Identity; Cert_DER : X509.Byte_Seq; OK : out Boolean)
   is
      C    : X509.Certificate;
      P_OK : Boolean;
   begin
      OK := False;
      --  Same explicit initialisation as Set_Identity: every field set on
      --  every return path. All private key fields stay zero for good.
      Id.Int_Count := 0;
      Id.Ints := (others => <>);
      Id.Cert_DER := (others => 0);
      Id.Cert_DER_Len := 0;
      Id.Cert := C;
      Id.Cert_Valid := False;
      Id.NaCl_Cert_DER := (others => 0);
      Id.NaCl_Cert_Len := 0;
      Id.Sign_Algo := Sign_None;
      Id.Ed25519_Key := (others => 0);
      Id.ECDSA_P256_Key := (others => 0);
      Id.ECDSA_P384_Key := (others => 0);
      Id.RSA_Modulus := (others => 0);
      Id.RSA_Mod_Len := 0;
      Id.RSA_Priv_Exp := (others => 0);
      Id.RSA_Pub_Exp := 0;
      Id.RSA_CRT := SPARKTLSCrypto.RSA.No_CRT;
      Id.MLDSA_SK := (others => 0);
      Id.MLDSA_SK_Len := 0;
      Id.OCSP_Staple := (others => 0);
      Id.OCSP_Staple_Len := 0;
      Id.Must_Match_Issuer := False;
      Id.Sign_Prefs := (others => Scheme_None);
      Id.Sign_Pref_Count := 0;
      Id.Has_Identity := False;
      Id.Has_Private_Key := False;

      if Cert_DER'Length = 0 then
         return;
      end if;
      X509.Parse (Cert_DER, C, P_OK);
      if not P_OK
        or else not X509.Is_Valid (C)
        or else X509.Has_Bad_DER (C)
        or else X509.Has_Bad_PubKey (C)
        or else X509.Has_Bad_MLDSA_Key_Usage (C)
      then
         return;
      end if;

      --  The key kind comes from the certificate's SubjectPublicKeyInfo,
      --  where Set_Identity derives it from the private key. For RSA the
      --  modulus and exponent are kept: the signing sites size their
      --  buffers by RSA_Mod_Len and the returned signature is verified
      --  against them.
      case X509.PK_Algorithm (C) is
         when X509.Algo_EC_Ed25519 | X509.Algo_Ed25519 =>
            if X509.PK_Length (C) /= 32 then
               return;
            end if;
            Id.Sign_Algo := Sign_Ed25519;
         when X509.Algo_EC_P256 =>
            if X509.PK_Length (C) /= 65
              or else X509.PK_Data (C) (0) /= 16#04#
            then
               return;
            end if;
            Id.Sign_Algo := Sign_ECDSA_P256;
         when X509.Algo_EC_P384 =>
            if X509.PK_Length (C) /= 97
              or else X509.PK_Data (C) (0) /= 16#04#
            then
               return;
            end if;
            Id.Sign_Algo := Sign_ECDSA_P384;
         when X509.Algo_RSA =>
            declare
               N_Len : constant X509.N32 := X509.PK_Length (C);
            begin
               if N_Len not in 64 .. X509.N32 (Max_RSA_Key_Bytes)
                 or else N_Len > X509.Max_PK_Bytes
               then
                  return;
               end if;
               declare
                  PK : constant X509.Byte_Seq := X509.PK_Data (C);
               begin
                  if PK'Length /= N_Len then
                     return;
                  end if;
                  for I in X509.N32 range 0 .. N_Len - 1 loop
                     pragma Loop_Invariant (I in 0 .. N_Len - 1);
                     Id.RSA_Modulus (N32 (I)) := Byte (PK (PK'First + I));
                  end loop;
               end;
               Id.RSA_Mod_Len := N32 (N_Len);
               Id.RSA_Pub_Exp := X509.RSA_Exponent (C);
               Id.Sign_Algo := Sign_RSA_PSS;
            end;
         when X509.Algo_ML_DSA_44 =>
            if X509.PK_Length (C) /= X509.N32 (MLDSA.ML_DSA_44.Public_Key_Bytes) then
               return;
            end if;
            Id.Sign_Algo := Sign_MLDSA_44;
         when X509.Algo_ML_DSA_65 =>
            if X509.PK_Length (C) /= X509.N32 (MLDSA.ML_DSA_65.Public_Key_Bytes) then
               return;
            end if;
            Id.Sign_Algo := Sign_MLDSA_65;
         when X509.Algo_ML_DSA_87 =>
            if X509.PK_Length (C) /= X509.N32 (MLDSA.ML_DSA_87.Public_Key_Bytes) then
               return;
            end if;
            Id.Sign_Algo := Sign_MLDSA_87;
         when others =>
            return;
      end case;

      Id.Cert := C;
      Id.Cert_DER (0 .. X509.N32 (Cert_DER'Length) - 1) := Cert_DER;
      Id.Cert_DER_Len := X509.N32 (Cert_DER'Length);
      if Cert_DER'Length <= N32'Last then
         Id.NaCl_Cert_Len := N32 (Cert_DER'Length);
         for I in X509.N32 range 0 .. X509.N32 (Cert_DER'Length) - 1 loop
            Id.NaCl_Cert_DER (N32 (I)) := Byte (Cert_DER (I));
         end loop;
      end if;
      Id.Cert_Valid := True;
      Id.Has_Identity := True;
      OK := True;
   end Set_Identity_Public;

   --  Anti-DSE scrubber for Identity secret buffers with provable all-zero Post.
   procedure Scrub_Secret_Buf (B : out Byte_Seq)
   with
     No_Inline,
     Global => null,
     Post   => (for all I in B'Range => B (I) = 0);

   procedure Scrub_Secret_Buf (B : out Byte_Seq) is
   begin
      B := (others => 0);
      pragma Inspection_Point (B);
   end Scrub_Secret_Buf;

   procedure Sanitize_Identity (Id : in out Identity) is
   begin
      Scrub_Secret_Buf (Id.Ed25519_Key);
      Scrub_Secret_Buf (Id.ECDSA_P256_Key);
      Scrub_Secret_Buf (Id.ECDSA_P384_Key);
      Scrub_Secret_Buf (Id.RSA_Priv_Exp);
      Scrub_Secret_Buf (Id.RSA_CRT.P);
      Scrub_Secret_Buf (Id.RSA_CRT.Q);
      Scrub_Secret_Buf (Id.RSA_CRT.DP);
      Scrub_Secret_Buf (Id.RSA_CRT.DQ);
      Scrub_Secret_Buf (Id.RSA_CRT.QInv);
      Id.RSA_CRT.Prime_Len := 0;
      Id.RSA_CRT.Valid := False;
      Scrub_Secret_Buf (Id.MLDSA_SK);
      Id.MLDSA_SK_Len := 0;
      Id.RSA_Mod_Len := 0;
      Id.RSA_Pub_Exp := 0;
      Id.Sign_Algo := Sign_None;
      Id.Has_Private_Key := False;
      Id.Has_Identity := False;
      Id.Cert_Valid := False;
      Id.Cert_DER_Len := 0;
      Id.NaCl_Cert_Len := 0;
      Id.Int_Count := 0;
      Id.Ints := (others => <>);
   end Sanitize_Identity;

   procedure Add_Intermediate (Id : in out Identity; DER : X509.Byte_Seq; OK : out Boolean) is
      C    : X509.Certificate;
      P_OK : Boolean;
   begin
      OK := False;
      if Id.Int_Count >= Max_Pool_Size
        or else DER'Length = 0
        or else X509.N32 (DER'Length) > X509.N32 (Max_Cert_DER)
      then
         return;
      end if;
      X509.Parse (DER, C, P_OK);
      if not P_OK
        or else not X509.Is_Valid (C)
        or else X509.Has_Bad_DER (C)
        or else X509.Has_Bad_PubKey (C)
        or else X509.Has_Bad_MLDSA_Key_Usage (C)
      then
         return;
      end if;
      Id.Ints (Id.Int_Count).Present := False;
      Id.Ints (Id.Int_Count).Cert := C;
      Id.Ints (Id.Int_Count).DER (0 .. X509.N32 (DER'Length) - 1) := DER;
      Id.Ints (Id.Int_Count).DER_Len := X509.N32 (DER'Length);
      Id.Ints (Id.Int_Count).Present := True;
      Id.Int_Count := Id.Int_Count + 1;
      OK := True;
   end Add_Intermediate;

   ----------------------------------------------------------------------------
   --  Chain building and validation
   ----------------------------------------------------------------------------

   function Valid_Anchor_Entry
     (E            : Pool_Entry;
      Now          : X509.Date_Time;
      Mode         : Validation_Mode;
      Purpose      : Validation_Purpose;
      Min_RSA_Bits : Natural;
      PQ_Policy    : Post_Quantum_Policy) return Boolean
   is (E.Present
       and then E.DER_Len in 1 .. X509.N32 (Max_Cert_DER)
       and then X509.Spans_Valid (E.Cert, E.DER_Len - 1)
       and then Validate_Root
                  (E.Cert, E.DER (0 .. E.DER_Len - 1), Now, Mode,
                   Min_RSA_Bits, PQ_Policy) = Valid
       and then X509.Is_Valid (E.Cert)
       and then X509.Is_Structurally_Valid_Ignore_Serial (E.Cert, Now)
       and then X509.Is_Date_Valid (E.Cert, Now)
       and then X509.Is_CA (E.Cert)
       and then X509.Is_Basic_Constraints_Critical (E.Cert)
       and then not X509.Has_Unknown_Critical_Extension (E.Cert)
       and then not X509.CA_Missing_Subject_Key_ID (E.Cert)
       and then X509.Issuer_May_Sign (E.Cert)
       and then X509.Issuer_EKU_Allows_Signing (E.Cert, EKU_Purpose_Of (Purpose))
       and then (if Mode = Mode_RFC5280
                 then not X509.Has_NC_Noncritical (E.Cert))
       and then RSA_Key_Acceptable (E.Cert, Mode, Min_RSA_Bits)
       and then (if PQ_Policy = PQ_Pure_Only
                 then
                   Is_PQ_X509_Algo (X509.PK_Algorithm (E.Cert))
                   and then Is_PQ_X509_Algo (X509.Sig_Algorithm (E.Cert))));

   procedure Lemma_Valid_Anchor_Entry
     (E            : Pool_Entry;
      Now          : X509.Date_Time;
      Mode         : Validation_Mode;
      Purpose      : Validation_Purpose;
      Min_RSA_Bits : Natural;
      PQ_Policy    : Post_Quantum_Policy)
   is
   begin
      null;
   end Lemma_Valid_Anchor_Entry;

   function Valid_Intermediate_Entry
     (E            : Pool_Entry;
      Now          : X509.Date_Time;
      Mode         : Validation_Mode;
      Purpose      : Validation_Purpose;
      Min_RSA_Bits : Natural;
      PQ_Policy    : Post_Quantum_Policy) return Boolean
   is (E.Present
       and then X509.Is_Structurally_Valid (E.Cert, Now)
       and then X509.Is_Date_Valid (E.Cert, Now)
       and then X509.Is_CA (E.Cert)
       and then X509.Authority_Key_ID (E.Cert).Present
       and then X509.Issuer_May_Sign (E.Cert)
       and then X509.Issuer_EKU_Allows_Signing (E.Cert, EKU_Purpose_Of (Purpose))
       and then (if Mode = Mode_RFC5280
                 then not X509.Has_NC_Noncritical (E.Cert))
       and then RSA_Key_Acceptable (E.Cert, Mode, Min_RSA_Bits)
       and then (if PQ_Policy = PQ_Pure_Only
                 then
                   Is_PQ_X509_Algo (X509.PK_Algorithm (E.Cert))
                   and then Is_PQ_X509_Algo (X509.Sig_Algorithm (E.Cert)))
       and then (if PQ_Policy = PQ_Required
                 then Is_PQ_X509_Algo (X509.PK_Algorithm (E.Cert))));

   procedure Lemma_Valid_Intermediate_Entry
     (E            : Pool_Entry;
      Now          : X509.Date_Time;
      Mode         : Validation_Mode;
      Purpose      : Validation_Purpose;
      Min_RSA_Bits : Natural;
      PQ_Policy    : Post_Quantum_Policy)
   is
   begin
      null;
   end Lemma_Valid_Intermediate_Entry;

   function Leaf_Satisfies_Entry_NC
     (Leaf     : X509.Certificate;
      Leaf_DER : X509.Byte_Seq;
      Issuer   : Pool_Entry) return Boolean
   is (X509.Satisfies_Name_Constraints
         (Leaf, Leaf_DER, Issuer.Cert, Issuer.DER (0 .. Issuer.DER_Len - 1),
          Force_Check_CN => True));

   function Leaf_Issuer_Matches_Entry
     (Leaf     : X509.Certificate;
      Leaf_DER : X509.Byte_Seq;
      Issuer   : Pool_Entry) return Boolean
   is (X509.Issuer_Matches
         (Leaf, Leaf_DER, Issuer.Cert, Issuer.DER (0 .. Issuer.DER_Len - 1)));

   function Entry_Issuer_Matches
     (Child : Pool_Entry; Issuer : Pool_Entry) return Boolean
   is (X509.Issuer_Matches
         (Child.Cert, Child.DER (0 .. Child.DER_Len - 1),
          Issuer.Cert, Issuer.DER (0 .. Issuer.DER_Len - 1)));

   function Leaf_Signed_By_Entry
     (Leaf     : X509.Certificate;
      Leaf_DER : X509.Byte_Seq;
      Issuer   : Pool_Entry) return Boolean
   is (Verify_Cert_Signature (Leaf_DER, Leaf, Issuer.Cert));

   function Entry_Signed_By_Entry
     (Child : Pool_Entry; Issuer : Pool_Entry) return Boolean
   is (Verify_Cert_Signature
         (Child.DER (0 .. Child.DER_Len - 1), Child.Cert, Issuer.Cert));

   function Entry_Is_Self_Issued (E : Pool_Entry) return Boolean
   is (X509.Is_Self_Issued (E.Cert, E.DER (0 .. E.DER_Len - 1)));

   function Entry_Satisfies_NC
     (Child : Pool_Entry; Issuer : Pool_Entry) return Boolean
   is (Entry_Is_Self_Issued (Child)
       or else X509.Satisfies_Name_Constraints
                 (Child.Cert, Child.DER (0 .. Child.DER_Len - 1),
                  Issuer.Cert, Issuer.DER (0 .. Issuer.DER_Len - 1)));

   function Non_Self_Issued_Below
     (Ints  : Cert_Pool;
      Path  : Validated_Int_Path;
      Count : Natural) return Natural
   is (if Count = 0 then 0
       else Non_Self_Issued_Below (Ints, Path, Count - 1)
            + (if Entry_Is_Self_Issued (Ints (Path (Count - 1))) then 0 else 1));

   --  Ghost shift lemma connecting prepending Head onto Sub_Path with the
   --  incremental PL_Depth counter maintained by Try_Build.
   procedure Lemma_Non_Self_Issued_Shift
     (Ints     : Cert_Pool;
      Path     : Validated_Int_Path;
      Sub_Path : Validated_Int_Path;
      Head     : Natural;
      K        : Natural)
   with
     Ghost,
     Subprogram_Variant => (Decreases => K),
     Pre  =>
       K in 1 .. Max_Validated_Chain_Ints
       and then Head < Max_Pool_Size
       and then Ints (Head).Present
       and then Path (0) = Head
       and then (for all M in 1 .. K - 1 =>
                   Path (M) = Sub_Path (M - 1)
                   and then Sub_Path (M - 1) < Max_Pool_Size
                   and then Ints (Sub_Path (M - 1)).Present),
     Post =>
       Non_Self_Issued_Below (Ints, Path, K) =
         (if Entry_Is_Self_Issued (Ints (Head)) then 0 else 1)
         + Non_Self_Issued_Below (Ints, Sub_Path, K - 1)
   is
   begin
      if K > 1 then
         Lemma_Non_Self_Issued_Shift (Ints, Path, Sub_Path, Head, K - 1);
      end if;
   end Lemma_Non_Self_Issued_Shift;

   function Valid_Verified_Chain
     (Leaf_DER     : X509.Byte_Seq;
      Leaf         : X509.Certificate;
      Ints         : Cert_Pool;
      Int_Count    : Natural;
      Roots        : Root_Pool;
      Root_Count   : Natural;
      Verdict      : Chain_Verdict;
      Now          : X509.Date_Time;
      Hostname     : String;
      Purpose      : Validation_Purpose;
      Mode         : Validation_Mode;
      Min_RSA_Bits : Natural;
      PQ_Policy    : Post_Quantum_Policy) return Boolean
   is (Verdict.Result = Valid
       and then Validate_Leaf_Policy
                  (Leaf, Leaf_DER, Hostname, Purpose, Mode, Min_RSA_Bits) = Valid
       and then Verdict.Anchor_Index < Root_Count
       and then Roots (Verdict.Anchor_Index).Present
       and then Valid_Anchor_Entry
                  (Roots (Verdict.Anchor_Index), Now, Mode, Purpose,
                   Min_RSA_Bits, PQ_Policy)
       and then Leaf_Satisfies_Entry_NC
                  (Leaf, Leaf_DER, Roots (Verdict.Anchor_Index))
       and then Verdict.Int_Path_Len <= Max_Validated_Chain_Ints
       and then (for all K in 0 .. Verdict.Int_Path_Len - 1 =>
                   Verdict.Int_Path (K) < Int_Count
                   and then Ints (Verdict.Int_Path (K)).Present
                   and then Valid_Intermediate_Entry
                              (Ints (Verdict.Int_Path (K)), Now, Mode, Purpose,
                               Min_RSA_Bits, PQ_Policy)
                   and then Leaf_Satisfies_Entry_NC
                              (Leaf, Leaf_DER, Ints (Verdict.Int_Path (K))))
       and then (for all J in 0 .. Verdict.Int_Path_Len - 1 =>
                   (for all K in J + 1 .. Verdict.Int_Path_Len - 1 =>
                      Verdict.Int_Path (J) /= Verdict.Int_Path (K)))
       and then (for all K in 0 .. Verdict.Int_Path_Len - 1 =>
                   (if X509.Has_Path_Len_Constraint (Ints (Verdict.Int_Path (K)).Cert)
                    then Non_Self_Issued_Below (Ints, Verdict.Int_Path, K)
                         <= X509.Path_Len_Constraint (Ints (Verdict.Int_Path (K)).Cert)))
       and then (if X509.Has_Path_Len_Constraint (Roots (Verdict.Anchor_Index).Cert)
                 then Non_Self_Issued_Below (Ints, Verdict.Int_Path, Verdict.Int_Path_Len)
                      <= X509.Path_Len_Constraint (Roots (Verdict.Anchor_Index).Cert))
       and then (for all J in 0 .. Verdict.Int_Path_Len - 1 =>
                   Entry_Satisfies_NC
                     (Ints (Verdict.Int_Path (J)), Roots (Verdict.Anchor_Index))
                   and then
                     (for all K in J + 1 .. Verdict.Int_Path_Len - 1 =>
                        Entry_Satisfies_NC
                          (Ints (Verdict.Int_Path (J)),
                           Ints (Verdict.Int_Path (K)))))
       and then
         (if Verdict.Int_Path_Len = 0
          then
            Leaf_Signed_By_Entry
              (Leaf, Leaf_DER, Roots (Verdict.Anchor_Index))
          else
            Leaf_Signed_By_Entry
              (Leaf, Leaf_DER, Ints (Verdict.Int_Path (0)))
            and then
              (for all K in 0 .. Verdict.Int_Path_Len - 2 =>
                 Entry_Signed_By_Entry
                   (Ints (Verdict.Int_Path (K)),
                    Ints (Verdict.Int_Path (K + 1))))
            and then
              Entry_Signed_By_Entry
                (Ints (Verdict.Int_Path (Verdict.Int_Path_Len - 1)),
                 Roots (Verdict.Anchor_Index))));

   procedure Lemma_Valid_Verified_Chain
     (Leaf_DER     : X509.Byte_Seq;
      Leaf         : X509.Certificate;
      Ints         : Cert_Pool;
      Int_Count    : Natural;
      Roots        : Root_Pool;
      Root_Count   : Natural;
      Verdict      : Chain_Verdict;
      Now          : X509.Date_Time;
      Hostname     : String;
      Purpose      : Validation_Purpose;
      Mode         : Validation_Mode;
      Min_RSA_Bits : Natural;
      PQ_Policy    : Post_Quantum_Policy)
   is
   begin
      null;
   end Lemma_Valid_Verified_Chain;

   function Validate_Chain_Anchored
     (Leaf_DER     : X509.Byte_Seq;
      Leaf         : X509.Certificate;
      Ints         : Cert_Pool;
      Int_Count    : Natural;
      Roots        : Root_Pool;
      Root_Count   : Natural;
      Now          : X509.Date_Time;
      Hostname     : String;
      Purpose      : Validation_Purpose := Purpose_Server;
      Mode         : Validation_Mode := Mode_WebPKI;
      Min_RSA_Bits : Natural := 2048;
      PQ_Policy    : Post_Quantum_Policy := PQ_Preferred) return Chain_Verdict
   is
      --  Recursive DFS: try to chain Cert to a trust anchor.
      --  Depth = number of intermediates between this cert and the leaf.
      --  Used tracks which intermediates are already in the chain.
      --  Returns Valid if a chain to a root was found and all links valid.
      --  Budget is passed in-out to satisfy SPARK (no mutable globals).
      --  RFC 5280 6.1.3 (b)(c): name constraints accumulate down the path.
      --  When Issuer joins the chain, every certificate already below it --
      --  the leaf and the intermediates in Used -- must satisfy Issuer's
      --  constraints, not only the certificate it directly signed
      --  (PKITS 4.13.15 / 4.13.17). Self-issued intermediates are exempt
      --  (4.2.1.10); the leaf never is.
      function Below_Satisfies_NC
        (Issuer : Pool_Entry;
         Used   : Used_Set) return Boolean
      with
        Pre  =>
          Issuer.Present
          and Leaf_DER'First = 0
          and Leaf_DER'Last < X509.N32 (Max_Cert_DER)
          and X509.Spans_Valid (Leaf, Leaf_DER'Last)
          and Int_Count <= Max_Pool_Size,
        Post =>
          (if Below_Satisfies_NC'Result
           then
             Leaf_Satisfies_Entry_NC (Leaf, Leaf_DER, Issuer)
             and then (for all J in 0 .. Int_Count - 1 =>
                         (if Used (J) and then Ints (J).Present
                          then Entry_Satisfies_NC (Ints (J), Issuer))));

      function Below_Satisfies_NC
        (Issuer : Pool_Entry;
         Used   : Used_Set) return Boolean
      is
      begin
         if not Leaf_Satisfies_Entry_NC (Leaf, Leaf_DER, Issuer) then
            return False;
         end if;
         for J in 0 .. Int_Count - 1 loop
            pragma Loop_Invariant
              (for all M in 0 .. J - 1 =>
                 (if Used (M) and then Ints (M).Present
                  then Entry_Satisfies_NC (Ints (M), Issuer)));
            if Used (J)
              and then Ints (J).Present
              and then not Entry_Satisfies_NC (Ints (J), Issuer)
            then
               return False;
            end if;
         end loop;
         return True;
      end Below_Satisfies_NC;

      procedure Try_Build
        (Cert_DER : X509.Byte_Seq;
         Cert     : X509.Certificate;
         Used     : Used_Set;
         Depth    : Natural;
         PL_Depth : Natural;
         --  non-self-issued CA count for pathlen
         Budget   : in out Natural;
         Result   : out Validation_Result;
         Anchor   : out Natural;
         Path     : out Validated_Int_Path;
         Path_Len : out Natural)
      with
        Pre                =>
          Cert_DER'First = 0
          and Cert_DER'Last < X509.N32 (Max_Cert_DER)
          and PL_Depth <= Depth
          and PL_Depth <= Max_Chain_Depth
          and X509.Spans_Valid (Cert, Cert_DER'Last)
          and Leaf_DER'First = 0
          and Leaf_DER'Last < X509.N32 (Max_Cert_DER)
          and X509.Spans_Valid (Leaf, Leaf_DER'Last)
          and Int_Count <= Max_Pool_Size,
        Subprogram_Variant => (Decreases => Budget),
        Post               =>
          Budget <= Budget'Old
          and then Path_Len <= Max_Validated_Chain_Ints
          and then (if Result = Valid
                    then
                      X509.Is_Structurally_Valid (Cert, Now)
                      and then X509.Is_Date_Valid (Cert, Now)
                      and then (if Depth > 0 then X509.Is_CA (Cert))
                      and then X509.Authority_Key_ID (Cert).Present
                      and then RSA_Key_Acceptable (Cert, Mode, Min_RSA_Bits)
                      and then (if PQ_Policy = PQ_Pure_Only
                                then
                                  Is_PQ_X509_Algo (X509.PK_Algorithm (Cert))
                                  and then Is_PQ_X509_Algo (X509.Sig_Algorithm (Cert)))
                      and then (if PQ_Policy = PQ_Required
                                then Is_PQ_X509_Algo (X509.PK_Algorithm (Cert)))
                      and then Anchor < Root_Count
                      and then Anchor <= Roots'Last
                      and then Roots (Anchor).Present
                      and then Valid_Anchor_Entry
                                 (Roots (Anchor), Now, Mode, Purpose, Min_RSA_Bits, PQ_Policy)
                      and then Leaf_Satisfies_Entry_NC (Leaf, Leaf_DER, Roots (Anchor))
                      and then (for all K in 0 .. Path_Len - 1 =>
                                  Path (K) < Int_Count
                                  and then Path (K) <= Ints'Last
                                  and then not Used (Path (K))
                                  and then Ints (Path (K)).Present
                                  and then Valid_Intermediate_Entry
                                             (Ints (Path (K)),
                                              Now, Mode, Purpose, Min_RSA_Bits, PQ_Policy)
                                  and then Leaf_Satisfies_Entry_NC
                                             (Leaf, Leaf_DER, Ints (Path (K))))
                      --  Acyclicity
                      and then (for all J in 0 .. Path_Len - 1 =>
                                  (for all K in J + 1 .. Path_Len - 1 =>
                                     Path (J) /= Path (K)))
                      --  Monotonic pathLenConstraint at every intermediate & anchor
                      and then (for all K in 0 .. Path_Len - 1 =>
                                  (if X509.Has_Path_Len_Constraint (Ints (Path (K)).Cert)
                                   then PL_Depth + Non_Self_Issued_Below (Ints, Path, K)
                                        <= X509.Path_Len_Constraint (Ints (Path (K)).Cert)))
                      and then (if X509.Has_Path_Len_Constraint (Roots (Anchor).Cert)
                                then PL_Depth + Non_Self_Issued_Below (Ints, Path, Path_Len)
                                     <= X509.Path_Len_Constraint (Roots (Anchor).Cert))
                      --  Multi-level NameConstraints for all Used certs and within Path
                      and then (for all J in 0 .. Int_Count - 1 =>
                                  (if Used (J) and then Ints (J).Present
                                   then
                                     Entry_Satisfies_NC (Ints (J), Roots (Anchor))
                                     and then (for all K in 0 .. Path_Len - 1 =>
                                                 Entry_Satisfies_NC
                                                   (Ints (J), Ints (Path (K))))))
                      and then (for all J in 0 .. Path_Len - 1 =>
                                  Entry_Satisfies_NC (Ints (Path (J)), Roots (Anchor))
                                  and then (for all K in J + 1 .. Path_Len - 1 =>
                                              Entry_Satisfies_NC
                                                (Ints (Path (J)), Ints (Path (K)))))
                      --  DN and cryptographic signature linkage at every hop
                      and then
                        (if Path_Len = 0
                         then
                           Leaf_Issuer_Matches_Entry (Cert, Cert_DER, Roots (Anchor))
                           and then Leaf_Signed_By_Entry (Cert, Cert_DER, Roots (Anchor))
                         else
                           Leaf_Issuer_Matches_Entry (Cert, Cert_DER, Ints (Path (0)))
                           and then Leaf_Signed_By_Entry (Cert, Cert_DER, Ints (Path (0)))
                           and then
                             (for all K in 0 .. Path_Len - 2 =>
                                Entry_Issuer_Matches
                                  (Ints (Path (K)), Ints (Path (K + 1)))
                                and then Entry_Signed_By_Entry
                                           (Ints (Path (K)), Ints (Path (K + 1))))
                           and then
                             Entry_Issuer_Matches
                               (Ints (Path (Path_Len - 1)), Roots (Anchor))
                           and then
                             Entry_Signed_By_Entry
                               (Ints (Path (Path_Len - 1)), Roots (Anchor))))
      is
         R            : Validation_Result;
         Saved_Budget : Natural
         with Ghost;
      begin
         Result := Err_No_Trust_Anchor;
         Anchor := 0;
         Path := (others => 0);
         Path_Len := 0;

         if Budget = 0 then
            return;
         end if;
         Budget := Budget - 1;
         Saved_Budget := Budget;

         if Depth > Max_Chain_Depth then
            Result := Err_Path_Length_Exceeded;
            return;
         end if;

         --  1. Try each root as the issuer of Cert
         for Ri in 0 .. Root_Count - 1 loop
            pragma Loop_Invariant (Budget = Saved_Budget);
            if Ri <= Roots'Last
              and then Roots (Ri).Present
              and then Roots (Ri).DER_Len > 0
              and then Roots (Ri).DER_Len <= X509.N32 (Max_Cert_DER)
            then
               declare
                  VR : constant Validation_Result :=
                    Validate_Root
                      (Roots (Ri).Cert, Roots (Ri).DER (0 .. Roots (Ri).DER_Len - 1), Now, Mode,
                       Min_RSA_Bits, PQ_Policy);
               begin
                  if VR = Valid then
                     pragma
                       Assert
                         (X509.Spans_Valid (Cert, Cert_DER'Last)
                          and then X509.Spans_Valid (Roots (Ri).Cert, Roots (Ri).DER_Len - 1)
                          and then Cert_DER'Last < X509.N32 (Max_Cert_DER)
                          and then Roots (Ri).DER_Len - 1 < 2 ** 31 - 256);

                     R :=
                       Validate_Link
                         (Cert_DER         => Cert_DER,
                          Cert             => Cert,
                          Issuer_DER       => Roots (Ri).DER (0 .. Roots (Ri).DER_Len - 1),
                          Issuer           => Roots (Ri).Cert,
                          Now              => Now,
                          Must_Be_CA       => Depth > 0,
                          CAs_Below_Issuer => PL_Depth,
                          Mode             => Mode,
                          Purpose          => Purpose,
                          Min_RSA_Bits     => Min_RSA_Bits,
                          PQ_Policy        => PQ_Policy);
                     if R = Valid
                       and then Below_Satisfies_NC (Roots (Ri), Used)
                     then
                        Result := Valid;
                        Anchor := Ri;
                        Path := (others => 0);
                        Path_Len := 0;
                        pragma Assert (Non_Self_Issued_Below (Ints, Path, 0) = 0);
                        return;
                     end if;
                  end if;
               end;
            end if;
         end loop;

         --  2. Try each unused intermediate as the issuer of Cert
         if Depth >= Max_Validated_Chain_Ints then
            return;
         end if;
         for Ii in 0 .. Int_Count - 1 loop
            pragma Loop_Invariant (Budget <= Saved_Budget);
            if Ii <= Ints'Last
              and then not Used (Ii)
              and then Ints (Ii).Present
              and then Ints (Ii).DER_Len > 0
              and then Ints (Ii).DER_Len <= X509.N32 (Max_Cert_DER)
            then
               pragma
                 Assert
                   (X509.Spans_Valid (Cert, Cert_DER'Last)
                    and then X509.Spans_Valid (Ints (Ii).Cert, Ints (Ii).DER_Len - 1)
                    and then Cert_DER'Last < X509.N32 (Max_Cert_DER)
                    and then Ints (Ii).DER_Len - 1 < 2 ** 31 - 256);
               R :=
                 Validate_Link
                   (Cert_DER         => Cert_DER,
                    Cert             => Cert,
                    Issuer_DER       => Ints (Ii).DER (0 .. Ints (Ii).DER_Len - 1),
                    Issuer           => Ints (Ii).Cert,
                    Now              => Now,
                    Must_Be_CA       => Depth > 0,
                    CAs_Below_Issuer => PL_Depth,
                    Mode             => Mode,
                    Purpose          => Purpose,
                    Min_RSA_Bits     => Min_RSA_Bits,
                    PQ_Policy        => PQ_Policy);
               if R = Valid
                 and then Below_Satisfies_NC (Ints (Ii), Used)
               then
                  --  This intermediate is a valid issuer; recurse.
                  --  RFC 5280 4.2.1.9: self-issued certs don't count
                  --  toward pathLenConstraint.
                  declare
                     Next_Used    : Used_Set := Used;
                     Sub_Anchor   : Natural;
                     Sub_Path     : Validated_Int_Path;
                     Sub_Path_Len : Natural;
                     Next_PL      : constant Natural :=
                       PL_Depth + (if Entry_Is_Self_Issued (Ints (Ii)) then 0 else 1);
                  begin
                     Next_Used (Ii) := True;
                     Try_Build
                       (Ints (Ii).DER (0 .. Ints (Ii).DER_Len - 1),
                        Ints (Ii).Cert,
                        Next_Used,
                        Depth + 1,
                        Next_PL,
                        Budget,
                        R,
                        Sub_Anchor,
                        Sub_Path,
                        Sub_Path_Len);
                     if R = Valid and then Sub_Path_Len < Max_Validated_Chain_Ints then
                        Result := Valid;
                        Anchor := Sub_Anchor;
                        Path := (others => 0);
                        Path (0) := Ii;
                        for K in 0 .. Sub_Path_Len - 1 loop
                           Path (K + 1) := Sub_Path (K);
                           pragma Loop_Invariant (Path (0) = Ii);
                           pragma Loop_Invariant
                             (for all M in 1 .. K + 1 => Path (M) = Sub_Path (M - 1));
                        end loop;
                        Path_Len := Sub_Path_Len + 1;
                        --  Lift Sub_Path's pathLenConstraint invariants onto Path
                        pragma Assert (Non_Self_Issued_Below (Ints, Path, 0) = 0);
                        for K in 1 .. Path_Len loop
                           Lemma_Non_Self_Issued_Shift (Ints, Path, Sub_Path, Ii, K);
                           pragma Loop_Invariant
                             (for all M in 1 .. K =>
                                Non_Self_Issued_Below (Ints, Path, M) =
                                  (if Entry_Is_Self_Issued (Ints (Ii)) then 0 else 1)
                                  + Non_Self_Issued_Below (Ints, Sub_Path, M - 1));
                        end loop;
                        return;
                     end if;
                     --  Backtrack: try next intermediate
                  end;
               end if;
            end if;
         end loop;
      end Try_Build;

      R              : Validation_Result;
      A              : Natural;
      P              : Validated_Int_Path;
      P_Len          : Natural;
      Ignored_Budget : Natural := Max_Build_Calls;
   begin
      --  Build chain from leaf upward
      Try_Build
        (Leaf_DER,
         Leaf,
         Used     => (others => False),
         Depth    => 0,
         PL_Depth => 0,
         Budget   => Ignored_Budget,
         Result   => R,
         Anchor   => A,
         Path     => P,
         Path_Len => P_Len);

      if R /= Valid then
         return
           (Result       => R,
            Anchor_Index => 0,
            Int_Path     => (others => 0),
            Int_Path_Len => 0);
      end if;

      --  RFC 5280 4.2.1.12: under Purpose_Any, verify that the validated
      --  chain has a non-empty TLS EKU intersection (prevents chaining a
      --  serverAuth-only intermediate under a clientAuth-only intermediate,
      --  or in WebPKI signing a clientAuth leaf under a serverAuth-only CA).
      if Purpose = Purpose_Any then
         declare
            Srv_Iss  : Boolean :=
              X509.Issuer_EKU_Allows_Signing (Roots (A).Cert, X509.EKU_Server_Auth);
            Cli_Iss  : Boolean :=
              X509.Issuer_EKU_Allows_Signing (Roots (A).Cert, X509.EKU_Client_Auth);
            Leaf_Srv : constant Boolean :=
              not X509.Has_EKU (Leaf)
              or else X509.Has_EKU_Server_Auth (Leaf)
              or else (Mode = Mode_RFC5280 and then X509.Has_EKU_Any_Purpose (Leaf));
            Leaf_Cli : constant Boolean :=
              not X509.Has_EKU (Leaf)
              or else X509.Has_EKU_Client_Auth (Leaf)
              or else (Mode = Mode_RFC5280 and then X509.Has_EKU_Any_Purpose (Leaf));
         begin
            for K in 0 .. P_Len - 1 loop
               pragma Loop_Invariant (K < P_Len);
               if not X509.Issuer_EKU_Allows_Signing (Ints (P (K)).Cert, X509.EKU_Server_Auth)
               then
                  Srv_Iss := False;
               end if;
               if not X509.Issuer_EKU_Allows_Signing (Ints (P (K)).Cert, X509.EKU_Client_Auth)
               then
                  Cli_Iss := False;
               end if;
            end loop;
            if (not Srv_Iss and then not Cli_Iss)
              or else (Mode = Mode_WebPKI
                       and then not ((Srv_Iss and then Leaf_Srv)
                                     or else (Cli_Iss and then Leaf_Cli)))
            then
               return
                 (Result       => Err_Forbidden_EKU,
                  Anchor_Index => 0,
                  Int_Path     => (others => 0),
                  Int_Path_Len => 0);
            end if;
         end;
      end if;

      --  Chain is valid; check leaf policy
      return
        (Result       =>
           Validate_Leaf_Policy
             (Leaf         => Leaf,
              Leaf_DER     => Leaf_DER,
              Hostname     => Hostname,
              Purpose      => Purpose,
              Mode         => Mode,
              Min_RSA_Bits => Min_RSA_Bits),
         Anchor_Index => A,
         Int_Path     => P,
         Int_Path_Len => P_Len);
   end Validate_Chain_Anchored;

   ------------------------------------------------------------------
   --  Verify_Signature: verify a raw signature against a cert's pubkey.
   --
   --  1. Hash the Data with the algorithm implied by Sig_Scheme
   --  2. Extract the public key from Cert
   --  3. Verify using RSA-PSS, ECDSA, or Ed25519
   ------------------------------------------------------------------

   function Verify_Signature_Hashed
     (H256_In    : Bytes_32;
      H384_In    : Bytes_48;
      H512_In    : Bytes_64;
      Sig        : Byte_Seq;
      Cert       : X509.Certificate;
      Sig_Scheme : Maybe_Sig_Scheme) return Boolean
   is
      PK_Algo : constant X509.Algorithm_ID := X509.PK_Algorithm (Cert);
      PK_Len  : constant X509.N32 := X509.PK_Length (Cert);
      Sig_Len : constant N32 := N32 (Sig'Length);
   begin
      if PK_Len = 0 or PK_Len > X509.N32 (X509.Max_PK_Bytes) then
         return False;
      end if;
      declare
         PK_Data : constant X509.Byte_Seq := X509.PK_Data (Cert);
      begin

         case Sig_Scheme is

            --  RSA-PSS-SHA256 (0x0804) or RSA-PKCS1-SHA256 (0x0401).
            --  Both schemes are accepted at this layer; the TLS 1.3
            --  caller is responsible for rejecting rsa_pkcs1_* per
            --  RFC 8446 4.2.3 before reaching here.

            when Sig_RSA_PSS_SHA256 | Sig_RSA_PKCS1_SHA256 =>
               if PK_Algo /= X509.Algo_RSA then
                  return False;
               end if;
               if PK_Len < 64 or PK_Len > X509.N32 (RSA.Max_RSA_Bytes) then
                  return False;
               end if;
               if Sig_Len /= N32 (PK_Len) then
                  return False;
               end if;
               declare
                  H         : SPARKTLSCrypto.Hashing.SHA256.Digest;
                  Mod_Bytes : Byte_Seq (0 .. N32 (PK_Len) - 1) := (others => 0);
                  Sig_Bytes : Byte_Seq (0 .. Sig_Len - 1);
               begin
                  H := SPARKTLSCrypto.Hashing.SHA256.Digest (H256_In);
                  for I in N32 range 0 .. N32 (PK_Len) - 1 loop
                     Mod_Bytes (I) := Byte (PK_Data (X509.N32 (I)));
                  end loop;
                  Sig_Bytes := Sig;
                  if Sig_Scheme = Sig_RSA_PSS_SHA256 then
                     return
                       RSA.Verify_PSS_SHA256
                         (Hash      => Bytes_32 (Byte_Seq (H)),
                          Modulus   => Mod_Bytes,
                          Mod_Len   => N32 (PK_Len),
                          Exponent  => Unsigned_32 (X509.RSA_Exponent (Cert)),
                          Signature => Sig_Bytes,
                          Sig_Len   => Sig_Len);
                  else
                     return
                       RSA.Verify_PKCS1_v1_5_SHA256
                         (Hash      => Bytes_32 (Byte_Seq (H)),
                          Modulus   => Mod_Bytes,
                          Mod_Len   => N32 (PK_Len),
                          Exponent  => Unsigned_32 (X509.RSA_Exponent (Cert)),
                          Signature => Sig_Bytes,
                          Sig_Len   => Sig_Len);
                  end if;
               end;

            --  RSA-PSS-SHA384 (0x0805) or RSA-PKCS1-SHA384 (0x0501)

            when Sig_RSA_PSS_SHA384 | Sig_RSA_PKCS1_SHA384 =>
               if PK_Algo /= X509.Algo_RSA then
                  return False;
               end if;
               if PK_Len < 64 or PK_Len > X509.N32 (RSA.Max_RSA_Bytes) then
                  return False;
               end if;
               if Sig_Len /= N32 (PK_Len) then
                  return False;
               end if;
               declare
                  H         : SPARKNaCl.Hashing.SHA384.Digest;
                  Mod_Bytes : Byte_Seq (0 .. N32 (PK_Len) - 1) := (others => 0);
                  Sig_Bytes : Byte_Seq (0 .. Sig_Len - 1);
               begin
                  H := SPARKNaCl.Hashing.SHA384.Digest (H384_In);
                  for I in N32 range 0 .. N32 (PK_Len) - 1 loop
                     Mod_Bytes (I) := Byte (PK_Data (X509.N32 (I)));
                  end loop;
                  Sig_Bytes := Sig;
                  if Sig_Scheme = Sig_RSA_PSS_SHA384 then
                     return
                       RSA.Verify_PSS_SHA384
                         (Hash      => Bytes_48 (Byte_Seq (H)),
                          Modulus   => Mod_Bytes,
                          Mod_Len   => N32 (PK_Len),
                          Exponent  => Unsigned_32 (X509.RSA_Exponent (Cert)),
                          Signature => Sig_Bytes,
                          Sig_Len   => Sig_Len);
                  else
                     return
                       RSA.Verify_PKCS1_v1_5_SHA384
                         (Hash      => Bytes_48 (Byte_Seq (H)),
                          Modulus   => Mod_Bytes,
                          Mod_Len   => N32 (PK_Len),
                          Exponent  => Unsigned_32 (X509.RSA_Exponent (Cert)),
                          Signature => Sig_Bytes,
                          Sig_Len   => Sig_Len);
                  end if;
               end;

            --  RSA-PSS-SHA512 (0x0806) or RSA-PKCS1-SHA512 (0x0601)

            when Sig_RSA_PSS_SHA512 | Sig_RSA_PKCS1_SHA512 =>
               if PK_Algo /= X509.Algo_RSA then
                  return False;
               end if;
               if PK_Len < 64 or PK_Len > X509.N32 (RSA.Max_RSA_Bytes) then
                  return False;
               end if;
               if Sig_Len /= N32 (PK_Len) then
                  return False;
               end if;
               declare
                  H         : SPARKNaCl.Hashing.SHA512.Digest;
                  Mod_Bytes : Byte_Seq (0 .. N32 (PK_Len) - 1) := (others => 0);
                  Sig_Bytes : Byte_Seq (0 .. Sig_Len - 1);
               begin
                  H := SPARKNaCl.Hashing.SHA512.Digest (H512_In);
                  for I in N32 range 0 .. N32 (PK_Len) - 1 loop
                     Mod_Bytes (I) := Byte (PK_Data (X509.N32 (I)));
                  end loop;
                  Sig_Bytes := Sig;
                  if Sig_Scheme = Sig_RSA_PSS_SHA512 then
                     return
                       RSA.Verify_PSS_SHA512
                         (Hash      => Bytes_64 (Byte_Seq (H)),
                          Modulus   => Mod_Bytes,
                          Mod_Len   => N32 (PK_Len),
                          Exponent  => Unsigned_32 (X509.RSA_Exponent (Cert)),
                          Signature => Sig_Bytes,
                          Sig_Len   => Sig_Len);
                  else
                     return
                       RSA.Verify_PKCS1_v1_5_SHA512
                         (Hash      => Bytes_64 (Byte_Seq (H)),
                          Modulus   => Mod_Bytes,
                          Mod_Len   => N32 (PK_Len),
                          Exponent  => Unsigned_32 (X509.RSA_Exponent (Cert)),
                          Signature => Sig_Bytes,
                          Sig_Len   => Sig_Len);
                  end if;
               end;

            --  ECDSA-P256-SHA256 (0x0403)

            when Sig_ECDSA_P256_SHA256                     =>
               if PK_Algo /= X509.Algo_EC_P256 then
                  return False;
               end if;
               if PK_Len /= 65 or else PK_Data (0) /= 16#04# then
                  return False;
               end if;
               declare
                  H      : SPARKTLSCrypto.Hashing.SHA256.Digest;
                  Qx     : P256.ECDSA.ECDSA_Sig_Half := (others => 0);
                  Qy     : P256.ECDSA.ECDSA_Sig_Half := (others => 0);
                  R_Val  : P256.ECDSA.ECDSA_Sig_Half;
                  S_Val  : P256.ECDSA.ECDSA_Sig_Half;
                  DER_OK : Boolean;
               begin
                  H := SPARKTLSCrypto.Hashing.SHA256.Digest (H256_In);
                  --  Extract public key (skip 0x04 uncompressed prefix)
                  for I in 0 .. 31 loop
                     Qx (N32 (I)) := Byte (PK_Data (X509.N32 (I + 1)));
                     Qy (N32 (I)) := Byte (PK_Data (X509.N32 (I + 33)));
                  end loop;
                  --  Parse DER signature into r, s
                  declare
                     X_Sig : X509.Byte_Seq (0 .. X509.N32 (Sig_Len) - 1) := (others => 0);
                  begin
                     for I in N32 range 0 .. Sig_Len - 1 loop
                        X_Sig (X509.N32 (I)) := X509.Byte (Sig (I));
                     end loop;
                     Parse_DER_ECDSA_Sig (X_Sig, Byte_Seq (R_Val), Byte_Seq (S_Val), DER_OK);
                  end;
                  if not DER_OK then
                     return False;
                  end if;
                  return
                    P256.ECDSA.Verify
                      (Hash => H,
                       Qx   => P256.ECDSA.ECDSA_Sig_Half (Qx),
                       Qy   => P256.ECDSA.ECDSA_Sig_Half (Qy),
                       R    => R_Val,
                       S    => S_Val);
               end;

            --  ECDSA-P384-SHA384 (0x0503)

            when Sig_ECDSA_P384_SHA384                     =>
               if PK_Algo /= X509.Algo_EC_P384 then
                  return False;
               end if;
               if PK_Len /= 97 or else PK_Data (0) /= 16#04# then
                  return False;
               end if;
               declare
                  H      : SPARKNaCl.Hashing.SHA384.Digest;
                  Qx     : Byte_Seq (0 .. 47) := (others => 0);
                  Qy     : Byte_Seq (0 .. 47) := (others => 0);
                  R_Val  : Byte_Seq (0 .. 47);
                  S_Val  : Byte_Seq (0 .. 47);
                  DER_OK : Boolean;
               begin
                  H := SPARKNaCl.Hashing.SHA384.Digest (H384_In);
                  for I in 0 .. 47 loop
                     Qx (N32 (I)) := Byte (PK_Data (X509.N32 (I + 1)));
                     Qy (N32 (I)) := Byte (PK_Data (X509.N32 (I + 49)));
                  end loop;
                  declare
                     X_Sig : X509.Byte_Seq (0 .. X509.N32 (Sig_Len) - 1) := (others => 0);
                  begin
                     for I in N32 range 0 .. Sig_Len - 1 loop
                        X_Sig (X509.N32 (I)) := X509.Byte (Sig (I));
                     end loop;
                     Parse_DER_ECDSA_Sig (X_Sig, R_Val, S_Val, DER_OK);
                  end;
                  if not DER_OK then
                     return False;
                  end if;
                  return
                    P384.ECDSA.Verify
                      (Hash => Bytes_48 (Byte_Seq (H)),
                       Qx   => Qx,
                       Qy   => Qy,
                       R    => R_Val,
                       S    => S_Val);
               end;

            --  Ed25519 (0x0807): PureEdDSA signs the raw message, which
            --  no digest can stand in for.  Digest-based callers (TLS 1.2
            --  CertificateVerify over the streamed transcript) therefore
            --  cannot accept it; the raw-data entry points still do.

            when Sig_Ed25519 | Sig_MLDSA_44 | Sig_MLDSA_65 | Sig_MLDSA_87 =>
               return False;

            when others                                    =>
               return False;

         end case;
      end;
   end Verify_Signature_Hashed;

   function Verify_Signature
     (Data : Byte_Seq; Sig : Byte_Seq; Cert : X509.Certificate; Sig_Scheme : Maybe_Sig_Scheme)
      return Boolean
   is
      PK_Algo : constant X509.Algorithm_ID := X509.PK_Algorithm (Cert);
      PK_Len  : constant X509.N32 := X509.PK_Length (Cert);
      Sig_Len : constant N32 := N32 (Sig'Length);
   begin
      if PK_Len = 0 or PK_Len > X509.N32 (X509.Max_PK_Bytes) then
         return False;
      end if;

      --  Ed25519 and ML-DSA verify over the raw message and so cannot
      --  delegate to the digest core.
      if Sig_Scheme in Sig_Ed25519 | Sig_MLDSA_44 | Sig_MLDSA_65 | Sig_MLDSA_87 then
         declare
            PK_Data : constant X509.Byte_Seq := X509.PK_Data (Cert);
         begin
            case Sig_Scheme is
               --  Ed25519 (0x0807)

               when Sig_Ed25519 =>
                  if PK_Algo not in X509.Algo_Ed25519 | X509.Algo_EC_Ed25519 then
                     return False;
                  end if;
                  if PK_Len /= 32 or Sig_Len /= 64 then
                     return False;
                  end if;
                  declare
                     SM_Len      : constant N32 := 64 + N32 (Data'Length);
                     SM          : Byte_Seq (0 .. SM_Len - 1) := (others => 0);
                     Ignored_M   : Byte_Seq (0 .. SM_Len - 1);
                     PK_Bytes    : Bytes_32 := (others => 0);
                     OK          : Boolean;
                     Ignored_Len : I32;
                  begin
                     SM (0 .. 63) := Sig;
                     SM (64 .. SM_Len - 1) := Data;
                     for I in 0 .. 31 loop
                        PK_Bytes (N32 (I)) := Byte (PK_Data (X509.N32 (I)));
                     end loop;
                     SPARKTLSCrypto.Ed25519.Open (Ignored_M, OK, Ignored_Len, SM, PK_Bytes);
                     return OK;
                  end;

               when Sig_MLDSA_44 =>
                  return
                    Verify_MLDSA_Raw
                      (Data     => Data,
                       Sig_Algo => X509.Algo_ML_DSA_44,
                       Sig      => Sig,
                       PK_Algo  => PK_Algo,
                       PK_Data  => PK_Data);

               when Sig_MLDSA_65 =>
                  return
                    Verify_MLDSA_Raw
                      (Data     => Data,
                       Sig_Algo => X509.Algo_ML_DSA_65,
                       Sig      => Sig,
                       PK_Algo  => PK_Algo,
                       PK_Data  => PK_Data);

               when Sig_MLDSA_87 =>
                  return
                    Verify_MLDSA_Raw
                      (Data     => Data,
                       Sig_Algo => X509.Algo_ML_DSA_87,
                       Sig      => Sig,
                       PK_Algo  => PK_Algo,
                       PK_Data  => PK_Data);

               when others      =>
                  return False;
            end case;
         end;
      end if;

      declare
         H2 : SPARKTLSCrypto.Hashing.SHA256.Digest;
         H3 : SPARKNaCl.Hashing.SHA384.Digest;
         H5 : SPARKNaCl.Hashing.SHA512.Digest;
      begin
         SPARKTLSCrypto.Hashing.SHA256.Hash (H2, Data);
         SPARKNaCl.Hashing.SHA384.Hash (H3, Data);
         SPARKNaCl.Hashing.SHA512.Hash (H5, Data);
         return
           Verify_Signature_Hashed
             (H256_In    => Bytes_32 (Byte_Seq (H2)),
              H384_In    => Bytes_48 (Byte_Seq (H3)),
              H512_In    => Bytes_64 (Byte_Seq (H5)),
              Sig        => Sig,
              Cert       => Cert,
              Sig_Scheme => Sig_Scheme);
      end;
   end Verify_Signature;

   function Verify_Signature_TLS12
     (Data : Byte_Seq; Sig : Byte_Seq; Cert : X509.Certificate; Sig_Scheme : Maybe_Sig_Scheme)
      return Boolean
   is
      PK_Algo : constant X509.Algorithm_ID := X509.PK_Algorithm (Cert);
      PK_Len  : constant X509.N32 := X509.PK_Length (Cert);
   begin
      if Is_PQ_Sig_Scheme (Sig_Scheme) then
         return False;
      end if;
      if Sig_Scheme = Sig_ECDSA_P384_SHA384 and then PK_Algo = X509.Algo_EC_P256 then
         if PK_Len /= 65 or else X509.PK_Data (Cert) (0) /= 16#04# then
            return False;
         end if;

         declare
            H384    : SPARKNaCl.Hashing.SHA384.Digest;
            H256    : Bytes_32;
            PK_Data : constant X509.Byte_Seq := X509.PK_Data (Cert);
            Qx      : P256.ECDSA.ECDSA_Sig_Half := (others => 0);
            Qy      : P256.ECDSA.ECDSA_Sig_Half := (others => 0);
            R_Val   : P256.ECDSA.ECDSA_Sig_Half;
            S_Val   : P256.ECDSA.ECDSA_Sig_Half;
            DER_OK  : Boolean;
         begin
            SPARKNaCl.Hashing.SHA384.Hash (H384, Data);
            for I in N32 range 0 .. 31 loop
               H256 (I) := Byte_Seq (H384) (I);
            end loop;

            for I in 0 .. 31 loop
               Qx (N32 (I)) := Byte (PK_Data (X509.N32 (I + 1)));
               Qy (N32 (I)) := Byte (PK_Data (X509.N32 (I + 33)));
            end loop;

            declare
               X_Sig : X509.Byte_Seq (0 .. X509.N32 (Sig'Length) - 1) := (others => 0);
            begin
               for I in N32 range 0 .. N32 (Sig'Length) - 1 loop
                  X_Sig (X509.N32 (I)) := X509.Byte (Sig (I));
               end loop;
               Parse_DER_ECDSA_Sig (X_Sig, Byte_Seq (R_Val), Byte_Seq (S_Val), DER_OK);
            end;

            if not DER_OK then
               return False;
            end if;

            return
              P256.ECDSA.Verify
                (Hash => H256,
                 Qx   => P256.ECDSA.ECDSA_Sig_Half (Qx),
                 Qy   => P256.ECDSA.ECDSA_Sig_Half (Qy),
                 R    => R_Val,
                 S    => S_Val);
         end;
      end if;

      return Verify_Signature (Data => Data, Sig => Sig, Cert => Cert, Sig_Scheme => Sig_Scheme);
   end Verify_Signature_TLS12;

   function Verify_Signature_TLS12_Hashed
     (H256_In    : Bytes_32;
      H384_In    : Bytes_48;
      H512_In    : Bytes_64;
      Sig        : Byte_Seq;
      Cert       : X509.Certificate;
      Sig_Scheme : Maybe_Sig_Scheme) return Boolean
   is
      PK_Algo : constant X509.Algorithm_ID := X509.PK_Algorithm (Cert);
      PK_Len  : constant X509.N32 := X509.PK_Length (Cert);
   begin
      --  TLS 1.2 (sha384, ecdsa) with a P-256 key: the curve does not
      --  bind the hash; verify over the truncated SHA-384 digest.
      if Sig_Scheme = Sig_ECDSA_P384_SHA384 and then PK_Algo = X509.Algo_EC_P256 then
         if PK_Len /= 65 or else X509.PK_Data (Cert) (0) /= 16#04# then
            return False;
         end if;

         declare
            H256    : Bytes_32;
            PK_Data : constant X509.Byte_Seq := X509.PK_Data (Cert);
            Qx      : P256.ECDSA.ECDSA_Sig_Half := (others => 0);
            Qy      : P256.ECDSA.ECDSA_Sig_Half := (others => 0);
            R_Val   : P256.ECDSA.ECDSA_Sig_Half;
            S_Val   : P256.ECDSA.ECDSA_Sig_Half;
            DER_OK  : Boolean;
         begin
            for I in N32 range 0 .. 31 loop
               H256 (I) := H384_In (I);
            end loop;

            for I in 0 .. 31 loop
               Qx (N32 (I)) := Byte (PK_Data (X509.N32 (I + 1)));
               Qy (N32 (I)) := Byte (PK_Data (X509.N32 (I + 33)));
            end loop;

            declare
               X_Sig : X509.Byte_Seq (0 .. X509.N32 (Sig'Length) - 1) := (others => 0);
            begin
               for I in N32 range 0 .. N32 (Sig'Length) - 1 loop
                  X_Sig (X509.N32 (I)) := X509.Byte (Sig (I));
               end loop;
               Parse_DER_ECDSA_Sig (X_Sig, Byte_Seq (R_Val), Byte_Seq (S_Val), DER_OK);
            end;

            if not DER_OK then
               return False;
            end if;

            return
              P256.ECDSA.Verify
                (Hash => H256,
                 Qx   => P256.ECDSA.ECDSA_Sig_Half (Qx),
                 Qy   => P256.ECDSA.ECDSA_Sig_Half (Qy),
                 R    => R_Val,
                 S    => S_Val);
         end;
      end if;

      return
        Verify_Signature_Hashed
          (H256_In    => H256_In,
           H384_In    => H384_In,
           H512_In    => H512_In,
           Sig        => Sig,
           Cert       => Cert,
           Sig_Scheme => Sig_Scheme);
   end Verify_Signature_TLS12_Hashed;

end SPARKTLS.Cert_Verify;
