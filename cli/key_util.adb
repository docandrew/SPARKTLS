with SPARKNaCl.Sign;
with SPARKNaCl.Sign.Utils;
with CLI_Random;
with SPARKTLSCrypto.Ed25519;
with SPARKTLSCrypto.P256.ECDSA;
with SPARKTLSCrypto.P256.Point;
with SPARKTLSCrypto.P384.ECDSA;
with SPARKTLSCrypto.P384.Point;
with SPARKTLSCrypto.RFC6979;
with SPARKTLSCrypto.BigNat64;
with SPARKTLS.PEM;
with SPARKTLS.Credentials.Parsing;
with MLDSA;
with MLDSA.ML_DSA_44;
with MLDSA.ML_DSA_65;
with MLDSA.ML_DSA_87;
with DER_Builder; use DER_Builder;
with Ada.Text_IO;

package body Key_Util is
   use type X509.N32;
   use type X509.Byte;
   use type X509.Byte_Seq;
   use type SPARKNaCl.N32;
   use type MLDSA.I32;

   --  Randomness for key generation and ECDSA blinding: the module's
   --  generator (see CLI_Random).
   Entropy_Ready : Boolean := False;

   procedure Ensure_Entropy is
   begin
      CLI_Random.Start (Entropy_Ready);
   end Ensure_Entropy;

   procedure Sanitize_Bytes (Buf : in out X509.Byte_Seq)
   is
   begin
      for I in Buf'Range loop
         Buf (I) := 0;
      end loop;
   end Sanitize_Bytes;

   procedure Sanitize_String (S : in out String)
   with No_Inline
   is
   begin
      for I in S'Range loop
         S (I) := ASCII.NUL;
      end loop;
   end Sanitize_String;

   procedure Sanitize (Key : in out Private_Key) is
   begin
      SPARKNaCl.Sanitize (Key.Raw);
      Key.Raw_Len := 0;
      Sanitize_Bytes (Key.SPKI);
      Key.SPKI_Len := 0;
      Key.Valid := False;
   end Sanitize;

   procedure Get_Random_Bytes (Output : out X509.Byte_Seq; OK : out Boolean) is
      All_Zero : Boolean := True;
   begin
      Output := (others => 0);
      CLI_Random.Get (Output, OK);
      if not OK then
         Sanitize_Bytes (Output);
         return;
      end if;
      for B of Output loop
         if B /= 0 then
            All_Zero := False;
            exit;
         end if;
      end loop;
      if Output'Length >= 16 and then All_Zero then
         OK := False;
         Sanitize_Bytes (Output);
      end if;
   end Get_Random_Bytes;

   --  Encode Ed25519 private key as PKCS#8 DER.
   --  Structure: SEQUENCE { INTEGER(0), SEQUENCE { OID ed25519 },
   --             OCTET STRING { OCTET STRING { seed } } }
   procedure Encode_PKCS8_Ed25519
     (Seed     : Bytes_32;
      DER_Out  : out X509.Byte_Seq;
      DER_Len  : out X509.N32)
   is
      Buf : DER_Buffer := (others => 0);
      Pos : X509.N32 := 0;
      Outer, Algo : X509.N32;
      Seed_Bytes : X509.Byte_Seq (0 .. 31);
      Inner_Octet : X509.Byte_Seq (0 .. 33);
   begin
      DER_Out := (others => 0);

      --  Build the inner OCTET STRING (04 20 <seed>) manually
      Inner_Octet (0) := 16#04#;
      Inner_Octet (1) := 16#20#;
      for I in N32 range 0 .. 31 loop
         Seed_Bytes (X509.N32 (I)) := X509.Byte (Seed (I));
         Inner_Octet (X509.N32 (I) + 2) := X509.Byte (Seed (I));
      end loop;

      Start_Sequence (Buf, Pos, Outer);
      Put_Small_Integer (Buf, Pos, 0);  --  version
      Start_Sequence (Buf, Pos, Algo);
      Put_OID (Buf, Pos, X509.Byte_Seq (OID_Ed25519));
      End_Sequence (Buf, Pos, Algo);
      Put_Octet_String (Buf, Pos, Inner_Octet);
      End_Sequence (Buf, Pos, Outer);

      DER_Len := Pos;
      DER_Out (0 .. Pos - 1) := X509.Byte_Seq (Buf (0 .. Pos - 1));
      Sanitize_Bytes (X509.Byte_Seq (Buf));
      Sanitize_Bytes (Seed_Bytes);
      Sanitize_Bytes (Inner_Octet);
   end Encode_PKCS8_Ed25519;

   --  Encode EC private key as PKCS#8 DER.
   --  Structure: SEQUENCE { INTEGER(0),
   --    SEQUENCE { OID ecPublicKey, OID curve },
   --    OCTET STRING { SEQUENCE { INTEGER(1), OCTET STRING scalar,
   --                              [1] BIT STRING pubkey } } }
   procedure Encode_PKCS8_EC
     (Scalar   : X509.Byte_Seq;
      PubKey   : X509.Byte_Seq;
      Curve_OID : X509.Byte_Seq;
      DER_Out  : out X509.Byte_Seq;
      DER_Len  : out X509.N32)
   is
      Buf : DER_Buffer := (others => 0);
      Pos : X509.N32 := 0;
      Outer, Algo, Inner, EC_Seq, PK_Ctx : X509.N32;
   begin
      DER_Out := (others => 0);

      Start_Sequence (Buf, Pos, Outer);
      Put_Small_Integer (Buf, Pos, 0);  --  version

      --  AlgorithmIdentifier { ecPublicKey, curve OID }
      Start_Sequence (Buf, Pos, Algo);
      Put_OID (Buf, Pos, X509.Byte_Seq (OID_EC_Public_Key));
      Put_OID (Buf, Pos, Curve_OID);
      End_Sequence (Buf, Pos, Algo);

      --  OCTET STRING wrapping ECPrivateKey SEQUENCE
      declare
         EC_Buf : DER_Buffer := (others => 0);
         EC_Pos : X509.N32 := 0;
         EC_Seq_Save : X509.N32;
         EC_PK_Ctx : X509.N32;
      begin
         Start_Sequence (EC_Buf, EC_Pos, EC_Seq_Save);
         Put_Small_Integer (EC_Buf, EC_Pos, 1);  --  version
         Put_Octet_String (EC_Buf, EC_Pos, Scalar);
         --  [1] EXPLICIT BIT STRING publicKey
         Start_Context (EC_Buf, EC_Pos, 1, EC_PK_Ctx);
         Put_Bit_String (EC_Buf, EC_Pos, PubKey);
         End_Context (EC_Buf, EC_Pos, EC_PK_Ctx);
         End_Sequence (EC_Buf, EC_Pos, EC_Seq_Save);

         Put_Octet_String (Buf, Pos,
            X509.Byte_Seq (EC_Buf (0 .. EC_Pos - 1)));
         Sanitize_Bytes (X509.Byte_Seq (EC_Buf));
      end;

      End_Sequence (Buf, Pos, Outer);

      DER_Len := Pos;
      DER_Out (0 .. Pos - 1) := X509.Byte_Seq (Buf (0 .. Pos - 1));
      Sanitize_Bytes (X509.Byte_Seq (Buf));
   end Encode_PKCS8_EC;

   --  Encode ML-DSA private key as RFC 9881 PKCS#8 DER.
   procedure Encode_PKCS8_MLDSA
     (Algo_OID : X509.Byte_Seq;
      Seed     : MLDSA.Bytes_32;
      SK       : MLDSA.Byte_Seq;
      Format   : MLDSA_Key_Format;
      DER_Out  : out X509.Byte_Seq;
      DER_Len  : out X509.N32)
   is
      Buf        : DER_Buffer := (others => 0);
      Pos        : X509.N32 := 0;
      Outer, Alg : X509.N32;
      Inner_Buf  : DER_Buffer := (others => 0);
      Inner_Pos  : X509.N32 := 0;
      Seed_X     : X509.Byte_Seq (0 .. 31);
      SK_X       : X509.Byte_Seq (0 .. X509.N32 (SK'Length) - 1);
   begin
      DER_Out := (others => 0);
      for I in 0 .. 31 loop
         Seed_X (X509.N32 (I)) := X509.Byte (Seed (MLDSA.I32 (I)));
      end loop;
      for I in SK'Range loop
         SK_X (X509.N32 (I - SK'First)) := X509.Byte (SK (I));
      end loop;

      case Format is
         when Format_Seed =>
            --  [0] IMPLICIT OCTET STRING (SIZE (32))
            Put_Byte (Inner_Buf, Inner_Pos, 16#80#);
            Put_Byte (Inner_Buf, Inner_Pos, 16#20#);
            Put_Bytes (Inner_Buf, Inner_Pos, Seed_X);
         when Format_Expanded =>
            --  OCTET STRING (SIZE (2560 | 4032 | 4896))
            Put_Octet_String (Inner_Buf, Inner_Pos, SK_X);
         when Format_Both =>
            --  SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
            declare
               Both_Seq : X509.N32;
            begin
               Start_Sequence (Inner_Buf, Inner_Pos, Both_Seq);
               Put_Octet_String (Inner_Buf, Inner_Pos, Seed_X);
               Put_Octet_String (Inner_Buf, Inner_Pos, SK_X);
               End_Sequence (Inner_Buf, Inner_Pos, Both_Seq);
            end;
      end case;

      Start_Sequence (Buf, Pos, Outer);
      Put_Small_Integer (Buf, Pos, 0);  --  version
      Start_Sequence (Buf, Pos, Alg);
      Put_OID (Buf, Pos, Algo_OID);     --  RFC 9881: parameters MUST be absent
      End_Sequence (Buf, Pos, Alg);
      Put_Octet_String (Buf, Pos, X509.Byte_Seq (Inner_Buf (0 .. Inner_Pos - 1)));
      End_Sequence (Buf, Pos, Outer);

      DER_Len := Pos;
      DER_Out (0 .. Pos - 1) := X509.Byte_Seq (Buf (0 .. Pos - 1));
      Sanitize_Bytes (X509.Byte_Seq (Buf));
      Sanitize_Bytes (X509.Byte_Seq (Inner_Buf));
      Sanitize_Bytes (Seed_X);
      Sanitize_Bytes (SK_X);
   end Encode_PKCS8_MLDSA;

   --  Build SubjectPublicKeyInfo DER
   procedure Build_SPKI
     (Algo_OIDs : X509.Byte_Seq;  --  pre-built AlgorithmIdentifier content
      PubKey    : X509.Byte_Seq;
      SPKI_DER  : out X509.Byte_Seq;
      SPKI_Len  : out X509.N32)
   is
      Buf : DER_Buffer := (others => 0);
      Pos : X509.N32 := 0;
      Outer, Algo : X509.N32;
   begin
      SPKI_DER := (others => 0);

      Start_Sequence (Buf, Pos, Outer);
      --  AlgorithmIdentifier is passed as pre-built content
      Put_Bytes (Buf, Pos, Algo_OIDs);
      --  Public key as BIT STRING
      Put_Bit_String (Buf, Pos, PubKey);
      End_Sequence (Buf, Pos, Outer);

      SPKI_Len := Pos;
      SPKI_DER (0 .. Pos - 1) := X509.Byte_Seq (Buf (0 .. Pos - 1));
   end Build_SPKI;

   --  Build the AlgorithmIdentifier SEQUENCE for a given algorithm
   procedure Build_Algo_Id
     (Algo     : Key_Algorithm;
      Algo_DER : out X509.Byte_Seq;
      Algo_Len : out X509.N32)
   is
      Buf : DER_Buffer := (others => 0);
      Pos : X509.N32 := 0;
      Seq : X509.N32;
   begin
      Algo_DER := (others => 0);
      Start_Sequence (Buf, Pos, Seq);
      case Algo is
         when Algo_Ed25519 =>
            Put_OID (Buf, Pos, X509.Byte_Seq (OID_Ed25519));
         when Algo_P256 =>
            Put_OID (Buf, Pos, X509.Byte_Seq (OID_EC_Public_Key));
            Put_OID (Buf, Pos, X509.Byte_Seq (OID_Secp256r1));
         when Algo_P384 =>
            Put_OID (Buf, Pos, X509.Byte_Seq (OID_EC_Public_Key));
            Put_OID (Buf, Pos, X509.Byte_Seq (OID_Secp384r1));
         when Algo_MLDSA44 =>
            Put_OID (Buf, Pos, X509.Byte_Seq (OID_ML_DSA_44));
         when Algo_MLDSA65 =>
            Put_OID (Buf, Pos, X509.Byte_Seq (OID_ML_DSA_65));
         when Algo_MLDSA87 =>
            Put_OID (Buf, Pos, X509.Byte_Seq (OID_ML_DSA_87));
      end case;
      End_Sequence (Buf, Pos, Seq);

      Algo_Len := Pos;
      Algo_DER (0 .. Pos - 1) := X509.Byte_Seq (Buf (0 .. Pos - 1));
   end Build_Algo_Id;

   procedure Generate_Key
     (Algo      : Key_Algorithm;
      Priv_DER  : out X509.Byte_Seq;
      Priv_Len  : out X509.N32;
      SPKI_DER  : out X509.Byte_Seq;
      SPKI_Len  : out X509.N32;
      OK        : out Boolean;
      Format    : MLDSA_Key_Format := Format_Seed)
   is
   begin
      Priv_DER := (others => 0);
      Priv_Len := 0;
      SPKI_DER := (others => 0);
      SPKI_Len := 0;
      OK := False;

      Ensure_Entropy;
      if not Entropy_Ready then return; end if;

      case Algo is
         when Algo_Ed25519 =>
            declare
               Seed : Bytes_32;
               SK   : SPARKNaCl.Sign.Signing_SK;
               PK   : SPARKNaCl.Sign.Signing_PK;
               PK_Bytes : Bytes_32;
               Seed_X : X509.Byte_Seq (0 .. 31);
               Algo_Id : X509.Byte_Seq (0 .. 255) := (others => 0);
               Algo_Id_Len : X509.N32;
               Rand_OK : Boolean;
            begin
               Get_Random_Bytes (Seed_X, Rand_OK);
               if not Rand_OK then
                  return;
               end if;
               for I in N32 range 0 .. 31 loop
                  Seed (I) := Byte (Seed_X (X509.N32 (I)));
               end loop;
               Sanitize_Bytes (Seed_X);

               SPARKNaCl.Sign.Keypair (Seed, PK, SK);
               PK_Bytes := SPARKNaCl.Sign.Serialize (PK);

               --  FIPS 140-3 IG 10.3.A Pairwise Consistency Test (Ed25519)
               declare
                  PCT_Msg : constant Byte_Seq (0 .. 11) :=
                    (16#53#, 16#50#, 16#41#, 16#52#, 16#4B#, 16#54#,
                     16#4C#, 16#53#, 16#2D#, 16#50#, 16#43#, 16#54#);
                  SM      : Byte_Seq (0 .. 63 + PCT_Msg'Length);
                  M_Out   : Byte_Seq (0 .. 63 + PCT_Msg'Length);
                  M_Len   : SPARKNaCl.I32;
                  PCT_OK  : Boolean;
               begin
                  SPARKNaCl.Sign.Sign (SM, PCT_Msg, SK);
                  SPARKTLSCrypto.Ed25519.Open (M_Out, PCT_OK, M_Len, SM, PK_Bytes);
                  if not PCT_OK or else M_Len /= PCT_Msg'Length then
                     SPARKNaCl.Sanitize (Seed);
                     SPARKNaCl.Sign.Sanitize (SK);
                     return;
                  end if;
               end;

               Encode_PKCS8_Ed25519 (Seed, Priv_DER, Priv_Len);
               SPARKNaCl.Sanitize (Seed);
               SPARKNaCl.Sign.Sanitize (SK);

               --  SPKI for Ed25519: SEQUENCE { SEQUENCE { OID }, BIT STRING { pk } }
               declare
                  PK_X : X509.Byte_Seq (0 .. 31);
               begin
                  for I in N32 range 0 .. 31 loop
                     PK_X (X509.N32 (I)) := X509.Byte (PK_Bytes (I));
                  end loop;
                  Build_Algo_Id (Algo_Ed25519, Algo_Id, Algo_Id_Len);
                  Build_SPKI (Algo_Id (0 .. Algo_Id_Len - 1),
                              PK_X, SPKI_DER, SPKI_Len);
               end;
               OK := True;
            end;

         when Algo_P256 =>
            declare
               use SPARKTLSCrypto.P256.Point;
               Scalar_X : X509.Byte_Seq (0 .. 31);
               Scalar_N : Byte_Seq (0 .. 31);
               PK_Jac   : P256_Jacobian;
               PK_Enc   : Byte_Seq (0 .. 64);  --  65 bytes uncompressed
               PK_X     : X509.Byte_Seq (0 .. 64);
               Algo_Id : X509.Byte_Seq (0 .. 255) := (others => 0);
               Algo_Id_Len : X509.N32;
               Valid_Scalar : Boolean := False;
            begin
               --  Generate scalar in [1, n-1] for P-256
               for Attempt in 1 .. 100 loop
                  declare
                     Rand_OK : Boolean;
                  begin
                     Get_Random_Bytes (Scalar_X, Rand_OK);
                     if not Rand_OK then
                        return;
                     end if;
                  end;
                  --  Check scalar < n and scalar /= 0
                  declare
                     Less : Boolean := False;
                     Zero : Boolean := True;
                  begin
                     for I in X509.N32 range 0 .. 31 loop
                        if Scalar_X (I) /= 0 then Zero := False; end if;
                        if not Less then
                           if Scalar_X (I) < P256_N (N32 (I)) then
                              Less := True;
                           elsif Scalar_X (I) > P256_N (N32 (I)) then
                              exit;  --  too big, retry
                           end if;
                        end if;
                     end loop;
                     if Less and not Zero then
                        Valid_Scalar := True;
                        exit;
                     end if;
                  end;
               end loop;

               if not Valid_Scalar then return; end if;

               for I in N32 range 0 .. 31 loop
                  Scalar_N (I) := Byte (Scalar_X (X509.N32 (I)));
               end loop;

               declare
                  Blind_X : X509.Byte_Seq (0 .. 39);   --  scalar/coordinate blinding
                  Blind   : Byte_Seq (0 .. 39);
                  Rand_OK : Boolean;
               begin
                  Get_Random_Bytes (Blind_X, Rand_OK);
                  if not Rand_OK then
                     Sanitize_Bytes (Scalar_X);
                     SPARKNaCl.Sanitize (Scalar_N);
                     return;
                  end if;
                  for I in N32 range 0 .. 39 loop
                     Blind (I) := Byte (Blind_X (X509.N32 (I)));
                  end loop;
                  Sanitize_Bytes (Blind_X);
                  P256_Mulgen_Blinded (PK_Jac, Bytes_32 (Scalar_N), Blind);
                  SPARKNaCl.Sanitize (Blind);
               end;
               P256_To_Affine (PK_Jac);
               P256_Encode (PK_Enc, PK_Jac);

               --  FIPS 140-3 IG 10.3.A Pairwise Consistency Test & on-curve check (P-256)
               declare
                  Check_Pt : P256_Jacobian;
                  Valid    : SPARKNaCl.U32;
                  PCT_Hash : constant Bytes_32 :=
                    (0 => 16#53#, 1 => 16#50#, 2 => 16#4B#, others => 16#A5#);
                  PCT_K    : Bytes_32;
                  PCT_R, PCT_S : SPARKTLSCrypto.P256.ECDSA.ECDSA_Sig_Half;
                  Blind_X  : X509.Byte_Seq (0 .. 39);
                  Blind    : Byte_Seq (0 .. 39);
                  K_OK, B_OK, Sig_OK : Boolean := False;
               begin
                  P256_Decode (Check_Pt, PK_Enc, Valid);
                  if Valid = 0 then
                     Sanitize_Bytes (Scalar_X);
                     SPARKNaCl.Sanitize (Scalar_N);
                     return;
                  end if;
                  SPARKTLSCrypto.RFC6979.Derive_K_P256
                    (Bytes_32 (Scalar_N), PCT_Hash, PCT_K, K_OK);
                  if K_OK then
                     Get_Random_Bytes (Blind_X, B_OK);
                  end if;
                  if not (K_OK and B_OK) then
                     SPARKNaCl.Sanitize (PCT_K);
                     Sanitize_Bytes (Blind_X);
                     Sanitize_Bytes (Scalar_X);
                     SPARKNaCl.Sanitize (Scalar_N);
                     return;
                  end if;
                  for I in N32 range 0 .. 39 loop
                     Blind (I) := Byte (Blind_X (X509.N32 (I)));
                  end loop;
                  Sanitize_Bytes (Blind_X);
                  SPARKTLSCrypto.P256.ECDSA.Sign
                    (PCT_Hash, Scalar_N, Byte_Seq (PCT_K), Blind, PCT_R, PCT_S, Sig_OK);
                  SPARKNaCl.Sanitize (PCT_K);
                  SPARKNaCl.Sanitize (Blind);
                  if not Sig_OK
                    or else not SPARKTLSCrypto.P256.ECDSA.Verify
                                  (PCT_Hash, PK_Enc (1 .. 32), PK_Enc (33 .. 64), PCT_R, PCT_S)
                  then
                     Sanitize_Bytes (Scalar_X);
                     SPARKNaCl.Sanitize (Scalar_N);
                     return;
                  end if;
               end;

               for I in X509.N32 range 0 .. 64 loop
                  PK_X (I) := X509.Byte (PK_Enc (N32 (I)));
               end loop;

               Encode_PKCS8_EC (Scalar_X, PK_X,
                                X509.Byte_Seq (OID_Secp256r1),
                                Priv_DER, Priv_Len);
               Sanitize_Bytes (Scalar_X);
               SPARKNaCl.Sanitize (Scalar_N);

               Build_Algo_Id (Algo_P256, Algo_Id, Algo_Id_Len);
               Build_SPKI (Algo_Id (0 .. Algo_Id_Len - 1),
                           PK_X, SPKI_DER, SPKI_Len);
               OK := True;
            end;

         when Algo_P384 =>
            declare
               --  P-384 curve order n
               P384_N : constant Byte_Seq (0 .. 47) :=
                 (16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
                  16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
                  16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
                  16#C7#, 16#63#, 16#4D#, 16#81#, 16#F4#, 16#37#, 16#2D#, 16#DF#,
                  16#58#, 16#1A#, 16#0D#, 16#B2#, 16#48#, 16#B0#, 16#A7#, 16#7A#,
                  16#EC#, 16#EC#, 16#19#, 16#6A#, 16#CC#, 16#C5#, 16#29#, 16#73#);
               Scalar_X : X509.Byte_Seq (0 .. 47);
               Scalar_N : Byte_Seq (0 .. 47);
               PK_Enc   : Byte_Seq (0 .. 96);  --  97 bytes uncompressed
               PK_X     : X509.Byte_Seq (0 .. 96);
               Algo_Id : X509.Byte_Seq (0 .. 255) := (others => 0);
               Algo_Id_Len : X509.N32;
               Valid_Scalar : Boolean := False;
            begin
               --  Generate scalar in [1, n-1] for P-384
               for Attempt in 1 .. 100 loop
                  declare
                     Rand_OK : Boolean;
                  begin
                     Get_Random_Bytes (Scalar_X, Rand_OK);
                     if not Rand_OK then
                        return;
                     end if;
                  end;
                  declare
                     Less : Boolean := False;
                     Zero : Boolean := True;
                  begin
                     for I in X509.N32 range 0 .. 47 loop
                        if Scalar_X (I) /= 0 then Zero := False; end if;
                        if not Less then
                           if Scalar_X (I) < P384_N (N32 (I)) then
                              Less := True;
                           elsif Scalar_X (I) > P384_N (N32 (I)) then
                              exit;
                           end if;
                        end if;
                     end loop;
                     if Less and not Zero then
                        Valid_Scalar := True;
                        exit;
                     end if;
                  end;
               end loop;

               if not Valid_Scalar then return; end if;

               for I in N32 range 0 .. 47 loop
                  Scalar_N (I) := Byte (Scalar_X (X509.N32 (I)));
               end loop;

               declare
                  Blind_X : X509.Byte_Seq (0 .. 55);   --  scalar/coordinate blinding
                  Blind   : Byte_Seq (0 .. 55);
                  Rand_OK : Boolean;
               begin
                  Get_Random_Bytes (Blind_X, Rand_OK);
                  if not Rand_OK then
                     Sanitize_Bytes (Scalar_X);
                     SPARKNaCl.Sanitize (Scalar_N);
                     return;
                  end if;
                  for I in N32 range 0 .. 55 loop
                     Blind (I) := Byte (Blind_X (X509.N32 (I)));
                  end loop;
                  Sanitize_Bytes (Blind_X);
                  SPARKTLSCrypto.P384.Point.P384_Mulgen_Blinded (PK_Enc, Scalar_N, Blind);
                  SPARKNaCl.Sanitize (Blind);
               end;

               --  FIPS 140-3 IG 10.3.A Pairwise Consistency Test & on-curve check (P-384)
               declare
                  use type SPARKTLSCrypto.BigNat64.Word;
                  PCT_Hash : constant Bytes_48 :=
                    (0 => 16#53#, 1 => 16#50#, 2 => 16#4B#, others => 16#5A#);
                  PCT_K    : Bytes_48;
                  PCT_R, PCT_S : Byte_Seq (0 .. 47);
                  Blind_X  : X509.Byte_Seq (0 .. 55);
                  Blind    : Byte_Seq (0 .. 55);
                  K_OK, B_OK, Sig_OK : Boolean := False;
               begin
                  if SPARKTLSCrypto.P384.Point.P384_Public_Key_Valid_Mask
                       (PK_Enc (1 .. 48), PK_Enc (49 .. 96)) = 0
                  then
                     Sanitize_Bytes (Scalar_X);
                     SPARKNaCl.Sanitize (Scalar_N);
                     return;
                  end if;
                  SPARKTLSCrypto.RFC6979.Derive_K_P384
                    (Bytes_48 (Scalar_N), PCT_Hash, PCT_K, K_OK);
                  if K_OK then
                     Get_Random_Bytes (Blind_X, B_OK);
                  end if;
                  if not (K_OK and B_OK) then
                     SPARKNaCl.Sanitize (PCT_K);
                     Sanitize_Bytes (Blind_X);
                     Sanitize_Bytes (Scalar_X);
                     SPARKNaCl.Sanitize (Scalar_N);
                     return;
                  end if;
                  for I in N32 range 0 .. 55 loop
                     Blind (I) := Byte (Blind_X (X509.N32 (I)));
                  end loop;
                  Sanitize_Bytes (Blind_X);
                  SPARKTLSCrypto.P384.ECDSA.Sign
                    (PCT_Hash, Scalar_N, Byte_Seq (PCT_K), Blind, PCT_R, PCT_S, Sig_OK);
                  SPARKNaCl.Sanitize (PCT_K);
                  SPARKNaCl.Sanitize (Blind);
                  if not Sig_OK
                    or else not SPARKTLSCrypto.P384.ECDSA.Verify
                                  (PCT_Hash, PK_Enc (1 .. 48), PK_Enc (49 .. 96), PCT_R, PCT_S)
                  then
                     Sanitize_Bytes (Scalar_X);
                     SPARKNaCl.Sanitize (Scalar_N);
                     return;
                  end if;
               end;

               for I in X509.N32 range 0 .. 96 loop
                  PK_X (I) := X509.Byte (PK_Enc (N32 (I)));
               end loop;

               Encode_PKCS8_EC (Scalar_X, PK_X,
                                X509.Byte_Seq (OID_Secp384r1),
                                Priv_DER, Priv_Len);
               Sanitize_Bytes (Scalar_X);
               SPARKNaCl.Sanitize (Scalar_N);

               Build_Algo_Id (Algo_P384, Algo_Id, Algo_Id_Len);
               Build_SPKI (Algo_Id (0 .. Algo_Id_Len - 1),
                           PK_X, SPKI_DER, SPKI_Len);
               OK := True;
            end;

         when Algo_MLDSA44 =>
            declare
               Seed_X      : X509.Byte_Seq (0 .. 31);
               Seed_M      : MLDSA.Bytes_32;
               PK          : MLDSA.ML_DSA_44.Public_Key;
               SK          : MLDSA.ML_DSA_44.Secret_Key;
               PK_X        : X509.Byte_Seq (0 .. X509.N32 (MLDSA.ML_DSA_44.Public_Key_Bytes) - 1);
               Algo_Id     : X509.Byte_Seq (0 .. 63) := (others => 0);
               Algo_Id_Len : X509.N32;
               Rand_OK     : Boolean;
            begin
               Get_Random_Bytes (Seed_X, Rand_OK);
               if not Rand_OK then
                  return;
               end if;
               for I in 0 .. 31 loop
                  Seed_M (MLDSA.I32 (I)) := MLDSA.Byte (Seed_X (X509.N32 (I)));
               end loop;
               Sanitize_Bytes (Seed_X);
               MLDSA.ML_DSA_44.KeyGen_Internal (Seed_M, PK, SK);
               --  FIPS 140-3 IG 10.3.A Pairwise Consistency Test (ML-DSA-44)
               declare
                  PCT_Msg : constant MLDSA.Byte_Seq (0 .. 11) :=
                    (16#53#, 16#50#, 16#41#, 16#52#, 16#4B#, 16#54#,
                     16#4C#, 16#53#, 16#2D#, 16#50#, 16#43#, 16#54#);
                  Zero_Rnd : constant MLDSA.Bytes_32 := (others => 0);
                  PCT_Sig  : MLDSA.ML_DSA_44.Signature;
                  Sig_OK   : Boolean;
               begin
                  MLDSA.ML_DSA_44.Sign
                    (SK, PCT_Msg, MLDSA.ML_DSA_44.Empty_Context, Zero_Rnd, PCT_Sig, Sig_OK);
                  if not Sig_OK
                    or else not MLDSA.ML_DSA_44.Verify
                                  (PK, PCT_Msg, MLDSA.ML_DSA_44.Empty_Context, PCT_Sig)
                  then
                     MLDSA.Sanitize (SK);
                     MLDSA.Sanitize (Seed_M);
                     return;
                  end if;
               end;
               Encode_PKCS8_MLDSA (X509.Byte_Seq (OID_ML_DSA_44), Seed_M, SK, Format, Priv_DER, Priv_Len);
               MLDSA.Sanitize (SK);
               MLDSA.Sanitize (Seed_M);
               for I in PK'Range loop
                  PK_X (X509.N32 (I)) := X509.Byte (PK (I));
               end loop;
               Build_Algo_Id (Algo_MLDSA44, Algo_Id, Algo_Id_Len);
               Build_SPKI (Algo_Id (0 .. Algo_Id_Len - 1), PK_X, SPKI_DER, SPKI_Len);
               OK := True;
            end;

         when Algo_MLDSA65 =>
            declare
               Seed_X      : X509.Byte_Seq (0 .. 31);
               Seed_M      : MLDSA.Bytes_32;
               PK          : MLDSA.ML_DSA_65.Public_Key;
               SK          : MLDSA.ML_DSA_65.Secret_Key;
               PK_X        : X509.Byte_Seq (0 .. X509.N32 (MLDSA.ML_DSA_65.Public_Key_Bytes) - 1);
               Algo_Id     : X509.Byte_Seq (0 .. 63) := (others => 0);
               Algo_Id_Len : X509.N32;
               Rand_OK     : Boolean;
            begin
               Get_Random_Bytes (Seed_X, Rand_OK);
               if not Rand_OK then
                  return;
               end if;
               for I in 0 .. 31 loop
                  Seed_M (MLDSA.I32 (I)) := MLDSA.Byte (Seed_X (X509.N32 (I)));
               end loop;
               Sanitize_Bytes (Seed_X);
               MLDSA.ML_DSA_65.KeyGen_Internal (Seed_M, PK, SK);
               --  FIPS 140-3 IG 10.3.A Pairwise Consistency Test (ML-DSA-65)
               declare
                  PCT_Msg : constant MLDSA.Byte_Seq (0 .. 11) :=
                    (16#53#, 16#50#, 16#41#, 16#52#, 16#4B#, 16#54#,
                     16#4C#, 16#53#, 16#2D#, 16#50#, 16#43#, 16#54#);
                  Zero_Rnd : constant MLDSA.Bytes_32 := (others => 0);
                  PCT_Sig  : MLDSA.ML_DSA_65.Signature;
                  Sig_OK   : Boolean;
               begin
                  MLDSA.ML_DSA_65.Sign
                    (SK, PCT_Msg, MLDSA.ML_DSA_65.Empty_Context, Zero_Rnd, PCT_Sig, Sig_OK);
                  if not Sig_OK
                    or else not MLDSA.ML_DSA_65.Verify
                                  (PK, PCT_Msg, MLDSA.ML_DSA_65.Empty_Context, PCT_Sig)
                  then
                     MLDSA.Sanitize (SK);
                     MLDSA.Sanitize (Seed_M);
                     return;
                  end if;
               end;
               Encode_PKCS8_MLDSA (X509.Byte_Seq (OID_ML_DSA_65), Seed_M, SK, Format, Priv_DER, Priv_Len);
               MLDSA.Sanitize (SK);
               MLDSA.Sanitize (Seed_M);
               for I in PK'Range loop
                  PK_X (X509.N32 (I)) := X509.Byte (PK (I));
               end loop;
               Build_Algo_Id (Algo_MLDSA65, Algo_Id, Algo_Id_Len);
               Build_SPKI (Algo_Id (0 .. Algo_Id_Len - 1), PK_X, SPKI_DER, SPKI_Len);
               OK := True;
            end;

         when Algo_MLDSA87 =>
            declare
               Seed_X      : X509.Byte_Seq (0 .. 31);
               Seed_M      : MLDSA.Bytes_32;
               PK          : MLDSA.ML_DSA_87.Public_Key;
               SK          : MLDSA.ML_DSA_87.Secret_Key;
               PK_X        : X509.Byte_Seq (0 .. X509.N32 (MLDSA.ML_DSA_87.Public_Key_Bytes) - 1);
               Algo_Id     : X509.Byte_Seq (0 .. 63) := (others => 0);
               Algo_Id_Len : X509.N32;
               Rand_OK     : Boolean;
            begin
               Get_Random_Bytes (Seed_X, Rand_OK);
               if not Rand_OK then
                  return;
               end if;
               for I in 0 .. 31 loop
                  Seed_M (MLDSA.I32 (I)) := MLDSA.Byte (Seed_X (X509.N32 (I)));
               end loop;
               Sanitize_Bytes (Seed_X);
               MLDSA.ML_DSA_87.KeyGen_Internal (Seed_M, PK, SK);
               --  FIPS 140-3 IG 10.3.A Pairwise Consistency Test (ML-DSA-87)
               declare
                  PCT_Msg : constant MLDSA.Byte_Seq (0 .. 11) :=
                    (16#53#, 16#50#, 16#41#, 16#52#, 16#4B#, 16#54#,
                     16#4C#, 16#53#, 16#2D#, 16#50#, 16#43#, 16#54#);
                  Zero_Rnd : constant MLDSA.Bytes_32 := (others => 0);
                  PCT_Sig  : MLDSA.ML_DSA_87.Signature;
                  Sig_OK   : Boolean;
               begin
                  MLDSA.ML_DSA_87.Sign
                    (SK, PCT_Msg, MLDSA.ML_DSA_87.Empty_Context, Zero_Rnd, PCT_Sig, Sig_OK);
                  if not Sig_OK
                    or else not MLDSA.ML_DSA_87.Verify
                                  (PK, PCT_Msg, MLDSA.ML_DSA_87.Empty_Context, PCT_Sig)
                  then
                     MLDSA.Sanitize (SK);
                     MLDSA.Sanitize (Seed_M);
                     return;
                  end if;
               end;
               Encode_PKCS8_MLDSA (X509.Byte_Seq (OID_ML_DSA_87), Seed_M, SK, Format, Priv_DER, Priv_Len);
               MLDSA.Sanitize (SK);
               MLDSA.Sanitize (Seed_M);
               for I in PK'Range loop
                  PK_X (X509.N32 (I)) := X509.Byte (PK (I));
               end loop;
               Build_Algo_Id (Algo_MLDSA87, Algo_Id, Algo_Id_Len);
               Build_SPKI (Algo_Id (0 .. Algo_Id_Len - 1), PK_X, SPKI_DER, SPKI_Len);
               OK := True;
            end;
      end case;
   end Generate_Key;

   --  Read a text file into a String
   function Read_Text_File (Path : String) return String is
      use Ada.Text_IO;
      F      : File_Type;
      Result : String (1 .. 65536) := (others => ' ');
      Len    : Natural := 0;
      Line   : String (1 .. 1024);
      Last   : Natural;
   begin
      Open (F, In_File, Path);
      while not End_Of_File (F) loop
         Get_Line (F, Line, Last);
         if Len + Last + 1 <= Result'Last then
            Result (Len + 1 .. Len + Last) := Line (1 .. Last);
            Len := Len + Last;
            Result (Len + 1) := ASCII.LF;
            Len := Len + 1;
         end if;
      end loop;
      Close (F);
      return Result (1 .. Len);
   exception
      when others => return "";
   end Read_Text_File;

   procedure Load_Private_Key_DER
     (DER : X509.Byte_Seq;
      Key : out Private_Key)
   is
      DER_Buf : X509.Byte_Seq (0 .. X509.N32 (SPARKTLS.Max_Cert_DER) - 1) := (others => 0);
      DER_Len : constant X509.N32 := X509.N32 (DER'Length);
   begin
      Key := (others => <>);
      if DER_Len = 0 or else DER_Len > X509.N32 (SPARKTLS.Max_Cert_DER) then
         return;
      end if;
      for I in X509.N32 range 0 .. DER_Len - 1 loop
         DER_Buf (I) := DER (DER'First + I);
      end loop;

      --  Check for ML-DSA-44 / ML-DSA-65 / ML-DSA-87 OID (RFC 9881)
      --  Delegates strict ASN.1 parsing (seed, expandedKey, both) to
      --  SPARKTLS.Credentials.Parsing.Extract_Key.
      declare
         Extracted : Byte_Seq (0 .. 4895) := (others => 0);
         Ext_Len   : N32 := 0;
         Ext_OK    : Boolean := False;
      begin
         SPARKTLS.Credentials.Parsing.Extract_Key
           (DER_Buf, DER_Len, Extracted, Ext_Len, Ext_OK);
         if Ext_OK and then Ext_Len in 2560 | 4032 | 4896 then
            declare
               Algo_Id     : X509.Byte_Seq (0 .. 63) := (others => 0);
               Algo_Id_Len : X509.N32;
               Derive_OK   : Boolean := False;
            begin
               Key.Raw (0 .. Ext_Len - 1) := Extracted (0 .. Ext_Len - 1);
               Key.Raw_Len := Ext_Len;
               if Ext_Len = 2560 then
                  declare
                     SK_M : MLDSA.ML_DSA_44.Secret_Key;
                     PK_M : MLDSA.ML_DSA_44.Public_Key;
                     PK_X : X509.Byte_Seq (0 .. X509.N32 (MLDSA.ML_DSA_44.Public_Key_Bytes) - 1);
                  begin
                     for I in SK_M'Range loop
                        SK_M (I) := MLDSA.Byte (Extracted (N32 (I)));
                     end loop;
                     MLDSA.ML_DSA_44.Derive_Public_Key (SK_M, PK_M, Derive_OK);
                     MLDSA.Sanitize (SK_M);
                     if Derive_OK then
                        Key.Algo := Algo_MLDSA44;
                        for I in PK_M'Range loop
                           PK_X (X509.N32 (I)) := X509.Byte (PK_M (I));
                        end loop;
                        Build_Algo_Id (Algo_MLDSA44, Algo_Id, Algo_Id_Len);
                        Build_SPKI (Algo_Id (0 .. Algo_Id_Len - 1), PK_X, Key.SPKI, Key.SPKI_Len);
                        Key.Valid := True;
                     end if;
                  end;
               elsif Ext_Len = 4032 then
                  declare
                     SK_M : MLDSA.ML_DSA_65.Secret_Key;
                     PK_M : MLDSA.ML_DSA_65.Public_Key;
                     PK_X : X509.Byte_Seq (0 .. X509.N32 (MLDSA.ML_DSA_65.Public_Key_Bytes) - 1);
                  begin
                     for I in SK_M'Range loop
                        SK_M (I) := MLDSA.Byte (Extracted (N32 (I)));
                     end loop;
                     MLDSA.ML_DSA_65.Derive_Public_Key (SK_M, PK_M, Derive_OK);
                     MLDSA.Sanitize (SK_M);
                     if Derive_OK then
                        Key.Algo := Algo_MLDSA65;
                        for I in PK_M'Range loop
                           PK_X (X509.N32 (I)) := X509.Byte (PK_M (I));
                        end loop;
                        Build_Algo_Id (Algo_MLDSA65, Algo_Id, Algo_Id_Len);
                        Build_SPKI (Algo_Id (0 .. Algo_Id_Len - 1), PK_X, Key.SPKI, Key.SPKI_Len);
                        Key.Valid := True;
                     end if;
                  end;
               else
                  declare
                     SK_M : MLDSA.ML_DSA_87.Secret_Key;
                     PK_M : MLDSA.ML_DSA_87.Public_Key;
                     PK_X : X509.Byte_Seq (0 .. X509.N32 (MLDSA.ML_DSA_87.Public_Key_Bytes) - 1);
                  begin
                     for I in SK_M'Range loop
                        SK_M (I) := MLDSA.Byte (Extracted (N32 (I)));
                     end loop;
                     MLDSA.ML_DSA_87.Derive_Public_Key (SK_M, PK_M, Derive_OK);
                     MLDSA.Sanitize (SK_M);
                     if Derive_OK then
                        Key.Algo := Algo_MLDSA87;
                        for I in PK_M'Range loop
                           PK_X (X509.N32 (I)) := X509.Byte (PK_M (I));
                        end loop;
                        Build_Algo_Id (Algo_MLDSA87, Algo_Id, Algo_Id_Len);
                        Build_SPKI (Algo_Id (0 .. Algo_Id_Len - 1), PK_X, Key.SPKI, Key.SPKI_Len);
                        Key.Valid := True;
                     end if;
                  end;
               end if;
            end;
            SPARKNaCl.Sanitize (Extracted);
            Sanitize_Bytes (DER_Buf);
            if not Key.Valid then
               Sanitize (Key);
            end if;
            return;
         end if;
         SPARKNaCl.Sanitize (Extracted);
      end;

      --  Check for Ed25519 OID: 06 03 2B 65 70
      if DER_Len >= 48
         and then DER_Buf (7) = 16#06#
         and then DER_Buf (8) = 16#03#
         and then DER_Buf (9) = 16#2B#
         and then DER_Buf (10) = 16#65#
         and then DER_Buf (11) = 16#70#
      then
         declare
            Seed : Bytes_32;
            SK   : SPARKNaCl.Sign.Signing_SK;
            PK   : SPARKNaCl.Sign.Signing_PK;
            Full : Bytes_64;
            PK_Bytes : Bytes_32;
            PK_X     : X509.Byte_Seq (0 .. 31);
            Algo_Id  : X509.Byte_Seq (0 .. 255) := (others => 0);
            Algo_Id_Len : X509.N32;
         begin
            for I in N32 range 0 .. 31 loop
               Seed (I) := Byte (DER_Buf (16 + X509.N32 (I)));
            end loop;
            SPARKNaCl.Sign.Keypair (Seed, PK, SK);
            Full := SPARKNaCl.Sign.Serialize (SK);
            PK_Bytes := SPARKNaCl.Sign.Serialize (PK);
            SPARKNaCl.Sanitize (Seed);
            SPARKNaCl.Sign.Sanitize (SK);

            Key.Algo := Algo_Ed25519;
            Key.Raw_Len := 64;
            for I in N32 range 0 .. 63 loop
               Key.Raw (I) := Full (I);
            end loop;
            SPARKNaCl.Sanitize (Full);

            for I in N32 range 0 .. 31 loop
               PK_X (X509.N32 (I)) := X509.Byte (PK_Bytes (I));
            end loop;
            Build_Algo_Id (Algo_Ed25519, Algo_Id, Algo_Id_Len);
            Build_SPKI (Algo_Id (0 .. Algo_Id_Len - 1),
                        PK_X, Key.SPKI, Key.SPKI_Len);
            Key.Valid := True;
         end;
         Sanitize_Bytes (DER_Buf);
         return;
      end if;

      --  Check for P-256 OID: 2A 86 48 CE 3D 03 01 07
      declare
         P256_OID : constant X509.Byte_Seq (0 .. 7) :=
           (16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#03#, 16#01#, 16#07#);
      begin
         if DER_Len >= 42 then
            for Start in X509.N32 range 0 .. DER_Len - 8 loop
               if DER_Buf (Start .. Start + 7) = P256_OID then
                  for J in Start + 8 .. DER_Len - 34 loop
                     if DER_Buf (J) = 16#04# and then DER_Buf (J + 1) = 16#20# then
                        declare
                           use SPARKTLSCrypto.P256.Point;
                           Scalar_N : Byte_Seq (0 .. 31);
                           PK_Jac   : P256_Jacobian;
                           PK_Enc   : Byte_Seq (0 .. 64);
                           PK_X     : X509.Byte_Seq (0 .. 64);
                           Algo_Id  : X509.Byte_Seq (0 .. 255) := (others => 0);
                           Algo_Id_Len : X509.N32;
                           Blind_X  : X509.Byte_Seq (0 .. 39);
                           Blind    : Byte_Seq (0 .. 39);
                           Rand_OK  : Boolean;
                        begin
                           Ensure_Entropy;
                           Get_Random_Bytes (Blind_X, Rand_OK);
                           if not Rand_OK then
                              Sanitize_Bytes (DER_Buf);
                              return;
                           end if;
                           for I in N32 range 0 .. 39 loop
                              Blind (I) := Byte (Blind_X (X509.N32 (I)));
                           end loop;
                           Sanitize_Bytes (Blind_X);

                           Key.Algo := Algo_P256;
                           Key.Raw_Len := 32;
                           for K in N32 range 0 .. 31 loop
                              Key.Raw (K) := Byte (DER_Buf (J + 2 + X509.N32 (K)));
                              Scalar_N (K) := Byte (DER_Buf (J + 2 + X509.N32 (K)));
                           end loop;
                           P256_Mulgen_Blinded (PK_Jac, Bytes_32 (Scalar_N), Blind);
                           SPARKNaCl.Sanitize (Blind);
                           SPARKNaCl.Sanitize (Scalar_N);
                           P256_To_Affine (PK_Jac);
                           P256_Encode (PK_Enc, PK_Jac);

                           for K in X509.N32 range 0 .. 64 loop
                              PK_X (K) := X509.Byte (PK_Enc (N32 (K)));
                           end loop;

                           Build_Algo_Id (Algo_P256, Algo_Id, Algo_Id_Len);
                           Build_SPKI (Algo_Id (0 .. Algo_Id_Len - 1),
                                       PK_X, Key.SPKI, Key.SPKI_Len);
                           Key.Valid := True;
                        end;
                        Sanitize_Bytes (DER_Buf);
                        return;
                     end if;
                  end loop;
               end if;
            end loop;
         end if;
      end;

      --  Check for P-384 OID: 2B 81 04 00 22
      declare
         P384_OID : constant X509.Byte_Seq (0 .. 4) :=
           (16#2B#, 16#81#, 16#04#, 16#00#, 16#22#);
      begin
         if DER_Len >= 55 then
            for Start in X509.N32 range 0 .. DER_Len - 5 loop
               if DER_Buf (Start .. Start + 4) = P384_OID then
                  for J in Start + 5 .. DER_Len - 50 loop
                     if DER_Buf (J) = 16#04# and then DER_Buf (J + 1) = 16#30# then
                        declare
                           Scalar_N : Byte_Seq (0 .. 47);
                           PK_Enc   : Byte_Seq (0 .. 96);
                           PK_X     : X509.Byte_Seq (0 .. 96);
                           Algo_Id  : X509.Byte_Seq (0 .. 255) := (others => 0);
                           Algo_Id_Len : X509.N32;
                           Blind_X  : X509.Byte_Seq (0 .. 55);
                           Blind    : Byte_Seq (0 .. 55);
                           Rand_OK  : Boolean;
                        begin
                           Ensure_Entropy;
                           Get_Random_Bytes (Blind_X, Rand_OK);
                           if not Rand_OK then
                              Sanitize_Bytes (DER_Buf);
                              return;
                           end if;
                           for I in N32 range 0 .. 55 loop
                              Blind (I) := Byte (Blind_X (X509.N32 (I)));
                           end loop;
                           Sanitize_Bytes (Blind_X);

                           Key.Algo := Algo_P384;
                           Key.Raw_Len := 48;
                           for K in N32 range 0 .. 47 loop
                              Key.Raw (K) := Byte (DER_Buf (J + 2 + X509.N32 (K)));
                              Scalar_N (K) := Byte (DER_Buf (J + 2 + X509.N32 (K)));
                           end loop;
                           SPARKTLSCrypto.P384.Point.P384_Mulgen_Blinded (PK_Enc, Scalar_N, Blind);
                           SPARKNaCl.Sanitize (Blind);
                           SPARKNaCl.Sanitize (Scalar_N);

                           for K in X509.N32 range 0 .. 96 loop
                              PK_X (K) := X509.Byte (PK_Enc (N32 (K)));
                           end loop;

                           Build_Algo_Id (Algo_P384, Algo_Id, Algo_Id_Len);
                           Build_SPKI (Algo_Id (0 .. Algo_Id_Len - 1),
                                       PK_X, Key.SPKI, Key.SPKI_Len);
                           Key.Valid := True;
                        end;
                        Sanitize_Bytes (DER_Buf);
                        return;
                     end if;
                  end loop;
               end if;
            end loop;
         end if;
      end;

      Sanitize_Bytes (DER_Buf);
   end Load_Private_Key_DER;

   procedure Load_Private_Key
     (Path : String;
      Key  : out Private_Key)
   is
      use SPARKTLS.PEM;
      Text : String := Read_Text_File (Path);
      R    : Decode_Result;
   begin
      Key := (others => <>);

      if Text'Length = 0 then return; end if;

      Decode (Text, R);
      Sanitize_String (Text);
      if not R.OK or else R.Label /= Label_Private_Key then
         Sanitize_Bytes (R.DER);
         return;
      end if;

      Load_Private_Key_DER (R.DER (0 .. R.DER_Len - 1), Key);
      Sanitize_Bytes (R.DER);
   end Load_Private_Key;

end Key_Util;
