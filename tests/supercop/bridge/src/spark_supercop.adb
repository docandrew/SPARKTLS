with Interfaces; use Interfaces;

with MLDSA;
with MLDSA.ML_DSA_44;
with MLDSA.ML_DSA_65;
with MLDSA.ML_DSA_87;

with MLKEM;
with MLKEM.ML_KEM_768;
with MLKEM.ML_KEM_1024;

with SPARKNaCl;
with SPARKNaCl.AES;
with SPARKNaCl.Core;
with SPARKNaCl.Hashing;
with SPARKNaCl.Hashing.RFSB509;
with SPARKNaCl.Hashing.SHA256;
with SPARKNaCl.Hashing.SHA384;
with SPARKNaCl.Hashing.SHA512;
with SPARKNaCl.MAC;
with SPARKNaCl.Scalar;
with SPARKNaCl.Secretbox;
with SPARKNaCl.Sign;
with SPARKNaCl.Stream;

with SPARKTLSCrypto.AES_GCM;
with SPARKTLSCrypto.Ed25519;
with SPARKTLSCrypto.Hashing.SHA1;
with SPARKTLSCrypto.Hashing.SHA256;
with SPARKTLSCrypto.Hashing.SHA384;
with SPARKTLSCrypto.Hashing.SHA512;
with SPARKTLSCrypto.MAC;
with SPARKTLSCrypto.P256;
with SPARKTLSCrypto.P256.Point;
with SPARKTLSCrypto.Poly1305;
with SPARKTLSCrypto.X25519;

package body Spark_Supercop is

   use type SPARKNaCl.N32;
   use type SPARKNaCl.I32;
   use type MLDSA.I32;

   Empty_NaCl  : constant SPARKNaCl.Byte_Seq (0 .. -1) := (others => 0);
   Empty_MLDSA : constant MLDSA.Byte_Seq (0 .. -1)     := (others => 0);

   ----------------------------------------------------------------------------
   --  SPARKMLDSA
   ----------------------------------------------------------------------------
   procedure SC_MLDSA44_KeyGen
     (PK : System.Address; SK : System.Address; Xi : System.Address)
   is
      PK_A : MLDSA.ML_DSA_44.Public_Key with Import, Address => PK;
      SK_A : MLDSA.ML_DSA_44.Secret_Key with Import, Address => SK;
      Xi_A : MLDSA.Bytes_32             with Import, Address => Xi;
   begin
      MLDSA.ML_DSA_44.KeyGen_Internal (Xi_A, PK_A, SK_A);
   end SC_MLDSA44_KeyGen;

   function SC_MLDSA44_Sign
     (Sig  : System.Address;
      M    : System.Address;
      MLen : unsigned_long_long;
      SK   : System.Address;
      Rnd  : System.Address) return int
   is
      Sig_A : MLDSA.ML_DSA_44.Signature  with Import, Address => Sig;
      SK_A  : MLDSA.ML_DSA_44.Secret_Key with Import, Address => SK;
      Rnd_A : MLDSA.Bytes_32             with Import, Address => Rnd;
      OK    : Boolean;
   begin
      if MLen = 0 then
         MLDSA.ML_DSA_44.Sign
           (SK_A, Empty_MLDSA, MLDSA.ML_DSA_44.Empty_Context, Rnd_A, Sig_A, OK);
      else
         declare
            M_A : MLDSA.Byte_Seq (0 .. MLDSA.N32 (MLen) - 1) with Import, Address => M;
         begin
            MLDSA.ML_DSA_44.Sign
              (SK_A, M_A, MLDSA.ML_DSA_44.Empty_Context, Rnd_A, Sig_A, OK);
         end;
      end if;
      return (if OK then 0 else -1);
   end SC_MLDSA44_Sign;

   function SC_MLDSA44_Verify
     (M    : System.Address;
      MLen : unsigned_long_long;
      Sig  : System.Address;
      PK   : System.Address) return int
   is
      Sig_A : MLDSA.ML_DSA_44.Signature  with Import, Address => Sig;
      PK_A  : MLDSA.ML_DSA_44.Public_Key with Import, Address => PK;
      OK    : Boolean;
   begin
      if MLen = 0 then
         OK := MLDSA.ML_DSA_44.Verify
           (PK_A, Empty_MLDSA, MLDSA.ML_DSA_44.Empty_Context, Sig_A);
      else
         declare
            M_A : MLDSA.Byte_Seq (0 .. MLDSA.N32 (MLen) - 1) with Import, Address => M;
         begin
            OK := MLDSA.ML_DSA_44.Verify
              (PK_A, M_A, MLDSA.ML_DSA_44.Empty_Context, Sig_A);
         end;
      end if;
      return (if OK then 0 else -1);
   end SC_MLDSA44_Verify;

   procedure SC_MLDSA65_KeyGen
     (PK : System.Address; SK : System.Address; Xi : System.Address)
   is
      PK_A : MLDSA.ML_DSA_65.Public_Key with Import, Address => PK;
      SK_A : MLDSA.ML_DSA_65.Secret_Key with Import, Address => SK;
      Xi_A : MLDSA.Bytes_32             with Import, Address => Xi;
   begin
      MLDSA.ML_DSA_65.KeyGen_Internal (Xi_A, PK_A, SK_A);
   end SC_MLDSA65_KeyGen;

   function SC_MLDSA65_Sign
     (Sig  : System.Address;
      M    : System.Address;
      MLen : unsigned_long_long;
      SK   : System.Address;
      Rnd  : System.Address) return int
   is
      Sig_A : MLDSA.ML_DSA_65.Signature  with Import, Address => Sig;
      SK_A  : MLDSA.ML_DSA_65.Secret_Key with Import, Address => SK;
      Rnd_A : MLDSA.Bytes_32             with Import, Address => Rnd;
      OK    : Boolean;
   begin
      if MLen = 0 then
         MLDSA.ML_DSA_65.Sign
           (SK_A, Empty_MLDSA, MLDSA.ML_DSA_65.Empty_Context, Rnd_A, Sig_A, OK);
      else
         declare
            M_A : MLDSA.Byte_Seq (0 .. MLDSA.N32 (MLen) - 1) with Import, Address => M;
         begin
            MLDSA.ML_DSA_65.Sign
              (SK_A, M_A, MLDSA.ML_DSA_65.Empty_Context, Rnd_A, Sig_A, OK);
         end;
      end if;
      return (if OK then 0 else -1);
   end SC_MLDSA65_Sign;

   function SC_MLDSA65_Verify
     (M    : System.Address;
      MLen : unsigned_long_long;
      Sig  : System.Address;
      PK   : System.Address) return int
   is
      Sig_A : MLDSA.ML_DSA_65.Signature  with Import, Address => Sig;
      PK_A  : MLDSA.ML_DSA_65.Public_Key with Import, Address => PK;
      OK    : Boolean;
   begin
      if MLen = 0 then
         OK := MLDSA.ML_DSA_65.Verify
           (PK_A, Empty_MLDSA, MLDSA.ML_DSA_65.Empty_Context, Sig_A);
      else
         declare
            M_A : MLDSA.Byte_Seq (0 .. MLDSA.N32 (MLen) - 1) with Import, Address => M;
         begin
            OK := MLDSA.ML_DSA_65.Verify
              (PK_A, M_A, MLDSA.ML_DSA_65.Empty_Context, Sig_A);
         end;
      end if;
      return (if OK then 0 else -1);
   end SC_MLDSA65_Verify;

   procedure SC_MLDSA87_KeyGen
     (PK : System.Address; SK : System.Address; Xi : System.Address)
   is
      PK_A : MLDSA.ML_DSA_87.Public_Key with Import, Address => PK;
      SK_A : MLDSA.ML_DSA_87.Secret_Key with Import, Address => SK;
      Xi_A : MLDSA.Bytes_32             with Import, Address => Xi;
   begin
      MLDSA.ML_DSA_87.KeyGen_Internal (Xi_A, PK_A, SK_A);
   end SC_MLDSA87_KeyGen;

   function SC_MLDSA87_Sign
     (Sig  : System.Address;
      M    : System.Address;
      MLen : unsigned_long_long;
      SK   : System.Address;
      Rnd  : System.Address) return int
   is
      Sig_A : MLDSA.ML_DSA_87.Signature  with Import, Address => Sig;
      SK_A  : MLDSA.ML_DSA_87.Secret_Key with Import, Address => SK;
      Rnd_A : MLDSA.Bytes_32             with Import, Address => Rnd;
      OK    : Boolean;
   begin
      if MLen = 0 then
         MLDSA.ML_DSA_87.Sign
           (SK_A, Empty_MLDSA, MLDSA.ML_DSA_87.Empty_Context, Rnd_A, Sig_A, OK);
      else
         declare
            M_A : MLDSA.Byte_Seq (0 .. MLDSA.N32 (MLen) - 1) with Import, Address => M;
         begin
            MLDSA.ML_DSA_87.Sign
              (SK_A, M_A, MLDSA.ML_DSA_87.Empty_Context, Rnd_A, Sig_A, OK);
         end;
      end if;
      return (if OK then 0 else -1);
   end SC_MLDSA87_Sign;

   function SC_MLDSA87_Verify
     (M    : System.Address;
      MLen : unsigned_long_long;
      Sig  : System.Address;
      PK   : System.Address) return int
   is
      Sig_A : MLDSA.ML_DSA_87.Signature  with Import, Address => Sig;
      PK_A  : MLDSA.ML_DSA_87.Public_Key with Import, Address => PK;
      OK    : Boolean;
   begin
      if MLen = 0 then
         OK := MLDSA.ML_DSA_87.Verify
           (PK_A, Empty_MLDSA, MLDSA.ML_DSA_87.Empty_Context, Sig_A);
      else
         declare
            M_A : MLDSA.Byte_Seq (0 .. MLDSA.N32 (MLen) - 1) with Import, Address => M;
         begin
            OK := MLDSA.ML_DSA_87.Verify
              (PK_A, M_A, MLDSA.ML_DSA_87.Empty_Context, Sig_A);
         end;
      end if;
      return (if OK then 0 else -1);
   end SC_MLDSA87_Verify;

   ----------------------------------------------------------------------------
   --  SPARKMLKEM
   ----------------------------------------------------------------------------
   procedure SC_MLKEM768_KeyGen
     (PK : System.Address; SK : System.Address;
      D  : System.Address; Z  : System.Address)
   is
      PK_A : MLKEM.ML_KEM_768.MLKEM_Encapsulation_Key with Import, Address => PK;
      SK_A : MLKEM.ML_KEM_768.MLKEM_Decapsulation_Key with Import, Address => SK;
      D_A  : MLKEM.Bytes_32                           with Import, Address => D;
      Z_A  : MLKEM.Bytes_32                           with Import, Address => Z;
      KP   : MLKEM.ML_KEM_768.MLKEM_Key;
   begin
      MLKEM.ML_KEM_768.MLKEM_KeyGen (D_A, Z_A, KP);
      PK_A := KP.EK;
      SK_A := KP.DK;
   end SC_MLKEM768_KeyGen;

   function SC_MLKEM768_Enc
     (CT : System.Address; SS : System.Address;
      PK : System.Address; M  : System.Address) return int
   is
      CT_A : MLKEM.ML_KEM_768.Ciphertext              with Import, Address => CT;
      SS_A : MLKEM.Bytes_32                           with Import, Address => SS;
      PK_A : MLKEM.ML_KEM_768.MLKEM_Encapsulation_Key with Import, Address => PK;
      M_A  : MLKEM.Bytes_32                           with Import, Address => M;
   begin
      if not MLKEM.ML_KEM_768.EK_Valid_For_Encaps (PK_A) then
         return -1;
      end if;
      MLKEM.ML_KEM_768.MLKEM_Encaps (PK_A, M_A, SS_A, CT_A);
      return 0;
   end SC_MLKEM768_Enc;

   function SC_MLKEM768_Dec
     (SS : System.Address; CT : System.Address; SK : System.Address) return int
   is
      SS_A : MLKEM.Bytes_32                           with Import, Address => SS;
      CT_A : MLKEM.ML_KEM_768.Ciphertext              with Import, Address => CT;
      SK_A : MLKEM.ML_KEM_768.MLKEM_Decapsulation_Key with Import, Address => SK;
   begin
      if not MLKEM.ML_KEM_768.DK_Valid_For_Decaps (SK_A) then
         return -1;
      end if;
      MLKEM.ML_KEM_768.MLKEM_Decaps (CT_A, SK_A, SS_A);
      return 0;
   end SC_MLKEM768_Dec;

   procedure SC_MLKEM1024_KeyGen
     (PK : System.Address; SK : System.Address;
      D  : System.Address; Z  : System.Address)
   is
      PK_A : MLKEM.ML_KEM_1024.MLKEM_Encapsulation_Key with Import, Address => PK;
      SK_A : MLKEM.ML_KEM_1024.MLKEM_Decapsulation_Key with Import, Address => SK;
      D_A  : MLKEM.Bytes_32                            with Import, Address => D;
      Z_A  : MLKEM.Bytes_32                            with Import, Address => Z;
      KP   : MLKEM.ML_KEM_1024.MLKEM_Key;
   begin
      MLKEM.ML_KEM_1024.MLKEM_KeyGen (D_A, Z_A, KP);
      PK_A := KP.EK;
      SK_A := KP.DK;
   end SC_MLKEM1024_KeyGen;

   function SC_MLKEM1024_Enc
     (CT : System.Address; SS : System.Address;
      PK : System.Address; M  : System.Address) return int
   is
      CT_A : MLKEM.ML_KEM_1024.Ciphertext              with Import, Address => CT;
      SS_A : MLKEM.Bytes_32                            with Import, Address => SS;
      PK_A : MLKEM.ML_KEM_1024.MLKEM_Encapsulation_Key with Import, Address => PK;
      M_A  : MLKEM.Bytes_32                            with Import, Address => M;
   begin
      if not MLKEM.ML_KEM_1024.EK_Valid_For_Encaps (PK_A) then
         return -1;
      end if;
      MLKEM.ML_KEM_1024.MLKEM_Encaps (PK_A, M_A, SS_A, CT_A);
      return 0;
   end SC_MLKEM1024_Enc;

   function SC_MLKEM1024_Dec
     (SS : System.Address; CT : System.Address; SK : System.Address) return int
   is
      SS_A : MLKEM.Bytes_32                            with Import, Address => SS;
      CT_A : MLKEM.ML_KEM_1024.Ciphertext              with Import, Address => CT;
      SK_A : MLKEM.ML_KEM_1024.MLKEM_Decapsulation_Key with Import, Address => SK;
   begin
      if not MLKEM.ML_KEM_1024.DK_Valid_For_Decaps (SK_A) then
         return -1;
      end if;
      MLKEM.ML_KEM_1024.MLKEM_Decaps (CT_A, SK_A, SS_A);
      return 0;
   end SC_MLKEM1024_Dec;

   ----------------------------------------------------------------------------
   --  SPARKTLSCrypto
   ----------------------------------------------------------------------------
   procedure SC_AES128GCM_Encrypt
     (C     : System.Address;
      Tag   : System.Address;
      M     : System.Address;
      MLen  : unsigned_long_long;
      AD    : System.Address;
      ADLen : unsigned_long_long;
      NPub  : System.Address;
      K     : System.Address)
   is
      Tag_A  : SPARKNaCl.Bytes_16 with Import, Address => Tag;
      NPub_A : SPARKNaCl.Bytes_12 with Import, Address => NPub;
      K_A    : SPARKNaCl.Bytes_16 with Import, Address => K;
      Key    : SPARKNaCl.AES.AES128_Key;
      Ctx    : SPARKTLSCrypto.AES_GCM.Prepared_Key;
   begin
      SPARKNaCl.AES.Construct (Key, K_A);
      if MLen = 0 then
         declare
            Dummy : SPARKNaCl.Byte_Seq (0 .. -1);
         begin
            if ADLen = 0 then
               SPARKTLSCrypto.AES_GCM.Encrypt (Dummy, Tag_A, Empty_NaCl, NPub_A, Key, Empty_NaCl);
            else
               declare
                  AD_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (ADLen) - 1)
                    with Import, Address => AD;
               begin
                  SPARKTLSCrypto.AES_GCM.Encrypt (Dummy, Tag_A, Empty_NaCl, NPub_A, Key, AD_A);
               end;
            end if;
         end;
      else
         declare
            C_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1)
              with Import, Address => C;
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1)
              with Import, Address => M;
         begin
            SPARKTLSCrypto.AES_GCM.Prepare_128 (Ctx, Key);
            C_A := M_A;
            if ADLen = 0 then
               SPARKTLSCrypto.AES_GCM.Encrypt_Prepared (C_A, Tag_A, NPub_A, Ctx, Empty_NaCl);
            else
               declare
                  AD_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (ADLen) - 1)
                    with Import, Address => AD;
               begin
                  SPARKTLSCrypto.AES_GCM.Encrypt_Prepared (C_A, Tag_A, NPub_A, Ctx, AD_A);
               end;
            end if;
            SPARKTLSCrypto.AES_GCM.Clear (Ctx);
         end;
      end if;
      SPARKNaCl.AES.Sanitize (Key);
   end SC_AES128GCM_Encrypt;

   function SC_AES128GCM_Decrypt
     (M     : System.Address;
      C     : System.Address;
      CLen  : unsigned_long_long;
      Tag   : System.Address;
      AD    : System.Address;
      ADLen : unsigned_long_long;
      NPub  : System.Address;
      K     : System.Address) return int
   is
      Tag_A  : SPARKNaCl.Bytes_16 with Import, Address => Tag;
      NPub_A : SPARKNaCl.Bytes_12 with Import, Address => NPub;
      K_A    : SPARKNaCl.Bytes_16 with Import, Address => K;
      Key    : SPARKNaCl.AES.AES128_Key;
      Ctx    : SPARKTLSCrypto.AES_GCM.Prepared_Key;
      OK     : Boolean;
   begin
      SPARKNaCl.AES.Construct (Key, K_A);
      SPARKTLSCrypto.AES_GCM.Prepare_128 (Ctx, Key);
      if CLen = 0 then
         declare
            Dummy : SPARKNaCl.Byte_Seq (0 .. -1);
         begin
            if ADLen = 0 then
               SPARKTLSCrypto.AES_GCM.Decrypt_Prepared (Dummy, OK, Tag_A, NPub_A, Ctx, Empty_NaCl);
            else
               declare
                  AD_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (ADLen) - 1)
                    with Import, Address => AD;
               begin
                  SPARKTLSCrypto.AES_GCM.Decrypt_Prepared (Dummy, OK, Tag_A, NPub_A, Ctx, AD_A);
               end;
            end if;
         end;
      else
         declare
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (CLen) - 1)
              with Import, Address => M;
            C_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (CLen) - 1)
              with Import, Address => C;
         begin
            M_A := C_A;
            if ADLen = 0 then
               SPARKTLSCrypto.AES_GCM.Decrypt_Prepared (M_A, OK, Tag_A, NPub_A, Ctx, Empty_NaCl);
            else
               declare
                  AD_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (ADLen) - 1)
                    with Import, Address => AD;
               begin
                  SPARKTLSCrypto.AES_GCM.Decrypt_Prepared (M_A, OK, Tag_A, NPub_A, Ctx, AD_A);
               end;
            end if;
         end;
      end if;
      SPARKTLSCrypto.AES_GCM.Clear (Ctx);
      SPARKNaCl.AES.Sanitize (Key);
      return (if OK then 0 else -1);
   end SC_AES128GCM_Decrypt;

   procedure SC_AES256GCM_Encrypt
     (C     : System.Address;
      Tag   : System.Address;
      M     : System.Address;
      MLen  : unsigned_long_long;
      AD    : System.Address;
      ADLen : unsigned_long_long;
      NPub  : System.Address;
      K     : System.Address)
   is
      Tag_A  : SPARKNaCl.Bytes_16 with Import, Address => Tag;
      NPub_A : SPARKNaCl.Bytes_12 with Import, Address => NPub;
      K_A    : SPARKNaCl.Bytes_32 with Import, Address => K;
      Key    : SPARKNaCl.AES.AES256_Key;
      Ctx    : SPARKTLSCrypto.AES_GCM.Prepared_Key;
   begin
      SPARKNaCl.AES.Construct (Key, K_A);
      if MLen = 0 then
         declare
            Dummy : SPARKNaCl.Byte_Seq (0 .. -1);
         begin
            if ADLen = 0 then
               SPARKTLSCrypto.AES_GCM.Encrypt_256
                 (Dummy, Tag_A, Empty_NaCl, NPub_A, Key, Empty_NaCl);
            else
               declare
                  AD_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (ADLen) - 1)
                    with Import, Address => AD;
               begin
                  SPARKTLSCrypto.AES_GCM.Encrypt_256
                    (Dummy, Tag_A, Empty_NaCl, NPub_A, Key, AD_A);
               end;
            end if;
         end;
      else
         declare
            C_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1)
              with Import, Address => C;
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1)
              with Import, Address => M;
         begin
            SPARKTLSCrypto.AES_GCM.Prepare_256 (Ctx, Key);
            C_A := M_A;
            if ADLen = 0 then
               SPARKTLSCrypto.AES_GCM.Encrypt_Prepared (C_A, Tag_A, NPub_A, Ctx, Empty_NaCl);
            else
               declare
                  AD_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (ADLen) - 1)
                    with Import, Address => AD;
               begin
                  SPARKTLSCrypto.AES_GCM.Encrypt_Prepared (C_A, Tag_A, NPub_A, Ctx, AD_A);
               end;
            end if;
            SPARKTLSCrypto.AES_GCM.Clear (Ctx);
         end;
      end if;
      SPARKNaCl.AES.Sanitize (Key);
   end SC_AES256GCM_Encrypt;

   function SC_AES256GCM_Decrypt
     (M     : System.Address;
      C     : System.Address;
      CLen  : unsigned_long_long;
      Tag   : System.Address;
      AD    : System.Address;
      ADLen : unsigned_long_long;
      NPub  : System.Address;
      K     : System.Address) return int
   is
      Tag_A  : SPARKNaCl.Bytes_16 with Import, Address => Tag;
      NPub_A : SPARKNaCl.Bytes_12 with Import, Address => NPub;
      K_A    : SPARKNaCl.Bytes_32 with Import, Address => K;
      Key    : SPARKNaCl.AES.AES256_Key;
      Ctx    : SPARKTLSCrypto.AES_GCM.Prepared_Key;
      OK     : Boolean;
   begin
      SPARKNaCl.AES.Construct (Key, K_A);
      SPARKTLSCrypto.AES_GCM.Prepare_256 (Ctx, Key);
      if CLen = 0 then
         declare
            Dummy : SPARKNaCl.Byte_Seq (0 .. -1);
         begin
            if ADLen = 0 then
               SPARKTLSCrypto.AES_GCM.Decrypt_Prepared (Dummy, OK, Tag_A, NPub_A, Ctx, Empty_NaCl);
            else
               declare
                  AD_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (ADLen) - 1)
                    with Import, Address => AD;
               begin
                  SPARKTLSCrypto.AES_GCM.Decrypt_Prepared (Dummy, OK, Tag_A, NPub_A, Ctx, AD_A);
               end;
            end if;
         end;
      else
         declare
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (CLen) - 1)
              with Import, Address => M;
            C_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (CLen) - 1)
              with Import, Address => C;
         begin
            M_A := C_A;
            if ADLen = 0 then
               SPARKTLSCrypto.AES_GCM.Decrypt_Prepared (M_A, OK, Tag_A, NPub_A, Ctx, Empty_NaCl);
            else
               declare
                  AD_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (ADLen) - 1)
                    with Import, Address => AD;
               begin
                  SPARKTLSCrypto.AES_GCM.Decrypt_Prepared (M_A, OK, Tag_A, NPub_A, Ctx, AD_A);
               end;
            end if;
         end;
      end if;
      SPARKTLSCrypto.AES_GCM.Clear (Ctx);
      SPARKNaCl.AES.Sanitize (Key);
      return (if OK then 0 else -1);
   end SC_AES256GCM_Decrypt;

   procedure SC_TLS_Ed25519_Keypair
     (PK : System.Address; SK : System.Address; Seed : System.Address)
   is
      PK_A   : SPARKNaCl.Bytes_32 with Import, Address => PK;
      SK_A   : SPARKNaCl.Bytes_64 with Import, Address => SK;
      Seed_A : SPARKNaCl.Bytes_32 with Import, Address => Seed;
   begin
      SPARKTLSCrypto.Ed25519.Keypair (Seed_A, PK_A, SK_A);
   end SC_TLS_Ed25519_Keypair;

   procedure SC_TLS_Ed25519_Sign
     (SM   : System.Address;
      M    : System.Address;
      MLen : unsigned_long_long;
      SK   : System.Address)
   is
      SK_A : SPARKNaCl.Bytes_64 with Import, Address => SK;
   begin
      if MLen = 0 then
         declare
            SM_A : SPARKNaCl.Byte_Seq (0 .. 63) with Import, Address => SM;
         begin
            SPARKTLSCrypto.Ed25519.Sign (SM_A, Empty_NaCl, SK_A);
         end;
      else
         declare
            SM_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) + 63) with Import, Address => SM;
            M_A  : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1)  with Import, Address => M;
         begin
            SPARKTLSCrypto.Ed25519.Sign (SM_A, M_A, SK_A);
         end;
      end if;
   end SC_TLS_Ed25519_Sign;

   function SC_TLS_Ed25519_Open
     (M     : System.Address;
      SMLen : unsigned_long_long;
      SM    : System.Address;
      PK    : System.Address) return int
   is
      PK_A    : SPARKNaCl.Bytes_32 with Import, Address => PK;
      Valid   : Boolean;
      Msg_Len : SPARKNaCl.I32;
   begin
      if SMLen < 64 then
         return -1;
      end if;
      declare
         M_A  : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (SMLen) - 1) with Import, Address => M;
         SM_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (SMLen) - 1) with Import, Address => SM;
      begin
         SPARKTLSCrypto.Ed25519.Open (M_A, Valid, Msg_Len, SM_A, PK_A);
         return (if Valid then 0 else -1);
      end;
   end SC_TLS_Ed25519_Open;

   procedure SC_TLS_X25519_Base (Q : System.Address; N : System.Address) is
      Q_A : SPARKNaCl.Bytes_32 with Import, Address => Q;
      N_A : SPARKNaCl.Bytes_32 with Import, Address => N;
   begin
      SPARKTLSCrypto.X25519.Scalar_Mult_Base (Q_A, N_A);
   end SC_TLS_X25519_Base;

   procedure SC_TLS_X25519_Mult
     (Q : System.Address; N : System.Address; P : System.Address)
   is
      Q_A : SPARKNaCl.Bytes_32 with Import, Address => Q;
      N_A : SPARKNaCl.Bytes_32 with Import, Address => N;
      P_A : SPARKNaCl.Bytes_32 with Import, Address => P;
   begin
      SPARKTLSCrypto.X25519.Scalar_Mult (Q_A, N_A, P_A);
   end SC_TLS_X25519_Mult;

   procedure SC_TLS_P256_Base
     (Q64 : System.Address; N32_BE : System.Address)
   is
      Q_A : SPARKNaCl.Bytes_64 with Import, Address => Q64;
      N_A : SPARKNaCl.Bytes_32 with Import, Address => N32_BE;
      Pt  : SPARKTLSCrypto.P256.Point.P256_Jacobian;
      Enc : SPARKNaCl.Byte_Seq (0 .. 64);
   begin
      SPARKTLSCrypto.P256.Point.P256_Mulgen (Pt, N_A, 32);
      SPARKTLSCrypto.P256.Point.P256_To_Affine (Pt);
      SPARKTLSCrypto.P256.Point.P256_Encode (Enc, Pt);
      Q_A := Enc (1 .. 64);
   end SC_TLS_P256_Base;

   function SC_TLS_P256_Mult
     (Q64 : System.Address; N32_BE : System.Address; P64_BE : System.Address) return int
   is
      Q_A : SPARKNaCl.Bytes_64 with Import, Address => Q64;
      N_A : SPARKNaCl.Bytes_32 with Import, Address => N32_BE;
      P_A : SPARKNaCl.Bytes_64 with Import, Address => P64_BE;
      InP : SPARKNaCl.Byte_Seq (0 .. 64);
      Pt  : SPARKTLSCrypto.P256.Point.P256_Jacobian;
      Enc : SPARKNaCl.Byte_Seq (0 .. 64);
      V   : Unsigned_32;
   begin
      InP (0) := 16#04#;
      InP (1 .. 64) := P_A;
      SPARKTLSCrypto.P256.Point.P256_Decode (Pt, InP, V);
      SPARKTLSCrypto.P256.Point.P256_Mul (Pt, N_A, 32);
      SPARKTLSCrypto.P256.Point.P256_To_Affine (Pt);
      SPARKTLSCrypto.P256.Point.P256_Encode (Enc, Pt);
      declare
         use type Interfaces.Unsigned_8;
         Mask : constant SPARKNaCl.Byte :=
           SPARKNaCl.Byte (Unsigned_8 (0) - Unsigned_8 (V and 1));
      begin
         for I in Q_A'Range loop
            Q_A (I) := Enc (I + 1) and Mask;
         end loop;
      end;
      return int (V and 1) - 1;
   end SC_TLS_P256_Mult;

   procedure SC_TLS_Poly1305
     (Out16 : System.Address;
      M     : System.Address;
      MLen  : unsigned_long_long;
      K32   : System.Address)
   is
      Out_A : SPARKNaCl.Bytes_16 with Import, Address => Out16;
      K_A   : SPARKNaCl.Bytes_32 with Import, Address => K32;
      Key   : SPARKNaCl.MAC.Poly_1305_Key;
   begin
      SPARKNaCl.MAC.Construct (Key, K_A);
      if MLen = 0 then
         SPARKNaCl.MAC.Onetimeauth (Out_A, Empty_NaCl, Key);
      else
         declare
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
         begin
            SPARKTLSCrypto.Poly1305.Onetimeauth (Out_A, M_A, Key);
         end;
      end if;
      SPARKNaCl.MAC.Sanitize (Key);
   end SC_TLS_Poly1305;

   procedure SC_TLS_SHA1
     (Out20 : System.Address; M : System.Address; MLen : unsigned_long_long)
   is
      Out_A : SPARKTLSCrypto.Hashing.SHA1.Digest with Import, Address => Out20;
   begin
      if MLen = 0 then
         SPARKTLSCrypto.Hashing.SHA1.Hash (Out_A, Empty_NaCl);
      else
         declare
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
         begin
            SPARKTLSCrypto.Hashing.SHA1.Hash (Out_A, M_A);
         end;
      end if;
   end SC_TLS_SHA1;

   procedure SC_TLS_SHA256
     (Out32 : System.Address; M : System.Address; MLen : unsigned_long_long)
   is
      Out_A : SPARKTLSCrypto.Hashing.SHA256.Digest with Import, Address => Out32;
   begin
      if MLen = 0 then
         SPARKTLSCrypto.Hashing.SHA256.Hash (Out_A, Empty_NaCl);
      else
         declare
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
         begin
            SPARKTLSCrypto.Hashing.SHA256.Hash (Out_A, M_A);
         end;
      end if;
   end SC_TLS_SHA256;

   procedure SC_TLS_SHA384
     (Out48 : System.Address; M : System.Address; MLen : unsigned_long_long)
   is
      Out_A : SPARKTLSCrypto.Hashing.SHA384.Digest with Import, Address => Out48;
   begin
      if MLen = 0 then
         SPARKTLSCrypto.Hashing.SHA384.Hash (Out_A, Empty_NaCl);
      else
         declare
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
         begin
            SPARKTLSCrypto.Hashing.SHA384.Hash (Out_A, M_A);
         end;
      end if;
   end SC_TLS_SHA384;

   procedure SC_TLS_SHA512
     (Out64 : System.Address; M : System.Address; MLen : unsigned_long_long)
   is
      Out_A : SPARKTLSCrypto.Hashing.SHA512.Digest with Import, Address => Out64;
   begin
      if MLen = 0 then
         SPARKTLSCrypto.Hashing.SHA512.Hash (Out_A, Empty_NaCl);
      else
         declare
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
         begin
            SPARKTLSCrypto.Hashing.SHA512.Hash (Out_A, M_A);
         end;
      end if;
   end SC_TLS_SHA512;

   procedure SC_TLS_HMAC_SHA256
     (Out32 : System.Address;
      M     : System.Address;
      MLen  : unsigned_long_long;
      K32   : System.Address)
   is
      Out_A : SPARKTLSCrypto.Hashing.SHA256.Digest with Import, Address => Out32;
      K_A   : SPARKNaCl.Bytes_32                   with Import, Address => K32;
   begin
      if MLen = 0 then
         SPARKTLSCrypto.MAC.HMAC_SHA_256 (Out_A, Empty_NaCl, K_A);
      else
         declare
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
         begin
            SPARKTLSCrypto.MAC.HMAC_SHA_256 (Out_A, M_A, K_A);
         end;
      end if;
   end SC_TLS_HMAC_SHA256;

   ----------------------------------------------------------------------------
   --  SPARKNaCl (read-only wrappers)
   ----------------------------------------------------------------------------
   procedure SC_NaCl_Ed25519_Keypair
     (PK : System.Address; SK : System.Address; Seed : System.Address)
   is
      PK_Out : SPARKNaCl.Bytes_32 with Import, Address => PK;
      SK_Out : SPARKNaCl.Bytes_64 with Import, Address => SK;
      Seed_A : SPARKNaCl.Bytes_32 with Import, Address => Seed;
      P      : SPARKNaCl.Sign.Signing_PK;
      S      : SPARKNaCl.Sign.Signing_SK;
   begin
      SPARKNaCl.Sign.Keypair (Seed_A, P, S);
      PK_Out := SPARKNaCl.Sign.Serialize (P);
      SK_Out := SPARKNaCl.Sign.Serialize (S);
      SPARKNaCl.Sign.Sanitize (P);
      SPARKNaCl.Sign.Sanitize (S);
   end SC_NaCl_Ed25519_Keypair;

   procedure SC_NaCl_Ed25519_Sign
     (SM   : System.Address;
      M    : System.Address;
      MLen : unsigned_long_long;
      SK   : System.Address)
   is
      SK_Raw : SPARKNaCl.Bytes_64 with Import, Address => SK;
      P      : SPARKNaCl.Sign.Signing_PK;
      S      : SPARKNaCl.Sign.Signing_SK;
   begin
      --  SPARKNaCl.Sign.Signing_SK is limited private; re-derive from 32-byte seed prefix
      SPARKNaCl.Sign.Keypair (SK_Raw (0 .. 31), P, S);
      if MLen = 0 then
         declare
            SM_A : SPARKNaCl.Byte_Seq (0 .. 63) with Import, Address => SM;
         begin
            SPARKNaCl.Sign.Sign (SM_A, Empty_NaCl, S);
         end;
      else
         declare
            SM_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) + 63) with Import, Address => SM;
            M_A  : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1)  with Import, Address => M;
         begin
            SPARKNaCl.Sign.Sign (SM_A, M_A, S);
         end;
      end if;
      SPARKNaCl.Sign.Sanitize (P);
      SPARKNaCl.Sign.Sanitize (S);
   end SC_NaCl_Ed25519_Sign;

   function SC_NaCl_Ed25519_Open
     (M     : System.Address;
      SMLen : unsigned_long_long;
      SM    : System.Address;
      PK    : System.Address) return int
   is
      PK_Raw : SPARKNaCl.Bytes_32 with Import, Address => PK;
      P      : SPARKNaCl.Sign.Signing_PK;
      Valid  : Boolean;
      MLen_O : SPARKNaCl.I32;
   begin
      if SMLen < 64 then
         return -1;
      end if;
      SPARKNaCl.Sign.PK_From_Bytes (PK_Raw, P);
      declare
         M_A  : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (SMLen) - 1) with Import, Address => M;
         SM_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (SMLen) - 1) with Import, Address => SM;
      begin
         SPARKNaCl.Sign.Open (M_A, Valid, MLen_O, SM_A, P);
      end;
      SPARKNaCl.Sign.Sanitize (P);
      return (if Valid then 0 else -1);
   end SC_NaCl_Ed25519_Open;

   procedure SC_NaCl_X25519_Base (Q : System.Address; N : System.Address) is
      Q_A : SPARKNaCl.Bytes_32 with Import, Address => Q;
      N_A : SPARKNaCl.Bytes_32 with Import, Address => N;
   begin
      Q_A := SPARKNaCl.Scalar.Mult_Base (N_A);
   end SC_NaCl_X25519_Base;

   procedure SC_NaCl_X25519_Mult
     (Q : System.Address; N : System.Address; P : System.Address)
   is
      Q_A : SPARKNaCl.Bytes_32 with Import, Address => Q;
      N_A : SPARKNaCl.Bytes_32 with Import, Address => N;
      P_A : SPARKNaCl.Bytes_32 with Import, Address => P;
   begin
      Q_A := SPARKNaCl.Scalar.Mult (N_A, P_A);
   end SC_NaCl_X25519_Mult;

   function SC_NaCl_Secretbox_Create
     (C    : System.Address;
      M    : System.Address;
      MLen : unsigned_long_long;
      N24  : System.Address;
      K32  : System.Address) return int
   is
      N_A : SPARKNaCl.Stream.HSalsa20_Nonce with Import, Address => N24;
      K_A : SPARKNaCl.Bytes_32              with Import, Address => K32;
      Key : SPARKNaCl.Core.Salsa20_Key;
      OK  : Boolean;
   begin
      if MLen < 32 then
         return -1;
      end if;
      SPARKNaCl.Core.Construct (Key, K_A);
      declare
         C_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => C;
         M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
      begin
         SPARKNaCl.Secretbox.Create (C_A, OK, M_A, N_A, Key);
      end;
      SPARKNaCl.Core.Sanitize (Key);
      return (if OK then 0 else -1);
   end SC_NaCl_Secretbox_Create;

   function SC_NaCl_Secretbox_Open
     (M    : System.Address;
      C    : System.Address;
      CLen : unsigned_long_long;
      N24  : System.Address;
      K32  : System.Address) return int
   is
      N_A : SPARKNaCl.Stream.HSalsa20_Nonce with Import, Address => N24;
      K_A : SPARKNaCl.Bytes_32              with Import, Address => K32;
      Key : SPARKNaCl.Core.Salsa20_Key;
      OK  : Boolean;
   begin
      if CLen < 32 then
         return -1;
      end if;
      SPARKNaCl.Core.Construct (Key, K_A);
      declare
         M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (CLen) - 1) with Import, Address => M;
         C_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (CLen) - 1) with Import, Address => C;
      begin
         SPARKNaCl.Secretbox.Open (M_A, OK, C_A, N_A, Key);
      end;
      SPARKNaCl.Core.Sanitize (Key);
      return (if OK then 0 else -1);
   end SC_NaCl_Secretbox_Open;

   procedure SC_NaCl_Stream_ChaCha20
     (C : System.Address; CLen : unsigned_long_long;
      N8 : System.Address; K32 : System.Address)
   is
      N_A : SPARKNaCl.Core.ChaCha20_Nonce with Import, Address => N8;
      K_A : SPARKNaCl.Bytes_32            with Import, Address => K32;
      Key : SPARKNaCl.Core.ChaCha20_Key;
   begin
      if CLen = 0 then
         return;
      end if;
      SPARKNaCl.Core.Construct (Key, K_A);
      declare
         C_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (CLen) - 1) with Import, Address => C;
      begin
         SPARKNaCl.Stream.ChaCha20 (C_A, N_A, Key, 0);
      end;
      SPARKNaCl.Core.Sanitize (Key);
   end SC_NaCl_Stream_ChaCha20;

   procedure SC_NaCl_Stream_ChaCha20_Xor
     (C : System.Address; M : System.Address; MLen : unsigned_long_long;
      N8 : System.Address; K32 : System.Address)
   is
      N_A : SPARKNaCl.Core.ChaCha20_Nonce with Import, Address => N8;
      K_A : SPARKNaCl.Bytes_32            with Import, Address => K32;
      Key : SPARKNaCl.Core.ChaCha20_Key;
   begin
      if MLen = 0 then
         return;
      end if;
      SPARKNaCl.Core.Construct (Key, K_A);
      declare
         C_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => C;
         M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
      begin
         SPARKNaCl.Stream.ChaCha20_Xor (C_A, M_A, N_A, Key, 0);
      end;
      SPARKNaCl.Core.Sanitize (Key);
   end SC_NaCl_Stream_ChaCha20_Xor;

   procedure SC_NaCl_Stream_Salsa20
     (C : System.Address; CLen : unsigned_long_long;
      N8 : System.Address; K32 : System.Address)
   is
      N_A : SPARKNaCl.Stream.Salsa20_Nonce with Import, Address => N8;
      K_A : SPARKNaCl.Bytes_32             with Import, Address => K32;
      Key : SPARKNaCl.Core.Salsa20_Key;
   begin
      if CLen = 0 then
         return;
      end if;
      SPARKNaCl.Core.Construct (Key, K_A);
      declare
         C_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (CLen) - 1) with Import, Address => C;
      begin
         SPARKNaCl.Stream.Salsa20 (C_A, N_A, Key);
      end;
      SPARKNaCl.Core.Sanitize (Key);
   end SC_NaCl_Stream_Salsa20;

   procedure SC_NaCl_Stream_Salsa20_Xor
     (C : System.Address; M : System.Address; MLen : unsigned_long_long;
      N8 : System.Address; K32 : System.Address)
   is
      N_A : SPARKNaCl.Stream.Salsa20_Nonce with Import, Address => N8;
      K_A : SPARKNaCl.Bytes_32             with Import, Address => K32;
      Key : SPARKNaCl.Core.Salsa20_Key;
   begin
      if MLen = 0 then
         return;
      end if;
      SPARKNaCl.Core.Construct (Key, K_A);
      declare
         C_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => C;
         M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
      begin
         SPARKNaCl.Stream.Salsa20_Xor (C_A, M_A, N_A, Key);
      end;
      SPARKNaCl.Core.Sanitize (Key);
   end SC_NaCl_Stream_Salsa20_Xor;

   procedure SC_NaCl_Stream_XSalsa20
     (C : System.Address; CLen : unsigned_long_long;
      N24 : System.Address; K32 : System.Address)
   is
      N_A : SPARKNaCl.Stream.HSalsa20_Nonce with Import, Address => N24;
      K_A : SPARKNaCl.Bytes_32              with Import, Address => K32;
      Key : SPARKNaCl.Core.Salsa20_Key;
   begin
      if CLen = 0 then
         return;
      end if;
      SPARKNaCl.Core.Construct (Key, K_A);
      declare
         C_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (CLen) - 1) with Import, Address => C;
      begin
         SPARKNaCl.Stream.HSalsa20 (C_A, N_A, Key);
      end;
      SPARKNaCl.Core.Sanitize (Key);
   end SC_NaCl_Stream_XSalsa20;

   procedure SC_NaCl_Stream_XSalsa20_Xor
     (C : System.Address; M : System.Address; MLen : unsigned_long_long;
      N24 : System.Address; K32 : System.Address)
   is
      N_A : SPARKNaCl.Stream.HSalsa20_Nonce with Import, Address => N24;
      K_A : SPARKNaCl.Bytes_32              with Import, Address => K32;
      Key : SPARKNaCl.Core.Salsa20_Key;
   begin
      if MLen = 0 then
         return;
      end if;
      SPARKNaCl.Core.Construct (Key, K_A);
      declare
         C_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => C;
         M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
      begin
         SPARKNaCl.Stream.HSalsa20_Xor (C_A, M_A, N_A, Key);
      end;
      SPARKNaCl.Core.Sanitize (Key);
   end SC_NaCl_Stream_XSalsa20_Xor;

   procedure SC_NaCl_Core_Salsa20
     (Out64 : System.Address; In16 : System.Address;
      K32   : System.Address; C16  : System.Address)
   is
      Out_A : SPARKNaCl.Bytes_64 with Import, Address => Out64;
      In_A  : SPARKNaCl.Bytes_16 with Import, Address => In16;
      K_A   : SPARKNaCl.Bytes_32 with Import, Address => K32;
      C_A   : SPARKNaCl.Bytes_16 with Import, Address => C16;
      Key   : SPARKNaCl.Core.Salsa20_Key;
   begin
      SPARKNaCl.Core.Construct (Key, K_A);
      SPARKNaCl.Core.Salsa20 (Out_A, In_A, Key, C_A);
      SPARKNaCl.Core.Sanitize (Key);
   end SC_NaCl_Core_Salsa20;

   procedure SC_NaCl_Core_HSalsa20
     (Out32 : System.Address; In16 : System.Address;
      K32   : System.Address; C16  : System.Address)
   is
      Out_A : SPARKNaCl.Bytes_32 with Import, Address => Out32;
      In_A  : SPARKNaCl.Bytes_16 with Import, Address => In16;
      K_A   : SPARKNaCl.Bytes_32 with Import, Address => K32;
      C_A   : SPARKNaCl.Bytes_16 with Import, Address => C16;
      Key   : SPARKNaCl.Core.Salsa20_Key;
   begin
      SPARKNaCl.Core.Construct (Key, K_A);
      SPARKNaCl.Core.HSalsa20 (Out_A, In_A, Key, C_A);
      SPARKNaCl.Core.Sanitize (Key);
   end SC_NaCl_Core_HSalsa20;

   procedure SC_NaCl_Poly1305
     (Out16 : System.Address; M : System.Address;
      MLen  : unsigned_long_long; K32 : System.Address)
   is
      Out_A : SPARKNaCl.Bytes_16 with Import, Address => Out16;
      K_A   : SPARKNaCl.Bytes_32 with Import, Address => K32;
      Key   : SPARKNaCl.MAC.Poly_1305_Key;
   begin
      SPARKNaCl.MAC.Construct (Key, K_A);
      if MLen = 0 then
         SPARKNaCl.MAC.Onetimeauth (Out_A, Empty_NaCl, Key);
      else
         declare
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
         begin
            SPARKNaCl.MAC.Onetimeauth (Out_A, M_A, Key);
         end;
      end if;
      SPARKNaCl.MAC.Sanitize (Key);
   end SC_NaCl_Poly1305;

   procedure SC_NaCl_SHA256
     (Out32 : System.Address; M : System.Address; MLen : unsigned_long_long)
   is
      Out_A : SPARKNaCl.Hashing.SHA256.Digest with Import, Address => Out32;
   begin
      if MLen = 0 then
         SPARKNaCl.Hashing.SHA256.Hash (Out_A, Empty_NaCl);
      else
         declare
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
         begin
            SPARKNaCl.Hashing.SHA256.Hash (Out_A, M_A);
         end;
      end if;
   end SC_NaCl_SHA256;

   procedure SC_NaCl_SHA384
     (Out48 : System.Address; M : System.Address; MLen : unsigned_long_long)
   is
      Out_A : SPARKNaCl.Hashing.SHA384.Digest with Import, Address => Out48;
   begin
      if MLen = 0 then
         SPARKNaCl.Hashing.SHA384.Hash (Out_A, Empty_NaCl);
      else
         declare
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
         begin
            SPARKNaCl.Hashing.SHA384.Hash (Out_A, M_A);
         end;
      end if;
   end SC_NaCl_SHA384;

   procedure SC_NaCl_SHA512
     (Out64 : System.Address; M : System.Address; MLen : unsigned_long_long)
   is
      Out_A : SPARKNaCl.Hashing.SHA512.Digest with Import, Address => Out64;
   begin
      if MLen = 0 then
         SPARKNaCl.Hashing.SHA512.Hash (Out_A, Empty_NaCl);
      else
         declare
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
         begin
            SPARKNaCl.Hashing.SHA512.Hash (Out_A, M_A);
         end;
      end if;
   end SC_NaCl_SHA512;

   procedure SC_NaCl_RFSB509
     (Out32 : System.Address; M : System.Address; MLen : unsigned_long_long)
   is
      Out_A : SPARKNaCl.Hashing.RFSB509.Digest with Import, Address => Out32;
      ZKey  : SPARKNaCl.AES.AES128_Key;
   begin
      SPARKNaCl.AES.Construct (ZKey, SPARKNaCl.Zero_Bytes_16);
      if MLen = 0 then
         SPARKNaCl.Hashing.RFSB509.Hash (Out_A, Empty_NaCl, ZKey);
      else
         declare
            M_A : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (MLen) - 1) with Import, Address => M;
         begin
            SPARKNaCl.Hashing.RFSB509.Hash (Out_A, M_A, ZKey);
         end;
      end if;
   end SC_NaCl_RFSB509;

end Spark_Supercop;
