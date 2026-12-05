--  dudect statistical timing test for ML-DSA-65 signing as linked into SPARKTLS.
--
--  Uses Dudect_Helpers' mask-selected Prepare + single-path Subject shape.
--  Two distinct secret keys (SK0, SK1) are paired with message digests (Mu0, Mu1)
--  calibrated to the minimal single-attempt rejection-sampling bucket so both
--  classes execute the exact same number of signing iterations, isolating any
--  secret-dependent timing variation in NTT, ExpandMask, Decompose, LowBits,
--  MakeHint, Pack_Z, or norm bounds.
--
--  Expectation: |t| < 4.5 (constant-time per-iteration signing arithmetic).

with Interfaces;          use Interfaces;
with System.Machine_Code;
with MLDSA;               use MLDSA;
with MLDSA.ML_DSA_65;     use MLDSA.ML_DSA_65;
with Dudect_Helpers;

procedure Dudect_MLDSA is
   Xi0      : constant Bytes_32 := (others => 16#11#);
   Xi1      : constant Bytes_32 := (others => 16#22#);
   PK0, PK1 : Public_Key;
   SK0, SK1 : Secret_Key;
   SK_Buf   : Secret_Key := (others => 0);
   Mu0      : Bytes_64 := (others => 16#A0#);
   Mu1      : Bytes_64 := (others => 16#5F#);
   Mu_Buf   : Bytes_64 := (others => 0);
   Rnd_Buf  : constant Bytes_32 := (others => 0);
   Sig_Out  : Signature;
   OK_Out   : Boolean := False;
   Sink     : Byte := 0;
   pragma Volatile (Sink);

   procedure Prepare (Second : Boolean) is
      Mask : constant Byte := (if Second then 16#FF# else 16#00#);
      Inv  : constant Byte := not Mask;
   begin
      for I in SK_Buf'Range loop
         SK_Buf (I) := (SK0 (I) and Inv) or (SK1 (I) and Mask);
      end loop;
      for I in Mu_Buf'Range loop
         Mu_Buf (I) := (Mu0 (I) and Inv) or (Mu1 (I) and Mask);
      end loop;
   end Prepare;

   procedure Subject is
   begin
      Sign_Mu (SK_Buf, Mu_Buf, Rnd_Buf, Sig_Out, OK_Out);
      Sink := Sink xor Sig_Out (0);
   end Subject;

   procedure Find_Single_Attempt_Mu (SK : Secret_Key; Mu : in out Bytes_64) is
      use System.Machine_Code;
      Best_Mu  : Bytes_64 := Mu;
      Best_Cyc : Unsigned_64 := Unsigned_64'Last;

      function Rdtsc return Unsigned_64 is
         Lo, Hi : Unsigned_32;
      begin
         Asm ("lfence; rdtsc",
              Outputs  => (Unsigned_32'Asm_Output ("=a", Lo),
                           Unsigned_32'Asm_Output ("=d", Hi)),
              Volatile => True);
         return Shift_Left (Unsigned_64 (Hi), 32) or Unsigned_64 (Lo);
      end Rdtsc;
   begin
      --  Take the minimum of 5 serialized samples per candidate Mu so a
      --  single OS preemption on a noisy CI runner cannot mis-calibrate.
      for T in Byte range 0 .. 40 loop
         Mu (0) := T;
         declare
            Min_Cyc : Unsigned_64 := Unsigned_64'Last;
            T0, T1  : Unsigned_64;
            All_OK  : Boolean := True;
         begin
            for Rep in 1 .. 5 loop
               T0 := Rdtsc;
               Sign_Mu (SK, Mu, Rnd_Buf, Sig_Out, OK_Out);
               T1 := Rdtsc;
               if not OK_Out then
                  All_OK := False;
                  exit;
               end if;
               if (T1 - T0) < Min_Cyc then
                  Min_Cyc := T1 - T0;
               end if;
            end loop;
            if All_OK and then Min_Cyc < Best_Cyc then
               Best_Cyc := Min_Cyc;
               Best_Mu  := Mu;
            end if;
         end;
      end loop;
      Mu := Best_Mu;
   end Find_Single_Attempt_Mu;
begin
   KeyGen_Internal (Xi0, PK0, SK0);
   KeyGen_Internal (Xi1, PK1, SK1);
   Find_Single_Attempt_Mu (SK0, Mu0);
   Find_Single_Attempt_Mu (SK1, Mu1);

   Dudect_Helpers.Time_Test
     (Name    => "ML-DSA-65 Sign_Mu (SK0 vs SK1, single-attempt, opt build)",
      Prepare => Prepare'Access,
      Subject => Subject'Access,
      N       => 1_500);
end Dudect_MLDSA;
