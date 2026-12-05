--  ctgrind constant-time taint harness for ML-DSA-65 signing in SPARKTLS.
--
--  Taints secret key bytes K (32..63), s1/s2/t0 (128..4031), and hedging
--  randomness Rnd while leaving public rho (0..31) and tr (64..127) defined.
--  Under Valgrind memcheck, the only conditional jumps permitted to touch
--  tainted data are the standard FIPS 204 rejection-sampling norm/hint checks
--  and public HintBitPack on the accepted signature.

with Ada.Command_Line;
with Ada.Text_IO;     use Ada.Text_IO;
with Interfaces.C;
with MLDSA;           use MLDSA;
with MLDSA.ML_DSA_65; use MLDSA.ML_DSA_65;
with Ctgrind;

procedure Ct_MLDSA is
   Xi  : constant Bytes_32 := (others => 16#33#);
   PK  : Public_Key;
   SK  : Secret_Key;
   Msg : constant Byte_Seq (0 .. 31) := (others => 16#AB#);
   Rnd : Bytes_32 := (others => 16#77#);
   Sig : Signature;
   OK  : Boolean;
begin
   KeyGen_Internal (Xi, PK, SK);

   --  Taint all secret bytes of SK (K and s1/s2/t0) and hedging randomness Rnd.
   Ctgrind.Make_Undefined (SK (32)'Address, 32);
   Ctgrind.Make_Undefined (SK (128)'Address, Interfaces.C.size_t (Natural (Secret_Key_Bytes) - 128));
   Ctgrind.Make_Undefined (Rnd'Address, Interfaces.C.size_t (Rnd'Length));

   Sign (SK, Msg, Empty_Context, Rnd, Sig, OK);

   Ctgrind.Make_Defined (Sig'Address, Interfaces.C.size_t (Sig'Length));
   Ctgrind.Use_Output (Sig'Address, Interfaces.C.size_t (Sig'Length));

   Put_Line ("ct_mldsa: Sign completed");
   Ada.Command_Line.Set_Exit_Status (0);
end Ct_MLDSA;
