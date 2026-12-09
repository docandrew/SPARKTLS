with Interfaces;           use Interfaces;
with SPARKTLSCrypto.Hashing.SHA256;
with SPARKNaCl.Hashing.SHA384;
with SPARKNaCl.Hashing.SHA512;
with SPARKTLS.RFLX_Bridge; use SPARKTLS.RFLX_Bridge;
with SPARKTLS.RFLX_Borrow;
with RFLX.TLS_Handshake.TLS_Handshake;
with RFLX.Tls_Parameters;

--  Parent body: shared utilities only.
--  Protocol-specific procedures are in child packages
--  (Client_Msgs, Server_Msgs, Certs).

package body SPARKTLS.Handshake
  with SPARK_Mode => On
is
   use type RBT.Length;
   use type RBT.Index;
   use type RBT.Bytes_Ptr;
   ----------------------------------------------------------------------------
   --  Parse_Handshake_Header
   ----------------------------------------------------------------------------

   procedure Parse_Handshake_Header
     (Data : in Byte_Seq; Msg_Type : out Maybe_HS_Msg; Msg_Len : out N32; OK : out Boolean)
   is
      use RFLX.TLS_Handshake.TLS_Handshake;
      Ctx : Context;
   begin
      Msg_Type := HT_Unknown;
      Msg_Len := 0;
      OK := False;

      if Data'Length < 4 or Data'Length > Max_HS_Msg then
         return;
      end if;

      declare
         Buf    : RBT.Bytes_Ptr;
         Holder : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
      begin
         --  Read-only borrow of the whole message; we only read Tag + Length.
         SPARKTLS.RFLX_Borrow.Borrow_Read
           (Data, Data'First, N32 (Data'Length), Holder, Buf);
         Initialize (Ctx, Buf, Written_Last => RBT.Bit_Length (RBT.Length (Data'Length) * 8));
         Verify_Message (Ctx);

         if Well_Formed_Message (Ctx) then
            Msg_Type :=
              HS_Msg_From_Wire
                (Byte (RFLX.Tls_Parameters.To_Base_Integer (Get_Tag (Ctx))));
            Msg_Len := N32 (RFLX.TLS_Handshake.To_Base_Integer (Get_Length (Ctx)));
            --  Unknown handshake types map to HT_Unknown and are rejected.
            if Msg_Type /= HT_Unknown and then Msg_Len <= Max_HS_Msg then
               OK := True;
            end if;
         end if;

         Take_Buffer (Ctx, Buf);
         SPARKTLS.RFLX_Borrow.Discard (Buf);
      end;
   end Parse_Handshake_Header;

   ----------------------------------------------------------------------------
   --  ECDSA_To_DER (rejects r, s outside [1, n - 1])
   ----------------------------------------------------------------------------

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

   function Scalar_In_Range (S, Order : Byte_Seq) return Boolean
   with
     Global => null,
     Pre    => S'First = 0 and then Order'First = 0 and then S'Length = Order'Length
               and then S'Length in 32 | 48,
     Post   => (if Scalar_In_Range'Result then (for some I in S'Range => S (I) /= 0));

   procedure ECDSA_To_DER
     (R_Raw, S_Raw : in Byte_Seq; Half_Len : in N32; DER_Out : out Byte_Seq; DER_Len : out N32)
   is
      procedure Write_Int (Src : Byte_Seq; Pos : in out N32)
      with
        Pre =>
          Src'First = 0
          and Src'Last in 31 | 47
          and Pos in 2 .. 58
          and DER_Out'First = 0
          and DER_Out'Last >= Max_ECDSA_DER_Len - 1,
        Post => Pos in Pos'Old + 3 .. Pos'Old + Src'Last + 4
      is
         Src_Len : constant N32 := N32 (Src'Length);
         Skip    : N32 := 0;
         Pad     : Boolean;
      begin
         while Skip < Src_Len - 1 and then Src (Src'First + Skip) = 0 loop
            pragma Loop_Invariant (Skip in 0 .. Src_Len - 1);
            Skip := Skip + 1;
         end loop;
         Pad := Src (Src'First + Skip) >= 16#80#;
         DER_Out (Pos) := 16#02#;
         DER_Out (Pos + 1) := Byte (Src_Len - Skip + (if Pad then 1 else 0));
         Pos := Pos + 2;
         if Pad then
            DER_Out (Pos) := 0;
            Pos := Pos + 1;
         end if;
         declare
            Start_Pos : constant N32 := Pos
            with Ghost;
         begin
            for I in Skip .. Src_Len - 1 loop
               pragma Loop_Invariant (Pos = Start_Pos + (I - Skip));
               pragma Loop_Invariant (Pos in Start_Pos .. Start_Pos + (Src_Len - Skip - 1));
               DER_Out (Pos) := Src (Src'First + I);
               Pos := Pos + 1;
            end loop;
         end;
      end Write_Int;

      Pos    : N32 := 2;
      R_OK   : Boolean;
      S_OK   : Boolean;
   begin
      DER_Out := (others => 0);
      DER_Len := 0;

      if Half_Len = 32 then
         R_OK := Scalar_In_Range (R_Raw (0 .. 31), Byte_Seq (P256_Order));
         S_OK := Scalar_In_Range (S_Raw (0 .. 31), Byte_Seq (P256_Order));
      else
         R_OK := Scalar_In_Range (R_Raw (0 .. 47), Byte_Seq (P384_Order));
         S_OK := Scalar_In_Range (S_Raw (0 .. 47), Byte_Seq (P384_Order));
      end if;

      if not R_OK or else not S_OK then
         return;
      end if;

      Write_Int (R_Raw (0 .. Half_Len - 1), Pos);
      Write_Int (S_Raw (0 .. Half_Len - 1), Pos);

      pragma Assert (Pos in 8 .. (if Half_Len = 32 then 72 else 104));
      DER_Out (0) := 16#30#;
      DER_Out (1) := Byte (Pos - 2);
      DER_Len := Pos;
   end ECDSA_To_DER;

   ----------------------------------------------------------------------------
   --  Pick_Sig_Algo
   --
   --  RFC 8446 4.2.3 sig algos we support per cert key type:
   --    Sign_Ed25519     -> ed25519 (0x0807)
   --    Sign_ECDSA_P256  -> ecdsa_secp256r1_sha256 (0x0403)
   --    Sign_ECDSA_P384  -> ecdsa_secp384r1_sha384 (0x0503)
   --    Sign_RSA_PSS     -> rsa_pss_rsae_sha256/384/512
   --                        (0x0804 / 0x0805 / 0x0806)
   ----------------------------------------------------------------------------
   function Pick_Sig_Algo
     (Sig_Algs : Byte_Seq; Cert : Signing_Algorithm; Allow_PKCS1_v1_5 : Boolean := False)
      return Maybe_Sig_Scheme
   is
      Pos : N32;
   begin
      if Cert = Sign_None or Sig_Algs'Length < 2 then
         return Scheme_None;
      end if;
      Pos := Sig_Algs'First;
      while Pos < Sig_Algs'Last loop
         pragma Loop_Invariant (Pos >= Sig_Algs'First and Pos < Sig_Algs'Last);
         pragma Loop_Variant (Increases => Pos);
         declare
            A : constant Maybe_Sig_Scheme :=
              Scheme_From_Wire
                (Unsigned_16 (Sig_Algs (Pos)) * 256 + Unsigned_16 (Sig_Algs (Pos + 1)));
         begin
            case Cert is
               when Sign_Ed25519 =>
                  if A = Sig_Ed25519 then
                     return A;
                  end if;

               when Sign_ECDSA_P256 =>
                  if A = Sig_ECDSA_P256_SHA256 then
                     return A;
                  end if;

               when Sign_ECDSA_P384 =>
                  if A = Sig_ECDSA_P384_SHA384 then
                     return A;
                  end if;

               when Sign_RSA_PSS =>
                  --  RSA private key handles both PSS and PKCS1 v1.5.
                  --  Sign_RSA_PSS is the storage type, not the wire
                  --  algorithm choice. Server's offer drives selection.
                  if A in Sig_RSA_PSS_SHA256 | Sig_RSA_PSS_SHA384 | Sig_RSA_PSS_SHA512 then
                     return A;
                  end if;
                  if Allow_PKCS1_v1_5
                    and A in Sig_RSA_PKCS1_SHA256 | Sig_RSA_PKCS1_SHA384 | Sig_RSA_PKCS1_SHA512
                  then
                     return A;
                  end if;

               when Sign_MLDSA_44 =>
                  if A = Sig_MLDSA_44 then
                     return A;
                  end if;

               when Sign_MLDSA_65 =>
                  if A = Sig_MLDSA_65 then
                     return A;
                  end if;

               when Sign_MLDSA_87 =>
                  if A = Sig_MLDSA_87 then
                     return A;
                  end if;

               when Sign_None =>
                  null;
            end case;
         end;
         Pos := Pos + 2;
      end loop;
      return Scheme_None;
   end Pick_Sig_Algo;

   function Pick_Sig_Algo_With_Prefs
     (Sig_Algs         : Byte_Seq;
      Cert             : Signing_Algorithm;
      Prefs            : Sig_Algo_List;
      Count            : Natural;
      Allow_PKCS1_v1_5 : Boolean := False) return Maybe_Sig_Scheme
   is
      Pos : N32;
   begin
      if Count = 0 then
         return Pick_Sig_Algo (Sig_Algs, Cert, Allow_PKCS1_v1_5);
      end if;
      if Sig_Algs'Length < 2 then
         return Scheme_None;
      end if;

      for J in Sig_Algo_Index loop
         exit when J >= Count;
         if Sig_Algo_Compatible_With_Cert (Prefs (J), Cert, Allow_PKCS1_v1_5) then
            Pos := Sig_Algs'First;
            while Pos < Sig_Algs'Last loop
               pragma Loop_Invariant (Pos >= Sig_Algs'First and Pos < Sig_Algs'Last);
               pragma Loop_Variant (Increases => Pos);
               if Prefs (J)
                  = Scheme_From_Wire
                      (Unsigned_16 (Sig_Algs (Pos)) * 256 + Unsigned_16 (Sig_Algs (Pos + 1)))
               then
                  return Prefs (J);
               end if;
               Pos := Pos + 2;
            end loop;
         end if;
      end loop;

      return Scheme_None;
   end Pick_Sig_Algo_With_Prefs;

   procedure Scheme_Digest
     (Scheme     : in     Maybe_Sig_Scheme;
      Message    : in     Byte_Seq;
      Digest     :    out Byte_Seq;
      Digest_Len :    out N32)
   is
   begin
      Digest := (others => 0);
      case Scheme is
         when Sig_RSA_PKCS1_SHA256 | Sig_RSA_PSS_SHA256 | Sig_ECDSA_P256_SHA256 =>
            Digest (0 .. 31) := Byte_Seq (SPARKTLSCrypto.Hashing.SHA256.Hash (Message));
            Digest_Len := 32;
         when Sig_RSA_PKCS1_SHA384 | Sig_RSA_PSS_SHA384 | Sig_ECDSA_P384_SHA384 =>
            Digest (0 .. 47) := Byte_Seq (SPARKNaCl.Hashing.SHA384.Hash (Message));
            Digest_Len := 48;
         when Sig_RSA_PKCS1_SHA512 | Sig_RSA_PSS_SHA512 =>
            Digest (0 .. 63) := Byte_Seq (SPARKNaCl.Hashing.SHA512.Hash (Message));
            Digest_Len := 64;
         when others =>
            Digest_Len := 0;
      end case;
   end Scheme_Digest;

   procedure Invoke_Signer
     (Sign       : in     Sign_Fn;
      Id         : in     Identity;
      Scheme     : in     Maybe_Sig_Scheme;
      For_TLS13  : in     Boolean;
      Message    : in     Byte_Seq;
      Digest     : in     Byte_Seq;
      Digest_Len : in     N32;
      Sig        :    out Byte_Seq;
      Sig_Len    :    out N32;
      Sig_OK     :    out Boolean)
   is
      Status : Sign_Status;
      S_Len  : N32;
   begin
      Sig := (others => 0);
      Sig_Len := 0;
      Sig_OK := False;
      --  Validate everything BEFORE invoking the external signer so an
      --  unusable request (missing identity, wrong TLS version scheme,
      --  cert-incompatible scheme, mismatched digest length, or empty
      --  pure-message payload) never reaches an HSM.
      if not Id.Has_Identity
        or else (if For_TLS13 then not Valid_TLS13_Scheme (Scheme)
                 else not Valid_TLS12_Scheme (Scheme))
        or else not Sig_Algo_Compatible_With_Cert
                      (Scheme, Id.Sign_Algo, Allow_PKCS1_v1_5 => not For_TLS13)
        or else Digest_Len /= Expected_Digest_Len (Scheme)
        or else (Expected_Digest_Len (Scheme) = 0 and then Message'Length = 0)
      then
         return;
      end if;
      Sign.all (Id, Scheme, Message, Digest (0 .. Digest_Len - 1), Sig, S_Len, Status);
      if Status /= Signed
        or else S_Len = 0
        or else S_Len > Sig'Length
        or else not Sig_Shape_Valid (Scheme, Id, S_Len)
      then
         Sig := (others => 0);
         return;
      end if;
      Sig_Len := S_Len;
      Sig_OK := True;
   end Invoke_Signer;

   ----------------------------------------------------------------------------
   --  SP 800-56A Rev. 3 5.6.1.2.2 ephemeral EC scalar generation [1, n - 1]
   ----------------------------------------------------------------------------

   function Scalar_In_Range (S, Order : Byte_Seq) return Boolean
   is
      NZ      : U32 := 0;
      Decided : U32 := 0;
      Less    : U32 := 0;
      Lt, Gt  : U32;
   begin
      for I in S'Range loop
         pragma Loop_Invariant
           ((NZ /= 0) = (for some K in S'First .. I - 1 => S (K) /= 0));
         NZ := NZ or U32 (S (I));
         Lt := Boolean'Pos (S (I) < Order (I));
         Gt := Boolean'Pos (S (I) > Order (I));
         Less := Less or ((1 - Decided) and Lt);
         Decided := Decided or Lt or Gt;
      end loop;
      return NZ /= 0 and then Less /= 0;
   end Scalar_In_Range;

   procedure Draw_P256_Scalar (SK : out Bytes_32; OK : out Boolean) is
      P256_N : constant Bytes_32 :=
        (16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
         16#BC#, 16#E6#, 16#FA#, 16#AD#, 16#A7#, 16#17#, 16#9E#, 16#84#,
         16#F3#, 16#B9#, 16#CA#, 16#C2#, 16#FC#, 16#63#, 16#25#, 16#51#);
      Cand    : Bytes_32 := (others => 0);
      Rand_OK : Boolean;
   begin
      SK := (others => 0);
      OK := False;
      for Attempt in 1 .. 32 loop
         Draw (Byte_Seq (Cand), Rand_OK);
         if not Rand_OK then
            Sanitize (Cand);
            return;
         end if;
         if Scalar_In_Range (Byte_Seq (Cand), Byte_Seq (P256_N)) then
            SK := Cand;
            Sanitize (Cand);
            OK := True;
            return;
         end if;
      end loop;
      Sanitize (Cand);
   end Draw_P256_Scalar;

   procedure Draw_P384_Scalar (SK : out Bytes_48; OK : out Boolean) is
      P384_N : constant Bytes_48 :=
        (16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
         16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
         16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
         16#C7#, 16#63#, 16#4D#, 16#81#, 16#F4#, 16#37#, 16#2D#, 16#DF#,
         16#58#, 16#1A#, 16#0D#, 16#B2#, 16#48#, 16#B0#, 16#A7#, 16#7A#,
         16#EC#, 16#EC#, 16#19#, 16#6A#, 16#CC#, 16#C5#, 16#29#, 16#73#);
      Cand    : Bytes_48 := (others => 0);
      Rand_OK : Boolean;
   begin
      SK := (others => 0);
      OK := False;
      for Attempt in 1 .. 32 loop
         Draw (Byte_Seq (Cand), Rand_OK);
         if not Rand_OK then
            Sanitize (Cand);
            return;
         end if;
         if Scalar_In_Range (Byte_Seq (Cand), Byte_Seq (P384_N)) then
            SK := Cand;
            Sanitize (Cand);
            OK := True;
            return;
         end if;
      end loop;
      Sanitize (Cand);
   end Draw_P384_Scalar;

end SPARKTLS.Handshake;
