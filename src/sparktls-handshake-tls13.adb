with Interfaces; use Interfaces;
with X509;
with SPARKTLS.HS_Pool;
with SPARKTLSCrypto.Hashing.SHA256;
with SPARKNaCl.Hashing.SHA384;
with SPARKNaCl.Hashing.SHA512;
with SPARKTLSCrypto.Ed25519;
with SPARKTLSCrypto.P256.ECDSA;
with SPARKTLSCrypto.P384.ECDSA;
with SPARKTLSCrypto.RFC6979;
with SPARKTLSCrypto.RSA;
with SPARKTLSCrypto.X25519;
with SPARKTLSCrypto.P256.Point;
with SPARKTLSCrypto.P384.Point;
use SPARKTLSCrypto;
with SPARKTLS.RFLX_Bridge; use SPARKTLS.RFLX_Bridge;
with SPARKTLS.RFLX_Borrow;
with SPARKTLS.Handshake.Server_Msgs; use SPARKTLS.Handshake.Server_Msgs;
with SPARKTLS.Handshake.Certs; use SPARKTLS.Handshake.Certs;
with SPARKTLS.Cert_Verify;
with RFLX.TLS_Handshake.Certificate;
with RFLX.TLS_Handshake.Certificate_Entries;
with RFLX.TLS_Handshake.Certificate_Entry;
with RFLX.TLS_Handshake.CT_Extensions;
with RFLX.TLS_Handshake.CT_Extension;
with RFLX.TLS_Handshake.Certificate_Verify;
with RFLX.TLS_Handshake.Encrypted_Extensions;
with RFLX.TLS_Handshake.EE_Extensions;
with RFLX.TLS_Handshake.EE_Extension;
with RFLX.TLS_Handshake.Certificate_Request;
with RFLX.TLS_Handshake.CR_Extensions;
with RFLX.TLS_Handshake.CR_Extension;
with RFLX.TLS_Handshake.Server_Hello;
with RFLX.TLS_Handshake.Server_Hello_Ext;
with MLKEM;
with MLKEM.ML_KEM_768;
with MLKEM.ML_KEM_1024;
with MLDSA;
with MLDSA.ML_DSA_44;
with MLDSA.ML_DSA_65;
with MLDSA.ML_DSA_87;
with RFLX.TLS_Handshake.SH_Extensions_TLS;
with RFLX.TLS_Handshake.SH_Extension_TLS;
with RFLX.TLS_Handshake.Hello_Retry_Request;
with RFLX.TLS_Handshake.HRR_Extensions_TLS;
with RFLX.TLS_Handshake.HRR_Extension_TLS;
with RFLX.TLS_Common;
with RFLX.Tls_Parameters;
with RFLX.Tls_Extensiontype_Values;
with RFLX.RFLX_Types;

with SPARKTLS_Transcript;
use type SPARKTLS_Transcript.Transcript_State;

package body SPARKTLS.Handshake.TLS13
  with SPARK_Mode => On
is
   use type RBT.Length;
   use type RBT.Index;
   use type RBT.Bit_Length;
   use type RBT.Bytes_Ptr;

   procedure Build_Finished
     (Verify_Data : in Bytes_32;
      Result      : out Byte_Seq;
      Len         : out N32)
   is
      Body_Len : constant N32 := 32;
   begin
      --  Finished is a bare verify_data (RFC 8446 4.4.4): header plus the
      --  HMAC, nothing to model. Built directly, exactly like the 48-byte
      --  SHA-384 form in the client; the former RecordFlux round trip
      --  (heap context, set, take, copy) added an allocation and six
      --  unprovable VCs in a generated unit for no structure.
      Result := (others => 0);
      Result (0) := HS_Msg_Wire (HT_Finished);
      Result (1) := 16#00#;
      Result (2) := 16#00#;
      Result (3) := Byte (Body_Len);
      Result (4 .. 4 + Body_Len - 1) := Byte_Seq (Verify_Data);
      Len := 4 + Body_Len;
   end Build_Finished;

   ----------------------------------------------------------------------------
   --  Server-side build procedures
   ----------------------------------------------------------------------------

   ----------------------------------------------------------------------------
   --  Helpers extracted from Build_Server_Hello so each piece is
   --  small enough for SPARK's SMT solvers to discharge.
   --
   --  KS_Raw layout: 4-byte TLS NamedGroupEntry header (group(2) +
   --  key_len(2)) followed by the encoded public key bytes.
   ----------------------------------------------------------------------------

   --  Largest entry: MLKEM1024, group(2) + len(2) + 1568.
   subtype KS_Raw_Buffer is Byte_Seq (0 .. 3 + Max_Server_Key_Share_Len);
   --  Wire representation of a single TLS 1.3 KeyShareEntry.

   --  X25519 key share generation (RFC 8446 4.2.8.2).
   --  Always succeeds.
   procedure Generate_KS_X25519
     (HC         : in out Handshake_Context;
      KS_Raw     : out KS_Raw_Buffer;
      KS_Raw_Len : out N32;
      OK         : out Boolean)
   with
     Post =>
       (if OK then KS_Raw_Len = 36 else KS_Raw_Len = 0)
       and then (if Local_Config_Valid (HC.Cfg.Local'Old) then Local_Config_Valid (HC.Cfg.Local))
       and then (if HC.Cfg.Local'Old /= null then HC.Cfg.Local /= null)
       and then (if HC.Cfg.Local'Old /= null and then Local_Config_Valid (HC.Cfg.Local'Old)
                 then Local_Config_Valid (HC.Cfg.Local))
       and then (if HC.Cfg.Local'Old /= null and then HC.Cfg.Local'Old.Has_Identity
                 then HC.Cfg.Local /= null and then HC.Cfg.Local.Has_Identity)
       and then HC.Legacy_Session_ID_Len = HC.Legacy_Session_ID_Len'Old
       and then HC.Server_Random = HC.Server_Random'Old
   is
      PK_Bytes  : Bytes_32;
      Tmp_SK    : Bytes_32;
      Rand_OK   : Boolean;
   begin
      KS_Raw := (others => 0);

      Draw (Byte_Seq (Tmp_SK), Rand_OK);
      if not Rand_OK then
         HC.Ext_Parse_Err := Entropy_Failure;
         KS_Raw_Len := 0;
         OK := False;
         return;
      end if;
      HC.KE.Local_SK := Tmp_SK;
      Sanitize (Tmp_SK);
      SPARKTLSCrypto.X25519.Scalar_Mult_Base (PK_Bytes, HC.KE.Local_SK);
      SPARKTLSCrypto.X25519.Scalar_Mult (HC.KE.Shared (0 .. 31), HC.KE.Local_SK, HC.KE.Peer_PK);

      --  RFC 7748 6.1 / RFC 8422 5.10: reject all-zero shared
      --  secret (small-subgroup attack defense). The X25519 spec
      --  permits this output for points of small order (orders 1,
      --  2, 4, 8  eight specific 32-byte strings). Without this
      --  check, an attacker who feeds such a point can predict
      --  the master secret. The helper's Post is formally proven.
      --  RFC 8446 6.2: invalid peer share is illegal_parameter.
      --  Bubble up via HC.Ext_Parse_Err so Build_Server_Flight
      --  picks the specific alert instead of handshake_failure.
      if not Shared_Secret_Is_Acceptable_X25519 (HC.KE.Shared (0 .. 31)) then
         HC.KE.Shared := (others => 0);
         HC.Ext_Parse_Err := Illegal_Parameter;
         KS_Raw_Len := 0;
         OK := False;
         return;
      end if;

      --  group(2) + key_len(2) + key(32) = 36
      KS_Raw (0) := 0;
      KS_Raw (1) := 16#1D#;  --  x25519
      KS_Raw (2) := 0;
      KS_Raw (3) := 32;
      for I in N32 range 0 .. 31 loop
         KS_Raw (4 + I) := PK_Bytes (I);
      end loop;
      KS_Raw_Len := 36;
      OK := True;
   end Generate_KS_X25519;

   --  P-256 key share generation (RFC 8446 4.2.8.2 + RFC 8422 5).
   --  OK = False if HC.KE.P256_PK is not a valid point.
   procedure Generate_KS_P256
     (HC         : in out Handshake_Context;
      KS_Raw     : out KS_Raw_Buffer;
      KS_Raw_Len : out N32;
      OK         : out Boolean)
   with
     Post =>
       (if OK then KS_Raw_Len = 69 else KS_Raw_Len = 0)
       and then (if Local_Config_Valid (HC.Cfg.Local'Old) then Local_Config_Valid (HC.Cfg.Local))
       and then (if HC.Cfg.Local'Old /= null then HC.Cfg.Local /= null)
       and then (if HC.Cfg.Local'Old /= null and then Local_Config_Valid (HC.Cfg.Local'Old)
                 then Local_Config_Valid (HC.Cfg.Local))
       and then (if HC.Cfg.Local'Old /= null and then HC.Cfg.Local'Old.Has_Identity
                 then HC.Cfg.Local /= null and then HC.Cfg.Local.Has_Identity)
       and then HC.Legacy_Session_ID_Len = HC.Legacy_Session_ID_Len'Old
       and then HC.Server_Random = HC.Server_Random'Old
   is
      use SPARKTLSCrypto.P256.Point;
      PK_Jac  : P256_Jacobian;
      PK_Enc  : Byte_Seq (0 .. 64);
      Peer_Pt : P256_Jacobian;
      Valid   : SPARKNaCl.U32;
      Tmp_SK  : Bytes_32;
      Blind_G : Byte_Seq (0 .. 39) := (others => 0);   --  SR-62, generator multiplication
      Blind_P : Byte_Seq (0 .. 39) := (others => 0);   --  SR-62, peer-point multiplication
      Rand_OK : Boolean;
   begin
      KS_Raw := (others => 0);
      KS_Raw_Len := 0;
      OK := False;

      Draw_P256_Scalar (Tmp_SK, Rand_OK);
      if Rand_OK then
         Draw (Blind_G, Rand_OK);
      end if;
      if Rand_OK then
         Draw (Blind_P, Rand_OK);
      end if;
      if not Rand_OK then
         Sanitize (Tmp_SK);
         HC.Ext_Parse_Err := Entropy_Failure;
         return;
      end if;
      HC.KE.P256_SK := Tmp_SK;
      Sanitize (Tmp_SK);
      --  Our public key (+ on-curve self-check against table/compute faults)
      P256_Mulgen_Blinded (PK_Jac, HC.KE.P256_SK, Blind_G);
      Sanitize (Blind_G);
      P256_To_Affine (PK_Jac);
      P256_Encode (PK_Enc, PK_Jac);
      P256_Decode (Peer_Pt, PK_Enc, Valid);
      if Valid = 0 then
         Sanitize (Blind_P);
         HC.Ext_Parse_Err := Internal_Error;
         return;
      end if;
      --  Shared secret: x-coord of [our_sk] * peer_pk
      P256_Decode (Peer_Pt, HC.KE.P256_PK, Valid);
      if Valid = 0 then
         Sanitize (Blind_P);
         HC.Ext_Parse_Err := Illegal_Parameter;
         return;  --  invalid peer pubkey

      end if;
      P256_Mul_Blinded (Peer_Pt, HC.KE.P256_SK, Blind_P);
      Sanitize (Blind_P);
      P256_To_Affine (Peer_Pt);
      declare
         Enc : Byte_Seq (0 .. 64);
      begin
         P256_Encode (Enc, Peer_Pt);
         --  RFC 8422 5.11 / RFC 8446 7.4.2: [sk]*peer = O (encoded as
         --  all-zero x and y; note (0, +/-sqrt(b)) is a valid point on P-256,
         --  whereas (0, 0) is not on the curve).
         if (for all I in N32 range 1 .. 64 => Enc (I) = 0) then
            HC.KE.Shared := (others => 0);
            HC.Ext_Parse_Err := Illegal_Parameter;
            return;
         end if;
         HC.KE.Shared := (others => 0);
         HC.KE.Shared (0 .. 31) := Enc (1 .. 32);
         Sanitize (Enc);   --  the shared secret's x-coordinate
      end;
      --  group(2) + key_len(2) + key(65) = 69
      KS_Raw (0) := 0;
      KS_Raw (1) := 16#17#;
      KS_Raw (2) := 0;
      KS_Raw (3) := 65;
      for I in N32 range 0 .. 64 loop
         KS_Raw (4 + I) := PK_Enc (I);
      end loop;
      KS_Raw_Len := 69;
      OK := True;
   end Generate_KS_P256;

   --  P-384 key share generation.
   --  OK = False if P384_ECDHE rejects HC.KE.P384_PK.
   procedure Generate_KS_P384
     (HC         : in out Handshake_Context;
      KS_Raw     : out KS_Raw_Buffer;
      KS_Raw_Len : out N32;
      OK         : out Boolean)
   with
     Post =>
       (if OK then KS_Raw_Len = 101 else KS_Raw_Len = 0)
       and then (if Local_Config_Valid (HC.Cfg.Local'Old) then Local_Config_Valid (HC.Cfg.Local))
       and then (if HC.Cfg.Local'Old /= null then HC.Cfg.Local /= null)
       and then (if HC.Cfg.Local'Old /= null and then HC.Cfg.Local'Old.Has_Identity
                 then HC.Cfg.Local /= null and then HC.Cfg.Local.Has_Identity)
       and then HC.Legacy_Session_ID_Len = HC.Legacy_Session_ID_Len'Old
       and then HC.Server_Random = HC.Server_Random'Old
   is
      PK_Enc  : Byte_Seq (0 .. 96);
      SS      : Bytes_48;
      SS_OK   : Boolean;
      Tmp_SK  : Bytes_48;
      Blind_G : Byte_Seq (0 .. 55) := (others => 0);   --  generator multiplication
      Blind_P : Byte_Seq (0 .. 55) := (others => 0);   --  peer-point multiplication
      Rand_OK : Boolean;
   begin
      KS_Raw := (others => 0);
      KS_Raw_Len := 0;
      OK := False;

      Draw_P384_Scalar (Tmp_SK, Rand_OK);
      if Rand_OK then
         Draw (Blind_G, Rand_OK);
      end if;
      if Rand_OK then
         Draw (Blind_P, Rand_OK);
      end if;
      if not Rand_OK then
         Sanitize (Tmp_SK);
         HC.Ext_Parse_Err := Entropy_Failure;
         return;
      end if;
      HC.KE.P384_SK := Tmp_SK;
      Sanitize (Tmp_SK);
      SPARKTLSCrypto.P384.Point.P384_Mulgen_Blinded (PK_Enc, HC.KE.P384_SK, Blind_G);
      Sanitize (Blind_G);
      if SPARKTLSCrypto.P384.Point.P384_Public_Key_Valid_Mask
           (PK_Enc (1 .. 48), PK_Enc (49 .. 96)) = 0
      then
         Sanitize (Blind_P);
         HC.Ext_Parse_Err := Internal_Error;
         return;
      end if;
      SPARKTLSCrypto.P384.Point.P384_ECDHE_Blinded
        (Secret => SS, OK => SS_OK, SK => HC.KE.P384_SK, Peer_PK => HC.KE.P384_PK,
         Blind => Blind_P);
      Sanitize (Blind_P);
      if not SS_OK then
         Sanitize (SS);
         HC.Ext_Parse_Err := Illegal_Parameter;
         return;
      end if;
      HC.KE.Shared := (others => 0);
      HC.KE.Shared (0 .. 47) := SS;
      Sanitize (SS);
      --  group(2) + key_len(2) + key(97) = 101
      KS_Raw (0) := 0;
      KS_Raw (1) := 16#18#;
      KS_Raw (2) := 0;
      KS_Raw (3) := 97;
      for I in N32 range 0 .. 96 loop
         KS_Raw (4 + I) := PK_Enc (I);
      end loop;
      KS_Raw_Len := 101;
      OK := True;
   end Generate_KS_P384;

   --  X25519MLKEM768 key share generation (draft-ietf-tls-ecdhe-mlkem):
   --  encapsulate to the client's ML-KEM-768 key and do X25519 against
   --  its X25519 half. Server share = ciphertext || X25519 pk; shared
   --  secret = ML-KEM secret || X25519 secret. OK = False (with
   --  illegal_parameter) if the client's encapsulation key fails the
   --  FIPS 203 7.2 check (BoGo CurveTest-Invalid-MLKEMEncapKeyNotReduced)
   --  or its X25519 point is of small order.
   procedure Generate_KS_Hybrid
     (HC         : in out Handshake_Context;
      KS_Raw     : out KS_Raw_Buffer;
      KS_Raw_Len : out N32;
      OK         : out Boolean)
   with
     Post =>
       (if OK then KS_Raw_Len = 4 + Hybrid_Server_Share_Len else KS_Raw_Len = 0)
       and then (if Local_Config_Valid (HC.Cfg.Local'Old) then Local_Config_Valid (HC.Cfg.Local))
       and then (if HC.Cfg.Local'Old /= null then HC.Cfg.Local /= null)
       and then (if HC.Cfg.Local'Old /= null and then Local_Config_Valid (HC.Cfg.Local'Old)
                 then Local_Config_Valid (HC.Cfg.Local))
       and then (if HC.Cfg.Local'Old /= null and then HC.Cfg.Local'Old.Has_Identity
                 then HC.Cfg.Local /= null and then HC.Cfg.Local.Has_Identity)
       and then HC.Legacy_Session_ID_Len = HC.Legacy_Session_ID_Len'Old
       and then HC.Server_Random = HC.Server_Random'Old
   is
      M         : Bytes_32;
      Rand_OK   : Boolean;
      SS        : MLKEM.Bytes_32;
      CT        : MLKEM.ML_KEM_768.Ciphertext;
      Tmp_SK    : Bytes_32 := (others => 0);
      PK_Bytes  : Bytes_32;
   begin
      KS_Raw := (others => 0);
      KS_Raw_Len := 0;
      OK := False;
      --  FIPS 203 7.2 on the client's encapsulation key: the modulus check.
      if not MLKEM.ML_KEM_768.EK_Valid_For_Encaps (HC.KE.Hybrid_Peer_EK) then
         HC.Ext_Parse_Err := Illegal_Parameter;
         return;
      end if;
      --  32 bytes of randomness for encapsulation, 32 for X25519
      Draw (Byte_Seq (M), Rand_OK);
      if Rand_OK then
         Draw (Byte_Seq (Tmp_SK), Rand_OK);
      end if;
      if not Rand_OK then
         Sanitize (M);
         Sanitize (Tmp_SK);
         HC.Ext_Parse_Err := Entropy_Failure;
         return;
      end if;
      HC.KE.Hybrid_SK := Tmp_SK;
      Sanitize (Tmp_SK);
      MLKEM.ML_KEM_768.MLKEM_Encaps (HC.KE.Hybrid_Peer_EK, MLKEM.Bytes_32 (M), SS, CT);
      Sanitize (M);
      HC.KE.Shared := (others => 0);
      HC.KE.Shared (0 .. 31) := Bytes_32 (SS);
      MLKEM.Sanitize (SS);
      SPARKTLSCrypto.X25519.Scalar_Mult_Base (PK_Bytes, HC.KE.Hybrid_SK);
      SPARKTLSCrypto.X25519.Scalar_Mult
        (HC.KE.Shared (32 .. 63), HC.KE.Hybrid_SK, HC.KE.Hybrid_Peer_PK);
      --  RFC 7748 6.1 small-subgroup defence on the X25519 half.
      if not Shared_Secret_Is_Acceptable_X25519 (HC.KE.Shared (32 .. 63)) then
         HC.KE.Shared := (others => 0);
         HC.Ext_Parse_Err := Illegal_Parameter;
         return;
      end if;
      --  group(2) + key_len(2) + ciphertext(1088) + pk(32)
      KS_Raw (0) := Byte (Group_X25519MLKEM768_Wire / 256);
      KS_Raw (1) := Byte (Group_X25519MLKEM768_Wire mod 256);
      KS_Raw (2) := Byte (Hybrid_Server_Share_Len / 256);
      KS_Raw (3) := Byte (Hybrid_Server_Share_Len mod 256);
      for I in N32 range 0 .. 1087 loop
         KS_Raw (4 + I) := Byte (CT (MLKEM.I32 (I)));
      end loop;
      for I in N32 range 0 .. 31 loop
         KS_Raw (4 + 1088 + I) := PK_Bytes (I);
      end loop;
      KS_Raw_Len := 4 + Hybrid_Server_Share_Len;
      OK := True;
   end Generate_KS_Hybrid;

   --  Pure ML-KEM-768 key share generation (draft-ietf-tls-mlkem):
   --  server share = ciphertext (1088), shared secret = 32 bytes.
   procedure Generate_KS_MLKEM768
     (HC         : in out Handshake_Context;
      KS_Raw     : out KS_Raw_Buffer;
      KS_Raw_Len : out N32;
      OK         : out Boolean)
   with
     Post =>
       (if OK then KS_Raw_Len = 4 + MLKEM768_Server_Share_Len else KS_Raw_Len = 0)
       and then (if Local_Config_Valid (HC.Cfg.Local'Old) then Local_Config_Valid (HC.Cfg.Local))
       and then (if HC.Cfg.Local'Old /= null then HC.Cfg.Local /= null)
       and then (if HC.Cfg.Local'Old /= null and then Local_Config_Valid (HC.Cfg.Local'Old)
                 then Local_Config_Valid (HC.Cfg.Local))
       and then (if HC.Cfg.Local'Old /= null and then HC.Cfg.Local'Old.Has_Identity
                 then HC.Cfg.Local /= null and then HC.Cfg.Local.Has_Identity)
       and then HC.Legacy_Session_ID_Len = HC.Legacy_Session_ID_Len'Old
       and then HC.Server_Random = HC.Server_Random'Old
   is
      M       : Bytes_32;
      Rand_OK : Boolean;
      SS      : MLKEM.Bytes_32;
      CT      : MLKEM.ML_KEM_768.Ciphertext;
   begin
      KS_Raw := (others => 0);
      KS_Raw_Len := 0;
      OK := False;
      if not MLKEM.ML_KEM_768.EK_Valid_For_Encaps (HC.KE.MLKEM768_Peer_EK) then
         HC.Ext_Parse_Err := Illegal_Parameter;
         return;
      end if;
      Draw (Byte_Seq (M), Rand_OK);
      if not Rand_OK then
         Sanitize (M);
         HC.Ext_Parse_Err := Entropy_Failure;
         return;
      end if;
      MLKEM.ML_KEM_768.MLKEM_Encaps (HC.KE.MLKEM768_Peer_EK, MLKEM.Bytes_32 (M), SS, CT);
      Sanitize (M);
      HC.KE.Shared := (others => 0);
      HC.KE.Shared (0 .. 31) := Bytes_32 (SS);
      MLKEM.Sanitize (SS);
      KS_Raw (0) := Byte (Group_MLKEM768_Wire / 256);
      KS_Raw (1) := Byte (Group_MLKEM768_Wire mod 256);
      KS_Raw (2) := Byte (MLKEM768_Server_Share_Len / 256);
      KS_Raw (3) := Byte (MLKEM768_Server_Share_Len mod 256);
      for I in N32 range 0 .. MLKEM768_Server_Share_Len - 1 loop
         KS_Raw (4 + I) := Byte (CT (MLKEM.I32 (I)));
      end loop;
      KS_Raw_Len := 4 + MLKEM768_Server_Share_Len;
      OK := True;
   end Generate_KS_MLKEM768;

   --  Pure ML-KEM-1024 key share generation (draft-ietf-tls-mlkem):
   --  server share = ciphertext (1568), shared secret = 32 bytes.
   procedure Generate_KS_MLKEM1024
     (HC         : in out Handshake_Context;
      KS_Raw     : out KS_Raw_Buffer;
      KS_Raw_Len : out N32;
      OK         : out Boolean)
   with
     Post =>
       (if OK then KS_Raw_Len = 4 + MLKEM1024_Server_Share_Len else KS_Raw_Len = 0)
       and then (if Local_Config_Valid (HC.Cfg.Local'Old) then Local_Config_Valid (HC.Cfg.Local))
       and then (if HC.Cfg.Local'Old /= null then HC.Cfg.Local /= null)
       and then (if HC.Cfg.Local'Old /= null and then Local_Config_Valid (HC.Cfg.Local'Old)
                 then Local_Config_Valid (HC.Cfg.Local))
       and then (if HC.Cfg.Local'Old /= null and then HC.Cfg.Local'Old.Has_Identity
                 then HC.Cfg.Local /= null and then HC.Cfg.Local.Has_Identity)
       and then HC.Legacy_Session_ID_Len = HC.Legacy_Session_ID_Len'Old
       and then HC.Server_Random = HC.Server_Random'Old
   is
      M       : Bytes_32;
      Rand_OK : Boolean;
      SS      : MLKEM.Bytes_32;
      CT      : MLKEM.ML_KEM_1024.Ciphertext;
   begin
      KS_Raw := (others => 0);
      KS_Raw_Len := 0;
      OK := False;
      if not MLKEM.ML_KEM_1024.EK_Valid_For_Encaps (HC.KE.MLKEM1024_Peer_EK) then
         HC.Ext_Parse_Err := Illegal_Parameter;
         return;
      end if;
      Draw (Byte_Seq (M), Rand_OK);
      if not Rand_OK then
         Sanitize (M);
         HC.Ext_Parse_Err := Entropy_Failure;
         return;
      end if;
      MLKEM.ML_KEM_1024.MLKEM_Encaps (HC.KE.MLKEM1024_Peer_EK, MLKEM.Bytes_32 (M), SS, CT);
      Sanitize (M);
      HC.KE.Shared := (others => 0);
      HC.KE.Shared (0 .. 31) := Bytes_32 (SS);
      MLKEM.Sanitize (SS);
      KS_Raw (0) := Byte (Group_MLKEM1024_Wire / 256);
      KS_Raw (1) := Byte (Group_MLKEM1024_Wire mod 256);
      KS_Raw (2) := Byte (MLKEM1024_Server_Share_Len / 256);
      KS_Raw (3) := Byte (MLKEM1024_Server_Share_Len mod 256);
      for I in N32 range 0 .. MLKEM1024_Server_Share_Len - 1 loop
         KS_Raw (4 + I) := Byte (CT (MLKEM.I32 (I)));
      end loop;
      KS_Raw_Len := 4 + MLKEM1024_Server_Share_Len;
      OK := True;
   end Generate_KS_MLKEM1024;

   procedure Select_Server_Key_Share
     (HC         : in out Handshake_Context;
      KS_Raw     : out KS_Raw_Buffer;
      KS_Raw_Len : out N32;
      OK         : out Boolean)
   with
     Pre =>
       Session_ID_Echo_RFC_8446_4_1_3 (HC)
       and then Random_Length_RFC_5246_7_4_1_2 (HC.Server_Random),
     Post =>
       (if OK
        then KS_Raw_Len in 36 | 69 | 101
                         | 4 + Hybrid_Server_Share_Len
                         | 4 + MLKEM768_Server_Share_Len
                         | 4 + MLKEM1024_Server_Share_Len
        else KS_Raw_Len = 0)
       and then (if Local_Config_Valid (HC.Cfg.Local'Old) then Local_Config_Valid (HC.Cfg.Local))
       and then (if HC.Cfg.Local'Old /= null then HC.Cfg.Local /= null)
       and then (if HC.Cfg.Local'Old /= null and then HC.Cfg.Local'Old.Has_Identity
                 then HC.Cfg.Local /= null and then HC.Cfg.Local.Has_Identity)
       and then Session_ID_Echo_RFC_8446_4_1_3 (HC)
       and then Random_Length_RFC_5246_7_4_1_2 (HC.Server_Random);

   procedure Select_Server_Key_Share
     (HC         : in out Handshake_Context;
      KS_Raw     : out KS_Raw_Buffer;
      KS_Raw_Len : out N32;
      OK         : out Boolean) is
      Allow_Classical : constant Boolean := HC.Cfg.PQ_Policy = PQ_Preferred;
      Allow_Hybrid    : constant Boolean :=
        HC.Cfg.PQ_Policy /= PQ_Pure_Only and then HC.Cfg.Offer_Post_Quantum;
      Allow_Pure_PQ   : constant Boolean :=
        HC.Cfg.PQ_Policy /= PQ_Preferred or else HC.Cfg.Offer_Post_Quantum;
   begin
      KS_Raw := (others => 0);

      --  Select key exchange group respecting PQ_Policy:
      --    PQ_Pure_Only: MLKEM1024 > MLKEM768 only
      --    PQ_Required:  X25519MLKEM768 > MLKEM1024 > MLKEM768 only
      --    PQ_Preferred: X25519MLKEM768 > MLKEM1024 > MLKEM768 > x25519 > P-256 > P-384
      HC.KE.Shared := (others => 0);
      if HC.HRR_Sent and then HC.HRR_Selected_Group = Group_X25519MLKEM768 then
         if not HC.Client_Has_X25519MLKEM768 or else not Allow_Hybrid then
            KS_Raw_Len := 0;
            OK := False;
            return;
         end if;
         HC.KE.Curve := Group_X25519MLKEM768;
         HC.KE.Negotiated := True;
         pragma Assert (Selected_Group_Was_Offered_RFC_8446_4_2_8 (HC));
         Generate_KS_Hybrid (HC, KS_Raw, KS_Raw_Len, OK);
         if not OK then
            KS_Raw_Len := 0;
            return;
         end if;
      elsif HC.HRR_Sent and then HC.HRR_Selected_Group = Group_MLKEM1024 then
         if not HC.Client_Has_MLKEM1024 or else not Allow_Pure_PQ then
            KS_Raw_Len := 0;
            OK := False;
            return;
         end if;
         HC.KE.Curve := Group_MLKEM1024;
         HC.KE.Negotiated := True;
         pragma Assert (Selected_Group_Was_Offered_RFC_8446_4_2_8 (HC));
         Generate_KS_MLKEM1024 (HC, KS_Raw, KS_Raw_Len, OK);
         if not OK then
            KS_Raw_Len := 0;
            return;
         end if;
      elsif HC.HRR_Sent and then HC.HRR_Selected_Group = Group_MLKEM768 then
         if not HC.Client_Has_MLKEM768 or else not Allow_Pure_PQ then
            KS_Raw_Len := 0;
            OK := False;
            return;
         end if;
         HC.KE.Curve := Group_MLKEM768;
         HC.KE.Negotiated := True;
         pragma Assert (Selected_Group_Was_Offered_RFC_8446_4_2_8 (HC));
         Generate_KS_MLKEM768 (HC, KS_Raw, KS_Raw_Len, OK);
         if not OK then
            KS_Raw_Len := 0;
            return;
         end if;
      elsif HC.HRR_Sent and then HC.HRR_Selected_Group = Group_X25519 then
         if not HC.Client_Has_X25519 or else not Allow_Classical then
            KS_Raw_Len := 0;
            OK := False;
            return;
         end if;
         HC.KE.Curve := Group_X25519;
         HC.KE.Negotiated := True;
         pragma Assert (Selected_Group_Was_Offered_RFC_8446_4_2_8 (HC));
         Generate_KS_X25519 (HC, KS_Raw, KS_Raw_Len, OK);
         if not OK then
            HC.Ext_Parse_Err := Illegal_Parameter;
            return;
         end if;
      elsif HC.HRR_Sent and then HC.HRR_Selected_Group = Group_Secp256r1 then
         if not HC.Client_Has_P256 or else not Allow_Classical then
            KS_Raw_Len := 0;
            OK := False;
            return;
         end if;
         HC.KE.Curve := Group_Secp256r1;
         HC.KE.Negotiated := True;
         pragma Assert (Selected_Group_Was_Offered_RFC_8446_4_2_8 (HC));
         Generate_KS_P256 (HC, KS_Raw, KS_Raw_Len, OK);
         if not OK then
            KS_Raw_Len := 0;
            return;
         end if;
      elsif HC.HRR_Sent and then HC.HRR_Selected_Group = Group_Secp384r1 then
         if not HC.Client_Has_P384 or else not Allow_Classical then
            KS_Raw_Len := 0;
            OK := False;
            return;
         end if;
         HC.KE.Curve := Group_Secp384r1;
         HC.KE.Negotiated := True;
         pragma Assert (Selected_Group_Was_Offered_RFC_8446_4_2_8 (HC));
         Generate_KS_P384 (HC, KS_Raw, KS_Raw_Len, OK);
         if not OK then
            KS_Raw_Len := 0;
            return;
         end if;
      elsif HC.HRR_Sent then
         KS_Raw_Len := 0;
         OK := False;
      elsif Allow_Hybrid and then HC.Client_Has_X25519MLKEM768 then
         HC.KE.Curve := Group_X25519MLKEM768;
         HC.KE.Negotiated := True;
         pragma Assert (Selected_Group_Was_Offered_RFC_8446_4_2_8 (HC));
         Generate_KS_Hybrid (HC, KS_Raw, KS_Raw_Len, OK);
         if not OK then
            KS_Raw_Len := 0;
            return;
         end if;
      elsif Allow_Pure_PQ and then HC.Client_Has_MLKEM1024 then
         HC.KE.Curve := Group_MLKEM1024;
         HC.KE.Negotiated := True;
         pragma Assert (Selected_Group_Was_Offered_RFC_8446_4_2_8 (HC));
         Generate_KS_MLKEM1024 (HC, KS_Raw, KS_Raw_Len, OK);
         if not OK then
            KS_Raw_Len := 0;
            return;
         end if;
      elsif Allow_Pure_PQ and then HC.Client_Has_MLKEM768 then
         HC.KE.Curve := Group_MLKEM768;
         HC.KE.Negotiated := True;
         pragma Assert (Selected_Group_Was_Offered_RFC_8446_4_2_8 (HC));
         Generate_KS_MLKEM768 (HC, KS_Raw, KS_Raw_Len, OK);
         if not OK then
            KS_Raw_Len := 0;
            return;
         end if;
      elsif Allow_Classical
        and then HC.Client_Has_X25519
        and then Group_Allowed (HC.Cfg.Algorithms, Group_X25519)
      then
         HC.KE.Curve := Group_X25519;
         HC.KE.Negotiated := True;
         pragma Assert (Selected_Group_Was_Offered_RFC_8446_4_2_8 (HC));
         Generate_KS_X25519 (HC, KS_Raw, KS_Raw_Len, OK);
         if not OK then
            --  RFC 7748 6.1: peer sent a small-order point.
            HC.Ext_Parse_Err := Illegal_Parameter;
            return;
         end if;
      elsif Allow_Classical and then HC.Client_Has_P256 then
         HC.KE.Curve := Group_Secp256r1;
         HC.KE.Negotiated := True;
         pragma Assert (Selected_Group_Was_Offered_RFC_8446_4_2_8 (HC));
         Generate_KS_P256 (HC, KS_Raw, KS_Raw_Len, OK);
         if not OK then
            KS_Raw_Len := 0;
            return;
         end if;
      elsif Allow_Classical and then HC.Client_Has_P384 then
         HC.KE.Curve := Group_Secp384r1;
         HC.KE.Negotiated := True;
         pragma Assert (Selected_Group_Was_Offered_RFC_8446_4_2_8 (HC));
         Generate_KS_P384 (HC, KS_Raw, KS_Raw_Len, OK);
         if not OK then
            KS_Raw_Len := 0;
            return;
         end if;
      else
         --  No common key exchange group.
         KS_Raw_Len := 0;
         OK := False;
      end if;
   end Select_Server_Key_Share;

   --  The RecordFlux literal for a TLS 1.3 suite: Wire_Of gives the two
   --  bytes, the generated setters want the enumeration.
   function RFLX_Suite (S : TLS13_Suite) return RFLX.Tls_Parameters.TLS_Cipher_Suites_Enum
   is (case S is
         when Suite_AES_128_GCM_SHA256       => RFLX.Tls_Parameters.TLS_AES_128_GCM_SHA256,
         when Suite_AES_256_GCM_SHA384       => RFLX.Tls_Parameters.TLS_AES_256_GCM_SHA384,
         when Suite_CHACHA20_POLY1305_SHA256 => RFLX.Tls_Parameters.TLS_CHACHA20_POLY1305_SHA256);

   procedure Build_HRR_Message
     (Negotiated : in Supported_Suite;
      Group      : in ECDHE_Group;
      HC         : in Engaged_Context;
      Result     : out Byte_Seq;
      Len        : out N32)
   is
      use RFLX.TLS_Handshake.Hello_Retry_Request;
      --  Generous buffer, as the ClientHello builder learned: the message body
      --  is 52 .. 84 bytes; sizing the buffer to it would only buy the
      --  Available_Space accounting chain back.
      HRR_Buf_Len : constant := 128;
      Sid_Len     : constant N32 := N32 (HC.Legacy_Session_ID_Len);
      Sid         : constant Byte_Seq := Byte_Seq (HC.Legacy_Session_ID);
      Body_Len    : constant N32 := 2 + 32 + 1 + Sid_Len + 2 + 1 + 2 + 12;
      Suite       : RFLX.Tls_Parameters.TLS_Cipher_Suites_Enum;
      Ctx         : Context;
   begin
      Result := (others => 0);
      Len := 0;
      if Negotiated not in TLS13_Suite then
         return;
      end if;
      Suite := RFLX_Suite (Negotiated);

      declare
         --  Inline scratch (no heap): the HRR body is at most HRR_Buf_Len bytes;
         --  Borrow's Post pins the bounds, Discard returns the view.
         Scratch : aliased RBT.Bytes (1 .. HRR_Buf_Len) := (others => 0);
         Holder  : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
         Buf     : RBT.Bytes_Ptr;
      begin
         SPARKTLS.RFLX_Borrow.Borrow (Scratch, Scratch'First, Scratch'Last, Holder, Buf);
         Initialize (Ctx, Buf);
         Set_Legacy_Version (Ctx, RFLX.TLS_Common.TLS_1_2);
         Set_Random (Ctx, To_RFLX (Byte_Seq (HRR_Sentinel)));
         Set_Legacy_Session_ID_Length
           (Ctx, RFLX.TLS_Handshake.Legacy_Session_ID_Length (Sid_Len));
         if Sid_Len = 0 then
            Set_Legacy_Session_ID_Empty (Ctx);
         else
            Set_Legacy_Session_ID (Ctx, To_RFLX (Sid (0 .. Sid_Len - 1)));
         end if;
         Set_Cipher_Suite_TLS_Suite (Ctx, Suite);
         Set_Legacy_Compression_Method (Ctx, 0);
         Set_Extensions_Length (Ctx, 12);

         declare
            Exts : RFLX.TLS_Handshake.HRR_Extensions_TLS.Context;
         begin
            Switch_To_Extensions_TLS (Ctx, Exts);

            --  key_share (RFC 8446 4.2.8): in a HelloRetryRequest only the
            --  selected group, no key exchange.
            declare
               E : RFLX.TLS_Handshake.HRR_Extension_TLS.Context;
               G : constant Unsigned_16 := ECDHE_Group_Wire (Group);
            begin
               RFLX.TLS_Handshake.HRR_Extensions_TLS.Switch (Exts, E);
               RFLX.TLS_Handshake.HRR_Extension_TLS.Set_Tag
                 (E, RFLX.Tls_Extensiontype_Values.Key_Share);
               RFLX.TLS_Handshake.HRR_Extension_TLS.Set_Data_Length (E, 2);
               RFLX.TLS_Handshake.HRR_Extension_TLS.Set_Data
                 (E, (RBT.Byte (G / 256), RBT.Byte (G mod 256)));
               RFLX.TLS_Handshake.HRR_Extensions_TLS.Update (Exts, E);
            end;

            --  supported_versions (RFC 8446 4.2.1): the selected version.
            declare
               E : RFLX.TLS_Handshake.HRR_Extension_TLS.Context;
            begin
               RFLX.TLS_Handshake.HRR_Extensions_TLS.Switch (Exts, E);
               RFLX.TLS_Handshake.HRR_Extension_TLS.Set_Tag
                 (E, RFLX.Tls_Extensiontype_Values.Supported_Versions);
               RFLX.TLS_Handshake.HRR_Extension_TLS.Set_Data_Length (E, 2);
               RFLX.TLS_Handshake.HRR_Extension_TLS.Set_Data (E, (16#03#, 16#04#));
               RFLX.TLS_Handshake.HRR_Extensions_TLS.Update (Exts, E);
            end;

            Update_Extensions_TLS (Ctx, Exts);
         end;

         Take_Buffer (Ctx, Buf);
         --  Handshake header by hand for now (type + 3-byte length), as the
         --  other RecordFlux builders do; the outer TLS_Handshake context is
         --  the remaining half-step (task 147).
         Result (0) := HS_Msg_Wire (HT_Server_Hello);
         Result (1) := 0;
         Result (2) := 0;
         Result (3) := Byte (Body_Len);
         Result (4 .. 4 + Body_Len - 1) := To_NaCl (Buf.all (1 .. RBT.Index (Body_Len)));
         SPARKTLS.RFLX_Borrow.Discard (Buf);
      end;
      Len := 4 + Body_Len;
   end Build_HRR_Message;

   procedure Build_Server_Hello
     (Negotiated : in TLS13_Suite;
      HC         : in out Engaged_Context;
      Arena_Storage : in out Arena_Bytes;
      Result     : out Byte_Seq;
      Len        : out N32)
   is
      --  The build-side message type (extensions unconditional); Server_Hello
      --  is the parse type. Same wire layout.
      use RFLX.TLS_Handshake.Server_Hello_Ext;

      --  Generous buffer: body is at most 40 + 32 + 1588 = 1660 bytes (MLKEM1024).
      SH_Buf_Len : constant := 2048;
      Sid_Len    : constant N32 := N32 (HC.Legacy_Session_ID_Len);
      Sid        : constant Byte_Seq := Byte_Seq (HC.Legacy_Session_ID);
      KS_Raw     : KS_Raw_Buffer;
      KS_Raw_Len : N32;
      Ext_Total  : N32;
      Body_Len   : N32;
      Ctx        : Context;
      Holder     : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
      Buf        : RBT.Bytes_Ptr;
   begin
      Result := (others => 0);
      Len := 0;

      --  Server random. RFC 8446 4.1.3 reserves the HelloRetryRequest
      --  sentinel, so regenerate on that astronomical collision.
      declare
         Tmp_SR  : Bytes_32;
         Rand_OK : Boolean;
      begin
         loop
            Draw (Byte_Seq (Tmp_SR), Rand_OK);
            if not Rand_OK then
               HC.Ext_Parse_Err := Entropy_Failure;
               return;
            end if;
            exit when Tmp_SR /= HRR_Sentinel;
         end loop;
         HC.Server_Random := Tmp_SR;
      end;

      declare
         KS_OK : Boolean;
      begin
         Select_Server_Key_Share (HC, KS_Raw, KS_Raw_Len, KS_OK);
         if not KS_OK then
            --  No common group or an invalid peer share: Len = 0 and the
            --  caller sends handshake_failure unless HC.Ext_Parse_Err says
            --  something more specific.
            return;
         end if;
      end;
      if KS_Raw_Len not in 36 | 69 | 101
                         | 4 + Hybrid_Server_Share_Len
                         | 4 + MLKEM768_Server_Share_Len
                         | 4 + MLKEM1024_Server_Share_Len
      then
         return;
      end if;

      --  key_share (4 + entry) + supported_versions (6) [+ pre_shared_key (6)]
      Ext_Total := 4 + KS_Raw_Len + 6 + (if HC.Using_PSK then 6 else 0);
      --  version(2) + random(32) + sid_len(1) + sid + suite(2) + comp(1) + ext_len(2)
      Body_Len := 40 + Sid_Len + Ext_Total;

      --  Borrow the inline per-slot arena: the Borrow Post pins Buf'First = 1
      --  and Buf'Last = RFLX_Arena_Size, which anchors every Set_* space
      --  precondition. No heap, no per-message new/free; Discard below.
      declare
      begin
         SPARKTLS.RFLX_Borrow.Borrow
           (Arena_Storage, Arena_Storage'First, Arena_Storage'Last, Holder, Buf);
         Initialize (Ctx, Buf);
         Set_Legacy_Version (Ctx, RFLX.TLS_Common.TLS_1_2);
         Set_Random (Ctx, To_RFLX (Byte_Seq (HC.Server_Random)));
         --  RFC 8446 4.1.3: echo the client's session_id at its real length.
         Set_Legacy_Session_ID_Length
           (Ctx, RFLX.TLS_Handshake.Legacy_Session_ID_Length (Sid_Len));
         if Sid_Len = 0 then
            Set_Legacy_Session_ID_Empty (Ctx);
         else
            Set_Legacy_Session_ID (Ctx, To_RFLX (Sid (0 .. Sid_Len - 1)));
         end if;
         Set_Cipher_Suite_TLS_Suite (Ctx, RFLX_Suite (Negotiated));
         Set_Legacy_Compression_Method (Ctx, 0);
         Set_Extensions_Length
           (Ctx, RFLX.TLS_Handshake.Server_Hello_Extensions_Length (Ext_Total));

         declare
            Exts : RFLX.TLS_Handshake.SH_Extensions_TLS.Context;
         begin
            Switch_To_Extensions_TLS (Ctx, Exts);

            --  key_share (RFC 8446 4.2.8): the selected group and our share,
            --  already in KeyShareEntry wire form from Select_Server_Key_Share.
            declare
               E : RFLX.TLS_Handshake.SH_Extension_TLS.Context;
            begin
               RFLX.TLS_Handshake.SH_Extensions_TLS.Switch (Exts, E);
               RFLX.TLS_Handshake.SH_Extension_TLS.Set_Tag
                 (E, RFLX.Tls_Extensiontype_Values.Key_Share);
               RFLX.TLS_Handshake.SH_Extension_TLS.Set_Data_Length
                 (E, RFLX.TLS_Handshake.Data_Length (KS_Raw_Len));
               RFLX.TLS_Handshake.SH_Extension_TLS.Set_Data
                 (E, To_RFLX (KS_Raw (0 .. KS_Raw_Len - 1)));
               RFLX.TLS_Handshake.SH_Extensions_TLS.Update (Exts, E);
            end;

            --  supported_versions (RFC 8446 4.2.1): the selected version.
            declare
               E : RFLX.TLS_Handshake.SH_Extension_TLS.Context;
            begin
               RFLX.TLS_Handshake.SH_Extensions_TLS.Switch (Exts, E);
               RFLX.TLS_Handshake.SH_Extension_TLS.Set_Tag
                 (E, RFLX.Tls_Extensiontype_Values.Supported_Versions);
               RFLX.TLS_Handshake.SH_Extension_TLS.Set_Data_Length (E, 2);
               RFLX.TLS_Handshake.SH_Extension_TLS.Set_Data (E, (16#03#, 16#04#));
               RFLX.TLS_Handshake.SH_Extensions_TLS.Update (Exts, E);
            end;

            --  pre_shared_key (RFC 8446 4.2.11): selected_identity 0, the
            --  only identity this server ever accepts.
            if HC.Using_PSK then
               declare
                  E : RFLX.TLS_Handshake.SH_Extension_TLS.Context;
               begin
                  RFLX.TLS_Handshake.SH_Extensions_TLS.Switch (Exts, E);
                  RFLX.TLS_Handshake.SH_Extension_TLS.Set_Tag
                    (E, RFLX.Tls_Extensiontype_Values.Pre_Shared_Key);
                  RFLX.TLS_Handshake.SH_Extension_TLS.Set_Data_Length (E, 2);
                  RFLX.TLS_Handshake.SH_Extension_TLS.Set_Data (E, (0, 0));
                  RFLX.TLS_Handshake.SH_Extensions_TLS.Update (Exts, E);
               end;
            end if;

            Update_Extensions_TLS (Ctx, Exts);
         end;

         Take_Buffer (Ctx, Buf);
         --  Handshake header by hand for now (type + 3-byte length), as the
         --  other RecordFlux builders do; the outer TLS_Handshake context is
         --  the remaining half-step (task 147).
         Result (0) := HS_Msg_Wire (HT_Server_Hello);
         --  3-byte body length (RFC 8446 4): 40 + sid + extensions, which
         --  passes 255 with an X25519MLKEM768 share.
         Result (1) := Byte (Body_Len / 65536);
         Result (2) := Byte ((Body_Len / 256) mod 256);
         Result (3) := Byte (Body_Len mod 256);
         Result (4 .. 4 + Body_Len - 1) := To_NaCl (Buf.all (1 .. RBT.Index (Body_Len)));
         SPARKTLS.RFLX_Borrow.Discard (Buf);
         --  No free: Arena is the reusable session buffer, returned above.
      end;
      Len := 4 + Body_Len;
   end Build_Server_Hello;

   procedure Build_Encrypted_Extensions
     (S               : in Session;
      Negotiated_ALPN : out Hostname_Buf;
      Arena_Storage   : in out Arena_Bytes;
      Result          : out Byte_Seq;
      Len             : out N32)
   is
      Selected_ALPN : constant Hostname_Buf := Select_ALPN (S.HC);
      ALPN_Match    : constant Boolean := Selected_ALPN.Len > 0;
      subtype EE_ALPN_Protocol_Len is Natural range 0 .. Max_Hostname_Len;
      subtype EE_ALPN_Ext_Len is N32 range 0 .. 262;
      subtype EE_SNI_Ext_Len is N32 range 0 .. 4;
      subtype EE_Ext_List_Len is N32 range 0 .. 266;
      subtype EE_Body_Len is N32 range 2 .. 268;
      subtype EE_Msg_Len is N32 range 6 .. 272;

      ALPN_PL      : constant EE_ALPN_Protocol_Len := (if ALPN_Match then Selected_ALPN.Len else 0);
      --  ALPN ext: tag(2) + len(2) + list_len(2) + proto_len(1) + proto(N)
      ALPN_Ext_Len : constant EE_ALPN_Ext_Len := (if ALPN_Match then N32 (7 + ALPN_PL) else 0);
      --  RFC 6066 3 / RFC 8446 4.2: server_name acknowledgement
      --  has an empty extension_data body.  RFC 8446 4.6.1 omits it
      --  on resumption unless the server accepts early data, which this
      --  implementation does not.
      SNI_Ext_Len  : constant EE_SNI_Ext_Len :=
        (if S.HC.Cfg.Ack_Server_Name and then S.HC.Peer_SNI.Len > 0 and then not S.HC.Using_PSK
         then 4
         else 0);

      Ext_Len  : constant EE_Ext_List_Len := SNI_Ext_Len + ALPN_Ext_Len;
      Body_Len : constant EE_Body_Len := 2 + Ext_Len;  --  ext_list_len(2) + exts
      Msg_Len  : constant EE_Msg_Len := 4 + Body_Len;
   begin
      --  Unchanged unless an ALPN protocol is selected below.
      Negotiated_ALPN := S.Negotiated_ALPN;
      Result := (others => 0);

      declare
         package EE      renames RFLX.TLS_Handshake.Encrypted_Extensions;
         package EE_Seq  renames RFLX.TLS_Handshake.EE_Extensions;
         package EE_Elem renames RFLX.TLS_Handshake.EE_Extension;
         Buf    : RBT.Bytes_Ptr;
         Holder : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
         Ctx : EE.Context;
      begin
         if Msg_Len > N32 (Result'Length) then
            --  Dead branch (Msg_Len <= 272 <= Result'Length by the subtype and
            --  Pre); assigned so flow sees Len initialized on every path.
            Len := Msg_Len;
            return;
         end if;

         SPARKTLS.RFLX_Borrow.Borrow
           (Arena_Storage, Arena_Storage'First, Arena_Storage'Last, Holder, Buf);
         EE.Initialize (Ctx, Buf);
         EE.Set_Length (Ctx, RFLX.TLS_Handshake.Encrypted_Extensions_Length (Ext_Len));

         --  RFC 8446 4.3.1: the extension list may be empty (no ALPN match, no SNI
         --  ack). Switch_To_Extensions needs a non-empty field; an empty list is
         --  finished with Initialize_Extensions, RecordFlux's empty-sequence idiom.
         if Ext_Len > 0 then
            declare
               Exts : EE_Seq.Context;
            begin
               EE.Switch_To_Extensions (Ctx, Exts);

               --  RFC 6066 3 / RFC 8446 4.4.1: server_name acknowledgement, empty body.
               if SNI_Ext_Len > 0 then
                  declare
                     E : EE_Elem.Context;
                  begin
                     EE_Seq.Switch (Exts, E);
                     EE_Elem.Set_Tag (E, RFLX.Tls_Extensiontype_Values.Server_Name);
                     EE_Elem.Set_Data_Length (E, 0);
                     EE_Elem.Set_Data_Empty (E);
                     EE_Seq.Update (Exts, E);
                  end;
               end if;

               --  RFC 7301: application_layer_protocol_negotiation, the selected
               --  protocol. Body = protocol_name_list<1..>: list_len(2) +
               --  proto_len(1) + proto, laid down as the extension's opaque data.
               if ALPN_Match then
                  declare
                     E     : EE_Elem.Context;
                     A_Len : constant N32 := N32 (ALPN_PL);
                     A_Body : Byte_Seq (0 .. 2 + A_Len) := (others => 0);
                  begin
                     A_Body (0) := Byte ((A_Len + 1) / 256);
                     A_Body (1) := Byte ((A_Len + 1) mod 256);
                     A_Body (2) := Byte (A_Len);
                     for I in 1 .. ALPN_PL loop
                        A_Body (2 + N32 (I)) := Byte (Character'Pos (Selected_ALPN.Data (I)));
                     end loop;
                     EE_Seq.Switch (Exts, E);
                     EE_Elem.Set_Tag
                       (E, RFLX.Tls_Extensiontype_Values.Application_Layer_Protocol_Negotiation);
                     EE_Elem.Set_Data_Length (E, RFLX.TLS_Handshake.Data_Length (3 + A_Len));
                     EE_Elem.Set_Data (E, To_RFLX (A_Body));
                     EE_Seq.Update (Exts, E);
                     Negotiated_ALPN := Selected_ALPN;
                  end;
               end if;

               EE.Update_Extensions (Ctx, Exts);
            end;
         else
            EE.Initialize_Extensions (Ctx);
         end if;

         EE.Take_Buffer (Ctx, Buf);
         Result (0) := HS_Msg_Wire (HT_Encrypted_Extensions);
         Result (1) := Byte (Body_Len / 65536);
         Result (2) := Byte ((Body_Len / 256) mod 256);
         Result (3) := Byte (Body_Len mod 256);
         Result (4 .. 4 + Body_Len - 1) := To_NaCl (Buf.all (1 .. RBT.Index (Body_Len)));
         SPARKTLS.RFLX_Borrow.Discard (Buf);
         Len := Msg_Len;
      end;
   end Build_Encrypted_Extensions;

   procedure Build_Certificate_Request
     (Arena_Storage         : in out Arena_Bytes;
      Result                : out Byte_Seq;
      Len                   : out N32;
      PQ_Policy             : in Post_Quantum_Policy := PQ_Preferred;
      Verify_Sig_Algos      : in Sig_Algo_List := (others => Scheme_None);
      Verify_Sig_Algo_Count : in Natural := 0) is
      use RFLX.TLS_Handshake.Certificate_Request;
      use RFLX.Tls_Extensiontype_Values;
      use type RBT.Bytes;

      W_MLDSA_65            : constant Unsigned_16 := 16#0905#;
      W_MLDSA_87            : constant Unsigned_16 := 16#0906#;
      W_MLDSA_44            : constant Unsigned_16 := 16#0904#;
      Sig_Ed25519           : constant Unsigned_16 := 16#0807#;
      Sig_ECDSA_P256_SHA256 : constant Unsigned_16 := 16#0403#;
      Sig_ECDSA_P384_SHA384 : constant Unsigned_16 := 16#0503#;
      Sig_RSA_PSS_SHA256    : constant Unsigned_16 := 16#0804#;
      Sig_RSA_PSS_SHA384    : constant Unsigned_16 := 16#0805#;
      Sig_RSA_PSS_SHA512    : constant Unsigned_16 := 16#0806#;

      function U16_Bytes (V : Unsigned_16) return RBT.Bytes
      is ((1 => RBT.Byte (V / 256), 2 => RBT.Byte (V mod 256)));

      --  TLS 1.3 CertificateRequest.signature_algorithms extension data:
      --  Honor Verify_Sig_Algos when configured (filtered by PQ_Policy);
      --  otherwise emit the default PQ-only or PQ-preferred TLS 1.3 list.
      PQ_Only_List : constant RBT.Bytes :=
        U16_Bytes (W_MLDSA_65)
        & U16_Bytes (W_MLDSA_87)
        & U16_Bytes (W_MLDSA_44);
      Full_List    : constant RBT.Bytes :=
        PQ_Only_List
        & U16_Bytes (Sig_Ed25519)
        & U16_Bytes (Sig_ECDSA_P256_SHA256)
        & U16_Bytes (Sig_ECDSA_P384_SHA384)
        & U16_Bytes (Sig_RSA_PSS_SHA256)
        & U16_Bytes (Sig_RSA_PSS_SHA384)
        & U16_Bytes (Sig_RSA_PSS_SHA512);
      Custom_Buf : RBT.Bytes (1 .. RBT.Index (2 * Max_Sig_Algos)) := (others => 0);
      Custom_Len : N32 := 0;
   begin
      Result := (others => 0);
      Len := 0;

      if Verify_Sig_Algo_Count > 0 then
         for J in 0 .. Verify_Sig_Algo_Count - 1 loop
            pragma Loop_Invariant (Custom_Len <= N32 (J) * 2);
            declare
               Sch : constant Maybe_Sig_Scheme := Verify_Sig_Algos (J);
            begin
               if Sch /= Scheme_None
                 and then Sig_Scheme_Allowed_For_PQ (PQ_Policy, Sch)
                 and then Custom_Len + 2 <= N32 (Custom_Buf'Length)
               then
                  declare
                     W : constant Unsigned_16 := Unsigned_16 (Sig_Scheme_Wire (Sch));
                  begin
                     Custom_Buf (RBT.Index (Custom_Len + 1)) := RBT.Byte (W / 256);
                     Custom_Buf (RBT.Index (Custom_Len + 2)) := RBT.Byte (W mod 256);
                     Custom_Len := Custom_Len + 2;
                  end;
               end if;
            end;
         end loop;
         if Custom_Len = 0 then
            return;
         end if;
      end if;

      declare
         Sig_Algo_Data : constant RBT.Bytes :=
           (if Verify_Sig_Algo_Count > 0 then
              (1 => 0, 2 => RBT.Byte (Custom_Len)) & Custom_Buf (1 .. RBT.Index (Custom_Len))
            elsif PQ_Policy = PQ_Preferred then
              (1 => 0, 2 => RBT.Byte (Full_List'Length)) & Full_List
            else
              (1 => 0, 2 => RBT.Byte (PQ_Only_List'Length)) & PQ_Only_List);

         --  Extension: type(2) + data_len(2) + data
         Ext_Len  : constant N32 := 4 + N32 (Sig_Algo_Data'Length);
         --  Body: context_len(1) + ext_list_len(2) + extension.
         Body_Len : constant N32 := 1 + 2 + Ext_Len;
         Msg_Len  : constant N32 := 4 + Body_Len;
         Ctx      : Context;
      begin
         if Msg_Len > N32 (Result'Length) then
            return;
         end if;

         declare
            Holder : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
            Buf    : RBT.Bytes_Ptr;
         begin
            SPARKTLS.RFLX_Borrow.Borrow
              (Arena_Storage, Arena_Storage'First, Arena_Storage'Last, Holder, Buf);
            Initialize (Ctx, Buf);

            --  Empty certificate_request_context
            Set_Certificate_Request_Context_Length (Ctx, 0);
            Set_Certificate_Request_Context_Empty (Ctx);

            --  Extensions
            Set_Extensions_Length
              (Ctx, RFLX.TLS_Handshake.Certificate_Request_Extensions_Length (Ext_Len));

            declare
               Ext_Seq_Ctx : RFLX.TLS_Handshake.CR_Extensions.Context;
            begin
               Switch_To_Extensions (Ctx, Ext_Seq_Ctx);

               --  Build signature_algorithms extension
               --  The single signature_algorithms extension, built in place inside
               --  the sequence (Switch/Set/Update) as Build_Encrypted_Extensions does:
               --  no separate element buffer, no copy.
               declare
                  E_Ctx : RFLX.TLS_Handshake.CR_Extension.Context;
               begin
                  RFLX.TLS_Handshake.CR_Extensions.Switch (Ext_Seq_Ctx, E_Ctx);
                  RFLX.TLS_Handshake.CR_Extension.Set_Tag (E_Ctx, Signature_Algorithms);
                  RFLX.TLS_Handshake.CR_Extension.Set_Data_Length
                    (E_Ctx, RFLX.TLS_Handshake.Data_Length (Sig_Algo_Data'Length));
                  RFLX.TLS_Handshake.CR_Extension.Set_Data (E_Ctx, Sig_Algo_Data);
                  RFLX.TLS_Handshake.CR_Extensions.Update (Ext_Seq_Ctx, E_Ctx);
               end;

               Update_Extensions (Ctx, Ext_Seq_Ctx);
            end;

            Take_Buffer (Ctx, Buf);

            --  Prepend handshake header
            Result (0) := HS_Msg_Wire (HT_Certificate_Request);
            Result (1) := Byte (Body_Len / 65536);
            Result (2) := Byte ((Body_Len / 256) mod 256);
            Result (3) := Byte (Body_Len mod 256);
            Result (4 .. 4 + Body_Len - 1) := To_NaCl (Buf.all (1 .. RBT.Index (Body_Len)));
            SPARKTLS.RFLX_Borrow.Discard (Buf);
         end;

         Len := Msg_Len;
      end;
   end Build_Certificate_Request;

   procedure Build_Certificate_Chain
     (Id            : in Identity;
      Staple        : in Boolean;
      Arena_Storage : in out Arena_Bytes;
      Result        : out Byte_Seq;
      Len           : out N32) is
      package C13         renames RFLX.TLS_Handshake.Certificate;
      package C13_Entries renames RFLX.TLS_Handshake.Certificate_Entries;
      package C13_Entry   renames RFLX.TLS_Handshake.Certificate_Entry;
      use type RBT.Bit_Length;

      --  Wire size of one CertificateEntry: 3-byte length + DER + 2-byte
      --  (empty) extensions_length.
      Entry_Overhead : constant N32 := 5;

      --  The leaf's status_request extension (RFC 6066 8), when stapling:
      --  extension_type(2) + extension_data length(2) + CertificateStatus
      --  { status_type(1) = ocsp, response<1..2^24-1> (3 + N) }.
      Staple_Len   : constant N32 :=
        (if Staple then Id.OCSP_Staple_Len else 0);
      Leaf_Ext_Len : constant N32 := (if Staple_Len > 0 then 8 + Staple_Len else 0);
      --  Wire size of the leaf entry, extension included.
      Leaf_Len     : constant N32 := Entry_Overhead + Id.NaCl_Cert_Len + Leaf_Ext_Len;

      --  Ghost tally: wire bytes of the intermediates From .. Int_Count - 1.
      --  Both loops below are invariant-linked to it, so the space the
      --  sequence has left is always exactly what the remaining entries need.
      function Tail_Len (Id : Identity; From : Natural) return N32
      is (if From >= Id.Int_Count then 0
          else (if Id.Ints (From).Present
                then Entry_Overhead + N32 (Id.Ints (From).DER_Len) else 0)
               + Tail_Len (Id, From + 1))
      with
        Ghost,
        Pre  => From <= Id.Int_Count and then Id.Int_Count <= Max_Pool_Size,
        Post => Tail_Len'Result
                <= N32 (Id.Int_Count - From) * (Entry_Overhead + N32 (Max_Cert_DER)),
        Subprogram_Variant => (Decreases => Id.Int_Count - From);

      List_Len : N32;
   begin
      Result := (others => 0);
      Len := 0;

      if not Id.Has_Identity or else Id.NaCl_Cert_Len = 0 then
         return;
      end if;

      --  Leaf first, then every present intermediate.
      List_Len := Leaf_Len;
      for I in 0 .. Id.Int_Count - 1 loop
         pragma
           Loop_Invariant
             (List_Len <= Leaf_Len + N32 (I) * (Entry_Overhead + N32 (Max_Cert_DER)));
         pragma Loop_Invariant (List_Len >= Leaf_Len);
         pragma
           Loop_Invariant
             (List_Len = Leaf_Len + (Tail_Len (Id, 0) - Tail_Len (Id, I)));
         if Id.Ints (I).Present then
            List_Len := List_Len + Entry_Overhead + N32 (Id.Ints (I).DER_Len);
         end if;
      end loop;
      pragma Assert (List_Len = Leaf_Len + Tail_Len (Id, 0));

      declare
         Body_Len : constant N32 := 1 + 3 + List_Len;
         Msg_Len  : constant N32 := 4 + Body_Len;
         Buf      : RBT.Bytes_Ptr;
         Holder   : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
         Ctx      : C13.Context;
         Entries  : C13_Entries.Context;

         --  One entry in place inside the sequence. Analyzed on its own (it
         --  has a contract), so the Post carries the sequence frame and the
         --  exact space consumed back to the caller.
         procedure Put_Entry (DER : in Byte_Seq; DER_Len : in N32)
         with
           Pre =>
             DER'First = 0
             and then DER_Len in 1 .. N32 (Max_Cert_DER)
             and then DER'Last >= DER_Len - 1
             and then C13_Entries.Has_Buffer (Entries)
             and then C13_Entries.Valid (Entries)
             and then C13_Entries.Available_Space (Entries)
                      >= RBT.Bit_Length (Entry_Overhead + DER_Len) * 8,
           Post =>
             C13_Entries.Has_Buffer (Entries)
             and C13_Entries.Valid (Entries)
             and C13_Entries.Available_Space (Entries)
                 = C13_Entries.Available_Space (Entries)'Old
                   - RBT.Bit_Length (Entry_Overhead + DER_Len) * 8
             and Entries.Buffer_First = Entries.Buffer_First'Old
             and Entries.Buffer_Last = Entries.Buffer_Last'Old
             and Entries.First = Entries.First'Old
             and Entries.Last = Entries.Last'Old
         is
            E : C13_Entry.Context;
         begin
            C13_Entries.Switch (Entries, E);
            C13_Entry.Set_Cert_Data_Length (E, RFLX.TLS_Handshake.Cert_Data_Length (DER_Len));
            C13_Entry.Set_Cert_Data (E, To_RFLX (DER (0 .. DER_Len - 1)));
            C13_Entry.Set_Extensions_Length (E, 0);
            C13_Entry.Set_Extensions_Empty (E);
            C13_Entries.Update (Entries, E);
         end Put_Entry;

         --  The leaf entry with an extensions block of Ext_Len bytes reserved
         --  for status_request (RFC 6066 8). Same frame as Put_Entry; the
         --  block's content is written straight into Result once the message
         --  is assembled (below), which keeps this on Put_Entry's proof path
         --  instead of driving the RFLX extension sequence.
         procedure Put_Leaf_Entry (DER : in Byte_Seq; DER_Len : in N32; Ext_Len : in N32)
         with
           Pre =>
             DER'First = 0
             and then DER_Len in 1 .. N32 (Max_Cert_DER)
             and then DER'Last >= DER_Len - 1
             and then Ext_Len in 9 .. 8 + N32 (Max_OCSP_Response)
             and then C13_Entries.Has_Buffer (Entries)
             and then C13_Entries.Valid (Entries)
             and then C13_Entries.Available_Space (Entries)
                      >= RBT.Bit_Length (Entry_Overhead + DER_Len + Ext_Len) * 8,
           Post =>
             C13_Entries.Has_Buffer (Entries)
             and C13_Entries.Valid (Entries)
             and C13_Entries.Available_Space (Entries)
                 = C13_Entries.Available_Space (Entries)'Old
                   - RBT.Bit_Length (Entry_Overhead + DER_Len + Ext_Len) * 8
             and Entries.Buffer_First = Entries.Buffer_First'Old
             and Entries.Buffer_Last = Entries.Buffer_Last'Old
             and Entries.First = Entries.First'Old
             and Entries.Last = Entries.Last'Old
         is
            E : C13_Entry.Context;
         begin
            C13_Entries.Switch (Entries, E);
            C13_Entry.Set_Cert_Data_Length (E, RFLX.TLS_Handshake.Cert_Data_Length (DER_Len));
            C13_Entry.Set_Cert_Data (E, To_RFLX (DER (0 .. DER_Len - 1)));
            C13_Entry.Set_Extensions_Length
              (E, RFLX.TLS_Handshake.Certificate_Extensions_Length (Ext_Len));
            C13_Entry.Initialize_Extensions (E);
            C13_Entries.Update (Entries, E);
         end Put_Leaf_Entry;
      begin
         --  The complete handshake message (4-byte header + body) must fit
         --  Result, Max_HS_Msg, and the RFLX arena: refuse cleanly (Len = 0)
         --  rather than overflowing the receiver's reassembly limit.
         if Msg_Len > N32 (Result'Length)
           or else Msg_Len > Max_HS_Msg
           or else Body_Len > RFLX_Arena_Size
         then
            return;
         end if;

         SPARKTLS.RFLX_Borrow.Borrow
           (Arena_Storage, Arena_Storage'First, Arena_Storage'Last, Holder, Buf);
         C13.Initialize (Ctx, Buf);
         C13.Set_Certificate_Request_Context_Length (Ctx, 0);
         C13.Set_Certificate_Request_Context_Empty (Ctx);
         C13.Set_Certificate_List_Length
           (Ctx, RFLX.TLS_Handshake.Certificate_List_Length (List_Len));
         --  Two steps for the list's room (a time-limit VC when left whole):
         --  the guard above bounds the list by the arena, and the arena's tail
         --  past the 4-byte prefix is exactly that much.
         pragma Assert (List_Len <= RFLX_Arena_Size - 4);
         pragma
           Assert
             (C13.Available_Space (Ctx, C13.F_Certificate_List)
              >= RBT.Bit_Length (RFLX_Arena_Size - 4) * 8);
         C13.Switch_To_Certificate_List (Ctx, Entries);
         --  The fresh sequence's free space is the whole list: the tally anchor.
         pragma
           Assert (C13_Entries.Available_Space (Entries) = RBT.Bit_Length (List_Len) * 8);

         if Leaf_Ext_Len > 0 then
            Put_Leaf_Entry (Id.NaCl_Cert_DER, Id.NaCl_Cert_Len, Leaf_Ext_Len);
         else
            Put_Entry (Id.NaCl_Cert_DER, Id.NaCl_Cert_Len);
         end if;

         for I in 0 .. Id.Int_Count - 1 loop
            pragma Loop_Invariant (C13_Entries.Has_Buffer (Entries));
            pragma Loop_Invariant (C13_Entries.Valid (Entries));
            pragma Loop_Invariant (Entries.Buffer_First = Ctx.Buffer_First);
            pragma Loop_Invariant (Entries.Buffer_Last = Ctx.Buffer_Last);
            pragma Loop_Invariant (Entries.First = C13.Field_First (Ctx, C13.F_Certificate_List));
            pragma Loop_Invariant (Entries.Last = C13.Field_Last (Ctx, C13.F_Certificate_List));
            pragma
              Loop_Invariant
                (C13_Entries.Available_Space (Entries)
                 = RBT.Bit_Length (Tail_Len (Id, I)) * 8);
            if Id.Ints (I).Present and then Id.Ints (I).DER_Len > 0 then
               declare
                  Int_DER : Byte_Seq (0 .. N32 (Id.Ints (I).DER_Len) - 1);
               begin
                  for J in Int_DER'Range loop
                     Int_DER (J) := Byte (Id.Ints (I).DER (X509.N32 (Natural (J))));
                  end loop;
                  Put_Entry (Int_DER, N32 (Id.Ints (I).DER_Len));
               end;
            end if;
         end loop;

         C13.Update_Certificate_List (Ctx, Entries);
         C13.Take_Buffer (Ctx, Buf);

         Result (0) := HS_Msg_Wire (HT_Certificate);
         Result (1) := Byte (Body_Len / 65536);
         Result (2) := Byte ((Body_Len / 256) mod 256);
         Result (3) := Byte (Body_Len mod 256);
         Result (4 .. 4 + Body_Len - 1) := To_NaCl (Buf.all (1 .. RBT.Index (Body_Len)));
         SPARKTLS.RFLX_Borrow.Discard (Buf);

         --  Fill the leaf's reserved extensions block: after the handshake
         --  header (4), context length (1), list length (3), cert length (3),
         --  the DER and the extensions length (2):
         --    extension_type 0x0005 || extension_data length ||
         --    CertificateStatus { status_type ocsp(1), response<1..2^24-1> }
         if Leaf_Ext_Len > 0 then
            declare
               X  : constant N32 := 4 + 1 + 3 + 3 + Id.NaCl_Cert_Len + 2;
               SL : constant N32 := Staple_Len;
            begin
               pragma Assert (X + 7 + SL <= 4 + Body_Len - 1);
               Result (X)     := 0;
               Result (X + 1) := 5;
               Result (X + 2) := Byte ((4 + SL) / 256);
               Result (X + 3) := Byte ((4 + SL) mod 256);
               Result (X + 4) := 1;
               Result (X + 5) := Byte (SL / 65536);
               Result (X + 6) := Byte ((SL / 256) mod 256);
               Result (X + 7) := Byte (SL mod 256);
               Result (X + 8 .. X + 7 + SL) := Id.OCSP_Staple (0 .. SL - 1);
            end;
         end if;
         Len := Msg_Len;
      end;
   end Build_Certificate_Chain;

   --  RFC 8446 4.4.3 CertificateVerify signed-content layout:
   --    64 bytes 0x20 || context_str (32 or 33) || 0x00 || transcript_hash
   --  Total: 129 (32-byte hash) or 130 (32-byte hash, client) or 145/146
   --  (48-byte hash). Sized at 146 so all four shapes fit.
   Max_CV_Content : constant N32 := 146;

   procedure Build_CV_Content
     (Transcript_Hash : in Byte_Seq;
      Role            : in TLS_Role;
      Content         : out Byte_Seq;
      Content_Len     : out N32)
   with
     Pre =>
       Content'First = 0
       and Content'Last = Max_CV_Content - 1
       and Transcript_Hash'First = 0
       and Transcript_Hash'Last in 31 | 47,
     Post => Content_Len = 99 + N32 (Transcript_Hash'Last) and Content_Len in 130 .. Max_CV_Content;

   procedure Build_CV_Content
     (Transcript_Hash : in Byte_Seq;
      Role            : in TLS_Role;
      Content         : out Byte_Seq;
      Content_Len     : out N32)
   is
      --  Context_Str is statically 32 bytes regardless of role.
      Server_Ctx : constant String := "TLS 1.3, server CertificateVerify";
      Client_Ctx : constant String := "TLS 1.3, client CertificateVerify";
      pragma Assert (Server_Ctx'Length = 33);
      pragma Assert (Client_Ctx'Length = 33);
      H_Len      : constant N32 := N32 (Transcript_Hash'Last) + 1;
   begin
      Content := (others => 0);
      Content (0 .. 63) := (others => 16#20#);
      if Role = Role_Server then
         for I in Server_Ctx'Range loop
            pragma Loop_Invariant (I in Server_Ctx'Range);
            Content (64 + N32 (I - Server_Ctx'First)) := Byte (Character'Pos (Server_Ctx (I)));
         end loop;
      else
         for I in Client_Ctx'Range loop
            pragma Loop_Invariant (I in Client_Ctx'Range);
            Content (64 + N32 (I - Client_Ctx'First)) := Byte (Character'Pos (Client_Ctx (I)));
         end loop;
      end if;
      Content (97) := 16#00#;  --  64 + 33
      Content (98 .. 97 + H_Len) := Transcript_Hash;
      Content_Len := 98 + H_Len;
   end Build_CV_Content;

   --  Wire enumeration for the TLS 1.3 CertificateVerify schemes; only
   --  called once a signature exists, so the scheme is one of the six.
   function To_Wire_Enum_13
     (S : Maybe_Sig_Scheme) return RFLX.Tls_Parameters.TLS_SignatureScheme_Enum
   is (case S is
         when Sig_ECDSA_P256_SHA256 => RFLX.Tls_Parameters.Ecdsa_Secp256r1_Sha256,
         when Sig_ECDSA_P384_SHA384 => RFLX.Tls_Parameters.Ecdsa_Secp384r1_Sha384,
         when Sig_RSA_PSS_SHA256    => RFLX.Tls_Parameters.Rsa_Pss_Rsae_Sha256,
         when Sig_RSA_PSS_SHA384    => RFLX.Tls_Parameters.Rsa_Pss_Rsae_Sha384,
         when Sig_RSA_PSS_SHA512    => RFLX.Tls_Parameters.Rsa_Pss_Rsae_Sha512,
         when others                => RFLX.Tls_Parameters.Ed25519_0807)
   with Pre => Valid_TLS13_Scheme (S);

   procedure Build_Certificate_Verify
     (Transcript_Hash : in Byte_Seq;
      Id              : in Identity;
      Sig_Algo_Wire   : in Maybe_Sig_Scheme;
      Role            : in TLS_Role;
      Sign            : in Sign_Fn;
      Arena_Storage   : in out Arena_Bytes;
      Result          : out Byte_Seq;
      Len             : out N32)
   is
      use RFLX.TLS_Handshake.Certificate_Verify;

      Content     : Byte_Seq (0 .. Max_CV_Content - 1);
      Content_Len : N32;

      Sig     : Byte_Seq (0 .. Max_CV_Sig_Bytes - 1) := (others => 0);
      Sig_Len : N32 := 0;
      Sig_OK  : Boolean;
      Rand_OK : Boolean;

      Algo_Enum : RFLX.Tls_Parameters.TLS_SignatureScheme_Enum;
   begin
      Result := (others => 0);
      Len := 0;

      Build_CV_Content (Transcript_Hash, Role, Content, Content_Len);
      if Sign /= null then
         --  External signer: the callback signs, the library verifies the
         --  signature over exactly these bytes, the key fields are never read.
         declare
            Digest : Byte_Seq (0 .. 63);
            D_Len  : N32;
         begin
            Scheme_Digest (Sig_Algo_Wire, Content (0 .. Content_Len - 1), Digest, D_Len);
            Invoke_Signer (Sign, Id, Sig_Algo_Wire, True, Content (0 .. Content_Len - 1),
                           Digest, D_Len, Sig, Sig_Len, Sig_OK);
            if Sig_OK
              and then not SPARKTLS.Cert_Verify.Verify_Signature
                             (Content (0 .. Content_Len - 1), Sig (0 .. Sig_Len - 1), Id.Cert, Sig_Algo_Wire)
            then
               Sig := (others => 0);
               Sig_Len := 0;
               Sig_OK := False;
            end if;
         end;
      elsif not Id.Has_Private_Key then
         --  Public-only identity (Set_Identity_Public) and no callback:
         --  refuse rather than sign with the all-zero key fields.
         Sig_OK := False;
      else
      case Sig_Algo_Wire is
         when Sig_Ed25519 =>
            Sig_Len := 64;
            declare
               SM_Len : constant N32 := 64 + Content_Len;
               SM     : Byte_Seq (0 .. SM_Len - 1);
               SK     : Bytes_64;
            begin
               SK := Id.Ed25519_Key;
               SPARKTLSCrypto.Ed25519.Sign (SM, Content (0 .. Content_Len - 1), SK);
               Sanitize (Byte_Seq (SK));
               Sig (0 .. 63) := SM (0 .. 63);
               Sig_OK := True;
            end;

         when Sig_ECDSA_P256_SHA256 =>
            declare
               use SPARKTLSCrypto.Hashing.SHA256;
               H              : constant Digest := Hash (Content (0 .. Content_Len - 1));
               K_Bytes        : Bytes_32;
               K_OK           : Boolean;
               R_Half, S_Half : SPARKTLSCrypto.P256.ECDSA.ECDSA_Sig_Half;
               Blind          : Byte_Seq (0 .. 39);   --  SR-62
            begin
               --  RFC 6979 deterministic nonce. Abort signing if the
               --  fixed, constant-time candidate budget is exhausted.
               SPARKTLSCrypto.RFC6979.Derive_K_P256
                 (D => Bytes_32 (Id.ECDSA_P256_Key), H => Bytes_32 (H), K => K_Bytes, OK => K_OK);
               Draw (Blind, Rand_OK);
               if K_OK and Rand_OK then
                  SPARKTLSCrypto.P256.ECDSA.Sign
                    (Hash  => H,
                     D     => SPARKTLSCrypto.P256.ECDSA.ECDSA_Sig_Half (Id.ECDSA_P256_Key),
                     K     => SPARKTLSCrypto.P256.ECDSA.ECDSA_Sig_Half (K_Bytes),
                     Blind => Blind,
                     R_Out => R_Half,
                     S_Out => S_Half,
                     OK    => Sig_OK);
                  if Sig_OK then
                     ECDSA_To_DER (Byte_Seq (R_Half), Byte_Seq (S_Half), 32, Sig, Sig_Len);
                  end if;
               else
                  R_Half := (others => 0);
                  S_Half := (others => 0);
                  Sig_OK := False;
               end if;
               --  A leaked nonce is the private key; scrub it, the blind
               --  and the signature halves on every path.
               Sanitize (Byte_Seq (K_Bytes));
               Sanitize (Blind);
               Sanitize (Byte_Seq (R_Half));
               Sanitize (Byte_Seq (S_Half));
            end;

         when Sig_ECDSA_P384_SHA384 =>
            declare
               use SPARKNaCl.Hashing.SHA384;
               H       : constant Digest := Hash (Content (0 .. Content_Len - 1));
               K_Bytes : Bytes_48;
               K_OK    : Boolean;
               R_Half  : Byte_Seq (0 .. 47);
               S_Half  : Byte_Seq (0 .. 47);
               Blind   : Byte_Seq (0 .. 55);   --  scalar/coordinate blinding
            begin
               --  RFC 6979 deterministic nonce (HMAC-SHA-384 DRBG).
               SPARKTLSCrypto.RFC6979.Derive_K_P384
                 (D => Bytes_48 (Id.ECDSA_P384_Key), H => Bytes_48 (H), K => K_Bytes, OK => K_OK);
               Draw (Blind, Rand_OK);
               if K_OK and Rand_OK then
                  SPARKTLSCrypto.P384.ECDSA.Sign
                    (Hash  => H,
                     D     => Byte_Seq (Id.ECDSA_P384_Key),
                     K     => Byte_Seq (K_Bytes),
                     Blind => Blind,
                     R_Out => R_Half,
                     S_Out => S_Half,
                     OK    => Sig_OK);
                  if Sig_OK then
                     ECDSA_To_DER (R_Half, S_Half, 48, Sig, Sig_Len);
                  end if;
               else
                  R_Half := (others => 0);
                  S_Half := (others => 0);
                  Sig_OK := False;
               end if;
               Sanitize (Byte_Seq (K_Bytes));
               Sanitize (Blind);
               Sanitize (R_Half);
               Sanitize (S_Half);
            end;

         when Sig_RSA_PSS_SHA256 =>
            declare
               use SPARKTLSCrypto.Hashing.SHA256;
               H    : constant Digest := Hash (Content (0 .. Content_Len - 1));
               Salt : Bytes_32;
               Blind : Bytes_16 := (others => 0);   --  SR-61
            begin
               Draw (Byte_Seq (Salt), Rand_OK);
               if Rand_OK then
                  Draw (Byte_Seq (Blind), Rand_OK);
               end if;
               Sig_OK := False;
               if Rand_OK then
               SPARKTLSCrypto.RSA.Sign_PSS
                 (M_Hash    => Byte_Seq (H),
                  Hash_Len  => 32,
                  Hash_Alg  => SPARKTLSCrypto.RSA.PSS_SHA256,
                  Modulus   => Id.RSA_Modulus,
                  Mod_Len   => Id.RSA_Mod_Len,
                  Priv_Exp  => Id.RSA_Priv_Exp,
                  Pub_Exp   => Id.RSA_Pub_Exp,
                  CRT       => Id.RSA_CRT,
                  Blind     => Blind,
                  Salt      => Byte_Seq (Salt),
                  Signature => Sig,
                  Sig_Len   => Sig_Len,
                  OK        => Sig_OK);
               end if;
               Sanitize (Byte_Seq (Blind));
            end;

         when Sig_RSA_PSS_SHA384 =>
            declare
               use SPARKNaCl.Hashing.SHA384;
               H    : constant Digest := Hash (Content (0 .. Content_Len - 1));
               Salt : Bytes_48;
               Blind : Bytes_16 := (others => 0);   --  SR-61
            begin
               Draw (Byte_Seq (Salt), Rand_OK);
               if Rand_OK then
                  Draw (Byte_Seq (Blind), Rand_OK);
               end if;
               Sig_OK := False;
               if Rand_OK then
               SPARKTLSCrypto.RSA.Sign_PSS
                 (M_Hash    => Byte_Seq (H),
                  Hash_Len  => 48,
                  Hash_Alg  => SPARKTLSCrypto.RSA.PSS_SHA384,
                  Modulus   => Id.RSA_Modulus,
                  Mod_Len   => Id.RSA_Mod_Len,
                  Priv_Exp  => Id.RSA_Priv_Exp,
                  Pub_Exp   => Id.RSA_Pub_Exp,
                  CRT       => Id.RSA_CRT,
                  Blind     => Blind,
                  Salt      => Byte_Seq (Salt),
                  Signature => Sig,
                  Sig_Len   => Sig_Len,
                  OK        => Sig_OK);
               end if;
               Sanitize (Byte_Seq (Blind));
            end;

         when Sig_RSA_PSS_SHA512 =>
            declare
               use SPARKNaCl.Hashing.SHA512;
               H    : constant Digest := Hash (Content (0 .. Content_Len - 1));
               Salt : Bytes_64;
               Blind : Bytes_16 := (others => 0);   --  SR-61
            begin
               Draw (Byte_Seq (Salt), Rand_OK);
               if Rand_OK then
                  Draw (Byte_Seq (Blind), Rand_OK);
               end if;
               Sig_OK := False;
               if Rand_OK then
               SPARKTLSCrypto.RSA.Sign_PSS
                 (M_Hash    => Byte_Seq (H),
                  Hash_Len  => 64,
                  Hash_Alg  => SPARKTLSCrypto.RSA.PSS_SHA512,
                  Modulus   => Id.RSA_Modulus,
                  Mod_Len   => Id.RSA_Mod_Len,
                  Priv_Exp  => Id.RSA_Priv_Exp,
                  Pub_Exp   => Id.RSA_Pub_Exp,
                  CRT       => Id.RSA_CRT,
                  Blind     => Blind,
                  Salt      => Byte_Seq (Salt),
                  Signature => Sig,
                  Sig_Len   => Sig_Len,
                  OK        => Sig_OK);
               end if;
               Sanitize (Byte_Seq (Blind));
            end;

         when Sig_MLDSA_44 =>
            if Id.MLDSA_SK_Len /= 2560 then
               Sig_OK := False;
            else
               declare
                  Msg_Last : constant MLDSA.I32 := MLDSA.I32 (Content_Len) - 1;
                  SK_M     : MLDSA.ML_DSA_44.Secret_Key := (others => 0);
                  Msg_M    : MLDSA.Byte_Seq (0 .. Msg_Last) := (others => 0);
                  Rnd_B    : Bytes_32 := (others => 0);
                  Rnd_M    : MLDSA.Bytes_32 := (others => 0);
                  Out_S    : MLDSA.ML_DSA_44.Signature;
               begin
                  Draw (Byte_Seq (Rnd_B), Rand_OK);
                  if Rand_OK then
                     for I in SK_M'Range loop
                        SK_M (I) := MLDSA.Byte (Id.MLDSA_SK (N32 (I)));
                     end loop;
                     for I in Msg_M'Range loop
                        Msg_M (I) := MLDSA.Byte (Content (N32 (I)));
                     end loop;
                     for I in Rnd_M'Range loop
                        Rnd_M (I) := MLDSA.Byte (Rnd_B (N32 (I)));
                     end loop;
                     MLDSA.ML_DSA_44.Sign
                       (SK  => SK_M,
                        Msg => Msg_M,
                        Ctx => MLDSA.ML_DSA_44.Empty_Context,
                        Rnd => Rnd_M,
                        Sig => Out_S,
                        OK  => Sig_OK);
                     if Sig_OK then
                        Sig_Len := 2420;
                        for I in Out_S'Range loop
                           Sig (N32 (I)) := Byte (Out_S (I));
                        end loop;
                     end if;
                  else
                     Sig_OK := False;
                  end if;
                  MLDSA.Sanitize (SK_M);
                  MLDSA.Sanitize (Rnd_M);
                  Sanitize (Byte_Seq (Rnd_B));
               end;
            end if;

         when Sig_MLDSA_65 =>
            if Id.MLDSA_SK_Len /= 4032 then
               Sig_OK := False;
            else
               declare
                  Msg_Last : constant MLDSA.I32 := MLDSA.I32 (Content_Len) - 1;
                  SK_M     : MLDSA.ML_DSA_65.Secret_Key := (others => 0);
                  Msg_M    : MLDSA.Byte_Seq (0 .. Msg_Last) := (others => 0);
                  Rnd_B    : Bytes_32 := (others => 0);
                  Rnd_M    : MLDSA.Bytes_32 := (others => 0);
                  Out_S    : MLDSA.ML_DSA_65.Signature;
               begin
                  Draw (Byte_Seq (Rnd_B), Rand_OK);
                  if Rand_OK then
                     for I in SK_M'Range loop
                        SK_M (I) := MLDSA.Byte (Id.MLDSA_SK (N32 (I)));
                     end loop;
                     for I in Msg_M'Range loop
                        Msg_M (I) := MLDSA.Byte (Content (N32 (I)));
                     end loop;
                     for I in Rnd_M'Range loop
                        Rnd_M (I) := MLDSA.Byte (Rnd_B (N32 (I)));
                     end loop;
                     MLDSA.ML_DSA_65.Sign
                       (SK  => SK_M,
                        Msg => Msg_M,
                        Ctx => MLDSA.ML_DSA_65.Empty_Context,
                        Rnd => Rnd_M,
                        Sig => Out_S,
                        OK  => Sig_OK);
                     if Sig_OK then
                        Sig_Len := 3309;
                        for I in Out_S'Range loop
                           Sig (N32 (I)) := Byte (Out_S (I));
                        end loop;
                     end if;
                  else
                     Sig_OK := False;
                  end if;
                  MLDSA.Sanitize (SK_M);
                  MLDSA.Sanitize (Rnd_M);
                  Sanitize (Byte_Seq (Rnd_B));
               end;
            end if;

         when Sig_MLDSA_87 =>
            if Id.MLDSA_SK_Len /= 4896 then
               Sig_OK := False;
            else
               declare
                  Msg_Last : constant MLDSA.I32 := MLDSA.I32 (Content_Len) - 1;
                  SK_M     : MLDSA.ML_DSA_87.Secret_Key := (others => 0);
                  Msg_M    : MLDSA.Byte_Seq (0 .. Msg_Last) := (others => 0);
                  Rnd_B    : Bytes_32 := (others => 0);
                  Rnd_M    : MLDSA.Bytes_32 := (others => 0);
                  Out_S    : MLDSA.ML_DSA_87.Signature;
               begin
                  Draw (Byte_Seq (Rnd_B), Rand_OK);
                  if Rand_OK then
                     for I in SK_M'Range loop
                        SK_M (I) := MLDSA.Byte (Id.MLDSA_SK (N32 (I)));
                     end loop;
                     for I in Msg_M'Range loop
                        Msg_M (I) := MLDSA.Byte (Content (N32 (I)));
                     end loop;
                     for I in Rnd_M'Range loop
                        Rnd_M (I) := MLDSA.Byte (Rnd_B (N32 (I)));
                     end loop;
                     MLDSA.ML_DSA_87.Sign
                       (SK  => SK_M,
                        Msg => Msg_M,
                        Ctx => MLDSA.ML_DSA_87.Empty_Context,
                        Rnd => Rnd_M,
                        Sig => Out_S,
                        OK  => Sig_OK);
                     if Sig_OK then
                        Sig_Len := 4627;
                        for I in Out_S'Range loop
                           Sig (N32 (I)) := Byte (Out_S (I));
                        end loop;
                     end if;
                  else
                     Sig_OK := False;
                  end if;
                  MLDSA.Sanitize (SK_M);
                  MLDSA.Sanitize (Rnd_M);
                  Sanitize (Byte_Seq (Rnd_B));
               end;
            end if;

         when others =>
            return;
      end case;
      end if;

      --  All sign-OK paths produce non-zero Sig_Len (Ed25519: 64,
      --  ECDSA: ECDSA_To_DER yields >= 8, RSA: Mod_Len, ML-DSA: 2420/3309/4627).
      if not Sig_OK or else Sig_Len = 0 or else Sig_Len > Max_CV_Sig_Bytes then
         return;
      end if;

      --  ML-DSA schemes (0x0904..0x0906) are outside RFLX's classical
      --  TLS_SignatureScheme_Enum; serialize the 8-byte header + signature
      --  directly (identical RFC 8446 4.4.3 wire layout).
      if Is_PQ_Sig_Scheme (Sig_Algo_Wire) then
         declare
            Body_Len : constant N32 := 4 + Sig_Len;
            Msg_Len  : constant N32 := 4 + Body_Len;
            Wire     : constant Unsigned_16 := Sig_Scheme_Wire (Sig_Algo_Wire);
         begin
            if Msg_Len > N32 (Result'Length) then
               return;
            end if;
            Result (0) := HS_Msg_Wire (HT_Certificate_Verify);
            Result (1) := 16#00#;
            Result (2) := Byte (Body_Len / 256);
            Result (3) := Byte (Body_Len mod 256);
            Result (4) := Byte (Wire / 256);
            Result (5) := Byte (Wire mod 256);
            Result (6) := Byte (Sig_Len / 256);
            Result (7) := Byte (Sig_Len mod 256);
            Result (8 .. 8 + Sig_Len - 1) := Sig (0 .. Sig_Len - 1);
            Len := Msg_Len;
            return;
         end;
      end if;

      Algo_Enum := To_Wire_Enum_13 (Sig_Algo_Wire);

      declare
         Body_Len : constant N32 := 4 + Sig_Len;
         Msg_Len  : constant N32 := 4 + Body_Len;
         Buf      : RBT.Bytes_Ptr;
         Holder   : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
         Ctx      : Context;
      begin
         if Msg_Len > N32 (Result'Length) then
            return;
         end if;

         SPARKTLS.RFLX_Borrow.Borrow
           (Arena_Storage, Arena_Storage'First, Arena_Storage'Last, Holder, Buf);
         Initialize (Ctx, Buf);
         Set_Algorithm (Ctx, Algo_Enum);
         Set_Signature_Length (Ctx, RFLX.TLS_Handshake.Signature_Length (Sig_Len));
         pragma Assert (Field_Size (Ctx, F_Signature) = RBT.Bit_Length (Sig_Len) * RBT.Byte'Size);
         declare
            Signature_Data : constant RBT.Bytes := To_RFLX (Sig (0 .. Sig_Len - 1));
         begin
            pragma Assert (Signature_Data'Length = RBT.Length (Sig_Len));
            pragma Assert (Valid_Length (Ctx, F_Signature, Signature_Data'Length));
            Set_Signature (Ctx, Signature_Data);
         end;
         Take_Buffer (Ctx, Buf);

         Result (0) := HS_Msg_Wire (HT_Certificate_Verify);
         Result (1) := 16#00#;
         Result (2) := Byte (Body_Len / 256);
         Result (3) := Byte (Body_Len mod 256);
         Result (4 .. 4 + Body_Len - 1) := To_NaCl (Buf.all (1 .. RBT.Index (Body_Len)));

         SPARKTLS.RFLX_Borrow.Discard (Buf);
         Len := Msg_Len;
      end;
   end Build_Certificate_Verify;

   ------------------------------------------------------------------
   --  RFC 8446 4.4.2 TLS 1.3 Certificate parser (via RFLX)
   ------------------------------------------------------------------

   --  RFC 8446 4.4.2, client side: walk one CertificateEntry's
   --  extensions. Only what we offered in ClientHello may appear
   --  (status_request iff Want_Staple), each at most once; anything else
   --  is unsupported_extension (RFC 8446 4.2). The leaf's status_request
   --  body, CertificateStatus { status_type ocsp(1), response<1..2^24-1> }
   --  (RFC 6066 8), is copied into the slot for SPARKTLS.Revocation;
   --  on intermediates it is validated and ignored. Reject = an
   --  extension that must not be here (unsupported_extension);
   --  Malformed = a status_request body that does not decode
   --  (decode_error, RFC 8446 6.2).
   procedure Scan_Entry_Extensions
     (E_Ctx       : in out RFLX.TLS_Handshake.Certificate_Entry.Context;
      Want_Staple : in     Boolean;
      Is_Leaf     : in     Boolean;
      Staple      : in out X509.Byte_Seq;
      Staple_Len  : in out X509.N32;
      Too_Big     : in out Boolean;
      Reject      :    out Boolean;
      Malformed   :    out Boolean)
   with
     Pre  =>
       not E_Ctx'Constrained
       and then RFLX.TLS_Handshake.Certificate_Entry.Has_Buffer (E_Ctx)
       and then RFLX.TLS_Handshake.Certificate_Entry.Well_Formed_Message (E_Ctx)
       and then RFLX.TLS_Handshake.Certificate_Entry.Present
                  (E_Ctx, RFLX.TLS_Handshake.Certificate_Entry.F_Extensions)
       and then Staple'First = 0
       and then Staple'Last = Max_OCSP_Response - 1
       and then Staple_Len <= Max_OCSP_Response,
     Post =>
       RFLX.TLS_Handshake.Certificate_Entry.Has_Buffer (E_Ctx)
       and E_Ctx.Buffer_First = E_Ctx.Buffer_First'Old
       and E_Ctx.Buffer_Last = E_Ctx.Buffer_Last'Old
       and E_Ctx.First = E_Ctx.First'Old
       and E_Ctx.Last = E_Ctx.Last'Old
       and Staple_Len <= Max_OCSP_Response
   is
      package CE      renames RFLX.TLS_Handshake.Certificate_Entry;
      package CT_Seq  renames RFLX.TLS_Handshake.CT_Extensions;
      package CT_Elem renames RFLX.TLS_Handshake.CT_Extension;
      use type RBT.Length;
      use type RBT.Bit_Length;

      function Tag_Wire
        (Tg : RFLX.Tls_Extensiontype_Values.TLS_ExtensionType_Values) return Unsigned_16
      is (Unsigned_16 (RFLX.Tls_Extensiontype_Values.To_Base_Integer (Tg)))
      with Pre => (if not Tg.Known then RFLX.Tls_Extensiontype_Values.Valid_TLS_ExtensionType_Values (Tg.Raw));

      Exts        : CT_Seq.Context;
      Seen_Staple : Boolean := False;
   begin
      Reject := False;
      Malformed := False;
      CE.Switch_To_Extensions (E_Ctx, Exts);
      while CT_Seq.Has_Element (Exts) loop
         pragma Loop_Invariant (CT_Seq.Has_Buffer (Exts));
         pragma Loop_Invariant (CT_Seq.Valid (Exts));
         pragma Loop_Invariant (not CE.Has_Buffer (E_Ctx));
         pragma Loop_Invariant (CE.Present (E_Ctx, CE.F_Extensions));
         pragma Loop_Invariant (E_Ctx.Buffer_First = Exts.Buffer_First);
         pragma Loop_Invariant (E_Ctx.Buffer_Last = Exts.Buffer_Last);
         pragma Loop_Invariant (Exts.First = CE.Field_First (E_Ctx, CE.F_Extensions));
         pragma Loop_Invariant (Exts.Last = CE.Field_Last (E_Ctx, CE.F_Extensions));
         pragma Loop_Invariant (E_Ctx.Buffer_First = E_Ctx.Buffer_First'Loop_Entry);
         pragma Loop_Invariant (E_Ctx.Buffer_Last = E_Ctx.Buffer_Last'Loop_Entry);
         pragma Loop_Invariant (E_Ctx.First = E_Ctx.First'Loop_Entry);
         pragma Loop_Invariant (E_Ctx.Last = E_Ctx.Last'Loop_Entry);
         pragma Loop_Invariant (Staple_Len <= Max_OCSP_Response);
         declare
            E : CT_Elem.Context;
         begin
            CT_Seq.Switch (Exts, E);
            CT_Elem.Verify_Message (E);
            if CT_Elem.Well_Formed_Message (E) then
               declare
                  Tg : constant Unsigned_16 := Tag_Wire (CT_Elem.Get_Tag (E));
               begin
                  if Tg = 16#0005# and then Want_Staple and then not Seen_Staple then
                     Seen_Staple := True;
                     if Is_Leaf then
                        declare
                           DLen : constant N32 := N32 (CT_Elem.Get_Data_Length (E));
                        begin
                           if DLen >= 4
                             and then CT_Elem.Valid (E, CT_Elem.F_Data_Length)
                             and then CT_Elem.Well_Formed (E, CT_Elem.F_Data)
                             and then CT_Elem.Valid_Next (E, CT_Elem.F_Data)
                             and then CT_Elem.Field_Size (E, CT_Elem.F_Data)
                                      = RBT.Bit_Length (DLen) * RBT.Byte'Size
                             and then RFLX.RFLX_Types.To_Length
                                        (CT_Elem.Field_Size (E, CT_Elem.F_Data))
                                      = RBT.Length (DLen)
                           then
                              declare
                                 Raw : RBT.Bytes (1 .. RBT.Index (DLen));
                                 RL  : N32;
                              begin
                                 CT_Elem.Get_Data (E, Raw);
                                 --  CertificateStatus: status_type(1) = ocsp, response len (3)
                                 RL := N32 (Raw (2)) * 65_536 + N32 (Raw (3)) * 256 + N32 (Raw (4));
                                 if Raw (1) /= 1 or else RL = 0 or else RL /= DLen - 4 then
                                    Malformed := True;
                                 elsif RL > Max_OCSP_Response then
                                    Too_Big := True;
                                 else
                                    for I in N32 range 0 .. RL - 1 loop
                                       pragma Loop_Invariant (I < RL);
                                       Staple (X509.N32 (I)) := X509.Byte (Raw (RBT.Index (I + 5)));
                                    end loop;
                                    Staple_Len := X509.N32 (RL);
                                 end if;
                              end;
                           else
                              Malformed := True;
                           end if;
                        end;
                     end if;
                  else
                     --  Unsolicited, unknown, or duplicated extension.
                     Reject := True;
                  end if;
               end;
            else
               Malformed := True;
            end if;
            CT_Seq.Update (Exts, E);
         end;
      end loop;
      CE.Update_Extensions (E_Ctx, Exts);
   end Scan_Entry_Extensions;

   procedure Parse_Certificate_Chain_13
     (HC                     : in out Engaged_Context;
      D                      : in out SPARKTLS.HS_Pool.HS_Data;
      HS_Msg                 : in Byte_Seq;
      Reject_Cert_Extensions : in Boolean;
      Want_Staple            : in Boolean;
      OK                     : out Boolean;
      Err                    : out Error_Code)
   is
      package C13 renames RFLX.TLS_Handshake.Certificate;
      package C13_Entries renames RFLX.TLS_Handshake.Certificate_Entries;
      package C13_Entry renames RFLX.TLS_Handshake.Certificate_Entry;
      Body_Len                : constant N32 := N32 (HS_Msg'Length) - 4;
      Buf                     : RBT.Bytes_Ptr;
      Holder : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
      Ctx                     : C13.Context;
      Cert_Idx                : Natural := 0;
      Ext_Reject              : Boolean := False;
      Ext_Malformed           : Boolean := False;
      Saved_Client_HS_Counter : constant Unsigned_64 := HC.Client_HS.Counter
      with Ghost;
      Saved_Reasm_Used        : constant SPARKTLS_Reassembly.HS_Msg_Len :=
        SPARKTLS_Reassembly.Used (D.Reasm)
      with Ghost;
   begin
      D.Peer_Leaf.Present := False;
      D.Peer_Leaf.DER_Len := 0;
      D.Peer_Int_Count := 0;
      OK := False;
      Err := Decode_Error;
      pragma Assert (HC.Client_HS.Counter = Saved_Client_HS_Counter);

      --  Minimum body: ctx_len(1) + cert_list_len(3) = 4 bytes.
      if Body_Len < 4 then
         pragma Assert (HC.Client_HS.Counter = Saved_Client_HS_Counter);
         return;
      end if;

      declare
         Ctx_Len : constant N32 := N32 (HS_Msg (HS_Msg'First + 4));
      begin
         if Ctx_Len > Body_Len - 4 then
            pragma Assert (HC.Client_HS.Counter = Saved_Client_HS_Counter);
            return;
         end if;

         declare
            List_Off : constant N32 := HS_Msg'First + 5 + Ctx_Len;
            List_Len : constant N32 :=
              N32 (HS_Msg (List_Off)) * 65536 + N32 (HS_Msg (List_Off + 1)) * 256
              + N32 (HS_Msg (List_Off + 2));
         begin
            if List_Len /= Body_Len - 4 - Ctx_Len then
               pragma Assert (HC.Client_HS.Counter = Saved_Client_HS_Counter);
               return;
            end if;
         end;
      end;

      SPARKTLS.RFLX_Borrow.Borrow_Read (HS_Msg, HS_Msg'First + 4, Body_Len, Holder, Buf);
      C13.Initialize (Ctx, Buf, Written_Last => RBT.Bit_Length (Body_Len) * 8);
      C13.Verify_Message (Ctx);

      if not C13.Well_Formed_Message (Ctx) then
         C13.Take_Buffer (Ctx, Buf);
         SPARKTLS.RFLX_Borrow.Discard (Buf);
         pragma Assert (HC.Client_HS.Counter = Saved_Client_HS_Counter);
         return;
      end if;

      --  Walk certificate entries. Sequence iteration follows the
      --  RFLX message-sequence pattern: Switch -> loop Has_Element ->
      --  Switch / Verify_Message / Update.
      declare
         use type RBT.Bit_Length;
      begin
         if C13.Field_Size (Ctx, C13.F_Certificate_List) > 0 then
            declare
               Entries_Ctx : C13_Entries.Context;
            begin
               if not C13.Has_Buffer (Ctx) then
                  pragma Assert (HC.Client_HS.Counter = Saved_Client_HS_Counter);
                  return;
               end if;
               if not (C13.Valid_Next (Ctx, C13.F_Certificate_List)
                       and then C13.Field_First (Ctx, C13.F_Certificate_List) rem RBT.Byte'Size = 1
                       and then C13.Available_Space (Ctx, C13.F_Certificate_List)
                                >= C13.Field_Size (Ctx, C13.F_Certificate_List)
                       and then C13.Field_Condition (Ctx, C13.F_Certificate_List))
               then
                  C13.Take_Buffer (Ctx, Buf);
                  SPARKTLS.RFLX_Borrow.Discard (Buf);
                  pragma Assert (HC.Client_HS.Counter = Saved_Client_HS_Counter);
                  return;
               end if;
               C13.Switch_To_Certificate_List (Ctx, Entries_Ctx);

               while C13_Entries.Has_Element (Entries_Ctx) and then Cert_Idx <= Max_Pool_Size loop
                  pragma Loop_Invariant (C13_Entries.Has_Buffer (Entries_Ctx));
                  pragma Loop_Invariant (C13_Entries.Valid (Entries_Ctx));
                  pragma Loop_Invariant (HC.Client_HS.Counter = Saved_Client_HS_Counter);
                  pragma Loop_Invariant (SPARKTLS_Reassembly.Used (D.Reasm) = Saved_Reasm_Used);
                  pragma Loop_Invariant (Hash_Len (HC.Neg) = Hash_Len (HC.Neg)'Loop_Entry);
                  pragma
                    Loop_Invariant (if HC.Cfg.Local'Loop_Entry /= null then HC.Cfg.Local /= null);
                  pragma
                    Loop_Invariant
                      (if HC.Cfg.Local'Loop_Entry /= null
                           and then HC.Cfg.Local'Loop_Entry.Has_Identity
                         then HC.Cfg.Local /= null and then HC.Cfg.Local.Has_Identity);
                  pragma
                    Loop_Invariant
                      (if HC.Cfg.Local'Loop_Entry /= null
                           and then SPARKTLS.Handshake.Server_Msgs.Local_Config_Valid
                                      (HC.Cfg.Local'Loop_Entry)
                         then
                           HC.Cfg.Local /= null
                           and then SPARKTLS.Handshake.Server_Msgs.Local_Config_Valid
                                      (HC.Cfg.Local));

                  declare
                     E_Ctx : C13_Entry.Context;
                  begin
                     C13_Entries.Switch (Entries_Ctx, E_Ctx);
                     C13_Entry.Verify_Message (E_Ctx);

                     if C13_Entry.Well_Formed_Message (E_Ctx) then
                        if C13_Entry.Valid (E_Ctx, C13_Entry.F_Cert_Data_Length)
                          and then C13_Entry.Valid (E_Ctx, C13_Entry.F_Extensions_Length)
                          and then C13_Entry.Well_Formed (E_Ctx, C13_Entry.F_Cert_Data)
                          and then C13_Entry.Valid_Next (E_Ctx, C13_Entry.F_Cert_Data)
                        then
                           declare
                              C_Len : constant N32 := N32 (C13_Entry.Get_Cert_Data_Length (E_Ctx));
                           begin
                              --  RFC 8446 4.4.2 per-cert extensions are
                              --  walked below (client only), once the
                              --  certificate bytes have been read.
                              if C_Len > 0
                                and then C_Len <= N32 (Max_Cert_DER)
                                and then C13_Entry.Field_Size (E_Ctx, C13_Entry.F_Cert_Data)
                                         = RBT.Bit_Length (C_Len) * RBT.Byte'Size
                                and then RFLX.RFLX_Types.To_Length
                                           (C13_Entry.Field_Size (E_Ctx, C13_Entry.F_Cert_Data))
                                         = RBT.Length (C_Len)
                              then
                                 declare
                                    Cert_RFLX : RBT.Bytes (1 .. RBT.Index (C_Len));
                                 begin
                                    pragma Assert (Cert_RFLX'First = 1);
                                    pragma Assert (Cert_RFLX'Length = RBT.Length (C_Len));
                                    C13_Entry.Get_Cert_Data (E_Ctx, Cert_RFLX);

                                    if Cert_Idx = 0 then
                                       --  Leaf cert
                                       Copy_Cert_To_Peer_DER (Cert_RFLX, D, C_Len);
                                       declare
                                          P_OK : Boolean;
                                       begin
                                          Parse_X509_From_RFLX
                                            (Cert_RFLX, C_Len, D.Peer_Leaf.Cert, P_OK);
                                          pragma Assert (D.Peer_Leaf.DER_Len = X509.N32 (C_Len));
                                          pragma Assert (D.Peer_Leaf.DER_Len > 0);
                                          pragma
                                            Assert
                                              (if P_OK
                                                 then
                                                   X509.Spans_Valid
                                                     (D.Peer_Leaf.Cert, X509.N32 (C_Len) - 1));
                                          pragma
                                            Assert
                                              (if P_OK
                                                 then
                                                   X509.Spans_Valid
                                                     (D.Peer_Leaf.Cert, D.Peer_Leaf.DER_Len - 1));
                                          D.Peer_Leaf.Present :=
                                            P_OK and then X509.Is_Valid (D.Peer_Leaf.Cert);
                                       end;
                                    elsif D.Peer_Int_Count < Max_Pool_Size then
                                       --  Intermediate cert
                                       declare
                                          Idx  : constant Natural := D.Peer_Int_Count;
                                          C    : X509.Certificate;
                                          P_OK : Boolean;
                                       begin
                                          Parse_X509_From_RFLX (Cert_RFLX, C_Len, C, P_OK);
                                          if P_OK and then X509.Is_Valid (C) then
                                             Store_Intermediate
                                               (Cert_RFLX, C, C_Len, D.Peer_Ints (Idx));
                                             D.Peer_Int_Count := D.Peer_Int_Count + 1;
                                          end if;
                                       end;
                                    end if;
                                 end;
                                 Cert_Idx := Cert_Idx + 1;
                              else
                                 --  Empty or oversize entry: never skip
                                 --  incrementing Cert_Idx (otherwise Entry 1
                                 --  would be promoted to Peer_Leaf).
                                 if Cert_Idx = 0 then
                                    Ext_Malformed := True;
                                 end if;
                                 Cert_Idx := Cert_Idx + 1;
                              end if;

                              --  RFC 8446 4.4.2 per-cert extensions
                              --  (client only): solicited, no duplicates;
                              --  the leaf's status_request is stapled OCSP.
                              if Reject_Cert_Extensions
                                and then N32 (C13_Entry.Get_Extensions_Length (E_Ctx)) > 0
                              then
                                 if C13_Entry.Present (E_Ctx, C13_Entry.F_Extensions) then
                                    declare
                                       Rej, Mal : Boolean;
                                    begin
                                       Scan_Entry_Extensions
                                         (E_Ctx,
                                          Want_Staple => Want_Staple,
                                          Is_Leaf     => Cert_Idx = 1,
                                          Staple      => D.Stapled_OCSP,
                                          Staple_Len  => D.Stapled_OCSP_Len,
                                          Too_Big     => D.Stapled_Too_Big,
                                          Reject      => Rej,
                                          Malformed   => Mal);
                                       if Rej then
                                          Ext_Reject := True;
                                       end if;
                                       if Mal then
                                          Ext_Malformed := True;
                                       end if;
                                    end;
                                 else
                                    Ext_Reject := True;
                                 end if;
                              end if;
                           end;
                        end if;
                     end if;

                     C13_Entries.Update (Entries_Ctx, E_Ctx);
                     if not C13_Entries.Has_Buffer (Entries_Ctx) then
                        pragma Assert (HC.Client_HS.Counter = Saved_Client_HS_Counter);
                        return;
                     end if;
                     if not C13_Entries.Valid (Entries_Ctx) then
                        C13_Entries.Take_Buffer (Entries_Ctx, Buf);
                        SPARKTLS.RFLX_Borrow.Discard (Buf);
                        pragma Assert (HC.Client_HS.Counter = Saved_Client_HS_Counter);
                        return;
                     end if;
                  end;
               end loop;

               C13_Entries.Take_Buffer (Entries_Ctx, Buf);
               SPARKTLS.RFLX_Borrow.Discard (Buf);
               if Ext_Malformed then
                  OK := False;
                  Err := Decode_Error;
               elsif Ext_Reject then
                  OK := False;
                  Err := Unsupported_Extension;
               else
                  OK := True;
                  Err := No_Error;
               end if;
               pragma Assert (HC.Client_HS.Counter = Saved_Client_HS_Counter);
               return;
            end;
         end if;
      end;

      C13.Take_Buffer (Ctx, Buf);
      SPARKTLS.RFLX_Borrow.Discard (Buf);

      if Ext_Malformed then
         OK := False;
         Err := Decode_Error;
      elsif Ext_Reject then
         OK := False;
         Err := Unsupported_Extension;
      else
         OK := True;
         Err := No_Error;
      end if;
      pragma Assert (HC.Client_HS.Counter = Saved_Client_HS_Counter);
   end Parse_Certificate_Chain_13;

end SPARKTLS.Handshake.TLS13;
