with SPARKNaCl; use SPARKNaCl;
with SPARKTLSCrypto.Hashing.SHA256;
use SPARKTLSCrypto;

--  TLS 1.2 Key Derivation (RFC 5246 Sections 5, 6.3, 7.4.9, 8.1;
--  RFC 5705; RFC 7627)
--
--  TLS 1.2 uses a PRF based on P_SHA256 (or P_SHA384 for SHA-384 suites):
--
--    P_hash(secret, seed) = HMAC_hash(secret, A(1) || seed) ||
--                           HMAC_hash(secret, A(2) || seed) || ...
--    where A(0) = seed, A(i) = HMAC_hash(secret, A(i-1))
--
--    PRF(secret, label, seed) = P_hash(secret, label || seed)
--
--  All labels are ASCII strings without length prefix or null terminator.

package SPARKTLS.Key_Schedule_12
  with SPARK_Mode => On
is
   ----------------------------------------------------------------------------
   --  Constants from RFC 5246 / RFC 7627
   ----------------------------------------------------------------------------

   Master_Secret_Len   : constant := 48;  --  RFC 5246 8.1: always 48 bytes
   Finished_Verify_Len : constant := 12;  --  RFC 5246 7.4.9

   --  RFC 5288 3: GCM parameters
   Fixed_IV_Len  : constant := 4;  --  implicit nonce part
   Record_IV_Len : constant := 8;  --  explicit nonce part

   subtype Verify_Data_12 is Byte_Seq (0 .. Finished_Verify_Len - 1);

   --  RFC 5246 8.1, 6.3, 7.4.9 / RFC 7627 4: normative label strings.
   Label_Master_Secret          : constant String := "master secret";
   Label_Extended_Master_Secret : constant String := "extended master secret";
   Label_Key_Expansion          : constant String := "key expansion";
   Label_Client_Finished        : constant String := "client finished";
   Label_Server_Finished        : constant String := "server finished";

   ----------------------------------------------------------------------------
   --  Executable & Ghost predicates: RFC behavioral invariants
   ----------------------------------------------------------------------------

   --  PRF hash output length (32 for SHA-256, 48 for SHA-384).
   function PRF_Hash_Len (Use_SHA384 : Boolean) return N32
   is (if Use_SHA384 then 48 else 32)
   with Post => PRF_Hash_Len'Result in 32 | 48;

   --  RFC 5288 / RFC 7905: valid (Key_Len, IV_Len, Use_SHA384) combinations
   --  for TLS 1.2 AEAD cipher suites. Rejects impossible pairings such as
   --  16-byte key with 12-byte IV, or SHA-384 PRF with 16-byte key / 12-byte IV.
   function Valid_Key_Params_12
     (Key_Len, IV_Len : N32; Use_SHA384 : Boolean) return Boolean
   is ((Key_Len = 16 and then IV_Len = 4 and then not Use_SHA384)
       or else (Key_Len = 32 and then IV_Len = 12 and then not Use_SHA384)
       or else (Key_Len = 32 and then IV_Len = 4));

   --  RFC 5705 4 & RFC 7627 5.4: TLS internal PRF labels are forbidden as
   --  exporter labels because the TLS 1.2 exporter calls the same PRF with
   --  master_secret and client_random || server_random.
   function Is_Reserved_TLS12_Label (Label : String) return Boolean
   is (Label = Label_Client_Finished
       or else Label = Label_Server_Finished
       or else Label = Label_Master_Secret
       or else Label = Label_Key_Expansion
       or else Label = Label_Extended_Master_Secret);

   --  RFC 5246 8.1: Seed order for legacy master secret derivation.
   --  The seed is client_random || server_random (client FIRST).
   subtype Seed_64 is Byte_Seq (0 .. 63);

   function Master_Secret_Seed_Order_Valid
     (Seed : Seed_64; Client_Random : Bytes_32; Server_Random : Bytes_32) return Boolean
   is ((for all I in N32 range 0 .. 31 => Seed (I) = Client_Random (I))
       and (for all I in N32 range 0 .. 31 => Seed (32 + I) = Server_Random (I)))
   with Ghost;

   --  RFC 5246 6.3: Seed order for key expansion.
   --  The seed is server_random || client_random (server FIRST).
   --  This is the OPPOSITE order from master secret derivation.
   function Key_Expansion_Seed_Order_Valid
     (Seed : Seed_64; Server_Random : Bytes_32; Client_Random : Bytes_32) return Boolean
   is ((for all I in N32 range 0 .. 31 => Seed (I) = Server_Random (I))
       and (for all I in N32 range 0 .. 31 => Seed (32 + I) = Client_Random (I)))
   with Ghost;

   --  RFC 5246 6.3: Key block partitioning for AEAD ciphers.
   --  For AEAD, MAC keys are zero-length, so the key block is:
   --    client_write_key [Key_Len] || server_write_key [Key_Len] ||
   --    client_write_IV [IV_Len]   || server_write_IV [IV_Len]
   --  IV_Len = 4 for AES-GCM, 12 for ChaCha20-Poly1305.
   function Key_Block_Len (Key_Len, IV_Len : N32) return N32
   is (2 * Key_Len + 2 * IV_Len)
   with Ghost, Pre => Key_Len in 16 | 32 and IV_Len in 4 | 12;

   --  RFC 5246 7.4.9: Valid finished labels.
   function Valid_Finished_Label (Label : String) return Boolean
   is (Label = Label_Client_Finished or Label = Label_Server_Finished)
   with Ghost;

   procedure Prove_Client_Finished_Label
   with Ghost, Global => null, Post => Valid_Finished_Label (Label_Client_Finished);

   procedure Prove_Server_Finished_Label
   with Ghost, Global => null, Post => Valid_Finished_Label (Label_Server_Finished);

   ----------------------------------------------------------------------------
   --  Procedures
   ----------------------------------------------------------------------------

   --  RFC 5246 5: TLS PRF (SHA-256 variant).
   procedure PRF_SHA256
     (Output : out Byte_Seq; Secret : in Byte_Seq; Label : in String; Seed : in Byte_Seq)
   with
     Global => null,
     Pre    =>
       Output'First = 0
       and then Output'Length > 0
       and then Output'Length <= 1024
       and then Secret'First = 0
       and then Secret'Length > 0
       and then Secret'Length <= 48  --  master secret is largest input
       and then Label'Length <= 64
       and then Seed'First = 0
       and then Seed'Length > 0
       and then Seed'Length <= 128;

   --  RFC 5246 5: TLS PRF (SHA-384 variant).
   procedure PRF_SHA384
     (Output : out Byte_Seq; Secret : in Byte_Seq; Label : in String; Seed : in Byte_Seq)
   with
     Global => null,
     Pre    =>
       Output'First = 0
       and then Output'Length > 0
       and then Output'Length <= 1024
       and then Secret'First = 0
       and then Secret'Length > 0
       and then Secret'Length <= 48
       and then Label'Length <= 64
       and then Seed'First = 0
       and then Seed'Length > 0
       and then Seed'Length <= 128;

   --  RFC 5246 8.1: Compute the 48-byte legacy master secret (non-EMS).
   --  master_secret = PRF(pre_master_secret, "master secret",
   --                      ClientHello.random || ServerHello.random)[0..47]
   --  Must ONLY be used when Extended Master Secret (RFC 7627) was NOT
   --  negotiated; use Derive_Extended_Master_Secret_12 when EMS is active.
   procedure Derive_Master_Secret_12
     (Master        : out Bytes_48;
      Pre_Master    : in Byte_Seq;
      Client_Random : in Bytes_32;
      Server_Random : in Bytes_32;
      Use_SHA384    : in Boolean)
   with
     Global => null,
     Pre    => Pre_Master'First = 0 and then Pre_Master'Length in 32 | 48;

   --  RFC 7627 4: Compute the 48-byte Extended Master Secret (EMS).
   --  master_secret = PRF(pre_master_secret, "extended master secret",
   --                      session_hash)[0..47]
   --  Session_Hash MUST match the negotiated PRF hash length (32 or 48 bytes).
   procedure Derive_Extended_Master_Secret_12
     (Master       : out Bytes_48;
      Pre_Master   : in Byte_Seq;
      Session_Hash : in Byte_Seq;
      Use_SHA384   : in Boolean;
      Mode         : out Master_Secret_Derivation_Mode)
   with
     Global => null,
     Pre    =>
       Pre_Master'First = 0
       and then Pre_Master'Length in 32 | 48
       and then Session_Hash'First = 0
       and then Session_Hash'Last = PRF_Hash_Len (Use_SHA384) - 1,
     Post   => Mode = Extended;

   --  RFC 5246 6.3: Expand master secret into per-connection key material.
   --  key_block = PRF(master_secret, "key expansion",
   --                  server_random || client_random)
   procedure Expand_Keys_12
     (Client_Key    : out Byte_Seq;
      Server_Key    : out Byte_Seq;
      Client_IV     : out Byte_Seq;
      Server_IV     : out Byte_Seq;
      Master        : in Bytes_48;
      Server_Random : in Bytes_32;
      Client_Random : in Bytes_32;
      Key_Len       : in N32;
      IV_Len        : in N32;
      Use_SHA384    : in Boolean)
   with
     Global => null,
     Pre    =>
       Valid_Key_Params_12 (Key_Len, IV_Len, Use_SHA384)
       and then Client_Key'First = 0
       and then Client_Key'Last = Key_Len - 1
       and then Server_Key'First = 0
       and then Server_Key'Last = Key_Len - 1
       and then Client_IV'First = 0
       and then Client_IV'Last = 11
       and then Server_IV'First = 0
       and then Server_IV'Last = 11,
     Post   =>
       (for all I in IV_Len .. 11 => Client_IV (I) = 0 and then Server_IV (I) = 0);

   --  RFC 5246 7.4.9: Compute the 12-byte Finished verify_data.
   --  verify_data = PRF(master_secret, finished_label,
   --                    Hash(handshake_messages))[0..11]
   procedure Compute_Finished_12
     (Verify     : out Verify_Data_12;
      Master     : in Bytes_48;
      Label      : in String;
      TH         : in Byte_Seq;
      Use_SHA384 : in Boolean)
   with
     Global => null,
     Pre    =>
       Valid_Finished_Label (Label)
       and then TH'First = 0
       and then TH'Last = PRF_Hash_Len (Use_SHA384) - 1,
     Post   => SPARKTLS.Verify_Data_Length_TLS12_RFC_5246_7_4_9 (Verify);

   --  RFC 5705: TLS 1.2 exporter.
   --  Forbids reserved TLS internal labels (RFC 5705 4, RFC 7627 5.4).
   procedure Export_Keying_Material_12
     (Output        : out Byte_Seq;
      Master        : in Bytes_48;
      Client_Random : in Bytes_32;
      Server_Random : in Bytes_32;
      Label         : in String;
      Context       : in Byte_Seq;
      Use_Context   : in Boolean;
      Use_SHA384    : in Boolean)
   with
     Global => null,
     Pre    =>
       Output'First = 0
       and then Output'Length > 0
       and then Output'Length <= 1024
       and then Label'Length <= 64
       and then not Is_Reserved_TLS12_Label (Label)
       and then Context'Length <= 62
       and then (if Context'Length > 0 then Context'First = 0);

end SPARKTLS.Key_Schedule_12;
