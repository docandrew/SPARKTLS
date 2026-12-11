with Ada.Directories;
with Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Unchecked_Deallocation;
with X509;
use type X509.Byte_Seq;
with SPARKTLS.PEM; use SPARKTLS.PEM;
with SPARKTLS.Cert_Verify;
with SPARKTLS.Credentials.Parsing;

package body SPARKTLS.Credentials
  with
    SPARK_Mode => Off
    --  SPARK_Mode Off: file I/O with exceptions and heap buffer management.
    --  All pure parsing is in Credentials.Parsing (SPARK_Mode On).
is
   use Ada.Streams;
   use type Ada.Directories.File_Kind;

   type Buf_Access is access all String;
   type SE_Access is access all Stream_Element_Array;

   procedure Free_Buf is new Ada.Unchecked_Deallocation (String, Buf_Access);
   procedure Free_SE is new Ada.Unchecked_Deallocation (Stream_Element_Array, SE_Access);

   --  Anti-DSE scrubbers targeting buffer contents (Buf.all), NOT pointers.
   procedure Scrub_String (S : in out String)
   with No_Inline;

   procedure Scrub_String (S : in out String) is
   begin
      S := (others => Character'Val (0));
      pragma Inspection_Point (S);
   end Scrub_String;

   procedure Scrub_SE (A : in out Stream_Element_Array)
   with No_Inline;

   procedure Scrub_SE (A : in out Stream_Element_Array) is
   begin
      A := (others => 0);
      pragma Inspection_Point (A);
   end Scrub_SE;

   procedure Scrub_And_Free (Buf : in out Buf_Access) is
   begin
      if Buf /= null then
         Scrub_String (Buf.all);
         Free_Buf (Buf);
      end if;
   end Scrub_And_Free;

   procedure Scrub_And_Free_SE (A : in out SE_Access) is
   begin
      if A /= null then
         Scrub_SE (A.all);
         Free_SE (A);
      end if;
   end Scrub_And_Free_SE;

   --  Read an entire file into a caller-owned heap String (1 .. Len).
   --  Avoids GNAT secondary-stack copies of private keys, avoids Text_IO's
   --  4096-byte line split bug, rejects empty or >Max_PEM_Input files, and
   --  closes the file descriptor + scrubs all heap buffers on any error.
   procedure Read_File_Into
     (Path : String;
      Buf  : out Buf_Access;
      Len  : out Natural;
      OK   : out Boolean)
   is
      use Ada.Streams.Stream_IO;
      Cap  : constant Stream_Element_Offset := Stream_Element_Offset (PEM.Max_PEM_Input) + 1;
      F    : File_Type;
      SE   : SE_Access := null;
      Last : Stream_Element_Offset := 0;
   begin
      Buf := null;
      Len := 0;
      OK  := False;

      if not Ada.Directories.Exists (Path)
        or else Ada.Directories.Kind (Path) /= Ada.Directories.Ordinary_File
      then
         return;
      end if;

      Open (F, In_File, Path);
      SE := new Stream_Element_Array (1 .. Cap);
      Read (F, SE.all, Last);
      Close (F);

      if Last = 0 or else Last > Cap - 1 then
         Scrub_And_Free_SE (SE);
         return;
      end if;

      Len := Natural (Last);
      Buf := new String (1 .. Len);
      for I in 1 .. Len loop
         Buf (I) := Character'Val (SE (Stream_Element_Offset (I)));
      end loop;
      Scrub_And_Free_SE (SE);
      OK := True;
   exception
      when others =>
         if Is_Open (F) then
            Close (F);
         end if;
         Scrub_And_Free_SE (SE);
         Scrub_And_Free (Buf);
         Len := 0;
         OK  := False;
   end Read_File_Into;

   --  Load_Identity_PEM delegates to SPARK-verified parsing after checking
   --  length bounds and normalizing arbitrary slice bounds to 1 .. Length.
   procedure Load_Identity_PEM
     (Id       : out Identity;
      Cert_PEM : String;
      Key_PEM  : String;
      OK       : out Boolean)
   is
      Cert_Buf : Buf_Access := null;
      Key_Buf  : Buf_Access := null;
   begin
      Cert_Verify.Sanitize_Identity (Id);
      OK := False;

      if Cert_PEM'Length = 0
        or else Key_PEM'Length = 0
        or else Cert_PEM'Length > PEM.Max_PEM_Input
        or else Key_PEM'Length > PEM.Max_PEM_Input
      then
         return;
      end if;

      if Cert_PEM'Last <= PEM.Max_PEM_Input and then Key_PEM'Last <= PEM.Max_PEM_Input then
         Parsing.Load_Identity_PEM (Id, Cert_PEM, Key_PEM, OK);
      else
         Cert_Buf := new String (1 .. Cert_PEM'Length);
         Key_Buf  := new String (1 .. Key_PEM'Length);
         Cert_Buf.all := Cert_PEM;
         Key_Buf.all  := Key_PEM;
         Parsing.Load_Identity_PEM (Id, Cert_Buf.all, Key_Buf.all, OK);
         Scrub_And_Free (Key_Buf);
         Scrub_And_Free (Cert_Buf);
      end if;
   exception
      when others =>
         Scrub_And_Free (Key_Buf);
         Scrub_And_Free (Cert_Buf);
         Cert_Verify.Sanitize_Identity (Id);
         OK := False;
   end Load_Identity_PEM;

   procedure Load_Identity_Public_PEM
     (Id : out Identity; Cert_PEM : String; OK : out Boolean)
   is
      Cert_Buf : Buf_Access := null;
   begin
      Cert_Verify.Sanitize_Identity (Id);
      OK := False;

      if Cert_PEM'Length = 0 or else Cert_PEM'Length > PEM.Max_PEM_Input then
         return;
      end if;

      if Cert_PEM'Last <= PEM.Max_PEM_Input then
         Parsing.Load_Identity_PEM (Id, Cert_PEM, "", OK, Public_Only => True);
      else
         Cert_Buf     := new String (1 .. Cert_PEM'Length);
         Cert_Buf.all := Cert_PEM;
         Parsing.Load_Identity_PEM (Id, Cert_Buf.all, "", OK, Public_Only => True);
         Scrub_And_Free (Cert_Buf);
      end if;
   exception
      when others =>
         Scrub_And_Free (Cert_Buf);
         Cert_Verify.Sanitize_Identity (Id);
         OK := False;
   end Load_Identity_Public_PEM;

   procedure Load_Identity_Public
     (Id : out Identity; Cert_Path : String; OK : out Boolean)
   is
      Cert_Buf : Buf_Access := null;
      Cert_Len : Natural := 0;
      Read_OK  : Boolean := False;
   begin
      Cert_Verify.Sanitize_Identity (Id);
      OK := False;
      Read_File_Into (Cert_Path, Cert_Buf, Cert_Len, Read_OK);
      if not Read_OK or else Cert_Len = 0 then
         Scrub_And_Free (Cert_Buf);
         return;
      end if;
      Parsing.Load_Identity_PEM (Id, Cert_Buf (1 .. Cert_Len), "", OK, Public_Only => True);
      Scrub_And_Free (Cert_Buf);
   exception
      when others =>
         Scrub_And_Free (Cert_Buf);
         Cert_Verify.Sanitize_Identity (Id);
         OK := False;
   end Load_Identity_Public;

   --  Load_Identity: file I/O wrapper around Load_Identity_PEM.
   --  Reads Cert_Path first so Key_Path is never opened if Cert_Path fails,
   --  and keeps Key_Buf exclusively on the caller-owned heap (never returned
   --  via GNAT's secondary stack) with guaranteed scrub + free.
   procedure Load_Identity
     (Id        : out Identity;
      Cert_Path : String;
      Key_Path  : String;
      OK        : out Boolean)
   is
      Cert_Buf : Buf_Access := null;
      Key_Buf  : Buf_Access := null;
      Cert_Len : Natural := 0;
      Key_Len  : Natural := 0;
      Read_OK  : Boolean := False;
   begin
      Cert_Verify.Sanitize_Identity (Id);
      OK := False;

      Read_File_Into (Cert_Path, Cert_Buf, Cert_Len, Read_OK);
      if not Read_OK or else Cert_Len = 0 then
         Scrub_And_Free (Cert_Buf);
         return;
      end if;

      Read_File_Into (Key_Path, Key_Buf, Key_Len, Read_OK);
      if not Read_OK or else Key_Len = 0 then
         Scrub_And_Free (Key_Buf);
         Scrub_And_Free (Cert_Buf);
         return;
      end if;

      Parsing.Load_Identity_PEM (Id, Cert_Buf (1 .. Cert_Len), Key_Buf (1 .. Key_Len), OK);
      Scrub_And_Free (Key_Buf);
      Scrub_And_Free (Cert_Buf);
   exception
      when others =>
         Scrub_And_Free (Key_Buf);
         Scrub_And_Free (Cert_Buf);
         Cert_Verify.Sanitize_Identity (Id);
         OK := False;
   end Load_Identity;

   --  Load_Trust_Store: file I/O + PEM decode + per-cert Add_Root.
   --  Uses Expected_Label => Label_Certificate so non-certificate blocks
   --  (such as accidental private keys) are never Base64-decoded.
   procedure Load_Trust_Store (Store : out Trust_Store; Path : String; OK : out Boolean) is
      use type X509.N32;
      Text_Buf : Buf_Access := null;
      Text_Len : Natural := 0;
      Read_OK  : Boolean := False;
      Pos      : Positive;
      Loaded   : Natural := 0;
   begin
      Store := (others => <>);
      OK    := False;

      Read_File_Into (Path, Text_Buf, Text_Len, Read_OK);
      if not Read_OK or else Text_Len = 0 then
         Scrub_And_Free (Text_Buf);
         return;
      end if;

      Pos := 1;
      while Pos <= Text_Len loop
         declare
            Begin_Marker : constant String := "-----BEGIN ";
            Found        : Boolean := False;
         begin
            while Pos + Begin_Marker'Length - 1 <= Text_Len loop
               if Text_Buf (Pos .. Pos + Begin_Marker'Length - 1) = Begin_Marker then
                  Found := True;
                  exit;
               end if;
               Pos := Pos + 1;
            end loop;
            if not Found then
               exit;
            end if;
         end;

         declare
            R : PEM.Decode_Result;
         begin
            PEM.Decode
              (Text_Buf (Pos .. Text_Len), R, Expected_Label => PEM.Label_Certificate);

            if R.OK
              and then R.Label = PEM.Label_Certificate
              and then R.DER_Len > 0
              and then R.DER_Len <= X509.N32 (Max_Cert_DER)
            then
               declare
                  One_DER : X509.Byte_Seq (0 .. R.DER_Len - 1);
                  Add_OK  : Boolean;
               begin
                  for I in X509.N32 range 0 .. R.DER_Len - 1 loop
                     One_DER (I) := R.DER (I);
                  end loop;
                  if Store.Root_Count < Max_Root_Pool_Size then
                     Cert_Verify.Add_Root (Store, One_DER, Add_OK);
                     if Add_OK then
                        Loaded := Loaded + 1;
                     end if;
                  end if;
               end;
            end if;

            if R.Next_Pos > Pos then
               Pos := R.Next_Pos;
            else
               --  Malformed block without matching END: advance past this BEGIN
               --  marker so subsequent valid certificates in a bundle can load.
               Pos := Pos + 11;
            end if;
         end;
      end loop;

      Scrub_And_Free (Text_Buf);
      OK := Loaded > 0;
   exception
      when others =>
         Scrub_And_Free (Text_Buf);
         Store := (others => <>);
         OK    := False;
   end Load_Trust_Store;

   procedure Load_Staple (Id : in out Identity; Path : String; OK : out Boolean) is
      use Ada.Streams.Stream_IO;
      --  One byte more than the cap so an oversized file is detected.
      Cap   : constant Stream_Element_Offset := Stream_Element_Offset (Max_OCSP_Response) + 1;
      F     : File_Type;
      SE    : Stream_Element_Array (1 .. Cap);
      Last  : Stream_Element_Offset := 0;
      Dummy : Boolean;
   begin
      OK := False;
      if not Ada.Directories.Exists (Path)
        or else Ada.Directories.Kind (Path) /= Ada.Directories.Ordinary_File
      then
         Set_OCSP_Staple (Id, Byte_Seq'(1 .. 0 => 0), Dummy);
         return;
      end if;
      Open (F, In_File, Path);
      Read (F, SE, Last);
      Close (F);
      if Last = 0 or else Last > Cap - 1 then
         Set_OCSP_Staple (Id, Byte_Seq'(1 .. 0 => 0), Dummy);
         OK := False;
         return;
      end if;
      declare
         Raw : Byte_Seq (0 .. N32 (Last) - 1);
      begin
         for I in Raw'Range loop
            Raw (I) := Byte (SE (Stream_Element_Offset (I) + 1));
         end loop;
         Set_OCSP_Staple (Id, Raw, OK);
      end;
   exception
      when others =>
         if Is_Open (F) then
            Close (F);
         end if;
         Set_OCSP_Staple (Id, Byte_Seq'(1 .. 0 => 0), Dummy);
         OK := False;
   end Load_Staple;

end SPARKTLS.Credentials;
