with Ada.Directories;
with Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Unchecked_Deallocation;
with X509;
with SPARKTLS.PEM; use SPARKTLS.PEM;
with SPARKTLS.Cert_Verify;

package body SPARKTLS.System_Roots
  with SPARK_Mode => Off
is
   use Ada.Streams;

   --  Well-known CA bundle paths on Linux
   Bundle_Paths : constant array (1 .. 3) of access constant String :=
     (1 => new String'("/etc/ssl/certs/ca-certificates.crt"),
      2 => new String'("/etc/pki/tls/certs/ca-bundle.crt"),
      3 => new String'("/etc/ssl/ca-bundle.pem"));

   --  Maximum CA bundle file size (2 MiB; Debian/Fedora bundles are ~200-300 KiB).
   Max_Bundle_Bytes : constant := 2 * 1024 * 1024;

   type String_Access is access all String;
   type SE_Access is access all Stream_Element_Array;

   procedure Free_String is new Ada.Unchecked_Deallocation (String, String_Access);
   procedure Free_SE is new Ada.Unchecked_Deallocation (Stream_Element_Array, SE_Access);

   --  Read an ordinary CA bundle file into a heap String (1 .. Len).
   --  Refuses non-ordinary files (FIFOs, devices, directories), avoids large
   --  stack allocations, rejects oversized bundles instead of silently
   --  truncating, and guarantees FD close + heap free on every error path.
   procedure Read_Bundle_Into
     (Path : String;
      Buf  : out String_Access;
      Len  : out Natural;
      OK   : out Boolean)
   is
      use Ada.Directories;
      use Ada.Streams.Stream_IO;
      Cap  : constant Stream_Element_Offset := Stream_Element_Offset (Max_Bundle_Bytes) + 1;
      F    : File_Type;
      SE   : SE_Access := null;
      Last : Stream_Element_Offset := 0;
   begin
      Buf := null;
      Len := 0;
      OK  := False;

      if not Exists (Path) or else Kind (Path) /= Ordinary_File then
         return;
      end if;

      Open (F, In_File, Path);
      SE := new Stream_Element_Array (1 .. Cap);
      Read (F, SE.all, Last);
      Close (F);

      if Last = 0 or else Last > Cap - 1 then
         Free_SE (SE);
         return;
      end if;

      Len := Natural (Last);
      Buf := new String (1 .. Len);
      for I in 1 .. Len loop
         Buf (I) := Character'Val (SE (Stream_Element_Offset (I)));
      end loop;
      Free_SE (SE);
      OK := True;
   exception
      when others =>
         if Is_Open (F) then
            Close (F);
         end if;
         if SE /= null then
            Free_SE (SE);
         end if;
         if Buf /= null then
            Free_String (Buf);
         end if;
         Len := 0;
         OK  := False;
   end Read_Bundle_Into;

   --  Decode all PEM certs from text and add to store
   procedure Load_PEM_Certs (Store : in out Trust_Store; Text : String; Loaded : out Natural) is
      use type X509.N32;
      Pos    : Positive := Text'First;
      Result : PEM.Decode_Result;
      Add_OK : Boolean;
   begin
      Loaded := 0;

      --  Find each PEM block in the text
      while Pos <= Text'Last loop
         --  Look for next "-----BEGIN "
         declare
            Begin_Marker : constant String := "-----BEGIN ";
            Found        : Boolean := False;
         begin
            while Pos + Begin_Marker'Length - 1 <= Text'Last loop
               if Text (Pos .. Pos + Begin_Marker'Length - 1) = Begin_Marker then
                  Found := True;
                  exit;
               end if;
               Pos := Pos + 1;
            end loop;

            if not Found then
               return;
            end if;
         end;

         --  Decode starting from this position, filtering strictly for CERTIFICATE
         --  blocks so non-certificate PEM entries are never Base64-decoded.
         PEM.Decode
           (Text (Pos .. Text'Last), Result, Expected_Label => PEM.Label_Certificate);

         if Result.OK
           and then Result.Label = PEM.Label_Certificate
           and then Result.DER_Len > 0
           and then Result.DER_Len <= X509.N32 (Max_Cert_DER)
           and then Store.Root_Count < Max_Root_Pool_Size
         then
            Cert_Verify.Add_Root (Store, Result.DER (0 .. Result.DER_Len - 1), Add_OK);
            if Add_OK then
               Loaded := Loaded + 1;
            end if;
         end if;

         if Result.Next_Pos > Pos then
            Pos := Result.Next_Pos;
         elsif Pos <= Text'Last - 11 then
            Pos := Pos + 11;
         else
            return;
         end if;
      end loop;
   end Load_PEM_Certs;

   procedure Load_Bundle
     (Store : in out Trust_Store; Path : String; Loaded : out Natural; OK : out Boolean)
   is
      Buf     : String_Access := null;
      Len     : Natural := 0;
      Read_OK : Boolean := False;
   begin
      Loaded := 0;
      OK := False;

      Read_Bundle_Into (Path, Buf, Len, Read_OK);
      if not Read_OK or else Len = 0 then
         if Buf /= null then
            Free_String (Buf);
         end if;
         return;
      end if;

      Load_PEM_Certs (Store, Buf (1 .. Len), Loaded);
      Free_String (Buf);
      OK := Loaded > 0;
   exception
      when others =>
         if Buf /= null then
            Free_String (Buf);
         end if;
         Loaded := 0;
         OK := False;
   end Load_Bundle;

   procedure Load (Store : out Trust_Store; Loaded : out Natural; OK : out Boolean) is
   begin
      Store := (others => <>);
      Loaded := 0;
      OK := False;

      for I in Bundle_Paths'Range loop
         if Ada.Directories.Exists (Bundle_Paths (I).all) then
            Load_Bundle (Store, Bundle_Paths (I).all, Loaded, OK);
            if OK then
               return;
            end if;
         end if;
      end loop;
   end Load;

end SPARKTLS.System_Roots;
