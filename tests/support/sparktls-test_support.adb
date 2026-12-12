--  Bodies for the test-only accessors. Every one is a direct component
--  read or write: a child unit's body has visibility of the parent's
--  private part, which is what makes this legal without SPARKTLS exposing
--  anything to real consumers.

package body SPARKTLS.Test_Support with
   SPARK_Mode => Off
is

   procedure Reset (S : out Session) is
   begin
      S := (Role => S.Role, others => <>);
   end Reset;

   procedure Set_Negotiated_Version (S : in out Session; V : TLS_Version) is
   begin
      S.Version := V;
   end Set_Negotiated_Version;

   procedure Set_State (S : in out Session; V : Connection_State) is
   begin
      S.State := V;
      if V in Connected | Closing then
         S.Enc_Level := Level_Application;
         S.Auth.Finished_Verified := True;
         if not S.Auth.PSK_Resumed and then not S.Auth.Cert_Verify_Valid then
            S.Auth.PSK_Resumed := True;
            S.Auth.Resumed_Client_Auth := True;
         end if;
         if S.Version = TLS_Undetermined then
            S.Version := TLS_1_3;
         end if;
         if S.Negotiated_Suite = Suite_None then
            S.Negotiated_Suite :=
              (if S.Version = TLS_1_2
               then Suite_ECDHE_RSA_AES128_GCM_SHA256
               else Suite_AES_128_GCM_SHA256);
         end if;
         if S.Negotiated_Group = Group_None then
            S.Negotiated_Group := Group_Secp256r1;
         end if;
         S.Use_EMS := True;
      end if;
   end Set_State;

   procedure Set_Negotiated_Suite (S : in out Session; V : Unsigned_16) is
   begin
      S.Negotiated_Suite := To_Suite (V);
   end Set_Negotiated_Suite;

   procedure Set_Negotiated_Suite_12 (S : in out Session; V : Unsigned_16) is
   begin
      S.Negotiated_Suite := To_Suite (V);
   end Set_Negotiated_Suite_12;

   procedure Set_Exporter_State
     (S             : in out Session;
      Secret        : Bytes_48;
      Len           : N32;
      Client_Random : Bytes_32;
      Server_Random : Bytes_32) is
   begin
      S.Exporter_Secret         := Secret;
      S.Exporter_Secret_Len     := Len;
      S.Exporter_Client_Random  := Client_Random;
      S.Exporter_Server_Random  := Server_Random;
   end Set_Exporter_State;

   function Exporter_Secret (S : Session) return Bytes_48 is
     (S.Exporter_Secret);

   function Exporter_Secret_Len (S : Session) return N32 is
     (S.Exporter_Secret_Len);

   function Exporter_Client_Random (S : Session) return Bytes_32 is
     (S.Exporter_Client_Random);

   function Exporter_Server_Random (S : Session) return Bytes_32 is
     (S.Exporter_Server_Random);

   function PSK_Offered (S : Session) return Boolean is
     (S.Slot /= No_Slot and then S.HC.PSK.Offered);

   function Has_Handshake_Context (S : Session) return Boolean is
     (S.Slot /= No_Slot);

   function Client_App_Counter (S : Session) return Unsigned_64 is
     (S.Client_App.Counter);

   function Server_App_Counter (S : Session) return Unsigned_64 is
     (S.Server_App.Counter);

   function Key_Update_Pending (S : Session) return Boolean is
     (S.Key_Update_Pending);

   function Key_Updates_Recvd (S : Session) return Natural is
     (S.Key_Updates_Recvd);

   procedure Set_Client_App_Counter (S : in out Session; V : Unsigned_64) is
   begin
      S.Client_App.Counter := V;
   end Set_Client_App_Counter;

   procedure Set_Server_App_Counter (S : in out Session; V : Unsigned_64) is
   begin
      S.Server_App.Counter := V;
   end Set_Server_App_Counter;

   function Extended_Master_Secret_Used (S : Session) return Boolean is
   begin
      --  TLS 1.3 binds the transcript inherently -- see the spec note.
      if S.Version = TLS_1_3 then
         return True;
      end if;
      return S.Use_EMS;
   end Extended_Master_Secret_Used;

   function T12_Flags (S : Session) return String is
   begin
      return " t12[sent_tkt=" & Boolean'Image (S.HC.T12.Sent_Ticket_Ext)
        & " will_issue=" & Boolean'Image (S.HC.T12.Server_Will_Issue)
        & " echo_sid=" & Boolean'Image (S.HC.T12.Server_Echoed_SID)
        & " resuming=" & Boolean'Image (S.HC.T12.Resuming)
        & " tkt_valid=" & Boolean'Image (S.HC.Cfg.TLS12_Resume_Ticket.Valid)
        & " tkt_suite=" & Unsigned_16'Image (S.HC.Cfg.TLS12_Resume_Ticket.Suite)
        & " neg=" & Unsigned_16'Image (Wire_Of (S.Negotiated_Suite))
        & " tkt_sni=" & Natural'Image (S.HC.Cfg.TLS12_Resume_Ticket.Server_Name.Len)
        & " sni=" & Natural'Image (S.HC.Cfg.Server_Name.Len)
        & " cke=" & Boolean'Image (S.HC.CKE_Received_12) & "]";
   end T12_Flags;

   procedure Install_Test_Traffic (S : in out Session; Suite : Supported_Suite) is
   begin
      SPARKTLSCrypto.AES_GCM.Clear (S.Write_GCM);
      S.State := Connected;
      S.Enc_Level := Level_Application;
      S.Version := (if Suite in TLS12_Suite then TLS_1_2 else TLS_1_3);
      S.Negotiated_Suite := Suite;
      S.Negotiated_Group := Group_X25519;
      S.Use_EMS := True;
      S.Auth.Finished_Verified := True;
      S.Auth.PSK_Resumed := True;
      S.Auth.Resumed_Client_Auth := True;
      S.Policy := (Algorithms => Non_FIPS, others => <>);
      S.Client_App := (Key => (others => 17), IV => (others => 19),
                       Counter => 0, Suite => Suite);
      S.Server_App := (Key => (others => 37), IV => (others => 39),
                       Counter => 0, Suite => Suite);
      S.Client_App_Secret := (others => 43);
      S.Server_App_Secret := (others => 47);
      S.App_Secret_Len := (if Suite = Suite_AES_256_GCM_SHA384 then 48 else 32);
   end Install_Test_Traffic;

   function Write_Keys (S : Session) return Traffic_Keys is
     (if S.Role = Role_Client then S.Client_App else S.Server_App);

   function Client_Keys (S : Session) return Traffic_Keys is (S.Client_App);
   function Server_Keys (S : Session) return Traffic_Keys is (S.Server_App);
   function Server_HS_Keys (S : Session) return Traffic_Keys is (S.HC.Server_HS);

   function Write_Cache_Erased (S : Session) return Boolean is
      use type SPARKTLSCrypto.AES_GCM.Prepared_Key;
   begin
      return S.Write_GCM = SPARKTLSCrypto.AES_GCM.Unprepared_Key;
   end Write_Cache_Erased;

   procedure Fill_Output (S : in out Session) is
   begin
      S.Output.Write_Pos := IO_Buffer_Capacity;
   end Fill_Output;

   procedure Fill_Output_Leaving (S : in out Session; Free_Bytes : N32) is
   begin
      S.Output.Read_Pos := 0;
      if Free_Bytes >= IO_Buffer_Capacity then
         S.Output.Write_Pos := 0;
      else
         S.Output.Write_Pos := IO_Buffer_Capacity - Free_Bytes;
      end if;
   end Fill_Output_Leaving;

   procedure Inject_App_Data (S : in out Session; Data : Byte_Seq) is
      Len : constant N32 := N32 (Data'Length);
   begin
      S.App_Data_Len := 0;
      for I in N32 range 0 .. Len - 1 loop
         S.App_Data (I) := Data (Data'First + I);
      end loop;
      S.App_Data_Len := Len;
   end Inject_App_Data;

   function App_Data_Zeroed (S : Session) return Boolean is
   begin
      for I in S.App_Data'Range loop
         if S.App_Data (I) /= 0 then
            return False;
         end if;
      end loop;
      return S.App_Data_Len = 0;
   end App_Data_Zeroed;
end SPARKTLS.Test_Support;
