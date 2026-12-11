package body SPARKTLS.HS_Pool
  with SPARK_Mode => On
is

   procedure Acquire (Pool : in out Handshake_Pool; Slot : out Slot_Count) is
   begin
      Slot := No_Slot;
      for I in Pool.In_Use'Range loop
         pragma Loop_Invariant (Slot = No_Slot);
         pragma Loop_Invariant
           (for all K in Pool.In_Use'Range =>
              Pool.In_Use (K) = Pool.In_Use'Loop_Entry (K));
         if not Pool.In_Use (I) then
            Pool.In_Use (I) := True;
            Slot := I;
            return;
         end if;
      end loop;
   end Acquire;

   procedure Scrub_Arena (B : out Arena_Bytes)
   with
     No_Inline,
     Global => null,
     Post   => (for all I in B'Range => B (I) = 0);

   procedure Scrub_Arena (B : out Arena_Bytes) is
   begin
      B := (others => 0);
      pragma Inspection_Point (B);
   end Scrub_Arena;

   procedure Wipe_Cert_Pool (P : in out Cert_Pool)
   with
     Global => null,
     Post   =>
       (for all I in P'Range =>
          not P (I).Present
          and then P (I).DER_Len = 0
          and then (for all J in P (I).DER'Range => P (I).DER (J) = 0))
   is
   begin
      for I in P'Range loop
         P (I).Present := False;
         P (I).DER     := (others => 0);
         P (I).DER_Len := 0;
         pragma Loop_Invariant
           (for all K in P'First .. I =>
              not P (K).Present
              and then P (K).DER_Len = 0
              and then (for all J in P (K).DER'Range => P (K).DER (J) = 0));
      end loop;
   end Wipe_Cert_Pool;

   procedure Wipe_Slot (D : in out HS_Data)
   with
     Global => null,
     Post   => Slot_Is_Cleared (D)
   is
   begin
      SPARKTLS_Reassembly.Reset (D.Reasm);
      D.Peer_Leaf.Present := False;
      D.Peer_Leaf.DER     := (others => 0);
      D.Peer_Leaf.DER_Len := 0;
      Wipe_Cert_Pool (D.Peer_Ints);
      D.Peer_Int_Count    := 0;
      D.Peer_Chain_Valid  := False;
      D.Peer_Anchor_Index := 0;
      D.Peer_Int_Path     := (others => 0);
      D.Peer_Int_Path_Len := 0;
      D.Stapled_OCSP      := (others => 0);
      D.Stapled_OCSP_Len  := 0;
      D.Stapled_Too_Big   := False;
      --  The RecordFlux arena held the handshake messages of this
      --  connection (key shares, certificates, ...). The slot is reused
      --  by the next connection: scrub it with anti-DSE zeroization.
      Scrub_Arena (D.Arena_Storage);
   end Wipe_Slot;

   procedure Release (Pool : in out Handshake_Pool; Slot : Slot_Index) is
   begin
      Wipe_Slot (Pool.Slots (Slot));
      Pool.In_Use (Slot) := False;
   end Release;

end SPARKTLS.HS_Pool;
