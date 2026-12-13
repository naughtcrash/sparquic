pragma SPARK_Mode (On);

with Sparquic.VarInt;           use Sparquic.VarInt;
with Sparquic.Header;           use Sparquic.Header;
with Sparquic.SHA256;           use Sparquic.SHA256;
with Sparquic.Protocol_Config;  use Sparquic.Protocol_Config;
with Sparquic.Frame;            use Sparquic.Frame;
with Sparquic.X25519;           use Sparquic.X25519;
with Sparquic.TLS13;            use Sparquic.TLS13;
with Sparquic.HTTP3;            use Sparquic.HTTP3;
with Sparquic.HW_Crypto;        use Sparquic.HW_Crypto;
with Sparquic.Transport;        use Sparquic.Transport;

package body Sparquic.Server_Engine with
  SPARK_Mode => On
is
   Base_PTO_Ms        : constant U64 := Protocol_Initial_RTT_Ms;
   --  "QUIC ECHO: " (matches Default_Echo_Prefix without runtime char conversion)
   Echo_Prefix_Bytes  : constant Byte_Array (1 .. 11) :=
     [Character'Pos ('Q'), Character'Pos ('U'), Character'Pos ('I'),
      Character'Pos ('C'), Character'Pos (' '), Character'Pos ('E'),
      Character'Pos ('C'), Character'Pos ('H'), Character'Pos ('O'),
      Character'Pos (':'), Character'Pos (' ')];

   procedure Sync_Shard_Metrics (S : Shard_State) with
     Global => null
   is
   begin
      if S.Shard_ID in 1 .. Max_Workers then
         Publish_Shard_Metrics
           (Shard_ID         => S.Shard_ID,
            Packets_Rx       => S.Metrics.Packets_Rx,
            Packets_Tx       => S.Metrics.Packets_Tx,
            Handshakes_Ok    => S.Metrics.Handshakes_Ok,
            Active_Conns     => U64 (S.Table.Active_Count),
            Retries_Sent     => S.Metrics.Retries_Sent,
            Version_Negs     => S.Metrics.Version_Negs,
            Stateless_Resets => S.Metrics.Stateless_Resets,
            Replay_Drops     => S.Metrics.Replay_Drops,
            Key_Updates      => S.Metrics.Key_Updates,
            PTO_Retransmits  => S.Metrics.PTO_Retransmits,
            Send_Errors      => S.Metrics.Send_Errors);
      end if;
   end Sync_Shard_Metrics;

   procedure Init_Shard
     (S     : out Shard_State;
      ID    : Worker_Index;
      Count : Worker_Index)
   is
   begin
      S.Shard_ID        := ID;
      S.Shard_Count     := Count;
      S.Reject_New_Conns := False;
      Init_Table (S.Table);
      Init_Pool (S.Buf_Pool);
      Init_HS_Pool (S.HS);
      S.Replay_0RTT     := (Tags => [others => [others => 0]], Next => 1);
      S.WWW_Pool        := [others => Empty_WWW_Entry];
      S.WWW_Scratch     := [others => 0];
      S.Frag_Pool       := [others => Empty_H3_Frag_Entry];
      S.H3_Body_Scratch := [others => 0];
      S.Dirty_Ack       := [others => False];
      S.Dirty_MaxD      := [others => False];
      S.Dirty_Mark      := [others => False];
      S.Dirty_List      := [others => 0];
      S.Dirty_Count     := 0;
      S.Pending_TX      := 0;
      S.TX_Q            := [others => Empty_TX_Batch_Item];
      S.Tx_Scratch      := [others => 0];
      S.Rx_Parsed       := Empty_Parsed_Short;
      S.Rx_Ack_Scratch  := [others => Empty_Compact_Ack];
      S.Rx_Events       := Empty_App_Events;
      S.Drain_Scratch   := Empty_Stream_Chunk;
      S.Last_Tick_Ms    := 0;
      S.Metrics         := Zero_Metrics;
      Reset_Shard_Metrics (ID, Count);
   end Init_Shard;

   procedure Release_Conn_Slot
     (S     : in out Shard_State;
      Conns : in out Conn_Array;
      Idx   : Conn_Index)
   with
     Pre  => Is_Valid_Shard (S) and then Idx <= S.Table.High_Water,
     Post => Is_Valid_Shard (S)
       and then not Conns (Idx).Active
       and then S.Table.Active_Count >=
         (if S.Table.Active_Count'Old > 0 then S.Table.Active_Count'Old - 1 else 0)
   is
   begin
      for K in Stream_Index loop
         pragma Loop_Invariant
           (Is_Valid_Shard (S)
            and then Idx <= S.Table.High_Water
            and then S.Table.Active_Count = S.Table.Active_Count'Loop_Entry);
         declare
            FS  : constant Byte := Conns (Idx).Streams.Streams (K).H3_File_Slot;
            FrS : constant Byte := Conns (Idx).Streams.Streams (K).H3_Frag_Slot;
         begin
            if FS >= 1 and then Natural (FS) <= Max_WWW_Slots then
               S.WWW_Pool (WWW_Slot_Idx (FS)) := Empty_WWW_Entry;
            end if;
            if FrS >= 1 and then Natural (FrS) <= Max_H3_Frag_Slots then
               S.Frag_Pool (H3_Frag_Slot_Idx (FrS)) := Empty_H3_Frag_Entry;
            end if;
         end;
      end loop;
      Release_Slot_For_Conn (S.HS, Idx);
      Release_Slot (S.Table, Conns, S.Buf_Pool, Idx);
   end Release_Conn_Slot;

   function Peer_Hash_Shard
     (P           : Endpoint;
      Num_Workers : Worker_Index) return Worker_Index
   with
     Post => Peer_Hash_Shard'Result <= Num_Workers
   is
      H : U32 := 16#811C_9DC5#;
   begin
      if P.Addr.Family = IPv4 then
         for I in 1 .. 4 loop
            pragma Loop_Invariant (True);
            H := (H xor U32 (P.Addr.V4 (I))) * 16#0100_0193#;
         end loop;
      else
         for I in 1 .. 16 loop
            pragma Loop_Invariant (True);
            H := (H xor U32 (P.Addr.V6 (I))) * 16#0100_0193#;
         end loop;
      end if;
      H := (H xor U32 (P.Port and 16#FF#)) * 16#0100_0193#;
      H := (H xor U32 (P.Port / 256)) * 16#0100_0193#;
      return Worker_Index (1 + Natural (H mod U32 (Num_Workers)));
   end Peer_Hash_Shard;

   procedure Check_Shard_Tag_Packet
     (Wire        : Datagram;
      Num_Workers : Worker_Index;
      Target      : out Worker_Index;
      Has_Tag     : out Boolean)
   is
   begin
      Target  := 1;
      Has_Tag := False;
      if Num_Workers = 1 or else Wire.Length < 10 then
         return;
      end if;

      declare
         First : constant Byte := Wire.Data (1);
      begin
         if (First and 16#80#) = 0 then
            Target  := Worker_Index (1 + (Natural (Wire.Data (2)) mod Num_Workers));
            Has_Tag := True;
            return;
         end if;

         declare
            Ver      : constant U32 :=
              U32 (Wire.Data (2)) * 16#100_0000#
              + U32 (Wire.Data (3)) * 16#1_0000#
              + U32 (Wire.Data (4)) * 16#100#
              + U32 (Wire.Data (5));
            PT_Bits  : constant Byte := (First and 16#30#) / 16;
            DCID_Len : constant Byte := Wire.Data (6);
            Is_HS    : constant Boolean :=
              (if Ver = QUIC_Version_2 then PT_Bits = 3
               elsif Ver = QUIC_Version_1 then PT_Bits = 2
               else False);
            Is_Init  : constant Boolean :=
              (if Ver = QUIC_Version_2 then PT_Bits = 1
               elsif Ver = QUIC_Version_1 then PT_Bits = 0
               else False);
         begin
            if DCID_Len >= 1 and then DCID_Len <= 20 then
               if Is_HS then
                  Target  := Worker_Index (1 + (Natural (Wire.Data (7)) mod Num_Workers));
                  Has_Tag := True;
               elsif Is_Init and then 7 + Natural (DCID_Len) < Wire.Length then
                  declare
                     SCID_Pos : constant Positive := 7 + Natural (DCID_Len);
                     SCID_Len : constant Natural  := Natural (Wire.Data (SCID_Pos));
                  begin
                     if SCID_Len <= 20
                       and then SCID_Pos + SCID_Len < Wire.Length
                       and then Wire.Data (SCID_Pos + 1 + SCID_Len) /= 0
                     then
                        Target  := Worker_Index (1 + (Natural (Wire.Data (7)) mod Num_Workers));
                        Has_Tag := True;
                     end if;
                  end;
               end if;
            end if;
         end;
      end;
   end Check_Shard_Tag_Packet;

   function Route_Packet_Shard
     (From_Peer   : Endpoint;
      Wire        : Datagram;
      Num_Workers : Worker_Index) return Worker_Index
   is
      Tgt     : Worker_Index;
      Has_Tag : Boolean;
   begin
      if Num_Workers = 1 or else Wire.Length < 10 then
         return 1;
      end if;
      Check_Shard_Tag_Packet (Wire, Num_Workers, Tgt, Has_Tag);
      if Has_Tag then
         return Tgt;
      end if;
      --  Untagged Initial / 0-RTT with standard 8..20-byte client DCID: shard by
      --  DCID[0] so many QUIC connections sharing one client IP/port spread cleanly
      --  while Initial retransmissions and coalesced [Initial||0-RTT] stay pinned.
      if (Wire.Data (1) and 16#80#) /= 0 then
         declare
            Ver : constant U32 :=
              U32 (Wire.Data (2)) * 16#100_0000#
              + U32 (Wire.Data (3)) * 16#1_0000#
              + U32 (Wire.Data (4)) * 16#100#
              + U32 (Wire.Data (5));
            PT_Bits  : constant Byte := (Wire.Data (1) and 16#30#) / 16;
            DCID_Len : constant Byte := Wire.Data (6);
            Is_Init_Or_0RTT : constant Boolean :=
              (if Ver = QUIC_Version_1 then PT_Bits = 0 or else PT_Bits = 1
               elsif Ver = QUIC_Version_2 then PT_Bits = 1 or else PT_Bits = 2
               else False);
         begin
            if Is_Init_Or_0RTT and then DCID_Len in 8 .. 20 then
               return Worker_Index (1 + (Natural (Wire.Data (7)) mod Num_Workers));
            end if;
         end;
      end if;
      return Peer_Hash_Shard (From_Peer, Num_Workers);
   end Route_Packet_Shard;

   procedure Flush_TX_Batch
     (TX_Q    : TX_Batch_Array;
      Metrics : in out Server_Metrics;
      Count   : TX_Batch_Count)
   with
     Global => (In_Out => Network),
     Pre    => (for all I in 1 .. Count => TX_Q (I).Pkt.Length > 0)
   is
      St : Status_Code;
   begin
      if Count = 0 then
         return;
      end if;
      if Count = 1 then
         Send_To_ECN (TX_Q (1).Dest, TX_Q (1).Pkt, TX_Q (1).Tx_ECN, St);
      else
         Send_Batch_ECN (TX_Q, Count, St);
      end if;
      if St = Ok then
         Metrics.Packets_Tx := Saturating_Add (Metrics.Packets_Tx, U64 (Count));
      else
         Metrics.Send_Errors := Saturating_Add (Metrics.Send_Errors, 1);
      end if;
   end Flush_TX_Batch;

   procedure Flush_Pending_TX_Q
     (TX_Q       : TX_Batch_Array;
      Pending_TX : in out TX_Batch_Count;
      Metrics    : in out Server_Metrics)
   with
     Global => (In_Out => Network),
     Post   => Pending_TX = 0
   is
   begin
      if Pending_TX > 0
        and then (for all I in 1 .. Pending_TX => TX_Q (I).Pkt.Length > 0)
      then
         Flush_TX_Batch (TX_Q, Metrics, Pending_TX);
      end if;
      Pending_TX := 0;
   end Flush_Pending_TX_Q;

   procedure Enqueue_Unchecked_Packet
     (TX_Q       : in out TX_Batch_Array;
      Pending_TX : in out TX_Batch_Count;
      M          : in out Server_Metrics;
      To         : Endpoint;
      Pkt        : Datagram;
      ECN        : ECN_Codepoint := ECN_Not_ECT)
   with
     Global => (In_Out => Network),
     Pre    => Pkt.Length > 0
   is
   begin
      if Pending_TX = Max_TX_Batch
        or else not (for all I in 1 .. Pending_TX => TX_Q (I).Pkt.Length > 0)
      then
         Flush_Pending_TX_Q (TX_Q, Pending_TX, M);
      end if;
      Pending_TX := Pending_TX + 1;
      TX_Q (Pending_TX).Dest   := To;
      TX_Q (Pending_TX).Pkt    := Pkt;
      TX_Q (Pending_TX).Tx_ECN := ECN;
   end Enqueue_Unchecked_Packet;

   procedure Enqueue_Checked
     (Conn       : in out QUIC_Connection;
      TX_Q       : in out TX_Batch_Array;
      Pending_TX : in out TX_Batch_Count;
      M          : in out Server_Metrics;
      To         : Endpoint;
      Pkt        : Datagram)
   with
     Global => (In_Out => Network),
     Pre    => Pkt.Length > 0,
     Post   => Conn.Active = Conn'Old.Active
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then Conn.State = Conn'Old.State
       and then Conn.HS_Retries = Conn'Old.HS_Retries
       and then (if Sparquic.Stream.Is_Valid_Manager (Conn'Old.Streams)
                 then Sparquic.Stream.Is_Valid_Manager (Conn.Streams))
   is
   begin
      if Can_Send_To_Peer (Conn, To, Pkt.Length) then
         Enqueue_Unchecked_Packet (TX_Q, Pending_TX, M, To, Pkt, Current_Tx_ECN (Conn));
         if To = Conn_Peer (Conn) then
            Conn.Bytes_Sent := Saturating_Add (Conn.Bytes_Sent, U64 (Pkt.Length));
         else
            Conn.Unvalidated_Tx_Bytes :=
              Saturating_Add (Conn.Unvalidated_Tx_Bytes, U64 (Pkt.Length));
         end if;
      end if;
   end Enqueue_Checked;

   procedure Queue_Checked
     (Conn    : in out QUIC_Connection;
      TX_Q    : in out TX_Batch_Array;
      Metrics : in out Server_Metrics;
      To      : Endpoint;
      Pkt     : Datagram;
      Count   : in out TX_Batch_Count)
   with
     Global => (In_Out => Network),
     Pre    => Pkt.Length > 0
       and then (for all I in 1 .. Count => TX_Q (I).Pkt.Length > 0),
     Post   => Conn.Active = Conn'Old.Active
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then Conn.State = Conn'Old.State
       and then Conn.HS_Retries = Conn'Old.HS_Retries
       and then (for all I in 1 .. Count => TX_Q (I).Pkt.Length > 0)
   is
   begin
      if Can_Send_To_Peer (Conn, To, Pkt.Length) then
         if Count = Max_TX_Batch then
            Flush_TX_Batch (TX_Q, Metrics, Count);
            Count := 0;
         end if;
         Count := Count + 1;
         TX_Q (Count).Dest   := To;
         TX_Q (Count).Pkt    := Pkt;
         TX_Q (Count).Tx_ECN := Current_Tx_ECN (Conn);
         if To = Conn_Peer (Conn) then
            Conn.Bytes_Sent := Saturating_Add (Conn.Bytes_Sent, U64 (Pkt.Length));
         else
            Conn.Unvalidated_Tx_Bytes :=
              Saturating_Add (Conn.Unvalidated_Tx_Bytes, U64 (Pkt.Length));
         end if;
      end if;
   end Queue_Checked;

   procedure Coalesce_Or_Enqueue
     (Conn       : in out QUIC_Connection;
      TX_Q       : in out TX_Batch_Array;
      Pending_TX : in out TX_Batch_Count;
      Metrics    : in out Server_Metrics;
      To         : Endpoint;
      Pending    : in out Datagram;
      Next_Pk    : Datagram;
      Limit      : Datagram_Length)
   with
     Global => (In_Out => Network),
     Post   => Conn.Active = Conn'Old.Active
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then Conn.State = Conn'Old.State
       and then Conn.HS_Retries = Conn'Old.HS_Retries
   is
   begin
      if Next_Pk.Length = 0 then
         return;
      end if;
      if Pending.Length = 0 then
         Pending := Next_Pk;
      elsif Pending.Length + Next_Pk.Length <= Limit then
         for I in 1 .. Next_Pk.Length loop
            pragma Loop_Invariant (Pending.Length <= Max_Datagram_Size - Next_Pk.Length);
            Pending.Data (Pending.Length + I) := Next_Pk.Data (I);
         end loop;
         Pending.Length := Pending.Length + Next_Pk.Length;
      else
         Enqueue_Checked (Conn, TX_Q, Pending_TX, Metrics, To, Pending);
         Pending := Next_Pk;
      end if;
   end Coalesce_Or_Enqueue;

   procedure Send_Server_HS_Flight
     (Conn       : in out QUIC_Connection;
      TX_Q       : in out TX_Batch_Array;
      Pending_TX : in out TX_Batch_Count;
      Metrics    : in out Server_Metrics;
      To         : Endpoint;
      Out_Init   : Raw_Datagram;
      Out_HS     : Raw_Datagram;
      Out_HS_2   : Raw_Datagram;
      Out_HS_3   : Raw_Datagram;
      Out_HS_4   : Raw_Datagram;
      Out_Init_2 : Raw_Datagram)
   with
     Global => (In_Out => Network),
     Post   => Conn.Active = Conn'Old.Active
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then Conn.State = Conn'Old.State
       and then Conn.HS_Retries = Conn'Old.HS_Retries
   is
      Coalesced_Pkt : Datagram := Empty_Datagram;
      Limit : constant Datagram_Length := Datagram_Length
        (U64'Min (U64 (Max_Datagram_Size), Conn.Peer_Params.Max_UDP_Payload_Size));
   begin
      Coalesce_Or_Enqueue (Conn, TX_Q, Pending_TX, Metrics, To, Coalesced_Pkt, To_Datagram (Out_Init), Limit);
      Coalesce_Or_Enqueue (Conn, TX_Q, Pending_TX, Metrics, To, Coalesced_Pkt, To_Datagram (Out_Init_2), Limit);
      Coalesce_Or_Enqueue (Conn, TX_Q, Pending_TX, Metrics, To, Coalesced_Pkt, To_Datagram (Out_HS), Limit);
      Coalesce_Or_Enqueue (Conn, TX_Q, Pending_TX, Metrics, To, Coalesced_Pkt, To_Datagram (Out_HS_2), Limit);
      Coalesce_Or_Enqueue (Conn, TX_Q, Pending_TX, Metrics, To, Coalesced_Pkt, To_Datagram (Out_HS_3), Limit);
      Coalesce_Or_Enqueue (Conn, TX_Q, Pending_TX, Metrics, To, Coalesced_Pkt, To_Datagram (Out_HS_4), Limit);
      if Coalesced_Pkt.Length > 0 then
         Enqueue_Checked (Conn, TX_Q, Pending_TX, Metrics, To, Coalesced_Pkt);
      end if;
   end Send_Server_HS_Flight;

   procedure Send_Packet
     (M   : in out Server_Metrics;
      To  : Endpoint;
      Pkt : Datagram;
      ECN : ECN_Codepoint := ECN_Not_ECT)
   with
     Global => (In_Out => Network),
     Pre    => Pkt.Length > 0
   is
      St : Status_Code;
   begin
      Send_To_ECN (To, Pkt, ECN, St);
      if St = Ok then
         M.Packets_Tx := Saturating_Add (M.Packets_Tx, 1);
      else
         M.Send_Errors := Saturating_Add (M.Send_Errors, 1);
      end if;
   end Send_Packet;

   procedure Mark_Dirty
     (S         : in out Shard_State;
      Idx       : Conn_Index;
      Need_Ack  : Boolean;
      Need_MaxD : Boolean)
   with
     Pre  => Is_Valid_Shard (S),
     Post => Is_Valid_Shard (S)
       and then S.Table.High_Water = S.Table.High_Water'Old
       and then S.Dirty_Count <= Max_Connections
   is
   begin
      if Need_Ack then
         S.Dirty_Ack (Idx) := True;
      end if;
      if Need_MaxD then
         S.Dirty_MaxD (Idx) := True;
      end if;
      if not S.Dirty_Mark (Idx) and then S.Dirty_Count < Max_Connections then
         S.Dirty_Mark (Idx) := True;
         S.Dirty_Count      := S.Dirty_Count + 1;
         S.Dirty_List (S.Dirty_Count) := Idx;
      end if;
   end Mark_Dirty;

   procedure Slice_Datagram
     (Src   : Datagram;
      Start : Positive;
      Dst   : out Datagram)
   with
     Pre => Start <= Src.Length + 1
   is
   begin
      Dst := Empty_Datagram;
      if Start > Src.Length then
         return;
      end if;
      Dst.Length := Src.Length - Start + 1;
      for I in 1 .. Dst.Length loop
         pragma Loop_Invariant (Dst.Length = Src.Length - Start + 1);
         Dst.Data (I) := Src.Data (Start + I - 1);
      end loop;
   end Slice_Datagram;

   procedure Peek_Initial_Token
     (Wire   : Datagram;
      LH_Len : Natural;
      Token  : out Initial_Token;
      Ok_Out : out Boolean)
   is
      Pos   : Positive;
      Tok_V : VarInt_Value;
      C     : Natural;
      St    : Status_Code;
      TLen  : Token_Length;
   begin
      Token  := Empty_Token;
      Ok_Out := False;
      if LH_Len >= Wire.Length then
         return;
      end if;
      Pos := 1 + LH_Len;
      Decode (Wire.Data, Pos, Wire.Length, Tok_V, C, St);
      if St /= Ok or else Tok_V > U64 (Max_Token_Length) then
         return;
      end if;
      TLen := Token_Length (Tok_V);
      Pos  := Pos + C;
      if TLen > 0 and then (Pos > Wire.Length or else Wire.Length - Pos + 1 < TLen) then
         return;
      end if;
      Token.Length := TLen;
      for I in 1 .. TLen loop
         pragma Loop_Invariant (Token.Length = TLen);
         Token.Data (I) := Wire.Data (Pos + I - 1);
      end loop;
      Ok_Out := True;
   end Peek_Initial_Token;

   procedure Alloc_WWW_Slot
     (WWW_Pool : in out WWW_Download_Array;
      Slot     : out WWW_Slot_Id)
   with
     Post => Slot <= Max_WWW_Slots
   is
   begin
      Slot := 0;
      for K in WWW_Slot_Idx loop
         pragma Loop_Invariant (Slot = 0);
         if not WWW_Pool (K).Used then
            WWW_Pool (K).Used     := True;
            WWW_Pool (K).Path_Len := 0;
            Slot                  := K;
            return;
         end if;
      end loop;
   end Alloc_WWW_Slot;

   procedure Send_H3_Small_Response
     (Conn         : in out QUIC_Connection;
      Pool         : in out Stream_Buf_Pool;
      M            : in out Server_Metrics;
      Stream_ID    : VarInt_Value;
      HTTP_Status  : U16;
      Content_Type : String;
      Is_Head      : Boolean;
      Body_Bytes   : Byte_Array)
   with
     Pre  => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then (Conn.State = QUIC_Established or else Conn.State = QUIC_Handshake)
       and then Content_Type'Length in 1 .. 64
       and then Body_Bytes'Length <= Stream_Buffer_Size,
     Post => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then Conn.State = Conn'Old.State
       and then Conn.Is_Server = Conn'Old.Is_Server
   is
      Hdr_Frame : Byte_Array (1 .. 196) := [others => 0];
      Hdr_Len   : Natural;
      DHdr      : Byte_Array (1 .. 16);
      DHdr_Len  : Natural;
      St, Q_St  : Status_Code;
   begin
      Build_H3_Headers_Frame
        (HTTP_Status        => HTTP_Status,
         Content_Type       => Content_Type,
         Has_Content_Length => True,
         Body_Len           => U64 (Body_Bytes'Length),
         Buf                => Hdr_Frame (1 .. 180),
         Written            => Hdr_Len,
         Status             => St);
      if St /= Ok or else Hdr_Len = 0 then
         return;
      end if;

      if Is_Head or else Body_Bytes'Length = 0 then
         Queue_App_Stream (Conn, Pool, Stream_ID, Hdr_Frame (1 .. Hdr_Len), True, Q_St);
         if Q_St /= Ok then
            M.Send_Errors := Saturating_Add (M.Send_Errors, 1);
         end if;
         return;
      end if;

      Encode_Data_Frame_Header (U64 (Body_Bytes'Length), DHdr, DHdr_Len, St);
      if St /= Ok or else DHdr_Len = 0 then
         return;
      end if;

      for I in 1 .. DHdr_Len loop
         pragma Loop_Invariant (Hdr_Len <= 180 and then DHdr_Len <= 16);
         Hdr_Frame (Hdr_Len + I) := DHdr (I);
      end loop;
      Queue_App_Stream_Prefixed
        (Conn, Pool, Stream_ID, Hdr_Frame (1 .. Hdr_Len + DHdr_Len), Body_Bytes, True, Q_St);
      if Q_St /= Ok then
         M.Send_Errors := Saturating_Add (M.Send_Errors, 1);
      end if;
   end Send_H3_Small_Response;

   procedure Free_H3_Frag_Slot
     (Frag_Pool : in out H3_Frag_Array;
      Slot      : in out Byte)
   with
     Post => Slot = 0
   is
   begin
      if Slot >= 1 and then Natural (Slot) <= Max_H3_Frag_Slots then
         Frag_Pool (H3_Frag_Slot_Idx (Slot)) := Empty_H3_Frag_Entry;
      end if;
      Slot := 0;
   end Free_H3_Frag_Slot;

   procedure Stash_H3_Frag
     (Frag_Pool : in out H3_Frag_Array;
      Slot      : in out Byte;
      Bytes     : Byte_Array;
      Ok        : out Boolean)
   with
     Pre  => Bytes'First = 1 and then Bytes'Length <= Max_H3_Frag_Bytes,
     Post => (if Ok then
                Slot in 1 .. Max_H3_Frag_Slots
                and then Frag_Pool (H3_Frag_Slot_Idx (Slot)).Len >= Bytes'Length
              else
                Slot = 0)
   is
      pragma Compile_Time_Error
        (Max_H3_Frag_Bytes /= H3_Max_Stream_Accum_Size,
         "Max_H3_Frag_Bytes must match H3_Max_Stream_Accum_Size");
      Idx     : H3_Frag_Slot_Idx;
      Cur_Len : H3_Frag_Length;
   begin
      Ok := False;
      if Slot < 1 or else Natural (Slot) > Max_H3_Frag_Slots then
         Slot := 0;
         for K in H3_Frag_Slot_Idx loop
            pragma Loop_Invariant (Slot = 0);
            if not Frag_Pool (K).Used then
               Frag_Pool (K)      := Empty_H3_Frag_Entry;
               Frag_Pool (K).Used := True;
               Slot               := Byte (K);
               exit;
            end if;
         end loop;
         if Slot = 0 then
            return;
         end if;
      end if;

      Idx     := H3_Frag_Slot_Idx (Slot);
      Cur_Len := Frag_Pool (Idx).Len;
      if Bytes'Length > Max_H3_Frag_Bytes - Cur_Len then
         Free_H3_Frag_Slot (Frag_Pool, Slot);
         return;
      end if;

      for I in 1 .. Bytes'Length loop
         pragma Loop_Invariant (Cur_Len + Bytes'Length <= Max_H3_Frag_Bytes);
         Frag_Pool (Idx).Data (Cur_Len + I) := Bytes (I);
      end loop;
      Frag_Pool (Idx).Len := Cur_Len + Bytes'Length;
      Ok := True;
   end Stash_H3_Frag;

   procedure Consume_H3_Frag
     (Frag_Pool : in out H3_Frag_Array;
      Slot      : in out Byte;
      Consumed  : Natural)
   is
      Idx   : H3_Frag_Slot_Idx;
      Rem_L : Natural;
   begin
      if Slot < 1 or else Natural (Slot) > Max_H3_Frag_Slots then
         Slot := 0;
         return;
      end if;
      Idx := H3_Frag_Slot_Idx (Slot);
      if Consumed >= Frag_Pool (Idx).Len then
         Free_H3_Frag_Slot (Frag_Pool, Slot);
         return;
      end if;
      if Consumed = 0 then
         return;
      end if;
      Rem_L := Frag_Pool (Idx).Len - Consumed;
      for I in 1 .. Rem_L loop
         pragma Loop_Invariant (Consumed + Rem_L <= Max_H3_Frag_Bytes);
         Frag_Pool (Idx).Data (I) := Frag_Pool (Idx).Data (Consumed + I);
      end loop;
      Frag_Pool (Idx).Len := Rem_L;
   end Consume_H3_Frag;

   procedure Dispatch_H3_Event
     (Conn         : in out QUIC_Connection;
      Pool         : in out Stream_Buf_Pool;
      WWW_Pool     : in out WWW_Download_Array;
      WWW_Scratch  : in out WWW_Chunk_Buffer;
      Frag_Pool    : in out H3_Frag_Array;
      Body_Scratch : in out Datagram_Buffer;
      M            : in out Server_Metrics;
      Active_Conns : U64;
      Chunk        : Received_Stream_Chunk;
      H3_Proto_Err : out U64;
      Shard_ID     : Worker_Count_Val := 0;
      Shard_Count  : Worker_Count_Val := 0)
   with
     Global => (In_Out => Network),
     Pre    => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then (Conn.State = QUIC_Established or else Conn.State = QUIC_Handshake),
     Post   => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then Conn.State = Conn'Old.State
       and then Conn.Is_Server = Conn'Old.Is_Server
   is
      H_Found  : Boolean;
      H_St     : H3_Stream_State;
      P_Found  : Boolean;
      Q_St     : Status_Code;
   begin
      H3_Proto_Err := 0;
      Ensure_Valid_Manager (Conn.Streams);
      Get_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_Found, H_St);
      if not H_Found then
         H_St.Mode := 0;
      end if;

      --  1. Client-initiated Unidirectional Stream (Control / QPACK / GREASE: ID mod 4 = 2)
      if (Chunk.Stream_ID mod 4) = 2 then
         if H_St.Mode = 0 and then (Chunk.Stream_Offset = 0 or else H_St.Frag_Slot > 0) then
            if Chunk.Data.Length > 0 or else H_St.Frag_Slot > 0 then
               declare
                  Frag_Ok  : Boolean;
                  Uni_Type : VarInt_Value;
                  Uni_C    : Natural;
                  D_St     : Status_Code;
                  Work_L   : H3_Frag_Length;
                  Head_B   : Byte_Array (1 .. 8) := [others => 0];
                  Head_L   : Natural;
               begin
                  if H_St.Frag_Slot = 0 then
                     Work_L := Chunk.Data.Length;
                     Head_L := Natural'Min (Work_L, 8);
                     for K in 1 .. Head_L loop
                        Head_B (K) := Chunk.Data.Data (K);
                     end loop;
                  else
                     Stash_H3_Frag
                       (Frag_Pool, H_St.Frag_Slot,
                        Chunk.Data.Data (1 .. Chunk.Data.Length), Frag_Ok);
                     if not Frag_Ok then
                        Ensure_Valid_Manager (Conn.Streams);
                        Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                        H3_Proto_Err := H3_Excessive_Load;
                        return;
                     end if;
                     Work_L := Frag_Pool (H3_Frag_Slot_Idx (H_St.Frag_Slot)).Len;
                     Head_L := Natural'Min (Work_L, 8);
                     for K in 1 .. Head_L loop
                        Head_B (K) := Frag_Pool (H3_Frag_Slot_Idx (H_St.Frag_Slot)).Data (K);
                     end loop;
                  end if;

                  Decode (Head_B, 1, Head_L, Uni_Type, Uni_C, D_St);
                  if D_St /= Ok or else Uni_C = 0 then
                     if Work_L >= 8 or else Chunk.Is_Fin then
                        Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
                        Ensure_Valid_Manager (Conn.Streams);
                        Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                        H3_Proto_Err := H3_General_Protocol_Error;
                        return;
                     end if;
                     if H_St.Frag_Slot = 0 and then Work_L > 0 then
                        Stash_H3_Frag
                          (Frag_Pool, H_St.Frag_Slot,
                           Chunk.Data.Data (1 .. Chunk.Data.Length), Frag_Ok);
                        if not Frag_Ok then
                           H3_Proto_Err := H3_Excessive_Load;
                           return;
                        end if;
                     end if;
                     Ensure_Valid_Manager (Conn.Streams);
                     Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                     return;
                  end if;

                  if Uni_Type = H3_Stream_Control then
                     if Conn.Streams.H3_Ctrl_Opened then
                        Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
                        Ensure_Valid_Manager (Conn.Streams);
                        Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                        H3_Proto_Err := H3_Stream_Creation_Error;
                        return;
                     end if;
                     Conn.Streams.H3_Ctrl_Opened := True;
                     H_St.Mode := 4;
                     if H_St.Frag_Slot = 0 then
                        if Uni_C < Chunk.Data.Length then
                           declare
                              Seen_S : Boolean := False;
                              Ctrl_E : H3_Control_Events;
                              Rest_L : constant Positive := Chunk.Data.Length - Uni_C;
                              Rest_B : Byte_Array (1 .. Rest_L);
                              Cons_C : Natural;
                           begin
                              for K in 1 .. Rest_L loop
                                 pragma Loop_Invariant (Uni_C + Rest_L <= Chunk.Data.Length);
                                 Rest_B (K) := Chunk.Data.Data (Uni_C + K);
                              end loop;
                              Process_Control_Stream_Incremental
                                (Rest_B, Seen_S, Ctrl_E, Cons_C);
                              if Ctrl_E.Error_Code /= 0 then
                                 Ensure_Valid_Manager (Conn.Streams);
                                 Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                                 H3_Proto_Err := Ctrl_E.Error_Code;
                                 return;
                              end if;
                              if Seen_S then
                                 H_St.Mode := 5;
                              end if;
                              if Ctrl_E.Has_Prio_Update then
                                 Set_Stream_Priority
                                   (Conn.Streams, Ctrl_E.Prio_Stream_ID,
                                    Stream_Urgency (Ctrl_E.Prio_Value.Urgency),
                                    Ctrl_E.Prio_Value.Incremental, P_Found);
                                 if not P_Found then
                                    H3_Proto_Err := 0;
                                 end if;
                              end if;
                              if Ctrl_E.Got_Goaway then
                                 Conn.Streams.H3_Goaway_Recv := True;
                                 Conn.Streams.H3_Goaway_ID   := Ctrl_E.Goaway_ID;
                              end if;
                              if Cons_C < Rest_L then
                                 declare
                                    Tail_L : constant Positive := Rest_L - Cons_C;
                                    Tail_B : Byte_Array (1 .. Tail_L);
                                 begin
                                    for K in 1 .. Tail_L loop
                                       pragma Loop_Invariant (Cons_C + Tail_L <= Rest_L);
                                       Tail_B (K) := Rest_B (Cons_C + K);
                                    end loop;
                                    Stash_H3_Frag (Frag_Pool, H_St.Frag_Slot, Tail_B, Frag_Ok);
                                    if not Frag_Ok then
                                       H3_Proto_Err := H3_Excessive_Load;
                                       return;
                                    end if;
                                 end;
                              end if;
                           end;
                        end if;
                     else
                        Consume_H3_Frag (Frag_Pool, H_St.Frag_Slot, Uni_C);
                        if H_St.Frag_Slot in 1 .. Byte (Max_H3_Frag_Slots) then
                           declare
                              F_Idx  : constant H3_Frag_Slot_Idx :=
                                H3_Frag_Slot_Idx (H_St.Frag_Slot);
                              F_Len  : constant H3_Frag_Length := Frag_Pool (F_Idx).Len;
                              Seen_S : Boolean := False;
                              Ctrl_E : H3_Control_Events;
                              Cons_C : Natural;
                           begin
                              Process_Control_Stream_Incremental
                                (Frag_Pool (F_Idx).Data (1 .. F_Len), Seen_S, Ctrl_E, Cons_C);
                              if Ctrl_E.Error_Code /= 0 then
                                 Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
                                 Ensure_Valid_Manager (Conn.Streams);
                                 Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                                 H3_Proto_Err := Ctrl_E.Error_Code;
                                 return;
                              end if;
                              if Seen_S then
                                 H_St.Mode := 5;
                              end if;
                              if Ctrl_E.Has_Prio_Update then
                                 Set_Stream_Priority
                                   (Conn.Streams, Ctrl_E.Prio_Stream_ID,
                                    Stream_Urgency (Ctrl_E.Prio_Value.Urgency),
                                    Ctrl_E.Prio_Value.Incremental, P_Found);
                                 if not P_Found then
                                    H3_Proto_Err := 0;
                                 end if;
                              end if;
                              if Ctrl_E.Got_Goaway then
                                 Conn.Streams.H3_Goaway_Recv := True;
                                 Conn.Streams.H3_Goaway_ID   := Ctrl_E.Goaway_ID;
                              end if;
                              Consume_H3_Frag (Frag_Pool, H_St.Frag_Slot, Cons_C);
                           end;
                        end if;
                     end if;
                  elsif Uni_Type = H3_Stream_Push then
                     Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
                     Ensure_Valid_Manager (Conn.Streams);
                     Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                     H3_Proto_Err := H3_Stream_Creation_Error;
                     return;
                  elsif Uni_Type = H3_Stream_QPACK_Enc or else Uni_Type = H3_Stream_QPACK_Dec then
                     Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
                     H_St.Mode := 7;
                  else
                     Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
                     H_St.Mode := 6;
                  end if;
               end;
            end if;
         elsif (H_St.Mode = 4 or else H_St.Mode = 5) and then Chunk.Data.Length > 0 then
            declare
               Seen_S  : Boolean := (H_St.Mode = 5);
               Ctrl_E  : H3_Control_Events;
               Cons_C  : Natural;
               Frag_Ok : Boolean;
            begin
               if H_St.Frag_Slot > 0 then
                  Stash_H3_Frag
                    (Frag_Pool, H_St.Frag_Slot,
                     Chunk.Data.Data (1 .. Chunk.Data.Length), Frag_Ok);
                  if not Frag_Ok then
                     Ensure_Valid_Manager (Conn.Streams);
                     Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                     H3_Proto_Err := H3_Excessive_Load;
                     return;
                  end if;
                  declare
                     F_Idx : constant H3_Frag_Slot_Idx := H3_Frag_Slot_Idx (H_St.Frag_Slot);
                     F_Len : constant H3_Frag_Length   := Frag_Pool (F_Idx).Len;
                  begin
                     Process_Control_Stream_Incremental
                       (Frag_Pool (F_Idx).Data (1 .. F_Len), Seen_S, Ctrl_E, Cons_C);
                  end;
                  Consume_H3_Frag (Frag_Pool, H_St.Frag_Slot, Cons_C);
               else
                  Process_Control_Stream_Incremental
                    (Chunk.Data.Data (1 .. Chunk.Data.Length), Seen_S, Ctrl_E, Cons_C);
                  if Ctrl_E.Error_Code = 0 and then Cons_C < Chunk.Data.Length then
                     declare
                        Tail_L : constant Positive := Chunk.Data.Length - Cons_C;
                        Tail_B : Byte_Array (1 .. Tail_L);
                     begin
                        for K in 1 .. Tail_L loop
                           pragma Loop_Invariant (Cons_C + Tail_L <= Chunk.Data.Length);
                           Tail_B (K) := Chunk.Data.Data (Cons_C + K);
                        end loop;
                        Stash_H3_Frag (Frag_Pool, H_St.Frag_Slot, Tail_B, Frag_Ok);
                        if not Frag_Ok then
                           H3_Proto_Err := H3_Excessive_Load;
                           return;
                        end if;
                     end;
                  end if;
               end if;

               if Ctrl_E.Error_Code /= 0 then
                  Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
                  Ensure_Valid_Manager (Conn.Streams);
                  Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                  H3_Proto_Err := Ctrl_E.Error_Code;
                  return;
               end if;
               if Seen_S then
                  H_St.Mode := 5;
               end if;
               if Ctrl_E.Has_Prio_Update then
                  Set_Stream_Priority
                    (Conn.Streams, Ctrl_E.Prio_Stream_ID,
                     Stream_Urgency (Ctrl_E.Prio_Value.Urgency),
                     Ctrl_E.Prio_Value.Incremental, P_Found);
                  if not P_Found then
                     H3_Proto_Err := 0;
                  end if;
               end if;
               if Ctrl_E.Got_Goaway then
                  Conn.Streams.H3_Goaway_Recv := True;
                  Conn.Streams.H3_Goaway_ID   := Ctrl_E.Goaway_ID;
               end if;
            end;
         end if;

         if Chunk.Is_Fin and then (H_St.Mode = 4 or else H_St.Mode = 5 or else H_St.Mode = 7) then
            Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
            Ensure_Valid_Manager (Conn.Streams);
            Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
            H3_Proto_Err := H3_Closed_Critical_Stream;
            return;
         end if;
         Ensure_Valid_Manager (Conn.Streams);
         Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
         return;
      end if;

      --  2. Client-initiated Bidirectional Request Stream (ID mod 4 = 0)
      if (Chunk.Stream_ID mod 4) /= 0 or else H_St.Responded or else H_St.Mode >= 2 then
         return;
      end if;

      --  2A. Continuation chunk of a multi-packet / multi-MB streaming POST/PUT upload
      if H_St.Mode = 1 then
         declare
            Has_CL     : constant Boolean := (H_St.File_Slot and 1) /= 0;
            Saw_Tr     : Boolean          := (H_St.File_Slot and 2) /= 0;
            Decl_Add   : U64;
            Body_Slice : Datagram_Buffer;
            Slice_Len  : Natural;
            Cons_B     : Natural;
            Body_Err   : U64;
            DHdr       : Byte_Array (1 .. 16);
            DHdr_Len   : Natural;
            St         : Status_Code;
            Frag_Ok    : Boolean;
            Empty_B    : constant Byte_Array (1 .. 0) := [others => 0];
         begin
            if Chunk.Data.Length > 0 then
               if H_St.Frag_Slot > 0 then
                  Stash_H3_Frag
                    (Frag_Pool, H_St.Frag_Slot,
                     Chunk.Data.Data (1 .. Chunk.Data.Length), Frag_Ok);
                  if not Frag_Ok then
                     Ensure_Valid_Manager (Conn.Streams);
                     Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                     H3_Proto_Err := H3_Excessive_Load;
                     return;
                  end if;
                  declare
                     F_Idx : constant H3_Frag_Slot_Idx := H3_Frag_Slot_Idx (H_St.Frag_Slot);
                     F_Len : constant H3_Frag_Length   := Frag_Pool (F_Idx).Len;
                  begin
                     Parse_H3_Body_Chunk_Incremental
                       (Frag_Pool (F_Idx).Data (1 .. F_Len),
                        H_St.Rem_Data, Body_Slice, Slice_Len, Cons_B, Body_Err,
                        Saw_Tr, Decl_Add);
                  end;
                  Consume_H3_Frag (Frag_Pool, H_St.Frag_Slot, Cons_B);
               else
                  Parse_H3_Body_Chunk_Incremental
                    (Chunk.Data.Data (1 .. Chunk.Data.Length),
                     H_St.Rem_Data, Body_Slice, Slice_Len, Cons_B, Body_Err,
                     Saw_Tr, Decl_Add);
                  if Body_Err = 0 and then Cons_B < Chunk.Data.Length then
                     declare
                        Tail_L : constant Positive := Chunk.Data.Length - Cons_B;
                        Tail_B : Byte_Array (1 .. Tail_L);
                     begin
                        for K in 1 .. Tail_L loop
                           pragma Loop_Invariant (Cons_B + Tail_L <= Chunk.Data.Length);
                           Tail_B (K) := Chunk.Data.Data (Cons_B + K);
                        end loop;
                        Stash_H3_Frag (Frag_Pool, H_St.Frag_Slot, Tail_B, Frag_Ok);
                        if not Frag_Ok then
                           H3_Proto_Err := H3_Excessive_Load;
                           return;
                        end if;
                     end;
                  end if;
               end if;

               H_St.File_Slot :=
                 (if Has_CL then 1 else 0) + (if Saw_Tr then 2 else 0);
               if Body_Err = 0 then
                  if Decl_Add > Max_VarInt - H_St.Static_Off then
                     Body_Err := H3_Message_Error;
                  else
                     H_St.Static_Off := H_St.Static_Off + Decl_Add;
                     if Has_CL and then H_St.Static_Off > H_St.Static_Size then
                        Body_Err := H3_Message_Error;
                     end if;
                  end if;
               end if;

               if Body_Err /= 0 then
                  Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
                  Ensure_Valid_Manager (Conn.Streams);
                  Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                  H3_Proto_Err := Body_Err;
                  return;
               end if;
               if Chunk.Is_Fin and then (H_St.Frag_Slot > 0 or else H_St.Rem_Data > 0) then
                  Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
                  Ensure_Valid_Manager (Conn.Streams);
                  Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                  H3_Proto_Err := H3_Frame_Error;
                  return;
               end if;
               if Chunk.Is_Fin and then Has_CL and then H_St.Static_Off /= H_St.Static_Size then
                  Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
                  Ensure_Valid_Manager (Conn.Streams);
                  Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                  H3_Proto_Err := H3_Message_Error;
                  return;
               end if;
               if Slice_Len > 0 then
                  Encode_Data_Frame_Header (U64 (Slice_Len), DHdr, DHdr_Len, St);
                  if St = Ok and then DHdr_Len > 0 then
                     Queue_App_Stream_Prefixed
                       (Conn, Pool, Chunk.Stream_ID,
                        DHdr (1 .. DHdr_Len),
                        Body_Slice (1 .. Slice_Len),
                        Chunk.Is_Fin, Q_St);
                     if Q_St /= Ok then
                        M.Send_Errors := Saturating_Add (M.Send_Errors, 1);
                     end if;
                  end if;
               elsif Chunk.Is_Fin then
                  Queue_App_Stream (Conn, Pool, Chunk.Stream_ID, Empty_B, True, Q_St);
                  if Q_St /= Ok then
                     M.Send_Errors := Saturating_Add (M.Send_Errors, 1);
                  end if;
               end if;
            elsif Chunk.Is_Fin then
               if H_St.Frag_Slot > 0 or else H_St.Rem_Data > 0 then
                  Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
                  Ensure_Valid_Manager (Conn.Streams);
                  Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                  H3_Proto_Err := H3_Frame_Error;
                  return;
               end if;
               if Has_CL and then H_St.Static_Off /= H_St.Static_Size then
                  Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
                  Ensure_Valid_Manager (Conn.Streams);
                  Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                  H3_Proto_Err := H3_Message_Error;
                  return;
               end if;
               Queue_App_Stream (Conn, Pool, Chunk.Stream_ID, Empty_B, True, Q_St);
               if Q_St /= Ok then
                  M.Send_Errors := Saturating_Add (M.Send_Errors, 1);
               end if;
            end if;

            if Chunk.Is_Fin then
               H_St.Mode      := 3;
               H_St.Responded := True;
            end if;
            Ensure_Valid_Manager (Conn.Streams);
            Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
         end;
         return;
      end if;

      --  2B. Request start (accumulates fragmented HEADERS & small bodies across splits)
      if H_St.Frag_Slot = 0 and then Chunk.Stream_Offset /= 0 then
         return;
      end if;

      declare
         Req          : H3_Fast_Request_Info;
         Total_In_Len : Natural;
         Frag_Ok      : Boolean;
         Health_B     : constant Byte_Array (1 .. 39) :=
           [Character'Pos ('{'), Character'Pos ('"'), Character'Pos ('s'), Character'Pos ('t'),
            Character'Pos ('a'), Character'Pos ('t'), Character'Pos ('u'), Character'Pos ('s'),
            Character'Pos ('"'), Character'Pos (':'), Character'Pos ('"'), Character'Pos ('o'),
            Character'Pos ('k'), Character'Pos ('"'), Character'Pos (','), Character'Pos ('"'),
            Character'Pos ('e'), Character'Pos ('n'), Character'Pos ('g'), Character'Pos ('i'),
            Character'Pos ('n'), Character'Pos ('e'), Character'Pos ('"'), Character'Pos (':'),
            Character'Pos ('"'), Character'Pos ('s'), Character'Pos ('p'), Character'Pos ('a'),
            Character'Pos ('r'), Character'Pos ('k'), Character'Pos ('-'), Character'Pos ('q'),
            Character'Pos ('u'), Character'Pos ('i'), Character'Pos ('c'), Character'Pos ('-'),
            Character'Pos ('h'), Character'Pos ('3'), Character'Pos ('"')];
         Health_Json  : Byte_Array (1 .. 40) := [others => 0];
      begin
         if H_St.Frag_Slot = 0 then
            Total_In_Len := Chunk.Data.Length;
            Inspect_H3_Request_Fast
              (Chunk.Data.Data (1 .. Chunk.Data.Length), Req, Body_Scratch);
            if Req.Proto_Error /= 0 then
               H3_Proto_Err := Req.Proto_Error;
               return;
            end if;
            if not Req.Valid then
               if Chunk.Is_Fin then
                  H3_Proto_Err := H3_Frame_Error;
                  return;
               end if;
               if Chunk.Data.Length > 0 then
                  Stash_H3_Frag
                    (Frag_Pool, H_St.Frag_Slot,
                     Chunk.Data.Data (1 .. Chunk.Data.Length),
                     Frag_Ok);
                  if not Frag_Ok then
                     H3_Proto_Err := H3_Excessive_Load;
                     return;
                  end if;
                  Ensure_Valid_Manager (Conn.Streams);
                  Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
               end if;
               return;
            end if;

            if not Chunk.Is_Fin
              and then not Req.Header_Too_Large
              and then not Req.URI_Too_Long
              and then not Req.Bad_Headers
              and then Total_In_Len <= Max_H3_Frag_Bytes - Max_Datagram_Size
              and then Req.Init_Body_Len <= 1100
              and then Req.Rem_Data_Bytes <= 1100
            then
               if Chunk.Data.Length > 0 then
                  Stash_H3_Frag
                    (Frag_Pool, H_St.Frag_Slot,
                     Chunk.Data.Data (1 .. Chunk.Data.Length),
                     Frag_Ok);
                  if not Frag_Ok then
                     H3_Proto_Err := H3_Excessive_Load;
                     return;
                  end if;
                  Ensure_Valid_Manager (Conn.Streams);
                  Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
               end if;
               return;
            end if;
         else
            if Chunk.Data.Length > 0 then
               Stash_H3_Frag
                 (Frag_Pool, H_St.Frag_Slot,
                  Chunk.Data.Data (1 .. Chunk.Data.Length), Frag_Ok);
               if not Frag_Ok then
                  Ensure_Valid_Manager (Conn.Streams);
                  Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                  H3_Proto_Err := H3_Excessive_Load;
                  return;
               end if;
            elsif Natural (H_St.Frag_Slot) > Max_H3_Frag_Slots then
               H_St.Frag_Slot := 0;
               Ensure_Valid_Manager (Conn.Streams);
               Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
               return;
            end if;

            declare
               F_Idx : constant H3_Frag_Slot_Idx := H3_Frag_Slot_Idx (H_St.Frag_Slot);
               F_Len : constant H3_Frag_Length   := Frag_Pool (F_Idx).Len;
            begin
               Total_In_Len := F_Len;
               Inspect_H3_Request_Fast
                 (Frag_Pool (F_Idx).Data (1 .. F_Len), Req, Body_Scratch);
            end;
            if Req.Proto_Error /= 0 then
               Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
               Ensure_Valid_Manager (Conn.Streams);
               Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
               H3_Proto_Err := Req.Proto_Error;
               return;
            end if;
            if not Req.Valid then
               if Chunk.Is_Fin then
                  Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
                  Ensure_Valid_Manager (Conn.Streams);
                  Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                  H3_Proto_Err := H3_Frame_Error;
                  return;
               end if;
               Ensure_Valid_Manager (Conn.Streams);
               Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
               return;
            end if;

            if not Chunk.Is_Fin
              and then not Req.Header_Too_Large
              and then not Req.URI_Too_Long
              and then not Req.Bad_Headers
              and then Total_In_Len <= Max_H3_Frag_Bytes - Max_Datagram_Size
              and then Req.Init_Body_Len <= 1100
              and then Req.Rem_Data_Bytes <= 1100
            then
               Ensure_Valid_Manager (Conn.Streams);
               Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
               return;
            end if;

            if Chunk.Is_Fin or else Req.Header_Too_Large or else Req.URI_Too_Long
              or else Req.Bad_Headers
            then
               Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
            else
               Consume_H3_Frag (Frag_Pool, H_St.Frag_Slot, Req.Consumed_Bytes);
            end if;
         end if;

         if Req.Header_Too_Large then
            declare
               Too_Large_Msg : constant Byte_Array (1 .. 35) :=
                 [Character'Pos ('4'), Character'Pos ('3'), Character'Pos ('1'),
                  Character'Pos (' '), Character'Pos ('R'), Character'Pos ('e'),
                  Character'Pos ('q'), Character'Pos ('u'), Character'Pos ('e'),
                  Character'Pos ('s'), Character'Pos ('t'), Character'Pos (' '),
                  Character'Pos ('H'), Character'Pos ('e'), Character'Pos ('a'),
                  Character'Pos ('d'), Character'Pos ('e'), Character'Pos ('r'),
                  Character'Pos (' '), Character'Pos ('F'), Character'Pos ('i'),
                  Character'Pos ('e'), Character'Pos ('l'), Character'Pos ('d'),
                  Character'Pos ('s'), Character'Pos (' '), Character'Pos ('T'),
                  Character'Pos ('o'), Character'Pos ('o'), Character'Pos (' '),
                  Character'Pos ('L'), Character'Pos ('a'), Character'Pos ('r'),
                  Character'Pos ('g'), Character'Pos ('e')];
            begin
               Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
               Send_H3_Small_Response
                 (Conn, Pool, M, Chunk.Stream_ID, 431,
                  "text/plain;charset=utf-8", Req.Is_Head, Too_Large_Msg);
               H_St.Responded := True;
               H_St.Mode      := 3;
               Ensure_Valid_Manager (Conn.Streams);
               Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
               return;
            end;
         end if;

         --  RFC 9110 §15.5.15: well-formed request-target longer than Max_H3_Path_Len.
         --  Rejected explicitly; the path is never shortened before routing.
         if Req.URI_Too_Long then
            declare
               URI_Msg : constant Byte_Array (1 .. 17) :=
                 [Character'Pos ('4'), Character'Pos ('1'), Character'Pos ('4'),
                  Character'Pos (' '), Character'Pos ('U'), Character'Pos ('R'),
                  Character'Pos ('I'), Character'Pos (' '), Character'Pos ('T'),
                  Character'Pos ('o'), Character'Pos ('o'), Character'Pos (' '),
                  Character'Pos ('L'), Character'Pos ('o'), Character'Pos ('n'),
                  Character'Pos ('g'), 10];
            begin
               Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
               Send_H3_Small_Response
                 (Conn, Pool, M, Chunk.Stream_ID, 414,
                  "text/plain;charset=utf-8", Req.Is_Head, URI_Msg);
               H_St.Responded := True;
               H_St.Mode      := 3;
               Ensure_Valid_Manager (Conn.Streams);
               Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
               return;
            end;
         end if;

         if Chunk.Is_Fin then
            if Req.Rem_Data_Bytes > 0 or else Req.Consumed_Bytes < Total_In_Len then
               H3_Proto_Err := H3_Frame_Error;
               return;
            end if;
            if Req.Has_Content_Length
              and then Req.Total_Data_Bytes /= Req.Content_Length
            then
               H3_Proto_Err := H3_Message_Error;
               return;
            end if;
         elsif H_St.Frag_Slot = 0 and then Req.Consumed_Bytes < Chunk.Data.Length then
            declare
               Tail_L : constant Positive := Chunk.Data.Length - Req.Consumed_Bytes;
               Tail_B : Byte_Array (1 .. Tail_L);
            begin
               for K in 1 .. Tail_L loop
                  pragma Loop_Invariant
                    (Req.Consumed_Bytes + Tail_L <= Chunk.Data.Length);
                  Tail_B (K) := Chunk.Data.Data (Req.Consumed_Bytes + K);
               end loop;
               Stash_H3_Frag (Frag_Pool, H_St.Frag_Slot, Tail_B, Frag_Ok);
               if not Frag_Ok then
                  H3_Proto_Err := H3_Excessive_Load;
                  return;
               end if;
            end;
         end if;

         Ensure_Valid_Manager (Conn.Streams);
         Set_Stream_Priority
           (Conn.Streams, Chunk.Stream_ID,
            Stream_Urgency (Req.Prio.Urgency), Req.Prio.Incremental, P_Found);
         if not P_Found then
            H3_Proto_Err := 0;
         end if;

         if Req.Bad_Headers then
            declare
               Empty_B : constant Byte_Array (1 .. 0) := [others => 0];
            begin
               Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
               Send_H3_Small_Response
                 (Conn, Pool, M, Chunk.Stream_ID, 400, "text/plain;charset=utf-8", True, Empty_B);
               H_St.Responded := True;
               H_St.Mode      := 3;
               Ensure_Valid_Manager (Conn.Streams);
               Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
               return;
            end;
         end if;

         --  Built-in Route 1: GET/HEAD /healthz
         if Req.Path_Len = 8
           and then Req.Path (1) = Character'Pos ('/')
           and then Req.Path (2) = Character'Pos ('h')
           and then Req.Path (3) = Character'Pos ('e')
           and then Req.Path (4) = Character'Pos ('a')
           and then Req.Path (5) = Character'Pos ('l')
           and then Req.Path (6) = Character'Pos ('t')
           and then Req.Path (7) = Character'Pos ('h')
           and then Req.Path (8) = Character'Pos ('z')
         then
            Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
            for K in 1 .. 39 loop
               Health_Json (K) := Health_B (K);
            end loop;
            Health_Json (40) := Character'Pos ('}');
            Send_H3_Small_Response
              (Conn, Pool, M, Chunk.Stream_ID, 200, "application/json", Req.Is_Head, Health_Json);
            H_St.Responded := True;
            H_St.Mode      := 3;
            Ensure_Valid_Manager (Conn.Streams);
            Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
            return;
         end if;

         --  Built-in Route 2: GET/HEAD /metrics (server-wide Prometheus exposition)
         if Req.Path_Len = 8
           and then Req.Path (1) = Character'Pos ('/')
           and then Req.Path (2) = Character'Pos ('m')
           and then Req.Path (3) = Character'Pos ('e')
           and then Req.Path (4) = Character'Pos ('t')
           and then Req.Path (5) = Character'Pos ('r')
           and then Req.Path (6) = Character'Pos ('i')
           and then Req.Path (7) = Character'Pos ('c')
           and then Req.Path (8) = Character'Pos ('s')
         then
            declare
               Prom_Buf : Byte_Array (1 .. 1200);
               Prom_Len : Natural;
               Tot_Rx   : U64 := M.Packets_Rx;
               Tot_Tx   : U64 := M.Packets_Tx;
               Tot_HS   : U64 := M.Handshakes_Ok;
               Tot_Act  : U64 := Active_Conns;
               Tot_Ret  : U64 := M.Retries_Sent;
               Tot_VN   : U64 := M.Version_Negs;
               Tot_Rst  : U64 := M.Stateless_Resets;
               Tot_Rep  : U64 := M.Replay_Drops;
               Tot_KU   : U64 := M.Key_Updates;
               Tot_PTO  : U64 := M.PTO_Retransmits;
               Tot_Err  : U64 := M.Send_Errors;
            begin
               if Shard_ID in 1 .. Max_Workers
                 and then Shard_Count in 1 .. Max_Workers
               then
                  Publish_Shard_Metrics
                    (Shard_ID         => Shard_ID,
                     Packets_Rx       => M.Packets_Rx,
                     Packets_Tx       => M.Packets_Tx,
                     Handshakes_Ok    => M.Handshakes_Ok,
                     Active_Conns     => Active_Conns,
                     Retries_Sent     => M.Retries_Sent,
                     Version_Negs     => M.Version_Negs,
                     Stateless_Resets => M.Stateless_Resets,
                     Replay_Drops     => M.Replay_Drops,
                     Key_Updates      => M.Key_Updates,
                     PTO_Retransmits  => M.PTO_Retransmits,
                     Send_Errors      => M.Send_Errors);
                  Get_Global_Metrics_Totals
                    (Shard_Count      => Shard_Count,
                     Packets_Rx       => Tot_Rx,
                     Packets_Tx       => Tot_Tx,
                     Handshakes_Ok    => Tot_HS,
                     Active_Conns     => Tot_Act,
                     Retries_Sent     => Tot_Ret,
                     Version_Negs     => Tot_VN,
                     Stateless_Resets => Tot_Rst,
                     Replay_Drops     => Tot_Rep,
                     Key_Updates      => Tot_KU,
                     PTO_Retransmits  => Tot_PTO,
                     Send_Errors      => Tot_Err);
               end if;
               Format_Prometheus_Metrics
                 (Packets_Rx       => Tot_Rx,
                  Packets_Tx       => Tot_Tx,
                  Handshakes_Ok    => Tot_HS,
                  Active_Conns     => Tot_Act,
                  Retries_Sent     => Tot_Ret,
                  Version_Negs     => Tot_VN,
                  Stateless_Resets => Tot_Rst,
                  Replay_Drops     => Tot_Rep,
                  Key_Updates      => Tot_KU,
                  PTO_Retransmits  => Tot_PTO,
                  Send_Errors      => Tot_Err,
                  Out_Buf          => Prom_Buf,
                  Out_Len          => Prom_Len);
               Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
               Send_H3_Small_Response
                 (Conn, Pool, M, Chunk.Stream_ID, 200,
                  "text/plain; version=0.0.4; charset=utf-8",
                  Req.Is_Head, Prom_Buf (1 .. Prom_Len));
               H_St.Responded := True;
               H_St.Mode      := 3;
               Ensure_Valid_Manager (Conn.Streams);
               Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
               return;
            end;
         end if;

         --  Built-in Route 3: Safe Static File Serving when "--www <dir>" is enabled
         if CLI_Has_WWW and then not Req.Is_Post_Put then
            declare
               Clean_P    : Byte_Array (1 .. 128);
               Clean_Len  : Natural;
               Safe_OK    : Boolean;
               Bytes_Got  : Natural;
               Total_Sz   : U64;
               File_Found : Boolean;
               Forbid_Msg : constant Byte_Array (1 .. 14) :=
                 [Character'Pos ('4'), Character'Pos ('0'), Character'Pos ('3'),
                  Character'Pos (' '), Character'Pos ('F'), Character'Pos ('o'),
                  Character'Pos ('r'), Character'Pos ('b'), Character'Pos ('i'),
                  Character'Pos ('d'), Character'Pos ('d'), Character'Pos ('e'),
                  Character'Pos ('n'), 10];
               NotFnd_Msg : constant Byte_Array (1 .. 14) :=
                 [Character'Pos ('4'), Character'Pos ('0'), Character'Pos ('4'),
                  Character'Pos (' '), Character'Pos ('N'), Character'Pos ('o'),
                  Character'Pos ('t'), Character'Pos (' '), Character'Pos ('F'),
                  Character'Pos ('o'), Character'Pos ('u'), Character'Pos ('n'),
                  Character'Pos ('d'), 10];
            begin
               Free_H3_Frag_Slot (Frag_Pool, H_St.Frag_Slot);
               Sanitize_Static_Path (Req.Path, Req.Path_Len, Clean_P, Clean_Len, Safe_OK);
               if not Safe_OK then
                  Send_H3_Small_Response
                    (Conn, Pool, M, Chunk.Stream_ID, 403,
                     "text/plain;charset=utf-8", Req.Is_Head, Forbid_Msg);
                  H_St.Responded := True;
                  H_St.Mode      := 3;
                  Ensure_Valid_Manager (Conn.Streams);
                  Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                  return;
               end if;

               Read_WWW_File_Chunk
                 (Clean_P, Clean_Len, 0, WWW_Scratch, Bytes_Got, Total_Sz, File_Found);
               if not File_Found then
                  Send_H3_Small_Response
                    (Conn, Pool, M, Chunk.Stream_ID, 404,
                     "text/plain;charset=utf-8", Req.Is_Head, NotFnd_Msg);
                  H_St.Responded := True;
                  H_St.Mode      := 3;
                  Ensure_Valid_Manager (Conn.Streams);
                  Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                  return;
               end if;

               declare
                  Hdr_Frame : Byte_Array (1 .. 196) := [others => 0];
                  Hdr_Len   : Natural;
                  DHdr      : Byte_Array (1 .. 16);
                  DHdr_Len  : Natural;
                  St        : Status_Code;
                  Done_Now  : constant Boolean :=
                    (Req.Is_Head or else Total_Sz = 0 or else U64 (Bytes_Got) >= Total_Sz);
               begin
                  Build_H3_Headers_Frame
                    (HTTP_Status        => 200,
                     Content_Type       => Detect_MIME_Type (Clean_P, Clean_Len),
                     Has_Content_Length => True,
                     Body_Len           => Total_Sz,
                     Buf                => Hdr_Frame (1 .. 180),
                     Written            => Hdr_Len,
                     Status             => St);
                  if St = Ok and then Hdr_Len > 0 then
                     if Req.Is_Head or else Total_Sz = 0 then
                        Queue_App_Stream
                          (Conn, Pool, Chunk.Stream_ID, Hdr_Frame (1 .. Hdr_Len), True, Q_St);
                        if Q_St /= Ok then
                           M.Send_Errors := Saturating_Add (M.Send_Errors, 1);
                        end if;
                     else
                        Encode_Data_Frame_Header (Total_Sz, DHdr, DHdr_Len, St);
                        if St = Ok and then DHdr_Len > 0 then
                           for I in 1 .. DHdr_Len loop
                              pragma Loop_Invariant (Hdr_Len <= 180 and then DHdr_Len <= 16);
                              Hdr_Frame (Hdr_Len + I) := DHdr (I);
                           end loop;
                           Queue_App_Stream_Prefixed
                             (Conn, Pool, Chunk.Stream_ID,
                              Hdr_Frame (1 .. Hdr_Len + DHdr_Len),
                              WWW_Scratch (1 .. Bytes_Got),
                              Done_Now, Q_St);
                           if Q_St /= Ok then
                              M.Send_Errors := Saturating_Add (M.Send_Errors, 1);
                           end if;
                        end if;
                     end if;
                  end if;

                  if not Done_Now then
                     declare
                        W_Slot : WWW_Slot_Id;
                     begin
                        Alloc_WWW_Slot (WWW_Pool, W_Slot);
                        if W_Slot > 0 then
                           WWW_Pool (W_Slot).Rel_Path := Clean_P;
                           WWW_Pool (W_Slot).Path_Len := Clean_Len;
                           H_St.Mode        := 2;
                           H_St.File_Slot   := Byte (W_Slot);
                           H_St.Static_Off  := U64 (Bytes_Got);
                           H_St.Static_Size := Total_Sz;
                           H_St.Responded   := False;
                        else
                           H_St.Mode      := 3;
                           H_St.Responded := True;
                        end if;
                     end;
                  else
                     H_St.Mode      := 3;
                     H_St.Responded := True;
                  end if;
                  Ensure_Valid_Manager (Conn.Streams);
                  Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
                  return;
               end;
            end;
         end if;

         --  Built-in Route 4: Streaming HTTP/3 Echo (single-chunk, GET/HEAD, OR multi-MB POST/PUT)
         if Chunk.Is_Fin then
            if Req.Init_Body_Len > 0 or else Req.Is_Post_Put then
               Send_H3_Small_Response
                 (Conn, Pool, M, Chunk.Stream_ID, 200,
                  "text/plain;charset=utf-8",
                  Req.Is_Head, Body_Scratch (1 .. Req.Init_Body_Len));
            else
               declare
                  Echo_B : Byte_Array (1 .. 6 + Max_H3_Path_Len) := [others => 0];
                  Echo_L : constant Natural := 6 + Req.Path_Len;
               begin
                  Echo_B (1) := Character'Pos ('E');
                  Echo_B (2) := Character'Pos ('C');
                  Echo_B (3) := Character'Pos ('H');
                  Echo_B (4) := Character'Pos ('O');
                  Echo_B (5) := Character'Pos (':');
                  Echo_B (6) := Character'Pos (' ');
                  for K in 1 .. Req.Path_Len loop
                     pragma Loop_Invariant (Req.Path_Len <= Max_H3_Path_Len);
                     Echo_B (6 + K) := Req.Path (K);
                  end loop;
                  Send_H3_Small_Response
                    (Conn, Pool, M, Chunk.Stream_ID, 200,
                     "text/plain;charset=utf-8",
                     Req.Is_Head, Echo_B (1 .. Echo_L));
               end;
            end if;
            H_St.Responded := True;
            H_St.Mode      := 3;
         else
            --  Multi-chunk streaming upload: emit HEADERS(:status 200) + first DATA slice
            declare
               Hdr_Frame : Byte_Array (1 .. 180);
               Hdr_Len   : Natural;
               DHdr      : Byte_Array (1 .. 16);
               DHdr_Len  : Natural;
               St        : Status_Code;
            begin
               Build_H3_Headers_Frame
                 (HTTP_Status        => 200,
                  Content_Type       => "text/plain;charset=utf-8",
                  Has_Content_Length => False,
                  Body_Len           => 0,
                  Buf                => Hdr_Frame,
                  Written            => Hdr_Len,
                  Status             => St);
               if St = Ok and then Hdr_Len > 0 then
                  Queue_App_Stream
                    (Conn, Pool, Chunk.Stream_ID, Hdr_Frame (1 .. Hdr_Len), False, Q_St);
                  if Q_St = Ok and then Req.Init_Body_Len > 0 then
                     Encode_Data_Frame_Header (U64 (Req.Init_Body_Len), DHdr, DHdr_Len, St);
                     if St = Ok and then DHdr_Len > 0 then
                        Queue_App_Stream_Prefixed
                          (Conn, Pool, Chunk.Stream_ID,
                           DHdr (1 .. DHdr_Len),
                           Body_Scratch (1 .. Req.Init_Body_Len),
                           False, Q_St);
                     end if;
                  end if;
                  if Q_St /= Ok then
                     M.Send_Errors := Saturating_Add (M.Send_Errors, 1);
                  end if;
               end if;
               H_St.Mode        := 1;
               H_St.Rem_Data    := Req.Rem_Data_Bytes;
               H_St.File_Slot   :=
                 (if Req.Has_Content_Length then 1 else 0)
                 + (if Req.Saw_Trailers then 2 else 0);
               H_St.Static_Size := Req.Content_Length;
               H_St.Static_Off  := Req.Total_Data_Bytes;
               H_St.Responded   := False;
            end;
         end if;
         Ensure_Valid_Manager (Conn.Streams);
         Set_H3_Stream_State (Conn.Streams, Chunk.Stream_ID, H_St);
      end;
   end Dispatch_H3_Event;

   procedure Reconcile_Quiescent_Tx_Acked
     (Conn : in out QUIC_Connection;
      Pool : in out Stream_Buf_Pool)
   with
     Pre  => Conn.Active and then Conn.State = QUIC_Established and then Is_Valid_Pool (Pool),
     Post => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server
   is
   begin
      if Conn.Rec.In_Flight_Count > 0
        or else Conn.Rec.Bytes_In_Flight > 0
        or else (for some R in Retx_Index => Conn.Streams.Retx (R).Active)
      then
         return;
      end if;

      for I in Stream_Index loop
         pragma Loop_Invariant
           (Conn.Active
            and then Conn.State = QUIC_Established
            and then Is_Valid_Pool (Pool)
            and then Conn.Is_Server = Conn'Loop_Entry.Is_Server);
         if Conn.Streams.Streams (I).State /= Unused
           and then Conn.Streams.Streams (I).Send_Next > 0
           and then Conn.Streams.Streams (I).Send_Base <= Max_VarInt
         then
            declare
               SID_Q : constant VarInt_Value := Conn.Streams.Streams (I).ID;
               SB_Q  : constant VarInt_Value := Conn.Streams.Streams (I).Send_Base;
               SN_Q  : constant Natural      := Conn.Streams.Streams (I).Send_Next;
               FD_Q  : constant Boolean      := Conn.Streams.Streams (I).Fin_Dispatched;
            begin
               Ensure_Valid_Manager (Conn.Streams);
               Mark_Tx_Acked
                 (M         => Conn.Streams,
                  Pool      => Pool,
                  Stream_ID => SID_Q,
                  Offset    => SB_Q,
                  Length    => SN_Q,
                  Is_Fin    => FD_Q);
            end;
         end if;
      end loop;
   end Reconcile_Quiescent_Tx_Acked;

   procedure Pump_H3_Static_Downloads
     (Conn        : in out QUIC_Connection;
      Pool        : in out Stream_Buf_Pool;
      WWW_Pool    : in out WWW_Download_Array;
      WWW_Scratch : in out WWW_Chunk_Buffer;
      M           : in out Server_Metrics)
   with
     Global => (In_Out => Network),
     Pre    => Conn.Active and then Conn.State = QUIC_Established and then Is_Valid_Pool (Pool),
     Post   => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server
   is
   begin
      if Conn.Negotiated_Proto /= ALPN_H3 then
         return;
      end if;

      for I in Stream_Index loop
         pragma Loop_Invariant
           (Conn.Active
            and then Conn.State = QUIC_Established
            and then Is_Valid_Pool (Pool)
            and then Conn.Is_Server = Conn'Loop_Entry.Is_Server);
         if Conn.Streams.Streams (I).State /= Unused
           and then Conn.Streams.Streams (I).H3_Mode = 2
         then
            declare
               SID       : constant VarInt_Value := Conn.Streams.Streams (I).ID;
               FS        : constant Byte         := Conn.Streams.Streams (I).H3_File_Slot;
               Cur_Off   : constant U64          := Conn.Streams.Streams (I).H3_Static_Off;
               Tot_Sz    : constant U64          := Conn.Streams.Streams (I).H3_Static_Size;
               Cur_Send  : constant Natural      := Conn.Streams.Streams (I).Send_Offset;
               Got_Bytes : Natural;
               New_Tot   : U64;
               Found_F   : Boolean;
               Q_St      : Status_Code;
               H_St      : H3_Stream_State;
               H_Fnd     : Boolean;
            begin
               if FS >= 1
                 and then Natural (FS) <= Max_WWW_Slots
                 and then WWW_Pool (WWW_Slot_Idx (FS)).Used
                 and then WWW_Pool (WWW_Slot_Idx (FS)).Path_Len in 1 .. 128
                 and then Cur_Off < Tot_Sz
               then
                  if Cur_Send <= Stream_Buffer_Size - 16_384 then
                     declare
                        Read_Cap : constant Positive :=
                          Positive'Min (WWW_Scratch'Length, Stream_Buffer_Size - Cur_Send);
                     begin
                        Read_WWW_File_Chunk
                          (WWW_Pool (WWW_Slot_Idx (FS)).Rel_Path,
                           WWW_Pool (WWW_Slot_Idx (FS)).Path_Len,
                           Cur_Off,
                           WWW_Scratch (1 .. Read_Cap),
                           Got_Bytes,
                           New_Tot,
                           Found_F);
                     end;
                     pragma Unreferenced (New_Tot);
                     Ensure_Valid_Manager (Conn.Streams);
                     Get_H3_Stream_State (Conn.Streams, SID, H_Fnd, H_St);
                     if H_Fnd and then Found_F and then Got_Bytes > 0 then
                        declare
                           Done_F : constant Boolean :=
                             (Cur_Off >= Tot_Sz - U64 (Got_Bytes));
                        begin
                           Queue_App_Stream
                             (Conn, Pool, SID, WWW_Scratch (1 .. Got_Bytes), Done_F, Q_St);
                           if Q_St = Ok then
                              if Done_F then
                                 WWW_Pool (WWW_Slot_Idx (FS)) := Empty_WWW_Entry;
                                 H_St.Mode      := 3;
                                 H_St.File_Slot := 0;
                                 H_St.Responded := True;
                              else
                                 H_St.Static_Off := Cur_Off + U64 (Got_Bytes);
                              end if;
                              Ensure_Valid_Manager (Conn.Streams);
                              Set_H3_Stream_State (Conn.Streams, SID, H_St);
                           else
                              M.Send_Errors := Saturating_Add (M.Send_Errors, 1);
                           end if;
                        end;
                     else
                        WWW_Pool (WWW_Slot_Idx (FS)) := Empty_WWW_Entry;
                        H_St.Mode      := 3;
                        H_St.File_Slot := 0;
                        H_St.Responded := True;
                        Ensure_Valid_Manager (Conn.Streams);
                        Set_H3_Stream_State (Conn.Streams, SID, H_St);
                     end if;
                  end if;
               end if;
            end;
         end if;
      end loop;
   end Pump_H3_Static_Downloads;

   procedure Dispatch_Stream_Event
     (Conn         : in out QUIC_Connection;
      Pool         : in out Stream_Buf_Pool;
      WWW_Pool     : in out WWW_Download_Array;
      WWW_Scratch  : in out WWW_Chunk_Buffer;
      Frag_Pool    : in out H3_Frag_Array;
      Body_Scratch : in out Datagram_Buffer;
      M            : in out Server_Metrics;
      Active_Conns : U64;
      Chunk        : Received_Stream_Chunk;
      H3_Proto_Err : out U64;
      Shard_ID     : Worker_Count_Val := 0;
      Shard_Count  : Worker_Count_Val := 0)
   with
     Global => (In_Out => Network),
     Pre    => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then (Conn.State = QUIC_Established or else Conn.State = QUIC_Handshake),
     Post   => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then Conn.State = Conn'Old.State
       and then Conn.Is_Server = Conn'Old.Is_Server
   is
      Q_St      : Status_Code;
      With_Pref : constant Boolean := (Chunk.Stream_Offset = 0);
   begin
      H3_Proto_Err := 0;
      if Conn.Negotiated_Proto = ALPN_H3 then
         Dispatch_H3_Event
           (Conn, Pool, WWW_Pool, WWW_Scratch, Frag_Pool, Body_Scratch,
            M, Active_Conns, Chunk, H3_Proto_Err, Shard_ID, Shard_Count);
         return;
      end if;

      if (Chunk.Stream_ID mod 4) < 2
        and then (Chunk.Data.Length > 0 or else Chunk.Is_Fin)
      then
         if With_Pref then
            if Chunk.Data.Length > 0 then
               Queue_App_Stream_Prefixed
                 (Conn, Pool, Chunk.Stream_ID, Echo_Prefix_Bytes,
                  Chunk.Data.Data (1 .. Chunk.Data.Length), Chunk.Is_Fin, Q_St);
            else
               Queue_App_Stream (Conn, Pool, Chunk.Stream_ID, Echo_Prefix_Bytes, Chunk.Is_Fin, Q_St);
            end if;
         else
            Queue_App_Stream
              (Conn, Pool, Chunk.Stream_ID,
               Chunk.Data.Data (1 .. Chunk.Data.Length), Chunk.Is_Fin, Q_St);
         end if;
         if Q_St /= Ok then
            M.Send_Errors := Saturating_Add (M.Send_Errors, 1);
         end if;
      end if;
   end Dispatch_Stream_Event;

   --  Drain any contiguous reassembled RX bytes/FIN remaining after OOO gap-fill
   --  (prevents multi-chunk bulk streams from stalling when >4 chunks unlock at once).
   procedure Drain_Conn_Pending_Rx
     (Conn         : in out QUIC_Connection;
      Pool         : in out Stream_Buf_Pool;
      WWW_Pool     : in out WWW_Download_Array;
      WWW_Scratch  : in out WWW_Chunk_Buffer;
      Frag_Pool    : in out H3_Frag_Array;
      Body_Scratch : in out Datagram_Buffer;
      M            : in out Server_Metrics;
      Active_Conns : U64;
      Scratch      : in out Received_Stream_Chunk;
      Shard_ID     : Worker_Count_Val := 0;
      Shard_Count  : Worker_Count_Val := 0;
      Proto_Err    : out U64)
   with
     Global => (In_Out => Network),
     Pre    => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then (Conn.State = QUIC_Established or else Conn.State = QUIC_Handshake),
     Post   => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then Conn.State = Conn'Old.State
       and then Conn.Is_Server = Conn'Old.Is_Server
   is
      Pop_Off   : VarInt_Value;
      Pop_Len   : Natural;
      Pop_Fin   : Boolean;
      Got_Any   : Boolean;
      Max_Take  : constant Positive :=
        (if Conn.Negotiated_Proto = ALPN_H3 then 1300 else 1400);
      Drain_Err : U64;
   begin
      Proto_Err := 0;
      if not Has_Pending_Rx (Conn.Streams) then
         return;
      end if;

      Ensure_Valid_Manager (Conn.Streams);
      for I in Stream_Index loop
         pragma Loop_Invariant
           (Is_Valid_Pool (Pool)
            and then Conn.Active
            and then Conn.State = Conn.State'Loop_Entry
            and then Conn.Is_Server = Conn.Is_Server'Loop_Entry
            and then Is_Valid_Manager (Conn.Streams));
         if Conn.Streams.Streams (I).State /= Unused
           and then
             (Conn.Streams.Streams (I).Recv_Contig > 0
              or else
                (Conn.Streams.Streams (I).Has_Fin_Offset
                 and then not Conn.Streams.Streams (I).Fin_Delivered
                 and then Conn.Streams.Streams (I).Recv_Base >=
                          Conn.Streams.Streams (I).Fin_Offset))
         then
            for Drain in 1 .. 64 loop
               pragma Loop_Invariant
                 (Is_Valid_Pool (Pool)
                  and then Conn.Active
                  and then Conn.State = Conn.State'Loop_Entry
                  and then Conn.Is_Server = Conn.Is_Server'Loop_Entry
                  and then Is_Valid_Manager (Conn.Streams)
                  and then Conn.Streams.Streams (I).State /= Unused);
               exit when not Can_Queue_Echo_Slot (Conn.Streams, Pool, I, 1400);
               Pop_Contiguous_Rx_Into
                 (Conn.Streams, Pool, I, Max_Take, Pop_Off,
                  Scratch.Data.Data, Pop_Len, Pop_Fin, Got_Any);
               exit when not Got_Any;
               Scratch.Stream_ID     := Conn.Streams.Streams (I).ID;
               Scratch.Stream_Offset := Pop_Off;
               Scratch.Is_Fin        := Pop_Fin;
               Scratch.Data.Length   := Pop_Len;
               Dispatch_Stream_Event
                 (Conn, Pool, WWW_Pool, WWW_Scratch, Frag_Pool, Body_Scratch,
                  M, Active_Conns, Scratch, Drain_Err, Shard_ID, Shard_Count);
               if Drain_Err /= 0 then
                  Proto_Err := Drain_Err;
                  M.Send_Errors := Saturating_Add (M.Send_Errors, 1);
                  return;
               end if;
               Ensure_Valid_Manager (Conn.Streams);
               exit when Pop_Fin or else Conn.Streams.Streams (I).State = Unused;
            end loop;
         end if;
      end loop;
   end Drain_Conn_Pending_Rx;

   procedure Find_By_Zero_RTT_DCID
     (T         : Connection_Table;
      Conns     : Conn_Array;
      From_Peer : Endpoint;
      DCID      : Connection_ID;
      Found     : out Boolean;
      Slot      : out Conn_Index)
   with
     Pre  => Is_Valid_Table (T),
     Post =>
       (if Found then
          Slot <= T.High_Water
          and then Conns (Slot).Active
          and then Conns (Slot).Is_Server
          and then (Conns (Slot).State = QUIC_Handshake
                    or else Conns (Slot).State = QUIC_Established))
   is
      Cand_Raw : Conn_Slot_Val;
      I        : Conn_Index;
   begin
      Found := False;
      Slot  := 1;
      for A in 1 .. T.Active_Count loop
         pragma Loop_Invariant (not Found);
         Cand_Raw := T.Active_List (A);
         if Cand_Raw in 1 .. T.High_Water then
            I := Conn_Index (Cand_Raw);
            if Conns (I).Active
              and then Conns (I).Is_Server
              and then (Conns (I).State = QUIC_Handshake
                        or else Conns (I).State = QUIC_Established)
              and then Conns (I).Has_Zero_RTT_Keys
              and then Conn_Peer (Conns (I)) = From_Peer
              and then (CIDs_Equal (Conns (I).Original_DCID, DCID)
                        or else CIDs_Equal (Conns (I).Local_CID, DCID)
                        or else (Conns (I).Has_Retry_SCID
                                 and then CIDs_Equal (Conns (I).Retry_SCID, DCID)))
            then
               Found := True;
               Slot  := I;
               return;
            end if;
         end if;
      end loop;
   end Find_By_Zero_RTT_DCID;

   procedure Accept_New_Initial
     (S          : in out Shard_State;
      Conns      : in out Conn_Array;
      Cfg        : Server_Shared_Config;
      From_Peer  : Endpoint;
      Wire       : Datagram;
      Cur        : Datagram;
      Count_ECN  : Boolean;
      Orig_DCID  : Connection_ID;
      Tok_Valid  : Boolean;
      Cur_Ms     : U64;
      Rx_ECN     : ECN_Codepoint;
      Has_Next   : in out Boolean;
      Next_Start : in out Positive)
   with
     Global => (In_Out => Network),
     Pre    => Cfg.TLS_Cfg.Cert_Len > 0
       and then Cfg.TLS_Cfg.Cert_Len <= App_Max_Cert_Size
       and then Is_Valid_Server_Config (Cfg.App_Cfg)
       and then Wire.Length >= Min_QUIC_Initial_Size
          and then Cur.Length >= 10
       and then Is_Valid_Shard (S)
       and then (if Has_Next then Next_Start <= Cur.Length),
     Post   => Is_Valid_Shard (S)
       and then (if Has_Next then Next_Start <= Cur.Length)
   is
      St         : Status_Code;
      Found      : Boolean;
      Idx        : Conn_Index;
      Out_Init   : Datagram;
      Out_HS     : Datagram;
      Out_HS_2   : Datagram;
      Out_HS_3   : Datagram;
      Out_HS_4   : Datagram;
      Rand_Buf   : Byte_Array (1 .. 72);
      Srv_Secret : X25519_Key;
      Srv_Random : Random_Bytes;
      Srv_CID    : Connection_ID := Empty_CID;
      Rng_St     : Status_Code;
   begin
      if S.Reject_New_Conns then
         return;
      end if;
      Random_Bytes_OS (Rand_Buf, Rng_St);
      if Rng_St /= Ok then
         return;
      end if;
      for I in 1 .. 32 loop
         Srv_Secret (I) := Rand_Buf (I);
         Srv_Random (I) := Rand_Buf (32 + I);
      end loop;
      Srv_CID.Length := 8;
      for I in 1 .. 8 loop
         Srv_CID.Data (I) := Rand_Buf (64 + I);
      end loop;
      --  Encode owning shard tag into byte 1 when sharded
      if S.Shard_Count > 1 and then S.Shard_ID in 1 .. S.Shard_Count then
         Srv_CID.Data (1) :=
           Byte (((Natural (Srv_CID.Data (1)) mod 240) / S.Shard_Count) * S.Shard_Count
                 + (S.Shard_ID - 1));
      end if;

      Allocate_Slot_For_CID
        (S.Table, Conns, S.Buf_Pool, Srv_CID, Found, Idx,
         Soft_Max => Conn_Index (Cfg.App_Cfg.Soft_Max_Connections),
         App_Cfg  => Cfg.App_Cfg);
      if not Found then
         return;
      end if;

      Release_Slot_For_Conn (S.HS, Idx);
      declare
         Got_HS : Boolean;
      begin
         Alloc_Slot_For_Conn (S.HS, Idx, Got_HS);
         if Got_HS then
            Run_Accept_Initial_0RTT
              (P                  => S.HS,
               Idx                => Idx,
               Conn               => Conns (Idx),
               Client_Peer        => From_Peer,
               Server_CID         => Srv_CID,
               Server_Secret      => Srv_Secret,
               Server_Random      => Srv_Random,
               TLS_Cfg            => Cfg.TLS_Cfg,
               Ticket_Key         => Cfg.Ticket_Key_0RTT,
               Replay             => S.Replay_0RTT,
               In_Initial         => Cur,
               Out_Initial        => Out_Init,
               Out_Handshake      => Out_HS,
               Out_Handshake_2    => Out_HS_2,
               Out_Handshake_3    => Out_HS_3,
               Out_Handshake_4    => Out_HS_4,
               Status             => St,
               Used_Retry         => Tok_Valid,
               Orig_DCID_Override => Orig_DCID,
               App_Cfg            => Cfg.App_Cfg,
               Cur_Ms             => Cur_Ms);

            if St = Ok then
               Register_Active_Slot (S.Table, Conns, Idx);
               if S.Table.Count < Max_Connections then
                  S.Table.Count := S.Table.Count + 1;
               end if;
               if Count_ECN then
                  Record_Rx_ECN (Conns (Idx), Rx_ECN);
               end if;
               Conns (Idx).Bytes_Received   := U64 (Wire.Length);
               Conns (Idx).Last_Activity_Ms := Cur_Ms;
               if Conns (Idx).State = QUIC_Handshake then
                  Set_Flight_All
                    (S.HS, Idx, Out_Init, Out_HS, Out_HS_2, Out_HS_3, Out_HS_4);
                  Conns (Idx).Last_HS_Sent_Ms := Cur_Ms;
                  Send_Server_HS_Flight
                    (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics, From_Peer,
                     From_Datagram (Out_Init),
                     From_Datagram (Out_HS),
                     From_Datagram (Out_HS_2),
                     From_Datagram (Out_HS_3),
                     From_Datagram (Out_HS_4), Get_Initial_Continuation (S.HS, Idx));
                  declare
                     Init_Skip : Natural;
                     Skip_St   : Status_Code;
                  begin
                     Skip_Long_Packet (Cur.Data, 1, Cur.Length, Init_Skip, Skip_St);
                     if Skip_St = Ok and then Init_Skip > 0
                       and then Init_Skip < Cur.Length
                     then
                        Has_Next   := True;
                        Next_Start := Init_Skip + 1;
                     end if;
                  end;
               elsif Conns (Idx).State = QUIC_Initial
                 and then Out_Init.Length > 0
               then
                  Set_Flight_Init (S.HS, Idx, Out_Init);
                  Conns (Idx).Last_HS_Sent_Ms := Cur_Ms;
                  Enqueue_Checked
                    (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics,
                     From_Peer, Out_Init);
               end if;
            else
               Release_Slot_For_Conn (S.HS, Idx);
               Release_Slot (S.Table, Conns, S.Buf_Pool, Idx);
               if Out_Init.Length > 0 then
                  Enqueue_Unchecked_Packet
                    (S.TX_Q, S.Pending_TX, S.Metrics, From_Peer, Out_Init);
               end if;
            end if;
         else
            Release_Slot (S.Table, Conns, S.Buf_Pool, Idx);
         end if;
      end;
   end Accept_New_Initial;

   procedure Handle_Datagram
     (S         : in out Shard_State;
      Conns     : in out Conn_Array;
      Cfg       : Server_Shared_Config;
      From_Peer : Endpoint;
      Wire      : Datagram;
      Cur_Ms    : U64;
      Rx_ECN    : ECN_Codepoint := ECN_Not_ECT)
   is
      procedure Process_Initial_Packet
        (Cur        : Datagram;
         Count_ECN  : Boolean;
         LH         : Long_Header_Info;
         LH_Cons    : Natural;
         Has_Next   : out Boolean;
         Next_Start : out Positive)
      with
        Pre  => Cfg.TLS_Cfg.Cert_Len > 0
          and then Cfg.TLS_Cfg.Cert_Len <= App_Max_Cert_Size
          and then Is_Valid_Server_Config (Cfg.App_Cfg)
          and then Wire.Length >= Min_QUIC_Initial_Size
          and then Cur.Length >= 10
          and then Is_Valid_Shard (S),
        Post => Is_Valid_Shard (S)
          and then (if Has_Next then Next_Start <= Cur.Length)
      is
         St       : Status_Code;
         Found    : Boolean;
         Idx      : Conn_Index;
         Out_Init : Datagram;
         Out_HS   : Datagram;
         Out_HS_2 : Datagram;
         Out_HS_3 : Datagram;
         Out_HS_4 : Datagram;

         procedure Check_HS_State_Initial
           (Conn     : QUIC_Connection;
            Payload  : Datagram;
            Err_Code : out U64)
         is
            IPos    : Positive := 1;
            IF_Info : Frame_Info;
            IF_Cons : Natural;
            IF_Err  : U64;
            IF_St   : Status_Code;
         begin
            Err_Code := Err_No_Error;
            if Payload.Length = 0 then
               Err_Code := Err_Protocol_Violation;
               return;
            end if;
            while IPos <= Payload.Length loop
               pragma Loop_Invariant (IPos >= 1 and then IPos <= Payload.Length);
               pragma Loop_Variant (Increases => IPos);
               Decode_Frame_Ex
                 (Payload.Data, IPos, Payload.Length, IF_Info, IF_Cons, IF_Err, IF_St);
               if IF_St /= Ok or else IF_Cons = 0 then
                  Err_Code := (if IF_Err /= Err_No_Error then IF_Err else Err_Frame_Encoding_Error);
                  return;
               end if;
               if not Is_Frame_Allowed_In_Space (IF_Info.Kind, Initial_Space)
                 or else
                   (IF_Info.Kind = Ack_Frame
                    and then
                      (Conn.Next_Init_PN = 0
                       or else IF_Info.Largest_Ack >= Conn.Next_Init_PN))
               then
                  Err_Code := Err_Protocol_Violation;
                  return;
               end if;
               exit when IF_Cons > Payload.Length - IPos;
               IPos := IPos + IF_Cons;
            end loop;
         end Check_HS_State_Initial;

         procedure Emit_Init_Protocol_Close
           (Conn     : QUIC_Connection;
            Err_Code : VarInt_Value)
         with
           Pre  => Is_Valid_Shard (S),
           Post => Is_Valid_Shard (S)
             and then S.Table.High_Water = S.Table.High_Water'Old
             and then S.Table.Active_Count = S.Table.Active_Count'Old
             and then S.Table.Count = S.Table.Count'Old
         is
            Close_Frames : Datagram_Buffer := [others => 0];
            CW           : Natural;
            C_St         : Status_Code;
            Close_Init   : Datagram;
         begin
            Encode_Connection_Close (Err_Code, Close_Frames, 1, CW, C_St);
            if C_St = Ok and then CW > 0 then
               Build_Protected_Initial
                 (DCID         => Conn.Remote_CID,
                  SCID         => Conn.Local_CID,
                  Token        => Empty_Token,
                  PN           => Conn.Next_Init_PN,
                  PN_Len       => 2,
                  Plain_Frames => Close_Frames (1 .. CW),
                  Keys         => Conn.Init_Server_Keys,
                  Pad_To_1200  => False,
                  Out_Packet   => Close_Init,
                  Status       => C_St,
                  Version      => Conn.Version);
               if C_St = Ok and then Close_Init.Length > 0 then
                  Enqueue_Unchecked_Packet
                    (S.TX_Q, S.Pending_TX, S.Metrics, From_Peer, Close_Init);
               end if;
            end if;
         end Emit_Init_Protocol_Close;
      begin
         Has_Next   := False;
         Next_Start := 1;

         --  RFC 9000 §7.2: After receiving ServerHello, client Initial packets
         --  (e.g. Initial(ACK) coalesced before Handshake(Finished), or a
         --  2nd Initial fragment) address Server's Local_CID rather than
         --  Original_DCID / Retry_SCID.
         Find_By_Local_CID_Hashed (S.Table, Conns, LH.DCID, Found, Idx);
         if Found and then Conns (Idx).Is_Server then
            if Conns (Idx).State = QUIC_Handshake then
               declare
                  Parsed_Init : Parsed_Initial;
                  Init_Err    : U64;
               begin
                  Parse_Protected_Initial
                    (Wire        => Cur,
                     Keys        => Conns (Idx).Init_Client_Keys,
                     Largest_PN  => 0,
                     Has_Largest => False,
                     Result      => Parsed_Init,
                     Status      => St);
                  if St = Ok then
                     Check_HS_State_Initial (Conns (Idx), Parsed_Init.Payload, Init_Err);
                     if Init_Err /= Err_No_Error then
                        Emit_Init_Protocol_Close
                          (Conns (Idx), VarInt_Value'Min (Init_Err, Max_VarInt));
                        Release_Conn_Slot (S, Conns, Idx);
                        return;
                     end if;
                     Conns (Idx).Bytes_Received :=
                       Saturating_Add (Conns (Idx).Bytes_Received, U64 (Wire.Length));
                     Conns (Idx).Last_Activity_Ms := Cur_Ms;
                     if Count_ECN then
                        Record_Rx_ECN (Conns (Idx), Rx_ECN);
                     end if;
                     if Parsed_Init.Packet_Bytes > 0
                       and then Parsed_Init.Packet_Bytes < Cur.Length
                     then
                        Has_Next   := True;
                        Next_Start := Parsed_Init.Packet_Bytes + 1;
                     end if;
                  end if;
               end;
               return;
            elsif Conns (Idx).State = QUIC_Established
              or else Conns (Idx).State = Draining
            then
               declare
                  Skip_Len : Natural;
               begin
                  Skip_Long_Packet (Cur.Data, 1, Cur.Length, Skip_Len, St);
                  if St = Ok and then Skip_Len > 0 and then Skip_Len < Cur.Length then
                     Has_Next   := True;
                     Next_Start := Skip_Len + 1;
                  end if;
               end;
               return;
            end if;
         end if;

         if not (Found and then Conns (Idx).Is_Server and then Conns (Idx).State = QUIC_Initial) then
            Find_By_Initial_CID_Hashed (S.Table, Conns, From_Peer, LH.DCID, QUIC_Initial, Found, Idx);
         end if;
         if Found and then Conns (Idx).Is_Server and then Conns (Idx).State = QUIC_Initial then
            if Slot_Of (S.HS, Idx) = 0 then
               Release_Conn_Slot (S, Conns, Idx);
               return;
            end if;
            Run_Continue_Initial
              (P               => S.HS,
               Idx             => Idx,
               Conn            => Conns (Idx),
               TLS_Cfg         => Cfg.TLS_Cfg,
               In_Initial      => Cur,
               Out_Initial     => Out_Init,
               Out_Handshake   => Out_HS,
               Out_Handshake_2 => Out_HS_2,
               Out_Handshake_3 => Out_HS_3,
               Out_Handshake_4 => Out_HS_4,
               Status          => St,
               App_Cfg         => Cfg.App_Cfg);
            if St = Ok and then Conns (Idx).State = QUIC_Handshake then
               Conns (Idx).Bytes_Received :=
                 Saturating_Add (Conns (Idx).Bytes_Received, U64 (Wire.Length));
               Conns (Idx).Last_Activity_Ms := Cur_Ms;
               if Count_ECN then
                  Record_Rx_ECN (Conns (Idx), Rx_ECN);
               end if;
               Set_Flight_All (S.HS, Idx, Out_Init, Out_HS, Out_HS_2, Out_HS_3, Out_HS_4);
               Conns (Idx).Last_HS_Sent_Ms := Cur_Ms;
               Send_Server_HS_Flight
                 (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics, From_Peer,
                  From_Datagram (Out_Init),
                  From_Datagram (Out_HS),
                  From_Datagram (Out_HS_2),
                  From_Datagram (Out_HS_3),
                  From_Datagram (Out_HS_4), Get_Initial_Continuation (S.HS, Idx));
               declare
                  Init_Skip : Natural;
                  Skip_St   : Status_Code;
               begin
                  Skip_Long_Packet (Cur.Data, 1, Cur.Length, Init_Skip, Skip_St);
                  if Skip_St = Ok and then Init_Skip > 0
                    and then Init_Skip < Cur.Length
                  then
                     Has_Next   := True;
                     Next_Start := Init_Skip + 1;
                  end if;
               end;
            elsif St = Ok
              and then Conns (Idx).State = QUIC_Initial
              and then Out_Init.Length > 0
            then
               Conns (Idx).Bytes_Received :=
                 Saturating_Add (Conns (Idx).Bytes_Received, U64 (Wire.Length));
               Conns (Idx).Last_Activity_Ms := Cur_Ms;
               if Count_ECN then
                  Record_Rx_ECN (Conns (Idx), Rx_ECN);
               end if;
               Set_Flight_Init (S.HS, Idx, Out_Init);
               Conns (Idx).Last_HS_Sent_Ms := Cur_Ms;
               Enqueue_Checked
                 (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics, From_Peer, Out_Init);
            elsif St = Ok then
               Conns (Idx).Bytes_Received :=
                 Saturating_Add (Conns (Idx).Bytes_Received, U64 (Wire.Length));
               Conns (Idx).Last_Activity_Ms := Cur_Ms;
            elsif St /= Ok then
               if Out_Init.Length > 0 then
                  Enqueue_Unchecked_Packet (S.TX_Q, S.Pending_TX, S.Metrics, From_Peer, Out_Init);
               end if;
               Release_Conn_Slot (S, Conns, Idx);
            end if;
            return;
         end if;

         Find_By_Initial_CID_Hashed (S.Table, Conns, From_Peer, LH.DCID, QUIC_Handshake, Found, Idx);
         if Found then
            declare
               Parsed_Init : Parsed_Initial;
               Init_Err    : U64;
            begin
               Parse_Protected_Initial
                 (Wire        => Cur,
                  Keys        => Conns (Idx).Init_Client_Keys,
                  Largest_PN  => 0,
                  Has_Largest => False,
                  Result      => Parsed_Init,
                  Status      => St);
               if St = Ok then
                  Check_HS_State_Initial (Conns (Idx), Parsed_Init.Payload, Init_Err);
                  if Init_Err /= Err_No_Error then
                     Emit_Init_Protocol_Close
                       (Conns (Idx), VarInt_Value'Min (Init_Err, Max_VarInt));
                     Release_Conn_Slot (S, Conns, Idx);
                     return;
                  end if;
                  Conns (Idx).Bytes_Received :=
                    Saturating_Add (Conns (Idx).Bytes_Received, U64 (Wire.Length));
                  Conns (Idx).Last_Activity_Ms := Cur_Ms;
                  if Count_ECN then
                     Record_Rx_ECN (Conns (Idx), Rx_ECN);
                  end if;
                  if Slot_Of (S.HS, Idx) > 0
                    and then Conns (Idx).HS_Retries < Cfg.App_Cfg.Max_Handshake_Retries
                    and then Conns (Idx).Last_HS_Sent_Ms <= U64'Last - 50
                    and then Cur_Ms >= Conns (Idx).Last_HS_Sent_Ms + 50
                  then
                     declare
                        Flight : constant Saved_HS_Flight := Get_Flight (S.HS, Idx);
                     begin
                        Send_Server_HS_Flight
                          (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics, From_Peer,
                           Flight.Init, Flight.HS_1, Flight.HS_2, Flight.HS_3, Flight.HS_4,
                           Get_Initial_Continuation (S.HS, Idx));
                     end;
                     Conns (Idx).Last_HS_Sent_Ms := Cur_Ms;
                  end if;
                  if Parsed_Init.Packet_Bytes > 0
                    and then Parsed_Init.Packet_Bytes < Cur.Length
                  then
                     Has_Next   := True;
                     Next_Start := Parsed_Init.Packet_Bytes + 1;
                  end if;
               end if;
            end;
            return;
         end if;

         Find_By_Initial_CID_Hashed (S.Table, Conns, From_Peer, LH.DCID, QUIC_Established, Found, Idx);
         if Found and then Conns (Idx).Active then
            declare
               Skip_Len : Natural;
            begin
               Skip_Long_Packet (Cur.Data, 1, Cur.Length, Skip_Len, St);
               if St = Ok and then Skip_Len > 0 and then Skip_Len < Cur.Length then
                  Has_Next   := True;
                  Next_Start := Skip_Len + 1;
               end if;
            end;
            return;
         end if;

         declare
            In_Tok      : Initial_Token;
            Tok_Ok      : Boolean;
            Tok_Valid   : Boolean := False;
            Orig_DCID   : Connection_ID := Empty_CID;
            Need_Retry  : constant Boolean :=
              Cfg.Force_Retry
              or else Active_HS_Count (S.HS) >= Cfg.App_Cfg.Retry_HS_Threshold;
         begin
            Peek_Initial_Token (Cur, LH_Cons, In_Tok, Tok_Ok);
            if Tok_Ok and then In_Tok.Length > 0 then
               Verify_Retry_Token
                 (Cfg.Retry_Secret, From_Peer, LH.DCID, In_Tok, Orig_DCID, Tok_Valid,
                  Now_Sec => Cur_Ms / 1000);
            end if;

            if Need_Retry and then not Tok_Valid then
               if Cur.Length >= Min_QUIC_Initial_Size then
                  declare
                     R_Bytes  : Byte_Array (1 .. 8);
                     R_SCID   : Connection_ID := Empty_CID;
                     R_Tok    : Initial_Token;
                     Rng_St   : Status_Code;
                     Retry_Pk : Datagram;
                  begin
                     Random_Bytes_OS (R_Bytes, Rng_St);
                     if Rng_St = Ok then
                        R_SCID.Length := 8;
                        for I in 1 .. 8 loop
                           R_SCID.Data (I) := R_Bytes (I);
                        end loop;
                        if S.Shard_Count > 1 and then S.Shard_ID in 1 .. S.Shard_Count then
                           R_SCID.Data (1) :=
                             Byte (((Natural (R_SCID.Data (1)) mod 240) / S.Shard_Count)
                                   * S.Shard_Count + (S.Shard_ID - 1));
                        end if;
                        Build_Retry_Token
                          (Cfg.Retry_Secret, From_Peer, R_SCID, LH.DCID, R_Tok,
                           Issued_Sec => Cur_Ms / 1000);
                        Build_Retry_Packet
                          (Original_DCID => LH.DCID,
                           Client_SCID   => LH.SCID,
                           Retry_SCID    => R_SCID,
                           Token         => R_Tok,
                           Out_Packet    => Retry_Pk,
                           Status        => St,
                           Version       => LH.Version);
                        if St = Ok and then Retry_Pk.Length > 0 then
                           Enqueue_Unchecked_Packet
                             (S.TX_Q, S.Pending_TX, S.Metrics, From_Peer, Retry_Pk);
                           S.Metrics.Retries_Sent :=
                             Saturating_Add (S.Metrics.Retries_Sent, 1);
                        end if;
                     end if;
                  end;
               end if;
               return;
            end if;

            Accept_New_Initial
              (S          => S,
               Conns      => Conns,
               Cfg        => Cfg,
               From_Peer  => From_Peer,
               Wire       => Wire,
               Cur        => Cur,
               Count_ECN  => Count_ECN,
               Orig_DCID  => Orig_DCID,
               Tok_Valid  => Tok_Valid,
               Cur_Ms     => Cur_Ms,
               Rx_ECN     => Rx_ECN,
               Has_Next   => Has_Next,
               Next_Start => Next_Start);
         end;
      end Process_Initial_Packet;

      procedure Process_Zero_RTT_Packet
        (Cur        : Datagram;
         Count_ECN  : Boolean;
         LH         : Long_Header_Info;
         Has_Next   : out Boolean;
         Next_Start : out Positive)
      with
        Pre  => Cur.Length >= 10 and then Is_Valid_Shard (S),
        Post => Is_Valid_Shard (S)
          and then (if Has_Next then Next_Start <= Cur.Length)
      is
         Found   : Boolean;
         Idx     : Conn_Index;
         Events  : App_Packet_Events;
         Pkt_Len : Natural;
         St      : Status_Code;
      begin
         Has_Next   := False;
         Next_Start := 1;
         Find_By_Zero_RTT_DCID (S.Table, Conns, From_Peer, LH.DCID, Found, Idx);
         if not Found then
            return;
         end if;
         Server_Process_Zero_RTT_Packet
           (Conn         => Conns (Idx),
            Pool         => S.Buf_Pool,
            From_Peer    => From_Peer,
            In_Zero_RTT  => Cur,
            Events       => Events,
            Packet_Bytes => Pkt_Len,
            Status       => St);
         if St = Ok then
            Conns (Idx).Bytes_Received :=
              Saturating_Add (Conns (Idx).Bytes_Received, U64 (Wire.Length));
            Conns (Idx).Last_Activity_Ms := Cur_Ms;
            if Count_ECN then
               Record_Rx_ECN (Conns (Idx), Rx_ECN);
            end if;
            if Events.Stream_Count > 0 then
               declare
                  Z_H3E : U64;
               begin
                  for S_I in 1 .. Events.Stream_Count loop
                     pragma Loop_Invariant
                       (Is_Valid_Shard (S)
                        and then Conns (Idx).Active
                        and then (Conns (Idx).State = QUIC_Handshake
                                  or else Conns (Idx).State = QUIC_Established));
                     Dispatch_Stream_Event
                       (Conns (Idx), S.Buf_Pool, S.WWW_Pool, S.WWW_Scratch, S.Frag_Pool,
                        S.H3_Body_Scratch, S.Metrics, U64 (S.Table.Active_Count),
                        Events.Streams (S_I), Z_H3E, S.Shard_ID, S.Shard_Count);
                     if Z_H3E /= 0 then
                        S.Metrics.Send_Errors := Saturating_Add (S.Metrics.Send_Errors, 1);
                     end if;
                  end loop;
               end;
            end if;
            declare
               Z_Dr_Err : U64;
            begin
               Drain_Conn_Pending_Rx
                 (Conns (Idx), S.Buf_Pool, S.WWW_Pool, S.WWW_Scratch, S.Frag_Pool,
                  S.H3_Body_Scratch, S.Metrics, U64 (S.Table.Active_Count), S.Drain_Scratch,
                  S.Shard_ID, S.Shard_Count, Z_Dr_Err);
               pragma Unreferenced (Z_Dr_Err);
            end;
            if Pkt_Len > 0 and then Pkt_Len < Cur.Length then
               Has_Next   := True;
               Next_Start := Pkt_Len + 1;
            end if;
         end if;
      end Process_Zero_RTT_Packet;

      procedure Process_Handshake_Packet
        (Cur        : Datagram;
         LH         : Long_Header_Info;
         Has_Next   : out Boolean;
         Next_Start : out Positive)
      with
        Pre  => Cur.Length >= 10 and then Is_Valid_Shard (S),
        Post => Is_Valid_Shard (S)
          and then (if Has_Next then Next_Start <= Cur.Length)
      is
         Found    : Boolean;
         Idx      : Conn_Index;
         Out_Ack  : Datagram;
         Out_Done : Datagram;
         Out_App  : Datagram := Empty_Datagram;
         Pkt_Len  : Natural;
         St       : Status_Code;
      begin
         Has_Next   := False;
         Next_Start := 1;
         Find_By_Local_CID_Hashed (S.Table, Conns, LH.DCID, Found, Idx);
         if not Found then
            return;
         end if;

         if Conns (Idx).Is_Server
           and then Conns (Idx).State = QUIC_Handshake
         then
            declare
               Rand_24 : Byte_Array (1 .. 24);
               Rng_St  : Status_Code;
            begin
               if Slot_Of (S.HS, Idx) = 0 then
                  Release_Conn_Slot (S, Conns, Idx);
                  return;
               end if;
               Random_Bytes_OS (Rand_24, Rng_St);
               Run_Process_Client_Handshake
                 (P             => S.HS,
                  Idx           => Idx,
                  Conn          => Conns (Idx),
                  Peer          => From_Peer,
                  In_Handshake  => Cur,
                  Out_HS_Ack    => Out_Ack,
                  Out_Done      => Out_Done,
                  Packet_Bytes  => Pkt_Len,
                  Status        => St,
                  Emit_Done_Pkt => (Rng_St /= Ok),
                  Client_CA_DER =>
                    Cfg.TLS_Cfg.Client_CA_DER
                      (1 .. Natural'Min (Cfg.TLS_Cfg.Client_CA_Len,
                                         Cfg.TLS_Cfg.Client_CA_DER'Length)));
               if St = Ok and then Conns (Idx).State = QUIC_Handshake then
                  Conns (Idx).Last_Activity_Ms := Cur_Ms;
                  if Out_Ack.Length > 0 then
                     Enqueue_Checked
                       (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics, From_Peer, Out_Ack);
                  end if;
                  if Pkt_Len > 0
                    and then Pkt_Len < Cur.Length
                    and then Pkt_Len < Max_Datagram_Size
                  then
                     Has_Next   := True;
                     Next_Start := Pkt_Len + 1;
                  end if;
               elsif St /= Ok and then Out_Ack.Length > 0 then
                  Enqueue_Unchecked_Packet
                    (S.TX_Q, S.Pending_TX, S.Metrics, From_Peer, Out_Ack);
                  Release_Conn_Slot (S, Conns, Idx);
               elsif St = Auth_Failed and then Conns (Idx).Client_Auth_Requested then
                  declare
                     Close_Frames : Datagram_Buffer := [others => 0];
                     CW           : Natural;
                     C_St         : Status_Code;
                     Close_HS     : Datagram;
                  begin
                     Encode_Connection_Close (16#0174#, Close_Frames, 1, CW, C_St);
                     if C_St = Ok and then CW > 0 then
                        Build_Protected_Handshake
                          (DCID         => Conns (Idx).Remote_CID,
                           SCID         => Conns (Idx).Local_CID,
                           PN           => Conns (Idx).Next_HS_PN,
                           PN_Len       => 2,
                           Plain_Frames => Close_Frames (1 .. CW),
                           Keys         => Conns (Idx).HS_Server_Keys,
                           Out_Packet   => Close_HS,
                           Status       => C_St,
                           Version      => Conns (Idx).Version);
                        if C_St = Ok and then Close_HS.Length > 0 then
                           Enqueue_Unchecked_Packet
                             (S.TX_Q, S.Pending_TX, S.Metrics, From_Peer, Close_HS);
                        end if;
                     end if;
                  end;
                  Release_Conn_Slot (S, Conns, Idx);
               elsif St = Invalid_Header
                 and then Out_Ack.Length = 0
                 and then Pkt_Len > 0
                 and then Pkt_Len < Cur.Length
                 and then Pkt_Len < Max_Datagram_Size
               then
                  Conns (Idx).Last_Activity_Ms := Cur_Ms;
                  Has_Next   := True;
                  Next_Start := Pkt_Len + 1;
               elsif St = Ok and then Conns (Idx).State = QUIC_Established then
                  Conns (Idx).Last_Activity_Ms := Cur_Ms;
                  S.Metrics.Handshakes_Ok := Saturating_Add (S.Metrics.Handshakes_Ok, 1);
                  Release_Slot_For_Conn (S.HS, Idx);
                  --  Loopback interfaces (lo0) guarantee >= 16 KB MTU without Ethernet framing:
                  --  adopt negotiated Max_UDP_Payload_Size immediately without redundant probes.
                  if (From_Peer.Addr.Family = IPv4 and then From_Peer.Addr.V4 (1) = 127)
                    or else (From_Peer.Addr.Family = IPv6
                             and then From_Peer.Addr = Loopback_V6_Addr)
                  then
                     if Conns (Idx).Peer_Params.Max_UDP_Payload_Size >= 1200 then
                        Conns (Idx).Current_PLPMTU :=
                          Natural (U64'Min (U64 (Max_Datagram_Size),
                                            Conns (Idx).Peer_Params.Max_UDP_Payload_Size));
                        Conns (Idx).MTU_Probe_Stage := 2;
                     end if;
                  end if;
                  if Rng_St = Ok and then Conns (Idx).Is_Server then
                     declare
                        Alt_CID    : Connection_ID := Empty_CID;
                        Addr_Tok   : Initial_Token;
                        Tkt_IV     : Byte_Array (1 .. 12);
                        Age_Add    : U32;
                        Bundle_Pkt : Datagram;
                        Ctrl_St    : Status_Code;
                     begin
                        Alt_CID.Length := 8;
                        for K in 1 .. 8 loop
                           Alt_CID.Data (K) := Rand_24 (K);
                        end loop;
                        if S.Shard_Count in 2 .. Max_Workers
                          and then S.Shard_ID in 1 .. S.Shard_Count
                        then
                           declare
                              M_Val : constant Natural := Natural (Alt_CID.Data (1)) mod 240;
                              Off   : constant Natural := S.Shard_ID - 1;
                           begin
                              case S.Shard_Count is
                                 when 2 => Alt_CID.Data (1) := Byte ((M_Val / 2) * 2 + Off);
                                 when 3 => Alt_CID.Data (1) := Byte ((M_Val / 3) * 3 + Off);
                                 when 4 => Alt_CID.Data (1) := Byte ((M_Val / 4) * 4 + Off);
                                 when others => null;
                              end case;
                           end;
                        end if;
                        for K in 1 .. 12 loop
                           Tkt_IV (K) := Rand_24 (8 + K);
                        end loop;
                        Age_Add := Decode_U32_BE
                          (Rand_24 (21), Rand_24 (22), Rand_24 (23), Rand_24 (24));
                        Build_Retry_Token
                          (Cfg.Retry_Secret, From_Peer,
                           Conns (Idx).Local_CID,
                           Conns (Idx).Local_CID, Addr_Tok,
                           Issued_Sec => Cur_Ms / 1000);
                        Emit_Post_Handshake_Bundle
                          (Conn                   => Conns (Idx),
                           New_Alt_CID            => Alt_CID,
                           Reset_Secret           => Cfg.Reset_Secret,
                           New_Token              => Addr_Tok.Data (1 .. Addr_Tok.Length),
                           Ticket_Key             => Cfg.Ticket_Key_0RTT,
                           Ticket_IV              => Tkt_IV,
                           Age_Add                => Age_Add,
                           Out_Packet             => Bundle_Pkt,
                           Status                 => Ctrl_St,
                           Include_Handshake_Done => True,
                           Cur_Ms                 => Cur_Ms,
                           Issue_Ticket           => not Cfg.TLS_Cfg.Require_Hybrid_KEX);
                        if Ctrl_St = Ok and then Bundle_Pkt.Length > 0 then
                           Register_Alt_CID (S.Table, Idx, Alt_CID);
                           if Out_Ack.Length > 0
                             and then Out_Ack.Length <= Max_Datagram_Size - Bundle_Pkt.Length
                           then
                              declare
                                 Coal : Datagram := Empty_Datagram;
                              begin
                                 Coal.Length := Out_Ack.Length + Bundle_Pkt.Length;
                                 for K in 1 .. Out_Ack.Length loop
                                    Coal.Data (K) := Out_Ack.Data (K);
                                 end loop;
                                 for K in 1 .. Bundle_Pkt.Length loop
                                    Coal.Data (Out_Ack.Length + K) := Bundle_Pkt.Data (K);
                                 end loop;
                                 Enqueue_Checked
                                   (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics,
                                    From_Peer, Coal);
                              end;
                           else
                              if Out_Ack.Length > 0 then
                                 Enqueue_Checked
                                   (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics,
                                    From_Peer, Out_Ack);
                              end if;
                              Enqueue_Checked
                                (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics,
                                 From_Peer, Bundle_Pkt);
                           end if;
                        else
                           if Out_Ack.Length > 0 then
                              Enqueue_Checked
                                (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics,
                                 From_Peer, Out_Ack);
                           end if;
                        end if;
                     end;
                  else
                     if Out_Ack.Length > 0 then
                        Enqueue_Checked
                          (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics, From_Peer, Out_Ack);
                     end if;
                     if Out_Done.Length > 0 then
                        Enqueue_Checked
                          (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics, From_Peer, Out_Done);
                     end if;
                  end if;
                  declare
                     Ack_F   : Boolean := False;
                     Flushed : Boolean;
                  begin
                     Sparquic.Stream.Ensure_Valid_Manager (Conns (Idx).Streams);
                     --  RFC 9114 Section 6.2.1: open server HTTP/3 Control Stream (uni ID=3)
                     --  and emit SETTINGS frame (QPACK=0, H3_DATAGRAM=1) at urgency 0.
                     if Conns (Idx).Negotiated_Proto = ALPN_H3 then
                        declare
                           Ctrl_Buf  : Byte_Array (1 .. 64);
                           Ctrl_Len  : Natural;
                           Ctrl_St   : Status_Code;
                           Ctrl_SID  : VarInt_Value;
                           Ctrl_Idx  : Stream_Index;
                           P_Found   : Boolean;
                        begin
                           Encode_Control_Stream_Init
                             (Default_H3_Settings, Ctrl_Buf, Ctrl_Len, Ctrl_St);
                           if Ctrl_St = Ok and then Ctrl_Len > 0 then
                              Open_Local_Stream
                                (M         => Conns (Idx).Streams,
                                 Pool      => S.Buf_Pool,
                                 Is_Uni    => True,
                                 Is_Server => True,
                                 Stream_ID => Ctrl_SID,
                                 Idx       => Ctrl_Idx,
                                 Status    => Ctrl_St);
                              if Ctrl_St = Ok then
                                 Write_Send
                                   (M      => Conns (Idx).Streams,
                                    Pool   => S.Buf_Pool,
                                    Idx    => Ctrl_Idx,
                                    Data   => Ctrl_Buf (1 .. Ctrl_Len),
                                    Is_Fin => False,
                                    Status => Ctrl_St);
                                 if Ctrl_St = Ok then
                                    Set_Stream_Priority
                                      (Conns (Idx).Streams, Ctrl_SID, 0, False, P_Found);
                                    if not P_Found then
                                       S.Metrics.Send_Errors :=
                                         Saturating_Add (S.Metrics.Send_Errors, 1);
                                    end if;
                                 else
                                    S.Metrics.Send_Errors :=
                                      Saturating_Add (S.Metrics.Send_Errors, 1);
                                 end if;
                              end if;
                           end if;
                        end;
                     end if;
                     Sparquic.Stream.Ensure_Valid_Manager (Conns (Idx).Streams);
                     for Burst in 1 .. 8 loop
                        pragma Loop_Invariant
                          (Is_Valid_Shard (S)
                           and then Conns (Idx).Active
                           and then Conns (Idx).State = QUIC_Established
                           and then Sparquic.Stream.Is_Valid_Manager (Conns (Idx).Streams));
                        Flush_Next_App_Tx_Fast
                          (Conns (Idx), S.Buf_Pool, Ack_F, Cur_Ms, S.Tx_Scratch, Out_App, Flushed);
                        exit when not Flushed;
                        Enqueue_Checked
                          (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics, From_Peer, Out_App);
                     end loop;
                  end;
                  if Pkt_Len > 0
                    and then Pkt_Len < Cur.Length
                    and then Pkt_Len < Max_Datagram_Size
                  then
                     Has_Next   := True;
                     Next_Start := Pkt_Len + 1;
                  end if;
               end if;
            end;
         elsif Conns (Idx).Is_Server
           and then Conns (Idx).State = QUIC_Established
         then
            declare
               Parsed_HS  : Parsed_Handshake;
               FPos       : Positive := 1;
               F_Info     : Frame_Info;
               F_Cons     : Natural;
               F_Err      : U64;
               HS_Err     : U64     := Err_No_Error;
               HS_Close   : Boolean := False;
               Has_Crypto : Boolean := False;
            begin
               Parse_Protected_Handshake
                 (Wire        => Cur,
                  Keys        => Conns (Idx).HS_Client_Keys,
                  Largest_PN  => Conns (Idx).Largest_HS_PN,
                  Has_Largest => Conns (Idx).Has_Recv_HS_PN,
                  Result      => Parsed_HS,
                  Status      => St);
               if St = Ok then
                  if Parsed_HS.Payload.Length = 0 then
                     HS_Err := Err_Protocol_Violation;
                  end if;
                  while HS_Err = Err_No_Error and then FPos <= Parsed_HS.Payload.Length loop
                     pragma Loop_Invariant (FPos >= 1 and then FPos <= Parsed_HS.Payload.Length);
                     pragma Loop_Variant (Increases => FPos);
                     Decode_Frame_Ex
                       (Parsed_HS.Payload.Data, FPos, Parsed_HS.Payload.Length,
                        F_Info, F_Cons, F_Err, St);
                     if St /= Ok or else F_Cons = 0 then
                        HS_Err := (if F_Err /= Err_No_Error then F_Err else Err_Frame_Encoding_Error);
                        exit;
                     end if;
                     if not Is_Frame_Allowed_In_Space (F_Info.Kind, Handshake_Space)
                       or else
                         (F_Info.Kind = Ack_Frame
                          and then
                            (Conns (Idx).Next_HS_PN = 0
                             or else F_Info.Largest_Ack >= Conns (Idx).Next_HS_PN))
                     then
                        HS_Err := Err_Protocol_Violation;
                        exit;
                     end if;
                     if F_Info.Kind = Connection_Close_Frame then
                        HS_Close := True;
                     elsif F_Info.Kind = Crypto_Frame then
                        Has_Crypto := True;
                     end if;
                     exit when F_Cons > Parsed_HS.Payload.Length - FPos;
                     FPos := FPos + F_Cons;
                  end loop;

                  if HS_Err /= Err_No_Error then
                     declare
                        Out_Err : Datagram;
                     begin
                        Send_Connection_Close_1RTT
                          (Conns (Idx), HS_Err, Out_Err, St);
                        if St = Ok and then Out_Err.Length > 0 then
                           Enqueue_Checked
                             (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics,
                              From_Peer, Out_Err);
                        end if;
                     end;
                     Conns (Idx).State := Draining;
                     if Cur_Ms <= U64'Last - Cfg.App_Cfg.Drain_Period_Ms then
                        Conns (Idx).Draining_Until_Ms := Cur_Ms + Cfg.App_Cfg.Drain_Period_Ms;
                     else
                        Conns (Idx).Draining_Until_Ms := U64'Last;
                     end if;
                  elsif HS_Close then
                     Conns (Idx).State := Draining;
                     if Cur_Ms <= U64'Last - Cfg.App_Cfg.Drain_Period_Ms then
                        Conns (Idx).Draining_Until_Ms := Cur_Ms + Cfg.App_Cfg.Drain_Period_Ms;
                     else
                        Conns (Idx).Draining_Until_Ms := U64'Last;
                     end if;
                  else
                     if Has_Crypto then
                        Send_App_Control
                          (Conn              => Conns (Idx),
                           Include_Ack       => False,
                           Include_Path_Resp => False,
                           Challenge_Data    => [others => 0],
                           Include_Path_Chal => False,
                           Out_Challenge     => [others => 0],
                           Include_Max_Data  => False,
                           Out_Packet        => Out_Done,
                           Status            => St,
                           Include_Done      => True);
                        if St = Ok and then Out_Done.Length > 0 then
                           Enqueue_Checked
                             (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics,
                              From_Peer, Out_Done);
                        end if;
                     end if;
                     if Parsed_HS.Packet_Bytes > 0
                       and then Parsed_HS.Packet_Bytes < Cur.Length
                     then
                        Has_Next   := True;
                        Next_Start := Parsed_HS.Packet_Bytes + 1;
                     end if;
                  end if;
               end if;
            end;
         end if;
      end Process_Handshake_Packet;

      procedure Process_Short_1RTT_Packet
        (Cur       : Datagram;
         Count_ECN : Boolean)
      with
        Pre  => Is_Valid_Shard (S),
        Post => Is_Valid_Shard (S)
      is
         DCID    : Connection_ID := Empty_CID;
         Found   : Boolean;
         Idx     : Conn_Index;
         St      : Status_Code;
      begin
         if Cur.Length < 21 then
            return;
         end if;
         DCID.Length := 8;
         for I in 1 .. 8 loop
            pragma Loop_Invariant (DCID.Length = 8);
            DCID.Data (I) := Cur.Data (1 + I);
         end loop;

         Find_By_Local_CID_Hashed (S.Table, Conns, DCID, Found, Idx);
         if not Found then
            Find_By_Local_CID_Any (S.Table, Conns, DCID, Found, Idx);
         end if;
         if not Found then
            if Cur.Length >= 40 then
               declare
                  Prefix  : Stateless_Reset_Prefix;
                  Digest  : constant SHA256_Digest :=
                    HMAC (Cfg.Reset_Secret, DCID.Data (1 .. 8));
                  Token   : Stateless_Reset_Token;
                  Rng_St  : Status_Code;
                  Out_App : Datagram;
               begin
                  Random_Bytes_OS (Prefix, Rng_St);
                  if Rng_St = Ok then
                     for I in 1 .. 16 loop
                        Token (I) := Digest (I);
                     end loop;
                     Build_Stateless_Reset (Prefix, Token, Out_App);
                     if Out_App.Length > 0 then
                        Enqueue_Unchecked_Packet
                          (S.TX_Q, S.Pending_TX, S.Metrics, From_Peer, Out_App);
                     end if;
                     S.Metrics.Stateless_Resets :=
                       Saturating_Add (S.Metrics.Stateless_Resets, 1);
                  end if;
               end;
            end if;
            return;
         end if;

         if Conns (Idx).Active
           and then Conns (Idx).State = QUIC_Established
         then
            Server_Process_1RTT_Packet_Fast
              (Conn        => Conns (Idx),
               Pool        => S.Buf_Pool,
               From_Peer   => From_Peer,
               In_Packet   => Cur,
               Parsed      => S.Rx_Parsed,
               Ack_Scratch => S.Rx_Ack_Scratch,
               Events      => S.Rx_Events,
               Status      => St,
               Now_Ms      => Cur_Ms);

            if S.Rx_Events.Replay_Dropped then
               S.Metrics.Replay_Drops := Saturating_Add (S.Metrics.Replay_Drops, 1);
            end if;

            if St = Ok then
               if From_Peer /= Conn_Peer (Conns (Idx)) then
                  Conns (Idx).Unvalidated_Rx_Bytes :=
                    Saturating_Add (Conns (Idx).Unvalidated_Rx_Bytes, U64 (Wire.Length));
               end if;
               if Count_ECN then
                  Record_Rx_ECN (Conns (Idx), Rx_ECN);
               end if;
               if S.Rx_Events.Key_Updated then
                  S.Metrics.Key_Updates := Saturating_Add (S.Metrics.Key_Updates, 1);
               end if;

               if S.Rx_Events.Got_Proto_Error then
                  declare
                     Out_App : Datagram;
                  begin
                     Send_Connection_Close_1RTT
                       (Conns (Idx), S.Rx_Events.Proto_Error, Out_App, St);
                     if St = Ok and then Out_App.Length > 0 then
                        Enqueue_Checked
                          (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics, From_Peer, Out_App);
                     end if;
                  end;
                  Conns (Idx).State := Draining;
                  if Cur_Ms <= U64'Last - Cfg.App_Cfg.Drain_Period_Ms then
                     Conns (Idx).Draining_Until_Ms := Cur_Ms + Cfg.App_Cfg.Drain_Period_Ms;
                  else
                     Conns (Idx).Draining_Until_Ms := U64'Last;
                  end if;
               elsif S.Rx_Events.Got_Close then
                  Conns (Idx).State := Draining;
                  if Cur_Ms <= U64'Last - Cfg.App_Cfg.Drain_Period_Ms then
                     Conns (Idx).Draining_Until_Ms := Cur_Ms + Cfg.App_Cfg.Drain_Period_Ms;
                  else
                     Conns (Idx).Draining_Until_Ms := U64'Last;
                  end if;
               else
                  Conns (Idx).Last_Activity_Ms := Cur_Ms;
                  declare
                     Pending_Ack : Boolean := S.Rx_Events.Need_Ack;
                  begin
                     if Pending_Ack then
                        if Conns (Idx).Ack_Eliciting_Rx = 0 then
                           Conns (Idx).First_Unacked_Ms := Cur_Ms;
                        end if;
                        if Conns (Idx).Ack_Eliciting_Rx < 255 then
                           Conns (Idx).Ack_Eliciting_Rx :=
                             Conns (Idx).Ack_Eliciting_Rx + 1;
                        end if;
                     end if;
                     declare
                        H3_Err : U64 := 0;
                        S_Err  : U64;
                     begin
                        if S.Rx_Events.Stream_Count > 0 then
                           for S_I in 1 .. S.Rx_Events.Stream_Count loop
                              pragma Loop_Invariant
                                (Is_Valid_Shard (S)
                                 and then Conns (Idx).Active
                                 and then Conns (Idx).State = QUIC_Established);
                              Dispatch_Stream_Event
                                (Conns (Idx), S.Buf_Pool, S.WWW_Pool, S.WWW_Scratch, S.Frag_Pool,
                                 S.H3_Body_Scratch, S.Metrics, U64 (S.Table.Active_Count),
                                 S.Rx_Events.Streams (S_I), S_Err,
                                 S.Shard_ID, S.Shard_Count);
                              if S_Err /= 0 and then H3_Err = 0 then
                                 H3_Err := S_Err;
                              end if;
                           end loop;
                        end if;

                        if H3_Err = 0 then
                           declare
                              Dr_Err : U64;
                           begin
                              Drain_Conn_Pending_Rx
                                (Conns (Idx), S.Buf_Pool, S.WWW_Pool, S.WWW_Scratch, S.Frag_Pool,
                                 S.H3_Body_Scratch, S.Metrics, U64 (S.Table.Active_Count),
                                 S.Drain_Scratch, S.Shard_ID, S.Shard_Count, Dr_Err);
                              if Dr_Err /= 0 then
                                 H3_Err := Dr_Err;
                              end if;
                           end;
                        end if;

                        if H3_Err /= 0 then
                           declare
                              Out_App : Datagram;
                           begin
                              Send_App_Connection_Close_1RTT
                                (Conns (Idx), H3_Err, Out_App, St);
                              if St = Ok and then Out_App.Length > 0 then
                                 Enqueue_Checked
                                   (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics,
                                    From_Peer, Out_App);
                              end if;
                           end;
                           Conns (Idx).State := Draining;
                           if Cur_Ms <= U64'Last - Cfg.App_Cfg.Drain_Period_Ms then
                              Conns (Idx).Draining_Until_Ms := Cur_Ms + Cfg.App_Cfg.Drain_Period_Ms;
                           else
                              Conns (Idx).Draining_Until_Ms := U64'Last;
                           end if;
                           return;
                        end if;
                     end;

                     if S.Rx_Events.Has_Datagram
                       and then Conns (Idx).Peer_Params.Max_Datagram_Frame_Size > 0
                       and then S.Rx_Events.Datagram_Data.Length <= Max_Datagram_Size - 64
                     then
                        declare
                           DG_Out : Datagram;
                           DG_St  : Status_Code;
                        begin
                           Send_App_Datagram
                             (Conn       => Conns (Idx),
                              Data       =>
                                S.Rx_Events.Datagram_Data.Data
                                  (1 .. S.Rx_Events.Datagram_Data.Length),
                              Out_Packet => DG_Out,
                              Status     => DG_St);
                           if DG_St = Ok and then DG_Out.Length > 0 then
                              Enqueue_Checked
                                (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics,
                                 From_Peer, DG_Out);
                           end if;
                        end;
                     end if;

                     if S.Rx_Events.Need_Path_Challenge or else S.Rx_Events.Got_Path_Challenge then
                        declare
                           Send_Chal : Boolean := False;
                           New_Chal  : Challenge_Bytes := [others => 0];
                           Rng_St    : Status_Code;
                           Out_App   : Datagram;
                        begin
                           if S.Rx_Events.Need_Path_Challenge then
                              Random_Bytes_OS (New_Chal, Rng_St);
                              if Rng_St = Ok then
                                 Conns (Idx).Pending_Peer_Data     := From_Endpoint (From_Peer);
                                 Conns (Idx).Pending_Challenge     := New_Chal;
                                 Conns (Idx).Has_Pending_Challenge := True;
                                 Send_Chal := True;
                              end if;
                           end if;
                           if S.Rx_Events.Got_Path_Challenge or else Send_Chal then
                              Send_App_Control
                                (Conn              => Conns (Idx),
                                 Include_Ack       => Pending_Ack,
                                 Include_Path_Resp => S.Rx_Events.Got_Path_Challenge,
                                 Challenge_Data    => S.Rx_Events.Challenge_Data,
                                 Include_Path_Chal => Send_Chal,
                                 Out_Challenge     => New_Chal,
                                 Include_Max_Data  => S.Rx_Events.Need_Max_Data,
                                 Out_Packet        => Out_App,
                                 Status            => St,
                                 Pad_Path_Validation =>
                                   Can_Send_To_Peer (Conns (Idx), From_Peer, Min_QUIC_Initial_Size));
                              if St = Ok and then Out_App.Length > 0 then
                                 Enqueue_Checked
                                   (Conns (Idx), S.TX_Q, S.Pending_TX, S.Metrics,
                                    From_Peer, Out_App);
                                 Pending_Ack := False;
                              end if;
                           end if;
                        end;
                     end if;

                     Mark_Dirty (S, Idx, Pending_Ack, S.Rx_Events.Need_Max_Data);
                  end;
               end if;
            end if;
         end if;
      end Process_Short_1RTT_Packet;

      procedure Process_Packet
        (Cur        : Datagram;
         Count_ECN  : Boolean;
         Has_Next   : out Boolean;
         Next_Start : out Positive)
      with
        Pre  => Cfg.TLS_Cfg.Cert_Len > 0
          and then Cfg.TLS_Cfg.Cert_Len <= App_Max_Cert_Size
          and then Is_Valid_Server_Config (Cfg.App_Cfg)
          and then Cur.Length >= 10
          and then Is_Valid_Shard (S),
        Post => Is_Valid_Shard (S)
          and then (if Has_Next then Next_Start <= Cur.Length)
      is
         LH      : Long_Header_Info;
         LH_Cons : Natural;
         St      : Status_Code;
      begin
         Has_Next   := False;
         Next_Start := 1;
         if (Cur.Data (1) and 16#80#) /= 0 then
            Decode_Long_Header_Greased (Cur.Data, 1, Cur.Length, LH, LH_Cons, St);
            if St /= Ok then
               return;
            end if;

            if LH.Version /= 0 and then not Is_Supported_QUIC_Version (LH.Version) then
               if Cur.Length >= Min_QUIC_Initial_Size then
                  declare
                     Out_Init : Datagram;
                  begin
                     Build_Version_Negotiation (LH.DCID, LH.SCID, Out_Init);
                     if Out_Init.Length > 0 then
                        Enqueue_Unchecked_Packet
                          (S.TX_Q, S.Pending_TX, S.Metrics, From_Peer, Out_Init);
                     end if;
                     S.Metrics.Version_Negs := Saturating_Add (S.Metrics.Version_Negs, 1);
                  end;
               end if;
               return;
            end if;

            if LH.Packet_Type = Initial then
               --  RFC 9000 §14.1 applies to the original UDP datagram, including
               --  when Cur is a slice taken while processing coalesced packets.
               if Wire.Length >= Min_QUIC_Initial_Size then
                  Process_Initial_Packet (Cur, Count_ECN, LH, LH_Cons, Has_Next, Next_Start);
               end if;
            elsif LH.Packet_Type = Zero_RTT then
               Process_Zero_RTT_Packet (Cur, Count_ECN, LH, Has_Next, Next_Start);
            elsif LH.Packet_Type = Handshake then
               Process_Handshake_Packet (Cur, LH, Has_Next, Next_Start);
            end if;
         else
            Process_Short_1RTT_Packet (Cur, Count_ECN);
         end if;
      end Process_Packet;

      Has_Next   : Boolean;
      Next_Start : Positive;
   begin
      S.Metrics.Packets_Rx := Saturating_Add (S.Metrics.Packets_Rx, 1);
      if Wire.Length < 10 then
         return;
      end if;

      Process_Packet (Wire, True, Has_Next, Next_Start);
      if not Has_Next then
         return;
      end if;

      declare
         Cur      : Datagram;
         Next_Cur : Datagram;
      begin
         Slice_Datagram (Wire, Next_Start, Cur);
         for Coalesced in 2 .. 4 loop
            pragma Loop_Invariant (Is_Valid_Shard (S));
            exit when Cur.Length < 10;
            Process_Packet (Cur, False, Has_Next, Next_Start);
            exit when not Has_Next;
            Slice_Datagram (Cur, Next_Start, Next_Cur);
            Cur := Next_Cur;
         end loop;
      end;
      Sync_Shard_Metrics (S);
   end Handle_Datagram;

   procedure Flush_One_Dirty_Conn
     (Conn          : in out QUIC_Connection;
      Pool          : in out Stream_Buf_Pool;
      WWW_Pool      : in out WWW_Download_Array;
      WWW_Scratch   : in out WWW_Chunk_Buffer;
      Frag_Pool     : in out H3_Frag_Array;
      Body_Scratch  : in out Datagram_Buffer;
      Active_Conns  : U64;
      Drain_Scratch : in out Received_Stream_Chunk;
      Tx_Scratch    : in out Datagram_Buffer;
      TX_Q          : in out TX_Batch_Array;
      Batch_N       : in out TX_Batch_Count;
      Metrics       : in out Server_Metrics;
      Init_Ack      : Boolean;
      Need_MD       : Boolean;
      Cur_Ms        : U64;
      Fatal_Err     : out U64;
      Shard_ID      : Worker_Count_Val := 0;
      Shard_Count   : Worker_Count_Val := 0)
      with
        Global => (In_Out => Network),
        Pre    => Is_Valid_Pool (Pool)
          and then Conn.Active
          and then Conn.State = QUIC_Established
          and then (for all J in 1 .. Batch_N => TX_Q (J).Pkt.Length > 0),
        Post   => Is_Valid_Pool (Pool)
          and then Conn.Active
          and then Conn.State = QUIC_Established
          and then (for all J in 1 .. Batch_N => TX_Q (J).Pkt.Length > 0)
      is
         Need_Ack : Boolean := Init_Ack;
         Flushed  : Boolean;
         Peer_EP  : constant Endpoint := Conn_Peer (Conn);
      begin
         Drain_Conn_Pending_Rx
           (Conn, Pool, WWW_Pool, WWW_Scratch, Frag_Pool, Body_Scratch, Metrics, Active_Conns,
            Drain_Scratch, Shard_ID, Shard_Count, Fatal_Err);
         if Fatal_Err /= 0 then
            return;
         end if;
         Reconcile_Quiescent_Tx_Acked (Conn, Pool);
         Pump_H3_Static_Downloads (Conn, Pool, WWW_Pool, WWW_Scratch, Metrics);
         Sparquic.Stream.Ensure_Valid_Manager (Conn.Streams);
         for Burst in 1 .. 128 loop
            pragma Loop_Invariant
              (Is_Valid_Pool (Pool)
               and then Conn.Active
               and then Conn.State = QUIC_Established
               and then Sparquic.Stream.Is_Valid_Manager (Conn.Streams)
               and then (for all J in 1 .. Batch_N => TX_Q (J).Pkt.Length > 0));
         if Batch_N = Max_TX_Batch then
            Flush_TX_Batch (TX_Q, Metrics, Batch_N);
            Batch_N := 0;
         end if;
         Flush_Next_App_Tx_Fast
           (Conn, Pool, Need_Ack, Cur_Ms, Tx_Scratch, TX_Q (Batch_N + 1).Pkt, Flushed);
         exit when not Flushed;
         if TX_Q (Batch_N + 1).Pkt.Length > 0 then
            if Can_Send_To_Peer (Conn, Peer_EP, TX_Q (Batch_N + 1).Pkt.Length) then
               Batch_N := Batch_N + 1;
               TX_Q (Batch_N).Dest   := Peer_EP;
               TX_Q (Batch_N).Tx_ECN := Current_Tx_ECN (Conn);
               Conn.Bytes_Sent :=
                 Saturating_Add (Conn.Bytes_Sent, U64 (TX_Q (Batch_N).Pkt.Length));
            end if;
         end if;
      end loop;
      pragma Assert (for all J in 1 .. Batch_N => TX_Q (J).Pkt.Length > 0);

      --  RFC 9000 §13.2.1 & RFC 9002 §7: Adaptive delayed ACK coalescing:
      --  piggyback onto outbound STREAM frames when possible, else coalesce standalone ACKs.
      declare
         Ack_Delay_Ms : constant U64 :=
           (if Conn.Rec.RTT.Has_Sample
            then U64'Min (20, Conn.Rec.RTT.Min_RTT_Ms / 4)
            else 0);
      begin
         if not Need_Ack and then Init_Ack then
            Conn.Ack_Eliciting_Rx := 0;
            Conn.First_Unacked_Ms := 0;
         elsif Need_MD
           or else
             (Need_Ack
              and then
                (Conn.Ack_Eliciting_Rx >= 2
                 or else Ack_Delay_Ms = 0
                 or else (Cur_Ms >= Conn.First_Unacked_Ms
                          and then Cur_Ms - Conn.First_Unacked_Ms >= Ack_Delay_Ms)))
         then
            declare
               Ctrl_Pkt : Datagram;
               Ctrl_St  : Status_Code;
            begin
               Send_App_Control
                 (Conn              => Conn,
                  Include_Ack       => Need_Ack or else Conn.Ack_Eliciting_Rx > 0,
                  Include_Path_Resp => False,
                  Challenge_Data    => [others => 0],
                  Include_Max_Data  => Need_MD,
                  Out_Packet        => Ctrl_Pkt,
                  Status            => Ctrl_St);
               if Ctrl_St = Ok and then Ctrl_Pkt.Length > 0 then
                  Queue_Checked (Conn, TX_Q, Metrics, Peer_EP, Ctrl_Pkt, Batch_N);
                  Conn.Ack_Eliciting_Rx := 0;
                  Conn.First_Unacked_Ms := 0;
               end if;
            end;
         end if;
      end;
      pragma Assert (for all J in 1 .. Batch_N => TX_Q (J).Pkt.Length > 0);

      if Conn.Rec.Packets_Acked >= 1
        and then Conn.MTU_Probe_Stage < 2
        and then not Conn.MTU_Probe_In_Flight
      then
         declare
            MTU_Probe : Datagram;
            MTU_Sent  : Boolean;
         begin
            Maybe_Build_MTU_Probe (Conn, Cur_Ms, MTU_Probe, MTU_Sent);
            if MTU_Sent and then MTU_Probe.Length > 0 then
               Queue_Checked (Conn, TX_Q, Metrics, Peer_EP, MTU_Probe, Batch_N);
            end if;
         end;
      end if;
      pragma Assert (for all J in 1 .. Batch_N => TX_Q (J).Pkt.Length > 0);
   end Flush_One_Dirty_Conn;

   procedure Flush_Dirty
     (S      : in out Shard_State;
      Conns  : in out Conn_Array;
      Cur_Ms : U64)
   is
      N       : constant Dirty_Count_Type := S.Dirty_Count;
      Batch_N : TX_Batch_Count := 0;
   begin
      if S.Pending_TX > 0
        and then (for all J in 1 .. S.Pending_TX => S.TX_Q (J).Pkt.Length > 0)
      then
         Batch_N := S.Pending_TX;
      end if;
      S.Pending_TX := 0;

      for D in 1 .. N loop
         pragma Loop_Invariant
           (Is_Valid_Shard (S)
            and then (for all J in 1 .. Batch_N => S.TX_Q (J).Pkt.Length > 0));
         declare
            Raw_Idx : constant Dirty_Slot_Val := S.Dirty_List (D);
         begin
            if Raw_Idx in 1 .. S.Table.High_Water then
               declare
                  S_Idx    : constant Conn_Index := Conn_Index (Raw_Idx);
                  Need_Ack : constant Boolean := S.Dirty_Ack (S_Idx);
                  Need_MD  : constant Boolean := S.Dirty_MaxD (S_Idx);
                  Fat_Err  : U64;
               begin
                  S.Dirty_Mark (S_Idx) := False;
                  S.Dirty_Ack  (S_Idx) := False;
                  S.Dirty_MaxD (S_Idx) := False;
                  if Conns (S_Idx).Active
                    and then Conns (S_Idx).State = QUIC_Established
                  then
                     Flush_One_Dirty_Conn
                       (Conns (S_Idx), S.Buf_Pool, S.WWW_Pool, S.WWW_Scratch, S.Frag_Pool,
                        S.H3_Body_Scratch, U64 (S.Table.Active_Count),
                        S.Drain_Scratch, S.Tx_Scratch,
                        S.TX_Q, Batch_N, S.Metrics, Need_Ack, Need_MD, Cur_Ms,
                        Fat_Err, S.Shard_ID, S.Shard_Count);
                     if Fat_Err /= 0 then
                        declare
                           Err_Pkt : Datagram;
                           Err_St  : Status_Code;
                           Dst_EP  : constant Endpoint := Conn_Peer (Conns (S_Idx));
                        begin
                           Send_App_Connection_Close_1RTT
                             (Conns (S_Idx), Fat_Err, Err_Pkt, Err_St);
                           if Err_St = Ok and then Err_Pkt.Length > 0 then
                              Queue_Checked
                                (Conns (S_Idx), S.TX_Q, S.Metrics, Dst_EP, Err_Pkt, Batch_N);
                           end if;
                        end;
                        Conns (S_Idx).State := Draining;
                        if Cur_Ms <= U64'Last - Default_Server_App_Config.Drain_Period_Ms then
                           Conns (S_Idx).Draining_Until_Ms :=
                             Cur_Ms + Default_Server_App_Config.Drain_Period_Ms;
                        else
                           Conns (S_Idx).Draining_Until_Ms := U64'Last;
                        end if;
                     end if;
                  end if;
               end;
            end if;
         end;
      end loop;
      Flush_TX_Batch (S.TX_Q, S.Metrics, Batch_N);
      S.Dirty_Count := 0;
      Sync_Shard_Metrics (S);
   end Flush_Dirty;

   function Idle_Expired
     (Conn : QUIC_Connection; Now_Ms, Configured_Ms : U64) return Boolean
   is
      RTT : constant Recovery.RTT_State :=
        (Conn.Rec.RTT with delta
         Smoothed_RTT_Ms => U64'Min (Conn.Rec.RTT.Smoothed_RTT_Ms, Max_RTT_Ms),
         RTT_Var_Ms      => U64'Min (Conn.Rec.RTT.RTT_Var_Ms, Max_RTT_Ms));
      Established : constant Boolean := Conn.State = QUIC_Established;
      Negotiated  : constant Boolean := Established or else Conn.State = QUIC_Handshake;
      Current_PTO : constant U64 := Recovery.Compute_PTO_Ms
        (RTT, (if Established then U64'Min (Conn.Peer_Params.Max_Ack_Delay_Ms, Max_RTT_Ms)
               else 0), Conn.Rec.PTO_Count);
      Idle_Limit  : constant U64 := Recovery.Effective_Idle_Timeout_Ms
        ((if Negotiated then Conn.Local_Params.Max_Idle_Timeout else Configured_Ms),
         (if Negotiated then Conn.Peer_Params.Max_Idle_Timeout else 0),
         Current_PTO);
   begin
      return Idle_Limit /= 0
        and then Now_Ms >= Conn.Last_Activity_Ms
        and then Now_Ms - Conn.Last_Activity_Ms >= Idle_Limit;
   end Idle_Expired;

   procedure Tick_Connections
     (S       : in out Shard_State;
      Conns   : in out Conn_Array;
      Cur_Ms  : U64;
      App_Cfg : Server_App_Config := Default_Server_App_Config)
   is
      PTO_Delay : U64;
      A         : Natural := S.Table.Active_Count;
      Cand_Raw  : Conn_Slot_Val;
      I         : Conn_Index;
   begin
      if Cur_Ms <= S.Last_Tick_Ms
        or else (Cur_Ms - S.Last_Tick_Ms < 10 and then Active_HS_Count (S.HS) = 0)
      then
         if S.Pending_TX > 0 then
            Flush_Pending_TX_Q (S.TX_Q, S.Pending_TX, S.Metrics);
         end if;
         return;
      end if;
      S.Last_Tick_Ms := Cur_Ms;

      while A >= 1 loop
         pragma Loop_Invariant (A <= S.Table.Active_Count and then Is_Valid_Shard (S));
         pragma Loop_Variant (Decreases => A);
         Cand_Raw := S.Table.Active_List (A);
         if Cand_Raw in 1 .. S.Table.High_Water then
            I := Conn_Index (Cand_Raw);
            if Conns (I).Active then
            if Conns (I).State = Draining then
               if Cur_Ms >= Conns (I).Draining_Until_Ms then
                  Release_Conn_Slot (S, Conns, I);
               end if;

            elsif Idle_Expired (Conns (I), Cur_Ms, App_Cfg.Idle_Timeout_Ms) then
               Release_Conn_Slot (S, Conns, I);

            elsif Conns (I).State = QUIC_Handshake
              or else
                (Conns (I).State = QUIC_Initial
                 and then Has_Saved_Init_Flight (S.HS, I))
            then
               if Conns (I).HS_Retries >= App_Cfg.Max_Handshake_Retries then
                  if Cur_Ms >= Conns (I).Last_HS_Sent_Ms
                    and then Cur_Ms - Conns (I).Last_HS_Sent_Ms >= Base_PTO_Ms
                  then
                     Release_Conn_Slot (S, Conns, I);
                  end if;
               else
                  PTO_Delay := Base_PTO_Ms * (2 ** Conns (I).HS_Retries);
                  if Cur_Ms >= Conns (I).Last_HS_Sent_Ms
                    and then Cur_Ms - Conns (I).Last_HS_Sent_Ms >= PTO_Delay
                  then
                     declare
                        Flight : constant Saved_HS_Flight := Get_Flight (S.HS, I);
                        Dst    : constant Endpoint        := Conn_Peer (Conns (I));
                     begin
                        if Flight.Init.Length > 0 then
                           Send_Server_HS_Flight
                             (Conns (I), S.TX_Q, S.Pending_TX, S.Metrics, Dst,
                              Flight.Init, Flight.HS_1, Flight.HS_2, Flight.HS_3, Flight.HS_4,
                              Get_Initial_Continuation (S.HS, I));
                        end if;
                     end;
                     Conns (I).Last_HS_Sent_Ms := Cur_Ms;
                     Conns (I).HS_Retries      := Conns (I).HS_Retries + 1;
                     S.Metrics.PTO_Retransmits := Saturating_Add (S.Metrics.PTO_Retransmits, 1);
                  end if;
               end if;

            elsif Conns (I).State = QUIC_Established then
               if Conns (I).Rec.PTO_Count >= 4
                 and then Cur_Ms >= Conns (I).Last_Activity_Ms
                 and then Cur_Ms - Conns (I).Last_Activity_Ms >= 2_000
               then
                  Release_Conn_Slot (S, Conns, I);
               elsif Conns (I).Rec.Bytes_In_Flight > 0
                 or else Sparquic.Stream.Has_Pending_Tx (Conns (I).Streams)
                 or else Sparquic.Stream.Has_Pending_Rx (Conns (I).Streams)
                 or else (Conns (I).Ack_Eliciting_Rx > 0
                          and then Cur_Ms >= Conns (I).First_Unacked_Ms
                          and then Cur_Ms - Conns (I).First_Unacked_Ms >= 20)
               then
                  declare
                     Probe_Pkt : Datagram;
                     Fired     : Boolean;
                     Dummy_Ack : Boolean := (Conns (I).Ack_Eliciting_Rx > 0);
                     Flushed   : Boolean;
                     Dst       : constant Endpoint := Conn_Peer (Conns (I));
                     Dr_Err    : U64;
                  begin
                     Drain_Conn_Pending_Rx
                       (Conns (I), S.Buf_Pool, S.WWW_Pool, S.WWW_Scratch, S.Frag_Pool,
                        S.H3_Body_Scratch, S.Metrics, U64 (S.Table.Active_Count),
                        S.Drain_Scratch, S.Shard_ID, S.Shard_Count, Dr_Err);
                     if Dr_Err /= 0 then
                        declare
                           Err_Pkt : Datagram;
                           Err_St  : Status_Code;
                        begin
                           Send_App_Connection_Close_1RTT
                             (Conns (I), Dr_Err, Err_Pkt, Err_St);
                           if Err_St = Ok and then Err_Pkt.Length > 0 then
                              Enqueue_Checked
                                (Conns (I), S.TX_Q, S.Pending_TX, S.Metrics, Dst, Err_Pkt);
                           end if;
                        end;
                        Conns (I).State := Draining;
                        if Cur_Ms <= U64'Last - App_Cfg.Drain_Period_Ms then
                           Conns (I).Draining_Until_Ms := Cur_Ms + App_Cfg.Drain_Period_Ms;
                        else
                           Conns (I).Draining_Until_Ms := U64'Last;
                        end if;
                     else
                        Reconcile_Quiescent_Tx_Acked (Conns (I), S.Buf_Pool);
                        Pump_H3_Static_Downloads
                          (Conns (I), S.Buf_Pool, S.WWW_Pool, S.WWW_Scratch, S.Metrics);
                        if Conns (I).Rec.Bytes_In_Flight > 0 then
                           Handle_App_PTO (Conns (I), S.Buf_Pool, Cur_Ms, Probe_Pkt, Fired);
                           if Fired and then Probe_Pkt.Length > 0 then
                              Enqueue_Checked
                                (Conns (I), S.TX_Q, S.Pending_TX, S.Metrics, Dst, Probe_Pkt);
                              S.Metrics.PTO_Retransmits :=
                                Saturating_Add (S.Metrics.PTO_Retransmits, 1);
                           end if;
                        end if;

                        Sparquic.Stream.Ensure_Valid_Manager (Conns (I).Streams);
                        for Burst in 1 .. 64 loop
                           pragma Loop_Invariant
                             (Is_Valid_Shard (S)
                              and then Conns (I).Active
                              and then Conns (I).State = QUIC_Established
                              and then Sparquic.Stream.Is_Valid_Manager (Conns (I).Streams));
                           Flush_Next_App_Tx_Fast
                             (Conns (I), S.Buf_Pool, Dummy_Ack, Cur_Ms, S.Tx_Scratch, Probe_Pkt, Flushed);
                           exit when not Flushed;
                           Enqueue_Checked
                             (Conns (I), S.TX_Q, S.Pending_TX, S.Metrics, Dst, Probe_Pkt);
                        end loop;

                        if not Dummy_Ack then
                           Conns (I).Ack_Eliciting_Rx := 0;
                           Conns (I).First_Unacked_Ms := 0;
                        elsif Conns (I).Ack_Eliciting_Rx > 0
                          and then Cur_Ms >= Conns (I).First_Unacked_Ms
                          and then Cur_Ms - Conns (I).First_Unacked_Ms >= 20
                        then
                        declare
                           Dly_Pkt : Datagram;
                           Dly_St  : Status_Code;
                        begin
                           Send_App_Control
                             (Conn              => Conns (I),
                              Include_Ack       => True,
                              Include_Path_Resp => False,
                              Challenge_Data    => [others => 0],
                              Include_Max_Data  => False,
                              Out_Packet        => Dly_Pkt,
                              Status            => Dly_St);
                           if Dly_St = Ok and then Dly_Pkt.Length > 0 then
                              Enqueue_Checked
                                (Conns (I), S.TX_Q, S.Pending_TX, S.Metrics, Dst, Dly_Pkt);
                              Conns (I).Ack_Eliciting_Rx := 0;
                              Conns (I).First_Unacked_Ms := 0;
                           end if;
                        end;
                        end if;
                     end if;
                  end;
               end if;
            end if;
         end if;
         end if;
         A := A - 1;
      end loop;
      if S.Pending_TX > 0 then
         Flush_Pending_TX_Q (S.TX_Q, S.Pending_TX, S.Metrics);
      end if;
      Sync_Shard_Metrics (S);
   end Tick_Connections;

   function Has_Active_Sessions
     (S     : Shard_State;
      Conns : Conn_Array) return Boolean
   is
      Cand_Raw : Conn_Slot_Val;
      I        : Conn_Index;
   begin
      for A in 1 .. S.Table.Active_Count loop
         pragma Loop_Invariant (Is_Valid_Shard (S));
         Cand_Raw := S.Table.Active_List (A);
         if Cand_Raw in 1 .. S.Table.High_Water then
            I := Conn_Index (Cand_Raw);
            if Conns (I).Active
              and then (Conns (I).State = QUIC_Initial
                        or else Conns (I).State = QUIC_Handshake
                        or else Conns (I).State = QUIC_Established)
            then
               return True;
            end if;
         end if;
      end loop;
      return False;
   end Has_Active_Sessions;

   procedure Send_Shutdown_Goaway
     (S      : in out Shard_State;
      Conns  : in out Conn_Array;
      Cur_Ms : U64)
   is
      GA_Pkt   : Datagram;
      A        : Natural := S.Table.Active_Count;
      Cand_Raw : Conn_Slot_Val;
      I        : Conn_Index;
   begin
      S.Reject_New_Conns := True;
      if S.Pending_TX > 0 then
         Flush_Pending_TX_Q (S.TX_Q, S.Pending_TX, S.Metrics);
      end if;

      while A >= 1 loop
         pragma Loop_Invariant (A <= S.Table.Active_Count and then Is_Valid_Shard (S));
         pragma Loop_Variant (Decreases => A);
         Cand_Raw := S.Table.Active_List (A);
         I := (if Cand_Raw in Conn_Index then Conn_Index (Cand_Raw) else 1);
         if Cand_Raw in 1 .. S.Table.High_Water
           and then Conns (I).Active
           and then Conns (I).State = QUIC_Established
           and then Conns (I).Negotiated_Proto = ALPN_H3
         then
            declare
               GA_Buf  : Byte_Array (1 .. 16);
               GA_Len  : Natural;
               GA_St   : Status_Code;
               Last_ID : constant VarInt_Value :=
                 (if Conns (I).Streams.Highest_Peer_Bidi_Count <= Max_VarInt / 4
                  then Conns (I).Streams.Highest_Peer_Bidi_Count * 4
                  else Max_VarInt);
               Q_St    : Status_Code;
               Dummy_A : Boolean := False;
               Flushed : Boolean;
            begin
               Encode_Goaway_Frame (Last_ID, GA_Buf, GA_Len, GA_St);
               if GA_St = Ok and then GA_Len > 0 then
                  Queue_App_Stream
                    (Conns (I), S.Buf_Pool, 3, GA_Buf (1 .. GA_Len), False, Q_St);
                  if Q_St = Ok then
                     Sparquic.Stream.Ensure_Valid_Manager (Conns (I).Streams);
                     Flush_Next_App_Tx_Fast
                       (Conns (I), S.Buf_Pool, Dummy_A, Cur_Ms,
                        S.Tx_Scratch, GA_Pkt, Flushed);
                     if Flushed and then GA_Pkt.Length > 0 then
                        Enqueue_Checked
                          (Conns (I), S.TX_Q, S.Pending_TX, S.Metrics,
                           Conn_Peer (Conns (I)), GA_Pkt);
                     end if;
                  end if;
               end if;
            end;
         end if;
         A := A - 1;
      end loop;

      if S.Pending_TX > 0 then
         Flush_Pending_TX_Q (S.TX_Q, S.Pending_TX, S.Metrics);
      end if;
      Sync_Shard_Metrics (S);
   end Send_Shutdown_Goaway;

   procedure Begin_Graceful_Shutdown
     (S        : in out Shard_State;
      Conns    : in out Conn_Array;
      Cur_Ms   : U64;
      Drain_Ms : U64)
   is
      Close_Pkt : Datagram;
      GA_Pkt    : Datagram;
      St        : Status_Code;
      A         : Natural := S.Table.Active_Count;
      Cand_Raw  : Conn_Slot_Val;
      I         : Conn_Index;
   begin
      if S.Pending_TX > 0 then
         Flush_Pending_TX_Q (S.TX_Q, S.Pending_TX, S.Metrics);
      end if;

      while A >= 1 loop
         pragma Loop_Invariant (A <= S.Table.Active_Count and then Is_Valid_Shard (S));
         pragma Loop_Variant (Decreases => A);
         Cand_Raw := S.Table.Active_List (A);
         I := (if Cand_Raw in Conn_Index then Conn_Index (Cand_Raw) else 1);
         if Cand_Raw in 1 .. S.Table.High_Water
           and then Conns (I).Active
           and then Conns (I).State = QUIC_Established
         then
            if not S.Reject_New_Conns
              and then Conns (I).Negotiated_Proto = ALPN_H3
            then
               declare
                  GA_Buf  : Byte_Array (1 .. 16);
                  GA_Len  : Natural;
                  GA_St   : Status_Code;
                  Last_ID : constant VarInt_Value :=
                    (if Conns (I).Streams.Highest_Peer_Bidi_Count <= Max_VarInt / 4
                     then Conns (I).Streams.Highest_Peer_Bidi_Count * 4
                     else Max_VarInt);
                  Q_St    : Status_Code;
                  Dummy_A : Boolean := False;
                  Flushed : Boolean;
               begin
                  Encode_Goaway_Frame (Last_ID, GA_Buf, GA_Len, GA_St);
                  if GA_St = Ok and then GA_Len > 0 then
                     Queue_App_Stream
                        (Conns (I), S.Buf_Pool, 3, GA_Buf (1 .. GA_Len), False, Q_St);
                     if Q_St = Ok then
                        Sparquic.Stream.Ensure_Valid_Manager (Conns (I).Streams);
                        for Flush_Step in 1 .. 8 loop
                           pragma Loop_Invariant
                             (Is_Valid_Shard (S)
                              and then Conns (I).Active
                              and then Conns (I).State = QUIC_Established
                              and then Sparquic.Stream.Is_Valid_Manager (Conns (I).Streams));
                           Flush_Next_App_Tx_Fast
                             (Conns (I), S.Buf_Pool, Dummy_A, Cur_Ms,
                              S.Tx_Scratch, GA_Pkt, Flushed);
                           exit when not Flushed;
                           if GA_Pkt.Length > 0 then
                              Send_Packet (S.Metrics, Conn_Peer (Conns (I)), GA_Pkt);
                           end if;
                        end loop;
                     end if;
                  end if;
               end;
            end if;

            Build_Graceful_Close (Conns (I), Close_Pkt, St);
            if St = Ok and then Close_Pkt.Length > 0 then
               Send_Packet (S.Metrics, Conn_Peer (Conns (I)), Close_Pkt);
            end if;
            Conns (I).State := Draining;
            if Cur_Ms <= U64'Last - Drain_Ms then
               Conns (I).Draining_Until_Ms := Cur_Ms + Drain_Ms;
            else
               Conns (I).Draining_Until_Ms := U64'Last;
            end if;
         end if;
         A := A - 1;
      end loop;
      S.Reject_New_Conns := True;
      Sync_Shard_Metrics (S);
   end Begin_Graceful_Shutdown;

   procedure Close_Shard
     (S     : in out Shard_State;
      Conns : in out Conn_Array) is
      Close_Pkt : Datagram;
      GA_Pkt    : Datagram;
      St        : Status_Code;
      A         : Natural := S.Table.Active_Count;
      Cand_Raw  : Conn_Slot_Val;
      I         : Conn_Index;
   begin
      while A >= 1 loop
         pragma Loop_Invariant (A <= S.Table.Active_Count and then Is_Valid_Shard (S));
         pragma Loop_Variant (Decreases => A);
         Cand_Raw := S.Table.Active_List (A);
         I := (if Cand_Raw in Conn_Index then Conn_Index (Cand_Raw) else 1);
         if Cand_Raw in 1 .. S.Table.High_Water and then Conns (I).Active and then Conns (I).State = QUIC_Established then
            --  RFC 9114 Section 5.2: emit HTTP/3 GOAWAY on server Control Stream (3) before close
            if not S.Reject_New_Conns and then Conns (I).Negotiated_Proto = ALPN_H3 then
               declare
                  GA_Buf  : Byte_Array (1 .. 16);
                  GA_Len  : Natural;
                  GA_St   : Status_Code;
                  Last_ID : constant VarInt_Value :=
                    (if Conns (I).Streams.Highest_Peer_Bidi_Count <= Max_VarInt / 4
                     then Conns (I).Streams.Highest_Peer_Bidi_Count * 4
                     else Max_VarInt);
                  Q_St    : Status_Code;
                  Dummy_A : Boolean := False;
                  Flushed : Boolean;
               begin
                  Encode_Goaway_Frame (Last_ID, GA_Buf, GA_Len, GA_St);
                  if GA_St = Ok and then GA_Len > 0 then
                     Queue_App_Stream
                       (Conns (I), S.Buf_Pool, 3, GA_Buf (1 .. GA_Len), False, Q_St);
                     if Q_St = Ok then
                        Sparquic.Stream.Ensure_Valid_Manager (Conns (I).Streams);
                        Flush_Next_App_Tx_Fast
                          (Conns (I), S.Buf_Pool, Dummy_A, S.Last_Tick_Ms,
                           S.Tx_Scratch, GA_Pkt, Flushed);
                        if Flushed and then GA_Pkt.Length > 0 then
                           Send_Packet (S.Metrics, Conn_Peer (Conns (I)), GA_Pkt);
                        end if;
                     end if;
                  end if;
               end;
            end if;

            Build_Graceful_Close (Conns (I), Close_Pkt, St);
            if St = Ok and then Close_Pkt.Length > 0 then
               Send_Packet (S.Metrics, Conn_Peer (Conns (I)), Close_Pkt);
            end if;
         end if;
         if Cand_Raw in 1 .. S.Table.High_Water and then Conns (I).Active then
            Release_Conn_Slot (S, Conns, I);
         end if;
         A := A - 1;
      end loop;
      Sync_Shard_Metrics (S);
   end Close_Shard;

   procedure Reload_TLS_Certs
     (TLS_Cfg : in out Server_TLS_Config;
      Ok      : out Boolean)
   is
      Next_Cfg  : Server_TLS_Config;
      Has_Cert  : constant Boolean := CLI_Has_Cert;
      Has_Key   : constant Boolean := CLI_Has_Key;
      Has_CA    : constant Boolean := CLI_Has_Client_CA;
      Has_OCSP  : constant Boolean := CLI_Has_OCSP;
      Dev_Cert  : constant Boolean := CLI_Dev_Cert;
      SNI_Total : constant Natural := CLI_SNI_Count;
      Ext_Cert  : Cert_Buffer;
      Ext_Len   : Natural;
      Cert_Ok   : Boolean;
      Ext_Seed  : Byte_Array (1 .. 32);
      Ext_RSA   : RSA_Key_Buffer;
      RSA_Len   : Natural;
      Key_Kind  : Natural;
      Key_Ok    : Boolean;
      OCSP_B    : OCSP_Buffer;
      OCSP_L    : Natural;
      OCSP_Ok   : Boolean;
      CA_B      : CA_Cert_Buffer;
      CA_L      : Natural;
      CA_Ok     : Boolean;
   begin
      Ok := False;

      if CLI_Use_P256 then
         Next_Cfg := Default_P256_Server_TLS_Config;
      else
         Next_Cfg := Default_Server_TLS_Config;
      end if;

      Next_Cfg.Require_Hybrid_KEX := CLI_Require_Hybrid_KEX;
      if Next_Cfg.Require_Hybrid_KEX and then not MLKEM768_Available then
         return;
      end if;

      if Has_Cert or else Has_Key then
         if not (Has_Cert and then Has_Key) then
            return;
         end if;
         Load_External_Cert (Ext_Cert, Ext_Len, Cert_Ok);
         Load_External_Any_Key (Ext_Seed, Ext_RSA, RSA_Len, Key_Kind, Key_Ok);
         if not Cert_Ok
           or else not Key_Ok
           or else Ext_Len not in 1 .. App_Max_Cert_Size
           or else RSA_Len > Ext_RSA'Length
         then
            return;
         end if;
         declare
            Eff_Kind : constant Natural :=
              (if Key_Kind = 3 then 3
               elsif Key_Kind = 2 or else Cert_Is_ECDSA_P256 (Ext_Cert (1 .. Ext_Len)) then 2
               else 1);
         begin
            if (Eff_Kind = 3 and then RSA_Len = 0)
              or else not Validate_Server_Cert_And_Key
                (Cert_DER => Ext_Cert (1 .. Ext_Len),
                 Key_Kind => Eff_Kind,
                 Seed32   => Ext_Seed,
                 RSA_DER  => Ext_RSA,
                 RSA_Len  => RSA_Len)
            then
               return;
            end if;
            Next_Cfg.Cert_DER := Ext_Cert;
            Next_Cfg.Cert_Len := Ext_Len;
            if Eff_Kind = 3 then
               Next_Cfg.Scheme      := Scheme_RSA_PSS;
               Next_Cfg.RSA_Key_DER := Ext_RSA;
               Next_Cfg.RSA_Key_Len := RSA_Len;
            elsif Eff_Kind = 2 then
               Next_Cfg.Scheme := Scheme_ECDSA_P256;
               for I in 1 .. 32 loop
                  Next_Cfg.Sign_Seed (I)    := Ext_Seed (I);
                  Next_Cfg.P256_PrivKey (I) := Ext_Seed (I);
               end loop;
            else
               Next_Cfg.Scheme := Scheme_Ed25519;
               for I in 1 .. 32 loop
                  Next_Cfg.Sign_Seed (I) := Ext_Seed (I);
               end loop;
            end if;
         end;
      elsif not Dev_Cert then
         --  Fail closed unless explicit --cert/--key or explicit --dev-cert was supplied.
         return;
      end if;

      if Has_OCSP then
         Load_External_OCSP (OCSP_B, OCSP_L, OCSP_Ok);
         if not OCSP_Ok then
            return;
         end if;
         Next_Cfg.Has_OCSP := True;
         Next_Cfg.OCSP_DER := OCSP_B;
         Next_Cfg.OCSP_Len := OCSP_L;
      end if;

      if Has_CA then
         Load_External_Client_CA (CA_B, CA_L, CA_Ok);
         if not CA_Ok then
            return;
         end if;
         Next_Cfg.Require_Client_Auth := True;
         Next_Cfg.Client_CA_DER       := CA_B;
         Next_Cfg.Client_CA_Len       := CA_L;
      end if;

      if SNI_Total > SNI_Cert_Index'Last then
         return;
      end if;

      for S_Idx in 1 .. SNI_Total loop
         pragma Loop_Invariant
           (S_Idx in SNI_Cert_Index
            and then Next_Cfg.Cert_Len in 1 .. App_Max_Cert_Size);
         declare
            S_Host : SNI_Host_Bytes;
            S_HLen : Natural;
            S_Cert : Cert_Buffer;
            S_CLen : Natural;
            S_Seed : Byte_Array (1 .. 32);
            S_RSA  : RSA_Key_Buffer;
            S_RLen : Natural;
            S_Kind : Natural;
            S_Ok   : Boolean;
         begin
            Load_SNI_Entry
              (S_Idx, S_Host, S_HLen, S_Cert, S_CLen, S_Seed, S_RSA, S_RLen, S_Kind, S_Ok);
            if not S_Ok
              or else S_CLen not in 1 .. App_Max_Cert_Size
              or else S_HLen not in 1 .. SNI_Host_Bytes'Length
              or else S_RLen > S_RSA'Length
            then
               return;
            end if;
            declare
               Eff_SKind : constant Natural :=
                 (if S_Kind = 3 then 3
                  elsif S_Kind = 2 or else Cert_Is_ECDSA_P256 (S_Cert (1 .. S_CLen)) then 2
                  else 1);
            begin
               if (Eff_SKind = 3 and then S_RLen = 0)
                 or else not Validate_Server_Cert_And_Key
                   (Cert_DER => S_Cert (1 .. S_CLen),
                    Key_Kind => Eff_SKind,
                    Seed32   => S_Seed,
                    RSA_DER  => S_RSA,
                    RSA_Len  => S_RLen)
               then
                  return;
               end if;
               Next_Cfg.SNI_Certs (S_Idx).Active      := True;
               Next_Cfg.SNI_Certs (S_Idx).Host        := S_Host;
               Next_Cfg.SNI_Certs (S_Idx).Host_Len    := S_HLen;
               Next_Cfg.SNI_Certs (S_Idx).Cert_DER    := S_Cert;
               Next_Cfg.SNI_Certs (S_Idx).Cert_Len    := S_CLen;
               Next_Cfg.SNI_Certs (S_Idx).RSA_Key_DER := S_RSA;
               Next_Cfg.SNI_Certs (S_Idx).RSA_Key_Len := S_RLen;
               for I in 1 .. 32 loop
                  Next_Cfg.SNI_Certs (S_Idx).Sign_Seed (I) := S_Seed (I);
               end loop;
               Next_Cfg.SNI_Certs (S_Idx).Scheme :=
                 (if Eff_SKind = 3 then Scheme_RSA_PSS
                  elsif Eff_SKind = 2 then Scheme_ECDSA_P256
                  else Scheme_Ed25519);
            end;
         end;
      end loop;

      TLS_Cfg := Next_Cfg;
      Ok := True;
   end Reload_TLS_Certs;

   procedure Reload_Policy (Cfg : in out Server_Shared_Config; Result : out Reload_Result) is
      Candidate : Server_Shared_Config := Cfg;
      Unused_Addr : IP_Address := Loopback_V4_Addr;
      Unused_Bind, Unused_Port, Unused_Loaded, Valid : Boolean;
   begin
      Reload_TLS_Certs (Candidate.TLS_Cfg, Valid);
      if not Valid then
         Result := TLS_Rejected;
         return;
      end if;

      --  Live reload never rebinds the listening socket.
      Load_Server_App_Config (Candidate.App_Cfg, Unused_Addr, Unused_Bind, Unused_Port, Unused_Loaded, Valid);
      if not Valid then
         Result := Config_Rejected;
         return;
      end if;
      Cfg := Candidate;
      Result := Reloaded;
   end Reload_Policy;

end Sparquic.Server_Engine;
