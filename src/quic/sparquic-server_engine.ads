pragma SPARK_Mode (On);

with Sparquic.Types;            use Sparquic.Types;
with Sparquic.Connection;       use Sparquic.Connection;
with Sparquic.OS_FFI;           use Sparquic.OS_FFI;
with Sparquic.App_Config;       use Sparquic.App_Config;
with Sparquic.Initial_Packet;   use Sparquic.Initial_Packet;
with Sparquic.Protected_Packet; use Sparquic.Protected_Packet;
with Sparquic.Recovery;         use Sparquic.Recovery;
with Sparquic.Stream;           use Sparquic.Stream;
with Sparquic.HS_Pool;          use Sparquic.HS_Pool;

--  100% SPARK Level 2 verified per-shard QUIC server protocol & I/O engine.
--  Each Shard_State owns a completely disjoint Connection_Table, Stream_Buf_Pool,
--  0-RTT replay filter, dirty-connection flush list, and TX batch buffers.
package Sparquic.Server_Engine is
   Max_Workers : constant := 4;
   subtype Worker_Index is Positive range 1 .. Max_Workers;

   type Server_Metrics is record
      Packets_Rx       : U64 := 0;
      Packets_Tx       : U64 := 0;
      Handshakes_Ok    : U64 := 0;
      Retries_Sent     : U64 := 0;
      Version_Negs     : U64 := 0;
      Stateless_Resets : U64 := 0;
      Replay_Drops     : U64 := 0;
      Key_Updates      : U64 := 0;
      PTO_Retransmits  : U64 := 0;
      Send_Errors      : U64 := 0;
   end record;

   Zero_Metrics : constant Server_Metrics :=
     (Packets_Rx       => 0,
      Packets_Tx       => 0,
      Handshakes_Ok    => 0,
      Retries_Sent     => 0,
      Version_Negs     => 0,
      Stateless_Resets => 0,
      Replay_Drops     => 0,
      Key_Updates      => 0,
      PTO_Retransmits  => 0,
      Send_Errors      => 0);

   type Server_Shared_Config is record
      App_Cfg         : Server_App_Config    := Default_Server_App_Config;
      TLS_Cfg         : Server_TLS_Config    := Default_Server_TLS_Config;
      Reset_Secret    : Byte_Array (1 .. 16) := [others => 0];
      Retry_Secret    : Retry_Secret_Key     := [others => 0];
      Ticket_Key_0RTT : Byte_Array (1 .. 16) := [others => 0];
      Force_Retry     : Boolean              := False;
   end record;

   type Dirty_Flag_Array is array (Conn_Index) of Boolean;
   subtype Dirty_Count_Type is Natural range 0 .. Max_Connections;
   subtype Dirty_Index      is Positive range 1 .. Max_Connections;
   subtype Dirty_Slot_Val   is Natural  range 0 .. Max_Connections;
   type Dirty_Slot_Array is array (Dirty_Index) of Dirty_Slot_Val;

   Max_WWW_Slots : constant := 254;
   subtype WWW_Slot_Id  is Natural  range 0 .. Max_WWW_Slots;
   subtype WWW_Slot_Idx is Positive range 1 .. Max_WWW_Slots;

   type WWW_Download_Entry is record
      Used     : Boolean;
      Rel_Path : Byte_Array (1 .. 128);
      Path_Len : Natural;
   end record;

   Empty_WWW_Entry : constant WWW_Download_Entry :=
     (Used => False, Rel_Path => [others => 0], Path_Len => 0);

   type WWW_Download_Array is array (WWW_Slot_Idx) of WWW_Download_Entry;
   subtype WWW_Chunk_Buffer is Byte_Array (1 .. 65_536);

   Max_H3_Frag_Slots : constant := 64;
   Max_H3_Frag_Bytes : constant := 18_432;
   subtype H3_Frag_Slot_Id  is Natural  range 0 .. Max_H3_Frag_Slots;
   subtype H3_Frag_Slot_Idx is Positive range 1 .. Max_H3_Frag_Slots;
   subtype H3_Frag_Length   is Natural  range 0 .. Max_H3_Frag_Bytes;
   subtype H3_Frag_Buffer   is Byte_Array (1 .. Max_H3_Frag_Bytes);

   type H3_Frag_Entry is record
      Used : Boolean;
      Data : H3_Frag_Buffer;
      Len  : H3_Frag_Length;
   end record;

   Empty_H3_Frag_Entry : constant H3_Frag_Entry :=
     (Used => False, Data => [others => 0], Len => 0);

   type H3_Frag_Array is array (H3_Frag_Slot_Idx) of H3_Frag_Entry;

   subtype Worker_Count_Val is Natural range 0 .. Max_Workers;

   type Shard_State is record
      Shard_ID          : Worker_Count_Val;
      Shard_Count       : Worker_Count_Val;
      Reject_New_Conns  : Boolean;
      Table             : Connection_Table;
      Buf_Pool          : Stream_Buf_Pool;
      HS                : HS_Pool_State;
      WWW_Pool          : WWW_Download_Array;
      WWW_Scratch       : WWW_Chunk_Buffer;
      Frag_Pool         : H3_Frag_Array;
      H3_Body_Scratch   : Datagram_Buffer;
      Replay_0RTT       : Early_Data_Replay_Filter;
      Dirty_Ack         : Dirty_Flag_Array;
      Dirty_MaxD        : Dirty_Flag_Array;
      Dirty_Mark        : Dirty_Flag_Array;
      Dirty_List        : Dirty_Slot_Array;
      Dirty_Count       : Dirty_Count_Type;
      Pending_TX        : TX_Batch_Count;
      TX_Q              : TX_Batch_Array;
      Tx_Scratch        : Datagram_Buffer;
      Rx_Parsed         : Parsed_Short;
      Rx_Ack_Scratch    : Compact_Ack_Array;
      Rx_Events         : App_Packet_Events;
      Drain_Scratch     : Received_Stream_Chunk;
      Last_Tick_Ms      : U64;
      Metrics           : Server_Metrics;
   end record;

   function Is_Valid_Shard (S : Shard_State) return Boolean is
     (Is_Valid_Table (S.Table)
      and then Is_Valid_Pool (S.Buf_Pool)
      and then Is_Valid_HS_Pool (S.HS))
   with Ghost;

   procedure Init_Shard
     (S     : out Shard_State;
      ID    : Worker_Index;
      Count : Worker_Index)
   with
     Post => Is_Valid_Shard (S)
       and then S.Table.High_Water = 0
       and then S.Table.Active_Count = 0
       and then S.Shard_ID = ID
       and then S.Shard_Count = Count
       and then not S.Reject_New_Conns
       and then S.Metrics = Zero_Metrics
       and then Active_HS_Count (S.HS) = 0
       and then S.Dirty_Count = 0
       and then S.Pending_TX = 0;

   --  Deterministic O(1) shard router for incoming UDP datagrams:
   --  * Handshake & 1-RTT Short Header packets carry server Local_CID -> low bits of byte 1.
   --  * Initial & 0-RTT packets carrying an 8..20-byte DCID hash DCID[0] mod Num_Workers so
   --    multiplexed connections behind one NAT/client socket spread evenly across workers
   --    while coalesced [Initial||0-RTT] and Initial retransmissions stay pinned; shorter/other
   --    packets fall back to client Endpoint hash.
   function Route_Packet_Shard
     (From_Peer   : Endpoint;
      Wire        : Datagram;
      Num_Workers : Worker_Index) return Worker_Index
   with
     Global => null,
     Post   => Route_Packet_Shard'Result <= Num_Workers
       and then (if Num_Workers = 1 or else Wire.Length < 10 then
                   Route_Packet_Shard'Result = 1)
       --  Routing stability: every 1-RTT short-header packet is routed solely by the
       --  first byte of its server-issued DCID, independent of the sender address.
       and then (if Num_Workers > 1
                   and then Wire.Length >= 10
                   and then (Wire.Data (1) and 16#80#) = 0
                 then Route_Packet_Shard'Result =
                        Worker_Index (1 + (Natural (Wire.Data (2)) mod Num_Workers)));

   --  Returns Has_Tag = True when Wire is a Handshake or 1-RTT packet carrying server Local_CID.
   --  Untagged Initial / 0-RTT packets on kernel SO_REUSEPORT sockets stay on the receiving worker.
   procedure Check_Shard_Tag_Packet
     (Wire        : Datagram;
      Num_Workers : Worker_Index;
      Target      : out Worker_Index;
      Has_Tag     : out Boolean)
   with
     Global => null,
     Post   => Target <= Num_Workers
       and then (if not Has_Tag then Target = 1)
       and then (if Num_Workers = 1 or else Wire.Length < 10 then not Has_Tag)
       and then (if Num_Workers > 1
                   and then Wire.Length >= 10
                   and then (Wire.Data (1) and 16#80#) = 0
                 then Has_Tag
                   and then Target = Worker_Index (1 + (Natural (Wire.Data (2)) mod Num_Workers)));

   procedure Handle_Datagram
     (S         : in out Shard_State;
      Conns     : in out Conn_Array;
      Cfg       : Server_Shared_Config;
      From_Peer : Endpoint;
      Wire      : Datagram;
      Cur_Ms    : U64;
      Rx_ECN    : ECN_Codepoint := ECN_Not_ECT)
   with
     Global => (In_Out => Network),
     Pre    => Is_Valid_Shard (S)
       and then Is_Valid_Server_Config (Cfg.App_Cfg)
       and then Cfg.TLS_Cfg.Cert_Len > 0
       and then Cfg.TLS_Cfg.Cert_Len <= App_Max_Cert_Size,
     Post   => Is_Valid_Shard (S);

   procedure Flush_Dirty
     (S      : in out Shard_State;
      Conns  : in out Conn_Array;
      Cur_Ms : U64)
   with
     Global => (In_Out => Network),
     Pre    => Is_Valid_Shard (S),
     Post   => Is_Valid_Shard (S);

   procedure Tick_Connections
     (S       : in out Shard_State;
      Conns   : in out Conn_Array;
      Cur_Ms  : U64;
      App_Cfg : Server_App_Config := Default_Server_App_Config)
   with
     Global => (In_Out => Network),
     Pre    => Is_Valid_Shard (S)
       and then Is_Valid_Server_Config (App_Cfg),
     Post   => Is_Valid_Shard (S);

   function Has_Active_Sessions
     (S     : Shard_State;
      Conns : Conn_Array) return Boolean
   with
     Global => null,
     Pre    => Is_Valid_Shard (S);

   procedure Send_Shutdown_Goaway
     (S      : in out Shard_State;
      Conns  : in out Conn_Array;
      Cur_Ms : U64)
   with
     Global => (In_Out => Network),
     Pre    => Is_Valid_Shard (S),
     Post   => Is_Valid_Shard (S);

   procedure Begin_Graceful_Shutdown
     (S        : in out Shard_State;
      Conns    : in out Conn_Array;
      Cur_Ms   : U64;
      Drain_Ms : U64)
   with
     Global => (In_Out => Network),
     Pre    => Is_Valid_Shard (S),
     Post   => Is_Valid_Shard (S)
       --  After shutdown begins, the shard rejects every new connection.
       and then S.Reject_New_Conns;

   procedure Close_Shard
     (S     : in out Shard_State;
      Conns : in out Conn_Array)
   with
     Global => (In_Out => Network),
     Pre    => Is_Valid_Shard (S),
     Post   => Is_Valid_Shard (S);

   --  Load or hot-reload external TLS certs, keys (Ed25519/P-256/RSA-PSS), OCSP, mTLS CA & SNI.
   --  Atomic fail-closed policy: when Ok = False the existing TLS_Cfg is preserved unchanged
   --  (no partially loaded certificate, key, OCSP, CA, or SNI entry is ever installed).
   procedure Reload_TLS_Certs
     (TLS_Cfg : in out Server_TLS_Config;
      Ok      : out Boolean)
   with
     Global => (In_Out => Network),
     Pre    => TLS_Cfg.Cert_Len in 1 .. App_Max_Cert_Size,
     Post   => TLS_Cfg.Cert_Len in 1 .. App_Max_Cert_Size
       and then (if not Ok then TLS_Cfg = TLS_Cfg'Old);

   type Reload_Result is (Reloaded, TLS_Rejected, Config_Rejected);

   --  Reconfigure one complete generation, leaving per-process secrets intact.
   procedure Reload_Policy (Cfg : in out Server_Shared_Config; Result : out Reload_Result)
   with
     Global => (In_Out => Network),
     Pre    => Is_Valid_Server_Config (Cfg.App_Cfg)
       and then Cfg.TLS_Cfg.Cert_Len in 1 .. App_Max_Cert_Size,
     Post   => Is_Valid_Server_Config (Cfg.App_Cfg)
       and then Cfg.TLS_Cfg.Cert_Len in 1 .. App_Max_Cert_Size
       and then (if Result /= Reloaded then Cfg = Cfg'Old)
       and then Cfg.Reset_Secret = Cfg.Reset_Secret'Old
       and then Cfg.Retry_Secret = Cfg.Retry_Secret'Old
       and then Cfg.Ticket_Key_0RTT = Cfg.Ticket_Key_0RTT'Old
       and then Cfg.Force_Retry = Cfg.Force_Retry'Old;

end Sparquic.Server_Engine;
