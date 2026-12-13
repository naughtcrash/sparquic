pragma SPARK_Mode (On);
pragma Unevaluated_Use_Of_Old (Allow);

with Sparquic.Types;           use Sparquic.Types;
with Sparquic.VarInt;          use Sparquic.VarInt;
with Sparquic.Protocol_Config; use Sparquic.Protocol_Config;
with Sparquic.App_Config;      use Sparquic.App_Config;

--  Pluggable QUIC module: RFC 9000 Sections 2-4 Streams, Flow Control,
--  Out-of-Order RX Reassembly, Sliding Multi-MB Windows & Fresh-PN Retransmit Queue.
--  Two-tier per-shard static Stream_Buf_Pool (zero malloc; Relaxed_Initialization payload BSS):
--  * 2,560 x 4.5 KiB (4,608 B) small TX buffers  = 11.25 MiB/shard for high-concurrency RPC/echo streams
--  *   192 x  68 KiB (69,632 B) large TX buffers = 12.75 MiB/shard for bulk streaming (auto-promoted)
--  *    16 x  68 KiB (69,632 B) RX OOO buffers   = 1.0625 MiB/shard (in-order traffic uses 0 RX slots)
--  Total Stream_Buf_Pool payload capacity = 25.0625 MiB/shard, or 100.25 MiB reserved BSS across all
--  4 shards (up to 2,752 concurrent TX stream buffers/shard, 11,008 across 4 shards; demand-paged RSS).
package Sparquic.Stream is
   Max_Streams        : constant := App_Max_Streams_Per_Conn;
   Stream_Buffer_Size : constant := App_Stream_Buffer_Size;
   Max_Stream_Ranges  : constant := App_Max_Stream_Ranges;
   Max_Retx_Entries   : constant := App_Max_Retx_Entries;

   Small_Tx_Buf_Size  : constant := 4608;
   Max_Tx_Small_Bufs  : constant := 2560;
   Max_Tx_Large_Bufs  : constant := 192;
   Max_Tx_Pool_Bufs   : constant := Max_Tx_Small_Bufs + Max_Tx_Large_Bufs;
   Max_Rx_Pool_Bufs   : constant := 16;

   subtype Stream_Index    is Positive range 1 .. Max_Streams;
   subtype Stream_Count    is Natural  range 0 .. Max_Streams;
   subtype Stream_Buf_Len  is Natural  range 0 .. Stream_Buffer_Size;
   subtype Stream_Ring_Pos is Natural  range 0 .. Stream_Buffer_Size - 1;
   subtype Stream_Buffer   is Byte_Array (1 .. Stream_Buffer_Size);
   subtype Small_Tx_Buffer is Byte_Array (1 .. Small_Tx_Buf_Size);
   subtype Range_Index     is Positive range 1 .. Max_Stream_Ranges;
   subtype Retx_Index      is Positive range 1 .. Max_Retx_Entries;

   subtype Tx_Pool_Slot  is Natural  range 0 .. Max_Tx_Pool_Bufs;
   subtype Tx_Pool_Idx   is Positive range 1 .. Max_Tx_Pool_Bufs;
   subtype Tx_Small_Idx  is Positive range 1 .. Max_Tx_Small_Bufs;
   subtype Tx_Large_Idx  is Positive range 1 .. Max_Tx_Large_Bufs;
   subtype Rx_Pool_Slot  is Natural  range 0 .. Max_Rx_Pool_Bufs;
   subtype Rx_Pool_Idx   is Positive range 1 .. Max_Rx_Pool_Bufs;

   function Is_Small_Tx_Slot (Slot : Tx_Pool_Slot) return Boolean is
     (Slot >= 1 and then Slot <= Max_Tx_Small_Bufs);

   function Is_Large_Tx_Slot (Slot : Tx_Pool_Slot) return Boolean is
     (Slot > Max_Tx_Small_Bufs);

   function Tx_Slot_Cap (Slot : Tx_Pool_Slot) return Stream_Buf_Len is
     (if Slot = 0 then 0
      elsif Slot <= Max_Tx_Small_Bufs then Small_Tx_Buf_Size
      else Stream_Buffer_Size);

   subtype Tx_Small_Free_Count is Natural range 0 .. Max_Tx_Small_Bufs;
   subtype Tx_Large_Free_Count is Natural range 0 .. Max_Tx_Large_Bufs;
   subtype Tx_Small_Hint_Type  is Natural range 0 .. Max_Tx_Small_Bufs - 1;

   type Tx_Small_Used_Array is array (Tx_Small_Idx) of Boolean;
   type Tx_Small_Buf_Array  is array (Tx_Small_Idx) of Small_Tx_Buffer
     with Relaxed_Initialization;
   type Tx_Large_Used_Array is array (Tx_Large_Idx) of Boolean;
   type Tx_Large_Buf_Array  is array (Tx_Large_Idx) of Stream_Buffer
     with Relaxed_Initialization;
   type Rx_Pool_Used_Array  is array (Rx_Pool_Idx) of Boolean;
   type Rx_Pool_Buf_Array   is array (Rx_Pool_Idx) of Stream_Buffer
     with Relaxed_Initialization;

   type Stream_Buf_Pool is record
      Tx_Small_Used       : Tx_Small_Used_Array := [others => False];
      Tx_Large_Used       : Tx_Large_Used_Array := [others => False];
      Rx_Used             : Rx_Pool_Used_Array  := [others => False];
      Tx_Small_Used_Count : Tx_Small_Free_Count := 0;
      Tx_Large_Used_Count : Tx_Large_Free_Count := 0;
      Tx_Small_High_Water : Tx_Small_Free_Count := 0;
      Tx_Large_High_Water : Tx_Large_Free_Count := 0;
      Rx_High_Water       : Rx_Pool_Slot        := 0;
      Tx_Small_Hint       : Tx_Small_Hint_Type  := 0;
      Tx_Small_Bufs       : Tx_Small_Buf_Array;
      Tx_Large_Bufs       : Tx_Large_Buf_Array;
      Rx_Bufs             : Rx_Pool_Buf_Array;
   end record;

   function Tx_Small_Free (Pool : Stream_Buf_Pool) return Tx_Small_Free_Count is
     (Max_Tx_Small_Bufs - Pool.Tx_Small_Used_Count);

   function Tx_Large_Free (Pool : Stream_Buf_Pool) return Tx_Large_Free_Count is
     (Max_Tx_Large_Bufs - Pool.Tx_Large_Used_Count);

   function Is_Valid_Pool (Pool : Stream_Buf_Pool) return Boolean
   with Ghost;

   function Peek_Rx_Byte
     (Pool : Stream_Buf_Pool;
      Slot : Rx_Pool_Idx;
      Pos  : Positive) return Byte
   with
     Pre => Is_Valid_Pool (Pool) and then Pos <= Stream_Buffer_Size;

   procedure Init_Pool (Pool : out Stream_Buf_Pool) with
     Post => Is_Valid_Pool (Pool);

   type Stream_State is
     (Unused,
      Open,
      Half_Closed_Local,
      Half_Closed_Remote,
      Closed);

   type Stream_Proto_Status is
     (Stream_Ok,
      Stream_Err_Limit,
      Stream_Err_State,
      Stream_Err_Final_Size,
      Stream_Err_Flow_Control,
      Stream_Err_Buffer_Full);

   type Byte_Interval is record
      Active : Boolean;
      Lo     : Stream_Buf_Len;
      Hi     : Stream_Buf_Len;
   end record;

   Empty_Interval : constant Byte_Interval := (Active => False, Lo => 0, Hi => 0);
   type Interval_Array is array (Range_Index) of Byte_Interval;

   type Retx_Entry is record
      Active    : Boolean;
      Stream_ID : VarInt_Value;
      Offset    : VarInt_Value;
      Length    : Natural;
      Is_Fin    : Boolean;
   end record;

   Empty_Retx : constant Retx_Entry :=
     (Active => False, Stream_ID => 0, Offset => 0, Length => 0, Is_Fin => False);
   type Retx_Array is array (Retx_Index) of Retx_Entry;

   --  RFC 9218 Extensible Prioritization Scheme (0 = highest urgency .. 7 = lowest, default 3).
   subtype Stream_Urgency is Natural range 0 .. 7;
   Default_Stream_Urgency : constant Stream_Urgency := 3;

   type Stream_Entry is record
      State                   : Stream_State;
      ID                      : VarInt_Value;
      Is_Local                : Boolean;
      Is_Uni                  : Boolean;
      Urgency                 : Stream_Urgency;
      Incremental             : Boolean;
      H3_Responded            : Boolean;
      H3_Mode                 : Byte;
      H3_File_Slot            : Byte;
      H3_Frag_Slot            : Byte;
      H3_Rem_Data             : U64;
      H3_Static_Off           : U64;
      H3_Static_Size          : U64;
      --  TX sliding circular ring metadata: logical [0 .. Send_Offset) starts at Send_Head
      Tx_Buf_Slot             : Tx_Pool_Slot;
      Send_Head               : Stream_Ring_Pos;
      Send_Base               : U64;
      Send_Offset             : Stream_Buf_Len;
      Send_Next               : Stream_Buf_Len;
      Send_Max_Offset         : U64;
      Max_Sent_Offset         : U64;
      Acked_Ranges            : Interval_Array;
      --  RX sliding circular OOO ring metadata: logical [0 .. Stream_Buffer_Size) starts at Recv_Head
      Rx_Buf_Slot             : Rx_Pool_Slot;
      Recv_Head               : Stream_Ring_Pos;
      Recv_Base               : U64;
      Recv_Offset             : Stream_Buf_Len;
      Recv_Contig             : Stream_Buf_Len;
      Recv_Max_Offset         : U64;
      Max_Recv_Seen           : U64;
      Recv_Ranges             : Interval_Array;
      Has_Fin_Offset          : Boolean;
      Fin_Offset              : U64;
      Fin_Sent                : Boolean;
      Fin_Dispatched          : Boolean;
      Fin_Delivered           : Boolean;
      Fin_Received            : Boolean;
      Reset_Received          : Boolean;
      Reset_Sent              : Boolean;
      Reset_Pending           : Boolean;
      Reset_Err_Code          : U64;
      Stop_Sending_Recv       : Boolean;
      Stop_Sending_Err        : U64;
      Pending_Max_Stream_Data : Boolean;
      Counted_Closed          : Boolean;
   end record;

   Empty_Stream : constant Stream_Entry :=
     (State                   => Unused,
      ID                      => 0,
      Is_Local                => False,
      Is_Uni                  => False,
      Urgency                 => Default_Stream_Urgency,
      Incremental             => False,
      H3_Responded            => False,
      H3_Mode                 => 0,
      H3_File_Slot            => 0,
      H3_Frag_Slot            => 0,
      H3_Rem_Data             => 0,
      H3_Static_Off           => 0,
      H3_Static_Size          => 0,
      Tx_Buf_Slot             => 0,
      Send_Head               => 0,
      Send_Base               => 0,
      Send_Offset             => 0,
      Send_Next               => 0,
      Send_Max_Offset         => 0,
      Max_Sent_Offset         => 0,
      Acked_Ranges            => [others => Empty_Interval],
      Rx_Buf_Slot             => 0,
      Recv_Head               => 0,
      Recv_Base               => 0,
      Recv_Offset             => 0,
      Recv_Contig             => 0,
      Recv_Max_Offset         => 0,
      Max_Recv_Seen           => 0,
      Recv_Ranges             => [others => Empty_Interval],
      Has_Fin_Offset          => False,
      Fin_Offset              => 0,
      Fin_Sent                => False,
      Fin_Dispatched          => False,
      Fin_Delivered           => False,
      Fin_Received            => False,
      Reset_Received          => False,
      Reset_Sent              => False,
      Reset_Pending           => False,
      Reset_Err_Code          => 0,
      Stop_Sending_Recv       => False,
      Stop_Sending_Err        => 0,
      Pending_Max_Stream_Data => False,
      Counted_Closed          => False);

   subtype Stream_Sched_Index is Natural range 0 .. Max_Streams;
   type Stream_Array is array (Stream_Index) of Stream_Entry;

   type Stream_Manager is record
      Streams                   : Stream_Array;
      Active_Count              : Stream_Count;
      Conn_Max_Data_Send        : U64;
      Conn_Data_Sent            : U64;
      Conn_Max_Data_Recv        : U64;
      Conn_Data_Received        : U64;
      Default_Stream_Limit      : U64;
      Default_Recv_Stream_Limit : U64;
      Default_Send_Bidi_Limit   : U64;
      Default_Send_Uni_Limit    : U64;
      Recv_Max_Streams_Bidi     : U64;
      Recv_Max_Streams_Uni      : U64;
      Send_Max_Streams_Bidi     : U64;
      Send_Max_Streams_Uni      : U64;
      Highest_Peer_Bidi_Count   : U64;
      Highest_Peer_Uni_Count    : U64;
      Next_Local_Bidi_Count     : U64;
      Next_Local_Uni_Count      : U64;
      Closed_Peer_Bidi          : U64;
      Closed_Peer_Uni           : U64;
      Pending_Max_Data          : Boolean;
      Pending_Stream_Flow       : Boolean;
      Has_Active_Retx_Flag      : Boolean;
      Has_Pending_Reset_Flag    : Boolean;
      Last_Proto_Status         : Stream_Proto_Status;
      Last_Proto_Error          : U64;
      Last_Sched_Idx            : Stream_Sched_Index;
      H3_Ctrl_Opened            : Boolean;
      H3_Goaway_Recv            : Boolean;
      H3_Goaway_ID              : VarInt_Value;
      Retx                      : Retx_Array;
   end record;

   Default_Stream_Manager : constant Stream_Manager :=
     (Streams                   => [others => Empty_Stream],
      Active_Count              => 0,
      Conn_Max_Data_Send        => Default_Server_App_Config.Initial_Max_Data,
      Conn_Data_Sent            => 0,
      Conn_Max_Data_Recv        => Default_Server_App_Config.Initial_Max_Data,
      Conn_Data_Received        => 0,
      Default_Stream_Limit      => Default_Server_App_Config.Initial_Max_Stream_Data,
      Default_Recv_Stream_Limit => Default_Server_App_Config.Initial_Max_Stream_Data,
      Default_Send_Bidi_Limit   => Default_Server_App_Config.Initial_Max_Stream_Data,
      Default_Send_Uni_Limit    => Default_Server_App_Config.Initial_Max_Stream_Data,
      Recv_Max_Streams_Bidi     => Default_Server_App_Config.Initial_Max_Streams_Bidi,
      Recv_Max_Streams_Uni      => Default_Server_App_Config.Initial_Max_Streams_Uni,
      Send_Max_Streams_Bidi     => Default_Server_App_Config.Initial_Max_Streams_Bidi,
      Send_Max_Streams_Uni      => Default_Server_App_Config.Initial_Max_Streams_Uni,
      Highest_Peer_Bidi_Count   => 0,
      Highest_Peer_Uni_Count    => 0,
      Next_Local_Bidi_Count     => 0,
      Next_Local_Uni_Count      => 0,
      Closed_Peer_Bidi          => 0,
      Closed_Peer_Uni           => 0,
      Pending_Max_Data          => False,
      Pending_Stream_Flow       => False,
      Has_Active_Retx_Flag      => False,
      Has_Pending_Reset_Flag    => False,
      Last_Proto_Status         => Stream_Ok,
      Last_Proto_Error          => Err_No_Error,
      Last_Sched_Idx            => 1,
      H3_Ctrl_Opened            => False,
      H3_Goaway_Recv            => False,
      H3_Goaway_ID              => 0,
      Retx                      => [others => Empty_Retx]);

   function Is_Valid_Stream (S : Stream_Entry) return Boolean is
     (if S.State /= Unused then
        S.Send_Base <= U64'Last - U64 (S.Send_Offset)
        and then S.Send_Base + U64 (S.Send_Offset) <= S.Send_Max_Offset
        and then S.Send_Next <= S.Send_Offset
        and then (if S.Send_Offset > 0 then
                    S.Tx_Buf_Slot > 0
                    and then S.Send_Offset <= Tx_Slot_Cap (S.Tx_Buf_Slot)
                    and then S.Send_Head < Tx_Slot_Cap (S.Tx_Buf_Slot))
        and then S.Recv_Base <= U64'Last - U64 (S.Recv_Offset)
        and then S.Recv_Base + U64 (S.Recv_Offset) <= S.Recv_Max_Offset
        and then S.Recv_Contig <= S.Recv_Offset
        and then (if S.Recv_Offset > 0 then S.Rx_Buf_Slot > 0));

   function Is_Valid_Manager (M : Stream_Manager) return Boolean is
     (M.Conn_Data_Sent <= M.Conn_Max_Data_Send
      and then M.Conn_Data_Received <= M.Conn_Max_Data_Recv
      and then M.Recv_Max_Streams_Bidi <= Protocol_Max_Streams
      and then M.Recv_Max_Streams_Uni <= Protocol_Max_Streams
      and then M.Send_Max_Streams_Bidi <= Protocol_Max_Streams
      and then M.Send_Max_Streams_Uni <= Protocol_Max_Streams
      and then (for all I in Stream_Index => Is_Valid_Stream (M.Streams (I))));

   procedure Ensure_Valid_Manager (M : in out Stream_Manager) with
     Post => Is_Valid_Manager (M);

   --  Release all TX/RX buffer pool slots held by M back into Pool.
   procedure Release_All_Buffers
     (M    : in out Stream_Manager;
      Pool : in out Stream_Buf_Pool)
   with
     Pre  => Is_Valid_Pool (Pool),
     Post => Is_Valid_Pool (Pool)
       and then (for all I in Stream_Index =>
                   M.Streams (I).Tx_Buf_Slot = 0
                   and then M.Streams (I).Rx_Buf_Slot = 0
                   and then M.Streams (I).Send_Offset = 0
                   and then M.Streams (I).Recv_Offset = 0);

   procedure Init
     (M            : out Stream_Manager;
      Conn_Limit   : U64;
      Stream_Limit : U64)
   with
     Post => Is_Valid_Manager (M)
       and then M.Active_Count = 0
       and then M.Conn_Data_Sent = 0
       and then M.Conn_Data_Received = 0
       and then M.Conn_Max_Data_Send = Conn_Limit
       and then M.Conn_Max_Data_Recv = Conn_Limit
       and then M.Default_Stream_Limit = Stream_Limit;

   --  Release all held pool slots and reset M in place.
   procedure Reset_Manager
     (M            : in out Stream_Manager;
      Pool         : in out Stream_Buf_Pool;
      Conn_Limit   : U64;
      Stream_Limit : U64)
   with
     Pre  => Is_Valid_Pool (Pool),
     Post => Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       and then M.Active_Count = 0
       and then M.Conn_Data_Sent = 0
       and then M.Conn_Data_Received = 0
       and then M.Conn_Max_Data_Send = Conn_Limit
       and then M.Conn_Max_Data_Recv = Conn_Limit
       and then M.Default_Stream_Limit = Stream_Limit;

   procedure Find_Stream
     (M         : Stream_Manager;
      Stream_ID : VarInt_Value;
      Found     : out Boolean;
      Idx       : out Stream_Index)
   with
     Global => null,
     Post   =>
       --  Soundness and completeness of the stream-ID lookup.
       (if Found then
          M.Streams (Idx).State /= Unused and then M.Streams (Idx).ID = Stream_ID
        else
          (for all I in Stream_Index =>
             M.Streams (I).State = Unused or else M.Streams (I).ID /= Stream_ID));

   procedure Open_Stream
     (M         : in out Stream_Manager;
      Pool      : in out Stream_Buf_Pool;
      Stream_ID : VarInt_Value;
      Idx       : out Stream_Index;
      Status    : out Status_Code)
   with
     Pre  => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool),
     Post => Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       and then (if Status = Ok then
                   M.Streams (Idx).State /= Unused
                   and then M.Streams (Idx).ID = Stream_ID);

   --  Queue outgoing stream bytes subject to both per-stream and connection flow control.
   procedure Write_Send
     (M      : in out Stream_Manager;
      Pool   : in out Stream_Buf_Pool;
      Idx    : Stream_Index;
      Data   : Byte_Array;
      Is_Fin : Boolean;
      Status : out Status_Code)
   with
     Pre  => Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       and then M.Streams (Idx).State /= Unused
       and then Data'Length <= Stream_Buffer_Size,
     Post => Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       and then (Status in Ok | Closed | Buffer_Too_Small)
       --  RFC 9000 §2.1 / §3.1: no sending on a peer-initiated unidirectional stream,
       --  or after FIN / RESET_STREAM has been sent.
       and then (if (not M'Old.Streams (Idx).Is_Local and then M'Old.Streams (Idx).Is_Uni)
                   or else M'Old.Streams (Idx).Fin_Sent
                   or else M'Old.Streams (Idx).Reset_Sent
                 then Status = Closed)
       --  Any rejection (state, buffer, stream or connection flow control) leaves the
       --  stream manager completely unchanged.
       and then (if Status /= Ok then M = M'Old)
       and then (if Status = Ok then
                   M.Streams (Idx).Send_Offset = M'Old.Streams (Idx).Send_Offset + Data'Length
                   and then M.Conn_Data_Sent = M'Old.Conn_Data_Sent + U64 (Data'Length)
                   and then (if Is_Fin then M.Streams (Idx).Fin_Sent));

   --  Fast in-order zero-ring RX delivery: bypasses Rx_Bufs & interval tracking when
   --  Offset = Recv_Base and RX ring is empty; falls back to Receive_Data on OOO/duplicates.
   procedure Receive_Data_Direct
     (M          : in out Stream_Manager;
      Pool       : in out Stream_Buf_Pool;
      Stream_ID  : VarInt_Value;
      Offset     : VarInt_Value;
      Data       : Byte_Array;
      Is_Fin     : Boolean;
      Idx        : out Stream_Index;
      Direct_Hit : out Boolean;
      Status     : out Status_Code;
      Is_Server  : Boolean := True)
   with
     Pre  => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool) and then Data'Length <= Stream_Buffer_Size,
     Post => Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       and then (if Status = Ok then
                   M.Streams (Idx).State /= Unused
                   and then M.Streams (Idx).ID = Stream_ID);

   --  Deliver received STREAM frame bytes (supports out-of-order chunks & sliding window).
   procedure Receive_Data
     (M         : in out Stream_Manager;
      Pool      : in out Stream_Buf_Pool;
      Stream_ID : VarInt_Value;
      Offset    : VarInt_Value;
      Data      : Byte_Array;
      Is_Fin    : Boolean;
      Idx       : out Stream_Index;
      Status    : out Status_Code;
      Is_Server : Boolean := True)
   with
     Pre  => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool) and then Data'Length <= Stream_Buffer_Size,
     Post => Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       and then (if Status = Ok then
                   M.Streams (Idx).State /= Unused
                   and then M.Streams (Idx).ID = Stream_ID);

   --  Zero-memset variant: pops up to Max_Len contiguous RX bytes into pre-initialized Out_Buf.
   procedure Pop_Contiguous_Rx_Into
     (M          : in out Stream_Manager;
      Pool       : in out Stream_Buf_Pool;
      Idx        : Stream_Index;
      Max_Len    : Positive;
      Out_Offset : out VarInt_Value;
      Out_Buf    : in out Datagram_Buffer;
      Out_Len    : out Natural;
      Out_Fin    : out Boolean;
      Has_Data   : out Boolean)
   with
     Pre  => Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       and then M.Streams (Idx).State /= Unused
       and then Max_Len <= Max_Datagram_Size,
     Post => Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       and then M.Streams (Idx).State /= Unused
       and then Out_Len = Natural'Min (M.Streams (Idx).Recv_Contig'Old, Max_Len)
       and then Out_Offset = U64'Min (M.Streams (Idx).Recv_Base'Old, Max_VarInt)
       and then M.Streams (Idx).Recv_Base = M.Streams (Idx).Recv_Base'Old + U64 (Out_Len)
       and then M.Streams (Idx).Recv_Offset + Out_Len = M.Streams (Idx).Recv_Offset'Old
       and then Has_Data = (Out_Len > 0 or else Out_Fin)
       and then (if Out_Fin then M.Streams (Idx).Fin_Delivered);

   --  Pop up to Out_Buf'Length contiguous in-order RX bytes from stream Idx and slide window.
   procedure Pop_Contiguous_Rx
     (M          : in out Stream_Manager;
      Pool       : in out Stream_Buf_Pool;
      Idx        : Stream_Index;
      Out_Offset : out VarInt_Value;
      Out_Buf    : out Byte_Array;
      Out_Len    : out Natural;
      Out_Fin    : out Boolean;
      Has_Data   : out Boolean)
   with
     Pre  => Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       and then M.Streams (Idx).State /= Unused
       and then Out_Buf'First = 1
       and then Out_Buf'Length >= 1
       and then Out_Buf'Length <= Max_Datagram_Size,
     Post => Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       and then M.Streams (Idx).State /= Unused
       and then Out_Len = Natural'Min (M.Streams (Idx).Recv_Contig'Old, Out_Buf'Length)
       and then Out_Offset = U64'Min (M.Streams (Idx).Recv_Base'Old, Max_VarInt)
       and then M.Streams (Idx).Recv_Base = M.Streams (Idx).Recv_Base'Old + U64 (Out_Len)
       and then M.Streams (Idx).Recv_Offset + Out_Len = M.Streams (Idx).Recv_Offset'Old
       and then Has_Data = (Out_Len > 0 or else Out_Fin)
       and then (if Out_Fin then M.Streams (Idx).Fin_Delivered);

   --  Queue a lost STREAM frame slice for priority retransmission on a brand-new PN.
   procedure Queue_Retransmit
     (M         : in out Stream_Manager;
      Stream_ID : VarInt_Value;
      Offset    : VarInt_Value;
      Length    : Natural;
      Is_Fin    : Boolean)
   with
     Pre  => Is_Valid_Manager (M),
     Post => Is_Valid_Manager (M);

   --  Returns True if any retransmit slice or unsent stream chunk is waiting to be sent.
   function Has_Pending_Tx (M : Stream_Manager) return Boolean;

   --  Returns True if any stream has contiguous reassembled RX data or FIN ready to drain.
   function Has_Pending_Rx (M : Stream_Manager) return Boolean;

   --  Non-dropping TX backpressure check for server echo streams before consuming a STREAM frame.
   procedure Check_Reserve_Echo_Tx
     (M                  : Stream_Manager;
      Pool               : Stream_Buf_Pool;
      Stream_ID          : VarInt_Value;
      Data_Len           : Natural;
      Reserved_Small     : in out Natural;
      Reserved_Large     : in out Natural;
      Allowed            : out Boolean;
      Pending_For_Stream : Natural := 0;
      Pending_Conn_Tx    : Natural := 0)
   with
     Pre => Data_Len <= Stream_Buffer_Size
       and then Pending_For_Stream <= Stream_Buffer_Size
       and then Pending_Conn_Tx <= 1_048_576;

   --  Check whether stream slot Idx can accept Add_Len more TX bytes (plus echo prefix if needed).
   function Can_Queue_Echo_Slot
     (M                  : Stream_Manager;
      Pool               : Stream_Buf_Pool;
      Idx                : Stream_Index;
      Add_Len            : Natural;
      Pending_For_Stream : Natural := 0;
      Pending_Conn_Tx    : Natural := 0;
      Reserved_Small     : Natural := 0;
      Reserved_Large     : Natural := 0) return Boolean
   with
     Pre => M.Streams (Idx).State /= Unused
       and then Add_Len <= Stream_Buffer_Size
       and then Pending_For_Stream <= Stream_Buffer_Size
       and then Pending_Conn_Tx <= 1_048_576;

   --  Zero-copy TX path: encode next STREAM frame header + ring payload directly into Frame_Buf.
   procedure Encode_Next_Tx_Into_Frame
     (M             : in out Stream_Manager;
      Pool          : Stream_Buf_Pool;
      Max_Total     : Positive;
      Frame_Buf     : in out Datagram_Buffer;
      Pos           : in out Positive;
      Found         : out Boolean;
      Stream_ID     : out VarInt_Value;
      Stream_Offset : out VarInt_Value;
      Out_Len       : out Natural;
      Is_Fin        : out Boolean)
   with
     Pre  => Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       and then Pos <= Max_Datagram_Size - 32
       and then Max_Total <= Max_Datagram_Size - 32 - Pos + 1,
     Post => Is_Valid_Manager (M)
       and then (if Found then
                   Pos <= Max_Datagram_Size - 32 + 1
                   and then Pos >= Pos'Old + 2
                   and then Out_Len <= Max_Datagram_Size
                 else
                   Pos = Pos'Old and then Out_Len = 0);

   --  Extract the next STREAM frame payload to transmit (retransmits first, then unsent TX).
   procedure Next_Tx_Frame
     (M             : in out Stream_Manager;
      Pool          : Stream_Buf_Pool;
      Max_Payload   : Positive;
      Found         : out Boolean;
      Stream_ID     : out VarInt_Value;
      Stream_Offset : out VarInt_Value;
      Out_Buf       : out Byte_Array;
      Out_Len       : out Natural;
      Is_Fin        : out Boolean)
   with
     Pre  => Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       and then Max_Payload <= Max_Datagram_Size
       and then Out_Buf'First = 1
       and then Out_Buf'Length >= Max_Payload,
     Post => Is_Valid_Manager (M)
       and then (if Found then Out_Len <= Max_Payload else Out_Len = 0);

   --  Record an acknowledged TX STREAM range, slide Send_Buf, and release TX pool slot when empty.
   procedure Mark_Tx_Acked
     (M         : in out Stream_Manager;
      Pool      : in out Stream_Buf_Pool;
      Stream_ID : VarInt_Value;
      Offset    : VarInt_Value;
      Length    : Natural;
      Is_Fin    : Boolean := False)
   with
     Pre  => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool),
     Post => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool);

   --  Monotonically raise connection-level MAX_DATA send limit (RFC 9000 §19.9).
   procedure Update_Max_Data
     (M         : in out Stream_Manager;
      New_Limit : U64)
   with
     Global => null,
     Pre    => Is_Valid_Manager (M),
     Post   => Is_Valid_Manager (M)
       and then M.Conn_Max_Data_Send = U64'Max (M'Old.Conn_Max_Data_Send, New_Limit)
       and then M.Conn_Data_Sent = M'Old.Conn_Data_Sent
       and then M.Streams = M'Old.Streams;

   --  Monotonically raise per-stream MAX_STREAM_DATA send limit (RFC 9000 §19.10).
   procedure Update_Max_Stream_Data
     (M         : in out Stream_Manager;
      Idx       : Stream_Index;
      New_Limit : U64)
   with
     Global => null,
     Pre    => Is_Valid_Manager (M) and then M.Streams (Idx).State /= Unused,
     Post   => Is_Valid_Manager (M)
       and then M.Streams (Idx).Send_Max_Offset =
                  U64'Max (M'Old.Streams (Idx).Send_Max_Offset, New_Limit)
       and then (for all J in Stream_Index =>
                   (if J /= Idx then M.Streams (J) = M'Old.Streams (J)))
       and then M.Conn_Max_Data_Send = M'Old.Conn_Max_Data_Send;

   --  Configure separate bidirectional/unidirectional & send/recv limits from TPs.
   procedure Configure_Limits
     (M                 : in out Stream_Manager;
      Conn_Send_Limit   : U64;
      Conn_Recv_Limit   : U64;
      Recv_Stream_Limit : U64;
      Send_Bidi_Limit   : U64;
      Send_Uni_Limit    : U64;
      Recv_Max_Bidi     : U64;
      Recv_Max_Uni      : U64;
      Send_Max_Bidi     : U64;
      Send_Max_Uni      : U64)
   with
     Pre  => Is_Valid_Manager (M)
       and then M.Active_Count = 0
       and then M.Conn_Data_Sent = 0
       and then M.Conn_Data_Received = 0
       and then Recv_Max_Bidi <= Protocol_Max_Streams
       and then Recv_Max_Uni <= Protocol_Max_Streams
       and then Send_Max_Bidi <= Protocol_Max_Streams
       and then Send_Max_Uni <= Protocol_Max_Streams,
     Post => Is_Valid_Manager (M);

   --  Open the next locally-initiated bidirectional (HTTP/3 request/WT) or uni stream.
   procedure Open_Local_Stream
     (M         : in out Stream_Manager;
      Pool      : in out Stream_Buf_Pool;
      Is_Uni    : Boolean;
      Is_Server : Boolean;
      Stream_ID : out VarInt_Value;
      Idx       : out Stream_Index;
      Status    : out Status_Code)
   with
     Pre  => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool),
     Post => Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       --  RFC 9000 §4.6: never open beyond the peer's MAX_STREAMS limit.
       and then (if (if Is_Uni then M'Old.Next_Local_Uni_Count >= M'Old.Send_Max_Streams_Uni
                     else M'Old.Next_Local_Bidi_Count >= M'Old.Send_Max_Streams_Bidi)
                 then Status = Table_Full and then M.Streams = M'Old.Streams)
       and then (if Status = Ok then
                   M.Streams (Idx).State /= Unused
                   and then M.Streams (Idx).ID = Stream_ID
                   --  RFC 9000 §2.1: stream ID = 4 * count + initiator/direction type.
                   and then Stream_ID =
                              (if Is_Uni then M'Old.Next_Local_Uni_Count
                               else M'Old.Next_Local_Bidi_Count) * 4
                              + (if Is_Server then (if Is_Uni then 3 else 1)
                                 else (if Is_Uni then 2 else 0)));

   --  Monotonically raise remote MAX_STREAMS limit (bidi or uni <= 2^60, RFC 9000 §19.11).
   procedure Update_Max_Streams
     (M       : in out Stream_Manager;
      Is_Bidi : Boolean;
      New_Max : U64)
   with
     Global => null,
     Pre    => Is_Valid_Manager (M) and then New_Max <= Protocol_Max_Streams,
     Post   => Is_Valid_Manager (M)
       and then M.Streams = M'Old.Streams
       and then (if Is_Bidi then
                   M.Send_Max_Streams_Bidi = U64'Max (M'Old.Send_Max_Streams_Bidi, New_Max)
                   and then M.Send_Max_Streams_Uni = M'Old.Send_Max_Streams_Uni
                 else
                   M.Send_Max_Streams_Uni = U64'Max (M'Old.Send_Max_Streams_Uni, New_Max)
                   and then M.Send_Max_Streams_Bidi = M'Old.Send_Max_Streams_Bidi);

   --  Process incoming MAX_STREAM_DATA by wire Stream_ID.
   procedure Update_Max_Stream_Data_By_ID
     (M         : in out Stream_Manager;
      Stream_ID : VarInt_Value;
      New_Limit : U64;
      Is_Server : Boolean;
      Status    : out Status_Code)
   with
     Pre  => Is_Valid_Manager (M),
     Post => Is_Valid_Manager (M);

   --  Process incoming RESET_STREAM (0x04) frame per RFC 9000 Section 19.4.
   procedure Handle_Reset_Stream
     (M          : in out Stream_Manager;
      Pool       : in out Stream_Buf_Pool;
      Stream_ID  : VarInt_Value;
      Error_Code : U64;
      Final_Size : VarInt_Value;
      Is_Server  : Boolean;
      Status     : out Status_Code)
   with
     Pre  => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool),
     Post => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool);

   --  Process incoming STOP_SENDING (0x05) frame per RFC 9000 Section 19.5.
   procedure Handle_Stop_Sending
     (M          : in out Stream_Manager;
      Pool       : in out Stream_Buf_Pool;
      Stream_ID  : VarInt_Value;
      Error_Code : U64;
      Is_Server  : Boolean;
      Status     : out Status_Code)
   with
     Pre  => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool),
     Post => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool);

   --  Pop next pending RESET_STREAM frame triggered by STOP_SENDING or local abort.
   procedure Next_Reset_Frame
     (M          : in out Stream_Manager;
      Pool       : in out Stream_Buf_Pool;
      Found      : out Boolean;
      Stream_ID  : out VarInt_Value;
      Error_Code : out U64;
      Final_Size : out VarInt_Value)
   with
     Pre  => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool),
     Post => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool);

   --  Pop next stream/connection window replenishment notification.
   procedure Consume_Flow_Updates
     (M            : in out Stream_Manager;
      Need_Conn    : out Boolean;
      Conn_Limit   : out VarInt_Value;
      Need_Stream  : out Boolean;
      Stream_ID    : out VarInt_Value;
      Stream_Limit : out VarInt_Value)
   with
     Pre  => Is_Valid_Manager (M),
     Post => Is_Valid_Manager (M);

   --  RFC 9000 Section 4.6: Automatic MAX_STREAMS (bidi/uni) replenishment as peer streams close.
   procedure Consume_Stream_Limit_Updates
     (M         : in out Stream_Manager;
      Need_Bidi : out Boolean;
      Bidi_Max  : out VarInt_Value;
      Need_Uni  : out Boolean;
      Uni_Max   : out VarInt_Value)
   with
     Pre  => Is_Valid_Manager (M),
     Post => Is_Valid_Manager (M)
       and then Is_Valid_Protocol_Max_Streams (Bidi_Max)
       and then Is_Valid_Protocol_Max_Streams (Uni_Max);

   function Has_Pending_Stream_Limits (M : Stream_Manager) return Boolean is
     (M.Closed_Peer_Bidi >= 8 or else M.Closed_Peer_Uni >= 8);

   --  RFC 9218 Extensible Priorities & HTTP/3 per-stream response tracking.
   procedure Set_Stream_Priority
     (M           : in out Stream_Manager;
      Stream_ID   : VarInt_Value;
      Urgency     : Stream_Urgency;
      Incremental : Boolean;
      Found       : out Boolean)
   with
     Pre  => Is_Valid_Manager (M),
     Post => Is_Valid_Manager (M);

   procedure Set_H3_Responded
     (M         : in out Stream_Manager;
      Stream_ID : VarInt_Value)
   with
     Pre  => Is_Valid_Manager (M),
     Post => Is_Valid_Manager (M);

   function Is_H3_Responded
     (M         : Stream_Manager;
      Stream_ID : VarInt_Value) return Boolean;

   --  Incremental per-stream HTTP/3 framing & static file pump state.
   type H3_Stream_State is record
      Responded   : Boolean := False;
      Mode        : Byte    := 0;
      File_Slot   : Byte    := 0;
      Frag_Slot   : Byte    := 0;
      Rem_Data    : U64     := 0;
      Static_Off  : U64     := 0;
      Static_Size : U64     := 0;
   end record;

   procedure Get_H3_Stream_State
     (M         : Stream_Manager;
      Stream_ID : VarInt_Value;
      Found     : out Boolean;
      St_Out    : out H3_Stream_State);

   procedure Set_H3_Stream_State
     (M         : in out Stream_Manager;
      Stream_ID : VarInt_Value;
      St_In     : H3_Stream_State)
   with
     Pre  => Is_Valid_Manager (M),
     Post => Is_Valid_Manager (M);

   --  Inspect whether outbound TX is blocked on peer MAX_DATA or MAX_STREAM_DATA.
   procedure Check_Peer_Flow_Blocked
     (M              : Stream_Manager;
      Conn_Blocked   : out Boolean;
      Conn_Limit     : out VarInt_Value;
      Stream_Blocked : out Boolean;
      Blocked_SID    : out VarInt_Value;
      Stream_Limit   : out VarInt_Value)
   with
     Pre => Is_Valid_Manager (M);

end Sparquic.Stream;
