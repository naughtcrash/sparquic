pragma SPARK_Mode (On);

with Sparquic.Types;     use Sparquic.Types;
with Sparquic.Transport; use Sparquic.Transport;

package body Sparquic.Worker_Pool with
  Refined_State =>
    (Pool_State =>
       (Inbound_Ring_1,
        Inbound_Ring_2,
        Inbound_Ring_3,
        Inbound_Ring_4,
        Ctrl_2,
        Ctrl_3,
        Ctrl_4,
        Shared_Config_Box,
        Worker_2,
        Worker_3,
        Worker_4))
is
   subtype Secondary_Worker_Index is Worker_Index range 2 .. Max_Workers;

   function Is_Valid_Shared_Cfg (Cfg : Server_Shared_Config) return Boolean is
     (Is_Valid_Server_Config (Cfg.App_Cfg)
      and then Cfg.TLS_Cfg.Cert_Len in 1 .. App_Max_Cert_Size);

   --  =========================================================================
   --  1. State Constituent Declarations (Must Precede All Subprogram Bodies)
   --  =========================================================================
   Queue_Capacity : constant := 256;
   subtype Ring_Slot_Idx   is Natural range 0 .. Queue_Capacity - 1;
   subtype Ring_Count_Type is Natural range 0 .. Queue_Capacity;

   Max_Ring_Batch : constant := Max_RX_Batch;
   subtype Ring_Batch_Count is Natural  range 0 .. Max_Ring_Batch;
   subtype Ring_Batch_Index is Positive range 1 .. Max_Ring_Batch;

   type Flat_Ring_Item is record
      From     : Flat_Endpoint   := Null_Flat_Endpoint;
      Pkt_Len  : Datagram_Length := 0;
      Pkt_Data : Datagram_Buffer := [others => 0];
      Rx_ECN   : ECN_Codepoint   := ECN_Not_ECT;
   end record;

   Empty_Flat_Ring_Item : constant Flat_Ring_Item :=
     (From     => Null_Flat_Endpoint,
      Pkt_Len  => 0,
      Pkt_Data => [others => 0],
      Rx_ECN   => ECN_Not_ECT);

   type Ring_Slot_Array  is array (Ring_Slot_Idx)    of Flat_Ring_Item;
   type Ring_Batch_Array is array (Ring_Batch_Index) of Flat_Ring_Item;
   type Stage_Matrix     is array (Secondary_Worker_Index) of Ring_Batch_Array;
   type Stage_Count_Arr  is array (Secondary_Worker_Index) of Ring_Batch_Count;

   protected type Packet_Ring_Box is
      procedure Reset;
      procedure Check_Items (Has_Any : out Boolean);
      procedure Push_One
        (Item        : Flat_Ring_Item;
         Wake_Needed : out Boolean);
      procedure Push_Batch
        (Items       : Ring_Batch_Array;
         N           : Ring_Batch_Count;
         Wake_Needed : out Boolean);
      procedure Pop_Batch
        (Out_Items : in out Ring_Batch_Array;
         N         : out Ring_Batch_Count);
      procedure Try_Arm_Sleep (Can_Park : out Boolean);
      procedure Disarm_Sleep;
   private
      Slots    : Ring_Slot_Array := [others => Empty_Flat_Ring_Item];
      Head     : Ring_Slot_Idx   := 0;
      Count    : Ring_Count_Type := 0;
      Sleeping : Boolean         := False;
   end Packet_Ring_Box;

   Inbound_Ring_1 : Packet_Ring_Box;
   Inbound_Ring_2 : Packet_Ring_Box;
   Inbound_Ring_3 : Packet_Ring_Box;
   Inbound_Ring_4 : Packet_Ring_Box;

   protected Shared_Config_Box is
      procedure Publish (New_Cfg : Server_Shared_Config)
      with
        Pre => Is_Valid_Shared_Cfg (New_Cfg);

      procedure Sync_Config
        (Local_Gen : in out U64;
         Local_Cfg : in out Server_Shared_Config)
      with
        Pre  => Is_Valid_Shared_Cfg (Local_Cfg),
        Post => Is_Valid_Shared_Cfg (Local_Cfg);

      procedure Get_Drain_Period (Drain_Ms : out U64);
   private
      Current_Cfg : Server_Shared_Config;
      Gen         : U64 := 0;
   end Shared_Config_Box;

   protected type Worker_Control_Box is
      procedure Launch
        (Num_W       : Worker_Index;
         Kernel_Mode : Boolean);
      entry Wait_For_Start
        (Num_W       : out Worker_Index;
         Kernel_Mode : out Boolean);
      procedure Request_Drain;
      procedure Poll_Flags
        (Drain_Req : out Boolean;
         Stop_Req  : out Boolean);
      procedure Ack_Drain (Has_Sess : Boolean);
      procedure Set_Active_Sessions (Has_Sess : Boolean);
      procedure Get_Drain_Status
        (Acked    : out Boolean;
         Has_Sess : out Boolean);
      procedure Request_Stop;
      procedure Report_Stopped (M : Server_Metrics);
      entry Wait_Until_Stopped (M : out Server_Metrics);
   private
      Start_Ready   : Boolean        := False;
      Stopped_Ready : Boolean        := False;
      Cfg_Workers   : Worker_Index   := 2;
      Cfg_Kernel_LB : Boolean        := False;
      Drain_Flag    : Boolean        := False;
      Drain_Acked   : Boolean        := False;
      Active_Sess   : Boolean        := False;
      Stop_Flag     : Boolean        := False;
      Final_Metrics : Server_Metrics := Zero_Metrics;
   end Worker_Control_Box;

   Ctrl_2 : Worker_Control_Box;
   Ctrl_3 : Worker_Control_Box;
   Ctrl_4 : Worker_Control_Box;

   pragma Warnings (GNATprove, Off, "pragma ""Storage_Size"" ignored");
   task Worker_2 with
     Storage_Size => 16 * 1024 * 1024;
   task Worker_3 with
     Storage_Size => 16 * 1024 * 1024;
   task Worker_4 with
     Storage_Size => 16 * 1024 * 1024;
   pragma Warnings (GNATprove, On, "pragma ""Storage_Size"" ignored");

   procedure Map_Conn_BSS is new Sparquic.OS_FFI.FFI_Map_Zero_BSS
     (Index_Type   => Conn_Index,
      Element_Type => QUIC_Connection,
      Array_Type   => Conn_Array);

   procedure Reclaim_Conn_Pages is new Sparquic.OS_FFI.FFI_Reclaim_Tail_Pages
     (Index_Type   => Conn_Index,
      Element_Type => QUIC_Connection,
      Array_Type   => Conn_Array);

   --  =========================================================================
   --  2. Fast Prefix Copy Helpers (Avoids Why3 Nested Slice Axioms)
   --  =========================================================================
   procedure Build_Ring_Item
     (From   : Endpoint;
      Rx_ECN : ECN_Codepoint;
      Pkt    : Datagram;
      Dst    : in out Flat_Ring_Item)
   with
     Global => null,
     Inline
   is
   begin
      Dst.From    := From_Endpoint (From);
      Dst.Rx_ECN  := Rx_ECN;
      Dst.Pkt_Len := Pkt.Length;
      for B in 1 .. Pkt.Length loop
         Dst.Pkt_Data (B) := Pkt.Data (B);
      end loop;
   end Build_Ring_Item;

   procedure Copy_Ring_Item
     (Src : Flat_Ring_Item;
      Dst : in out Flat_Ring_Item)
   with
     Global => null,
     Inline
   is
   begin
      Dst.From    := Src.From;
      Dst.Rx_ECN  := Src.Rx_ECN;
      Dst.Pkt_Len := Src.Pkt_Len;
      for B in 1 .. Src.Pkt_Len loop
         Dst.Pkt_Data (B) := Src.Pkt_Data (B);
      end loop;
   end Copy_Ring_Item;

   procedure Extract_Ring_Datagram
     (Src : Flat_Ring_Item;
      Pkt : in out Datagram)
   with
     Global => null,
     Inline
   is
   begin
      Pkt.Length := Src.Pkt_Len;
      for B in 1 .. Src.Pkt_Len loop
         Pkt.Data (B) := Src.Pkt_Data (B);
      end loop;
   end Extract_Ring_Datagram;

   --  =========================================================================
   --  3. Protected Bodies & Shard Helpers
   --  =========================================================================
   procedure Init_Worker_Shard
     (S     : out Shard_State;
      Conns : out Conn_Array;
      ID    : Worker_Index;
      Count : Worker_Index)
   is
   begin
      Init_Shard (S, ID, Count);
      Map_Conn_BSS (Conns);
   end Init_Worker_Shard;

   procedure Maybe_Reclaim_Shard_Tail
     (S     : in out Shard_State;
      Conns : in out Conn_Array)
   is
      Old_HW : Conn_Count;
      New_HW : Conn_Count;
   begin
      if S.Table.High_Water >= 64
        and then S.Table.Active_Count <= S.Table.High_Water / 2
      then
         Prepare_Tail_Shrink (S.Table, Old_HW, New_HW);
         if Old_HW > New_HW then
            Reclaim_Conn_Pages
              (Conns, Conn_Index (New_HW + 1), Conn_Index (Old_HW));
         end if;
      end if;
   end Maybe_Reclaim_Shard_Tail;

   protected body Packet_Ring_Box is
      procedure Reset is
      begin
         Head     := 0;
         Count    := 0;
         Sleeping := False;
      end Reset;

      procedure Check_Items (Has_Any : out Boolean) is
      begin
         Has_Any := (Count > 0);
      end Check_Items;

      procedure Push_One
        (Item        : Flat_Ring_Item;
         Wake_Needed : out Boolean)
      is
      begin
         if Count < Queue_Capacity then
            declare
               Tail_Idx : constant Ring_Slot_Idx :=
                 (Head + Count) mod Queue_Capacity;
            begin
               Copy_Ring_Item (Item, Slots (Tail_Idx));
               Count := Count + 1;
            end;
         end if;
         Wake_Needed := Sleeping;
         Sleeping    := False;
      end Push_One;

      procedure Push_Batch
        (Items       : Ring_Batch_Array;
         N           : Ring_Batch_Count;
         Wake_Needed : out Boolean)
      is
      begin
         for I in 1 .. N loop
            exit when Count = Queue_Capacity;
            declare
               Tail_Idx : constant Ring_Slot_Idx :=
                 (Head + Count) mod Queue_Capacity;
            begin
               Copy_Ring_Item (Items (I), Slots (Tail_Idx));
               Count := Count + 1;
            end;
         end loop;
         if N > 0 then
            Wake_Needed := Sleeping;
            Sleeping    := False;
         else
            Wake_Needed := False;
         end if;
      end Push_Batch;

      procedure Pop_Batch
        (Out_Items : in out Ring_Batch_Array;
         N         : out Ring_Batch_Count)
      is
      begin
         N := 0;
         while N < Max_Ring_Batch and then Count > 0 loop
            pragma Loop_Invariant
              (N < Max_Ring_Batch and then Count in 1 .. Queue_Capacity);
            pragma Loop_Variant (Decreases => Count);
            N := N + 1;
            Copy_Ring_Item (Slots (Head), Out_Items (N));
            Head  := (Head + 1) mod Queue_Capacity;
            Count := Count - 1;
         end loop;
      end Pop_Batch;

      procedure Try_Arm_Sleep (Can_Park : out Boolean) is
      begin
         if Count = 0 then
            Sleeping := True;
            Can_Park := True;
         else
            Sleeping := False;
            Can_Park := False;
         end if;
      end Try_Arm_Sleep;

      procedure Disarm_Sleep is
      begin
         Sleeping := False;
      end Disarm_Sleep;
   end Packet_Ring_Box;

   protected body Shared_Config_Box is
      procedure Publish (New_Cfg : Server_Shared_Config) is
      begin
         Current_Cfg := New_Cfg;
         Gen         := Gen + 1;
      end Publish;

      procedure Sync_Config
        (Local_Gen : in out U64;
         Local_Cfg : in out Server_Shared_Config)
      is
      begin
         if Local_Gen /= Gen and then Is_Valid_Shared_Cfg (Current_Cfg) then
            Local_Cfg := Current_Cfg;
            Local_Gen := Gen;
         end if;
      end Sync_Config;

      procedure Get_Drain_Period (Drain_Ms : out U64) is
      begin
         Drain_Ms := Current_Cfg.App_Cfg.Drain_Period_Ms;
      end Get_Drain_Period;
   end Shared_Config_Box;

   protected body Worker_Control_Box is
      procedure Launch
        (Num_W       : Worker_Index;
         Kernel_Mode : Boolean)
      is
      begin
         Cfg_Workers   := Num_W;
         Cfg_Kernel_LB := Kernel_Mode;
         Drain_Flag    := False;
         Drain_Acked   := False;
         Active_Sess   := False;
         Stop_Flag     := False;
         Final_Metrics := Zero_Metrics;
         Stopped_Ready := False;
         Start_Ready   := True;
      end Launch;

      entry Wait_For_Start
        (Num_W       : out Worker_Index;
         Kernel_Mode : out Boolean) when Start_Ready
      is
      begin
         Num_W       := Cfg_Workers;
         Kernel_Mode := Cfg_Kernel_LB;
         Start_Ready := False;
      end Wait_For_Start;

      procedure Request_Drain is
      begin
         Drain_Flag := True;
      end Request_Drain;

      procedure Poll_Flags
        (Drain_Req : out Boolean;
         Stop_Req  : out Boolean)
      is
      begin
         Drain_Req := Drain_Flag;
         Stop_Req  := Stop_Flag;
      end Poll_Flags;

      procedure Ack_Drain (Has_Sess : Boolean) is
      begin
         Active_Sess := Has_Sess;
         Drain_Acked := True;
      end Ack_Drain;

      procedure Set_Active_Sessions (Has_Sess : Boolean) is
      begin
         Active_Sess := Has_Sess;
      end Set_Active_Sessions;

      procedure Get_Drain_Status
        (Acked    : out Boolean;
         Has_Sess : out Boolean)
      is
      begin
         Acked    := Drain_Acked;
         Has_Sess := Active_Sess;
      end Get_Drain_Status;

      procedure Request_Stop is
      begin
         Stop_Flag := True;
      end Request_Stop;

      procedure Report_Stopped (M : Server_Metrics) is
      begin
         Final_Metrics := M;
         Start_Ready   := False;
         Stopped_Ready := True;
      end Report_Stopped;

      entry Wait_Until_Stopped (M : out Server_Metrics) when Stopped_Ready is
      begin
         M             := Final_Metrics;
         Stopped_Ready := False;
      end Wait_Until_Stopped;
   end Worker_Control_Box;

   --  =========================================================================
   --  4. Protected Mailbox & Control Dispatch Helpers
   --  =========================================================================
   procedure Reset_Ring (W : Worker_Index) is
   begin
      case W is
         when 1 => Inbound_Ring_1.Reset;
         when 2 => Inbound_Ring_2.Reset;
         when 3 => Inbound_Ring_3.Reset;
         when 4 => Inbound_Ring_4.Reset;
      end case;
   end Reset_Ring;

   procedure Check_Ring_Items
     (W       : Worker_Index;
      Has_Any : out Boolean)
   is
   begin
      case W is
         when 1 => Inbound_Ring_1.Check_Items (Has_Any);
         when 2 => Inbound_Ring_2.Check_Items (Has_Any);
         when 3 => Inbound_Ring_3.Check_Items (Has_Any);
         when 4 => Inbound_Ring_4.Check_Items (Has_Any);
      end case;
   end Check_Ring_Items;

   procedure Push_One_To_Ring
     (W           : Worker_Index;
      Item        : Flat_Ring_Item;
      Wake_Needed : out Boolean)
   is
   begin
      case W is
         when 1 => Inbound_Ring_1.Push_One (Item, Wake_Needed);
         when 2 => Inbound_Ring_2.Push_One (Item, Wake_Needed);
         when 3 => Inbound_Ring_3.Push_One (Item, Wake_Needed);
         when 4 => Inbound_Ring_4.Push_One (Item, Wake_Needed);
      end case;
   end Push_One_To_Ring;

   procedure Push_Batch_To_Ring
     (W           : Secondary_Worker_Index;
      Items       : Ring_Batch_Array;
      N           : Ring_Batch_Count;
      Wake_Needed : out Boolean)
   is
   begin
      case W is
         when 2 => Inbound_Ring_2.Push_Batch (Items, N, Wake_Needed);
         when 3 => Inbound_Ring_3.Push_Batch (Items, N, Wake_Needed);
         when 4 => Inbound_Ring_4.Push_Batch (Items, N, Wake_Needed);
      end case;
   end Push_Batch_To_Ring;

   procedure Pop_Batch_From_Ring
     (W         : Worker_Index;
      Out_Items : in out Ring_Batch_Array;
      N         : out Ring_Batch_Count)
   is
   begin
      case W is
         when 1 => Inbound_Ring_1.Pop_Batch (Out_Items, N);
         when 2 => Inbound_Ring_2.Pop_Batch (Out_Items, N);
         when 3 => Inbound_Ring_3.Pop_Batch (Out_Items, N);
         when 4 => Inbound_Ring_4.Pop_Batch (Out_Items, N);
      end case;
   end Pop_Batch_From_Ring;

   procedure Arm_Ring_Sleep
     (W        : Secondary_Worker_Index;
      Can_Park : out Boolean)
   is
   begin
      case W is
         when 2 => Inbound_Ring_2.Try_Arm_Sleep (Can_Park);
         when 3 => Inbound_Ring_3.Try_Arm_Sleep (Can_Park);
         when 4 => Inbound_Ring_4.Try_Arm_Sleep (Can_Park);
      end case;
   end Arm_Ring_Sleep;

   procedure Disarm_Ring_Sleep (W : Secondary_Worker_Index) is
   begin
      case W is
         when 2 => Inbound_Ring_2.Disarm_Sleep;
         when 3 => Inbound_Ring_3.Disarm_Sleep;
         when 4 => Inbound_Ring_4.Disarm_Sleep;
      end case;
   end Disarm_Ring_Sleep;

   procedure Launch_Ctrl
     (W           : Secondary_Worker_Index;
      Num_W       : Worker_Index;
      Kernel_Mode : Boolean)
   is
   begin
      case W is
         when 2 => Ctrl_2.Launch (Num_W, Kernel_Mode);
         when 3 => Ctrl_3.Launch (Num_W, Kernel_Mode);
         when 4 => Ctrl_4.Launch (Num_W, Kernel_Mode);
      end case;
   end Launch_Ctrl;

   procedure Poll_Ctrl
     (W         : Secondary_Worker_Index;
      Drain_Req : out Boolean;
      Stop_Req  : out Boolean)
   is
   begin
      case W is
         when 2 => Ctrl_2.Poll_Flags (Drain_Req, Stop_Req);
         when 3 => Ctrl_3.Poll_Flags (Drain_Req, Stop_Req);
         when 4 => Ctrl_4.Poll_Flags (Drain_Req, Stop_Req);
      end case;
   end Poll_Ctrl;

   procedure Ack_Ctrl_Drain
     (W        : Secondary_Worker_Index;
      Has_Sess : Boolean)
   is
   begin
      case W is
         when 2 => Ctrl_2.Ack_Drain (Has_Sess);
         when 3 => Ctrl_3.Ack_Drain (Has_Sess);
         when 4 => Ctrl_4.Ack_Drain (Has_Sess);
      end case;
   end Ack_Ctrl_Drain;

   procedure Set_Ctrl_Sessions
     (W        : Secondary_Worker_Index;
      Has_Sess : Boolean)
   is
   begin
      case W is
         when 2 => Ctrl_2.Set_Active_Sessions (Has_Sess);
         when 3 => Ctrl_3.Set_Active_Sessions (Has_Sess);
         when 4 => Ctrl_4.Set_Active_Sessions (Has_Sess);
      end case;
   end Set_Ctrl_Sessions;

   procedure Get_Ctrl_Drain_Status
     (W        : Secondary_Worker_Index;
      Acked    : out Boolean;
      Has_Sess : out Boolean)
   is
   begin
      case W is
         when 2 => Ctrl_2.Get_Drain_Status (Acked, Has_Sess);
         when 3 => Ctrl_3.Get_Drain_Status (Acked, Has_Sess);
         when 4 => Ctrl_4.Get_Drain_Status (Acked, Has_Sess);
      end case;
   end Get_Ctrl_Drain_Status;

   procedure Request_Ctrl_Drain (W : Secondary_Worker_Index) is
   begin
      case W is
         when 2 => Ctrl_2.Request_Drain;
         when 3 => Ctrl_3.Request_Drain;
         when 4 => Ctrl_4.Request_Drain;
      end case;
   end Request_Ctrl_Drain;

   procedure Request_Ctrl_Stop (W : Secondary_Worker_Index) is
   begin
      case W is
         when 2 => Ctrl_2.Request_Stop;
         when 3 => Ctrl_3.Request_Stop;
         when 4 => Ctrl_4.Request_Stop;
      end case;
   end Request_Ctrl_Stop;

   procedure Report_Ctrl_Stopped
     (W : Secondary_Worker_Index;
      M : Server_Metrics)
   is
   begin
      case W is
         when 2 => Ctrl_2.Report_Stopped (M);
         when 3 => Ctrl_3.Report_Stopped (M);
         when 4 => Ctrl_4.Report_Stopped (M);
      end case;
   end Report_Ctrl_Stopped;

   procedure Add_Metrics
     (Acc : in out Server_Metrics;
      Add : Server_Metrics)
   is
   begin
      Acc.Packets_Rx       := Saturating_Add (Acc.Packets_Rx, Add.Packets_Rx);
      Acc.Packets_Tx       := Saturating_Add (Acc.Packets_Tx, Add.Packets_Tx);
      Acc.Handshakes_Ok    := Saturating_Add (Acc.Handshakes_Ok, Add.Handshakes_Ok);
      Acc.Retries_Sent     := Saturating_Add (Acc.Retries_Sent, Add.Retries_Sent);
      Acc.Version_Negs     := Saturating_Add (Acc.Version_Negs, Add.Version_Negs);
      Acc.Stateless_Resets := Saturating_Add (Acc.Stateless_Resets, Add.Stateless_Resets);
      Acc.Replay_Drops     := Saturating_Add (Acc.Replay_Drops, Add.Replay_Drops);
      Acc.Key_Updates      := Saturating_Add (Acc.Key_Updates, Add.Key_Updates);
      Acc.PTO_Retransmits  := Saturating_Add (Acc.PTO_Retransmits, Add.PTO_Retransmits);
      Acc.Send_Errors      := Saturating_Add (Acc.Send_Errors, Add.Send_Errors);
   end Add_Metrics;

   --  =========================================================================
   --  5. Verified Per-Worker Step Engines (in out S & Conns -> Fast Why3 VCs!)
   --  =========================================================================
   procedure Run_Reuseport_Step
     (My_ID       : Worker_Index;
      Num_Workers : Worker_Index;
      S           : in out Shard_State;
      Conns       : in out Conn_Array;
      Local_Gen   : in out U64;
      Local_Cfg   : in out Server_Shared_Config;
      Rx_Buf      : in out RX_Batch_Array;
      Pop_Buf     : in out Ring_Batch_Array;
      Pkt_Scratch : in out Datagram;
      Wait_Ms     : Natural)
   with
     Pre  => My_ID <= Num_Workers
       and then Is_Valid_Shard (S)
       and then Is_Valid_Shared_Cfg (Local_Cfg),
     Post => Is_Valid_Shard (S)
       and then Is_Valid_Shared_Cfg (Local_Cfg)
   is
      Has_Ev      : Boolean;
      Has_Pending : Boolean;
      Rx_Cnt      : RX_Batch_Count;
      Pop_N       : Ring_Batch_Count;
      St          : Status_Code;
      Now_Ms      : U64;
      Has_Tag     : Boolean;
      Tgt         : Worker_Index;
   begin
      Wait_Readable (Timeout_Ms => Wait_Ms, Readable => Has_Ev, Status => St);
      Monotonic_Time_Ms (Now_Ms);
      Shared_Config_Box.Sync_Config (Local_Gen, Local_Cfg);

      Check_Ring_Items (My_ID, Has_Pending);
      if Has_Pending then
         for Mig_Round in 1 .. 8 loop
            pragma Loop_Invariant (Is_Valid_Shard (S));
            Pop_Batch_From_Ring (My_ID, Pop_Buf, Pop_N);
            exit when Pop_N = 0;
            for K in 1 .. Pop_N loop
               pragma Loop_Invariant (Is_Valid_Shard (S));
               if Pop_Buf (K).Pkt_Len >= 10 then
                  Extract_Ring_Datagram (Pop_Buf (K), Pkt_Scratch);
                  Handle_Datagram
                    (S, Conns, Local_Cfg,
                     To_Endpoint (Pop_Buf (K).From),
                     Pkt_Scratch,
                     Now_Ms,
                     Pop_Buf (K).Rx_ECN);
               end if;
            end loop;
            exit when Pop_N < Max_Ring_Batch;
         end loop;
      end if;

      if Has_Ev and then St = Ok then
         for Round in 1 .. 4 loop
            pragma Loop_Invariant (Is_Valid_Shard (S));
            Receive_Batch_ECN (Rx_Buf, Rx_Cnt, St);
            exit when St /= Ok or else Rx_Cnt = 0;
            declare
               Mig_Wake : array (Worker_Index) of Boolean := [others => False];
               Mig_Item : Flat_Ring_Item := Empty_Flat_Ring_Item;
               Wake_Now : Boolean;
            begin
               for I in 1 .. Rx_Cnt loop
                  pragma Loop_Invariant (Is_Valid_Shard (S));
                  if Rx_Buf (I).Pkt.Length >= 10 then
                     Check_Shard_Tag_Packet
                       (Rx_Buf (I).Pkt, Num_Workers, Tgt, Has_Tag);
                     if not Has_Tag or else Tgt = My_ID then
                        Handle_Datagram
                          (S, Conns, Local_Cfg,
                           Rx_Buf (I).From,
                           Rx_Buf (I).Pkt,
                           Now_Ms,
                           Rx_Buf (I).Rx_ECN);
                     else
                        Build_Ring_Item
                          (Rx_Buf (I).From,
                           Rx_Buf (I).Rx_ECN,
                           Rx_Buf (I).Pkt,
                           Mig_Item);
                        Push_One_To_Ring (Tgt, Mig_Item, Wake_Now);
                        Mig_Wake (Tgt) := Mig_Wake (Tgt) or else Wake_Now or else True;
                     end if;
                  end if;
               end loop;
               for W in 1 .. Num_Workers loop
                  if Mig_Wake (W) then
                     Unpark_Worker (W);
                  end if;
               end loop;
            end;
            if S.Dirty_Count > 0 or else S.Pending_TX > 0 then
               Flush_Dirty (S, Conns, Now_Ms);
            end if;
            exit when Rx_Cnt < Max_RX_Batch;
         end loop;
      end if;

      if S.Dirty_Count > 0 or else S.Pending_TX > 0 then
         Flush_Dirty (S, Conns, Now_Ms);
      end if;

      if Now_Ms /= S.Last_Tick_Ms then
         Tick_Connections (S, Conns, Now_Ms, Local_Cfg.App_Cfg);
         Maybe_Reclaim_Shard_Tail (S, Conns);
      end if;
   end Run_Reuseport_Step;

   procedure Run_Secondary_Loop
     (My_ID       : Secondary_Worker_Index;
      Num_Workers : Worker_Index;
      Kernel_LB   : Boolean;
      S           : in out Shard_State;
      Conns       : in out Conn_Array)
   with
     Pre  => My_ID <= Num_Workers and then Is_Valid_Shard (S),
     Post => Is_Valid_Shard (S)
   is
      Local_Cfg   : Server_Shared_Config;
      Local_Gen   : U64              := 0;
      Rx_Buf      : RX_Batch_Array   := [others => Empty_RX_Batch_Item];
      Pop_Buf     : Ring_Batch_Array := [others => Empty_Flat_Ring_Item];
      Pkt_Scratch : Datagram         := Empty_Datagram;
      Goaway_Sent : Boolean          := False;
      Drain_Req   : Boolean;
      Stop_Req    : Boolean;
      Can_Park    : Boolean;
      Batch_N     : Ring_Batch_Count;
      Spin        : Natural range 0 .. 256 := 0;
      Now_Ms      : U64;
      Drain_Ms    : U64;
   begin
      Activate_Worker_Socket (My_ID);
      Shared_Config_Box.Sync_Config (Local_Gen, Local_Cfg);

      if Kernel_LB then
         loop
            pragma Loop_Invariant
              (Is_Valid_Shard (S)
               and then Is_Valid_Shared_Cfg (Local_Cfg));
            Poll_Ctrl (My_ID, Drain_Req, Stop_Req);
            exit when Stop_Req;
            if not Goaway_Sent and then Drain_Req then
               Monotonic_Time_Ms (Now_Ms);
               Send_Shutdown_Goaway (S, Conns, Now_Ms);
               Ack_Ctrl_Drain (My_ID, Has_Active_Sessions (S, Conns));
               Goaway_Sent := True;
            end if;
            Run_Reuseport_Step
              (My_ID       => My_ID,
               Num_Workers => Num_Workers,
               S           => S,
               Conns       => Conns,
               Local_Gen   => Local_Gen,
               Local_Cfg   => Local_Cfg,
               Rx_Buf      => Rx_Buf,
               Pop_Buf     => Pop_Buf,
               Pkt_Scratch => Pkt_Scratch,
               Wait_Ms     =>
                 (if S.Table.Active_Count > 0 or else Drain_Req
                  then 2
                  else 250));
            Set_Ctrl_Sessions (My_ID, Has_Active_Sessions (S, Conns));
         end loop;
      else
         loop
            pragma Loop_Invariant
              (Is_Valid_Shard (S)
               and then Is_Valid_Shared_Cfg (Local_Cfg));
            Pop_Batch_From_Ring (My_ID, Pop_Buf, Batch_N);
            if Batch_N > 0 then
               Spin := 0;
               Monotonic_Time_Ms (Now_Ms);
               Shared_Config_Box.Sync_Config (Local_Gen, Local_Cfg);
               for Sub in 1 .. 4 loop
                  pragma Loop_Invariant
                    (Is_Valid_Shard (S)
                     and then Is_Valid_Shared_Cfg (Local_Cfg));
                  for K in 1 .. Batch_N loop
                     pragma Loop_Invariant (Is_Valid_Shard (S));
                     if Pop_Buf (K).Pkt_Len >= 10 then
                        Extract_Ring_Datagram (Pop_Buf (K), Pkt_Scratch);
                        Handle_Datagram
                          (S, Conns, Local_Cfg,
                           To_Endpoint (Pop_Buf (K).From),
                           Pkt_Scratch,
                           Now_Ms,
                           Pop_Buf (K).Rx_ECN);
                     end if;
                  end loop;
                  if S.Dirty_Count >= 16 or else S.Pending_TX >= 32 then
                     Flush_Dirty (S, Conns, Now_Ms);
                  end if;
                  exit when Batch_N < Max_Ring_Batch or else Sub = 4;
                  Pop_Batch_From_Ring (My_ID, Pop_Buf, Batch_N);
                  exit when Batch_N = 0;
               end loop;

               if S.Dirty_Count > 0 or else S.Pending_TX > 0 then
                  Flush_Dirty (S, Conns, Now_Ms);
               end if;
               if Now_Ms /= S.Last_Tick_Ms then
                  Tick_Connections (S, Conns, Now_Ms, Local_Cfg.App_Cfg);
                  Maybe_Reclaim_Shard_Tail (S, Conns);
                  Set_Ctrl_Sessions (My_ID, Has_Active_Sessions (S, Conns));
               end if;

               if not Goaway_Sent then
                  Poll_Ctrl (My_ID, Drain_Req, Stop_Req);
                  if Drain_Req then
                     Send_Shutdown_Goaway (S, Conns, Now_Ms);
                     Ack_Ctrl_Drain (My_ID, Has_Active_Sessions (S, Conns));
                     Goaway_Sent := True;
                  end if;
                  exit when Stop_Req;
               end if;
            else
               Poll_Ctrl (My_ID, Drain_Req, Stop_Req);
               if not Goaway_Sent and then Drain_Req then
                  Monotonic_Time_Ms (Now_Ms);
                  Send_Shutdown_Goaway (S, Conns, Now_Ms);
                  Ack_Ctrl_Drain (My_ID, Has_Active_Sessions (S, Conns));
                  Goaway_Sent := True;
               end if;
               exit when Stop_Req;

               if S.Table.Active_Count > 0 and then Spin < 256 then
                  Spin := Spin + 1;
                  CPU_Relax;
               else
                  Spin := 0;
                  Set_Ctrl_Sessions (My_ID, Has_Active_Sessions (S, Conns));
                  Arm_Ring_Sleep (My_ID, Can_Park);
                  if Can_Park then
                     Poll_Ctrl (My_ID, Drain_Req, Stop_Req);
                     if not Stop_Req
                       and then (Goaway_Sent or else not Drain_Req)
                     then
                        Park_Worker
                          (My_ID,
                           (if S.Table.Active_Count = 0 and then not Drain_Req
                            then -1
                            else 10));
                     end if;
                     Disarm_Ring_Sleep (My_ID);
                  end if;

                  if S.Table.Active_Count > 0 then
                     declare
                        Still_Pending : Boolean;
                     begin
                        Check_Ring_Items (My_ID, Still_Pending);
                        if not Still_Pending then
                           Monotonic_Time_Ms (Now_Ms);
                           Shared_Config_Box.Sync_Config (Local_Gen, Local_Cfg);
                           Tick_Connections (S, Conns, Now_Ms, Local_Cfg.App_Cfg);
                           Maybe_Reclaim_Shard_Tail (S, Conns);
                           Set_Ctrl_Sessions (My_ID, Has_Active_Sessions (S, Conns));
                        end if;
                     end;
                  end if;
               end if;
            end if;
         end loop;
      end if;

      Monotonic_Time_Ms (Now_Ms);
      Shared_Config_Box.Get_Drain_Period (Drain_Ms);
      Begin_Graceful_Shutdown (S, Conns, Now_Ms, Drain_Ms);
      Close_Shard (S, Conns);
      Report_Ctrl_Stopped (My_ID, S.Metrics);
   end Run_Secondary_Loop;

   task body Worker_2 is
      Num_W       : Worker_Index;
      Kernel_Mode : Boolean;
   begin
      loop
         Ctrl_2.Wait_For_Start (Num_W, Kernel_Mode);
         Init_Worker_Shard (Shard_2, Conns_2, 2, Num_W);
         if 2 <= Num_W then
            Run_Secondary_Loop (2, Num_W, Kernel_Mode, Shard_2, Conns_2);
         else
            Ctrl_2.Report_Stopped (Shard_2.Metrics);
         end if;
      end loop;
   end Worker_2;

   task body Worker_3 is
      Num_W       : Worker_Index;
      Kernel_Mode : Boolean;
   begin
      loop
         Ctrl_3.Wait_For_Start (Num_W, Kernel_Mode);
         Init_Worker_Shard (Shard_3, Conns_3, 3, Num_W);
         if 3 <= Num_W then
            Run_Secondary_Loop (3, Num_W, Kernel_Mode, Shard_3, Conns_3);
         else
            Ctrl_3.Report_Stopped (Shard_3.Metrics);
         end if;
      end loop;
   end Worker_3;

   task body Worker_4 is
      Num_W       : Worker_Index;
      Kernel_Mode : Boolean;
   begin
      loop
         Ctrl_4.Wait_For_Start (Num_W, Kernel_Mode);
         Init_Worker_Shard (Shard_4, Conns_4, 4, Num_W);
         if Num_W = 4 then
            Run_Secondary_Loop (4, Num_W, Kernel_Mode, Shard_4, Conns_4);
         else
            Ctrl_4.Report_Stopped (Shard_4.Metrics);
         end if;
      end loop;
   end Worker_4;

   --  =========================================================================
   --  6. Coordinator (Worker 1) Multi-Worker Fanout & Lifecycle Loop
   --  =========================================================================
   procedure Run_Fanout_Step
     (Num_Workers : Worker_Index;
      S1          : in out Shard_State;
      Conns1      : in out Conn_Array;
      Local_Cfg   : Server_Shared_Config;
      Rx_Batch    : in out RX_Batch_Array;
      Stage_Bufs  : in out Stage_Matrix;
      Wait_Ms     : Natural;
      Sock_Closed : out Boolean)
   with
     Pre  => Num_Workers > 1
       and then Is_Valid_Shard (S1)
       and then Is_Valid_Shared_Cfg (Local_Cfg),
     Post => Is_Valid_Shard (S1)
   is
      Has_Event   : Boolean;
      St          : Status_Code;
      Now_Ms      : U64;
      Rx_Count    : RX_Batch_Count;
      Rx_Targets  : array (RX_Batch_Index) of Worker_Index := [others => 1];
      Stage_Cnt   : Stage_Count_Arr;
      Shard1_N    : Natural;
      Wake_Needed : Boolean;
   begin
      Sock_Closed := False;
      Wait_Readable
        (Timeout_Ms => Wait_Ms,
         Readable   => Has_Event,
         Status     => St);
      if St = Closed then
         Sock_Closed := True;
         return;
      end if;
      Monotonic_Time_Ms (Now_Ms);

      if Has_Event then
         for Round in 1 .. 8 loop
            pragma Loop_Invariant (Is_Valid_Shard (S1));
            Receive_Batch_ECN (Rx_Batch, Rx_Count, St);
            exit when St /= Ok or else Rx_Count = 0;

            Stage_Cnt := [others => 0];
            Shard1_N  := 0;

            for I in 1 .. Rx_Count loop
               pragma Loop_Invariant
                 (Shard1_N <= I - 1
                  and then (for all W in Secondary_Worker_Index =>
                              Stage_Cnt (W) <= I - 1));
               if Rx_Batch (I).Pkt.Length >= 10 then
                  declare
                     Tgt : constant Worker_Index :=
                       Route_Packet_Shard
                         (Rx_Batch (I).From, Rx_Batch (I).Pkt, Num_Workers);
                  begin
                     Rx_Targets (I) := Tgt;
                     if Tgt = 1 then
                        Shard1_N := Shard1_N + 1;
                     else
                        declare
                           W    : constant Secondary_Worker_Index := Tgt;
                           Next : constant Ring_Batch_Index := Stage_Cnt (W) + 1;
                        begin
                           Build_Ring_Item
                             (Rx_Batch (I).From,
                              Rx_Batch (I).Rx_ECN,
                              Rx_Batch (I).Pkt,
                              Stage_Bufs (W) (Next));
                           Stage_Cnt (W) := Next;
                        end;
                     end if;
                  end;
               end if;
            end loop;

            for W in 2 .. Num_Workers loop
               if Stage_Cnt (W) > 0 then
                  Push_Batch_To_Ring
                    (W, Stage_Bufs (W), Stage_Cnt (W), Wake_Needed);
                  if Wake_Needed then
                     Unpark_Worker (W);
                  end if;
               end if;
            end loop;

            if Shard1_N > 0 then
               for I in 1 .. Rx_Count loop
                  pragma Loop_Invariant (Is_Valid_Shard (S1));
                  if Rx_Batch (I).Pkt.Length >= 10
                    and then Rx_Targets (I) = 1
                  then
                     Handle_Datagram
                       (S1, Conns1, Local_Cfg,
                        Rx_Batch (I).From,
                        Rx_Batch (I).Pkt,
                        Now_Ms,
                        Rx_Batch (I).Rx_ECN);
                  end if;
               end loop;
            end if;

            if S1.Dirty_Count >= 16 or else S1.Pending_TX >= 32 then
               Flush_Dirty (S1, Conns1, Now_Ms);
            end if;

            exit when Rx_Count < Max_RX_Batch;
         end loop;

         if S1.Dirty_Count > 0 or else S1.Pending_TX > 0 then
            Flush_Dirty (S1, Conns1, Now_Ms);
         end if;
         if Now_Ms /= S1.Last_Tick_Ms then
            Tick_Connections (S1, Conns1, Now_Ms, Local_Cfg.App_Cfg);
            Maybe_Reclaim_Shard_Tail (S1, Conns1);
         end if;
      else
         Tick_Connections (S1, Conns1, Now_Ms, Local_Cfg.App_Cfg);
         Maybe_Reclaim_Shard_Tail (S1, Conns1);
      end if;
   end Run_Fanout_Step;

   procedure Check_All_Drained
     (Num_Workers : Worker_Index;
      S1          : Shard_State;
      Conns1      : Conn_Array;
      All_Done    : out Boolean)
   with
     Pre => Num_Workers > 1 and then Is_Valid_Shard (S1)
   is
      Acked    : Boolean;
      Has_Sess : Boolean;
   begin
      if Has_Active_Sessions (S1, Conns1) then
         All_Done := False;
         return;
      end if;
      for W in 2 .. Num_Workers loop
         Get_Ctrl_Drain_Status (W, Acked, Has_Sess);
         if not Acked or else Has_Sess then
            All_Done := False;
            return;
         end if;
      end loop;
      All_Done := True;
   end Check_All_Drained;

   procedure Run_Coordinator_Loop
     (Num_Workers   : Worker_Index;
      Cfg           : Server_Shared_Config;
      S1            : in out Shard_State;
      Conns1        : in out Conn_Array;
      Total_Metrics : out Server_Metrics)
   with
     Pre => Num_Workers > 1
       and then Is_Valid_Shard (S1)
       and then Is_Valid_Shared_Cfg (Cfg)
   is
      Kernel_LB    : constant Boolean := Has_Kernel_Reuseport_LB;
      Local_Cfg    : Server_Shared_Config := Cfg;
      Local_Gen    : U64              := 0;
      Rx_Batch     : RX_Batch_Array   := [others => Empty_RX_Batch_Item];
      Pop_Buf_1    : Ring_Batch_Array := [others => Empty_Flat_Ring_Item];
      Stage_Bufs   : Stage_Matrix     :=
        [others => [others => Empty_Flat_Ring_Item]];
      Pkt_Scratch1 : Datagram         := Empty_Datagram;
      Shutdown_Req : Boolean          := False;
      Reload_Req   : Boolean;
      Now_Ms       : U64;
   begin
      for W in Worker_Index loop
         Reset_Ring (W);
      end loop;

      Shared_Config_Box.Publish (Local_Cfg);
      Shared_Config_Box.Sync_Config (Local_Gen, Local_Cfg);

      Activate_Worker_Socket (1);

      for W in 2 .. Num_Workers loop
         Launch_Ctrl (W, Num_Workers, Kernel_LB);
      end loop;

      Unmask_Coordinator_Signals;

      while not Shutdown_Req loop
         pragma Loop_Invariant
           (Is_Valid_Shard (S1)
            and then Is_Valid_Shared_Cfg (Local_Cfg));
         if Kernel_LB then
            Run_Reuseport_Step
              (My_ID       => 1,
               Num_Workers => Num_Workers,
               S           => S1,
               Conns       => Conns1,
               Local_Gen   => Local_Gen,
               Local_Cfg   => Local_Cfg,
               Rx_Buf      => Rx_Batch,
               Pop_Buf     => Pop_Buf_1,
               Pkt_Scratch => Pkt_Scratch1,
               Wait_Ms     =>
                 (if S1.Table.Active_Count > 0 then 2 else 250));
         else
            declare
               Closed_Now : Boolean;
            begin
               Run_Fanout_Step
                 (Num_Workers => Num_Workers,
                  S1          => S1,
                  Conns1      => Conns1,
                  Local_Cfg   => Local_Cfg,
                  Rx_Batch    => Rx_Batch,
                  Stage_Bufs  => Stage_Bufs,
                  Wait_Ms     =>
                    (if S1.Table.Active_Count > 0 then 20 else 250),
                  Sock_Closed => Closed_Now);
               exit when Closed_Now;
            end;
         end if;

         Check_Reload_Requested (Reload_Req);
         if Reload_Req then
            declare
               Result : Reload_Result;
            begin
               Reload_Policy (Local_Cfg, Result);
               if Result = TLS_Rejected then
                  Log_Server_Line
                    ("QUIC server: SIGHUP reload FAILED TLS/CA validation; kept previous active policy");
               elsif Result = Config_Rejected then
                  Log_Server_Line
                    ("QUIC server: SIGHUP reload FAILED config validation; kept previous active policy");
               else
                  Shared_Config_Box.Publish (Local_Cfg);
                  Shared_Config_Box.Sync_Config (Local_Gen, Local_Cfg);
                  Log_Server_Line
                    ("QUIC server: SIGHUP atomic TLS certificate & config reload complete");
               end if;
            end;
         end if;

         Check_Shutdown_Requested (Shutdown_Req);
      end loop;

      Monotonic_Time_Ms (Now_Ms);
      Send_Shutdown_Goaway (S1, Conns1, Now_Ms);
      for W in 2 .. Num_Workers loop
         Request_Ctrl_Drain (W);
         Unpark_Worker (W);
      end loop;

      declare
         Start_Ms   : constant U64 := Now_Ms;
         Grace_Ms   : constant U64 := Local_Cfg.App_Cfg.Drain_Period_Ms;
         Closed_Now : Boolean      := False;
         All_Done   : Boolean;
      begin
         while Grace_Ms > 0 and then not Closed_Now loop
            pragma Loop_Invariant
              (Is_Valid_Shard (S1)
               and then Is_Valid_Shared_Cfg (Local_Cfg));
            Monotonic_Time_Ms (Now_Ms);
            exit when Now_Ms >= Start_Ms and then Now_Ms - Start_Ms >= Grace_Ms;
            Check_All_Drained (Num_Workers, S1, Conns1, All_Done);
            exit when All_Done;

            if Kernel_LB then
               Run_Reuseport_Step
                 (My_ID       => 1,
                  Num_Workers => Num_Workers,
                  S           => S1,
                  Conns       => Conns1,
                  Local_Gen   => Local_Gen,
                  Local_Cfg   => Local_Cfg,
                  Rx_Buf      => Rx_Batch,
                  Pop_Buf     => Pop_Buf_1,
                  Pkt_Scratch => Pkt_Scratch1,
                  Wait_Ms     => 2);
            else
               Run_Fanout_Step
                 (Num_Workers => Num_Workers,
                  S1          => S1,
                  Conns1      => Conns1,
                  Local_Cfg   => Local_Cfg,
                  Rx_Batch    => Rx_Batch,
                  Stage_Bufs  => Stage_Bufs,
                  Wait_Ms     => 5,
                  Sock_Closed => Closed_Now);
            end if;
         end loop;
      end;

      for W in 2 .. Num_Workers loop
         Request_Ctrl_Stop (W);
         Unpark_Worker (W);
      end loop;

      Total_Metrics := Zero_Metrics;
      declare
         Worker_M : Server_Metrics;
      begin
         if 2 <= Num_Workers then
            Ctrl_2.Wait_Until_Stopped (Worker_M);
            Add_Metrics (Total_Metrics, Worker_M);
         end if;
         if 3 <= Num_Workers then
            Ctrl_3.Wait_Until_Stopped (Worker_M);
            Add_Metrics (Total_Metrics, Worker_M);
         end if;
         if Num_Workers = 4 then
            Ctrl_4.Wait_Until_Stopped (Worker_M);
            Add_Metrics (Total_Metrics, Worker_M);
         end if;
      end;

      Monotonic_Time_Ms (Now_Ms);
      Begin_Graceful_Shutdown
        (S1, Conns1, Now_Ms, Local_Cfg.App_Cfg.Drain_Period_Ms);
      Close_Shard (S1, Conns1);
      Add_Metrics (Total_Metrics, S1.Metrics);
   end Run_Coordinator_Loop;

   procedure Run_Multi_Worker
     (Num_Workers     : Worker_Index;
      Cfg             : Server_Shared_Config;
      Poll_Timeout_Ms : Natural;
      Total_Metrics   : out Server_Metrics)
   is
      pragma Unreferenced (Poll_Timeout_Ms);
   begin
      Init_Worker_Shard (Shard_1, Conns_1, 1, Num_Workers);
      Run_Coordinator_Loop
        (Num_Workers   => Num_Workers,
         Cfg           => Cfg,
         S1            => Shard_1,
         Conns1        => Conns_1,
         Total_Metrics => Total_Metrics);
   end Run_Multi_Worker;

end Sparquic.Worker_Pool;
