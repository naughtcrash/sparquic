pragma SPARK_Mode (On);

with Sparquic.Types;           use Sparquic.Types;
with Sparquic.VarInt;          use Sparquic.VarInt;
with Sparquic.Frame;           use Sparquic.Frame;
with Sparquic.Packet_Number;   use Sparquic.Packet_Number;
with Sparquic.Protocol_Config; use Sparquic.Protocol_Config;
with Sparquic.App_Config;      use Sparquic.App_Config;

--  Pluggable QUIC module: RFC 9002 Loss Detection, Multi-Range SACK, RTT Estimation,
--  NewReno Congestion Control & PTO Retransmit Discovery.
package Sparquic.Recovery is
   Initial_RTT_Ms       : constant U64 := Protocol_Initial_RTT_Ms;
   Packet_Threshold     : constant U64 := Protocol_Packet_Threshold;
   Granularity_Ms       : constant U64 := Protocol_Granularity_Ms;
   Max_RTT_Ms           : constant U64 := App_Max_RTT_Ms;
   Max_Datagram_Bytes   : constant U64 := App_Max_Datagram_Payload;
   Initial_Window_Bytes : constant U64 := Protocol_Initial_Window_Packets * Max_Datagram_Bytes;
   Min_Window_Bytes     : constant U64 := Protocol_Min_Window_Packets * Max_Datagram_Bytes;
   Max_Tracked_Packets  : constant     := App_Max_Tracked_Packets;

   subtype Track_Index is Positive range 1 .. Max_Tracked_Packets;
   subtype Track_Count is Natural  range 0 .. Max_Tracked_Packets;

   --  Selectable congestion control algorithms (RFC 9002 NewReno, RFC 9438 CUBIC + HyStart++, BBR).
   type CC_Algorithm is (CC_NewReno, CC_CUBIC, CC_BBR);
   type BBR_State    is (BBR_Startup, BBR_Drain, BBR_Probe_BW, BBR_Probe_RTT);
   subtype BBR_Cycle_Index is Natural range 0 .. 7;

   Max_Icbrt_Result : constant U64 := 2_642_245;

   --  Exact pure-SPARK integer cube root floor(X^(1/3)) for RFC 9438 CUBIC K computation:
   --  lower bound R^3 <= X and upper bound (R+1)^3 > X (unless R is the U64 cap).
   function Icbrt (X : U64) return U64 with
     Global => null,
     Post   => Icbrt'Result <= Max_Icbrt_Result
       and then Icbrt'Result * Icbrt'Result * Icbrt'Result <= X
       and then (Icbrt'Result = Max_Icbrt_Result
                 or else (Icbrt'Result + 1) * (Icbrt'Result + 1) * (Icbrt'Result + 1) > X);

   type RTT_State is record
      Has_Sample      : Boolean;
      Min_RTT_Ms      : U64;
      Smoothed_RTT_Ms : U64;
      RTT_Var_Ms      : U64;
      Latest_RTT_Ms   : U64;
   end record;

   Initial_RTT : constant RTT_State :=
     (Has_Sample      => False,
      Min_RTT_Ms      => Initial_RTT_Ms,
      Smoothed_RTT_Ms => Initial_RTT_Ms,
      RTT_Var_Ms      => Initial_RTT_Ms / 2,
      Latest_RTT_Ms   => 0);

   type Sent_Packet is record
      In_Flight     : Boolean;
      Acked         : Boolean;
      Lost          : Boolean;
      Is_MTU_Probe  : Boolean;
      PN            : Packet_Number_Value;
      Sent_Time_Ms  : U64;
      Size_Bytes    : Datagram_Length;
      Has_Stream    : Boolean;
      Stream_ID     : VarInt_Value;
      Stream_Offset : VarInt_Value;
      Stream_Len    : Natural;
      Stream_Fin    : Boolean;
   end record;

   Empty_Sent_Packet : constant Sent_Packet :=
     (In_Flight     => False,
      Acked         => False,
      Lost          => False,
      Is_MTU_Probe  => False,
      PN            => 0,
      Sent_Time_Ms  => 0,
      Size_Bytes    => 0,
      Has_Stream    => False,
      Stream_ID     => 0,
      Stream_Offset => 0,
      Stream_Len    => 0,
      Stream_Fin    => False);

   type Sent_Packet_Array is array (Track_Index) of Sent_Packet;

   type Recovery_Context is record
      Algo                 : CC_Algorithm;
      RTT                  : RTT_State;
      Packets              : Sent_Packet_Array;
      In_Flight_Count      : Track_Count;
      Bytes_In_Flight      : U64;
      Congestion_Window    : U64;
      SSThresh             : U64;
      Largest_Acked        : Packet_Number_Value;
      Has_Largest_Acked    : Boolean;
      Last_Sent_PN         : Packet_Number_Value;
      PTO_Count            : Natural;
      Packets_Acked        : U64;
      Packets_Lost         : U64;
      In_ECN_Recovery      : Boolean;
      ECN_Recovery_End_PN  : Packet_Number_Value;
      Last_Peer_CE_Count   : U64;
      Pacing_Tokens        : U64;
      Last_Pacing_Ms       : U64;
      --  RFC 9438 CUBIC state (pure fixed-point integer arithmetic)
      Cubic_W_Max          : U64;
      Cubic_Epoch_Ms       : U64;
      Cubic_K_Ms           : U64;
      Cubic_Origin_Point   : U64;
      Cubic_W_Est          : U64;
      Cubic_Has_Epoch      : Boolean;
      --  RFC 9406 HyStart++ state
      Hystart_In_CSS       : Boolean;
      Hystart_CSS_Rounds   : Natural;
      Hystart_Round_End_PN : Packet_Number_Value;
      Hystart_Last_Min_RTT : U64;
      Hystart_Cur_Min_RTT  : U64;
      Hystart_RTT_Samples  : Natural;
      Hystart_Baseline_RTT : U64;
      --  BBR state machine (pure fixed-point integer arithmetic)
      BBR_Mode             : BBR_State;
      BBR_BtlBw_Bps        : U64;
      BBR_Delivered_Bytes  : U64;
      BBR_Full_BW_Reached  : Boolean;
      BBR_Full_BW          : U64;
      BBR_Full_BW_Rounds   : Natural;
      BBR_Cycle_Idx        : BBR_Cycle_Index;
      BBR_Cycle_Start_Ms   : U64;
      BBR_Min_RTT_Stamp    : U64;
      BBR_Probe_RTT_End    : U64;
   end record;

   --  RFC 9002 Section 7: Check congestion window allowance before sending.
   function Can_Send_Congestion
     (Ctx        : Recovery_Context;
      Size_Bytes : Datagram_Length) return Boolean is
     (Ctx.Bytes_In_Flight <= U64'Last - U64 (Size_Bytes)
      and then Ctx.Bytes_In_Flight + U64 (Size_Bytes) <= Ctx.Congestion_Window);

   Initial_Recovery : constant Recovery_Context :=
     (Algo                 => CC_CUBIC,
      RTT                  => Initial_RTT,
      Packets              => [others => Empty_Sent_Packet],
      In_Flight_Count      => 0,
      Bytes_In_Flight      => 0,
      Congestion_Window    => Initial_Window_Bytes,
      SSThresh             => U64'Last,
      Largest_Acked        => 0,
      Has_Largest_Acked    => False,
      Last_Sent_PN         => 0,
      PTO_Count            => 0,
      Packets_Acked        => 0,
      Packets_Lost         => 0,
      In_ECN_Recovery      => False,
      ECN_Recovery_End_PN  => 0,
      Last_Peer_CE_Count   => 0,
      Pacing_Tokens        => Initial_Window_Bytes,
      Last_Pacing_Ms       => 0,
      Cubic_W_Max          => 0,
      Cubic_Epoch_Ms       => 0,
      Cubic_K_Ms           => 0,
      Cubic_Origin_Point   => 0,
      Cubic_W_Est          => Initial_Window_Bytes,
      Cubic_Has_Epoch      => False,
      Hystart_In_CSS       => False,
      Hystart_CSS_Rounds   => 0,
      Hystart_Round_End_PN => 0,
      Hystart_Last_Min_RTT => Max_RTT_Ms,
      Hystart_Cur_Min_RTT  => Max_RTT_Ms,
      Hystart_RTT_Samples  => 0,
      Hystart_Baseline_RTT => Max_RTT_Ms,
      BBR_Mode             => BBR_Startup,
      BBR_BtlBw_Bps        => 0,
      BBR_Delivered_Bytes  => 0,
      BBR_Full_BW_Reached  => False,
      BBR_Full_BW          => 0,
      BBR_Full_BW_Rounds   => 0,
      BBR_Cycle_Idx        => 0,
      BBR_Cycle_Start_Ms   => 0,
      BBR_Min_RTT_Stamp    => 0,
      BBR_Probe_RTT_End    => 0);

   function Has_Track_Slot (Ctx : Recovery_Context) return Boolean is
     (Ctx.In_Flight_Count < Max_Tracked_Packets
      and then (for some I in Track_Index => not Ctx.Packets (I).In_Flight));

   function Has_In_Flight (Ctx : Recovery_Context) return Boolean is
     (Ctx.Bytes_In_Flight > 0);

   procedure Init
     (Ctx  : out Recovery_Context;
      Algo : CC_Algorithm := CC_NewReno)
   with
     Post => Ctx.Algo = Algo
       and then Ctx.Bytes_In_Flight = 0
       and then not Ctx.Has_Largest_Acked
       and then Ctx.RTT = Initial_RTT
       and then Ctx.PTO_Count = 0;

   procedure Set_CC_Algorithm
     (Ctx  : in out Recovery_Context;
      Algo : CC_Algorithm)
   with
     Post => Ctx.Algo = Algo;

   --  Independent RFC 9002 §5.3 reference helpers.
   function Abs_Diff (A, B : U64) return U64 is
     (if A >= B then A - B else B - A)
   with Global => null;

   --  adjusted_rtt = latest_rtt - ack_delay only when latest_rtt >= min_rtt + ack_delay.
   function Spec_Adjusted_RTT (Min_RTT, Latest, Ack_Delay : U64) return U64 is
     (if Latest >= Min_RTT + Ack_Delay then Latest - Ack_Delay else Latest)
   with Global => null;

   --  RFC 9002 Section 5.3: update min_rtt, smoothed_rtt, and rttvar.
   procedure Update_RTT
     (RTT           : in out RTT_State;
      Latest_RTT_Ms : U64;
      Ack_Delay_Ms  : U64)
   with
     Global => null,
     Pre    => Latest_RTT_Ms <= Max_RTT_Ms and then Ack_Delay_Ms <= Max_RTT_Ms,
     Post   => RTT.Has_Sample
       and then RTT.Latest_RTT_Ms = Latest_RTT_Ms
       and then RTT.Min_RTT_Ms <= Latest_RTT_Ms
       and then
         (if not RTT'Old.Has_Sample then
            --  RFC 9002 §5.3 first sample.
            RTT.Min_RTT_Ms = Latest_RTT_Ms
            and then RTT.Smoothed_RTT_Ms = Latest_RTT_Ms
            and then RTT.RTT_Var_Ms = Latest_RTT_Ms / 2
          else
            RTT.Min_RTT_Ms = U64'Min (RTT'Old.Min_RTT_Ms, Latest_RTT_Ms)
            --  RFC 9002 §5.3: ack_delay is subtracted only if it keeps the sample >= min_rtt.
            and then (if RTT'Old.Smoothed_RTT_Ms <= Max_RTT_Ms
                        and then RTT'Old.RTT_Var_Ms <= Max_RTT_Ms
                      then
                        RTT.Smoothed_RTT_Ms =
                          (7 * RTT'Old.Smoothed_RTT_Ms
                           + Spec_Adjusted_RTT (RTT.Min_RTT_Ms, Latest_RTT_Ms, Ack_Delay_Ms)) / 8
                        and then RTT.RTT_Var_Ms =
                          (3 * RTT'Old.RTT_Var_Ms
                           + Abs_Diff (RTT'Old.Smoothed_RTT_Ms,
                                       Spec_Adjusted_RTT
                                         (RTT.Min_RTT_Ms, Latest_RTT_Ms, Ack_Delay_Ms))) / 4
                        and then RTT.Smoothed_RTT_Ms <= Max_RTT_Ms
                        and then RTT.RTT_Var_Ms <= Max_RTT_Ms));

   --  RFC 9002 Section 6.2.1: PTO = (smoothed_rtt + max(4*rttvar, kGranularity) + max_ack_delay)
   --  * 2^min(pto_count, 10).
   function Compute_PTO_Ms
     (RTT              : RTT_State;
      Max_Ack_Delay_Ms : U64;
      PTO_Count        : Natural) return U64
   with
     Global => null,
     Pre    => RTT.Smoothed_RTT_Ms <= Max_RTT_Ms
       and then RTT.RTT_Var_Ms <= Max_RTT_Ms
       and then Max_Ack_Delay_Ms <= Max_RTT_Ms,
     Post   => Compute_PTO_Ms'Result >= Granularity_Ms
       and then Compute_PTO_Ms'Result =
         (RTT.Smoothed_RTT_Ms + U64'Max (4 * RTT.RTT_Var_Ms, Granularity_Ms) + Max_Ack_Delay_Ms)
         * 2 ** Natural'Min (PTO_Count, 10);

   --  RFC 9000 §10.1: use the smaller nonzero advertised timeout, with a
   --  floor of three current PTOs. Zero from both endpoints disables it.
   function Effective_Idle_Timeout_Ms
     (Local_Ms : U64; Peer_Ms : U64; PTO_Ms : U64) return U64 is
     (if Local_Ms = 0 and then Peer_Ms = 0 then 0
      else U64'Max
        ((if Local_Ms = 0 then Peer_Ms
          elsif Peer_Ms = 0 then Local_Ms
          else U64'Min (Local_Ms, Peer_Ms)),
         (if PTO_Ms > U64'Last / 3 then U64'Last else 3 * PTO_Ms)))
   with
     Global => null,
     Contract_Cases =>
       (Local_Ms = 0 and then Peer_Ms = 0 =>
          Effective_Idle_Timeout_Ms'Result = 0,
        (Local_Ms /= 0 or else Peer_Ms /= 0) and then PTO_Ms > U64'Last / 3 =>
          Effective_Idle_Timeout_Ms'Result = U64'Last,
        others =>
          Effective_Idle_Timeout_Ms'Result =
            U64'Max (3 * PTO_Ms,
                     (if Local_Ms = 0 or else Peer_Ms = 0
                      then U64'Max (Local_Ms, Peer_Ms)
                      else U64'Min (Local_Ms, Peer_Ms))));

   --  A zero limit disables expiry. Subtraction avoids wrapping an absolute deadline.
   function Idle_Deadline_Reached (Last_Ms, Now_Ms, Limit_Ms : U64) return Boolean is
     (Limit_Ms /= 0 and then Now_Ms >= Last_Ms and then Now_Ms - Last_Ms >= Limit_Ms)
   with
     Global => null,
     Post => Idle_Deadline_Reached'Result =
       (Limit_Ms /= 0 and then Last_Ms <= U64'Last - Limit_Ms
        and then Now_Ms >= Last_Ms + Limit_Ms);

   --  Record a newly sent non-stream packet in-flight (or DPLPMTUD MTU probe).
   procedure On_Packet_Sent
     (Ctx          : in out Recovery_Context;
      PN           : Packet_Number_Value;
      Sent_Time_Ms : U64;
      Size_Bytes   : Datagram_Length;
      Status       : out Status_Code;
      Is_MTU_Probe : Boolean := False)
   with
     Global => null,
     Post   => (Status in Ok | Table_Full)
       and then Ctx.Last_Sent_PN = Packet_Number_Value'Max (Ctx'Old.Last_Sent_PN, PN)
       and then Ctx.Congestion_Window = Ctx'Old.Congestion_Window
       and then Ctx.Largest_Acked = Ctx'Old.Largest_Acked
       and then
         (if Status = Ok then
            Ctx.Bytes_In_Flight = Saturating_Add (Ctx'Old.Bytes_In_Flight, U64 (Size_Bytes))
            and then Ctx.In_Flight_Count =
                       (if Ctx'Old.In_Flight_Count < Max_Tracked_Packets
                        then Ctx'Old.In_Flight_Count + 1 else Ctx'Old.In_Flight_Count)
            and then (for some I in Track_Index =>
                        not Ctx'Old.Packets (I).In_Flight
                        and then Ctx.Packets (I).In_Flight
                        and then Ctx.Packets (I).PN = PN
                        and then Ctx.Packets (I).Size_Bytes = Size_Bytes
                        and then not Ctx.Packets (I).Has_Stream)
          else
            Ctx.Bytes_In_Flight = Ctx'Old.Bytes_In_Flight
            and then Ctx.In_Flight_Count = Ctx'Old.In_Flight_Count
            and then Ctx.Packets = Ctx'Old.Packets);

   --  RFC 9002 Section 7.1 / RFC 9000 §13.4.2: an increased ECN-CE count is a congestion
   --  signal; the window is reduced at most once per recovery period (round trip).
   procedure On_ECN_CE_Event
     (Ctx           : in out Recovery_Context;
      CE_Count      : U64;
      Largest_Acked : Packet_Number_Value)
   with
     Global => null,
     Post   =>
       (if CE_Count <= Ctx'Old.Last_Peer_CE_Count then
          Ctx = Ctx'Old
        else
          Ctx.Last_Peer_CE_Count = CE_Count
          and then Ctx.Algo = Ctx'Old.Algo
          and then Ctx.Bytes_In_Flight = Ctx'Old.Bytes_In_Flight
          and then Ctx.In_Flight_Count = Ctx'Old.In_Flight_Count
          and then Ctx.Largest_Acked = Ctx'Old.Largest_Acked
          and then Ctx.Packets = Ctx'Old.Packets
          and then
            (if Ctx'Old.In_ECN_Recovery and then Largest_Acked <= Ctx'Old.ECN_Recovery_End_PN
             then
               Ctx.Congestion_Window = Ctx'Old.Congestion_Window
               and then Ctx.SSThresh = Ctx'Old.SSThresh
             else
               Ctx.In_ECN_Recovery
               and then Ctx.ECN_Recovery_End_PN = Ctx'Old.Last_Sent_PN
               and then (if Ctx'Old.Algo /= CC_BBR then
                           Ctx.Congestion_Window >= Min_Window_Bytes
                           and then Ctx.Congestion_Window <=
                                      U64'Max (Ctx'Old.Congestion_Window, Min_Window_Bytes))));

   --  RFC 9002 Section 7.7: Packet pacing token bucket (1.25 * CWND / SRTT for RTT >= 2ms).
   procedure Consume_Pacing
     (Ctx     : in out Recovery_Context;
      Bytes   : U64;
      Now_Ms  : U64;
      Allowed : out Boolean)
   with
     Global => null,
     Post   => Ctx.Algo = Ctx'Old.Algo
       and then Ctx.Bytes_In_Flight = Ctx'Old.Bytes_In_Flight
       and then Ctx.Congestion_Window = Ctx'Old.Congestion_Window
       and then Ctx.Packets = Ctx'Old.Packets
       and then (if not Allowed then
                   Ctx.Pacing_Tokens < Bytes
                   and then Ctx.Bytes_In_Flight >= Initial_Window_Bytes);

   --  Record a newly sent 1-RTT STREAM packet in-flight so lost ranges can be retransmitted
   --  in a brand-new packet with a fresh packet number (RFC 9000 Section 12.3).
   procedure On_Stream_Packet_Sent
     (Ctx           : in out Recovery_Context;
      PN            : Packet_Number_Value;
      Sent_Time_Ms  : U64;
      Size_Bytes    : Datagram_Length;
      Stream_ID     : VarInt_Value;
      Stream_Offset : VarInt_Value;
      Stream_Len    : Natural;
      Stream_Fin    : Boolean;
      Status        : out Status_Code)
   with
     Global => null,
     Post   => (Status in Ok | Table_Full)
       and then Ctx.Last_Sent_PN = Packet_Number_Value'Max (Ctx'Old.Last_Sent_PN, PN)
       and then Ctx.Congestion_Window = Ctx'Old.Congestion_Window
       and then Ctx.Largest_Acked = Ctx'Old.Largest_Acked
       and then
         (if Status = Ok then
            Ctx.Bytes_In_Flight = Saturating_Add (Ctx'Old.Bytes_In_Flight, U64 (Size_Bytes))
            and then Ctx.In_Flight_Count =
                       (if Ctx'Old.In_Flight_Count < Max_Tracked_Packets
                        then Ctx'Old.In_Flight_Count + 1 else Ctx'Old.In_Flight_Count)
            and then (for some I in Track_Index =>
                        not Ctx'Old.Packets (I).In_Flight
                        and then Ctx.Packets (I).In_Flight
                        and then Ctx.Packets (I).PN = PN
                        and then Ctx.Packets (I).Has_Stream
                        and then Ctx.Packets (I).Stream_ID = Stream_ID
                        and then Ctx.Packets (I).Stream_Offset = Stream_Offset
                        and then Ctx.Packets (I).Stream_Len = Stream_Len
                        and then Ctx.Packets (I).Stream_Fin = Stream_Fin)
          else
            Ctx.Bytes_In_Flight = Ctx'Old.Bytes_In_Flight
            and then Ctx.In_Flight_Count = Ctx'Old.In_Flight_Count
            and then Ctx.Packets = Ctx'Old.Packets);

   --  Process a single-range ACK frame (backward-compatible wrapper).
   procedure On_Ack_Received
     (Ctx             : in out Recovery_Context;
      Largest_Acked   : Packet_Number_Value;
      First_Ack_Range : U64;
      Ack_Delay_Ms    : U64;
      Now_Ms          : U64;
      Newly_Acked     : out Natural;
      Newly_Lost      : out Natural)
   with
     Pre  => Ack_Delay_Ms <= Max_RTT_Ms,
     Post =>
       (if Largest_Acked <= Ctx'Old.Last_Sent_PN then
          Ctx.Has_Largest_Acked and then Ctx.Largest_Acked >= Largest_Acked
        else
          Ctx = Ctx'Old)
       and then Newly_Acked <= Max_Tracked_Packets
       and then Newly_Lost <= Max_Tracked_Packets;

   type Compact_Ack_Item is record
      Is_Lost       : Boolean         := False;
      Is_MTU_Probe  : Boolean         := False;
      Has_Stream    : Boolean         := False;
      Stream_Fin    : Boolean         := False;
      Stream_Len    : Natural         := 0;
      Size_Bytes    : Datagram_Length := 0;
      Stream_ID     : VarInt_Value    := 0;
      Stream_Offset : VarInt_Value    := 0;
   end record;

   Empty_Compact_Ack : constant Compact_Ack_Item :=
     (Is_Lost       => False,
      Is_MTU_Probe  => False,
      Has_Stream    => False,
      Stream_Fin    => False,
      Stream_Len    => 0,
      Size_Bytes    => 0,
      Stream_ID     => 0,
      Stream_Offset => 0);

   type Compact_Ack_Array is array (Track_Index) of Compact_Ack_Item;

   --  Zero-memset variant reusing caller-owned Events scratch array with O(in_flight) early exit.
   procedure On_Multi_Ack_Compact_Into
     (Ctx             : in out Recovery_Context;
      Largest_Acked   : Packet_Number_Value;
      First_Ack_Range : U64;
      Extra_Ranges    : Ack_Range_List;
      Extra_Count     : Extra_Ack_Count;
      Ack_Delay_Ms    : U64;
      Now_Ms          : U64;
      Events          : in out Compact_Ack_Array;
      Event_Count     : out Track_Count)
   with
     Pre  => Ack_Delay_Ms <= Max_RTT_Ms,
     Post =>
       (if Largest_Acked <= Ctx'Old.Last_Sent_PN then
          Ctx.Has_Largest_Acked and then Ctx.Largest_Acked >= Largest_Acked
        else
          Ctx = Ctx'Old and then Event_Count = 0);

   --  Lightweight SACK processing returning compact events (eliminates 16 KB stack zeroing per ACK).
   procedure On_Multi_Ack_Compact
     (Ctx             : in out Recovery_Context;
      Largest_Acked   : Packet_Number_Value;
      First_Ack_Range : U64;
      Extra_Ranges    : Ack_Range_List;
      Extra_Count     : Extra_Ack_Count;
      Ack_Delay_Ms    : U64;
      Now_Ms          : U64;
      Events          : out Compact_Ack_Array;
      Event_Count     : out Track_Count)
   with
     Pre  => Ack_Delay_Ms <= Max_RTT_Ms,
     Post =>
       (if Largest_Acked <= Ctx'Old.Last_Sent_PN then
          Ctx.Has_Largest_Acked and then Ctx.Largest_Acked >= Largest_Acked
        else
          Ctx = Ctx'Old and then Event_Count = 0);

   --  Process a multi-range SACK frame (First_Ack_Range + Extra_Ranges), returning
   --  both Newly_Acked and Newly_Lost Sent_Packet records for stream frame re-queuing
   --  and TX sliding-window advancement.
   procedure On_Multi_Ack_Received
     (Ctx             : in out Recovery_Context;
      Largest_Acked   : Packet_Number_Value;
      First_Ack_Range : U64;
      Extra_Ranges    : Ack_Range_List;
      Extra_Count     : Extra_Ack_Count;
      Ack_Delay_Ms    : U64;
      Now_Ms          : U64;
      Acked_Packets   : out Sent_Packet_Array;
      Newly_Acked     : out Track_Count;
      Lost_Packets    : out Sent_Packet_Array;
      Newly_Lost      : out Track_Count)
   with
     Pre  => Ack_Delay_Ms <= Max_RTT_Ms,
     Post =>
       (if Largest_Acked <= Ctx'Old.Last_Sent_PN then
          Ctx.Has_Largest_Acked and then Ctx.Largest_Acked >= Largest_Acked
        else
          Ctx = Ctx'Old and then Newly_Acked = 0 and then Newly_Lost = 0);

   --  RFC 9002 Section 6.2: Check whether the earliest in-flight packet has exceeded PTO,
   --  and if so, mark up to 2 oldest unacked packets for retransmission on a fresh PN.
   procedure Check_PTO_Expired
     (Ctx              : in out Recovery_Context;
      Max_Ack_Delay_Ms : U64;
      Now_Ms           : U64;
      Expired_Packets  : out Sent_Packet_Array;
      Expired_Count    : out Track_Count);

   --  RFC 9002 Section 6.1.2: Check time-based loss detection (9/8 * max_rtt) independently
   --  of new ACKs so unacked packets older than Loss_Delay are declared lost on timer tick.
   procedure Check_Loss_Timer
     (Ctx          : in out Recovery_Context;
      Now_Ms       : U64;
      Lost_Packets : out Sent_Packet_Array;
      Newly_Lost   : out Track_Count);

end Sparquic.Recovery;
