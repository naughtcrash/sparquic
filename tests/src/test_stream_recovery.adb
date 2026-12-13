with Ada.Text_IO;
with Sparquic.Types;    use Sparquic.Types;
with Sparquic.VarInt;   use Sparquic.VarInt;
with Sparquic.Frame;    use Sparquic.Frame;
with Sparquic.Stream;   use Sparquic.Stream;
with Sparquic.Recovery; use Sparquic.Recovery;
with Test_Runner;       use Test_Runner;

package body Test_Stream_Recovery is

   Pool   : Stream_Buf_Pool;
   R_Pool : Stream_Buf_Pool;

   procedure Run_Stream_Tests is
      M      : Stream_Manager;
      Idx    : Stream_Index;
      Status : Status_Code;
      Chunk1 : constant Byte_Array (1 .. 5) := [72, 101, 108, 108, 111]; -- "Hello"
      Chunk2 : constant Byte_Array (1 .. 6) := [32, 87, 111, 114, 108, 100]; -- " World"
   begin
      Ada.Text_IO.Put_Line ("=== Suite: Sparquic.Stream (RFC 9000 Flow Control) ===");

      --  1. Init with tight limits (conn=16B, stream=10B) to exercise flow control
      Init_Pool (Pool);
      Init (M, Conn_Limit => 16, Stream_Limit => 10);
      Open_Stream (M, Pool, 0, Idx, Status);
      Check ("Open stream 0 succeeds", Status = Ok and then M.Active_Count = 1);

      Write_Send (M, Pool, Idx, Chunk1, Is_Fin => False, Status => Status);
      Check ("Write 5B to stream 0 succeeds within 10B stream limit",
             Status = Ok and then M.Streams (Idx).Send_Offset = 5 and then M.Conn_Data_Sent = 5);

      --  2. Exceed per-stream limit (5 + 6 = 11 > 10) -> blocked with Buffer_Too_Small
      Write_Send (M, Pool, Idx, Chunk2, Is_Fin => False, Status => Status);
      Check ("Write exceeding stream MAX_STREAM_DATA rejected cleanly",
             Status = Buffer_Too_Small and then M.Streams (Idx).Send_Offset = 5);

      --  3. Raise MAX_STREAM_DATA to 20 -> write succeeds, FIN transitions to Half_Closed_Local
      Update_Max_Stream_Data (M, Idx, 20);
      Write_Send (M, Pool, Idx, Chunk2, Is_Fin => True, Status => Status);
      Check ("After Update_Max_Stream_Data, 6B + FIN succeeds -> Half_Closed_Local",
             Status = Ok and then M.Streams (Idx).Send_Offset = 11
             and then M.Streams (Idx).State = Half_Closed_Local);

      --  4. Writing after FIN must return Closed
      Write_Send (M, Pool, Idx, Chunk1, Is_Fin => False, Status => Status);
      Check ("Write after FIN returns Closed", Status = Closed);

      --  5. Receive in-order chunks + FIN transitions stream to Closed
      Receive_Data (M, Pool, 0, 0, Chunk1, Is_Fin => False, Idx => Idx, Status => Status);
      Receive_Data (M, Pool, 0, 5, Chunk2 (1 .. 5), Is_Fin => True, Idx => Idx, Status => Status);
      Check ("Receive_Data reassembles RX stream + FIN -> Closed",
             Status = Ok and then M.Streams (Idx).Recv_Offset = 10
             and then M.Streams (Idx).State = Closed
             and then M.Streams (Idx).Rx_Buf_Slot > 0
             and then Peek_Rx_Byte (Pool, M.Streams (Idx).Rx_Buf_Slot, 1) = 72
             and then Peek_Rx_Byte (Pool, M.Streams (Idx).Rx_Buf_Slot, 6) = 32);

      --  6. Connection-level MAX_DATA enforcement & monotonic Update_Max_Data
      Open_Stream (M, Pool, 4, Idx, Status);
      Write_Send (M, Pool, Idx, Chunk2, Is_Fin => False, Status => Status); -- 11 + 6 = 17 > 16
      Check ("Write exceeding connection MAX_DATA (17 > 16) rejected",
             Status = Buffer_Too_Small);

      Update_Max_Data (M, 64);
      Write_Send (M, Pool, Idx, Chunk2, Is_Fin => False, Status => Status);
      Check ("After Update_Max_Data(64), stream 4 write succeeds",
             Status = Ok and then M.Conn_Data_Sent = 17);

      --  7. Out-of-order RX reassembly (FIN arrives first at offset 10, then 5..10, then 0..5)
      declare
         M2       : Stream_Manager;
         C_A      : constant Byte_Array (1 .. 5) := [65, 65, 65, 65, 65];
         C_B      : constant Byte_Array (1 .. 5) := [66, 66, 66, 66, 66];
         C_C      : constant Byte_Array (1 .. 5) := [67, 67, 67, 67, 67];
         Out_Off  : VarInt_Value;
         Out_Buf  : Byte_Array (1 .. 64);
         Out_Len  : Natural;
         Out_Fin  : Boolean;
         Has_Data : Boolean;
         SID      : VarInt_Value;
         SOff     : VarInt_Value;
         Found_Tx : Boolean;
      begin
         Init (M2, Conn_Limit => 4096, Stream_Limit => 4096);
         Receive_Data (M2, Pool, 8, 10, C_C, Is_Fin => True, Idx => Idx, Status => Status);
         Pop_Contiguous_Rx (M2, Pool, Idx, Out_Off, Out_Buf, Out_Len, Out_Fin, Has_Data);
         Check ("Out-of-order chunk at offset 10 withheld until gap [0..10) filled",
                Status = Ok and then not Has_Data);

         Receive_Data (M2, Pool, 8, 5, C_B, Is_Fin => False, Idx => Idx, Status => Status);
         Pop_Contiguous_Rx (M2, Pool, Idx, Out_Off, Out_Buf, Out_Len, Out_Fin, Has_Data);
         Check ("Out-of-order chunk at offset 5 still withheld until offset 0 arrives",
                Status = Ok and then not Has_Data);

         Receive_Data (M2, Pool, 8, 0, C_A, Is_Fin => False, Idx => Idx, Status => Status);
         Pop_Contiguous_Rx (M2, Pool, Idx, Out_Off, Out_Buf, Out_Len, Out_Fin, Has_Data);
         Check ("Gap fill at offset 0 delivers all 15 bytes + FIN in exact order & slides base",
                Has_Data and then Out_Off = 0 and then Out_Len = 15 and then Out_Fin
                and then Out_Buf (1) = 65 and then Out_Buf (6) = 66 and then Out_Buf (11) = 67
                and then M2.Streams (Idx).Recv_Base = 15);

         --  8. TX send queue + Retx priority queue + sliding TX ACK window
         Write_Send (M2, Pool, Idx, C_A, Is_Fin => False, Status => Status);
         Write_Send (M2, Pool, Idx, C_B, Is_Fin => True,  Status => Status);
         Next_Tx_Frame (M2, Pool, 5, Found_Tx, SID, SOff, Out_Buf, Out_Len, Out_Fin);
         Check ("Next_Tx_Frame segments first 5B [0..5) without FIN",
                Found_Tx and then SOff = 0 and then Out_Len = 5 and then not Out_Fin);
         Next_Tx_Frame (M2, Pool, 5, Found_Tx, SID, SOff, Out_Buf, Out_Len, Out_Fin);
         Check ("Next_Tx_Frame segments second 5B [5..10) with FIN",
                Found_Tx and then SOff = 5 and then Out_Len = 5 and then Out_Fin);

         --  Simulate packet 1 ([0..5)) lost -> Queue_Retransmit re-emits [0..5) from Send_Buf!
         Queue_Retransmit (M2, 8, 0, 5, Is_Fin => False);
         Next_Tx_Frame (M2, Pool, 16, Found_Tx, SID, SOff, Out_Buf, Out_Len, Out_Fin);
         Check ("Queue_Retransmit re-serves lost slice [0..5) from Send_Buf",
                Found_Tx and then SOff = 0 and then Out_Len = 5 and then Out_Buf (1) = 65);

         Mark_Tx_Acked (M2, Pool, 8, 5, 5, Is_Fin => True);
         Mark_Tx_Acked (M2, Pool, 8, 0, 5, Is_Fin => False);
         Check ("Out-of-order Mark_Tx_Acked slides Send_Base to 10 and frees Send_Buf",
                M2.Streams (Idx).Send_Base = 10 and then M2.Streams (Idx).Send_Offset = 0
                and then M2.Streams (Idx).Tx_Buf_Slot = 0);
      end;
   end Run_Stream_Tests;

   procedure Run_Recovery_Tests is
      Ctx     : Recovery_Context;
      Acked   : Natural;
      Lost    : Natural;
      PTO0    : U64;
      PTO2    : U64;
      Status  : Status_Code;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: Sparquic.Recovery (RFC 9002 RTT & Loss) ===");

      Check ("RFC 9000 10.1: select the smaller nonzero idle timeout",
             Effective_Idle_Timeout_Ms (8_000, 5_000, 250) = 5_000);
      Check ("RFC 9000 10.1: enforce an idle timeout of at least three PTOs",
             Effective_Idle_Timeout_Ms (100, 0, 750) = 2_250);
      Check ("RFC 9000 10.1: both zero idle values disable expiration",
             Effective_Idle_Timeout_Ms (0, 0, 750) = 0);
      Check ("RFC 9000 10.1: saturate an unrepresentable three-PTO floor",
             Effective_Idle_Timeout_Ms (1, 0, U64'Last) = U64'Last);

      declare
         Limit : constant U64 := Effective_Idle_Timeout_Ms (300, 5_000, 333);
      begin
         Check ("Idle expiry includes the exact three-PTO boundary",
                Limit = 999 and then not Idle_Deadline_Reached (100, 1_098, Limit)
                and then Idle_Deadline_Reached (100, 1_099, Limit));
         Check ("Disabled, backward and unrepresentable deadlines never expire",
                not Idle_Deadline_Reached (0, U64'Last, 0)
                and then not Idle_Deadline_Reached (50, 49, 1)
                and then not Idle_Deadline_Reached (U64'Last - 1, U64'Last, 2));
         Check ("A refreshed idle deadline moves by the activity delta",
                Idle_Deadline_Reached (100, 400, 300)
                and then not Idle_Deadline_Reached (101, 400, 300));
      end;

      Init (Ctx);
      Check ("Init sets RFC 9002 initial_rtt = 333ms and Bytes_In_Flight = 0",
             Ctx.RTT.Smoothed_RTT_Ms = 333 and then Ctx.Bytes_In_Flight = 0);

      --  1. Send 5 packets (PN 0..4) spaced 2ms apart, 100 bytes each => 500 bytes in flight
      for PN in 0 .. 4 loop
         On_Packet_Sent (Ctx, U64 (PN), Sent_Time_Ms => U64 (PN) * 2,
                         Size_Bytes => 100, Status => Status);
      end loop;
      Check ("Sending 5 x 100B packets tracks 500 Bytes_In_Flight",
             Status = Ok and then Ctx.Bytes_In_Flight = 500);

      --  2. Receive ACK for PN 4 only (First_Ack_Range = 0) at t=108ms (RTT = 100ms):
      --     * PN 4 newly acked (1)
      --     * PN 0 and PN 1 satisfy PN <= 4 - 3 = 1 => newly lost (2)!
      --     * PN 2 (age 104ms < 112ms) and PN 3 (age 102ms < 112ms) remain in-flight!
      On_Ack_Received (Ctx, Largest_Acked => 4, First_Ack_Range => 0,
                       Ack_Delay_Ms => 10, Now_Ms => 108,
                       Newly_Acked => Acked, Newly_Lost => Lost);
      Check ("RFC 9002 ACK(4): 1 newly acked, 2 lost (PN 0,1), 200B still in flight",
             Acked = 1 and then Lost = 2 and then Ctx.Bytes_In_Flight = 200);
      Check ("First RTT sample sets min_rtt = smoothed_rtt = 100ms, rttvar = 50ms",
             Ctx.RTT.Has_Sample
             and then Ctx.RTT.Min_RTT_Ms = 100
             and then Ctx.RTT.Smoothed_RTT_Ms = 100
             and then Ctx.RTT.RTT_Var_Ms = 50);

      --  3. Second RTT sample (180ms with 0 ack_delay) => EWMA:
      --     diff = 80, rttvar = (3*50 + 80)/4 = 57, smoothed = (7*100 + 180)/8 = 110
      Update_RTT (Ctx.RTT, Latest_RTT_Ms => 180, Ack_Delay_Ms => 0);
      Check ("RFC 9002 EWMA RTT update: smoothed=110ms, rttvar=57ms, min=100ms",
             Ctx.RTT.Smoothed_RTT_Ms = 110
             and then Ctx.RTT.RTT_Var_Ms = 57
             and then Ctx.RTT.Min_RTT_Ms = 100);

      --  4. PTO exponential backoff (PTO(count=2) == 4 * PTO(count=0))
      PTO0 := Compute_PTO_Ms (Ctx.RTT, Max_Ack_Delay_Ms => 25, PTO_Count => 0);
      PTO2 := Compute_PTO_Ms (Ctx.RTT, Max_Ack_Delay_Ms => 25, PTO_Count => 2);
      Check ("RFC 9002 PTO exponential backoff (PTO_2 == 4 * PTO_0)",
             PTO0 = 110 + 4 * 57 + 25 and then PTO2 = 4 * PTO0);

      --  5. RFC 9002 Section 7 NewReno congestion window: loss halves cwnd, ACK grows it
      Check ("RFC 9002 NewReno loss halved cwnd and set ssthresh",
             Ctx.Congestion_Window = (Initial_Window_Bytes + 100) / 2
             and then Ctx.SSThresh = Ctx.Congestion_Window
             and then Can_Send_Congestion (Ctx, 1200));

      --  6. Multi-range SACK encode/decode & On_Multi_Ack_Received
      declare
         Ctx2    : Recovery_Context;
         F_Buf   : Datagram_Buffer := [others => 0];
         W_Len   : Natural;
         Cons    : Natural;
         FI      : Frame_Info;
         St      : Status_Code;
         Ack_Arr : Sent_Packet_Array;
         Lst_Arr : Sent_Packet_Array;
         N_Ack   : Track_Count;
         N_Lst   : Track_Count;
         --  PNs received: {10, 9, 6, 5} => bits 0, 1, 4, 5 set = 1 + 2 + 16 + 32 = 51
         Win     : constant U64 := 51;
      begin
         Init (Ctx2);
         for P in 5 .. 10 loop
            On_Stream_Packet_Sent (Ctx2, U64 (P), 100, 200, 0, U64 (P) * 10, 10, False, St);
         end loop;
         Encode_Ack_From_Window (10, 0, Win, F_Buf, 1, W_Len, St);
         Decode_Frame (F_Buf, 1, W_Len, FI, Cons, St);
         Check ("Multi-range SACK Encode_Ack_From_Window/Decode_Frame recovers [9..10] & [5..6]",
                St = Ok and then FI.First_Ack_Range = 1
                and then FI.Extra_Range_Count = 1
                and then FI.Extra_Ranges (1).Lo = 5
                and then FI.Extra_Ranges (1).Hi = 6);

         On_Multi_Ack_Received
           (Ctx2, FI.Largest_Ack, FI.First_Ack_Range, FI.Extra_Ranges, FI.Extra_Range_Count,
            0, 150, Ack_Arr, N_Ack, Lst_Arr, N_Lst);
         --  PNs 5,6,9,10 acked (4); PN 7 <= 10 - 3 = 7 is lost (1); PN 8 remains in-flight (1)!
         Check ("On_Multi_Ack_Received acks 4 SACKed packets, marks gap PN 7 lost, keeps PN 8",
                N_Ack = 4 and then N_Lst = 1
                and then Lst_Arr (1).PN = 7 and then Ctx2.Bytes_In_Flight = 200);

         --  7. RFC 9002 §6.1.2 Time-based loss detection (9/8 * max(50ms, 50ms) = 56ms)
         --     PN 8 was sent at t=100ms < PN 10 (Largest_Acked); at t=160ms (age 60ms >= 56ms)
         --     Check_Loss_Timer must declare PN 8 lost independently of any new ACK!
         Check_Loss_Timer (Ctx2, Now_Ms => 160, Lost_Packets => Lst_Arr, Newly_Lost => N_Lst);
         Check ("RFC 9002 §6.1.2 Check_Loss_Timer marks aged PN 8 lost (9/8 * max_rtt)",
                N_Lst = 1 and then Lst_Arr (1).PN = 8 and then Ctx2.Bytes_In_Flight = 0);

         --  8. DPLPMTUD probe loss immunity, ECN-CE CC reduction, & RFC 9002 Pacing bucket
         declare
            Ctx3       : Recovery_Context;
            CWND_Pre   : U64;
            Pacing_OK  : Boolean;
         begin
            Init (Ctx3);
            CWND_Pre := Ctx3.Congestion_Window;
            On_Packet_Sent (Ctx3, 1, 100, 1360, St, Is_MTU_Probe => True);
            On_Packet_Sent (Ctx3, 2, 102, 200, St);
            On_Packet_Sent (Ctx3, 3, 104, 200, St);
            On_Packet_Sent (Ctx3, 4, 106, 200, St);
            On_Multi_Ack_Received (Ctx3, 4, 0, [others => Empty_Ack_Range], 0, 0, 200,
                                   Ack_Arr, N_Ack, Lst_Arr, N_Lst);
            Check ("RFC 8899 DPLPMTUD probe (PN 1) loss does NOT halve CWND",
                   N_Lst >= 1 and then Lst_Arr (1).PN = 1 and then Lst_Arr (1).Is_MTU_Probe
                   and then Ctx3.Congestion_Window >= CWND_Pre);

            CWND_Pre := Ctx3.Congestion_Window;
            On_ECN_CE_Event (Ctx3, CE_Count => 1, Largest_Acked => 4);
            Check ("RFC 9002 §7.1 ECN-CE halves CWND once per RTT",
                   Ctx3.Congestion_Window = U64'Max (CWND_Pre / 2, Min_Window_Bytes));

            --  Verify pacing drains and refills cleanly when Smoothed_RTT_Ms >= 2ms
            Ctx3.Pacing_Tokens := 1200;
            Ctx3.Last_Pacing_Ms := 200;
            Consume_Pacing (Ctx3, 1000, 200, Pacing_OK);
            Check ("RFC 9002 §7.7 Pacing allows available token burst and tracks refill",
                   Pacing_OK and then Ctx3.Pacing_Tokens = 200);
         end;
      end;

      --  9. Zero-copy Stream circular ring buffer wraparound across 81920B boundary
      declare
         M_Ring   : Stream_Manager;
         R_Idx    : Stream_Index;
         W_Chunk  : Byte_Array (1 .. 50_000);
         Out_B    : Byte_Array (1 .. 1400);
         Out_Off  : VarInt_Value;
         Out_Len  : Natural;
         Out_Fin  : Boolean;
         Has_D    : Boolean;
         Total_Rx : Natural := 0;
         R_St     : Status_Code;
      begin
         Init_Pool (R_Pool);
         Init (M_Ring, Conn_Limit => 120_000, Stream_Limit => 120_000);
         Open_Stream (M_Ring, R_Pool, 0, R_Idx, R_St);
         for I in W_Chunk'Range loop
            W_Chunk (I) := Byte ((I - 1) mod 251);
         end loop;
         Receive_Data (M_Ring, R_Pool, 0, 0, W_Chunk, False, R_Idx, R_St);
         for K in 1 .. 45 loop
            Pop_Contiguous_Rx (M_Ring, R_Pool, R_Idx, Out_Off, Out_B, Out_Len, Out_Fin, Has_D);
            exit when not Has_D;
            Total_Rx := Total_Rx + Out_Len;
         end loop;
         Receive_Data (M_Ring, R_Pool, 0, 50_000, W_Chunk, True, R_Idx, R_St);
         for K in 1 .. 45 loop
            Pop_Contiguous_Rx (M_Ring, R_Pool, R_Idx, Out_Off, Out_B, Out_Len, Out_Fin, Has_D);
            exit when not Has_D;
            Total_Rx := Total_Rx + Out_Len;
         end loop;
         Check ("Circular RX ring buffer wraps across 81920B capacity seamlessly (100000B total)",
                Total_Rx = 100_000 and then M_Ring.Streams (R_Idx).Fin_Received);
      end;

      --  10. Phase 3: Exact Icbrt, RFC 9438 CUBIC + RFC 9406 HyStart++, and BBR CC tests
      declare
         Ctx_Cub  : Recovery_Context;
         Ctx_BBR  : Recovery_Context;
         N_Ack, N_Lost : Natural;
         W_Pre, W_Post : U64;
         St_CC    : Status_Code;
         P_Ok     : Boolean;
      begin
         Check ("Exact pure-SPARK Icbrt: cbrt(0)=0, cbrt(1000)=10, cbrt(10^9)=1000, cbrt(U64'Last)=2642245",
                Icbrt (0) = 0 and then Icbrt (1000) = 10
                and then Icbrt (1_000_000_000) = 1000
                and then Icbrt (U64'Last) = 2_642_245);

         --  RFC 9438 CUBIC beta=0.7 multiplicative decrease + cubic curve recovery
         Init (Ctx_Cub, Algo => CC_CUBIC);
         Ctx_Cub.Congestion_Window := 100_000;
         Ctx_Cub.SSThresh          := 200_000;
         for P in 0 .. 4 loop
            On_Packet_Sent (Ctx_Cub, U64 (P), 100, 1200, St_CC);
         end loop;
         W_Pre := Ctx_Cub.Congestion_Window;
         --  ACK PN 4 only -> PN 4 acked (+1200 in SS => 101_200), PN 0,1 lost -> beta=0.7 => 70_840
         On_Ack_Received (Ctx_Cub, 4, 0, 0, 150, N_Ack, N_Lost);
         W_Post := Ctx_Cub.Congestion_Window;
         Check ("RFC 9438 CUBIC loss reduces CWND by beta=0.7 (not NewReno 0.5) and records W_max",
                N_Lost >= 1 and then W_Post = ((W_Pre + 1200) * 7) / 10
                and then Ctx_Cub.Cubic_W_Max >= W_Pre);

         --  Advance time by 500ms and ACK PN 2..5 cleanly -> CUBIC grows toward W_max
         On_Packet_Sent (Ctx_Cub, 5, 600, 1200, St_CC);
         On_Ack_Received (Ctx_Cub, 5, 3, 0, 650, N_Ack, N_Lost);
         Check ("RFC 9438 CUBIC congestion avoidance grows CWND smoothly along cubic/TCP-friendly curve",
                N_Lost = 0 and then Ctx_Cub.Cubic_Has_Epoch and then Ctx_Cub.Congestion_Window > W_Post);

         --  RFC 9406 HyStart++ CSS entry on RTT inflation (20ms -> 35ms across >= 8 samples)
         Init (Ctx_Cub, Algo => CC_CUBIC);
         Ctx_Cub.Hystart_Last_Min_RTT := 20;
         Ctx_Cub.Hystart_Round_End_PN := 10;
         for P in 1 .. 9 loop
            On_Packet_Sent (Ctx_Cub, U64 (P), 100, 1200, St_CC);
            On_Ack_Received (Ctx_Cub, U64 (P), 0, 0, 135, N_Ack, N_Lost);
         end loop;
         On_Packet_Sent (Ctx_Cub, 11, 200, 1200, St_CC);
         On_Ack_Received (Ctx_Cub, 11, 0, 0, 235, N_Ack, N_Lost);
         Check ("RFC 9406 HyStart++ enters Conservative Slow Start (CSS) on RTT increase",
                Ctx_Cub.Hystart_In_CSS);

         --  BBR Startup -> Drain -> ProbeBW state machine & loss tolerance
         Init (Ctx_BBR, Algo => CC_BBR);
         for R in 1 .. 5 loop
            declare
               PN_R : constant U64 := U64 (R * 10);
            begin
               On_Packet_Sent (Ctx_BBR, PN_R, U64 (R * 100), 1200, St_CC);
               On_Ack_Received (Ctx_BBR, PN_R, 0, 0, U64 (R * 100 + 20), N_Ack, N_Lost);
            end;
         end loop;
         Check ("BBR transitions from Startup through Drain to ProbeBW with estimated BtlBw",
                Ctx_BBR.BBR_Full_BW_Reached
                and then Ctx_BBR.BBR_BtlBw_Bps > 0
                and then (Ctx_BBR.BBR_Mode = BBR_Drain or else Ctx_BBR.BBR_Mode = BBR_Probe_BW));
         Consume_Pacing (Ctx_BBR, 1200, 700, P_Ok);
         Check ("BBR pacing computes gain-scaled token rate cleanly", P_Ok);
      end;
   end Run_Recovery_Tests;

   procedure Run is
   begin
      Run_Stream_Tests;
      Run_Recovery_Tests;
   end Run;

end Test_Stream_Recovery;
