pragma SPARK_Mode (On);

with Ada.Text_IO;
with Sparquic.Types;         use Sparquic.Types;
with Sparquic.OS_FFI;        use Sparquic.OS_FFI;
with Sparquic.Transport;     use Sparquic.Transport;
with Sparquic.App_Config;    use Sparquic.App_Config;
with Sparquic.Connection;    use Sparquic.Connection;
with Sparquic.Server_Engine; use Sparquic.Server_Engine;
with Sparquic.Server_State;  use Sparquic.Server_State;
with Sparquic.Worker_Pool;   use Sparquic.Worker_Pool;

procedure QUIC_Server_Main is
   Shared_Cfg      : Server_Shared_Config;
   Total_Metrics   : Server_Metrics;
   Init_Ok         : Boolean;
   Bind_Addr       : IP_Address;
   Bind_Port       : Port_Number;
   Status          : Status_Code;
   Num_Workers     : Worker_Index;
   Poll_Timeout_Ms : constant Natural := 10;

   procedure Load_Runtime_TLS_Config (Secrets_Ok : out Boolean) with
     Pre  => Is_Valid_Server_Config (Shared_Cfg.App_Cfg)
       and then Shared_Cfg.TLS_Cfg.Cert_Len in 1 .. App_Max_Cert_Size,
     Post => Is_Valid_Server_Config (Shared_Cfg.App_Cfg)
       and then Shared_Cfg.TLS_Cfg.Cert_Len in 1 .. App_Max_Cert_Size
   is
      Rng_St : Status_Code;
      TLS_Ok : Boolean;
   begin
      Reload_TLS_Certs (Shared_Cfg.TLS_Cfg, TLS_Ok);
      if not TLS_Ok then
         Secrets_Ok := False;
      else
         Secrets_Ok := True;
         Shared_Cfg.Force_Retry := CLI_Force_Retry;

         Random_Bytes_OS (Shared_Cfg.Reset_Secret, Rng_St);
         if Rng_St /= Ok then
            Secrets_Ok := False;
         end if;
         Random_Bytes_OS (Shared_Cfg.Retry_Secret, Rng_St);
         if Rng_St /= Ok then
            Secrets_Ok := False;
         end if;
         Random_Bytes_OS (Shared_Cfg.Ticket_Key_0RTT, Rng_St);
         if Rng_St /= Ok then
            Secrets_Ok := False;
         end if;
      end if;
   end Load_Runtime_TLS_Config;

   procedure Print_Metrics (M : Server_Metrics) is
   begin
      Ada.Text_IO.Put ("SPARK QUIC metrics: rx=");
      Ada.Text_IO.Put (U64'Image (M.Packets_Rx));
      Ada.Text_IO.Put (" tx=");
      Ada.Text_IO.Put (U64'Image (M.Packets_Tx));
      Ada.Text_IO.Put (" hs_ok=");
      Ada.Text_IO.Put (U64'Image (M.Handshakes_Ok));
      Ada.Text_IO.Put (" retries=");
      Ada.Text_IO.Put (U64'Image (M.Retries_Sent));
      Ada.Text_IO.Put (" vn=");
      Ada.Text_IO.Put (U64'Image (M.Version_Negs));
      Ada.Text_IO.Put (" resets=");
      Ada.Text_IO.Put (U64'Image (M.Stateless_Resets));
      Ada.Text_IO.Put (" replay_drops=");
      Ada.Text_IO.Put (U64'Image (M.Replay_Drops));
      Ada.Text_IO.Put (" key_updates=");
      Ada.Text_IO.Put (U64'Image (M.Key_Updates));
      Ada.Text_IO.Put (" pto=");
      Ada.Text_IO.Put_Line (U64'Image (M.PTO_Retransmits));
   end Print_Metrics;

   procedure Pump_Rx_Burst
     (S        : in out Shard_State;
      Conns    : in out Conn_Array;
      Cfg      : Server_Shared_Config;
      Rx_Batch : in out RX_Batch_Array;
      Cur_Ms   : U64)
   with
     Pre  => Is_Valid_Shard (S)
       and then Is_Valid_Server_Config (Cfg.App_Cfg)
       and then Cfg.TLS_Cfg.Cert_Len in 1 .. App_Max_Cert_Size,
     Post => Is_Valid_Shard (S)
   is
      Rx_Count : RX_Batch_Count;
      St       : Status_Code;
   begin
      for Round in 1 .. 8 loop
         pragma Loop_Invariant (Is_Valid_Shard (S));
         Receive_Batch_ECN (Rx_Batch, Rx_Count, St);
         exit when St /= Ok or else Rx_Count = 0;
         for I in 1 .. Rx_Count loop
            pragma Loop_Invariant (Is_Valid_Shard (S));
            if Rx_Batch (I).Pkt.Length >= 10 then
               Handle_Datagram
                 (S, Conns, Cfg,
                  Rx_Batch (I).From, Rx_Batch (I).Pkt, Cur_Ms, Rx_Batch (I).Rx_ECN);
            end if;
         end loop;
         if S.Dirty_Count >= 16 or else S.Pending_TX >= 32 then
            Flush_Dirty (S, Conns, Cur_Ms);
         end if;
         exit when Rx_Count < Max_RX_Batch;
      end loop;
      if S.Dirty_Count > 0 or else S.Pending_TX > 0 then
         Flush_Dirty (S, Conns, Cur_Ms);
      end if;
   end Pump_Rx_Burst;

   procedure Drain_Single_Shard
     (S     : in out Shard_State;
      Conns : in out Conn_Array;
      Cfg   : Server_Shared_Config)
   with
     Pre  => Is_Valid_Shard (S)
       and then Is_Valid_Server_Config (Cfg.App_Cfg)
       and then Cfg.TLS_Cfg.Cert_Len in 1 .. App_Max_Cert_Size,
     Post => Is_Valid_Shard (S)
   is
      Rx_Batch  : RX_Batch_Array := [others => Empty_RX_Batch_Item];
      Cur_Ms    : U64;
      Start_Ms  : U64;
      Grace_Ms  : constant U64 := Cfg.App_Cfg.Drain_Period_Ms;
      Has_Event : Boolean;
      St        : Status_Code;
   begin
      Monotonic_Time_Ms (Cur_Ms);
      Send_Shutdown_Goaway (S, Conns, Cur_Ms);
      if Has_Active_Sessions (S, Conns) and then Grace_Ms > 0 then
         Start_Ms := Cur_Ms;
         for Step in 1 .. 600 loop
            pragma Loop_Invariant (Is_Valid_Shard (S));
            Monotonic_Time_Ms (Cur_Ms);
            exit when not Has_Active_Sessions (S, Conns)
              or else (Cur_Ms >= Start_Ms and then Cur_Ms - Start_Ms >= Grace_Ms);
            Wait_Readable (Timeout_Ms => 10, Readable => Has_Event, Status => St);
            Monotonic_Time_Ms (Cur_Ms);
            if Has_Event and then St = Ok then
               Pump_Rx_Burst (S, Conns, Cfg, Rx_Batch, Cur_Ms);
            elsif S.Dirty_Count > 0 or else S.Pending_TX > 0 then
               Flush_Dirty (S, Conns, Cur_Ms);
            end if;
            Tick_Connections (S, Conns, Cur_Ms, Cfg.App_Cfg);
         end loop;
      end if;
      Monotonic_Time_Ms (Cur_Ms);
      Begin_Graceful_Shutdown (S, Conns, Cur_Ms, Grace_Ms);
   end Drain_Single_Shard;

   procedure Run_Single_Worker
     (S     : in out Shard_State;
      Conns : in out Conn_Array)
   with
     Pre => Is_Valid_Shard (S)
       and then Is_Valid_Server_Config (Shared_Cfg.App_Cfg)
       and then Shared_Cfg.TLS_Cfg.Cert_Len in 1 .. App_Max_Cert_Size
   is
      Local_Cfg    : Server_Shared_Config := Shared_Cfg;
      Has_Event    : Boolean;
      Local_St     : Status_Code;
      Now_Ms       : U64;
      Last_Tick_Ms : U64     := 0;
      Shutdown_Req : Boolean := False;
      Rx_Batch     : RX_Batch_Array := [others => Empty_RX_Batch_Item];
   begin
      while not Shutdown_Req loop
         pragma Loop_Invariant
           (Is_Valid_Server_Config (Local_Cfg.App_Cfg)
            and then Local_Cfg.TLS_Cfg.Cert_Len in 1 .. App_Max_Cert_Size
            and then Is_Valid_Shard (S));
         Wait_Readable
           (Timeout_Ms =>
              (if S.Dirty_Count > 0 or else S.Pending_TX > 0
               then 0
               elsif S.Table.Active_Count > 0
               then Local_Cfg.App_Cfg.Socket_Poll_Timeout_Ms
               else 250),
            Readable   => Has_Event,
            Status     => Local_St);
         exit when Local_St = Closed;
         Monotonic_Time_Ms (Now_Ms);
         if Has_Event then
            Pump_Rx_Burst (S, Conns, Local_Cfg, Rx_Batch, Now_Ms);
            Monotonic_Time_Ms (Now_Ms);
         elsif S.Dirty_Count > 0 or else S.Pending_TX > 0 then
            Flush_Dirty (S, Conns, Now_Ms);
         end if;

         if Now_Ms /= Last_Tick_Ms then
            Last_Tick_Ms := Now_Ms;
            Tick_Connections (S, Conns, Now_Ms, Local_Cfg.App_Cfg);
            Maybe_Reclaim_Shard_Tail (S, Conns);
         end if;
         declare
            Reload_Now : Boolean;
            Result     : Reload_Result;
         begin
            Check_Reload_Requested (Reload_Now);
            if Reload_Now then
               Reload_Policy (Local_Cfg, Result);
               if Result = TLS_Rejected then
                  Ada.Text_IO.Put_Line
                    ("QUIC server: SIGHUP reload FAILED TLS/CA validation; kept previous active policy");
               elsif Result = Config_Rejected then
                  Ada.Text_IO.Put_Line
                    ("QUIC server: SIGHUP reload FAILED config validation; kept previous active policy");
               else
                  Ada.Text_IO.Put_Line
                    ("QUIC server: SIGHUP atomic TLS certificate & config reload complete");
               end if;
            end if;
         end;
         Check_Shutdown_Requested (Shutdown_Req);
      end loop;

      Drain_Single_Shard (S, Conns, Local_Cfg);
      Close_Shard (S, Conns);
      Total_Metrics := S.Metrics;
   end Run_Single_Worker;

begin
   Init_Worker_Shard (Shard_1, Conns_1, 1, 1);
   Install_Signal_Handlers;
   CLI_Bind_Config (Bind_Addr, Bind_Port);
   declare
      Cfg_Bind_Addr : IP_Address := Bind_Addr;
      Has_Cfg_Bind  : Boolean;
      Has_Cfg_Port  : Boolean;
      Cfg_Loaded    : Boolean;
      Cfg_Ok        : Boolean;
   begin
      Load_Server_App_Config
        (Cfg       => Shared_Cfg.App_Cfg,
         Bind_Addr => Cfg_Bind_Addr,
         Has_Bind  => Has_Cfg_Bind,
         Has_Port  => Has_Cfg_Port,
         Loaded    => Cfg_Loaded,
         Ok        => Cfg_Ok);
      if Cfg_Loaded and then not Cfg_Ok then
         Ada.Text_IO.Put_Line ("Failed to load --config .properties file");
         Set_Process_Failure;
         OS_Exit (1);
         return;
      end if;
      if Cfg_Loaded and then Has_Cfg_Bind and then not CLI_Has_Bind then
         Bind_Addr := Cfg_Bind_Addr;
      end if;
      if Cfg_Loaded and then Has_Cfg_Port and then not CLI_Has_Port then
         Bind_Port := Shared_Cfg.App_Cfg.Bind_Port;
      end if;
   end;
   Num_Workers := Worker_Index (CLI_Workers);
   Load_Runtime_TLS_Config (Init_Ok);
   if not Init_Ok then
      Ada.Text_IO.Put_Line ("Failed to initialize QUIC server TLS credentials/secrets (pass --cert/--key or --dev-cert)");
      Set_Process_Failure;
      OS_Exit (1);
      return;
   end if;

   if Num_Workers > 1 then
      Bind_Server_Workers (Bind_Addr, Bind_Port, Natural (Num_Workers), Status);
   else
      Bind (Bind_Addr, Bind_Port, Status);
   end if;
   if Status /= Ok then
      Ada.Text_IO.Put_Line ("Failed to bind QUIC server socket");
      Set_Process_Failure;
      OS_Exit (1);
      return;
   end if;

   if Bind_Addr.Family = IPv6 then
      Ada.Text_IO.Put_Line
        ("SPARK QUIC v1 server listening on IPv6 port" & Port_Number'Image (Bind_Port)
         & (if Num_Workers > 1 then " (kqueue," & Worker_Index'Image (Num_Workers) & " workers, ALPN: h3/spark-quic/hq-interop/hq-29)"
            elsif CLI_Reuse_Port then " (kqueue, SO_REUSEPORT, ALPN: h3/spark-quic/hq-interop/hq-29)"
            else " (kqueue, ALPN: h3/spark-quic/hq-interop/hq-29)"));
   else
      Ada.Text_IO.Put_Line
        ("SPARK QUIC v1 server listening on IPv4 port" & Port_Number'Image (Bind_Port)
         & (if Num_Workers > 1 then " (kqueue," & Worker_Index'Image (Num_Workers) & " workers, ALPN: h3/spark-quic/hq-interop/hq-29)"
            elsif CLI_Reuse_Port then " (kqueue, SO_REUSEPORT, ALPN: h3/spark-quic/hq-interop/hq-29)"
            else " (kqueue, ALPN: h3/spark-quic/hq-interop/hq-29)"));
   end if;

   if Num_Workers > 1 then
      Run_Multi_Worker
        (Num_Workers, Shared_Cfg, Poll_Timeout_Ms, Total_Metrics);
   else
      Run_Single_Worker (Shard_1, Conns_1);
   end if;

   Close;
   Print_Metrics (Total_Metrics);
   OS_Exit (0);
end QUIC_Server_Main;
