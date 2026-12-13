pragma SPARK_Mode (On);

with Interfaces;
with Sparquic.Frame;          use Sparquic.Frame;
with Sparquic.Initial_Packet; use Sparquic.Initial_Packet;
with Sparquic.HW_Crypto;      use Sparquic.HW_Crypto;

package body Sparquic.Connection is

   function Contiguous_From_Zero
     (R : Init_Range_Array) return Transcript_Length;

   procedure Record_Client_HS_Fragment
     (HS     : in out Handshake_Buffer;
      Base   : Transcript_Length;
      Offset : VarInt_Value;
      Data   : Byte_Array;
      Status : out Status_Code)
   with Pre => Data'Length <= Max_Datagram_Size;

   procedure Append_Transcript
     (HS     : in out Handshake_Buffer;
      Data   : Byte_Array;
      Status : out Status_Code)
   with
     Pre  => Data'Length <= 4600,
     Post =>
       (if Status = Ok
        then HS.Transcript_Len = HS'Old.Transcript_Len + Data'Length)
   is
   begin
      if Data'Length > Max_Transcript_Size - HS.Transcript_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      for I in 0 .. Data'Length - 1 loop
         pragma
           Loop_Invariant
             (HS.Transcript_Len + Data'Length <= Max_Transcript_Size);
         HS.Transcript (HS.Transcript_Len + 1 + I) := Data (Data'First + I);
      end loop;
      HS.Transcript_Len := HS.Transcript_Len + Data'Length;
      Status := Ok;
   end Append_Transcript;

   function Default_Server_TLS_Config return Server_TLS_Config is
      Cfg : Server_TLS_Config :=
        (Scheme              => Scheme_Ed25519,
         Cert_DER            => [others => 0],
         Cert_Len            => Server_Cert_DER'Length,
         Sign_Seed           => Server_Ed25519_Seed,
         P256_Cert_DER       => [others => 0],
         P256_Cert_Len       => Server_P256_Cert_DER'Length,
         P256_PrivKey        => Server_P256_PrivKey,
         RSA_Key_DER         => [others => 0],
         RSA_Key_Len         => 0,
         Has_OCSP            => False,
         OCSP_DER            => [others => 0],
         OCSP_Len            => 0,
         Require_Client_Auth => False,
         Client_CA_DER       => [others => 0],
         Client_CA_Len       => 0,
         Require_Hybrid_KEX  => False,
         SNI_Certs           => [others => Empty_SNI_Cert]);
   begin
      for I in 1 .. Server_Cert_DER'Length loop
         pragma
           Loop_Invariant
             (Cfg.Cert_Len = Server_Cert_DER'Length
              and then Cfg.P256_Cert_Len = Server_P256_Cert_DER'Length);
         Cfg.Cert_DER (I) := Server_Cert_DER (I);
      end loop;
      for I in 1 .. Server_P256_Cert_DER'Length loop
         pragma
           Loop_Invariant
             (Cfg.Cert_Len = Server_Cert_DER'Length
              and then Cfg.P256_Cert_Len = Server_P256_Cert_DER'Length);
         Cfg.P256_Cert_DER (I) := Server_P256_Cert_DER (I);
      end loop;
      return Cfg;
   end Default_Server_TLS_Config;

   function Default_P256_Server_TLS_Config return Server_TLS_Config is
      Cfg : Server_TLS_Config :=
        (Scheme              => Scheme_ECDSA_P256,
         Cert_DER            => [others => 0],
         Cert_Len            => Server_P256_Cert_DER'Length,
         Sign_Seed           => Server_P256_PrivKey,
         P256_Cert_DER       => [others => 0],
         P256_Cert_Len       => Server_P256_Cert_DER'Length,
         P256_PrivKey        => Server_P256_PrivKey,
         RSA_Key_DER         => [others => 0],
         RSA_Key_Len         => 0,
         Has_OCSP            => False,
         OCSP_DER            => [others => 0],
         OCSP_Len            => 0,
         Require_Client_Auth => False,
         Client_CA_DER       => [others => 0],
         Client_CA_Len       => 0,
         Require_Hybrid_KEX  => False,
         SNI_Certs           => [others => Empty_SNI_Cert]);
   begin
      for I in 1 .. Server_P256_Cert_DER'Length loop
         pragma
           Loop_Invariant
             (Cfg.Cert_Len = Server_P256_Cert_DER'Length
              and then Cfg.Scheme = Scheme_ECDSA_P256);
         Cfg.Cert_DER (I) := Server_P256_Cert_DER (I);
         Cfg.P256_Cert_DER (I) := Server_P256_Cert_DER (I);
      end loop;
      return Cfg;
   end Default_P256_Server_TLS_Config;

   procedure Clear_Transcript_Prefix
     (T : in out Transcript_Buffer; Len : Transcript_Length) is
   begin
      for I in 1 .. Len loop
         pragma Loop_Invariant (Len <= Max_Transcript_Size);
         T (I) := 0;
      end loop;
   end Clear_Transcript_Prefix;

   procedure Zeroize_Handshake_Buffer (HS : in out Handshake_Buffer) is
   begin
      HS.Init_Ranges := [others => Empty_Init_Range];
      HS.Server_Initial_Continuation := Empty_Datagram;
      if HS.Transcript_Len > 0 then
         Clear_Transcript_Prefix (HS.Transcript, HS.Transcript_Len);
      end if;
      HS.Transcript_Len     := 0;
      HS.Max_Client_Init_PN := 0;
      HS.Init_PN_Window     := 0;
      HS.HRR_Sent           := False;
      HS.HRR_CH1_End        := 0;
      HS.HRR_Prefix_Len     := 0;
      HS.HRR_Prefix         := [others => 0];
      HS.HRR_Srv_Crypto_Off := 0;
      HS.Srv_Transcript_End := 0;
      HS.Cli_HS_Ranges      := [others => Empty_Init_Range];
   end Zeroize_Handshake_Buffer;

   procedure Reset_Conn_Crypto (Conn : in out QUIC_Connection)
   with
     Post =>
       Conn.Active = Conn'Old.Active
       and then Conn.Local_Secret = Zero_Key
       and then Conn.Handshake_Secret = Zero_Digest
       and then Conn.Handshake_Secret_384 = SHA512.Zero_Digest_384
       and then Conn.App_Client_Keys = Zero_Keys
       and then Conn.App_Server_Keys = Zero_Keys
   is
   begin
      Conn.Local_Secret := Zero_Key;
      Conn.Peer_Random := Zero_Random;
      Conn.Handshake_Secret := Zero_Digest;
      Conn.Handshake_Secret_384 := SHA512.Zero_Digest_384;
      Conn.Init_Client_Keys := Zero_Keys;
      Conn.Init_Server_Keys := Zero_Keys;
      Conn.HS_Client_Keys := Zero_Keys;
      Conn.HS_Server_Keys := Zero_Keys;
      Conn.App_Client_Keys := Zero_Keys;
      Conn.App_Server_Keys := Zero_Keys;
      Conn.App_Client_Next_Keys := Zero_Keys;
      Conn.App_Server_Next_Keys := Zero_Keys;
      Conn.Current_Key_Phase := False;
      Conn.Key_Update_Pending := False;
      Conn.Key_Update_Min_PN := 0;
      Conn.AEAD_Enc_Count := 0;
      Conn.AEAD_Dec_Fail_Count := 0;
      Conn.Zero_RTT_Client_Keys := Zero_Keys;
      Conn.Zero_RTT_Early_Sec := Zero_Digest;
      Conn.Zero_RTT_Early_384 := SHA512.Zero_Digest_384;
      Conn.Accepted_PSK := False;
      Conn.Accepted_Early_Data := False;
      Conn.Has_Zero_RTT_Keys := False;
      Conn.Largest_Zero_RTT_PN := 0;
      Conn.Has_Recv_Zero_RTT_PN := False;
   end Reset_Conn_Crypto;

   procedure Reset_Conn_Ids_And_Paths (Conn : in out QUIC_Connection)
   with
     Post =>
       Conn.Local_Secret = Conn'Old.Local_Secret
       and then Conn.Handshake_Secret = Conn'Old.Handshake_Secret
       and then Conn.Handshake_Secret_384 = Conn'Old.Handshake_Secret_384
       and then Conn.App_Client_Keys = Conn'Old.App_Client_Keys
       and then Conn.App_Server_Keys = Conn'Old.App_Server_Keys
   is
   begin
      Conn.Active := False;
      Conn.Tombstone := False;
      Conn.Is_Server := False;
      Conn.State := Idle;
      Conn.Peer_Data := Null_Flat_Endpoint;
      Conn.Local_CID := Empty_CID;
      Conn.Remote_CID := Empty_CID;
      Conn.Local_Params := Default_Transport_Params;
      Conn.Peer_Params := Default_Transport_Params;
      Conn.Next_Init_PN := 0;
      Conn.Next_HS_PN := 0;
      Conn.Next_App_PN := 0;
      Conn.Has_Recv_HS_PN := False;
      Conn.Largest_HS_PN := 0;
      Conn.Has_Recv_App_PN := False;
      Conn.Largest_App_PN := 0;
      Conn.Recv_App_PN_Window := 0;
      Conn.Negotiated_Proto := ALPN_None;
      Conn.Negotiated_Cipher := AEAD_AES_128_GCM;
      Conn.Negotiated_Sig := Scheme_Ed25519;
      Conn.Original_DCID := Empty_CID;
      Conn.Has_Retry_SCID := False;
      Conn.Retry_SCID := Empty_CID;
      Conn.Alt_CID := Empty_CID;
      Conn.Has_Alt_CID := False;
      Conn.Extra_CIDs := [others => Empty_CID_Slot];
      Conn.Issued_CID_Seq := 0;
      Conn.Peer_CID_Count := 1;
      Conn.Last_Rx_Spin_Bit := False;
      Conn.Server_Random := Zero_Random;
      Conn.Address_Validated := False;
      Conn.Bytes_Received := 0;
      Conn.Bytes_Sent := 0;
      Conn.Unvalidated_Rx_Bytes := 0;
      Conn.Unvalidated_Tx_Bytes := 0;
      Conn.Has_Pending_Challenge := False;
      Conn.Pending_Peer_Data := Null_Flat_Endpoint;
      Conn.Pending_Challenge := [others => 0];
   end Reset_Conn_Ids_And_Paths;

   procedure Reset_Conn_Misc
     (Conn : in out QUIC_Connection; Pool : in out Stream_Buf_Pool)
   with
     Pre  => Is_Valid_Pool (Pool),
     Post =>
       Is_Valid_Pool (Pool)
       and then not Conn.Active
       and then Conn.Local_Secret = Conn'Old.Local_Secret
       and then Conn.Handshake_Secret = Conn'Old.Handshake_Secret
       and then Conn.Handshake_Secret_384 = Conn'Old.Handshake_Secret_384
       and then Conn.App_Client_Keys = Conn'Old.App_Client_Keys
       and then Conn.App_Server_Keys = Conn'Old.App_Server_Keys
   is
   begin
      Conn.Active := False;
      Conn.Total_Stream_Rx := 0;
      Conn.Max_Data_Limit := Default_Server_App_Config.Initial_Max_Data;
      Reset_Manager
        (Conn.Streams,
         Pool,
         Conn_Limit   => Default_Server_App_Config.Initial_Max_Data,
         Stream_Limit => Default_Server_App_Config.Initial_Max_Stream_Data);
      Conn.Rec := Initial_Recovery;
      Conn.Last_Activity_Ms := 0;
      Conn.Last_HS_Sent_Ms := 0;
      Conn.HS_Retries := 0;
      Conn.Draining_Until_Ms := 0;
      Conn.Full_HS_Hash := Zero_Digest;
      Conn.Full_HS_Hash_384 := SHA512.Zero_Digest_384;
      Conn.Has_Full_HS_Hash := False;
      Conn.Version := QUIC_Version_1;
      Conn.ECN_ECT0_Rx := 0;
      Conn.ECN_ECT1_Rx := 0;
      Conn.ECN_CE_Rx := 0;
      Conn.ECN_Capable_Tx := True;
      Conn.ECN_Validated := False;
      Conn.Current_PLPMTU := 1200;
      Conn.MTU_Probe_Stage := 0;
      Conn.MTU_Probe_In_Flight := False;
      Conn.Pending_Flow_Blocked := False;
      Conn.Pending_Stm_Bidi_Blk := False;
      Conn.Pending_Stm_Uni_Blk := False;
      Conn.Client_Auth_Requested := False;
      Conn.Ack_Eliciting_Rx := 0;
      Conn.First_Unacked_Ms := 0;
   end Reset_Conn_Misc;

   procedure Reset_Connection_In_Slot
     (Conn : in out QUIC_Connection; Pool : in out Stream_Buf_Pool)
   with
     Pre  => Is_Valid_Pool (Pool),
     Post =>
       Is_Valid_Pool (Pool)
       and then not Conn.Active
       and then Conn.Local_Secret = Zero_Key
       and then Conn.Handshake_Secret = Zero_Digest
       and then Conn.Handshake_Secret_384 = SHA512.Zero_Digest_384
       and then Conn.App_Client_Keys = Zero_Keys
       and then Conn.App_Server_Keys = Zero_Keys
   is
   begin
      Reset_Conn_Crypto (Conn);
      Reset_Conn_Ids_And_Paths (Conn);
      Reset_Conn_Misc (Conn, Pool);
   end Reset_Connection_In_Slot;

   procedure Zeroize_Connection (Conn : out QUIC_Connection) is
   begin
      Conn := Empty_Connection;
   end Zeroize_Connection;

   procedure Init_Table (T : out Connection_Table) is
   begin
      T.High_Water   := 0;
      T.Count        := 0;
      T.Active_List  := [others => 0];
      T.Active_Pos   := [others => 0];
      T.Used_Bits    := [others => 0];
      T.Slot_Hash    := [others => 0];
      T.Slot_Bucket  := [others => 0];
      T.CID_Buckets  := [others => 0];
      T.CID_Tombs    := [others => False];
      T.Alt_Hash     := [others => [others => 0]];
      T.Alt_Bucket   := [others => [others => 0]];
      T.Alt_Buckets  := [others => 0];
      T.Alt_Tombs    := [others => False];
      T.Orig_Hash    := [others => 0];
      T.Orig_Bucket  := [others => 0];
      T.Orig_Buckets := [others => 0];
      T.Orig_Tombs   := [others => False];
      T.Active_Count := 0;
   end Init_Table;

   function Bit_Mask (B : Natural) return U64 is
     (U64 (Interfaces.Shift_Left (Interfaces.Unsigned_64 (1), B)))
   with
     Inline,
     Pre => B < 64;

   procedure Mark_Slot_Used
     (Used_Bits : in out Used_Bit_Array;
      Idx       : Conn_Index)
   with
     Inline
   is
      Zero_Base : constant Natural := Idx - 1;
      W         : constant Used_Word_Index := Zero_Base / 64;
      Bit       : constant Natural := Zero_Base mod 64;
   begin
      Used_Bits (W) := Used_Bits (W) or Bit_Mask (Bit);
   end Mark_Slot_Used;

   procedure Mark_Slot_Free
     (Used_Bits : in out Used_Bit_Array;
      Idx       : Conn_Index)
   with
     Inline
   is
      Zero_Base : constant Natural := Idx - 1;
      W         : constant Used_Word_Index := Zero_Base / 64;
      Bit       : constant Natural := Zero_Base mod 64;
   begin
      Used_Bits (W) := Used_Bits (W) and (not Bit_Mask (Bit));
   end Mark_Slot_Free;

   procedure Find_Free_Bit_Slot
     (Used_Bits  : Used_Bit_Array;
      High_Water : Conn_Count;
      Soft_Max   : Conn_Index;
      Found      : out Boolean;
      Idx        : out Conn_Index)
   with
     Post => (if Found then Idx <= High_Water and then Idx <= Soft_Max)
   is
   begin
      Found := False;
      Idx   := Conn_Index'First;
      if High_Water = 0 then
         return;
      end if;
      declare
         Max_W : constant Used_Word_Index := (High_Water - 1) / 64;
      begin
         for W in 0 .. Max_W loop
            pragma Loop_Invariant (not Found);
            if Used_Bits (W) /= U64'Last then
               for B in 0 .. 63 loop
                  pragma Loop_Invariant (not Found);
                  declare
                     Cand : constant Natural := W * 64 + B + 1;
                  begin
                     exit when Cand > High_Water or else Cand > Soft_Max;
                     if (Used_Bits (W) and Bit_Mask (B)) = 0 then
                        Idx   := Conn_Index (Cand);
                        Found := True;
                        return;
                     end if;
                  end;
               end loop;
            end if;
         end loop;
      end;
   end Find_Free_Bit_Slot;

   procedure Allocate_Slot_For_CID
     (T        : in out Connection_Table;
      Conns    : in out Conn_Array;
      Pool     : in out Stream_Buf_Pool;
      CID      : Connection_ID;
      Found    : out Boolean;
      Idx      : out Conn_Index;
      Soft_Max : Conn_Index := Max_Connections;
      App_Cfg  : Server_App_Config := Default_Server_App_Config)
   is
      pragma Unreferenced (CID);
      Cand_Raw : Conn_Slot_Val;
      Bit_Hit  : Boolean;
      Bit_Idx  : Conn_Index;
   begin
      Found := False;
      Idx := Conn_Index'First;

      --  1. O(1) amortized lowest-slot bitmap search (packs active connections low)
      Find_Free_Bit_Slot (T.Used_Bits, T.High_Water, Soft_Max, Bit_Hit, Bit_Idx);
      if Bit_Hit and then not Conns (Bit_Idx).Active then
         Idx := Bit_Idx;
         Reset_Connection_In_Slot (Conns (Idx), Pool);
         Conns (Idx).Max_Data_Limit := App_Cfg.Initial_Max_Data;
         Mark_Slot_Used (T.Used_Bits, Idx);
         Conns (Idx).Tombstone := False;
         Found := True;
         return;
      end if;

      --  2. O(1) lazy High_Water bump (only faults OS pages as connections grow!)
      if T.High_Water < Soft_Max then
         declare
            Fresh : QUIC_Connection := Empty_Connection;
         begin
            Init
              (Fresh.Streams,
               Conn_Limit   => App_Cfg.Initial_Max_Data,
               Stream_Limit => App_Cfg.Initial_Max_Stream_Data);
            Fresh.Max_Data_Limit := App_Cfg.Initial_Max_Data;
            Fresh.Tombstone := False;
            T.High_Water := T.High_Water + 1;
            Idx := T.High_Water;
            Conns (Idx) := Fresh;
            Mark_Slot_Used (T.Used_Bits, Idx);
            Found := True;
            return;
         end;
      end if;

      for Probe in 1 .. Natural'Min (T.High_Water, Soft_Max) loop
         pragma Loop_Invariant
           (Idx = Conn_Index'First
            and then not Found
            and then T.High_Water = T.High_Water'Loop_Entry
            and then Is_Valid_Pool (Pool));
         if not Conns (Probe).Active then
            Idx := Probe;
            Reset_Connection_In_Slot (Conns (Idx), Pool);
            Conns (Idx).Max_Data_Limit := App_Cfg.Initial_Max_Data;
            Mark_Slot_Used (T.Used_Bits, Idx);
            Conns (Idx).Tombstone := False;
            Found := True;
            return;
         end if;
      end loop;

      --  Fallback: reclaim a Draining slot (peer already closed) when under high churn.
      for A in 1 .. T.Active_Count loop
         pragma Loop_Invariant
           (Idx = Conn_Index'First
            and then not Found
            and then T.High_Water = T.High_Water'Loop_Entry
            and then Is_Valid_Pool (Pool));
         Cand_Raw := T.Active_List (A);
         if Cand_Raw in 1 .. T.High_Water
           and then Conns (Cand_Raw).Active
           and then Conns (Cand_Raw).State = Draining
         then
            Idx := Conn_Index (Cand_Raw);
            Release_Slot (T, Conns, Pool, Idx);
            Mark_Slot_Used (T.Used_Bits, Idx);
            Conns (Idx).Tombstone := False;
            Found := True;
            return;
         end if;
      end loop;
   end Allocate_Slot_For_CID;

   procedure Prepare_Tail_Shrink
     (T      : in out Connection_Table;
      Old_HW : out Conn_Count;
      New_HW : out Conn_Count)
   is
      Top_W : Used_Word_Index;
   begin
      Old_HW := T.High_Water;
      New_HW := T.High_Water;
      if Old_HW = 0 then
         return;
      end if;

      Top_W := (Old_HW - 1) / 64;
      for W in reverse 0 .. Top_W loop
         pragma Loop_Invariant (T = T'Loop_Entry and then T.High_Water = Old_HW);
         if T.Used_Bits (W) /= 0 then
            for B in reverse 0 .. 63 loop
               pragma Loop_Invariant (T = T'Loop_Entry and then T.High_Water = Old_HW);
               declare
                  Cand : constant Natural := W * 64 + B + 1;
               begin
                  if Cand <= Old_HW
                    and then (T.Used_Bits (W) and Bit_Mask (B)) /= 0
                  then
                     New_HW := Conn_Count (Cand);
                     T.High_Water := New_HW;
                     return;
                  end if;
               end;
            end loop;
         end if;
      end loop;

      New_HW := 0;
      T.High_Water := 0;
   end Prepare_Tail_Shrink;

   procedure Register_Alt_CID
     (T       : in out Connection_Table;
      Idx     : Conn_Index;
      Alt_CID : Connection_ID)
   is
   begin
      Insert_Alt_Slot (T.Alt_Hash, T.Alt_Bucket, T.Alt_Buckets, Idx, Alt_CID);
   end Register_Alt_CID;

   procedure Register_Active_Slot
     (T     : in out Connection_Table;
      Conns : Conn_Array;
      Idx   : Conn_Index)
   is
      H        : constant U32 := CID_Hash32 (Conns (Idx).Local_CID);
      B        : constant CID_Bucket_Index := CID_Bucket_Index (H and CID_Hash_Mask);
      Init_CID : constant Connection_ID :=
        (if Conns (Idx).Has_Retry_SCID
         then Conns (Idx).Retry_SCID
         else Conns (Idx).Original_DCID);
      OH       : constant U32 := CID_Hash32 (Init_CID);
      OB       : constant CID_Bucket_Index := CID_Bucket_Index (OH and CID_Hash_Mask);
   begin
      T.Slot_Hash (Idx) := H;
      T.Orig_Hash (Idx) := OH;
      if T.Active_Pos (Idx) = 0 and then T.Active_Count < Max_Connections then
         T.Active_Count := T.Active_Count + 1;
         T.Active_List (T.Active_Count) := Idx;
         T.Active_Pos (Idx) := T.Active_Count;
      end if;

      if T.Slot_Bucket (Idx) = 0 then
         Insert_Bucket_Slot (T.CID_Buckets, T.Slot_Bucket, Idx, B);
      end if;

      if Init_CID.Length > 0 and then T.Orig_Bucket (Idx) = 0 then
         Insert_Bucket_Slot (T.Orig_Buckets, T.Orig_Bucket, Idx, OB);
      end if;
   end Register_Active_Slot;

   procedure Release_Slot
     (T     : in out Connection_Table;
      Conns : in out Conn_Array;
      Pool  : in out Stream_Buf_Pool;
      Idx   : Conn_Index)
   is
      Pos      : constant Active_Pos_Val := T.Active_Pos (Idx);
      B_Pos    : constant CID_Bucket_Pos := T.Slot_Bucket (Idx);
      OB_Pos   : constant CID_Bucket_Pos := T.Orig_Bucket (Idx);
      Last_Raw : Conn_Slot_Val;
      Last_Idx : Conn_Index;
   begin
      Reset_Connection_In_Slot (Conns (Idx), Pool);
      Conns (Idx).Tombstone := True;
      Mark_Slot_Free (T.Used_Bits, Idx);
      T.Slot_Hash (Idx) := 0;
      T.Slot_Bucket (Idx) := 0;
      T.Orig_Hash (Idx) := 0;
      T.Orig_Bucket (Idx) := 0;
      if T.Count > 0 then
         T.Count := T.Count - 1;
      end if;
      if T.Active_Count > 0 and then Pos > 0 and then Pos <= T.Active_Count then
         Last_Raw := T.Active_List (T.Active_Count);
         if Last_Raw in Conn_Index then
            Last_Idx := Conn_Index (Last_Raw);
            T.Active_List (Pos) := Last_Idx;
            T.Active_Pos (Last_Idx) := Pos;
         end if;
         T.Active_List (T.Active_Count) := 0;
         T.Active_Pos (Idx) := 0;
         T.Active_Count := T.Active_Count - 1;
      end if;
      if T.Active_Count = 0 then
         T.CID_Buckets  := [others => 0];
         T.CID_Tombs    := [others => False];
         T.Alt_Hash     := [others => [others => 0]];
         T.Alt_Bucket   := [others => [others => 0]];
         T.Alt_Buckets  := [others => 0];
         T.Alt_Tombs    := [others => False];
         T.Orig_Buckets := [others => 0];
         T.Orig_Tombs   := [others => False];
      else
         Clear_Conn_Alt_Buckets
           (T.Alt_Hash, T.Alt_Bucket, T.Alt_Buckets, T.Alt_Tombs, Idx);
         Remove_Bucket_Slot (T.CID_Buckets, T.CID_Tombs, B_Pos, Idx);
         Remove_Bucket_Slot (T.Orig_Buckets, T.Orig_Tombs, OB_Pos, Idx);
      end if;
   end Release_Slot;

   procedure Find_By_Local_CID
     (T     : Connection_Table;
      Conns : Conn_Array;
      DCID  : Connection_ID;
      Found : out Boolean;
      Idx   : out Conn_Index)
   is
   begin
      Found := False;
      Idx := Conn_Index'First;
      for Probe in 1 .. T.High_Water loop
         pragma Loop_Invariant (not Found);
         if Conns (Probe).Active
           and then CIDs_Equal (Conns (Probe).Local_CID, DCID)
         then
            Found := True;
            Idx := Probe;
            return;
         end if;
      end loop;
   end Find_By_Local_CID;

   procedure Find_By_Local_CID_Hashed
     (T     : Connection_Table;
      Conns : Conn_Array;
      DCID  : Connection_ID;
      Found : out Boolean;
      Idx   : out Conn_Index)
   is
      H    : constant U32 := CID_Hash32 (DCID);
      B    : CID_Bucket_Index := CID_Bucket_Index (H and CID_Hash_Mask);
      Cand : Active_Pos_Val;
   begin
      Found := False;
      Idx := Conn_Index'First;
      for Step in CID_Bucket_Index loop
         pragma Loop_Invariant (not Found);
         Cand := T.CID_Buckets (B);
         if Cand /= 0 then
            if Cand <= T.High_Water
              and then T.Slot_Hash (Cand) = H
              and then Conns (Cand).Active
              and then CIDs_Equal (Conns (Cand).Local_CID, DCID)
            then
               Found := True;
               Idx := Cand;
               return;
            end if;
         elsif not T.CID_Tombs (B) then
            --  Empty untouched bucket in 256-slot L1 index: O(1) miss exit.
            return;
         end if;
         B := (if B = CID_Hash_Buckets - 1 then 0 else B + 1);
      end loop;
   end Find_By_Local_CID_Hashed;

   procedure Find_By_Local_CID_Any
     (T     : Connection_Table;
      Conns : Conn_Array;
      DCID  : Connection_ID;
      Found : out Boolean;
      Idx   : out Conn_Index)
   is
      H    : U32;
      B    : CID_Bucket_Index;
      Cand : Active_Pos_Val;
   begin
      Find_By_Local_CID_Hashed (T, Conns, DCID, Found, Idx);
      if Found then
         return;
      end if;

      --  O(1) hashed lookup across Alt_CID + Extra_CIDs (early exit on untouched bucket)
      H := CID_Hash32 (DCID);
      B := CID_Bucket_Index (H and CID_Hash_Mask);
      for Step in CID_Bucket_Index loop
         pragma Loop_Invariant (not Found);
         Cand := T.Alt_Buckets (B);
         if Cand /= 0 then
            if Cand <= T.High_Water
              and then (for some K in Alt_Reg_Index =>
                          T.Alt_Bucket (Cand, K) > 0 and then T.Alt_Hash (Cand, K) = H)
              and then Conns (Cand).Active
              and then Matches_Local_CID (Conns (Cand), DCID)
            then
               Found := True;
               Idx   := Cand;
               return;
            end if;
         elsif not T.Alt_Tombs (B) then
            exit;
         end if;
         B := (if B = CID_Hash_Buckets - 1 then 0 else B + 1);
      end loop;

      --  Unit-test fallback for tiny manually populated tables (never scans at scale > 16!)
      if T.Active_Count > 0 and then T.Active_Count <= 16 then
         for A in 1 .. T.Active_Count loop
            pragma Loop_Invariant (not Found);
            declare
               Cand_Raw : constant Conn_Slot_Val := T.Active_List (A);
            begin
               if Cand_Raw in 1 .. T.High_Water then
                  declare
                     I : constant Conn_Index := Conn_Index (Cand_Raw);
                  begin
                     if Conns (I).Active
                       and then Matches_Local_CID (Conns (I), DCID)
                     then
                        Found := True;
                        Idx := I;
                        return;
                     end if;
                  end;
               end if;
            end;
         end loop;
         return;
      end if;
      if T.Active_Count = 0 and then T.High_Water <= 16 then
         for I in 1 .. T.High_Water loop
            pragma Loop_Invariant (not Found);
            if Conns (I).Active
              and then Matches_Local_CID (Conns (I), DCID)
            then
               Found := True;
               Idx := I;
               return;
            end if;
         end loop;
      end if;
   end Find_By_Local_CID_Any;

   procedure Find_By_Initial_CID_Hashed
     (T     : Connection_Table;
      Conns : Conn_Array;
      P     : Endpoint;
      DCID  : Connection_ID;
      S     : Session_State;
      Found : out Boolean;
      Idx   : out Conn_Index)
   is
      H    : constant U32 := CID_Hash32 (DCID);
      B    : CID_Bucket_Index := CID_Bucket_Index (H and CID_Hash_Mask);
      Cand : Active_Pos_Val;
   begin
      Found := False;
      Idx   := Conn_Index'First;
      for Step in CID_Bucket_Index loop
         pragma Loop_Invariant (not Found);
         Cand := T.Orig_Buckets (B);
         if Cand /= 0 then
            if Cand <= T.High_Water
              and then T.Orig_Hash (Cand) = H
              and then Conns (Cand).Active
              and then Conns (Cand).Is_Server
              and then Conns (Cand).State = S
              and then Conn_Peer (Conns (Cand)) = P
              and then (CIDs_Equal (Conns (Cand).Original_DCID, DCID)
                        or else (Conns (Cand).Has_Retry_SCID
                                 and then CIDs_Equal (Conns (Cand).Retry_SCID, DCID)))
            then
               Found := True;
               Idx   := Cand;
               return;
            end if;
         elsif not T.Orig_Tombs (B) then
            return;
         end if;
         B := (if B = CID_Hash_Buckets - 1 then 0 else B + 1);
      end loop;
   end Find_By_Initial_CID_Hashed;

   procedure Client_Start_Handshake
     (Conn          : out QUIC_Connection;
      HS            : out Handshake_Buffer;
      Server_Peer   : Endpoint;
      Client_CID    : Connection_ID;
      Initial_DCID  : Connection_ID;
      Client_Secret : X25519_Key;
      Client_Random : Random_Bytes;
      Out_Initial   : out Datagram;
      Status        : out Status_Code)
   is
      Client_Pub : constant X25519_Key := Public_Key (Client_Secret);
      CH_Buf     : Datagram_Buffer := [others => 0];
      CH_Len     : Natural;
      Frame_Buf  : Datagram_Buffer := [others => 0];
      Frame_Len  : Natural;
      St         : Status_Code;
   begin
      Zeroize_Connection (Conn);
      HS := Empty_Handshake_Buffer;
      Out_Initial := Empty_Datagram;

      Conn.Active := True;
      Conn.Is_Server := False;
      Conn.State := QUIC_Initial;
      Conn.Peer_Data := From_Endpoint (Server_Peer);
      Conn.Local_CID := Client_CID;
      Conn.Remote_CID := Initial_DCID;
      Conn.Local_Secret := Client_Secret;
      Conn.Local_Params := Default_Transport_Params;
      Conn.Local_Params.Initial_SCID := Client_CID;

      Derive_Initial_Keys
        (Initial_DCID, Conn.Init_Client_Keys, Conn.Init_Server_Keys);

      Encode_Client_Hello
        (Client_Random => Client_Random,
         Client_PubKey => Client_Pub,
         Params        => Conn.Local_Params,
         Buf           => CH_Buf,
         Offset        => 1,
         Written       => CH_Len,
         Status        => St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      Append_Transcript (HS, CH_Buf (1 .. CH_Len), St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      Encode_Crypto (0, CH_Buf (1 .. CH_Len), Frame_Buf, 1, Frame_Len, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      Build_Protected_Initial
        (DCID         => Initial_DCID,
         SCID         => Client_CID,
         Token        => Empty_Token,
         PN           => 0,
         PN_Len       => 2,
         Plain_Frames => Frame_Buf (1 .. Frame_Len),
         Keys         => Conn.Init_Client_Keys,
         Pad_To_1200  => True,
         Out_Packet   => Out_Initial,
         Status       => St);
      if St /= Ok then
         Out_Initial := Empty_Datagram;
         Status := St;
         return;
      end if;

      Conn.Next_Init_PN := 1;
      Status := Ok;
   end Client_Start_Handshake;

   procedure Server_Accept_Initial
     (Conn          : out QUIC_Connection;
      HS            : out Handshake_Buffer;
      Client_Peer   : Endpoint;
      Server_CID    : Connection_ID;
      Server_Secret : X25519_Key;
      Server_Random : Random_Bytes;
      In_Initial    : Datagram;
      Out_Initial   : out Datagram;
      Out_Handshake : out Datagram;
      Status        : out Status_Code)
   is
      LH_Peek     : Long_Header_Info;
      LH_Consumed : Natural;
      Parsed      : Parsed_Initial;
      F_Info      : Frame_Info;
      F_Consumed  : Natural;
      Cli_Random  : Random_Bytes;
      Cli_PubKey  : X25519_Key;
      CH_Consumed : Natural;
      Shared      : X25519_Key;
      Server_Pub  : constant X25519_Key := Public_Key (Server_Secret);
      SH_Buf      : Datagram_Buffer := [others => 0];
      SH_Len      : Natural;
      EE_Buf      : Datagram_Buffer := [others => 0];
      EE_Len      : Natural;
      Fin_Buf     : Datagram_Buffer := [others => 0];
      Fin_Len     : Natural;
      Init_Frames : Datagram_Buffer := [others => 0];
      HS_Frames   : Datagram_Buffer := [others => 0];
      W1, W2      : Natural;
      CH_SH_Hash  : SHA256_Digest;
      Srv_Fin_VD  : SHA256_Digest;
      Srv_HS_Hash : SHA256_Digest;
      St          : Status_Code;
   begin
      Zeroize_Connection (Conn);
      HS := Empty_Handshake_Buffer;
      Out_Initial := Empty_Datagram;
      Out_Handshake := Empty_Datagram;

      --  1. Peek Long Header to get client's Initial DCID for key derivation
      Decode_Long_Header
        (In_Initial.Data, 1, In_Initial.Length, LH_Peek, LH_Consumed, St);
      if St /= Ok
        or else LH_Consumed < 7
        or else LH_Peek.Packet_Type /= Initial
      then
         Status := Invalid_Header;
         return;
      end if;

      Derive_Initial_Keys
        (LH_Peek.DCID, Conn.Init_Client_Keys, Conn.Init_Server_Keys);

      --  2. Decrypt & authenticate client Initial packet
      Parse_Protected_Initial
        (Wire        => In_Initial,
         Keys        => Conn.Init_Client_Keys,
         Largest_PN  => 0,
         Has_Largest => False,
         Result      => Parsed,
         Status      => St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  3. Decode first CRYPTO frame carrying ClientHello
      Decode_Frame
        (Parsed.Payload.Data,
         1,
         Parsed.Payload.Length,
         F_Info,
         F_Consumed,
         St);
      if St /= Ok
        or else F_Consumed < 1
        or else F_Info.Kind /= Crypto_Frame
        or else F_Info.Data_Length < 4
      then
         Status := Invalid_Header;
         return;
      end if;

      Decode_Client_Hello
        (Buf           => Parsed.Payload.Data,
         Offset        => F_Info.Data_Offset,
         Limit         => F_Info.Data_Offset + F_Info.Data_Length - 1,
         Client_Random => Cli_Random,
         Client_PubKey => Cli_PubKey,
         Params        => Conn.Peer_Params,
         Consumed      => CH_Consumed,
         Status        => St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      Conn.Peer_Random := Cli_Random;

      --  4. X25519 key agreement (reject all-zero shared secret per RFC 7748)
      Shared := Scalar_Mult (Server_Secret, Cli_PubKey);
      if Is_All_Zero (Shared) then
         Status := Auth_Failed;
         return;
      end if;

      --  Record ClientHello in transcript
      Append_Transcript
        (HS,
         Parsed.Payload.Data
           (F_Info.Data_Offset .. F_Info.Data_Offset + CH_Consumed - 1),
         St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  5. Build ServerHello & record in transcript
      Encode_Server_Hello (Server_Random, Server_Pub, SH_Buf, 1, SH_Len, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      Append_Transcript (HS, SH_Buf (1 .. SH_Len), St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  6. Derive TLS 1.3 Handshake keys from Shared_Secret + SHA256(CH || SH)
      CH_SH_Hash := Hash (HS.Transcript (1 .. HS.Transcript_Len));
      Compute_Handshake_Keys
        (Shared_Secret    => Shared,
         CH_SH_Hash       => CH_SH_Hash,
         Handshake_Secret => Conn.Handshake_Secret,
         Client_HS_Keys   => Conn.HS_Client_Keys,
         Server_HS_Keys   => Conn.HS_Server_Keys);

      --  7. Build EncryptedExtensions + Certificate + CertificateVerify + Server Finished
      declare
         Srv_Cfg     : constant Server_TLS_Config := Default_Server_TLS_Config;
         Cert_Buf    : Datagram_Buffer := [others => 0];
         Cert_Len    : Natural;
         CV_In       : Cert_Verify_Input;
         CV_Sig      : Ed25519_Signature;
         CV_Buf      : Datagram_Buffer := [others => 0];
         CV_Len      : Natural;
         HS_Flight   : Datagram_Buffer := [others => 0];
         Flight_Len  : Natural;
      begin
         Conn.Local_Params := Default_Transport_Params;
         Conn.Local_Params.Initial_SCID := Server_CID;

         Encode_Encrypted_Extensions (Conn.Local_Params, EE_Buf, 1, EE_Len, St);
         if St /= Ok then
            Status := St;
            return;
         end if;
         Append_Transcript (HS, EE_Buf (1 .. EE_Len), St);
         if St /= Ok then
            Status := St;
            return;
         end if;

         Encode_Certificate
           (Srv_Cfg.Cert_DER (1 .. Srv_Cfg.Cert_Len), Cert_Buf, 1, Cert_Len, St);
         if St /= Ok then
            Status := St;
            return;
         end if;
         Append_Transcript (HS, Cert_Buf (1 .. Cert_Len), St);
         if St /= Ok then
            Status := St;
            return;
         end if;

         CV_In  := Build_Cert_Verify_Input (Hash (HS.Transcript (1 .. HS.Transcript_Len)));
         CV_Sig := Sparquic.Ed25519.Sign (Srv_Cfg.Sign_Seed, CV_In);
         Encode_Certificate_Verify (CV_Sig, CV_Buf, 1, CV_Len, St);
         if St /= Ok then
            Status := St;
            return;
         end if;
         Append_Transcript (HS, CV_Buf (1 .. CV_Len), St);
         if St /= Ok then
            Status := St;
            return;
         end if;

         Srv_Fin_VD :=
           Compute_Finished_Verify_Data
             (Traffic_Secret  => Conn.HS_Server_Keys.Secret,
              Transcript_Hash => Hash (HS.Transcript (1 .. HS.Transcript_Len)));

         Encode_Finished (Srv_Fin_VD, Fin_Buf, 1, Fin_Len, St);
         if St /= Ok then
            Status := St;
            return;
         end if;
         Append_Transcript (HS, Fin_Buf (1 .. Fin_Len), St);
         if St /= Ok then
            Status := St;
            return;
         end if;

         if EE_Len + Cert_Len + CV_Len + Fin_Len > Max_Datagram_Size - 64 then
            Status := Buffer_Too_Small;
            return;
         end if;
         HS_Flight (1 .. EE_Len) := EE_Buf (1 .. EE_Len);
         Flight_Len := EE_Len;
         HS_Flight (Flight_Len + 1 .. Flight_Len + Cert_Len) := Cert_Buf (1 .. Cert_Len);
         Flight_Len := Flight_Len + Cert_Len;
         HS_Flight (Flight_Len + 1 .. Flight_Len + CV_Len) := CV_Buf (1 .. CV_Len);
         Flight_Len := Flight_Len + CV_Len;
         HS_Flight (Flight_Len + 1 .. Flight_Len + Fin_Len) := Fin_Buf (1 .. Fin_Len);
         Flight_Len := Flight_Len + Fin_Len;

         --  8. Derive 1-RTT Application keys from full server Handshake transcript hash
         Srv_HS_Hash := Hash (HS.Transcript (1 .. HS.Transcript_Len));
         Compute_Application_Keys
           (Handshake_Secret => Conn.Handshake_Secret,
            Server_HS_Hash   => Srv_HS_Hash,
            Client_App_Keys  => Conn.App_Client_Keys,
            Server_App_Keys  => Conn.App_Server_Keys);
         Derive_Next_App_Keys (Conn.App_Client_Keys, Conn.App_Client_Next_Keys);
         Derive_Next_App_Keys (Conn.App_Server_Keys, Conn.App_Server_Next_Keys);

         --  9. Build protected Server Initial packet (CRYPTO(ServerHello) + ACK(client PN))
         Encode_Crypto (0, SH_Buf (1 .. SH_Len), Init_Frames, 1, W1, St);
         if St /= Ok then
            Status := St;
            return;
         end if;
         Encode_Ack (Parsed.Packet_Number, 0, 0, Init_Frames, 1 + W1, W2, St);
         if St /= Ok then
            Status := St;
            return;
         end if;

         Build_Protected_Initial
           (DCID         => Parsed.Header.SCID,
            SCID         => Server_CID,
            Token        => Empty_Token,
            PN           => 0,
            PN_Len       => 2,
            Plain_Frames => Init_Frames (1 .. W1 + W2),
            Keys         => Conn.Init_Server_Keys,
            Pad_To_1200  => False,
            Out_Packet   => Out_Initial,
            Status       => St);
         if St /= Ok then
            Out_Initial := Empty_Datagram;
            Status := St;
            return;
         end if;

         --  10. Build protected Server Handshake packet (CRYPTO(EE || Cert || CV || Finished))
         Encode_Crypto (0, HS_Flight (1 .. Flight_Len), HS_Frames, 1, W1, St);
         if St /= Ok then
            Out_Initial := Empty_Datagram;
            Status := St;
            return;
         end if;

         Build_Protected_Handshake
           (DCID         => Parsed.Header.SCID,
            SCID         => Server_CID,
            PN           => 0,
            PN_Len       => 2,
            Plain_Frames => HS_Frames (1 .. W1),
            Keys         => Conn.HS_Server_Keys,
            Out_Packet   => Out_Handshake,
            Status       => St);
      end;
      if St /= Ok then
         Out_Initial := Empty_Datagram;
         Out_Handshake := Empty_Datagram;
         Status := St;
         return;
      end if;

      Conn.Active := True;
      Conn.Is_Server := True;
      Conn.State := QUIC_Handshake;
      Conn.Peer_Data := From_Endpoint (Client_Peer);
      Conn.Local_CID := Server_CID;
      Conn.Remote_CID := Parsed.Header.SCID;
      Conn.Local_Secret := Server_Secret;
      Conn.Next_Init_PN := 1;
      Conn.Next_HS_PN := 1;
      Status := Ok;
   end Server_Accept_Initial;

   procedure Client_Process_Server_Initial
     (Conn       : in out QUIC_Connection;
      HS         : in out Handshake_Buffer;
      In_Initial : Datagram;
      Status     : out Status_Code)
   is
      Parsed      : Parsed_Initial;
      F_Info      : Frame_Info;
      F_Consumed  : Natural;
      Srv_Random  : Random_Bytes;
      Srv_PubKey  : X25519_Key;
      SH_Consumed : Natural;
      Shared      : X25519_Key;
      St          : Status_Code;
   begin
      Parse_Protected_Initial
        (Wire        => In_Initial,
         Keys        => Conn.Init_Server_Keys,
         Largest_PN  => 0,
         Has_Largest => False,
         Result      => Parsed,
         Status      => St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      Decode_Frame
        (Parsed.Payload.Data,
         1,
         Parsed.Payload.Length,
         F_Info,
         F_Consumed,
         St);
      if St /= Ok
        or else F_Consumed < 1
        or else F_Info.Kind /= Crypto_Frame
        or else F_Info.Data_Length < 4
      then
         Status := Invalid_Header;
         return;
      end if;

      Decode_Server_Hello
        (Buf           => Parsed.Payload.Data,
         Offset        => F_Info.Data_Offset,
         Limit         => F_Info.Data_Offset + F_Info.Data_Length - 1,
         Server_Random => Srv_Random,
         Server_PubKey => Srv_PubKey,
         Consumed      => SH_Consumed,
         Status        => St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      Conn.Peer_Random := Srv_Random;

      Shared := Scalar_Mult (Conn.Local_Secret, Srv_PubKey);
      if Is_All_Zero (Shared) then
         Status := Auth_Failed;
         return;
      end if;

      Append_Transcript
        (HS,
         Parsed.Payload.Data
           (F_Info.Data_Offset .. F_Info.Data_Offset + SH_Consumed - 1),
         St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      Compute_Handshake_Keys
        (Shared_Secret    => Shared,
         CH_SH_Hash       => Hash (HS.Transcript (1 .. HS.Transcript_Len)),
         Handshake_Secret => Conn.Handshake_Secret,
         Client_HS_Keys   => Conn.HS_Client_Keys,
         Server_HS_Keys   => Conn.HS_Server_Keys);

      Conn.Remote_CID := Parsed.Header.SCID;
      Conn.State := QUIC_Handshake;
      Status := Ok;
   end Client_Process_Server_Initial;

   procedure Client_Process_Server_Handshake_Ex
     (Conn          : in out QUIC_Connection;
      HS            : in out Handshake_Buffer;
      In_Handshake  : Datagram;
      Trusted_CA    : Byte_Array;
      Expected_Host : Byte_Array;
      Out_Handshake : out Datagram;
      Status        : out Status_Code)
   is
      Eff_HS        : Datagram := In_Handshake;
      LH_Peek       : Long_Header_Info;
      LH_Cons       : Natural;
      Skip_Bytes    : Natural;
      Parsed        : Parsed_Handshake;
      F_Info        : Frame_Info;
      F_Consumed    : Natural;
      Pkt_Pos       : Positive;
      Saw_HS_Pkt    : Boolean := False;
      Base          : Transcript_Length;
      Contig_Srv    : Transcript_Length;
      Flight_End    : Positive;
      Peek_Pos      : Positive;
      EE_Body       : Natural;
      CR_Body       : Natural;
      CR_Total      : Natural := 0;
      C_Body        : Natural;
      CV_Body       : Natural;
      Fl_Pos        : Positive;
      EE_Consumed   : Natural;
      Cert_Msg_L    : Natural;
      Leaf_Off      : Positive;
      Leaf_Len      : Natural;
      CV_Msg_L      : Natural;
      Sig_Alg       : U16;
      Sig_Off       : Positive;
      Sig_Len       : Natural;
      CCV_Cons      : Natural;
      CV_In         : Cert_Verify_Input;
      Fin_Cons      : Natural;
      Srv_Fin_VD    : SHA256_Digest;
      Exp_Srv_VD    : SHA256_Digest;
      Cli_Fin_VD    : SHA256_Digest;
      Fin_Buf       : Datagram_Buffer := [others => 0];
      Fin_Len       : Natural;
      Total_Cli_Len : Natural;
      HS_Frames     : Datagram_Buffer := [others => 0];
      W1            : Natural;
      St            : Status_Code;
   begin
      Out_Handshake := Empty_Datagram;

      if HS.Srv_Transcript_End = 0 then
         if HS.Transcript_Len = 0
           or else HS.Transcript_Len > Max_Transcript_Size - 128
         then
            Status := Invalid_Header;
            return;
         end if;
         HS.Srv_Transcript_End := HS.Transcript_Len;
      elsif HS.Srv_Transcript_End > Max_Transcript_Size - 128 then
         Status := Invalid_Header;
         return;
      end if;
      Base := HS.Srv_Transcript_End;

      --  Process up to 4 coalesced Long Header packets (skipping any leading Initial)
      for Pkt_Round in 1 .. 4 loop
         pragma Loop_Invariant
           (Conn.Active
            and then not Conn.Is_Server
            and then Conn.State = QUIC_Handshake
            and then Out_Handshake = Empty_Datagram
            and then Base in 1 .. Max_Transcript_Size - 128);
         exit when Eff_HS.Length < 10;

         Decode_Long_Header (Eff_HS.Data, 1, Eff_HS.Length, LH_Peek, LH_Cons, St);
         if St /= Ok or else LH_Cons = 0 then
            if Saw_HS_Pkt then
               exit;
            end if;
            Status := Invalid_Header;
            return;
         end if;

         if LH_Peek.Packet_Type = Initial then
            Skip_Long_Packet (Eff_HS.Data, 1, Eff_HS.Length, Skip_Bytes, St);
            if St = Ok and then Skip_Bytes > 0 and then Skip_Bytes < Eff_HS.Length then
               declare
                  New_Len : constant Positive := Eff_HS.Length - Skip_Bytes;
                  Tmp_D   : Datagram := Empty_Datagram;
               begin
                  Tmp_D.Length := New_Len;
                  for K in 1 .. New_Len loop
                     pragma Loop_Invariant (Skip_Bytes + New_Len <= Eff_HS.Length);
                     Tmp_D.Data (K) := Eff_HS.Data (Skip_Bytes + K);
                  end loop;
                  Eff_HS := Tmp_D;
               end;
            else
               exit;
            end if;
         elsif LH_Peek.Packet_Type = Handshake then
            Parse_Protected_Handshake
              (Wire        => Eff_HS,
               Keys        => Conn.HS_Server_Keys,
               Largest_PN  => Conn.Largest_HS_PN,
               Has_Largest => Conn.Has_Recv_HS_PN,
               Result      => Parsed,
               Status      => St);
            if St /= Ok then
               if Saw_HS_Pkt then
                  exit;
               end if;
               Status := St;
               return;
            end if;

            Saw_HS_Pkt := True;
            if not Conn.Has_Recv_HS_PN
              or else Parsed.Packet_Number > Conn.Largest_HS_PN
            then
               Conn.Largest_HS_PN  := Parsed.Packet_Number;
               Conn.Has_Recv_HS_PN := True;
            end if;

            Pkt_Pos := 1;
            while Pkt_Pos <= Parsed.Payload.Length loop
               pragma Loop_Invariant
                 (Pkt_Pos >= 1
                  and then Pkt_Pos <= Parsed.Payload.Length
                  and then Conn.Active
                  and then not Conn.Is_Server
                  and then Conn.State = QUIC_Handshake
                  and then Out_Handshake = Empty_Datagram
                  and then Base in 1 .. Max_Transcript_Size - 128);
               pragma Loop_Variant (Increases => Pkt_Pos);

               Decode_Frame
                 (Parsed.Payload.Data, Pkt_Pos, Parsed.Payload.Length, F_Info, F_Consumed, St);
               if St /= Ok or else F_Consumed < 1 then
                  Status := Invalid_Header;
                  return;
               end if;

               if F_Info.Kind = Crypto_Frame then
                  if F_Info.Data_Length > 0 then
                     Record_Client_HS_Fragment
                       (HS     => HS,
                        Base   => Base,
                        Offset => F_Info.Stream_Offset,
                        Data   =>
                          Parsed.Payload.Data
                            (F_Info.Data_Offset
                             .. F_Info.Data_Offset + F_Info.Data_Length - 1),
                        Status => St);
                     if St /= Ok then
                        Status := St;
                        return;
                     end if;
                  end if;
               elsif F_Info.Kind = Ack_Frame then
                  if Conn.Next_HS_PN = 0
                    or else F_Info.Largest_Ack >= Conn.Next_HS_PN
                  then
                     Status := Invalid_Header;
                     return;
                  end if;
               elsif F_Info.Kind /= Padding_Frame then
                  Status := Invalid_Header;
                  return;
               end if;

               exit when F_Consumed > Parsed.Payload.Length - Pkt_Pos;
               Pkt_Pos := Pkt_Pos + F_Consumed;
            end loop;

            if Parsed.Packet_Bytes > 0 and then Parsed.Packet_Bytes < Eff_HS.Length then
               declare
                  New_Len : constant Positive := Eff_HS.Length - Parsed.Packet_Bytes;
                  Tmp_D   : Datagram := Empty_Datagram;
               begin
                  Tmp_D.Length := New_Len;
                  for K in 1 .. New_Len loop
                     pragma Loop_Invariant
                       (Parsed.Packet_Bytes + New_Len <= Eff_HS.Length);
                     Tmp_D.Data (K) := Eff_HS.Data (Parsed.Packet_Bytes + K);
                  end loop;
                  Eff_HS := Tmp_D;
               end;
            else
               exit;
            end if;
         else
            exit;
         end if;
      end loop;

      if not Saw_HS_Pkt then
         Status := Invalid_Header;
         return;
      end if;

      Contig_Srv := Contiguous_From_Zero (HS.Cli_HS_Ranges);
      if Contig_Srv > Max_Transcript_Size - Base then
         Status := Invalid_Length;
         return;
      end if;
      if Contig_Srv < 10 then
         Status := Buffer_Too_Small;
         return;
      end if;
      Flight_End := Base + Contig_Srv;

      --  Peek TLS 1.3 message framing so multi-packet server certificate chains wait cleanly
      Peek_Pos := Base + 1;
      if HS.Transcript (Peek_Pos) /= HS_Encrypted_Extensions then
         Status := Invalid_Header;
         return;
      end if;
      EE_Body :=
        Natural (HS.Transcript (Peek_Pos + 1)) * 65536
        + Natural (HS.Transcript (Peek_Pos + 2)) * 256
        + Natural (HS.Transcript (Peek_Pos + 3));
      if EE_Body < 2 or else EE_Body > Max_Transcript_Size - Peek_Pos - 42 then
         Status := Invalid_Length;
         return;
      end if;
      if Peek_Pos + 4 + EE_Body + 4 - 1 > Flight_End then
         Status := Buffer_Too_Small;
         return;
      end if;
      Peek_Pos := Peek_Pos + 4 + EE_Body;

      if HS.Transcript (Peek_Pos) = HS_Certificate_Request then
         CR_Body :=
            Natural (HS.Transcript (Peek_Pos + 1)) * 65536
            + Natural (HS.Transcript (Peek_Pos + 2)) * 256
            + Natural (HS.Transcript (Peek_Pos + 3));
         if CR_Body > Max_Transcript_Size - Peek_Pos - 42 then
            Status := Invalid_Length;
            return;
         end if;
         CR_Total := 4 + CR_Body;
         if Peek_Pos + CR_Total + 4 - 1 > Flight_End then
            Status := Buffer_Too_Small;
            return;
         end if;
         Peek_Pos := Peek_Pos + CR_Total;
      end if;

      if HS.Transcript (Peek_Pos) /= HS_Certificate then
         Status := Auth_Failed;
         return;
      end if;
      C_Body :=
        Natural (HS.Transcript (Peek_Pos + 1)) * 65536
        + Natural (HS.Transcript (Peek_Pos + 2)) * 256
        + Natural (HS.Transcript (Peek_Pos + 3));
      if C_Body < 9 or else C_Body > Max_Transcript_Size - Peek_Pos - 42 then
         Status := Auth_Failed;
         return;
      end if;
      if Peek_Pos + 4 + C_Body + 4 - 1 > Flight_End then
         Status := Buffer_Too_Small;
         return;
      end if;
      Peek_Pos := Peek_Pos + 4 + C_Body;

      if HS.Transcript (Peek_Pos) /= HS_Certificate_Verify then
         Status := Auth_Failed;
         return;
      end if;
      CV_Body :=
        Natural (HS.Transcript (Peek_Pos + 1)) * 65536
        + Natural (HS.Transcript (Peek_Pos + 2)) * 256
        + Natural (HS.Transcript (Peek_Pos + 3));
      if CV_Body < 12 or else CV_Body > Max_Transcript_Size - Peek_Pos - 40 then
         Status := Auth_Failed;
         return;
      end if;
      if Peek_Pos + 4 + CV_Body + 36 - 1 > Flight_End then
         Status := Buffer_Too_Small;
         return;
      end if;

      --  1. Decode EncryptedExtensions (+ optional CertificateRequest)
      Fl_Pos := Base + 1;
      Decode_Encrypted_Extensions
        (Buf      => HS.Transcript,
         Offset   => Fl_Pos,
         Limit    => Flight_End,
         Params   => Conn.Peer_Params,
         Consumed => EE_Consumed,
         Status   => St);
      if St /= Ok or else EE_Consumed /= 4 + EE_Body then
         Status := (if St /= Ok then St else Invalid_Header);
         return;
      end if;
      Fl_Pos := Fl_Pos + EE_Consumed + CR_Total;

      --  2. Require & authenticate full Server Certificate chain (0x0B) + CertificateVerify (0x0F)
      if Fl_Pos > Flight_End then
         Status := Auth_Failed;
         return;
      end if;

      Decode_Client_Cert_Flight
        (Buf          => HS.Transcript,
         Offset       => Fl_Pos,
         Limit        => Flight_End,
         Cert_Msg_Len => Cert_Msg_L,
         Leaf_Offset  => Leaf_Off,
         Leaf_Len     => Leaf_Len,
         CV_Msg_Len   => CV_Msg_L,
         Sig_Alg      => Sig_Alg,
         Sig_Offset   => Sig_Off,
         Sig_Len      => Sig_Len,
         Consumed     => CCV_Cons,
         Status       => St);
      if St /= Ok
        or else Leaf_Len = 0
        or else Leaf_Off < Fl_Pos
        or else Cert_Msg_L > Max_Transcript_Size
        or else CCV_Cons > Flight_End - Fl_Pos
        or else Cert_Msg_L + CV_Msg_L /= CCV_Cons
      then
         Status := Auth_Failed;
         return;
      end if;

      if Expected_Host'Length = 0 then
         Status := Auth_Failed;
         return;
      end if;

      CV_In := Build_Cert_Verify_Input (Hash (HS.Transcript (1 .. Fl_Pos + Cert_Msg_L - 1)));
      if not Verify_Server_Cert_And_Sig
        (CA_DER        => Trusted_CA,
         Srv_Cert_DER  => HS.Transcript (Fl_Pos .. Fl_Pos + Cert_Msg_L - 1),
         Expected_Host => Expected_Host,
         Sig_Alg       => Sig_Alg,
         CV_Msg        => CV_In,
         Sig_Bytes     => HS.Transcript (Sig_Off .. Sig_Off + Sig_Len - 1))
      then
         Status := Auth_Failed;
         return;
      end if;

      Fl_Pos := Fl_Pos + CCV_Cons;

      --  3. Decode Server Finished and verify verify_data
      Decode_Finished
        (Buf         => HS.Transcript,
         Offset      => Fl_Pos,
         Limit       => Flight_End,
         Verify_Data => Srv_Fin_VD,
         Consumed    => Fin_Cons,
         Status      => St);
      if St /= Ok
        or else Fin_Cons /= 36
        or else Fl_Pos > Flight_End - 35
      then
         Status := (if St /= Ok then St else Invalid_Header);
         return;
      end if;

      Exp_Srv_VD :=
        Compute_Finished_Verify_Data
          (Traffic_Secret  => Conn.HS_Server_Keys.Secret,
           Transcript_Hash => Hash (HS.Transcript (1 .. Fl_Pos - 1)));
      if not Digests_Equal_CT (Srv_Fin_VD, Exp_Srv_VD) then
         Status := Auth_Failed;
         return;
      end if;

      HS.Transcript_Len := Fl_Pos + 35;

      --  4. Derive 1-RTT Application keys
      Compute_Application_Keys
        (Handshake_Secret => Conn.Handshake_Secret,
         Server_HS_Hash   => Hash (HS.Transcript (1 .. HS.Transcript_Len)),
         Client_App_Keys  => Conn.App_Client_Keys,
         Server_App_Keys  => Conn.App_Server_Keys);
      Derive_Next_App_Keys (Conn.App_Client_Keys, Conn.App_Client_Next_Keys);
      Derive_Next_App_Keys (Conn.App_Server_Keys, Conn.App_Server_Next_Keys);

      --  5. Build Client [Empty Certificate if requested ||] Finished inside Client Handshake
      if CR_Total > 0 then
         declare
            Empty_Cert : constant Byte_Array (1 .. 8) :=
              [HS_Certificate, 0, 0, 4, 0, 0, 0, 0];
         begin
            Append_Transcript (HS, Empty_Cert, St);
            if St /= Ok then
               Status := St;
               return;
            end if;
            Fin_Buf (1 .. 8) := Empty_Cert;
            Cli_Fin_VD :=
              Compute_Finished_Verify_Data
                (Traffic_Secret  => Conn.HS_Client_Keys.Secret,
                 Transcript_Hash => Hash (HS.Transcript (1 .. HS.Transcript_Len)));
            Encode_Finished (Cli_Fin_VD, Fin_Buf, 9, Fin_Len, St);
            if St /= Ok then
               Status := St;
               return;
            end if;
            Total_Cli_Len := 8 + Fin_Len;
         end;
      else
         Cli_Fin_VD :=
           Compute_Finished_Verify_Data
             (Traffic_Secret  => Conn.HS_Client_Keys.Secret,
              Transcript_Hash => Hash (HS.Transcript (1 .. HS.Transcript_Len)));
         Encode_Finished (Cli_Fin_VD, Fin_Buf, 1, Fin_Len, St);
         if St /= Ok then
            Status := St;
            return;
         end if;
         Total_Cli_Len := Fin_Len;
      end if;

      Encode_Crypto (0, Fin_Buf (1 .. Total_Cli_Len), HS_Frames, 1, W1, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      Build_Protected_Handshake
        (DCID         => Conn.Remote_CID,
         SCID         => Conn.Local_CID,
         PN           => Conn.Next_HS_PN,
         PN_Len       => 2,
         Plain_Frames => HS_Frames (1 .. W1),
         Keys         => Conn.HS_Client_Keys,
         Out_Packet   => Out_Handshake,
         Status       => St);
      if St /= Ok then
         Out_Handshake := Empty_Datagram;
         Status := St;
         return;
      end if;

      if Conn.Next_HS_PN < Max_Packet_Number then
         Conn.Next_HS_PN := Conn.Next_HS_PN + 1;
      end if;
      Conn.State := QUIC_Established;
      Status := Ok;
   end Client_Process_Server_Handshake_Ex;

   procedure Client_Process_Server_Handshake
     (Conn          : in out QUIC_Connection;
      HS            : in out Handshake_Buffer;
      In_Handshake  : Datagram;
      Out_Handshake : out Datagram;
      Status        : out Status_Code)
   is
      Default_Pin  : constant Byte_Array := Server_Cert_DER;
      Default_Host : constant Byte_Array (1 .. 9) :=
        [Byte (Character'Pos ('l')), Byte (Character'Pos ('o')), Byte (Character'Pos ('c')),
         Byte (Character'Pos ('a')), Byte (Character'Pos ('l')), Byte (Character'Pos ('h')),
         Byte (Character'Pos ('o')), Byte (Character'Pos ('s')), Byte (Character'Pos ('t'))];
   begin
      Client_Process_Server_Handshake_Ex
        (Conn          => Conn,
         HS            => HS,
         In_Handshake  => In_Handshake,
         Trusted_CA    => Default_Pin,
         Expected_Host => Default_Host,
         Out_Handshake => Out_Handshake,
         Status        => Status);
   end Client_Process_Server_Handshake;

   procedure Server_Process_Client_Handshake
     (Conn         : in out QUIC_Connection;
      HS           : in out Handshake_Buffer;
      Peer         : Endpoint;
      In_Handshake : Datagram;
      Status       : out Status_Code)
   is
      Parsed     : Parsed_Handshake;
      F_Info     : Frame_Info;
      F_Consumed : Natural;
      Cli_Fin_VD : SHA256_Digest;
      Exp_Cli_VD : SHA256_Digest;
      Fin_Cons   : Natural;
      St         : Status_Code;
   begin
      Parse_Protected_Handshake
        (Wire        => In_Handshake,
         Keys        => Conn.HS_Client_Keys,
         Largest_PN  => 0,
         Has_Largest => False,
         Result      => Parsed,
         Status      => St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      Decode_Frame
        (Parsed.Payload.Data,
         1,
         Parsed.Payload.Length,
         F_Info,
         F_Consumed,
         St);
      if St /= Ok
        or else F_Consumed < 1
        or else F_Info.Kind /= Crypto_Frame
        or else F_Info.Data_Length < 36
      then
         Status := Invalid_Header;
         return;
      end if;

      Decode_Finished
        (Buf         => Parsed.Payload.Data,
         Offset      => F_Info.Data_Offset,
         Limit       => F_Info.Data_Offset + F_Info.Data_Length - 1,
         Verify_Data => Cli_Fin_VD,
         Consumed    => Fin_Cons,
         Status      => St);
      if St /= Ok or else Fin_Cons /= 36 then
         Status := St;
         return;
      end if;

      Exp_Cli_VD :=
        Compute_Finished_Verify_Data
          (Traffic_Secret  => Conn.HS_Client_Keys.Secret,
           Transcript_Hash => Hash (HS.Transcript (1 .. HS.Transcript_Len)));
      if not Digests_Equal_CT (Cli_Fin_VD, Exp_Cli_VD) then
         Status := Auth_Failed;
         return;
      end if;

      Append_Transcript
        (HS,
         Parsed.Payload.Data
           (F_Info.Data_Offset .. F_Info.Data_Offset + Fin_Cons - 1),
         St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      Conn.Full_HS_Hash := Hash (HS.Transcript (1 .. HS.Transcript_Len));
      Conn.Has_Full_HS_Hash := True;

      Conn.Peer_Data := From_Endpoint (Peer);
      Conn.State := QUIC_Established;
      Status := Ok;
   end Server_Process_Client_Handshake;

   procedure Send_App_Stream
     (Conn          : in out QUIC_Connection;
      Stream_ID     : VarInt_Value;
      Stream_Offset : VarInt_Value;
      Is_Fin        : Boolean;
      Data          : Byte_Array;
      Out_Packet    : out Datagram;
      Status        : out Status_Code)
   is
      Frame_Buf : Datagram_Buffer := [others => 0];
      Frame_Len : Natural;
      Send_Keys : constant QUIC_Keys :=
        (if Conn.Is_Server
         then Conn.App_Server_Keys
         else Conn.App_Client_Keys);
      St        : Status_Code;
   begin
      Out_Packet := Empty_Datagram;

      Encode_Stream
        (Stream_ID, Stream_Offset, Is_Fin, Data, Frame_Buf, 1, Frame_Len, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      Build_Protected_Short
        (DCID         => Conn.Remote_CID,
         Spin_Bit     => False,
         Key_Phase    => False,
         PN           => Conn.Next_App_PN,
         PN_Len       => 2,
         Plain_Frames => Frame_Buf (1 .. Frame_Len),
         Keys         => Send_Keys,
         Out_Packet   => Out_Packet,
         Status       => St);
      if St /= Ok then
         Out_Packet := Empty_Datagram;
         Status := St;
         return;
      end if;

      if Conn.Next_App_PN > Conn.Rec.Last_Sent_PN then
         Conn.Rec.Last_Sent_PN := Conn.Next_App_PN;
      end if;
      if Conn.Next_App_PN < Max_Packet_Number then
         Conn.Next_App_PN := Conn.Next_App_PN + 1;
      end if;
      Status := Ok;
   end Send_App_Stream;

   procedure Receive_App_Stream
     (Conn          : in out QUIC_Connection;
      From_Peer     : Endpoint;
      In_Packet     : Datagram;
      Stream_ID     : out VarInt_Value;
      Stream_Offset : out VarInt_Value;
      Is_Fin        : out Boolean;
      Out_Data      : out Datagram;
      Status        : out Status_Code)
   is
      Recv_Keys : constant QUIC_Keys :=
        (if Conn.Is_Server
         then Conn.App_Client_Keys
         else Conn.App_Server_Keys);
      Eff_Pkt   : Datagram := In_Packet;
      Skip_B    : Natural;
      Parsed    : Parsed_Short;
      F_Info    : Frame_Info;
      F_Cons    : Natural;
      Pos       : Positive := 1;
      Got_Strm  : Boolean := False;
      St        : Status_Code;
   begin
      Stream_ID := 0;
      Stream_Offset := 0;
      Is_Fin := False;
      Out_Data := Empty_Datagram;

      --  Skip any leading coalesced Long Header packet (e.g. Handshake ACK) before Short Header 1-RTT
      for Step in 1 .. 4 loop
         pragma Loop_Invariant (Eff_Pkt.Length <= Max_Datagram_Size);
         exit when Eff_Pkt.Length = 0 or else (Eff_Pkt.Data (1) and 16#80#) = 0;
         Skip_Long_Packet (Eff_Pkt.Data, 1, Eff_Pkt.Length, Skip_B, St);
         exit when St /= Ok or else Skip_B >= Eff_Pkt.Length;
         declare
            Rem_Len : constant Positive := Eff_Pkt.Length - Skip_B;
            Tmp_P   : Datagram := Empty_Datagram;
         begin
            Tmp_P.Length := Rem_Len;
            for K in 1 .. Rem_Len loop
               pragma Loop_Invariant (Skip_B + Rem_Len <= Eff_Pkt.Length);
               Tmp_P.Data (K) := Eff_Pkt.Data (Skip_B + K);
            end loop;
            Eff_Pkt := Tmp_P;
         end;
      end loop;

      Parse_Protected_Short
        (Wire              => Eff_Pkt,
         Expected_DCID_Len => Conn.Local_CID.Length,
         Keys              => Recv_Keys,
         Largest_PN        => Conn.Largest_App_PN,
         Has_Largest       => Conn.Has_Recv_App_PN,
         Result            => Parsed,
         Status            => St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      if not CIDs_Equal (Parsed.Header.DCID, Conn.Local_CID) then
         Status := Peer_Not_Found;
         return;
      end if;

      if not Conn.Has_Recv_App_PN or else Parsed.Packet_Number > Conn.Largest_App_PN then
         Conn.Largest_App_PN  := Parsed.Packet_Number;
         Conn.Has_Recv_App_PN := True;
      end if;

      while Pos <= Parsed.Payload.Length loop
         pragma Loop_Invariant
           (Pos >= 1
            and then Pos <= Parsed.Payload.Length
            and then Out_Data.Length <= Max_Datagram_Size);
         pragma Loop_Variant (Increases => Pos);

         Decode_Frame
           (Parsed.Payload.Data, Pos, Parsed.Payload.Length, F_Info, F_Cons, St);
         exit when St /= Ok or else F_Cons < 1;

         if F_Info.Kind = Ack_Frame then
            if Conn.Next_App_PN = 0
              or else F_Info.Largest_Ack >= Conn.Next_App_PN
            then
               Out_Data := Empty_Datagram;
               Status   := Invalid_Header;
               return;
            end if;
         elsif F_Info.Kind = Stream_Frame then
            if not Got_Strm then
               Stream_ID     := F_Info.Stream_ID;
               Stream_Offset := F_Info.Stream_Offset;
               Got_Strm      := True;
            end if;
            if F_Info.Stream_ID = Stream_ID
              and then F_Info.Data_Length <= Max_Datagram_Size - Out_Data.Length
            then
               for I in 1 .. F_Info.Data_Length loop
                  pragma Loop_Invariant
                    (Out_Data.Length + F_Info.Data_Length <= Max_Datagram_Size
                     and then F_Info.Data_Offset + F_Info.Data_Length - 1 <= Parsed.Payload.Length);
                  Out_Data.Data (Out_Data.Length + I) :=
                    Parsed.Payload.Data (F_Info.Data_Offset + I - 1);
               end loop;
               Out_Data.Length := Out_Data.Length + F_Info.Data_Length;
               if F_Info.Is_Fin then
                  Is_Fin := True;
               end if;
            end if;
         end if;

         exit when F_Cons > Parsed.Payload.Length - Pos;
         Pos := Pos + F_Cons;
      end loop;

      if not Got_Strm then
         Out_Data := Empty_Datagram;
         Status   := Invalid_Header;
         return;
      end if;

      Conn.Peer_Data := From_Endpoint (From_Peer); --  RFC 9000 connection migration
      Status := Ok;
   end Receive_App_Stream;

   --  Record an Initial CRYPTO fragment [Off .. Off + Data'Length) into HS.Transcript
   --  in arbitrary arrival order (supports out-of-order multi-packet ClientHello reassembly).
   procedure Record_Init_Fragment
     (HS     : in out Handshake_Buffer;
      Offset : VarInt_Value;
      Data   : Byte_Array;
      Status : out Status_Code)
   with Pre => Data'Length <= Max_Datagram_Size
   is
      Off_Nat : Natural;
      End_Nat : Natural;
   begin
      if Data'Length = 0 then
         Status := Ok;
         return;
      end if;
      if Offset > U64 (Max_Transcript_Size) then
         Status := Buffer_Too_Small;
         return;
      end if;
      Off_Nat := Natural (Offset);
      if Data'Length > Max_Transcript_Size - Off_Nat then
         Status := Buffer_Too_Small;
         return;
      end if;
      End_Nat := Off_Nat + Data'Length;

      for I in 0 .. Data'Length - 1 loop
         pragma Loop_Invariant (End_Nat <= Max_Transcript_Size);
         HS.Transcript (Off_Nat + 1 + I) := Data (Data'First + I);
      end loop;

      --  Coalesce [Off_Nat, End_Nat) into an overlapping/adjacent interval if possible,
      --  otherwise record in an unused slot (handles ngtcp2/curl shuffled CRYPTO chunks).
      declare
         Placed : Boolean := False;
      begin
         for K in HS.Init_Ranges'Range loop
            pragma Loop_Invariant (True);
            if HS.Init_Ranges (K).Active
              and then HS.Init_Ranges (K).Lo <= End_Nat
              and then Off_Nat <= HS.Init_Ranges (K).Hi
            then
               if Off_Nat < HS.Init_Ranges (K).Lo then
                  HS.Init_Ranges (K).Lo := Off_Nat;
               end if;
               if End_Nat > HS.Init_Ranges (K).Hi then
                  HS.Init_Ranges (K).Hi := End_Nat;
               end if;
               Placed := True;
               exit;
            end if;
         end loop;

         if not Placed then
            for K in HS.Init_Ranges'Range loop
               pragma Loop_Invariant (True);
               if not HS.Init_Ranges (K).Active then
                  HS.Init_Ranges (K) :=
                    (Active => True, Lo => Off_Nat, Hi => End_Nat);
                  exit;
               end if;
            end loop;
         end if;
      end;

      Status := Ok;
   end Record_Init_Fragment;

   --  Compute longest contiguous byte prefix starting at offset 0 across Init_Ranges.
   function Contiguous_From_Zero
     (R : Init_Range_Array) return Transcript_Length
   is
      Reach : Transcript_Length := 0;
      Prev  : Transcript_Length;
   begin
      for Pass in R'Range loop
         pragma Loop_Invariant (True);
         Prev := Reach;
         for K in R'Range loop
            pragma Loop_Invariant (True);
            if R (K).Active
              and then R (K).Lo <= Reach
              and then R (K).Hi > Reach
            then
               Reach := R (K).Hi;
            end if;
         end loop;
         exit when Reach = Prev;
      end loop;
      return Reach;
   end Contiguous_From_Zero;

   --  Shared helper: finish ServerHello + EncryptedExtensions + Certificate + CertVerify + Finished
   --  once Conn.Transcript (1 .. Conn.Transcript_Len) contains a complete ClientHello.
   procedure Append_Transcript_Slice
     (Transcript     : in out Transcript_Buffer;
      Transcript_Len : in out Transcript_Length;
      Data           : Byte_Array;
      Status         : out Status_Code)
   with
     Pre  => Data'Length <= 4600,
     Post =>
       (if Status = Ok then Transcript_Len = Transcript_Len'Old + Data'Length)
   is
   begin
      if Data'Length > Max_Transcript_Size - Transcript_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      for I in 0 .. Data'Length - 1 loop
         pragma
           Loop_Invariant
             (Transcript_Len + Data'Length <= Max_Transcript_Size);
         Transcript (Transcript_Len + 1 + I) := Data (Data'First + I);
      end loop;
      Transcript_Len := Transcript_Len + Data'Length;
      Status := Ok;
   end Append_Transcript_Slice;

   subtype Handshake_Flight_Buf is Byte_Array (1 .. 4600);
   subtype Handshake_Flight_Len is Natural range 0 .. 4600;

   function Match_SNI_Slot
     (SNI_Certs : SNI_Cert_Array;
      SNI_Host  : SNI_Host_Bytes;
      SNI_Len   : SNI_Host_Length) return SNI_Cert_Slot
   with
     Post =>
       (if Match_SNI_Slot'Result > 0 then
          SNI_Certs (Match_SNI_Slot'Result).Active
          and then SNI_Certs (Match_SNI_Slot'Result).Cert_Len in 1 .. App_Max_Cert_Size)
   is
   begin
      if SNI_Len = 0 then
         return 0;
      end if;
      --  Pass 1: Exact lowercase hostname match
      for K in SNI_Cert_Index loop
         pragma Loop_Invariant (True);
         if SNI_Certs (K).Active
           and then SNI_Certs (K).Cert_Len in 1 .. App_Max_Cert_Size
           and then SNI_Certs (K).Host_Len = SNI_Len
           and then
             (for all I in 1 .. SNI_Len =>
                SNI_Certs (K).Host (I) = SNI_Host (I))
         then
            return K;
         end if;
      end loop;
      --  Pass 2: RFC 6125 single-label wildcard match ("*.example.com")
      for K in SNI_Cert_Index loop
         pragma Loop_Invariant (True);
         if SNI_Certs (K).Active
           and then SNI_Certs (K).Cert_Len in 1 .. App_Max_Cert_Size
           and then SNI_Certs (K).Host_Len >= 3
           and then SNI_Certs (K).Host (1) = Character'Pos ('*')
           and then SNI_Certs (K).Host (2) = Character'Pos ('.')
         then
            declare
               Suf_Len : constant Positive := SNI_Certs (K).Host_Len - 1;
               Lbl_Len : Natural;
            begin
               if SNI_Len > Suf_Len then
                  Lbl_Len := SNI_Len - Suf_Len;
                  if (for all I in 1 .. Lbl_Len =>
                        SNI_Host (I) /= Character'Pos ('.'))
                    and then
                      (for all I in 1 .. Suf_Len =>
                         SNI_Host (Lbl_Len + I) = SNI_Certs (K).Host (1 + I))
                  then
                     return K;
                  end if;
               end if;
            end;
         end if;
      end loop;
      return 0;
   end Match_SNI_Slot;

   procedure Sign_Cert_Verify_Message
     (CV_Bytes   : Byte_Array;
      TLS_Cfg    : Server_TLS_Config;
      SNI_Slot   : SNI_Cert_Slot;
      Sel_Scheme : Signature_Scheme;
      Use_SHA384 : Boolean;
      Cfg_P256   : Boolean;
      Buf        : in out Byte_Array;
      Offset     : Positive;
      Written    : out Natural;
      Status     : out Status_Code)
   with
     Pre  =>
       CV_Bytes'Length <= 256
       and then Buf'First = 1
       and then Buf'Length <= Max_Handshake_Buf,
     Post =>
       (if Status = Ok
        then
          Offset <= Buf'Last
          and then Written >= 8
          and then Written <= Buf'Last - Offset + 1
        else Written = 0)
   is
      CV_Sig       : Ed25519_Signature;
      P256_Sig     : P256_DER_Sig;
      P256_Sig_Len : Natural;
      RSA_Sig      : Byte_Array (1 .. 512);
      RSA_Sig_Len  : Natural;
      RSA_Alg_ID   : constant U16 :=
        (if Use_SHA384 then Sig_RSA_PSS_RSAE_SHA384 else Sig_RSA_PSS_RSAE_SHA256);
   begin
      Written := 0;
      Status  := Auth_Failed;

      if Sel_Scheme = Scheme_RSA_PSS then
         if SNI_Slot > 0 then
            if TLS_Cfg.SNI_Certs (SNI_Slot).RSA_Key_Len in 1 .. 2600 then
               RSA_PSS_Sign_Bytes
                 (TLS_Cfg.SNI_Certs (SNI_Slot).RSA_Key_DER
                    (1 .. TLS_Cfg.SNI_Certs (SNI_Slot).RSA_Key_Len),
                  CV_Bytes,
                  Use_SHA384,
                  RSA_Sig,
                  RSA_Sig_Len);
               if RSA_Sig_Len in 64 .. 512 then
                  Encode_Certificate_Verify_Scheme
                    (RSA_Alg_ID, RSA_Sig (1 .. RSA_Sig_Len), Buf, Offset, Written, Status);
               end if;
            end if;
         elsif TLS_Cfg.RSA_Key_Len in 1 .. 2600 then
            RSA_PSS_Sign_Bytes
              (TLS_Cfg.RSA_Key_DER (1 .. TLS_Cfg.RSA_Key_Len),
               CV_Bytes,
               Use_SHA384,
               RSA_Sig,
               RSA_Sig_Len);
            if RSA_Sig_Len in 64 .. 512 then
               Encode_Certificate_Verify_Scheme
                 (RSA_Alg_ID, RSA_Sig (1 .. RSA_Sig_Len), Buf, Offset, Written, Status);
            end if;
         end if;
      elsif Sel_Scheme = Scheme_ECDSA_P256 then
         declare
            P256_Key : constant P256_Scalar :=
              (if SNI_Slot > 0 then TLS_Cfg.SNI_Certs (SNI_Slot).Sign_Seed
               elsif Cfg_P256 then TLS_Cfg.Sign_Seed
               else TLS_Cfg.P256_PrivKey);
         begin
            Sign_DER (P256_Key, CV_Bytes, P256_Sig, P256_Sig_Len);
            Encode_Certificate_Verify_Scheme
              (Sig_ECDSA_P256_SHA256,
               P256_Sig (1 .. P256_Sig_Len),
               Buf,
               Offset,
               Written,
               Status);
         end;
      else
         declare
            Ed_Key : constant Ed25519_Seed :=
              (if SNI_Slot > 0 then TLS_Cfg.SNI_Certs (SNI_Slot).Sign_Seed
               else TLS_Cfg.Sign_Seed);
         begin
            CV_Sig := Sign (Ed_Key, CV_Bytes);
            Encode_Certificate_Verify (CV_Sig, Buf, Offset, Written, Status);
         end;
      end if;
   end Sign_Cert_Verify_Message;

   procedure Build_Server_HS_Flight_Records
     (Local_Params       : Transport_Params;
      Proto              : Negotiated_ALPN;
      TLS_Cfg            : Server_TLS_Config;
      SNI_Slot           : SNI_Cert_Slot;
      Wants_OCSP         : Boolean;
      Alg                : AEAD_Algorithm;
      Sup_Ed             : Boolean;
      Sup_P256           : Boolean;
      Sup_RSA_PSS        : Boolean;
      HS_Server_Secret   : SHA256_Digest;
      HS_Secret_384      : SHA512.SHA384_Digest;
      Transcript         : in out Transcript_Buffer;
      Transcript_Len     : in out Transcript_Length;
      Neg_Sig            : out Signature_Scheme;
      Asked_Client_Cert  : out Boolean;
      HS_Stream          : out Handshake_Flight_Buf;
      HS_Total           : out Handshake_Flight_Len;
      Status             : out Status_Code;
      Include_Early_Data : Boolean := False;
      Omit_Certificate   : Boolean := False)
   with
     Pre  =>
       TLS_Cfg.Cert_Len > 0
       and then TLS_Cfg.Cert_Len <= App_Max_Cert_Size
       and then (if SNI_Slot > 0 then
                   TLS_Cfg.SNI_Certs (SNI_Slot).Cert_Len in 1 .. App_Max_Cert_Size),
     Post => (if Status = Ok then HS_Total <= 4600)
   is
      HS_Pos         : Positive := 1;
      EE_Len         : Natural;
      CR_Len         : Natural;
      Cert_Len       : Natural;
      CV_Input       : Cert_Verify_Input;
      CV_Input_384   : Cert_Verify_Input_384;
      CV_Len         : Natural;
      Fin_Len        : Natural;
      Srv_Fin_VD     : SHA256_Digest;
      Srv_Fin_VD_384 : SHA512.SHA384_Digest;
      St             : Status_Code;
   begin
      Neg_Sig           := Scheme_Ed25519;
      Asked_Client_Cert := False;
      HS_Stream         := [others => 0];
      HS_Total          := 0;

      Encode_Encrypted_Extensions_ALPN
        (Params             => Local_Params,
         ALPN               => Proto,
         Buf                => HS_Stream,
         Offset             => HS_Pos,
         Written            => EE_Len,
         Status             => St,
         Include_Early_Data => Include_Early_Data);
      if St /= Ok then
         Status := St;
         return;
      end if;
      Append_Transcript_Slice
        (Transcript,
         Transcript_Len,
         HS_Stream (HS_Pos .. HS_Pos + EE_Len - 1),
         St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      HS_Pos := HS_Pos + EE_Len;

      if not Omit_Certificate then
         --  Optional mTLS CertificateRequest (0x0D) immediately after EncryptedExtensions
         if TLS_Cfg.Require_Client_Auth
           and then TLS_Cfg.Client_CA_Len in 1 .. App_Max_Cert_Size
         then
            Encode_Certificate_Request (HS_Stream, HS_Pos, CR_Len, St);
            if St /= Ok then
               Status := St;
               return;
            end if;
            Append_Transcript_Slice
              (Transcript,
               Transcript_Len,
               HS_Stream (HS_Pos .. HS_Pos + CR_Len - 1),
               St);
            if St /= Ok then
               Status := St;
               return;
            end if;
            HS_Pos            := HS_Pos + CR_Len;
            Asked_Client_Cert := True;
         end if;

         declare
            Staple_Now : constant Boolean :=
              (SNI_Slot = 0
               and then Wants_OCSP
               and then TLS_Cfg.Has_OCSP
               and then TLS_Cfg.OCSP_Len in 1 .. 1600);
            OCSP_Lim   : constant Natural :=
              (if Staple_Now then TLS_Cfg.OCSP_Len else 0);
            Cfg_RSA    : constant Boolean :=
              (if SNI_Slot > 0 then TLS_Cfg.SNI_Certs (SNI_Slot).Scheme = Scheme_RSA_PSS
               else TLS_Cfg.Scheme = Scheme_RSA_PSS
                    or else Cert_Is_RSA (TLS_Cfg.Cert_DER (1 .. TLS_Cfg.Cert_Len)));
            Cfg_P256   : constant Boolean :=
              (if SNI_Slot > 0 then TLS_Cfg.SNI_Certs (SNI_Slot).Scheme = Scheme_ECDSA_P256
               else TLS_Cfg.Scheme = Scheme_ECDSA_P256
                    or else Cert_Is_ECDSA_P256 (TLS_Cfg.Cert_DER (1 .. TLS_Cfg.Cert_Len)));
            Use_Fallback_P256 : constant Boolean :=
              (SNI_Slot = 0
               and then not Cfg_RSA
               and then not Cfg_P256
               and then not Sup_Ed
               and then Sup_P256
               and then TLS_Cfg.P256_Cert_Len in 1 .. App_Max_Cert_Size);
         begin
            if Cfg_RSA and then not Sup_RSA_PSS then
               Status := Invalid_Header;
               return;
            end if;
            if SNI_Slot > 0 then
               Neg_Sig := TLS_Cfg.SNI_Certs (SNI_Slot).Scheme;
               Encode_Certificate
                 (TLS_Cfg.SNI_Certs (SNI_Slot).Cert_DER
                    (1 .. TLS_Cfg.SNI_Certs (SNI_Slot).Cert_Len),
                  HS_Stream,
                  HS_Pos,
                  Cert_Len,
                  St);
            elsif Use_Fallback_P256 then
               Neg_Sig := Scheme_ECDSA_P256;
               Encode_Certificate
                 (TLS_Cfg.P256_Cert_DER (1 .. TLS_Cfg.P256_Cert_Len),
                  HS_Stream,
                  HS_Pos,
                  Cert_Len,
                  St);
            else
               Neg_Sig :=
                 (if Cfg_RSA then Scheme_RSA_PSS
                  elsif Cfg_P256 then Scheme_ECDSA_P256
                  else Scheme_Ed25519);
               Encode_Certificate_With_OCSP
                 (TLS_Cfg.Cert_DER (1 .. TLS_Cfg.Cert_Len),
                  Staple_Now,
                  TLS_Cfg.OCSP_DER (1 .. OCSP_Lim),
                  HS_Stream,
                  HS_Pos,
                  Cert_Len,
                  St);
            end if;
            if St /= Ok then
               Status := St;
               return;
            end if;
            Append_Transcript_Slice
              (Transcript,
               Transcript_Len,
               HS_Stream (HS_Pos .. HS_Pos + Cert_Len - 1),
               St);
            if St /= Ok then
               Status := St;
               return;
            end if;
            HS_Pos := HS_Pos + Cert_Len;

            if Alg = AEAD_AES_256_GCM then
               CV_Input_384 :=
                 Build_Cert_Verify_Input_384
                   (SHA512.Hash_384 (Transcript (1 .. Transcript_Len)));
               Sign_Cert_Verify_Message
                 (CV_Input_384,
                  TLS_Cfg,
                  SNI_Slot,
                  Neg_Sig,
                  True,
                  Cfg_P256,
                  HS_Stream,
                  HS_Pos,
                  CV_Len,
                  St);
            else
               CV_Input :=
                 Build_Cert_Verify_Input
                   (Hash (Transcript (1 .. Transcript_Len)));
               Sign_Cert_Verify_Message
                 (CV_Input,
                  TLS_Cfg,
                  SNI_Slot,
                  Neg_Sig,
                  False,
                  Cfg_P256,
                  HS_Stream,
                  HS_Pos,
                  CV_Len,
                  St);
            end if;
         end;

         if St /= Ok then
            Status := St;
            return;
         end if;
         Append_Transcript_Slice
           (Transcript,
            Transcript_Len,
            HS_Stream (HS_Pos .. HS_Pos + CV_Len - 1),
            St);
         if St /= Ok then
            Status := St;
            return;
         end if;
         HS_Pos := HS_Pos + CV_Len;
      end if;

      if Alg = AEAD_AES_256_GCM then
         Srv_Fin_VD_384 :=
           Compute_Finished_Verify_Data_384
             (Traffic_Secret  => HS_Secret_384,
              Transcript_Hash =>
                SHA512.Hash_384 (Transcript (1 .. Transcript_Len)));
         Encode_Finished_384 (Srv_Fin_VD_384, HS_Stream, HS_Pos, Fin_Len, St);
      else
         Srv_Fin_VD :=
           Compute_Finished_Verify_Data
             (Traffic_Secret  => HS_Server_Secret,
              Transcript_Hash => Hash (Transcript (1 .. Transcript_Len)));
         Encode_Finished (Srv_Fin_VD, HS_Stream, HS_Pos, Fin_Len, St);
      end if;
      if St /= Ok then
         Status := St;
         return;
      end if;
      Append_Transcript_Slice
        (Transcript,
         Transcript_Len,
         HS_Stream (HS_Pos .. HS_Pos + Fin_Len - 1),
         St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      HS_Total := HS_Pos + Fin_Len - 1;
      Status := Ok;
   end Build_Server_HS_Flight_Records;

   procedure Record_Initial_PN
     (HS : in out Handshake_Buffer;
      PN : Packet_Number_Value)
   is
   begin
      if HS.Init_PN_Window = 0 then
         HS.Max_Client_Init_PN := PN;
         HS.Init_PN_Window     := 1;
      elsif PN <= HS.Max_Client_Init_PN then
         declare
            Delta_PN : constant U64 := HS.Max_Client_Init_PN - PN;
         begin
            if Delta_PN < 64 then
               HS.Init_PN_Window :=
                 HS.Init_PN_Window
                   or U64
                        (Interfaces.Shift_Left
                           (Interfaces.Unsigned_64 (1), Natural (Delta_PN)));
            end if;
         end;
      else
         declare
            Shift : constant U64 := PN - HS.Max_Client_Init_PN;
         begin
            if Shift >= 64 then
               HS.Init_PN_Window := 1;
            else
               HS.Init_PN_Window :=
                 U64
                   (Interfaces.Shift_Left
                      (Interfaces.Unsigned_64 (HS.Init_PN_Window),
                       Natural (Shift)))
                 or 1;
            end if;
            HS.Max_Client_Init_PN := PN;
         end;
      end if;
   end Record_Initial_PN;

   procedure Protect_Server_Initial_HS_Flight
     (Remote_CID      : Connection_ID;
      Local_CID       : Connection_ID;
      Largest_PN      : Packet_Number_Value;
      Init_Keys       : QUIC_Keys;
      HS_Keys         : QUIC_Keys;
      SH_Data         : Byte_Array;
      HS_Data         : Byte_Array;
      Out_Initial     : out Datagram;
      Out_Initial_2   : out Datagram;
      Out_Handshake   : out Datagram;
      Out_Handshake_2 : out Datagram;
      Out_Handshake_3 : out Datagram;
      Out_Handshake_4 : out Datagram;
      Next_HS_PN      : out Packet_Number_Value;
      Status          : out Status_Code;
      Version         : U32                 := QUIC_Version_1;
      Init_Crypto_Off : VarInt_Value        := 0;
      Init_PN         : Packet_Number_Value := 0;
      Init_PN_Window  : U64                 := 1;
      Split_Initial   : Boolean             := False)
   with
     Pre  =>
       SH_Data'Length <= Max_Datagram_Size
       and then SH_Data'First <= Positive'Last - Max_Datagram_Size
       and then (if Split_Initial then SH_Data'Length > 1100)
       and then HS_Data'Length >= 1
       and then HS_Data'Length <= 4600
       and then HS_Data'First <= Positive'Last - 4600
       and then Init_Crypto_Off <= 1024
       and then Init_PN <= Max_Packet_Number - 1,
     Post =>
       (if Status = Ok
        then Out_Initial.Length >= 27 and then Out_Handshake.Length >= 27)
   is
      type HS_Out_Array is array (1 .. 4) of Datagram;
      Chunk_Size  : constant Positive := 1150;
      Init_Frames : Datagram_Buffer := [others => 0];
      HS_Out      : HS_Out_Array := [others => Empty_Datagram];
      Num_Chunks  : constant Positive :=
        (HS_Data'Length + Chunk_Size - 1) / Chunk_Size;
      First_Chunk : constant Natural := (if Split_Initial then 1100 else SH_Data'Length);
      W1, W2      : Natural;
      St          : Status_Code;
   begin
      Out_Initial := Empty_Datagram;
      Out_Initial_2 := Empty_Datagram;
      Out_Handshake := Empty_Datagram;
      Out_Handshake_2 := Empty_Datagram;
      Out_Handshake_3 := Empty_Datagram;
      Out_Handshake_4 := Empty_Datagram;
      Next_HS_PN := 0;

      Encode_Crypto
        (Init_Crypto_Off, SH_Data (SH_Data'First .. SH_Data'First + First_Chunk - 1),
         Init_Frames, 1, W1, St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      Encode_Ack_From_Window
        (Largest_PN, 0, Init_PN_Window, Init_Frames, 1 + W1, W2, St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      Build_Protected_Initial
        (DCID         => Remote_CID,
         SCID         => Local_CID,
         Token        => Empty_Token,
         PN           => Init_PN,
         PN_Len       => 2,
         Plain_Frames => Init_Frames (1 .. W1 + W2),
         Keys         => Init_Keys,
         Pad_To_1200  => Split_Initial,
         Out_Packet   => Out_Initial,
         Status       => St,
         Version      => Version);
      if St /= Ok then
         Out_Initial := Empty_Datagram;
         Status := St;
         return;
      end if;

      if Split_Initial then
         Encode_Crypto
           (Init_Crypto_Off + VarInt_Value (First_Chunk),
            SH_Data (SH_Data'First + First_Chunk .. SH_Data'Last),
            Init_Frames, 1, W1, St);
         if St = Ok then
            Build_Protected_Initial
              (DCID         => Remote_CID,
               SCID         => Local_CID,
               Token        => Empty_Token,
               PN           => Init_PN + 1,
               PN_Len       => 2,
               Plain_Frames => Init_Frames (1 .. W1),
               Keys         => Init_Keys,
               Pad_To_1200  => True,
               Out_Packet   => Out_Initial_2,
               Status       => St,
               Version      => Version);
         end if;
         if St /= Ok then
            Out_Initial := Empty_Datagram;
            Status := St;
            return;
         end if;
      end if;

      for K in 1 .. Num_Chunks loop
         pragma
           Loop_Invariant (for all J in 1 .. K - 1 => HS_Out (J).Length >= 27);
         declare
            Off_0       : constant Natural := (K - 1) * Chunk_Size;
            Rem_Len     : constant Positive := HS_Data'Length - Off_0;
            Take        : constant Positive :=
              Positive'Min (Chunk_Size, Rem_Len);
            Slice_Start : constant Positive := HS_Data'First + Off_0;
            Slice_End   : constant Positive := Slice_Start + (Take - 1);
            HS_Frames   : Datagram_Buffer := [others => 0];
            FLen        : Natural;
         begin
            Encode_Crypto
              (VarInt_Value (Off_0),
               HS_Data (Slice_Start .. Slice_End),
               HS_Frames,
               1,
               FLen,
               St);
            if St /= Ok then
               Out_Initial := Empty_Datagram;
               Status := St;
               return;
            end if;
            Build_Protected_Handshake
              (DCID         => Remote_CID,
               SCID         => Local_CID,
               PN           => Packet_Number_Value (K - 1),
               PN_Len       => 2,
               Plain_Frames => HS_Frames (1 .. FLen),
               Keys         => HS_Keys,
               Out_Packet   => HS_Out (K),
               Status       => St,
               Version      => Version);
            if St /= Ok then
               Out_Initial := Empty_Datagram;
               Status := St;
               return;
            end if;
         end;
      end loop;

      Out_Handshake := HS_Out (1);
      Out_Handshake_2 := HS_Out (2);
      Out_Handshake_3 := HS_Out (3);
      Out_Handshake_4 := HS_Out (4);
      Next_HS_PN := Packet_Number_Value (Num_Chunks);
      Status := Ok;
   end Protect_Server_Initial_HS_Flight;

   procedure Build_Initial_Close_Packet
     (Remote_CID  : Connection_ID;
      Local_CID   : Connection_ID;
      Init_Keys   : QUIC_Keys;
      Error_Code  : U64;
      Out_Initial : out Datagram;
      Version     : U32 := QUIC_Version_1)
   is
      Frames   : Datagram_Buffer := [others => 0];
      Safe_Err : constant VarInt_Value :=
        (if Error_Code <= Max_VarInt
         then Error_Code
         else Err_Protocol_Violation);
      W        : Natural;
      St       : Status_Code;
   begin
      Out_Initial := Empty_Datagram;
      Encode_Connection_Close (Safe_Err, Frames, 1, W, St);
      if St = Ok then
         Build_Protected_Initial
           (DCID         => Remote_CID,
            SCID         => Local_CID,
            Token        => Empty_Token,
            PN           => 0,
            PN_Len       => 2,
            Plain_Frames => Frames (1 .. W),
            Keys         => Init_Keys,
            Pad_To_1200  => False,
            Out_Packet   => Out_Initial,
            Status       => St,
            Version      => Version);
         if St /= Ok then
            Out_Initial := Empty_Datagram;
         end if;
      end if;
   end Build_Initial_Close_Packet;

   procedure Init_Server_Transport_Params
     (Local_Params   : out Transport_Params;
      Original_DCID  : Connection_ID;
      Local_CID      : Connection_ID;
      Has_Retry_SCID : Boolean;
      Retry_SCID     : Connection_ID;
      App_Cfg        : Server_App_Config := Default_Server_App_Config)
   is
   begin
      Local_Params := Default_Transport_Params;
      Local_Params.Max_Idle_Timeout := App_Cfg.Idle_Timeout_Ms;
      Local_Params.Max_UDP_Payload_Size := App_Cfg.Max_UDP_Payload_Size;
      Local_Params.Initial_Max_Data := App_Cfg.Initial_Max_Data;
      Local_Params.Initial_Max_Stream_Data := App_Cfg.Initial_Max_Stream_Data;
      Local_Params.Initial_Max_Stream_Data_Bidi_Rem := App_Cfg.Initial_Max_Stream_Data;
      Local_Params.Initial_Max_Stream_Data_Uni := App_Cfg.Initial_Max_Stream_Data;
      Local_Params.Initial_Max_Streams_Bidi := App_Cfg.Initial_Max_Streams_Bidi;
      Local_Params.Initial_Max_Streams_Uni := App_Cfg.Initial_Max_Streams_Uni;
      Local_Params.Ack_Delay_Exponent := App_Cfg.Ack_Delay_Exponent;
      Local_Params.Max_Ack_Delay_Ms := App_Cfg.Max_Ack_Delay_Ms;
      Local_Params.Active_CID_Limit := App_Cfg.Active_CID_Limit;
      Local_Params.Max_Datagram_Frame_Size := 1200;
      Local_Params.Grease_QUIC_Bit := True;
      Local_Params.Has_Original_DCID := True;
      Local_Params.Original_DCID := Original_DCID;
      Local_Params.Initial_SCID := Local_CID;
      Local_Params.Has_Retry_SCID := Has_Retry_SCID;
      Local_Params.Retry_SCID := Retry_SCID;
   end Init_Server_Transport_Params;

   procedure Init_Conn_Streams_From_Peer
     (Streams     : out Stream_Manager;
      Peer_Params : Transport_Params;
      App_Cfg     : Server_App_Config := Default_Server_App_Config)
   with
     Pre  => Is_Valid_Server_Config (App_Cfg),
     Post => Is_Valid_Manager (Streams)
   is
   begin
      Init
        (Streams,
         Conn_Limit   => Peer_Params.Initial_Max_Data,
         Stream_Limit => Peer_Params.Initial_Max_Stream_Data_Bidi_Rem);
      Configure_Limits
        (M                 => Streams,
         Conn_Send_Limit   => Peer_Params.Initial_Max_Data,
         Conn_Recv_Limit   => App_Cfg.Initial_Max_Data,
         Recv_Stream_Limit => App_Cfg.Initial_Max_Stream_Data,
         Send_Bidi_Limit   => Peer_Params.Initial_Max_Stream_Data_Bidi_Rem,
         Send_Uni_Limit    => Peer_Params.Initial_Max_Stream_Data_Uni,
         Recv_Max_Bidi     => App_Cfg.Initial_Max_Streams_Bidi,
         Recv_Max_Uni      => App_Cfg.Initial_Max_Streams_Uni,
         Send_Max_Bidi     =>
           U64'Min
             (Protocol_Max_Streams, Peer_Params.Initial_Max_Streams_Bidi),
         Send_Max_Uni      =>
           U64'Min
             (Protocol_Max_Streams, Peer_Params.Initial_Max_Streams_Uni));
   end Init_Conn_Streams_From_Peer;

   procedure Try_Accept_Client_0RTT
     (Conn       : in out QUIC_Connection;
      HS         : Handshake_Buffer;
      Ticket_Key : Sparquic.AES_GCM.AES128_Key;
      Replay     : in out Early_Data_Replay_Filter;
      CH_Len     : Natural;
      Neg_AEAD   : AEAD_Algorithm;
      Is_V2      : Boolean;
      Cur_Ms     : U64 := 0)
   with
     Pre  => CH_Len >= 47 and then CH_Len <= Max_Transcript_Size,
     Post =>
       Conn.Local_Secret = Conn'Old.Local_Secret
       and then Conn.Server_Random = Conn'Old.Server_Random
       and then Conn.Local_CID = Conn'Old.Local_CID
       and then Conn.Remote_CID = Conn'Old.Remote_CID
       and then Conn.Original_DCID = Conn'Old.Original_DCID
       and then Conn.Has_Retry_SCID = Conn'Old.Has_Retry_SCID
       and then Conn.Retry_SCID = Conn'Old.Retry_SCID
       and then Conn.Init_Client_Keys = Conn'Old.Init_Client_Keys
       and then Conn.Init_Server_Keys = Conn'Old.Init_Server_Keys
       and then Conn.Peer_Params = Conn'Old.Peer_Params
       and then Conn.Negotiated_Proto = Conn'Old.Negotiated_Proto
       and then Conn.Version = Conn'Old.Version
       and then Conn.Next_HS_PN = Conn'Old.Next_HS_PN
   is
      pragma Unreferenced (Replay);
      Off_ED      : Boolean;
      Has_PSK     : Boolean;
      PSK_ID      : Ticket_Buffer;
      PSK_ID_Len  : Natural;
      PSK_Bnd     : Binder_Buffer;
      PSK_Bnd_Len : Natural;
      Trunc_Len   : Natural;
      C0          : Natural;
      St0         : Status_Code;
      Tkt_Issued  : U64;
      Acc_PSK     : Boolean;
      Acc_Early   : Boolean;
   begin
      Decode_Client_Hello_0RTT
        (Buf                => HS.Transcript,
         Offset             => 1,
         Limit              => CH_Len,
         Offered_Early_Data => Off_ED,
         Has_PSK            => Has_PSK,
         PSK_Identity       => PSK_ID,
         PSK_Identity_Len   => PSK_ID_Len,
         PSK_Binder         => PSK_Bnd,
         PSK_Binder_Len     => PSK_Bnd_Len,
         Truncated_CH_Len   => Trunc_Len,
         Consumed           => C0,
         Status             => St0);
      pragma Unreferenced (C0);
      if St0 = Ok and then Has_PSK then
         Verify_PSK_And_Derive_0RTT
           (Buf                => HS.Transcript,
            Offset             => 1,
            Full_CH_Len        => CH_Len,
            Truncated_CH_Len   => Trunc_Len,
            Negotiated_AEAD    => Neg_AEAD,
            Is_V2              => Is_V2,
            Ticket_AEAD_Key    => Ticket_Key,
            PSK_Identity       => PSK_ID,
            PSK_Identity_Len   => PSK_ID_Len,
            PSK_Binder         => PSK_Bnd,
            PSK_Binder_Len     => PSK_Bnd_Len,
            Offered_Early_Data => Off_ED,
            Early_Secret       => Conn.Zero_RTT_Early_Sec,
            Early_Secret_384   => Conn.Zero_RTT_Early_384,
            Client_0RTT_Keys   => Conn.Zero_RTT_Client_Keys,
            Issued_Ms          => Tkt_Issued,
            Accepted_PSK       => Acc_PSK,
            Accepted_Early     => Acc_Early,
            Now_Ms             => Cur_Ms);
         if Acc_PSK
           and then Acc_Early
           and then PSK_ID_Len >= 16
           and then PSK_ID_Len <= PSK_ID'Last
         then
            declare
               Tag_Slice : Replay_Ticket_Tag;
               Tag_Ok    : Boolean;
            begin
               for I in 1 .. 16 loop
                  pragma
                    Loop_Invariant
                      (PSK_ID_Len >= 16 and then PSK_ID_Len <= PSK_ID'Last);
                  Tag_Slice (I) := PSK_ID (PSK_ID_Len - 16 + I);
               end loop;
               Check_And_Record_0RTT_Tag
                 (Tag16     => Tag_Slice,
                  Issued_Ms => Tkt_Issued,
                  Now_Ms    => Cur_Ms,
                  Window_Ms => 60_000,
                  Accepted  => Tag_Ok);
               if not Tag_Ok then
                  Acc_Early := False;
                  Conn.Zero_RTT_Client_Keys := Zero_Keys;
               end if;
            end;
         end if;
         Conn.Accepted_PSK := Acc_PSK;
         Conn.Accepted_Early_Data := Acc_Early;
         Conn.Has_Zero_RTT_Keys := Acc_Early;
      end if;
   end Try_Accept_Client_0RTT;

   --  Shared TLS 1.3 ClientHello -> ServerHello/EE/Cert/CV/Finished + Initial/HS builder.
   --  Automatically splits Server Handshake across 1..4 packets for large WebPKI cert chains.
   procedure Complete_Server_Initial_Core
     (Conn            : in out QUIC_Connection;
      HS              : in out Handshake_Buffer;
      TLS_Cfg         : Server_TLS_Config;
      Largest_PN      : Packet_Number_Value;
      Use_0RTT        : Boolean;
      Ticket_Key      : Sparquic.AES_GCM.AES128_Key;
      Replay          : in out Early_Data_Replay_Filter;
      Out_Initial     : out Datagram;
      Out_Handshake   : out Datagram;
      Out_Handshake_2 : out Datagram;
      Out_Handshake_3 : out Datagram;
      Out_Handshake_4 : out Datagram;
      Status          : out Status_Code;
      CH_Offset       : Positive := 1;
      App_Cfg         : Server_App_Config := Default_Server_App_Config;
      Cur_Ms          : U64 := 0)
   with
     Pre  =>
       CH_Offset <= HS.Transcript_Len
       and then HS.Transcript_Len - CH_Offset + 1 >= 4
       and then TLS_Cfg.Cert_Len > 0
       and then TLS_Cfg.Cert_Len <= App_Max_Cert_Size
       and then Is_Valid_Server_Config (App_Cfg),
     Post =>
       (if Status = Ok
        then
          Conn.Active
          and then Conn.Is_Server
          and then (Conn.State = QUIC_Handshake or else Conn.State = QUIC_Initial)
          and then (if Conn.State = QUIC_Handshake then
                      Out_Initial.Length >= 27 and then Out_Handshake.Length >= 27)
        else not Conn.Active)
   is
      Cli_Random      : Random_Bytes;
      Cli_SID         : Session_ID_Bytes;
      Cli_SID_Len     : Session_ID_Length;
      Sel_KEX         : Key_Exchange_Group;
      Cli_PubKey      : X25519_Key;
      Cli_P256_Pub    : ECDSA_P256.P256_Public_Point;
      Cli_Hybrid      : Hybrid_Client_Share;
      Hybrid_Secret   : Byte_Array (1 .. 64) := [others => 0];
      Needs_HRR       : Boolean;
      HRR_Grp         : U16;
      Neg_AEAD        : AEAD_Algorithm;
      Sup_Ed          : Boolean;
      Sup_P256        : Boolean;
      Sup_RSA_PSS     : Boolean;
      Cli_SNI_Host    : SNI_Host_Bytes;
      Cli_SNI_Len     : SNI_Host_Length;
      Cli_Wants_OCSP  : Boolean;
      SNI_Slot        : SNI_Cert_Slot;
      Offered_ALPN    : Boolean;
      Matched_ALPN    : Negotiated_ALPN;
      CH_Consumed     : Natural;
      Is_V2           : constant Boolean := Conn.Version = QUIC_Version_2;
      Shared          : X25519_Key;
      Server_Pub      : constant X25519_Key := Public_Key (Conn.Local_Secret);
      Server_P256_Pub : ECDSA_P256.P256_Public_Point;
      SH_Buf          : Datagram_Buffer := [others => 0];
      SH_Len          : Natural;
      HS_Stream       : Handshake_Flight_Buf;
      HS_Total        : Handshake_Flight_Len;
      CH_SH_Hash      : SHA256_Digest;
      Srv_HS_Hash     : SHA256_Digest;
      CH_SH_Hash_384  : SHA512.SHA384_Digest;
      Srv_HS_Hash_384 : SHA512.SHA384_Digest;
      St              : Status_Code;
   begin
      Out_Initial := Empty_Datagram;
      HS.Server_Initial_Continuation := Empty_Datagram;
      Out_Handshake := Empty_Datagram;
      Out_Handshake_2 := Empty_Datagram;
      Out_Handshake_3 := Empty_Datagram;
      Out_Handshake_4 := Empty_Datagram;

      Decode_Client_Hello_KEX
        (Buf              => HS.Transcript,
         Offset           => CH_Offset,
         Limit            => HS.Transcript_Len,
         Client_Random    => Cli_Random,
         Session_ID       => Cli_SID,
         Session_ID_Len   => Cli_SID_Len,
         Selected_KEX     => Sel_KEX,
         Client_X25519    => Cli_PubKey,
         Client_P256      => Cli_P256_Pub,
         Client_Hybrid    => Cli_Hybrid,
         Hybrid_Only      => TLS_Cfg.Require_Hybrid_KEX,
         Needs_HRR        => Needs_HRR,
         HRR_Group        => HRR_Grp,
         Params           => Conn.Peer_Params,
         Negotiated_AEAD  => Neg_AEAD,
         Supports_Ed25519 => Sup_Ed,
         Supports_P256    => Sup_P256,
         Supports_RSA_PSS => Sup_RSA_PSS,
         SNI_Host         => Cli_SNI_Host,
         SNI_Len          => Cli_SNI_Len,
         Wants_OCSP       => Cli_Wants_OCSP,
         Offered_ALPN     => Offered_ALPN,
         Matched_ALPN     => Matched_ALPN,
         Consumed         => CH_Consumed,
         Status           => St);

      --  RFC 8446 Section 4.1.4 & 4.4.1: Stateful 2-RTT HelloRetryRequest continuation!
      --  When client offers post-quantum (e.g. X25519MLKEM768) without X25519/P-256 key_share,
      --  emit HRR, save synthetic [Message_Hash(CH1) || HRR] prefix, and stay in QUIC_Initial.
      if St = Ok
        and then Needs_HRR
        and then not HS.HRR_Sent
        and then CH_Offset = 1
        and then Conn.Peer_Params.TP_Error = Err_No_Error
        and then Conn.Peer_Params.Has_Initial_SCID
        and then CIDs_Equal (Conn.Peer_Params.Initial_SCID, Conn.Remote_CID)
        and then (not Offered_ALPN or else Matched_ALPN /= ALPN_None)
      then
         declare
            MH_Buf     : Byte_Array (1 .. 52);
            MH_Len     : Natural;
            HRR_Frames : Datagram_Buffer := [others => 0];
            W1, W2     : Natural;
            H_St       : Status_Code;
         begin
            Build_HRR_Message_Hash
              (CH1        => HS.Transcript (1 .. CH_Consumed),
               Use_SHA384 => (Neg_AEAD = AEAD_AES_256_GCM),
               Out_Buf    => MH_Buf,
               Out_Len    => MH_Len);
            Encode_Hello_Retry_Request
              (Alg            => Neg_AEAD,
               Selected_Group => HRR_Grp,
               Buf            => SH_Buf,
               Offset         => 1,
               Written        => SH_Len,
               Status         => H_St,
               Session_ID     => Cli_SID,
               Session_ID_Len => Cli_SID_Len);
            if H_St = Ok
              and then SH_Len > 0
              and then MH_Len + SH_Len <= HS.HRR_Prefix'Length
            then
               Encode_Crypto (0, SH_Buf (1 .. SH_Len), HRR_Frames, 1, W1, H_St);
               if H_St = Ok then
                  Encode_Ack_From_Window
                    (Largest_PN, 0, HS.Init_PN_Window, HRR_Frames, 1 + W1, W2, H_St);
                  if H_St = Ok then
                     Build_Protected_Initial
                       (DCID         => Conn.Remote_CID,
                        SCID         => Conn.Local_CID,
                        Token        => Empty_Token,
                        PN           => 0,
                        PN_Len       => 2,
                        Plain_Frames => HRR_Frames (1 .. W1 + W2),
                        Keys         => Conn.Init_Server_Keys,
                        Pad_To_1200  => TLS_Cfg.Require_Hybrid_KEX,
                        Out_Packet   => Out_Initial,
                        Status       => H_St,
                        Version      => Conn.Version);
                     if H_St = Ok and then Out_Initial.Length >= 27 then
                        for I in 1 .. MH_Len loop
                           pragma Loop_Invariant (MH_Len + SH_Len <= HS.HRR_Prefix'Length);
                           HS.HRR_Prefix (I) := MH_Buf (I);
                        end loop;
                        for I in 1 .. SH_Len loop
                           pragma Loop_Invariant (MH_Len + SH_Len <= HS.HRR_Prefix'Length);
                           HS.HRR_Prefix (MH_Len + I) := SH_Buf (I);
                        end loop;
                        HS.HRR_Prefix_Len     := MH_Len + SH_Len;
                        HS.HRR_Sent           := True;
                        HS.HRR_CH1_End        := CH_Consumed;
                        HS.HRR_Srv_Crypto_Off := SH_Len;
                        Conn.Active           := True;
                        Conn.Is_Server        := True;
                        Conn.State            := QUIC_Initial;
                        Conn.Next_Init_PN     := 1;
                        Status                := Ok;
                        return;
                     else
                        Out_Initial := Empty_Datagram;
                     end if;
                  end if;
               end if;
            end if;
         end;
         Conn.Active := False;
         Status := Auth_Failed;
         return;
      end if;

      if St /= Ok
        or else Needs_HRR
        or else Conn.Peer_Params.TP_Error /= Err_No_Error
        or else not Conn.Peer_Params.Has_Initial_SCID
        or else not CIDs_Equal (Conn.Peer_Params.Initial_SCID, Conn.Remote_CID)
      then
         declare
            Orig_St     : constant Status_Code := St;
            Err_To_Send : constant U64 :=
              (if Conn.Peer_Params.TP_Error /= Err_No_Error
               then Conn.Peer_Params.TP_Error
               elsif TLS_Cfg.Require_Hybrid_KEX and then (St = Auth_Failed or else Needs_HRR)
               then Err_Crypto_Handshake_Failure
               else Err_Transport_Parameter_Error);
         begin
            if Conn.Peer_Params.TP_Error /= Err_No_Error
              or else Orig_St = Invalid_Header
              or else (TLS_Cfg.Require_Hybrid_KEX and then Orig_St = Auth_Failed)
              or else Needs_HRR
            then
               Build_Initial_Close_Packet
                 (Conn.Remote_CID,
                  Conn.Local_CID,
                  Conn.Init_Server_Keys,
                  Err_To_Send,
                  Out_Initial,
                  Conn.Version);
            end if;
            Conn.Active := False;
            Status := (if Orig_St /= Ok then Orig_St else Auth_Failed);
         end;
         return;
      end if;

      HS.Transcript_Len := (CH_Offset - 1) + CH_Consumed;

      if Offered_ALPN and then Matched_ALPN = ALPN_None then
         Build_Initial_Close_Packet
           (Conn.Remote_CID,
            Conn.Local_CID,
            Conn.Init_Server_Keys,
            Err_Crypto_No_App_Protocol,
            Out_Initial,
            Conn.Version);
         Conn.Active := False;
         Status := Auth_Failed;
         return;
      end if;

      Conn.Peer_Random := Cli_Random;
      Conn.Negotiated_Proto := Matched_ALPN;
      Conn.Negotiated_Cipher := Neg_AEAD;

      --  Optional RFC 8446 / 9001 0-RTT PSK & Anti-Replay Verification (1-RTT CH1 only)
      if Use_0RTT and then not TLS_Cfg.Require_Hybrid_KEX
        and then not HS.HRR_Sent and then CH_Offset = 1 and then CH_Consumed >= 47
      then
         Try_Accept_Client_0RTT
           (Conn, HS, Ticket_Key, Replay, CH_Consumed, Neg_AEAD, Is_V2, Cur_Ms);
      end if;

      if Sel_KEX = KEX_X25519MLKEM768 then
         declare
            Ciphertext : MLKEM768_Ciphertext;
            KEM_Secret : MLKEM768_Secret;
            KEM_Ok     : Boolean;
         begin
            Shared := Scalar_Mult (Conn.Local_Secret, Cli_Hybrid (1185 .. 1216));
            if Is_All_Zero (Shared) then
               Build_Initial_Close_Packet
                 (Conn.Remote_CID, Conn.Local_CID, Conn.Init_Server_Keys,
                  Err_Crypto_Illegal_Parameter, Out_Initial, Conn.Version);
               Conn.Active := False;
               Status := Auth_Failed;
               return;
            end if;

            MLKEM768_Encapsulate (Cli_Hybrid (1 .. 1184), Ciphertext, KEM_Secret, KEM_Ok);
            if not KEM_Ok then
               Build_Initial_Close_Packet
                 (Conn.Remote_CID, Conn.Local_CID, Conn.Init_Server_Keys,
                  Err_Crypto_Illegal_Parameter, Out_Initial, Conn.Version);
               Conn.Active := False;
               Status := Auth_Failed;
               return;
            end if;

            Hybrid_Secret := KEM_Secret & Shared;
            Encode_Server_Hello_Hybrid
              (Conn.Server_Random, Ciphertext & Server_Pub, Neg_AEAD,
               SH_Buf, 1, SH_Len, St, Cli_SID, Cli_SID_Len);
         end;
      elsif Sel_KEX = KEX_SECP256R1 then
         declare
            P256_Priv   : ECDSA_P256.P256_Scalar;
            P256_Shared : ECDSA_P256.P256_Coord;
            KEX_St      : Status_Code;
         begin
            for I in 1 .. 32 loop
               P256_Priv (I) := Conn.Local_Secret (I);
            end loop;
            ECDSA_P256.Derive_Public_Point (P256_Priv, Server_P256_Pub);
            ECDSA_P256.ECDH_Shared_Secret (P256_Priv, Cli_P256_Pub, P256_Shared, KEX_St);
            if KEX_St /= Ok then
               Conn.Active := False;
               Status := Auth_Failed;
               return;
            end if;
            for I in 1 .. 32 loop
               Shared (I) := P256_Shared (I);
            end loop;
         end;
         Encode_Server_Hello_P256
           (Conn.Server_Random,
            Server_P256_Pub,
            Neg_AEAD,
            SH_Buf,
            1,
            SH_Len,
            St,
            Include_PSK_Ext => Conn.Accepted_PSK,
            Session_ID      => Cli_SID,
            Session_ID_Len  => Cli_SID_Len);
      else
         Shared := Scalar_Mult (Conn.Local_Secret, Cli_PubKey);
         if Is_All_Zero (Shared) then
            Conn.Active := False;
            Status := Auth_Failed;
            return;
         end if;
         Encode_Server_Hello_Alg
           (Conn.Server_Random,
            Server_Pub,
            Neg_AEAD,
            SH_Buf,
            1,
            SH_Len,
            St,
            Include_PSK_Ext => Conn.Accepted_PSK,
            Session_ID      => Cli_SID,
            Session_ID_Len  => Cli_SID_Len);
      end if;
      if St /= Ok then
         Conn.Active := False;
         Status := St;
         return;
      end if;
      Append_Transcript (HS, SH_Buf (1 .. SH_Len), St);
      if St /= Ok then
         Conn.Active := False;
         Status := St;
         return;
      end if;

      if Neg_AEAD = AEAD_AES_256_GCM then
         CH_SH_Hash_384 :=
           SHA512.Hash_384 (HS.Transcript (1 .. HS.Transcript_Len));
         if Conn.Accepted_PSK then
            Compute_Handshake_Keys_Early_384
              (Early_Secret_384     => Conn.Zero_RTT_Early_384,
               Shared_Secret        => Shared,
               CH_SH_Hash           => CH_SH_Hash_384,
               Handshake_Secret_384 => Conn.Handshake_Secret_384,
               Client_HS_Keys       => Conn.HS_Client_Keys,
               Server_HS_Keys       => Conn.HS_Server_Keys,
               Is_V2                => Is_V2);
         else
            Compute_Handshake_Keys_384
              (Shared_Secret        => (if Sel_KEX = KEX_X25519MLKEM768
                                       then Hybrid_Secret else Byte_Array (Shared)),
               CH_SH_Hash           => CH_SH_Hash_384,
               Handshake_Secret_384 => Conn.Handshake_Secret_384,
               Client_HS_Keys       => Conn.HS_Client_Keys,
               Server_HS_Keys       => Conn.HS_Server_Keys,
               Is_V2                => Is_V2);
         end if;
      else
         CH_SH_Hash := Hash (HS.Transcript (1 .. HS.Transcript_Len));
         if Conn.Accepted_PSK then
            Compute_Handshake_Keys_Early_Alg
              (Early_Secret     => Conn.Zero_RTT_Early_Sec,
               Shared_Secret    => Shared,
               CH_SH_Hash       => CH_SH_Hash,
               Alg              => Neg_AEAD,
               Handshake_Secret => Conn.Handshake_Secret,
               Client_HS_Keys   => Conn.HS_Client_Keys,
               Server_HS_Keys   => Conn.HS_Server_Keys,
               Is_V2            => Is_V2);
         else
            Compute_Handshake_Keys_Alg
              (Shared_Secret    => (if Sel_KEX = KEX_X25519MLKEM768
                                       then Hybrid_Secret else Byte_Array (Shared)),
               CH_SH_Hash       => CH_SH_Hash,
               Alg              => Neg_AEAD,
               Handshake_Secret => Conn.Handshake_Secret,
               Client_HS_Keys   => Conn.HS_Client_Keys,
               Server_HS_Keys   => Conn.HS_Server_Keys,
               Is_V2            => Is_V2);
         end if;
      end if;

      Init_Server_Transport_Params
        (Conn.Local_Params,
         Conn.Original_DCID,
         Conn.Local_CID,
         Conn.Has_Retry_SCID,
         Conn.Retry_SCID,
         App_Cfg);

      SNI_Slot := Match_SNI_Slot (TLS_Cfg.SNI_Certs, Cli_SNI_Host, Cli_SNI_Len);

      Build_Server_HS_Flight_Records
        (Local_Params       => Conn.Local_Params,
         Proto              => Conn.Negotiated_Proto,
         TLS_Cfg            => TLS_Cfg,
         SNI_Slot           => SNI_Slot,
         Wants_OCSP         => Cli_Wants_OCSP,
         Alg                => Neg_AEAD,
         Sup_Ed             => Sup_Ed,
         Sup_P256           => Sup_P256,
         Sup_RSA_PSS        => Sup_RSA_PSS,
         HS_Server_Secret   => Conn.HS_Server_Keys.Secret,
         HS_Secret_384      => Conn.HS_Server_Keys.Secret_384,
         Transcript         => HS.Transcript,
         Transcript_Len     => HS.Transcript_Len,
         Neg_Sig            => Conn.Negotiated_Sig,
         Asked_Client_Cert  => Conn.Client_Auth_Requested,
         HS_Stream          => HS_Stream,
         HS_Total           => HS_Total,
         Status             => St,
         Include_Early_Data => Conn.Accepted_Early_Data,
         Omit_Certificate   => Conn.Accepted_PSK);
      if St /= Ok or else HS_Total = 0 then
         Conn.Active := False;
         Status := (if St /= Ok then St else Invalid_Length);
         return;
      end if;
      HS.Srv_Transcript_End := HS.Transcript_Len;

      if Neg_AEAD = AEAD_AES_256_GCM then
         Srv_HS_Hash_384 :=
           SHA512.Hash_384 (HS.Transcript (1 .. HS.Transcript_Len));
         Compute_Application_Keys_384
           (Handshake_Secret_384 => Conn.Handshake_Secret_384,
            Server_HS_Hash       => Srv_HS_Hash_384,
            Client_App_Keys      => Conn.App_Client_Keys,
            Server_App_Keys      => Conn.App_Server_Keys,
            Is_V2                => Is_V2);
      else
         Srv_HS_Hash := Hash (HS.Transcript (1 .. HS.Transcript_Len));
         Compute_Application_Keys_Alg
           (Handshake_Secret => Conn.Handshake_Secret,
            Server_HS_Hash   => Srv_HS_Hash,
            Alg              => Neg_AEAD,
            Client_App_Keys  => Conn.App_Client_Keys,
            Server_App_Keys  => Conn.App_Server_Keys,
            Is_V2            => Is_V2);
      end if;
      Derive_Next_App_Keys (Conn.App_Client_Keys, Conn.App_Client_Next_Keys);
      Derive_Next_App_Keys (Conn.App_Server_Keys, Conn.App_Server_Next_Keys);
      Conn.Current_Key_Phase := False;
      Init_Conn_Streams_From_Peer (Conn.Streams, Conn.Peer_Params, App_Cfg);
      Conn.Max_Data_Limit := App_Cfg.Initial_Max_Data;

      declare
         Init_Off_Arg : VarInt_Value := 0;
      begin
         if HS.HRR_Sent and then HS.HRR_Srv_Crypto_Off <= 1024 then
            Init_Off_Arg := VarInt_Value (HS.HRR_Srv_Crypto_Off);
         end if;
         if Init_Off_Arg > 1024 then
            Init_Off_Arg := 0;
         end if;
         Protect_Server_Initial_HS_Flight
           (Remote_CID      => Conn.Remote_CID,
            Local_CID       => Conn.Local_CID,
            Largest_PN      => Largest_PN,
            Init_Keys       => Conn.Init_Server_Keys,
            HS_Keys         => Conn.HS_Server_Keys,
            SH_Data         => SH_Buf (1 .. SH_Len),
            HS_Data         => HS_Stream (1 .. HS_Total),
            Out_Initial     => Out_Initial,
            Out_Initial_2   => HS.Server_Initial_Continuation,
            Out_Handshake   => Out_Handshake,
            Out_Handshake_2 => Out_Handshake_2,
            Out_Handshake_3 => Out_Handshake_3,
            Out_Handshake_4 => Out_Handshake_4,
            Next_HS_PN      => Conn.Next_HS_PN,
            Status          => St,
            Version         => Conn.Version,
            Init_Crypto_Off => Init_Off_Arg,
            Init_PN         => (if HS.HRR_Sent then 1 else 0),
            Init_PN_Window  => HS.Init_PN_Window,
            Split_Initial   => Sel_KEX = KEX_X25519MLKEM768);
      end;
      if St /= Ok then
         Conn.Active := False;
         Status := St;
         return;
      end if;

      if Sel_KEX = KEX_X25519MLKEM768
        and then U64 (Natural'Max
          (Out_Initial.Length, Natural'Max (HS.Server_Initial_Continuation.Length,
           Natural'Max (Out_Handshake.Length, Natural'Max (Out_Handshake_2.Length,
           Natural'Max (Out_Handshake_3.Length, Out_Handshake_4.Length))))))
          > Conn.Peer_Params.Max_UDP_Payload_Size
      then
         Build_Initial_Close_Packet
           (Conn.Remote_CID, Conn.Local_CID, Conn.Init_Server_Keys,
            Err_Crypto_Handshake_Failure, Out_Initial, Conn.Version);
         Conn.Active := False;
         Status := Auth_Failed;
         return;
      end if;

      Conn.Active := True;
      Conn.Is_Server := True;
      Conn.State := QUIC_Handshake;
      Conn.Next_Init_PN := (if HS.HRR_Sent then 2 else 1)
        + (if Sel_KEX = KEX_X25519MLKEM768 then 1 else 0);
      Status := Ok;
   end Complete_Server_Initial_Core;

   procedure Complete_Server_Initial_TLS13
     (Conn            : in out QUIC_Connection;
      HS              : in out Handshake_Buffer;
      TLS_Cfg         : Server_TLS_Config;
      Largest_PN      : Packet_Number_Value;
      Out_Initial     : out Datagram;
      Out_Handshake   : out Datagram;
      Out_Handshake_2 : out Datagram;
      Out_Handshake_3 : out Datagram;
      Out_Handshake_4 : out Datagram;
      Status          : out Status_Code;
      CH_Offset       : Positive := 1;
      App_Cfg         : Server_App_Config := Default_Server_App_Config)
   with
     Pre  =>
       CH_Offset <= HS.Transcript_Len
       and then HS.Transcript_Len - CH_Offset + 1 >= 4
       and then TLS_Cfg.Cert_Len > 0
       and then TLS_Cfg.Cert_Len <= App_Max_Cert_Size
       and then Is_Valid_Server_Config (App_Cfg),
     Post =>
       (if Status = Ok
        then
          Conn.Active
          and then Conn.Is_Server
          and then (Conn.State = QUIC_Handshake or else Conn.State = QUIC_Initial)
          and then (if Conn.State = QUIC_Handshake then
                      Out_Initial.Length >= 27 and then Out_Handshake.Length >= 27)
        else not Conn.Active)
   is
      Dummy_Key    : constant Sparquic.AES_GCM.AES128_Key := [others => 0];
      Dummy_Replay : Early_Data_Replay_Filter;
   begin
      Complete_Server_Initial_Core
        (Conn            => Conn,
         HS              => HS,
         TLS_Cfg         => TLS_Cfg,
         Largest_PN      => Largest_PN,
         Use_0RTT        => False,
         Ticket_Key      => Dummy_Key,
         Replay          => Dummy_Replay,
         Out_Initial     => Out_Initial,
         Out_Handshake   => Out_Handshake,
         Out_Handshake_2 => Out_Handshake_2,
         Out_Handshake_3 => Out_Handshake_3,
         Out_Handshake_4 => Out_Handshake_4,
         Status          => Status,
         CH_Offset       => CH_Offset,
         App_Cfg         => App_Cfg);
   end Complete_Server_Initial_TLS13;

   procedure Server_Accept_Initial_TLS13_Internal
     (Conn               : out QUIC_Connection;
      HS                 : out Handshake_Buffer;
      Client_Peer        : Endpoint;
      Server_CID         : Connection_ID;
      Server_Secret      : X25519_Key;
      Server_Random      : Random_Bytes;
      TLS_Cfg            : Server_TLS_Config;
      Use_0RTT           : Boolean;
      Ticket_Key         : Sparquic.AES_GCM.AES128_Key;
      Replay             : in out Early_Data_Replay_Filter;
      In_Initial         : Datagram;
      Out_Initial        : out Datagram;
      Out_Handshake      : out Datagram;
      Out_Handshake_2    : out Datagram;
      Out_Handshake_3    : out Datagram;
      Out_Handshake_4    : out Datagram;
      Status             : out Status_Code;
      Used_Retry         : Boolean := False;
      Orig_DCID_Override : Connection_ID := Empty_CID;
      App_Cfg            : Server_App_Config := Default_Server_App_Config;
      Cur_Ms             : U64 := 0)
   with
     Pre  =>
       TLS_Cfg.Cert_Len > 0
       and then TLS_Cfg.Cert_Len <= App_Max_Cert_Size
       and then Is_Valid_Server_Config (App_Cfg),
     Post =>
       (if Status = Ok
        then
          Conn.Active
          and then Conn.Is_Server
          and then
            (Conn.State = QUIC_Handshake or else Conn.State = QUIC_Initial)
          and then
            (if Conn.State = QUIC_Handshake
             then Out_Initial.Length >= 27 and then Out_Handshake.Length >= 27)
        else not Conn.Active)
   is
      LH_Peek      : Long_Header_Info;
      LH_Consumed  : Natural;
      Parsed       : Parsed_Initial;
      F_Info       : Frame_Info;
      F_Consumed   : Natural;
      FPos         : Positive;
      Got_Crypto   : Boolean := False;
      Contig_Len   : Transcript_Length;
      CH_Body_Len  : Natural;
      Total_CH_Len : Natural;
      St           : Status_Code;
   begin
      Zeroize_Connection (Conn);
      HS := Empty_Handshake_Buffer;
      Out_Initial := Empty_Datagram;
      Out_Handshake := Empty_Datagram;
      Out_Handshake_2 := Empty_Datagram;
      Out_Handshake_3 := Empty_Datagram;
      Out_Handshake_4 := Empty_Datagram;

      Decode_Long_Header
        (In_Initial.Data, 1, In_Initial.Length, LH_Peek, LH_Consumed, St);
      if St /= Ok
        or else LH_Consumed < 7
        or else LH_Peek.Packet_Type /= Initial
        or else not Is_Supported_QUIC_Version (LH_Peek.Version)
      then
         Status := Invalid_Header;
         return;
      end if;

      Derive_Initial_Keys_Version
        (LH_Peek.Version,
         LH_Peek.DCID,
         Conn.Init_Client_Keys,
         Conn.Init_Server_Keys);

      Parse_Protected_Initial
        (Wire        => In_Initial,
         Keys        => Conn.Init_Client_Keys,
         Largest_PN  => 0,
         Has_Largest => False,
         Result      => Parsed,
         Status      => St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      Record_Initial_PN (HS, Parsed.Packet_Number);
      Conn.Active := True;
      Conn.Is_Server := True;
      Conn.State := QUIC_Initial;
      Conn.Version := LH_Peek.Version;
      Conn.Peer_Data := From_Endpoint (Client_Peer);
      Conn.Local_CID := Server_CID;
      Conn.Remote_CID := Parsed.Header.SCID;
      Conn.Local_Secret := Server_Secret;
      Conn.Server_Random := Server_Random;
      Conn.Address_Validated := Used_Retry;
      if Used_Retry then
         Conn.Original_DCID := Orig_DCID_Override;
         Conn.Has_Retry_SCID := True;
         Conn.Retry_SCID := LH_Peek.DCID;
      else
         Conn.Original_DCID := LH_Peek.DCID;
         Conn.Has_Retry_SCID := False;
      end if;

      FPos := 1;
      while FPos <= Parsed.Payload.Length loop
         pragma
           Loop_Invariant
             (FPos >= 1
              and then FPos <= Parsed.Payload.Length
              and then Conn.Active
              and then Conn.Is_Server
              and then Conn.State = QUIC_Initial);
         pragma Loop_Variant (Increases => FPos);
         declare
            F_Err : U64;
         begin
            Decode_Frame_Ex
              (Parsed.Payload.Data,
               FPos,
               Parsed.Payload.Length,
               F_Info,
               F_Consumed,
               F_Err,
               St);
            if St /= Ok or else F_Consumed = 0 then
               if F_Err /= Err_No_Error then
                  Conn.Active := False;
                  Status := Invalid_Header;
                  return;
               end if;
               exit;
            end if;
            if not Is_Frame_Allowed_In_Space (F_Info.Kind, Initial_Space)
              or else F_Info.Kind = Ack_Frame
            then
               Build_Initial_Close_Packet
                 (Conn.Remote_CID,
                  Conn.Local_CID,
                  Conn.Init_Server_Keys,
                  Err_Protocol_Violation,
                  Out_Initial,
                  Conn.Version);
               Conn.Active := False;
               Status := Invalid_Header;
               return;
            end if;
         end;
         if F_Info.Kind = Crypto_Frame and then F_Info.Data_Length > 0 then
            Record_Init_Fragment
              (HS,
               F_Info.Stream_Offset,
               Parsed.Payload.Data
                 (F_Info.Data_Offset
                  .. F_Info.Data_Offset + F_Info.Data_Length - 1),
               St);
            if St /= Ok then
               Conn.Active := False;
               Status := St;
               return;
            end if;
            Got_Crypto := True;
         end if;
         exit when F_Consumed > Parsed.Payload.Length - FPos;
         FPos := FPos + F_Consumed;
      end loop;

      if not Got_Crypto then
         Conn.Active := False;
         Status := Invalid_Header;
         return;
      end if;

      Contig_Len := Contiguous_From_Zero (HS.Init_Ranges);
      if Contig_Len < 4 then
         Status := Ok;
         return;
      end if;

      if HS.Transcript (1) /= HS_Client_Hello then
         Conn.Active := False;
         Status := Invalid_Header;
         return;
      end if;

      CH_Body_Len :=
        Natural (HS.Transcript (2)) * 65536
        + Natural (HS.Transcript (3)) * 256
        + Natural (HS.Transcript (4));
      if CH_Body_Len < 43 or else CH_Body_Len > Max_Transcript_Size - 4200 then
         Conn.Active := False;
         Status := Invalid_Length;
         return;
      end if;
      Total_CH_Len := 4 + CH_Body_Len;

      if Contig_Len < Total_CH_Len then
         Status := Ok;
         return;
      end if;

      HS.Transcript_Len := Contig_Len;
      Complete_Server_Initial_Core
        (Conn            => Conn,
         HS              => HS,
         TLS_Cfg         => TLS_Cfg,
         Largest_PN      => HS.Max_Client_Init_PN,
         Use_0RTT        => Use_0RTT,
         Ticket_Key      => Ticket_Key,
         Replay          => Replay,
         Out_Initial     => Out_Initial,
         Out_Handshake   => Out_Handshake,
         Out_Handshake_2 => Out_Handshake_2,
         Out_Handshake_3 => Out_Handshake_3,
         Out_Handshake_4 => Out_Handshake_4,
         Status          => Status,
         App_Cfg         => App_Cfg,
         Cur_Ms          => Cur_Ms);
   end Server_Accept_Initial_TLS13_Internal;

   procedure Server_Accept_Initial_TLS13
     (Conn               : out QUIC_Connection;
      HS                 : out Handshake_Buffer;
      Client_Peer        : Endpoint;
      Server_CID         : Connection_ID;
      Server_Secret      : X25519_Key;
      Server_Random      : Random_Bytes;
      TLS_Cfg            : Server_TLS_Config;
      In_Initial         : Datagram;
      Out_Initial        : out Datagram;
      Out_Handshake      : out Datagram;
      Out_Handshake_2    : out Datagram;
      Out_Handshake_3    : out Datagram;
      Out_Handshake_4    : out Datagram;
      Status             : out Status_Code;
      Used_Retry         : Boolean := False;
      Orig_DCID_Override : Connection_ID := Empty_CID)
   is
      Dummy_Key    : constant Sparquic.AES_GCM.AES128_Key := [others => 0];
      Dummy_Replay : Early_Data_Replay_Filter;
   begin
      Server_Accept_Initial_TLS13_Internal
        (Conn               => Conn,
         HS                 => HS,
         Client_Peer        => Client_Peer,
         Server_CID         => Server_CID,
         Server_Secret      => Server_Secret,
         Server_Random      => Server_Random,
         TLS_Cfg            => TLS_Cfg,
         Use_0RTT           => False,
         Ticket_Key         => Dummy_Key,
         Replay             => Dummy_Replay,
         In_Initial         => In_Initial,
         Out_Initial        => Out_Initial,
         Out_Handshake      => Out_Handshake,
         Out_Handshake_2    => Out_Handshake_2,
         Out_Handshake_3    => Out_Handshake_3,
         Out_Handshake_4    => Out_Handshake_4,
         Status             => Status,
         Used_Retry         => Used_Retry,
         Orig_DCID_Override => Orig_DCID_Override);
   end Server_Accept_Initial_TLS13;

   procedure Server_Continue_Initial_TLS13
     (Conn            : in out QUIC_Connection;
      HS              : in out Handshake_Buffer;
      TLS_Cfg         : Server_TLS_Config;
      In_Initial      : Datagram;
      Out_Initial     : out Datagram;
      Out_Handshake   : out Datagram;
      Out_Handshake_2 : out Datagram;
      Out_Handshake_3 : out Datagram;
      Out_Handshake_4 : out Datagram;
      Status          : out Status_Code;
      App_Cfg         : Server_App_Config := Default_Server_App_Config)
   is
      Parsed       : Parsed_Initial;
      F_Info       : Frame_Info;
      F_Consumed   : Natural;
      FPos         : Positive;
      Contig_Len   : Transcript_Length;
      CH_Body_Len  : Natural;
      Total_CH_Len : Natural;
      St           : Status_Code;
   begin
      Out_Initial := Empty_Datagram;
      Out_Handshake := Empty_Datagram;
      Out_Handshake_2 := Empty_Datagram;
      Out_Handshake_3 := Empty_Datagram;
      Out_Handshake_4 := Empty_Datagram;

      Parse_Protected_Initial
        (Wire        => In_Initial,
         Keys        => Conn.Init_Client_Keys,
         Largest_PN  => 0,
         Has_Largest => False,
         Result      => Parsed,
         Status      => St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      Record_Initial_PN (HS, Parsed.Packet_Number);

      FPos := 1;
      while FPos <= Parsed.Payload.Length loop
         pragma
           Loop_Invariant
             (FPos >= 1
              and then FPos <= Parsed.Payload.Length
              and then Conn.Active
              and then Conn.Is_Server
              and then Conn.State = QUIC_Initial);
         pragma Loop_Variant (Increases => FPos);
         declare
            F_Err : U64;
         begin
            Decode_Frame_Ex
              (Parsed.Payload.Data,
               FPos,
               Parsed.Payload.Length,
               F_Info,
               F_Consumed,
               F_Err,
               St);
            if St /= Ok or else F_Consumed = 0 then
               if F_Err /= Err_No_Error then
                  Status := Invalid_Header;
                  return;
               end if;
               exit;
            end if;
            if not Is_Frame_Allowed_In_Space (F_Info.Kind, Initial_Space)
              or else
                (F_Info.Kind = Ack_Frame
                 and then
                   (Conn.Next_Init_PN = 0
                    or else F_Info.Largest_Ack >= Conn.Next_Init_PN))
            then
               Build_Initial_Close_Packet
                 (Conn.Remote_CID,
                  Conn.Local_CID,
                  Conn.Init_Server_Keys,
                  Err_Protocol_Violation,
                  Out_Initial,
                  Conn.Version);
               Status := Invalid_Header;
               return;
            end if;
         end;
         if F_Info.Kind = Crypto_Frame and then F_Info.Data_Length > 0 then
            Record_Init_Fragment
              (HS,
               F_Info.Stream_Offset,
               Parsed.Payload.Data
                 (F_Info.Data_Offset
                  .. F_Info.Data_Offset + F_Info.Data_Length - 1),
               St);
            if St /= Ok then
               Status := St;
               return;
            end if;
         end if;
         exit when F_Consumed > Parsed.Payload.Length - FPos;
         FPos := FPos + F_Consumed;
      end loop;

      Contig_Len := Contiguous_From_Zero (HS.Init_Ranges);

      if HS.HRR_Sent then
         if HS.HRR_CH1_End > Max_Transcript_Size - 4
           or else HS.HRR_Prefix_Len = 0
         then
            Status := Invalid_Length;
            return;
         end if;
         if Contig_Len < HS.HRR_CH1_End + 4 then
            Status := Ok;
            return;
         end if;

         declare
            CH2_Start : constant Positive := HS.HRR_CH1_End + 1;
            CH2_Body  : Natural;
            CH2_Len   : Natural;
            Dst_Start : constant Positive := HS.HRR_Prefix_Len + 1;
         begin
            if HS.Transcript (CH2_Start) /= HS_Client_Hello then
               Status := Invalid_Header;
               return;
            end if;
            CH2_Body :=
              Natural (HS.Transcript (CH2_Start + 1)) * 65536
              + Natural (HS.Transcript (CH2_Start + 2)) * 256
              + Natural (HS.Transcript (CH2_Start + 3));
            if CH2_Body < 43
              or else CH2_Body > Max_Transcript_Size - HS.HRR_CH1_End - 4
              or else CH2_Body > Max_Transcript_Size - 4200 - HS.HRR_Prefix_Len
            then
               Status := Invalid_Length;
               return;
            end if;
            CH2_Len := 4 + CH2_Body;
            if Contig_Len < HS.HRR_CH1_End + CH2_Len then
               Status := Ok;
               return;
            end if;

            --  Overlap-safe placement of [Message_Hash(CH1) || HRR || CH2] in HS.Transcript
            if Dst_Start <= CH2_Start then
               for I in 0 .. CH2_Len - 1 loop
                  pragma Loop_Invariant
                    (Dst_Start + CH2_Len - 1 <= Max_Transcript_Size
                     and then CH2_Start + CH2_Len - 1 <= Max_Transcript_Size);
                  HS.Transcript (Dst_Start + I) := HS.Transcript (CH2_Start + I);
               end loop;
            else
               for I in reverse 0 .. CH2_Len - 1 loop
                  pragma Loop_Invariant
                    (Dst_Start + CH2_Len - 1 <= Max_Transcript_Size
                     and then CH2_Start + CH2_Len - 1 <= Max_Transcript_Size);
                  HS.Transcript (Dst_Start + I) := HS.Transcript (CH2_Start + I);
               end loop;
            end if;

            for I in 1 .. HS.HRR_Prefix_Len loop
               pragma Loop_Invariant (HS.HRR_Prefix_Len <= HS.HRR_Prefix'Length);
               HS.Transcript (I) := HS.HRR_Prefix (I);
            end loop;

            HS.Transcript_Len := HS.HRR_Prefix_Len + CH2_Len;
            Complete_Server_Initial_TLS13
              (Conn            => Conn,
               HS              => HS,
               TLS_Cfg         => TLS_Cfg,
               Largest_PN      => HS.Max_Client_Init_PN,
               Out_Initial     => Out_Initial,
               Out_Handshake   => Out_Handshake,
               Out_Handshake_2 => Out_Handshake_2,
               Out_Handshake_3 => Out_Handshake_3,
               Out_Handshake_4 => Out_Handshake_4,
               Status          => Status,
               CH_Offset       => Dst_Start,
               App_Cfg         => App_Cfg);
            return;
         end;
      end if;

      if Contig_Len < 4 then
         Status := Ok;
         return;
      end if;

      if HS.Transcript (1) /= HS_Client_Hello then
         Status := Invalid_Header;
         return;
      end if;

      CH_Body_Len :=
        Natural (HS.Transcript (2)) * 65536
        + Natural (HS.Transcript (3)) * 256
        + Natural (HS.Transcript (4));
      if CH_Body_Len < 43 or else CH_Body_Len > Max_Transcript_Size - 4200 then
         Status := Invalid_Length;
         return;
      end if;
      Total_CH_Len := 4 + CH_Body_Len;

      if Contig_Len < Total_CH_Len then
         Status := Ok;
         return;
      end if;

      HS.Transcript_Len := Contig_Len;
      Complete_Server_Initial_TLS13
        (Conn            => Conn,
         HS              => HS,
         TLS_Cfg         => TLS_Cfg,
         Largest_PN      => HS.Max_Client_Init_PN,
         Out_Initial     => Out_Initial,
         Out_Handshake   => Out_Handshake,
         Out_Handshake_2 => Out_Handshake_2,
         Out_Handshake_3 => Out_Handshake_3,
         Out_Handshake_4 => Out_Handshake_4,
         Status          => Status);
   end Server_Continue_Initial_TLS13;

   procedure Record_Client_HS_Fragment
     (HS     : in out Handshake_Buffer;
      Base   : Transcript_Length;
      Offset : VarInt_Value;
      Data   : Byte_Array;
      Status : out Status_Code)
   is
      Off_Nat : Natural;
      End_Nat : Natural;
   begin
      if Data'Length = 0 then
         Status := Ok;
         return;
      end if;
      if Offset > U64 (Max_Transcript_Size) then
         Status := Buffer_Too_Small;
         return;
      end if;
      Off_Nat := Natural (Offset);
      if Off_Nat > Max_Transcript_Size - Base
        or else Data'Length > Max_Transcript_Size - Base - Off_Nat
      then
         Status := Buffer_Too_Small;
         return;
      end if;
      End_Nat := Off_Nat + Data'Length;

      for I in 0 .. Data'Length - 1 loop
         pragma Loop_Invariant (Base + End_Nat <= Max_Transcript_Size);
         HS.Transcript (Base + Off_Nat + 1 + I) := Data (Data'First + I);
      end loop;

      declare
         Placed : Boolean := False;
      begin
         for K in HS.Cli_HS_Ranges'Range loop
            pragma Loop_Invariant (True);
            if HS.Cli_HS_Ranges (K).Active
              and then HS.Cli_HS_Ranges (K).Lo <= End_Nat
              and then Off_Nat <= HS.Cli_HS_Ranges (K).Hi
            then
               if Off_Nat < HS.Cli_HS_Ranges (K).Lo then
                  HS.Cli_HS_Ranges (K).Lo := Off_Nat;
               end if;
               if End_Nat > HS.Cli_HS_Ranges (K).Hi then
                  HS.Cli_HS_Ranges (K).Hi := End_Nat;
               end if;
               Placed := True;
               exit;
            end if;
         end loop;

         if not Placed then
            for K in HS.Cli_HS_Ranges'Range loop
               pragma Loop_Invariant (True);
               if not HS.Cli_HS_Ranges (K).Active then
                  HS.Cli_HS_Ranges (K) :=
                    (Active => True, Lo => Off_Nat, Hi => End_Nat);
                  exit;
               end if;
            end loop;
         end if;
      end;
      Status := Ok;
   end Record_Client_HS_Fragment;

   procedure Server_Process_Client_Handshake_Ex
     (Conn          : in out QUIC_Connection;
      HS            : in out Handshake_Buffer;
      Peer          : Endpoint;
      In_Handshake  : Datagram;
      Out_HS_Ack    : out Datagram;
      Out_Done      : out Datagram;
      Packet_Bytes  : out Natural;
      Status        : out Status_Code;
      Emit_Done_Pkt : Boolean    := True;
      Client_CA_DER : Byte_Array := Zero_CA_Bytes)
   is
      Parsed         : Parsed_Handshake;
      F_Info         : Frame_Info;
      F_Cons         : Natural;
      FPos           : Positive;
      Found_Fin      : Boolean := False;
      Cli_Fin_VD     : SHA256_Digest := Zero_Digest;
      Exp_Cli_VD     : SHA256_Digest;
      Cli_Fin_VD_384 : SHA512.SHA384_Digest := SHA512.Zero_Digest_384;
      Exp_Cli_VD_384 : SHA512.SHA384_Digest;
      Fin_Cons       : Natural := 0;
      Fin_Start_Pos  : Positive := 1;
      Ack_Buf        : Datagram_Buffer := [others => 0];
      Done_Buf       : Datagram_Buffer := [others => 0];
      W1             : Natural;
      St             : Status_Code;
   begin
      Out_HS_Ack := Empty_Datagram;
      Out_Done := Empty_Datagram;
      Packet_Bytes := 0;

      Parse_Protected_Handshake
        (Wire        => In_Handshake,
         Keys        => Conn.HS_Client_Keys,
         Largest_PN  => Conn.Largest_HS_PN,
         Has_Largest => Conn.Has_Recv_HS_PN,
         Result      => Parsed,
         Status      => St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      Packet_Bytes := Parsed.Packet_Bytes;
      if Parsed.Payload.Length = 0 then
         Encode_Connection_Close (Err_Protocol_Violation, Ack_Buf, 1, W1, St);
         if St = Ok and then W1 > 0 then
            Build_Protected_Handshake
              (Conn.Remote_CID, Conn.Local_CID, Conn.Next_HS_PN, 2,
               Ack_Buf (1 .. W1), Conn.HS_Server_Keys, Out_HS_Ack, St, Conn.Version);
            if St = Ok and then Conn.Next_HS_PN < Max_Packet_Number then
               Conn.Next_HS_PN := Conn.Next_HS_PN + 1;
            end if;
         end if;
         Status := Invalid_Header;
         return;
      end if;

      --  Scan all frames in Client Handshake packet before mutating state
      FPos := 1;
      while FPos <= Parsed.Payload.Length loop
         pragma Loop_Invariant
           (FPos >= 1
            and then FPos <= Parsed.Payload.Length
            and then (if Found_Fin then
                        Fin_Cons in 36 .. 52
                        and then Fin_Start_Pos <= Parsed.Payload.Length - Fin_Cons + 1));
         pragma Loop_Variant (Increases => FPos);
         declare
            F_Err : U64;
         begin
            Decode_Frame_Ex
              (Parsed.Payload.Data,
               FPos,
               Parsed.Payload.Length,
               F_Info,
               F_Cons,
               F_Err,
               St);
            if St /= Ok or else F_Cons = 0 then
               if F_Err /= Err_No_Error then
                  Encode_Connection_Close
                    (VarInt_Value'Min (F_Err, Max_VarInt), Ack_Buf, 1, W1, St);
                  if St = Ok and then W1 > 0 then
                     Build_Protected_Handshake
                       (Conn.Remote_CID, Conn.Local_CID, Conn.Next_HS_PN, 2,
                        Ack_Buf (1 .. W1), Conn.HS_Server_Keys, Out_HS_Ack, St,
                        Conn.Version);
                     if St = Ok and then Conn.Next_HS_PN < Max_Packet_Number then
                        Conn.Next_HS_PN := Conn.Next_HS_PN + 1;
                     end if;
                  end if;
                  Status := Invalid_Header;
                  return;
               end if;
               exit;
            end if;
            if not Is_Frame_Allowed_In_Space (F_Info.Kind, Handshake_Space)
              or else
                (F_Info.Kind = Ack_Frame
                 and then
                   (Conn.Next_HS_PN = 0
                    or else F_Info.Largest_Ack >= Conn.Next_HS_PN))
            then
               Encode_Connection_Close (Err_Protocol_Violation, Ack_Buf, 1, W1, St);
               if St = Ok and then W1 > 0 then
                  Build_Protected_Handshake
                    (Conn.Remote_CID, Conn.Local_CID, Conn.Next_HS_PN, 2,
                     Ack_Buf (1 .. W1), Conn.HS_Server_Keys, Out_HS_Ack, St,
                     Conn.Version);
                  if St = Ok and then Conn.Next_HS_PN < Max_Packet_Number then
                     Conn.Next_HS_PN := Conn.Next_HS_PN + 1;
                  end if;
               end if;
               Status := Invalid_Header;
               return;
            end if;
         end;
         if F_Info.Kind = Crypto_Frame and then F_Info.Data_Length > 0 then
            if Conn.Client_Auth_Requested then
               if HS.Srv_Transcript_End = 0 then
                  HS.Srv_Transcript_End := HS.Transcript_Len;
               end if;
               Record_Client_HS_Fragment
                 (HS,
                  HS.Srv_Transcript_End,
                  F_Info.Stream_Offset,
                  Parsed.Payload.Data
                    (F_Info.Data_Offset
                     .. F_Info.Data_Offset + F_Info.Data_Length - 1),
                  St);
               if St /= Ok then
                  Status := St;
                  return;
               end if;
            elsif not Found_Fin
              and then Conn.Negotiated_Cipher = AEAD_AES_256_GCM
              and then F_Info.Data_Length >= 52
            then
               Decode_Finished_384
                 (Buf         => Parsed.Payload.Data,
                  Offset      => F_Info.Data_Offset,
                  Limit       => F_Info.Data_Offset + F_Info.Data_Length - 1,
                  Verify_Data => Cli_Fin_VD_384,
                  Consumed    => Fin_Cons,
                  Status      => St);
               if St = Ok and then Fin_Cons = 52 then
                  Found_Fin     := True;
                  Fin_Start_Pos := F_Info.Data_Offset;
               end if;
            elsif not Found_Fin
              and then Conn.Negotiated_Cipher /= AEAD_AES_256_GCM
              and then F_Info.Data_Length >= 36
            then
               Decode_Finished
                 (Buf         => Parsed.Payload.Data,
                  Offset      => F_Info.Data_Offset,
                  Limit       => F_Info.Data_Offset + F_Info.Data_Length - 1,
                  Verify_Data => Cli_Fin_VD,
                  Consumed    => Fin_Cons,
                  Status      => St);
               if St = Ok and then Fin_Cons = 36 then
                  Found_Fin     := True;
                  Fin_Start_Pos := F_Info.Data_Offset;
               end if;
            end if;
         end if;
         exit when F_Cons > Parsed.Payload.Length - FPos;
         FPos := FPos + F_Cons;
      end loop;

      if not Conn.Has_Recv_HS_PN
        or else Parsed.Packet_Number > Conn.Largest_HS_PN
      then
         Conn.Largest_HS_PN := Parsed.Packet_Number;
         Conn.Has_Recv_HS_PN := True;
      end if;

      --  Optional mTLS path: reassemble & verify Client Certificate + CertificateVerify + Finished
      if Conn.Client_Auth_Requested then
         declare
            Base        : constant Transcript_Length := HS.Srv_Transcript_End;
            Contig_Cli  : constant Transcript_Length :=
              Contiguous_From_Zero (HS.Cli_HS_Ranges);
            Fin_Need    : constant Positive :=
              (if Conn.Negotiated_Cipher = AEAD_AES_256_GCM then 52 else 36);
            Cert_Msg_L  : Natural;
            Leaf_Off    : Positive;
            Leaf_Len    : Natural;
            CV_Msg_L    : Natural;
            Sig_Alg     : U16;
            Sig_Off     : Positive;
            Sig_Len     : Natural;
            CCV_Cons    : Natural;
            Fin_Off     : Positive;
            Cert_OK     : Boolean;
         begin
            if Contig_Cli = 0 then
               --  Pure ACK frame on Handshake space: stay in QUIC_Handshake
               Status := Invalid_Header;
               return;
            end if;
            if Base > Max_Transcript_Size - Contig_Cli then
               Status := Buffer_Too_Small;
               return;
            end if;

            --  Peek Certificate + CertificateVerify headers to see if full flight arrived yet
            if Contig_Cli < 8 then
               Encode_Ack (Conn.Largest_HS_PN, 0, 0, Ack_Buf, 1, W1, St);
               if St = Ok then
                  Build_Protected_Handshake
                    (Conn.Remote_CID, Conn.Local_CID, Conn.Next_HS_PN, 2,
                     Ack_Buf (1 .. W1), Conn.HS_Server_Keys, Out_HS_Ack, St, Conn.Version);
                  if St = Ok and then Conn.Next_HS_PN < Max_Packet_Number then
                     Conn.Next_HS_PN := Conn.Next_HS_PN + 1;
                  end if;
               end if;
               Status := Ok;
               return;
            end if;

            declare
               C_Start : constant Positive := Base + 1;
               C_Body  : Natural;
            begin
               if HS.Transcript (C_Start) /= HS_Certificate then
                  Status := Auth_Failed;
                  return;
               end if;
               C_Body :=
                 Natural (HS.Transcript (C_Start + 1)) * 65536
                 + Natural (HS.Transcript (C_Start + 2)) * 256
                 + Natural (HS.Transcript (C_Start + 3));
               if C_Body = 4 then
                  --  Empty client Certificate (client refused mTLS): reject immediately!
                  Status := Auth_Failed;
                  return;
               end if;
               if C_Body > Max_Transcript_Size - Base - 32 then
                  Status := Auth_Failed;
                  return;
               end if;
               if Contig_Cli < 4 + C_Body + 4 then
                  --  Multi-packet client Certificate still arriving: ACK and wait!
                  Encode_Ack (Conn.Largest_HS_PN, 0, 0, Ack_Buf, 1, W1, St);
                  if St = Ok then
                     Build_Protected_Handshake
                       (Conn.Remote_CID, Conn.Local_CID, Conn.Next_HS_PN, 2,
                        Ack_Buf (1 .. W1), Conn.HS_Server_Keys, Out_HS_Ack, St, Conn.Version);
                     if St = Ok and then Conn.Next_HS_PN < Max_Packet_Number then
                        Conn.Next_HS_PN := Conn.Next_HS_PN + 1;
                     end if;
                  end if;
                  Status := Ok;
                  return;
               end if;
               declare
                  CV_Start : constant Positive := C_Start + 4 + C_Body;
                  CV_Body  : constant Natural :=
                    Natural (HS.Transcript (CV_Start + 1)) * 65536
                    + Natural (HS.Transcript (CV_Start + 2)) * 256
                    + Natural (HS.Transcript (CV_Start + 3));
               begin
                  if CV_Body > Max_Transcript_Size - Base - 4 - C_Body - Fin_Need then
                     Status := Auth_Failed;
                     return;
                  end if;
                  if Contig_Cli < 4 + C_Body + 4 + CV_Body + Fin_Need then
                     Encode_Ack (Conn.Largest_HS_PN, 0, 0, Ack_Buf, 1, W1, St);
                     if St = Ok then
                        Build_Protected_Handshake
                          (Conn.Remote_CID, Conn.Local_CID, Conn.Next_HS_PN, 2,
                           Ack_Buf (1 .. W1), Conn.HS_Server_Keys, Out_HS_Ack, St, Conn.Version);
                        if St = Ok and then Conn.Next_HS_PN < Max_Packet_Number then
                           Conn.Next_HS_PN := Conn.Next_HS_PN + 1;
                        end if;
                     end if;
                     Status := Ok;
                     return;
                  end if;
               end;
            end;

            Decode_Client_Cert_Flight
              (Buf          => HS.Transcript,
               Offset       => Base + 1,
               Limit        => Base + Contig_Cli,
               Cert_Msg_Len => Cert_Msg_L,
               Leaf_Offset  => Leaf_Off,
               Leaf_Len     => Leaf_Len,
               CV_Msg_Len   => CV_Msg_L,
               Sig_Alg      => Sig_Alg,
               Sig_Offset   => Sig_Off,
               Sig_Len      => Sig_Len,
               Consumed     => CCV_Cons,
               Status       => St);
            if St /= Ok
              or else Leaf_Len = 0
              or else Leaf_Off <= Base
              or else CV_Msg_L = 0
              or else Cert_Msg_L > Max_Transcript_Size
              or else Client_CA_DER'Length = 0
              or else CCV_Cons > Contig_Cli - Fin_Need
            then
               Status := Auth_Failed;
               return;
            end if;

            --  Verify Client X.509 Chain against Client_CA_DER + CertificateVerify over Transcript||Cert
            if Conn.Negotiated_Cipher = AEAD_AES_256_GCM then
               declare
                  CV_In384 : constant Cert_Verify_Input_384 :=
                    Build_Client_Cert_Verify_Input_384
                      (SHA512.Hash_384 (HS.Transcript (1 .. Base + Cert_Msg_L)));
               begin
                  Cert_OK := Verify_Client_Cert_And_Sig
                    (CA_DER       => Client_CA_DER,
                     Cli_Cert_DER => HS.Transcript (Base + 1 .. Base + Cert_Msg_L),
                     Sig_Alg      => Sig_Alg,
                     CV_Msg       => CV_In384,
                     Sig_Bytes    => HS.Transcript (Sig_Off .. Sig_Off + Sig_Len - 1));
               end;
            else
               declare
                  CV_In256 : constant Cert_Verify_Input :=
                    Build_Client_Cert_Verify_Input
                      (Hash (HS.Transcript (1 .. Base + Cert_Msg_L)));
               begin
                  Cert_OK := Verify_Client_Cert_And_Sig
                    (CA_DER       => Client_CA_DER,
                     Cli_Cert_DER => HS.Transcript (Base + 1 .. Base + Cert_Msg_L),
                     Sig_Alg      => Sig_Alg,
                     CV_Msg       => CV_In256,
                     Sig_Bytes    => HS.Transcript (Sig_Off .. Sig_Off + Sig_Len - 1));
               end;
            end if;

            if not Cert_OK then
               Status := Auth_Failed;
               return;
            end if;

            HS.Transcript_Len := Base + CCV_Cons;
            Fin_Off           := Base + CCV_Cons + 1;
            if Conn.Negotiated_Cipher = AEAD_AES_256_GCM then
               if HS.Transcript (Fin_Off) /= HS_Finished
                 or else HS.Transcript (Fin_Off + 1) /= 0
                 or else HS.Transcript (Fin_Off + 2) /= 0
                 or else HS.Transcript (Fin_Off + 3) /= 48
               then
                  Status := Auth_Failed;
                  return;
               end if;
               for I in 1 .. 48 loop
                  Cli_Fin_VD_384 (I) := HS.Transcript (Fin_Off + 3 + I);
               end loop;
               Exp_Cli_VD_384 :=
                 Compute_Finished_Verify_Data_384
                   (Conn.HS_Client_Keys.Secret_384,
                    SHA512.Hash_384 (HS.Transcript (1 .. HS.Transcript_Len)));
               if not Digests_384_Equal_CT (Cli_Fin_VD_384, Exp_Cli_VD_384) then
                  Status := Auth_Failed;
                  return;
               end if;
               HS.Transcript_Len     := HS.Transcript_Len + 52;
               Conn.Full_HS_Hash_384 :=
                 SHA512.Hash_384 (HS.Transcript (1 .. HS.Transcript_Len));
            else
               if HS.Transcript (Fin_Off) /= HS_Finished
                 or else HS.Transcript (Fin_Off + 1) /= 0
                 or else HS.Transcript (Fin_Off + 2) /= 0
                 or else HS.Transcript (Fin_Off + 3) /= 32
               then
                  Status := Auth_Failed;
                  return;
               end if;
               for I in 1 .. 32 loop
                  Cli_Fin_VD (I) := HS.Transcript (Fin_Off + 3 + I);
               end loop;
               Exp_Cli_VD :=
                 Compute_Finished_Verify_Data
                   (Conn.HS_Client_Keys.Secret,
                    Hash (HS.Transcript (1 .. HS.Transcript_Len)));
               if not Digests_Equal_CT (Cli_Fin_VD, Exp_Cli_VD) then
                  Status := Auth_Failed;
                  return;
               end if;
               HS.Transcript_Len := HS.Transcript_Len + 36;
               Conn.Full_HS_Hash := Hash (HS.Transcript (1 .. HS.Transcript_Len));
            end if;
            Conn.Has_Full_HS_Hash := True;
         end;

      else
         if not Found_Fin then
            Status := Invalid_Header;
            return;
         end if;

         if Conn.Negotiated_Cipher = AEAD_AES_256_GCM then
            Exp_Cli_VD_384 :=
              Compute_Finished_Verify_Data_384
                (Traffic_Secret  => Conn.HS_Client_Keys.Secret_384,
                 Transcript_Hash =>
                   SHA512.Hash_384 (HS.Transcript (1 .. HS.Transcript_Len)));
            if not Digests_384_Equal_CT (Cli_Fin_VD_384, Exp_Cli_VD_384) then
               Status := Auth_Failed;
               return;
            end if;
         else
            Exp_Cli_VD :=
              Compute_Finished_Verify_Data
                (Traffic_Secret  => Conn.HS_Client_Keys.Secret,
                 Transcript_Hash =>
                   Hash (HS.Transcript (1 .. HS.Transcript_Len)));
            if not Digests_Equal_CT (Cli_Fin_VD, Exp_Cli_VD) then
               Status := Auth_Failed;
               return;
            end if;
         end if;

         Append_Transcript
           (HS,
            Parsed.Payload.Data
              (Fin_Start_Pos .. Fin_Start_Pos + Fin_Cons - 1),
            St);
         if St /= Ok then
            Status := St;
            return;
         end if;
         if Conn.Negotiated_Cipher = AEAD_AES_256_GCM then
            Conn.Full_HS_Hash_384 :=
              SHA512.Hash_384 (HS.Transcript (1 .. HS.Transcript_Len));
         else
            Conn.Full_HS_Hash := Hash (HS.Transcript (1 .. HS.Transcript_Len));
         end if;
         Conn.Has_Full_HS_Hash := True;
      end if;

      --  Emit Handshake ACK for client's Handshake packet
      Encode_Ack (Conn.Largest_HS_PN, 0, 0, Ack_Buf, 1, W1, St);
      if St = Ok then
         Build_Protected_Handshake
           (DCID         => Conn.Remote_CID,
            SCID         => Conn.Local_CID,
            PN           => Conn.Next_HS_PN,
            PN_Len       => 2,
            Plain_Frames => Ack_Buf (1 .. W1),
            Keys         => Conn.HS_Server_Keys,
            Out_Packet   => Out_HS_Ack,
            Status       => St,
            Version      => Conn.Version);
         if St = Ok and then Conn.Next_HS_PN < Max_Packet_Number then
            Conn.Next_HS_PN := Conn.Next_HS_PN + 1;
         end if;
      end if;

      --  Emit 1-RTT HANDSHAKE_DONE frame (RFC 9000 Section 19.20)
      if Emit_Done_Pkt then
         Encode_Handshake_Done (Done_Buf, 1, W1, St);
         if St = Ok then
            Build_Protected_Short
              (DCID         => Conn.Remote_CID,
               Spin_Bit     => False,
               Key_Phase    => False,
               PN           => Conn.Next_App_PN,
               PN_Len       => 2,
               Plain_Frames => Done_Buf (1 .. W1),
               Keys         => Conn.App_Server_Keys,
               Out_Packet   => Out_Done,
               Status       => St);
            if St = Ok then
               if Conn.Next_App_PN > Conn.Rec.Last_Sent_PN then
                  Conn.Rec.Last_Sent_PN := Conn.Next_App_PN;
               end if;
               if Conn.Next_App_PN < Max_Packet_Number then
                  Conn.Next_App_PN := Conn.Next_App_PN + 1;
               end if;
            end if;
         end if;
      end if;

      Conn.Peer_Data := From_Endpoint (Peer);
      Conn.Address_Validated := True;
      Conn.State := QUIC_Established;
      Status := Ok;
   end Server_Process_Client_Handshake_Ex;

   function Decode_Ack_Delay_Ms
     (Raw_Ack_Delay    : VarInt_Value;
      Ack_Delay_Exp    : U64;
      Max_Ack_Delay_Ms : U64) return U64
   with Post => Decode_Ack_Delay_Ms'Result <= Max_RTT_Ms
   is
      Shift  : constant Natural :=
        Natural (U64'Min (Protocol_Max_Ack_Delay_Exponent, Ack_Delay_Exp));
      Cap_Ms : constant U64 :=
        U64'Min (Max_RTT_Ms, U64'Min (Max_Ack_Delay_Ms, 600_000));
      Cap_Us : constant U64 := Cap_Ms * 1000;
      Mul    : constant U64 := U64 (2) ** Shift;
      Us     : U64;
   begin
      if Cap_Ms = 0 or else Raw_Ack_Delay = 0 then
         return 0;
      end if;
      if Raw_Ack_Delay >= Cap_Us / Mul + 1 then
         return Cap_Ms;
      end if;
      Us := Raw_Ack_Delay * Mul;
      return U64'Min (Cap_Ms, Us / 1000);
   end Decode_Ack_Delay_Ms;

   procedure Process_1RTT_Ack
     (Streams             : in out Stream_Manager;
      Pool                : in out Stream_Buf_Pool;
      Rec                 : in out Recovery_Context;
      ECN_Capable_Tx      : in out Boolean;
      ECN_Validated       : in out Boolean;
      Current_PLPMTU      : in out Natural;
      MTU_Probe_Stage     : in out Natural;
      MTU_Probe_In_Flight : in out Boolean;
      F_Info              : Frame_Info;
      Ack_Delay_Exp       : U64;
      Max_Ack_Delay_Ms    : U64;
      Now_Ms              : U64;
      Ack_Scratch         : in out Compact_Ack_Array)
   with
     Pre  => Is_Valid_Manager (Streams)
       and then Is_Valid_Pool (Pool)
       and then F_Info.Kind = Ack_Frame,
     Post => Is_Valid_Manager (Streams)
       and then Is_Valid_Pool (Pool)
   is
      N_Events     : Track_Count;
      Ack_Delay_Ms : constant U64 :=
        Decode_Ack_Delay_Ms
          (F_Info.Ack_Delay, Ack_Delay_Exp, Max_Ack_Delay_Ms);
   begin
      On_Multi_Ack_Compact_Into
        (Ctx             => Rec,
         Largest_Acked   => F_Info.Largest_Ack,
         First_Ack_Range => F_Info.First_Ack_Range,
         Extra_Ranges    => F_Info.Extra_Ranges,
         Extra_Count     => F_Info.Extra_Range_Count,
         Ack_Delay_Ms    => Ack_Delay_Ms,
         Now_Ms          => Now_Ms,
         Events          => Ack_Scratch,
         Event_Count     => N_Events);

      if F_Info.Has_ECN then
         if F_Info.ECN_ECT0 = 0
           and then F_Info.ECN_ECT1 = 0
           and then F_Info.ECN_CE = 0
         then
            ECN_Capable_Tx := False;
         else
            ECN_Validated := True;
            if F_Info.ECN_CE > Rec.Last_Peer_CE_Count then
               On_ECN_CE_Event (Rec, F_Info.ECN_CE, F_Info.Largest_Ack);
            end if;
         end if;
      end if;

      for K in 1 .. N_Events loop
         pragma Loop_Invariant
           (Is_Valid_Manager (Streams) and then Is_Valid_Pool (Pool));
         if not Ack_Scratch (K).Is_Lost then
            if Ack_Scratch (K).Is_MTU_Probe then
               MTU_Probe_In_Flight := False;
               if Natural (Ack_Scratch (K).Size_Bytes) > Current_PLPMTU then
                  Current_PLPMTU := Positive (Ack_Scratch (K).Size_Bytes);
               end if;
               MTU_Probe_Stage := 2;
            elsif Ack_Scratch (K).Has_Stream then
               Mark_Tx_Acked
                 (Streams,
                  Pool,
                  Ack_Scratch (K).Stream_ID,
                  Ack_Scratch (K).Stream_Offset,
                  Ack_Scratch (K).Stream_Len,
                  Ack_Scratch (K).Stream_Fin);
            end if;
         else
            if Ack_Scratch (K).Is_MTU_Probe then
               MTU_Probe_In_Flight := False;
               MTU_Probe_Stage := 2;
               MTU_Probe_Stage := (if MTU_Probe_Stage = 0 then 1 else 2);
            elsif Ack_Scratch (K).Has_Stream then
               Queue_Retransmit
                 (Streams,
                  Ack_Scratch (K).Stream_ID,
                  Ack_Scratch (K).Stream_Offset,
                  Ack_Scratch (K).Stream_Len,
                  Ack_Scratch (K).Stream_Fin);
            end if;
         end if;
      end loop;
   end Process_1RTT_Ack;

   procedure Process_1RTT_Stream
     (Streams            : in out Stream_Manager;
      Pool               : in out Stream_Buf_Pool;
      Is_Server          : Boolean;
      Payload            : Byte_Array;
      Payload_Len        : Natural;
      F_Info             : Frame_Info;
      Total_Stream_Rx    : in out U64;
      Max_Data_Limit     : in out VarInt_Value;
      Events             : in out App_Packet_Events;
      Stop_Loop          : out Boolean;
      Check_Backpressure : Boolean := False;
      Reserved_Small     : in out Natural;
      Reserved_Large     : in out Natural;
      Deferred           : out Boolean)
   with
     Pre  =>
       Is_Valid_Manager (Streams)
       and then Is_Valid_Pool (Pool)
       and then Payload'First = 1
       and then Payload'Last >= Payload_Len
       and then Payload_Len <= Max_Datagram_Size
       and then F_Info.Kind = Stream_Frame
       and then
         (if F_Info.Data_Length > 0
          then
            F_Info.Data_Offset >= 1
            and then F_Info.Data_Offset <= Payload_Len
            and then
              F_Info.Data_Length <= Payload_Len - F_Info.Data_Offset + 1),
     Post => Is_Valid_Manager (Streams) and then Is_Valid_Pool (Pool)
   is
      S_Idx       : Stream_Index;
      S_St        : Status_Code;
      Direct_Hit  : Boolean := False;
      Pop_Off     : VarInt_Value;
      Pop_Len     : Natural;
      Pop_Fin     : Boolean;
      Got_Any     : Boolean;
      Can_Accept  : Boolean;
      Pending_Stm : Natural := 0;
      Pending_Tot : Natural := 0;
   begin
      Stop_Loop := False;
      Deferred := False;

      for K in 1 .. Events.Stream_Count loop
         pragma Loop_Invariant
           (Pending_Stm <= Natural (K - 1) * (Max_Datagram_Size + 11)
            and then Pending_Tot <= Natural (K - 1) * (Max_Datagram_Size + 11));
         declare
            Pref : constant Natural :=
              (if Events.Streams (K).Stream_Offset = 0 then 11 else 0);
            DLen : constant Natural :=
              Natural'Min (Events.Streams (K).Data.Length, Max_Datagram_Size);
         begin
            Pending_Tot := Pending_Tot + DLen + Pref;
            if Events.Streams (K).Stream_ID = F_Info.Stream_ID then
               Pending_Stm := Pending_Stm + DLen + Pref;
            end if;
         end;
      end loop;

      if Check_Backpressure
        and then Is_Server
        and then F_Info.Data_Length <= Stream_Buffer_Size
      then
         Check_Reserve_Echo_Tx
           (M                  => Streams,
            Pool               => Pool,
            Stream_ID          => F_Info.Stream_ID,
            Data_Len           => F_Info.Data_Length,
            Reserved_Small     => Reserved_Small,
            Reserved_Large     => Reserved_Large,
            Allowed            => Can_Accept,
            Pending_For_Stream => Pending_Stm,
            Pending_Conn_Tx    => Pending_Tot);
         if not Can_Accept then
            Deferred := True;
            return;
         end if;
      end if;

      if F_Info.Data_Length <= Stream_Buffer_Size then
         if F_Info.Data_Length > 0
           and then Events.Stream_Count < Max_Streams_Per_Packet
         then
            Receive_Data_Direct
              (M          => Streams,
               Pool       => Pool,
               Stream_ID  => F_Info.Stream_ID,
               Offset     => F_Info.Stream_Offset,
               Data       =>
                 Payload
                   (F_Info.Data_Offset
                    .. F_Info.Data_Offset + F_Info.Data_Length - 1),
               Is_Fin     => F_Info.Is_Fin,
               Idx        => S_Idx,
               Direct_Hit => Direct_Hit,
               Status     => S_St,
               Is_Server  => Is_Server);
         elsif F_Info.Data_Length > 0 then
            Receive_Data
              (M         => Streams,
               Pool      => Pool,
               Stream_ID => F_Info.Stream_ID,
               Offset    => F_Info.Stream_Offset,
               Data      =>
                 Payload
                   (F_Info.Data_Offset
                    .. F_Info.Data_Offset + F_Info.Data_Length - 1),
               Is_Fin    => F_Info.Is_Fin,
               Idx       => S_Idx,
               Status    => S_St,
               Is_Server => Is_Server);
         else
            declare
               Empty_Slice : constant Byte_Array (1 .. 0) := [others => 0];
            begin
               Receive_Data
                 (M         => Streams,
                  Pool      => Pool,
                  Stream_ID => F_Info.Stream_ID,
                  Offset    => F_Info.Stream_Offset,
                  Data      => Empty_Slice,
                  Is_Fin    => F_Info.Is_Fin,
                  Idx       => S_Idx,
                  Status    => S_St,
                  Is_Server => Is_Server);
            end;
         end if;

         if S_St /= Ok and then Streams.Last_Proto_Error /= Err_No_Error then
            Events.Got_Proto_Error := True;
            Events.Proto_Error := Streams.Last_Proto_Error;
            Stop_Loop := True;
            return;
         end if;

         if S_St /= Ok then
            Deferred := True;
            return;
         end if;

         Events.Need_Ack := True;
         if Total_Stream_Rx <= U64'Last - U64 (F_Info.Data_Length) then
            Total_Stream_Rx := Total_Stream_Rx + U64 (F_Info.Data_Length);
         end if;
         if Total_Stream_Rx >= Max_Data_Limit / 2
           and then Max_Data_Limit <= Max_VarInt / 2
         then
            Max_Data_Limit := Max_Data_Limit * 2;
            Events.Need_Max_Data := True;
         end if;

         if S_St = Ok then
            if Direct_Hit
              and then Events.Stream_Count < Max_Streams_Per_Packet
              and then F_Info.Data_Length > 0
              and then F_Info.Data_Length <= Max_Datagram_Size
            then
               declare
                  E_Idx : constant Stream_Chunk_Index :=
                    Events.Stream_Count + 1;
                  DLen  : constant Positive := F_Info.Data_Length;
               begin
                  Events.Streams (E_Idx).Data.Data (1 .. DLen) :=
                    Payload
                      (F_Info.Data_Offset .. F_Info.Data_Offset + DLen - 1);
                  Events.Stream_Count := E_Idx;
                  Events.Streams (E_Idx).Stream_ID := F_Info.Stream_ID;
                  Events.Streams (E_Idx).Stream_Offset := F_Info.Stream_Offset;
                  Events.Streams (E_Idx).Is_Fin := F_Info.Is_Fin;
                  Events.Streams (E_Idx).Data.Length := DLen;
               end;
               return;
            end if;

            for Drain in 1 .. 4 loop
               pragma
                 Loop_Invariant
                   (Is_Valid_Manager (Streams)
                    and then Is_Valid_Pool (Pool)
                    and then Streams.Streams (S_Idx).State /= Unused
                    and then Pending_Stm <= Natural (Events.Stream_Count) * (Max_Datagram_Size + 11)
                    and then Pending_Tot <= Natural (Events.Stream_Count) * (Max_Datagram_Size + 11));
               exit when Events.Stream_Count = Max_Streams_Per_Packet;
               exit when
                 Check_Backpressure
                 and then Is_Server
                 and then not Can_Queue_Echo_Slot
                   (M                  => Streams,
                    Pool               => Pool,
                    Idx                => S_Idx,
                    Add_Len            => 1400,
                    Pending_For_Stream => Pending_Stm,
                    Pending_Conn_Tx    => Pending_Tot,
                    Reserved_Small     => (if Reserved_Small > 1 then Reserved_Small - 1 else 0),
                    Reserved_Large     => (if Reserved_Large > 1 then Reserved_Large - 1 else 0));
               declare
                  E_Idx : constant Stream_Chunk_Index :=
                    Events.Stream_Count + 1;
               begin
                  Pop_Contiguous_Rx_Into
                    (Streams,
                     Pool,
                     S_Idx,
                     1400,
                     Pop_Off,
                     Events.Streams (E_Idx).Data.Data,
                     Pop_Len,
                     Pop_Fin,
                     Got_Any);
                  exit when not Got_Any;
                  Events.Stream_Count := E_Idx;
                  Events.Streams (E_Idx).Stream_ID := F_Info.Stream_ID;
                  Events.Streams (E_Idx).Stream_Offset := Pop_Off;
                  Events.Streams (E_Idx).Is_Fin := Pop_Fin;
                  Events.Streams (E_Idx).Data.Length := Pop_Len;
                  declare
                     Pref : constant Natural := (if Pop_Off = 0 then 11 else 0);
                     Add  : constant Natural :=
                       Natural'Min (Pop_Len, Max_Datagram_Size) + Pref;
                  begin
                     Pending_Stm := Pending_Stm + Add;
                     Pending_Tot := Pending_Tot + Add;
                  end;
               end;
               exit when Pop_Fin;
            end loop;
         end if;
      end if;
   end Process_1RTT_Stream;

   procedure Process_1RTT_Control_Frame
     (Streams   : in out Stream_Manager;
      Pool      : in out Stream_Buf_Pool;
      Is_Server : Boolean;
      F_Info    : Frame_Info;
      Events    : in out App_Packet_Events;
      Stop_Loop : out Boolean)
   with
     Pre  => Is_Valid_Manager (Streams) and then Is_Valid_Pool (Pool),
     Post => Is_Valid_Manager (Streams) and then Is_Valid_Pool (Pool)
   is
      St : Status_Code;
   begin
      Stop_Loop := False;
      case F_Info.Kind is
         when Reset_Stream_Frame                     =>
            Events.Need_Ack := True;
            Handle_Reset_Stream
              (Streams,
               Pool,
               F_Info.Stream_ID,
               F_Info.Error_Code,
               F_Info.Frame_Value,
               Is_Server,
               St);
            if St /= Ok and then Streams.Last_Proto_Error /= Err_No_Error then
               Events.Got_Proto_Error := True;
               Events.Proto_Error := Streams.Last_Proto_Error;
               Stop_Loop := True;
            end if;

         when Stop_Sending_Frame                     =>
            Events.Need_Ack := True;
            Handle_Stop_Sending
              (Streams,
               Pool,
               F_Info.Stream_ID,
               F_Info.Error_Code,
               Is_Server,
               St);
            if St /= Ok and then Streams.Last_Proto_Error /= Err_No_Error then
               Events.Got_Proto_Error := True;
               Events.Proto_Error := Streams.Last_Proto_Error;
               Stop_Loop := True;
            end if;

         when Max_Data_Frame                         =>
            Events.Need_Ack := True;
            Update_Max_Data (Streams, F_Info.Frame_Value);

         when Max_Stream_Data_Frame                  =>
            Events.Need_Ack := True;
            Update_Max_Stream_Data_By_ID
              (Streams, F_Info.Stream_ID, F_Info.Frame_Value, Is_Server, St);
            if St /= Ok and then Streams.Last_Proto_Error /= Err_No_Error then
               Events.Got_Proto_Error := True;
               Events.Proto_Error := Streams.Last_Proto_Error;
               Stop_Loop := True;
            end if;

         when Max_Streams_Bidi_Frame                 =>
            Events.Need_Ack := True;
            if F_Info.Frame_Value > Protocol_Max_Streams then
               Events.Got_Proto_Error := True;
               Events.Proto_Error := Err_Frame_Encoding_Error;
               Stop_Loop := True;
               return;
            end if;
            Update_Max_Streams
              (Streams, Is_Bidi => True, New_Max => F_Info.Frame_Value);

         when Max_Streams_Uni_Frame                  =>
            Events.Need_Ack := True;
            if F_Info.Frame_Value > Protocol_Max_Streams then
               Events.Got_Proto_Error := True;
               Events.Proto_Error := Err_Frame_Encoding_Error;
               Stop_Loop := True;
               return;
            end if;
            Update_Max_Streams
              (Streams, Is_Bidi => False, New_Max => F_Info.Frame_Value);

         when Handshake_Done_Frame | New_Token_Frame =>
            if Is_Server then
               Events.Got_Proto_Error := True;
               Events.Proto_Error := Err_Protocol_Violation;
               Stop_Loop := True;
            else
               Events.Need_Ack := True;
            end if;

         when Data_Blocked_Frame
            | Stream_Data_Blocked_Frame
            | Streams_Blocked_Bidi_Frame
            | Streams_Blocked_Uni_Frame
            | New_CID_Frame
            | Retire_CID_Frame
            | Crypto_Frame
            | Ping_Frame
            | Ignored_Frame                          =>
            Events.Need_Ack := True;

         when others                                 =>
            null;
      end case;
   end Process_1RTT_Control_Frame;

   procedure Check_Key_Update
     (Conn      : QUIC_Connection;
      Parsed    : Parsed_Short;
      Events    : in out App_Packet_Events;
      Key_Valid : out Boolean)
   with
     Pre => Conn.Active and then Conn.State = QUIC_Established,
     Post => Events.Stream_Count = Events.Stream_Count'Old
       and then Events.Has_Datagram = Events.Has_Datagram'Old
       and then Events.Need_Ack = Events.Need_Ack'Old
   is
   begin
      Key_Valid := True;
      if Parsed.Header.Key_Phase = Conn.Current_Key_Phase then
         Key_Valid := False;
         return;
      end if;
      --  RFC 9001 Section 6.2: reject second update before prior phase acked, or older PN
      if Conn.Key_Update_Pending
        or else
          (Conn.Has_Recv_App_PN
           and then Parsed.Packet_Number <= Conn.Largest_App_PN)
      then
         Events.Got_Proto_Error := True;
         Events.Proto_Error := Err_Key_Update_Error;
         Key_Valid := False;
         return;
      end if;
   end Check_Key_Update;

   procedure Apply_Key_Update
     (Conn   : in out QUIC_Connection;
      Parsed : Parsed_Short;
      Events : in out App_Packet_Events)
   with
     Pre  => Conn.Active and then Conn.State = QUIC_Established,
     Post =>
       Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then Conn.Local_CID = Conn'Old.Local_CID
       and then Conn.Has_Alt_CID = Conn'Old.Has_Alt_CID
       and then Conn.Alt_CID = Conn'Old.Alt_CID
   is
   begin
      Conn.App_Client_Keys := Conn.App_Client_Next_Keys;
      Conn.App_Server_Keys := Conn.App_Server_Next_Keys;
      Conn.Current_Key_Phase := Parsed.Header.Key_Phase;
      Derive_Next_App_Keys (Conn.App_Client_Keys, Conn.App_Client_Next_Keys);
      Derive_Next_App_Keys (Conn.App_Server_Keys, Conn.App_Server_Next_Keys);
      Conn.AEAD_Enc_Count := 0;
      Conn.Key_Update_Pending := True;
      Conn.Key_Update_Min_PN := Conn.Next_App_PN;
      Events.Key_Updated := True;
   end Apply_Key_Update;

   procedure Process_1RTT_CID_Frame
     (Local_CID_Limit : U64;
      Issued_CID_Seq  : U64;
      Peer_CID_Count  : in out U64;
      Alt_CID         : in out Connection_ID;
      Has_Alt_CID     : in out Boolean;
      Extra_CIDs      : in out Local_CID_Pool;
      F_Info          : Frame_Info;
      Events          : in out App_Packet_Events;
      Stop_Loop       : out Boolean)
   is
      Active_Lim : constant U64 := U64'Max (2, Local_CID_Limit);
   begin
      Stop_Loop := False;
      if F_Info.Kind = New_CID_Frame then
         Events.Need_Ack := True;
         if F_Info.CID_Seq >= F_Info.Frame_Value
           and then (F_Info.CID_Seq - F_Info.Frame_Value) >= Active_Lim
         then
            Events.Got_Proto_Error := True;
            Events.Proto_Error := Err_Connection_ID_Limit_Err;
            Stop_Loop := True;
         elsif F_Info.CID_Seq >= Peer_CID_Count then
            Peer_CID_Count := F_Info.CID_Seq + 1;
         end if;
      elsif F_Info.Kind = Retire_CID_Frame then
         Events.Need_Ack := True;
         if F_Info.Frame_Value > Issued_CID_Seq then
            Events.Got_Proto_Error := True;
            Events.Proto_Error := Err_Protocol_Violation;
            Stop_Loop := True;
         else
            if Has_Alt_CID and then F_Info.Frame_Value = 1 then
               Has_Alt_CID := False;
               Alt_CID := Empty_CID;
            end if;
            for K in Extra_CID_Index loop
               pragma Loop_Invariant (True);
               if Extra_CIDs (K).Active
                 and then Extra_CIDs (K).Seq = F_Info.Frame_Value
               then
                  Extra_CIDs (K) := Empty_CID_Slot;
               end if;
            end loop;
         end if;
      end if;
   end Process_1RTT_CID_Frame;

   procedure Server_Process_1RTT_Packet_Fast
     (Conn        : in out QUIC_Connection;
      Pool        : in out Stream_Buf_Pool;
      From_Peer   : Endpoint;
      In_Packet   : Datagram;
      Parsed      : in out Parsed_Short;
      Ack_Scratch : in out Compact_Ack_Array;
      Events      : in out App_Packet_Events;
      Status      : out Status_Code;
      Now_Ms      : U64 := 0)
   is
      Recv_Keys       : constant QUIC_Keys :=
        (if Conn.Is_Server
         then Conn.App_Client_Keys
         else Conn.App_Server_Keys);
      Next_Keys       : constant QUIC_Keys :=
        (if Conn.Is_Server
         then Conn.App_Client_Next_Keys
         else Conn.App_Server_Next_Keys);
      Integ_Limit     : constant U64 :=
        (if Conn.Negotiated_Cipher = AEAD_ChaCha20_Poly1305
         then Protocol_ChaCha_Integ_Limit
         else Protocol_AES_GCM_Integ_Limit);
      F_Info          : Frame_Info;
      F_Cons          : Natural;
      F_Err           : U64;
      FPos            : Positive;
      Key_Valid       : Boolean;
      Used_Next_Keys  : Boolean := False;
      Stop_Loop       : Boolean;
      Reserved_Small  : Natural := 0;
      Reserved_Large  : Natural := 0;
      Frame_Deferred  : Boolean;
      Stream_Deferred : Boolean := False;
      St              : Status_Code;
   begin
      Events.Stream_Count := 0;
      Events.Need_Ack := False;
      Events.Got_Close := False;
      Events.Got_Proto_Error := False;
      Events.Proto_Error := Err_No_Error;
      Events.Got_Path_Challenge := False;
      Events.Need_Path_Challenge := False;
      Events.Need_Max_Data := False;
      Events.Key_Updated := False;
      Events.Replay_Dropped := False;
      Events.Has_Datagram := False;
      Events.Datagram_Data.Length := 0;

      Parse_Protected_Short_Into
        (Wire                    => In_Packet,
         Expected_DCID_Len       => Conn.Local_CID.Length,
         Keys                    => Recv_Keys,
         Largest_PN              => Conn.Largest_App_PN,
         Has_Largest             => Conn.Has_Recv_App_PN,
         Result                  => Parsed,
         Status                  => St,
         Allow_Greased_Fixed_Bit => Conn.Local_Params.Grease_QUIC_Bit);

      --  RFC 9001 Section 6: If decryption failed, try next-generation Key Update keys
      if St = Auth_Failed then
         Parse_Protected_Short_Into
           (Wire                    => In_Packet,
            Expected_DCID_Len       => Conn.Local_CID.Length,
            Keys                    => Next_Keys,
            Largest_PN              => Conn.Largest_App_PN,
            Has_Largest             => Conn.Has_Recv_App_PN,
            Result                  => Parsed,
            Status                  => St,
            Allow_Greased_Fixed_Bit => Conn.Local_Params.Grease_QUIC_Bit);
         if St = Ok then
            Check_Key_Update (Conn, Parsed, Events, Key_Valid);
            if not Key_Valid then
               if Events.Got_Proto_Error then
                  Status := Ok;
                  return;
               end if;
               St := Auth_Failed;
            else
               Used_Next_Keys := True;
            end if;
         end if;
      end if;

      if St /= Ok then
         if St = Auth_Failed then
            Conn.AEAD_Dec_Fail_Count :=
              Saturating_Add (Conn.AEAD_Dec_Fail_Count, 1);
            if Conn.AEAD_Dec_Fail_Count >= Integ_Limit then
               Events.Got_Proto_Error := True;
               Events.Proto_Error := Err_AEAD_Limit_Reached;
               Status := Ok;
               return;
            end if;
         end if;
         Status := St;
         return;
      end if;

      if not Matches_Local_CID (Conn, Parsed.Header.DCID) then
         Status := Peer_Not_Found;
         return;
      end if;

      --  RFC 9000 Section 13.2.3: 64-bit sliding replay / duplicate packet number check.
      --  (Committed to Recv_App_PN_Window below only if no STREAM frame was backpressured.)
      if Conn.Has_Recv_App_PN
        and then Parsed.Packet_Number <= Conn.Largest_App_PN
      then
         declare
            Delta_PN : constant U64 :=
              Conn.Largest_App_PN - Parsed.Packet_Number;
            Bit_Mask : U64;
         begin
            if Delta_PN >= 64 then
               Events.Replay_Dropped := True;
               Status := Auth_Failed;
               return;
            end if;
            Bit_Mask :=
              U64
                (Interfaces.Shift_Left
                   (Interfaces.Unsigned_64 (1), Natural (Delta_PN)));
            if (Conn.Recv_App_PN_Window and Bit_Mask) /= 0 then
               Events.Replay_Dropped := True;
               Status := Auth_Failed;
               return;
            end if;
         end;
      end if;

      --  RFC 9000 Section 12.4: An endpoint MUST treat receipt of a packet containing no frames
      --  as a connection error of type PROTOCOL_VIOLATION.
      if Parsed.Payload.Length = 0 then
         Events.Got_Proto_Error := True;
         Events.Proto_Error     := Err_Protocol_Violation;
         Status                 := Ok;
         return;
      end if;

      Ensure_Valid_Manager (Conn.Streams);

      FPos := 1;
      while FPos <= Parsed.Payload.Length loop
         pragma
           Loop_Invariant
             (FPos >= 1
              and then FPos <= Parsed.Payload.Length
              and then Is_Valid_Manager (Conn.Streams)
              and then Is_Valid_Pool (Pool));
         pragma Loop_Variant (Increases => FPos);
         Decode_Frame_Ex
           (Parsed.Payload.Data,
            FPos,
            Parsed.Payload.Length,
            F_Info,
            F_Cons,
            F_Err,
            St);
         if St /= Ok or else F_Cons = 0 then
            if F_Err /= Err_No_Error then
               Events.Got_Proto_Error := True;
               Events.Proto_Error := F_Err;
            end if;
            exit;
         end if;

         if not Is_Frame_Allowed_In_Space (F_Info.Kind, App_Data_Space) then
            Events.Got_Proto_Error := True;
            Events.Proto_Error := Err_Protocol_Violation;
            exit;
         end if;

         Stop_Loop := False;
         case F_Info.Kind is
            when Ack_Frame                        =>
               if Conn.Next_App_PN = 0
                 or else F_Info.Largest_Ack >= Conn.Next_App_PN
               then
                  Events.Got_Proto_Error := True;
                  Events.Proto_Error     := Err_Protocol_Violation;
                  Stop_Loop              := True;
               else
                  Process_1RTT_Ack
                    (Conn.Streams,
                     Pool,
                     Conn.Rec,
                     Conn.ECN_Capable_Tx,
                     Conn.ECN_Validated,
                     Conn.Current_PLPMTU,
                     Conn.MTU_Probe_Stage,
                     Conn.MTU_Probe_In_Flight,
                     F_Info,
                     Conn.Peer_Params.Ack_Delay_Exponent,
                     Conn.Peer_Params.Max_Ack_Delay_Ms,
                     Now_Ms,
                     Ack_Scratch);
                  if Conn.Key_Update_Pending
                    and then F_Info.Largest_Ack >= Conn.Key_Update_Min_PN
                  then
                     Conn.Key_Update_Pending := False;
                  end if;
               end if;

            when Stream_Frame                     =>
               Process_1RTT_Stream
                 (Conn.Streams,
                  Pool,
                  Conn.Is_Server,
                  Parsed.Payload.Data,
                  Parsed.Payload.Length,
                  F_Info,
                  Conn.Total_Stream_Rx,
                  Conn.Max_Data_Limit,
                  Events,
                  Stop_Loop,
                  Check_Backpressure => True,
                  Reserved_Small     => Reserved_Small,
                  Reserved_Large     => Reserved_Large,
                  Deferred           => Frame_Deferred);
               if Frame_Deferred then
                  Stream_Deferred := True;
               end if;

            when Path_Challenge_Frame             =>
               Events.Need_Ack := True;
               if F_Info.Data_Length = 8 then
                  Events.Got_Path_Challenge := True;
                  for I in 1 .. 8 loop
                     pragma Loop_Invariant (True);
                     Events.Challenge_Data (I) :=
                       Parsed.Payload.Data (F_Info.Data_Offset + I - 1);
                  end loop;
               end if;

            when Path_Response_Frame              =>
               if Conn.Has_Pending_Challenge
                 and then F_Info.Data_Length = 8
                 and then From_Peer = Conn_Pending_Peer (Conn)
               then
                  declare
                     Match : Boolean := True;
                  begin
                     for I in 1 .. 8 loop
                        pragma Loop_Invariant (True);
                        if Parsed.Payload.Data (F_Info.Data_Offset + I - 1)
                          /= Conn.Pending_Challenge (I)
                        then
                           Match := False;
                        end if;
                     end loop;
                     if Match then
                        Conn.Peer_Data := From_Endpoint (From_Peer);
                        Conn.Has_Pending_Challenge := False;
                        Conn.Unvalidated_Rx_Bytes := 0;
                        Conn.Unvalidated_Tx_Bytes := 0;
                     end if;
                  end;
               end if;

            when New_CID_Frame | Retire_CID_Frame =>
               Process_1RTT_CID_Frame
                 (Conn.Local_Params.Active_CID_Limit,
                  Conn.Issued_CID_Seq,
                  Conn.Peer_CID_Count,
                  Conn.Alt_CID,
                  Conn.Has_Alt_CID,
                  Conn.Extra_CIDs,
                  F_Info,
                  Events,
                  Stop_Loop);

            when Datagram_Frame                   =>
               --  RFC 9221 Section 5: reject DATAGRAM if disabled or frame exceeds advertised limit
               if Conn.Local_Params.Max_Datagram_Frame_Size = 0
                 or else U64 (F_Cons) > Conn.Local_Params.Max_Datagram_Frame_Size
               then
                  Events.Got_Proto_Error := True;
                  Events.Proto_Error := Err_Protocol_Violation;
                  Stop_Loop := True;
               else
                  Events.Need_Ack := True;
                  Events.Has_Datagram := True;
                  Events.Datagram_Data.Length := F_Info.Data_Length;
                  for I in 1 .. F_Info.Data_Length loop
                     pragma Loop_Invariant
                       (F_Info.Data_Length <= Max_Datagram_Size
                        and then F_Info.Data_Offset + F_Info.Data_Length - 1 <= Parsed.Payload.Length);
                     Events.Datagram_Data.Data (I) :=
                       Parsed.Payload.Data (F_Info.Data_Offset + I - 1);
                  end loop;
               end if;

            when Connection_Close_Frame           =>
               Events.Got_Close := True;

            when others                           =>
               Process_1RTT_Control_Frame
                 (Conn.Streams,
                  Pool,
                  Conn.Is_Server,
                  F_Info,
                  Events,
                  Stop_Loop);
         end case;

         exit when Stop_Loop;
         exit when F_Cons > Parsed.Payload.Length - FPos;
         FPos := FPos + F_Cons;
      end loop;

      if not Events.Got_Proto_Error then
         if Used_Next_Keys then
            Apply_Key_Update (Conn, Parsed, Events);
         end if;

         --  RFC 9000 Section 17.4: Update spin bit from highest-numbered Short Header packet
         if not Conn.Has_Recv_App_PN
           or else Parsed.Packet_Number > Conn.Largest_App_PN
         then
            Conn.Last_Rx_Spin_Bit := Parsed.Header.Spin_Bit;
         end if;

         if not Stream_Deferred then
            if Conn.Has_Recv_App_PN then
               if Parsed.Packet_Number <= Conn.Largest_App_PN then
                  declare
                     Delta_PN : constant U64 :=
                       Conn.Largest_App_PN - Parsed.Packet_Number;
                     Bit_Mask : U64;
                  begin
                     if Delta_PN < 64 then
                        Bit_Mask :=
                          U64
                            (Interfaces.Shift_Left
                               (Interfaces.Unsigned_64 (1), Natural (Delta_PN)));
                        Conn.Recv_App_PN_Window :=
                          Conn.Recv_App_PN_Window or Bit_Mask;
                     end if;
                  end;
               else
                  declare
                     Shift : constant U64 :=
                       Parsed.Packet_Number - Conn.Largest_App_PN;
                  begin
                     if Shift >= 64 then
                        Conn.Recv_App_PN_Window := 1;
                     else
                        Conn.Recv_App_PN_Window :=
                          U64
                            (Interfaces.Shift_Left
                               (Interfaces.Unsigned_64 (Conn.Recv_App_PN_Window),
                                Natural (Shift)))
                          or 1;
                     end if;
                     Conn.Largest_App_PN := Parsed.Packet_Number;
                  end;
               end if;
            else
               Conn.Has_Recv_App_PN := True;
               Conn.Largest_App_PN := Parsed.Packet_Number;
               Conn.Recv_App_PN_Window := 1;
            end if;
         end if;
      end if;

      if From_Peer /= Conn_Peer (Conn)
        and then not Events.Got_Close
        and then not Events.Got_Proto_Error
      then
         Events.Need_Path_Challenge := True;
      end if;

      Status := Ok;
   end Server_Process_1RTT_Packet_Fast;

   procedure Server_Process_1RTT_Packet
     (Conn      : in out QUIC_Connection;
      Pool      : in out Stream_Buf_Pool;
      From_Peer : Endpoint;
      In_Packet : Datagram;
      Events    : out App_Packet_Events;
      Status    : out Status_Code;
      Now_Ms    : U64 := 0)
   is
      Parsed      : Parsed_Short := Empty_Parsed_Short;
      Ack_Scratch : Compact_Ack_Array := [others => Empty_Compact_Ack];
   begin
      Events := Empty_App_Events;
      Server_Process_1RTT_Packet_Fast
        (Conn,
         Pool,
         From_Peer,
         In_Packet,
         Parsed,
         Ack_Scratch,
         Events,
         Status,
         Now_Ms);
      if Status /= Ok
        and then (Parsed.Payload.Length /= 0 or else Ack_Scratch (1).Is_Lost)
      then
         Events.Stream_Count := 0;
      end if;
   end Server_Process_1RTT_Packet;

   procedure Send_Conn_Short_Packet_Into
     (Conn         : in out QUIC_Connection;
      Plain_Frames : Byte_Array;
      Out_Packet   : in out Datagram;
      Status       : out Status_Code)
   with
     Pre  =>
       Conn.Active
       and then Conn.State = QUIC_Established
       and then Plain_Frames'Length >= 1
       and then Plain_Frames'Length <= Max_Datagram_Size - 32,
     Post =>
       Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then
         (if Is_Valid_Manager (Conn'Old.Streams)
          then Is_Valid_Manager (Conn.Streams))
   is
      Conf_Limit : constant U64 :=
        (if Conn.Negotiated_Cipher = AEAD_ChaCha20_Poly1305
         then Protocol_VarInt_Max
         else Protocol_AES_GCM_Conf_Limit);
      St         : Status_Code;
   begin
      Out_Packet.Length := 0;
      if Conn.AEAD_Enc_Count >= Conf_Limit then
         if not Conn.Key_Update_Pending then
            Conn.App_Client_Keys := Conn.App_Client_Next_Keys;
            Conn.App_Server_Keys := Conn.App_Server_Next_Keys;
            Conn.Current_Key_Phase := not Conn.Current_Key_Phase;
            Derive_Next_App_Keys
              (Conn.App_Client_Keys, Conn.App_Client_Next_Keys);
            Derive_Next_App_Keys
              (Conn.App_Server_Keys, Conn.App_Server_Next_Keys);
            Conn.Key_Update_Pending := True;
            Conn.Key_Update_Min_PN := Conn.Next_App_PN;
            Conn.AEAD_Enc_Count := 0;
         else
            Status := Auth_Failed;
            return;
         end if;
      end if;

      Build_Protected_Short_Into
        (DCID         => Conn.Remote_CID,
         Spin_Bit     =>
           (if Conn.Is_Server
            then Conn.Last_Rx_Spin_Bit
            else not Conn.Last_Rx_Spin_Bit),
         Key_Phase    => Conn.Current_Key_Phase,
         PN           => Conn.Next_App_PN,
         PN_Len       => 2,
         Plain_Frames => Plain_Frames,
         Keys         =>
           (if Conn.Is_Server
            then Conn.App_Server_Keys
            else Conn.App_Client_Keys),
         Out_Packet   => Out_Packet,
         Status       => St);
      if St /= Ok then
         Out_Packet.Length := 0;
         Status := St;
         return;
      end if;

      if Conn.Next_App_PN > Conn.Rec.Last_Sent_PN then
         Conn.Rec.Last_Sent_PN := Conn.Next_App_PN;
      end if;
      if Conn.Next_App_PN < Max_Packet_Number then
         Conn.Next_App_PN := Conn.Next_App_PN + 1;
      end if;
      Conn.AEAD_Enc_Count := Saturating_Add (Conn.AEAD_Enc_Count, 1);
      Status := Ok;
   end Send_Conn_Short_Packet_Into;

   procedure Send_Conn_Short_Packet
     (Conn         : in out QUIC_Connection;
      Plain_Frames : Byte_Array;
      Out_Packet   : out Datagram;
      Status       : out Status_Code)
   with
     Pre  =>
       Conn.Active
       and then Conn.State = QUIC_Established
       and then Plain_Frames'Length >= 1
       and then Plain_Frames'Length <= Max_Datagram_Size - 32,
     Post =>
       Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then
         (if Is_Valid_Manager (Conn'Old.Streams)
          then Is_Valid_Manager (Conn.Streams))
   is
   begin
      Out_Packet := Empty_Datagram;
      Send_Conn_Short_Packet_Into (Conn, Plain_Frames, Out_Packet, Status);
   end Send_Conn_Short_Packet;

   procedure Append_App_Ack_Frame
     (Conn   : QUIC_Connection;
      Buf    : in out Byte_Array;
      Pos    : in out Positive;
      Status : out Status_Code)
   with
     Pre  =>
       Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Pos <= Buf'Last,
     Post => (if Status = Ok then Pos <= Buf'Last + 1)
   is
      W : Natural;
   begin
      if Conn.ECN_ECT0_Rx > 0
        or else Conn.ECN_ECT1_Rx > 0
        or else Conn.ECN_CE_Rx > 0
      then
         Encode_Ack_ECN_From_Window
           (Largest_Ack => Conn.Largest_App_PN,
            Ack_Delay   => 0,
            PN_Window   => Conn.Recv_App_PN_Window,
            ECT0_Count  =>
              (if Conn.ECN_ECT0_Rx <= Max_VarInt
               then Conn.ECN_ECT0_Rx
               else Max_VarInt),
            ECT1_Count  =>
              (if Conn.ECN_ECT1_Rx <= Max_VarInt
               then Conn.ECN_ECT1_Rx
               else Max_VarInt),
            CE_Count    =>
              (if Conn.ECN_CE_Rx <= Max_VarInt
               then Conn.ECN_CE_Rx
               else Max_VarInt),
            Buf         => Buf,
            Offset      => Pos,
            Written     => W,
            Status      => Status);
      else
         Encode_Ack_From_Window
           (Conn.Largest_App_PN,
            0,
            Conn.Recv_App_PN_Window,
            Buf,
            Pos,
            W,
            Status);
      end if;
      if Status = Ok then
         Pos := Pos + W;
      end if;
   end Append_App_Ack_Frame;

   procedure Append_Flow_Update_Frames
     (Streams : in out Stream_Manager;
      Buf     : in out Datagram_Buffer;
      Pos     : in out Positive;
      Max_End : Positive)
   with
     Pre  =>
       Is_Valid_Manager (Streams)
       and then Max_End <= Max_Datagram_Size - 32
       and then Pos <= Max_End + 1,
     Post => Is_Valid_Manager (Streams) and then Pos <= Max_End + 1
   is
      Need_Conn : Boolean;
      Conn_Lim  : VarInt_Value;
      Need_Stm  : Boolean;
      Stm_ID    : VarInt_Value;
      Stm_Lim   : VarInt_Value;
      Need_Bi   : Boolean;
      Bi_Max    : VarInt_Value;
      Need_Uni  : Boolean;
      Uni_Max   : VarInt_Value;
      W         : Natural;
      St        : Status_Code;
   begin
      if Max_End < Pos or else Max_End - Pos + 1 < 26 then
         return;
      end if;
      Consume_Flow_Updates
        (Streams, Need_Conn, Conn_Lim, Need_Stm, Stm_ID, Stm_Lim);
      if Need_Conn and then Pos <= Max_End - 8 then
         Encode_Max_Data (Conn_Lim, Buf, Pos, W, St);
         if St = Ok and then W <= Max_End - Pos + 1 then
            Pos := Pos + W;
         end if;
      end if;
      if Need_Stm and then Pos <= Max_End - 16 then
         Encode_Max_Stream_Data (Stm_ID, Stm_Lim, Buf, Pos, W, St);
         if St = Ok and then W <= Max_End - Pos + 1 then
            Pos := Pos + W;
         end if;
      end if;
      Consume_Stream_Limit_Updates (Streams, Need_Bi, Bi_Max, Need_Uni, Uni_Max);
      if Need_Bi and then Pos <= Max_End - 9 then
         Encode_Max_Streams (True, Bi_Max, Buf, Pos, W, St);
         if St = Ok and then W <= Max_End - Pos + 1 then
            Pos := Pos + W;
         end if;
      end if;
      if Need_Uni and then Pos <= Max_End - 9 then
         Encode_Max_Streams (False, Uni_Max, Buf, Pos, W, St);
         if St = Ok and then W <= Max_End - Pos + 1 then
            Pos := Pos + W;
         end if;
      end if;
   end Append_Flow_Update_Frames;

   procedure Emit_Flow_Update_If_Needed
     (Conn          : in out QUIC_Connection;
      Include_Ack   : in out Boolean;
      Frame_Scratch : in out Datagram_Buffer;
      Out_Packet    : in out Datagram;
      Sent_Any      : out Boolean)
   with
     Pre  =>
       Conn.Active
       and then Conn.State = QUIC_Established
       and then Is_Valid_Manager (Conn.Streams),
     Post =>
       Conn.Active
       and then Conn.State = QUIC_Established
       and then Is_Valid_Manager (Conn.Streams)
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then (if Sent_Any then Out_Packet.Length > 0)
   is
      Pos       : Positive := 1;
      Start_Pos : Positive;
      St        : Status_Code;
   begin
      Out_Packet.Length := 0;
      Sent_Any := False;

      if not Conn.Streams.Pending_Max_Data
        and then not Conn.Streams.Pending_Stream_Flow
        and then not Has_Pending_Stream_Limits (Conn.Streams)
      then
         return;
      end if;

      if Include_Ack and then Conn.Has_Recv_App_PN then
         Append_App_Ack_Frame (Conn, Frame_Scratch, Pos, St);
         if St /= Ok or else Pos > Max_Datagram_Size - 32 then
            return;
         end if;
      end if;

      Start_Pos := Pos;
      Append_Flow_Update_Frames
        (Conn.Streams, Frame_Scratch, Pos, Max_Datagram_Size - 32);
      if Pos > Start_Pos then
         Send_Conn_Short_Packet_Into
           (Conn, Frame_Scratch (1 .. Pos - 1), Out_Packet, St);
         if St = Ok and then Out_Packet.Length > 0 then
            Include_Ack := False;
            Sent_Any := True;
         else
            Out_Packet.Length := 0;
         end if;
      end if;
   end Emit_Flow_Update_If_Needed;

   procedure Send_App_Ack_And_Stream
     (Conn          : in out QUIC_Connection;
      Include_Ack   : Boolean;
      Stream_ID     : VarInt_Value;
      Stream_Offset : VarInt_Value;
      Is_Fin        : Boolean;
      Data          : Byte_Array;
      Out_Packet    : out Datagram;
      Status        : out Status_Code)
   is
      Frame_Buf   : Datagram_Buffer := [others => 0];
      Pos         : Positive := 1;
      Stream_Room : constant Natural :=
        Stream_Encoded_Size (Stream_ID, Stream_Offset, Data'Length);
      W           : Natural;
      St          : Status_Code;
   begin
      Out_Packet := Empty_Datagram;

      if Include_Ack and then Conn.Has_Recv_App_PN then
         Append_App_Ack_Frame (Conn, Frame_Buf, Pos, St);
         if St /= Ok or else Pos > Frame_Buf'Last then
            Status := (if St /= Ok then St else Buffer_Too_Small);
            return;
         end if;
      end if;

      if Stream_Room <= Max_Datagram_Size - 64
        and then Pos <= Max_Datagram_Size - 32 - Stream_Room
      then
         Ensure_Valid_Manager (Conn.Streams);
         Append_Flow_Update_Frames
           (Conn.Streams,
            Frame_Buf,
            Pos,
            Max_Datagram_Size - 32 - Stream_Room);
      end if;

      Encode_Stream
        (Stream_ID, Stream_Offset, Is_Fin, Data, Frame_Buf, Pos, W, St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      Pos := Pos + W;

      if Pos = 1 or else Pos - 1 > Max_Datagram_Size - 32 then
         Status := Buffer_Too_Small;
         return;
      end if;
      Send_Conn_Short_Packet
        (Conn, Frame_Buf (1 .. Pos - 1), Out_Packet, Status);
   end Send_App_Ack_And_Stream;

   procedure Send_App_Control
     (Conn              : in out QUIC_Connection;
      Include_Ack       : Boolean;
      Include_Path_Resp : Boolean;
      Challenge_Data    : Challenge_Bytes;
      Include_Path_Chal : Boolean := False;
      Out_Challenge     : Challenge_Bytes := [others => 0];
      Include_Max_Data  : Boolean := False;
      Out_Packet        : out Datagram;
      Status            : out Status_Code;
      Include_Done      : Boolean := False;
      Pad_Path_Validation : Boolean := True)
   is
      Frame_Buf : Datagram_Buffer := [others => 0];
      Pad_Path  : constant Boolean :=
        Pad_Path_Validation and then (Include_Path_Resp or else Include_Path_Chal);
      Overhead  : constant Positive :=
        1 + Conn.Remote_CID.Length + 2 + Sparquic.AES_GCM.Tag_Size;
      Pos       : Positive := 1;
      W         : Natural;
      St        : Status_Code;
   begin
      Out_Packet := Empty_Datagram;

      if Include_Ack and then Conn.Has_Recv_App_PN then
         Append_App_Ack_Frame (Conn, Frame_Buf, Pos, St);
         if St /= Ok or else Pos > Frame_Buf'Last then
            Status := (if St /= Ok then St else Buffer_Too_Small);
            return;
         end if;
      end if;

      if Include_Path_Resp then
         Encode_Path_Response (Challenge_Data, Frame_Buf, Pos, W, St);
         if St /= Ok then
            Status := St;
            return;
         end if;
         Pos := Pos + W;
      end if;

      if Include_Path_Chal then
         Encode_Path_Challenge (Out_Challenge, Frame_Buf, Pos, W, St);
         if St /= Ok then
            Status := St;
            return;
         end if;
         Pos := Pos + W;
      end if;

      if Include_Max_Data then
         Encode_Max_Data (Conn.Max_Data_Limit, Frame_Buf, Pos, W, St);
         if St /= Ok then
            Status := St;
            return;
         end if;
         Pos := Pos + W;
      end if;

      if Include_Done
        and then Conn.Is_Server
        and then Pos <= Max_Datagram_Size - 32
      then
         Encode_Handshake_Done (Frame_Buf, Pos, W, St);
         if St = Ok and then W > 0 and then Pos <= Max_Datagram_Size - W then
            Pos := Pos + W;
         end if;
      end if;

      if Pos = 1 or else Pos - 1 > Max_Datagram_Size - 32 then
         Status := Invalid_Length;
         return;
      end if;

      --  The unused zero bytes in Frame_Buf encode QUIC PADDING frames.
      if Pad_Path and then Pos - 1 + Overhead < Min_QUIC_Initial_Size then
         Pos := Min_QUIC_Initial_Size - Overhead + 1;
      end if;
      Send_Conn_Short_Packet
        (Conn, Frame_Buf (1 .. Pos - 1), Out_Packet, Status);
      if Pad_Path and then Status = Ok and then Out_Packet.Length < Min_QUIC_Initial_Size then
         Out_Packet := Empty_Datagram;
         Status := Invalid_Length;
      end if;
   end Send_App_Control;

   procedure Queue_App_Stream_Prefixed
     (Conn      : in out QUIC_Connection;
      Pool      : in out Stream_Buf_Pool;
      Stream_ID : VarInt_Value;
      Prefix    : Byte_Array;
      Data      : Byte_Array;
      Is_Fin    : Boolean;
      Status    : out Status_Code)
   is
      Idx : Stream_Index;
   begin
      Ensure_Valid_Manager (Conn.Streams);
      Open_Stream (Conn.Streams, Pool, Stream_ID, Idx, Status);
      if Status /= Ok then
         return;
      end if;
      if Prefix'Length > 0 then
         Write_Send
           (Conn.Streams,
            Pool,
            Idx,
            Prefix,
            (Data'Length = 0 and then Is_Fin),
            Status);
         if Status /= Ok then
            if Conn.Streams.Last_Proto_Status = Stream_Err_Flow_Control then
               Conn.Pending_Flow_Blocked := True;
            end if;
            return;
         end if;
         if Data'Length = 0 then
            return;
         end if;
      end if;
      if Conn.Streams.Streams (Idx).State /= Unused then
         Write_Send (Conn.Streams, Pool, Idx, Data, Is_Fin, Status);
         if Status /= Ok
           and then Conn.Streams.Last_Proto_Status = Stream_Err_Flow_Control
         then
            Conn.Pending_Flow_Blocked := True;
         end if;
      else
         Status := Invalid_Length;
      end if;
   end Queue_App_Stream_Prefixed;

   procedure Queue_App_Stream
     (Conn      : in out QUIC_Connection;
      Pool      : in out Stream_Buf_Pool;
      Stream_ID : VarInt_Value;
      Data      : Byte_Array;
      Is_Fin    : Boolean;
      Status    : out Status_Code)
   is
      Idx : Stream_Index;
   begin
      Ensure_Valid_Manager (Conn.Streams);
      Open_Stream (Conn.Streams, Pool, Stream_ID, Idx, Status);
      if Status /= Ok then
         return;
      end if;
      Write_Send (Conn.Streams, Pool, Idx, Data, Is_Fin, Status);
      if Status /= Ok
        and then Conn.Streams.Last_Proto_Status = Stream_Err_Flow_Control
      then
         Conn.Pending_Flow_Blocked := True;
      end if;
   end Queue_App_Stream;

   procedure Try_Emit_Pending_Reset
     (Conn          : in out QUIC_Connection;
      Pool          : in out Stream_Buf_Pool;
      Include_Ack   : in out Boolean;
      Frame_Scratch : in out Datagram_Buffer;
      Out_Packet    : in out Datagram;
      Sent_Any      : out Boolean)
   with
     Pre  =>
       Conn.Active
       and then Conn.State = QUIC_Established
       and then Is_Valid_Manager (Conn.Streams)
       and then Is_Valid_Pool (Pool),
     Post =>
       Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then Is_Valid_Manager (Conn.Streams)
       and then Is_Valid_Pool (Pool)
       and then (if Sent_Any then Out_Packet.Length > 0)
   is
      R_Found : Boolean;
      R_ID    : VarInt_Value;
      R_Err   : U64;
      R_Fin   : VarInt_Value;
      FPos    : Positive := 1;
      W       : Natural;
      St      : Status_Code;
   begin
      Out_Packet.Length := 0;
      Sent_Any := False;
      Next_Reset_Frame (Conn.Streams, Pool, R_Found, R_ID, R_Err, R_Fin);
      if not R_Found then
         return;
      end if;

      if Include_Ack and then Conn.Has_Recv_App_PN then
         Append_App_Ack_Frame (Conn, Frame_Scratch, FPos, St);
         if St /= Ok or else FPos > Frame_Scratch'Last then
            FPos := 1;
         end if;
      end if;

      Encode_Reset_Stream
        (R_ID,
         (if R_Err <= Max_VarInt then R_Err else Err_Protocol_Violation),
         R_Fin,
         Frame_Scratch,
         FPos,
         W,
         St);
      if St = Ok then
         FPos := FPos + W;
         if FPos > 1 and then FPos - 1 <= Max_Datagram_Size - 32 then
            Send_Conn_Short_Packet_Into
              (Conn, Frame_Scratch (1 .. FPos - 1), Out_Packet, St);
            if St = Ok and then Out_Packet.Length > 0 then
               Include_Ack := False;
               Sent_Any := True;
            else
               Out_Packet.Length := 0;
            end if;
         end if;
      end if;
   end Try_Emit_Pending_Reset;

   procedure Emit_Blocked_Frame_If_Needed
     (Conn       : in out QUIC_Connection;
      Out_Packet : out Datagram;
      Sent_Any   : out Boolean)
   with
     Pre  =>
       Conn.Active
       and then Conn.State = QUIC_Established
       and then Is_Valid_Manager (Conn.Streams),
     Post =>
       Conn.Active
       and then Conn.State = QUIC_Established
       and then Is_Valid_Manager (Conn.Streams)
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then (if Sent_Any then Out_Packet.Length > 0)
   is
      Conn_Blk : Boolean;
      Conn_Lim : VarInt_Value;
      Stm_Blk  : Boolean;
      Blk_SID  : VarInt_Value;
      Stm_Lim  : VarInt_Value;
      FBuf     : Datagram_Buffer := [others => 0];
      W        : Natural := 0;
      St       : Status_Code := Invalid_Length;
   begin
      Out_Packet := Empty_Datagram;
      Sent_Any := False;

      if Conn.Pending_Flow_Blocked then
         Check_Peer_Flow_Blocked
           (Conn.Streams, Conn_Blk, Conn_Lim, Stm_Blk, Blk_SID, Stm_Lim);
         Conn.Pending_Flow_Blocked := False;
         if Conn_Blk then
            Encode_Data_Blocked (Conn_Lim, FBuf, 1, W, St);
         elsif Stm_Blk then
            Encode_Stream_Data_Blocked (Blk_SID, Stm_Lim, FBuf, 1, W, St);
         end if;
      elsif Conn.Pending_Stm_Bidi_Blk then
         Conn.Pending_Stm_Bidi_Blk := False;
         if Is_Valid_Protocol_Max_Streams (Conn.Streams.Send_Max_Streams_Bidi)
         then
            Encode_Streams_Blocked
              (Is_Bidi     => True,
               Max_Streams => Conn.Streams.Send_Max_Streams_Bidi,
               Buf         => FBuf,
               Offset      => 1,
               Written     => W,
               Status      => St);
         end if;
      elsif Conn.Pending_Stm_Uni_Blk then
         Conn.Pending_Stm_Uni_Blk := False;
         if Is_Valid_Protocol_Max_Streams (Conn.Streams.Send_Max_Streams_Uni)
         then
            Encode_Streams_Blocked
              (Is_Bidi     => False,
               Max_Streams => Conn.Streams.Send_Max_Streams_Uni,
               Buf         => FBuf,
               Offset      => 1,
               Written     => W,
               Status      => St);
         end if;
      end if;

      if St = Ok and then W >= 2 and then W <= Max_Datagram_Size - 32 then
         Send_Conn_Short_Packet (Conn, FBuf (1 .. W), Out_Packet, St);
         if St = Ok and then Out_Packet.Length > 0 then
            Sent_Any := True;
         else
            Out_Packet := Empty_Datagram;
         end if;
      end if;
      Ensure_Valid_Manager (Conn.Streams);
   end Emit_Blocked_Frame_If_Needed;

   procedure Flush_Next_App_Tx_Fast
     (Conn          : in out QUIC_Connection;
      Pool          : in out Stream_Buf_Pool;
      Include_Ack   : in out Boolean;
      Now_Ms        : U64;
      Frame_Scratch : in out Datagram_Buffer;
      Out_Packet    : in out Datagram;
      Sent_Any      : out Boolean)
   is
      Wire_Overhead : constant Positive := 19 + Conn.Remote_CID.Length;
      Max_Plain     : constant Positive :=
        Positive'Min
          (Max_Datagram_Size - 32,
           Positive'Max
             (1160,
              (if Conn.Current_PLPMTU > Wire_Overhead
               then Conn.Current_PLPMTU - Wire_Overhead
               else 1160)));
      Pkt_Budget    : constant Datagram_Length :=
        Datagram_Length
          (Natural'Min (Max_Datagram_Size, Natural'Max (1200, Conn.Current_PLPMTU)));
      Pos           : Positive := 1;
      Found         : Boolean;
      SID           : VarInt_Value;
      SOff          : VarInt_Value;
      Chunk_Len     : Natural;
      SFin          : Boolean;
      Sent_PN       : Packet_Number_Value;
      Paced_OK      : Boolean;
      St            : Status_Code;
      Rec_St        : Status_Code;
   begin
      Out_Packet.Length := 0;
      Sent_Any := False;
      if Conn.Streams.Has_Pending_Reset_Flag then
         Try_Emit_Pending_Reset
           (Conn, Pool, Include_Ack, Frame_Scratch, Out_Packet, Sent_Any);
         if Sent_Any then
            return;
         end if;
      end if;

      if Conn.Pending_Flow_Blocked
        or else Conn.Pending_Stm_Bidi_Blk
        or else Conn.Pending_Stm_Uni_Blk
      then
         Emit_Blocked_Frame_If_Needed (Conn, Out_Packet, Sent_Any);
         if Sent_Any then
            return;
         end if;
      end if;

      if not Has_Pending_Tx (Conn.Streams) then
         Emit_Flow_Update_If_Needed
           (Conn, Include_Ack, Frame_Scratch, Out_Packet, Sent_Any);
         return;
      end if;

      if not Can_Send_Congestion (Conn.Rec, Pkt_Budget)
        or else not Has_Track_Slot (Conn.Rec)
      then
         return;
      end if;

      Consume_Pacing (Conn.Rec, U64 (Pkt_Budget), Now_Ms, Paced_OK);
      if not Paced_OK then
         return;
      end if;

      if Include_Ack and then Conn.Has_Recv_App_PN then
         Append_App_Ack_Frame (Conn, Frame_Scratch, Pos, St);
         if St /= Ok or else Pos > Max_Plain - 24 then
            return;
         end if;
      end if;

      if (Conn.Streams.Pending_Max_Data
          or else Conn.Streams.Pending_Stream_Flow
          or else Has_Pending_Stream_Limits (Conn.Streams))
        and then Pos <= Max_Plain - 48
      then
         Append_Flow_Update_Frames
           (Conn.Streams, Frame_Scratch, Pos, Max_Plain - 24);
      end if;

      if Pos > Max_Plain - 16 then
         return;
      end if;

      declare
         Max_Frame : constant Positive := Max_Plain - Pos + 1;
      begin
         Encode_Next_Tx_Into_Frame
           (M             => Conn.Streams,
            Pool          => Pool,
            Max_Total     => Max_Frame,
            Frame_Buf     => Frame_Scratch,
            Pos           => Pos,
            Found         => Found,
            Stream_ID     => SID,
            Stream_Offset => SOff,
            Out_Len       => Chunk_Len,
            Is_Fin        => SFin);
      end;
      if not Found or else Pos = 1 or else Pos - 1 > Max_Datagram_Size - 32
      then
         return;
      end if;

      Sent_PN := Conn.Next_App_PN;
      Send_Conn_Short_Packet_Into
        (Conn, Frame_Scratch (1 .. Pos - 1), Out_Packet, St);
      if St = Ok and then Out_Packet.Length > 0 then
         Include_Ack := False;
         Sent_Any := True;
         On_Stream_Packet_Sent
           (Conn.Rec,
            Sent_PN,
            Now_Ms,
            Out_Packet.Length,
            SID,
            SOff,
            Chunk_Len,
            SFin,
            Rec_St);
         if Rec_St /= Ok then
            Queue_Retransmit (Conn.Streams, SID, SOff, Chunk_Len, SFin);
         end if;
      else
         Queue_Retransmit (Conn.Streams, SID, SOff, Chunk_Len, SFin);
      end if;
   end Flush_Next_App_Tx_Fast;

   procedure Flush_Next_App_Tx
     (Conn        : in out QUIC_Connection;
      Pool        : in out Stream_Buf_Pool;
      Include_Ack : in out Boolean;
      Now_Ms      : U64;
      Out_Packet  : out Datagram;
      Sent_Any    : out Boolean)
   is
      Frame_Scratch : Datagram_Buffer := [others => 0];
   begin
      Out_Packet := Empty_Datagram;
      Ensure_Valid_Manager (Conn.Streams);
      Flush_Next_App_Tx_Fast
        (Conn, Pool, Include_Ack, Now_Ms, Frame_Scratch, Out_Packet, Sent_Any);
      if not Sent_Any and then Frame_Scratch (1) /= 0 then
         Out_Packet.Length := 0;
      end if;
   end Flush_Next_App_Tx;

   procedure Handle_App_PTO
     (Conn      : in out QUIC_Connection;
      Pool      : Stream_Buf_Pool;
      Now_Ms    : U64;
      Out_Probe : out Datagram;
      Triggered : out Boolean) is
   begin
      Out_Probe := Empty_Datagram;
      Triggered := False;

      if Conn.Rec.In_Flight_Count = 0 or else Conn.Rec.Bytes_In_Flight = 0 then
         return;
      end if;

      declare
         Exp_Arr   : Sent_Packet_Array;
         Exp_Count : Track_Count;
         Max_Chunk : constant Positive :=
           Positive'Min
             (1424,
              Natural'Max
                (1150,
                 (if Conn.Current_PLPMTU > 48
                  then Conn.Current_PLPMTU - 48
                  else 1150)));
         Found     : Boolean;
         SID       : VarInt_Value;
         SOff      : VarInt_Value;
         Chunk_Buf : Byte_Array (1 .. Max_Chunk);
         Chunk_Len : Natural;
         SFin      : Boolean;
         Sent_PN   : Packet_Number_Value;
         Frame_Buf : Datagram_Buffer := [others => 0];
         W         : Natural;
         St        : Status_Code;
         Rec_St    : Status_Code;
      begin
         Ensure_Valid_Manager (Conn.Streams);

         Check_Loss_Timer (Conn.Rec, Now_Ms, Exp_Arr, Exp_Count);
         if Exp_Count > 0 then
            for K in 1 .. Exp_Count loop
               pragma Loop_Invariant (Is_Valid_Manager (Conn.Streams));
               if Exp_Arr (K).Is_MTU_Probe then
                  Conn.MTU_Probe_In_Flight := False;
                  Conn.MTU_Probe_Stage := 2;
                  Conn.MTU_Probe_Stage :=
                    (if Conn.MTU_Probe_Stage = 0 then 1 else 2);
               elsif Exp_Arr (K).Has_Stream then
                  Queue_Retransmit
                    (Conn.Streams,
                     Exp_Arr (K).Stream_ID,
                     Exp_Arr (K).Stream_Offset,
                     Exp_Arr (K).Stream_Len,
                     Exp_Arr (K).Stream_Fin);
               end if;
            end loop;
            Ensure_Valid_Manager (Conn.Streams);
         end if;

         Check_PTO_Expired
           (Conn.Rec,
            U64'Min (Max_RTT_Ms, Conn.Peer_Params.Max_Ack_Delay_Ms),
            Now_Ms,
            Exp_Arr,
            Exp_Count);
         if Exp_Count = 0 then
            return;
         end if;

         for K in 1 .. Exp_Count loop
            pragma Loop_Invariant (Is_Valid_Manager (Conn.Streams));
            if Exp_Arr (K).Is_MTU_Probe then
               Conn.MTU_Probe_In_Flight := False;
               Conn.MTU_Probe_Stage :=
                 (if Conn.MTU_Probe_Stage = 0 then 1 else 2);
            elsif Exp_Arr (K).Has_Stream then
               Queue_Retransmit
                 (Conn.Streams,
                  Exp_Arr (K).Stream_ID,
                  Exp_Arr (K).Stream_Offset,
                  Exp_Arr (K).Stream_Len,
                  Exp_Arr (K).Stream_Fin);
            end if;
         end loop;

         Ensure_Valid_Manager (Conn.Streams);

         --  RFC 9002 Section 7.5: PTO MUST allow at least 1 probe datagram on a brand-new PN
         Next_Tx_Frame
           (Conn.Streams,
            Pool,
            Max_Chunk,
            Found,
            SID,
            SOff,
            Chunk_Buf,
            Chunk_Len,
            SFin);
         if Found then
            Sent_PN := Conn.Next_App_PN;
            Send_App_Ack_And_Stream
              (Conn          => Conn,
               Include_Ack   => False,
               Stream_ID     => SID,
               Stream_Offset => SOff,
               Is_Fin        => SFin,
               Data          => Chunk_Buf (1 .. Chunk_Len),
               Out_Packet    => Out_Probe,
               Status        => St);
            if St = Ok and then Out_Probe.Length > 0 then
               Triggered := True;
               On_Stream_Packet_Sent
                 (Conn.Rec,
                  Sent_PN,
                  Now_Ms,
                  Out_Probe.Length,
                  SID,
                  SOff,
                  Chunk_Len,
                  SFin,
                  Rec_St);
               if Rec_St /= Ok then
                  Ensure_Valid_Manager (Conn.Streams);
                  Queue_Retransmit (Conn.Streams, SID, SOff, Chunk_Len, SFin);
               end if;
               return;
            else
               Ensure_Valid_Manager (Conn.Streams);
               Queue_Retransmit (Conn.Streams, SID, SOff, Chunk_Len, SFin);
            end if;
         end if;

         --  Fallback non-stream PTO probe: send a fresh-PN encrypted PING packet
         Encode_Ping (Frame_Buf, 1, W, St);
         if St /= Ok or else W = 0 or else W > Max_Datagram_Size - 32 then
            return;
         end if;
         Sent_PN := Conn.Next_App_PN;
         Send_Conn_Short_Packet (Conn, Frame_Buf (1 .. W), Out_Probe, St);
         if St = Ok and then Out_Probe.Length > 0 then
            On_Packet_Sent
              (Conn.Rec, Sent_PN, Now_Ms, Out_Probe.Length, Rec_St);
            Triggered := (Rec_St = Ok or else Out_Probe.Length > 0);
         end if;
      end;
   end Handle_App_PTO;

   procedure Send_Connection_Close_1RTT
     (Conn       : in out QUIC_Connection;
      Error_Code : U64;
      Out_Packet : out Datagram;
      Status     : out Status_Code)
   is
      Frame_Buf : Datagram_Buffer := [others => 0];
      Safe_Err  : constant VarInt_Value :=
        (if Error_Code <= Max_VarInt
         then Error_Code
         else Err_Protocol_Violation);
      W         : Natural;
      St        : Status_Code;
   begin
      Out_Packet := Empty_Datagram;
      Encode_Connection_Close (Safe_Err, Frame_Buf, 1, W, St);
      if St /= Ok or else W = 0 or else W > Max_Datagram_Size - 32 then
         Status := (if St /= Ok then St else Invalid_Length);
         return;
      end if;
      Send_Conn_Short_Packet (Conn, Frame_Buf (1 .. W), Out_Packet, Status);
   end Send_Connection_Close_1RTT;

   procedure Send_App_Connection_Close_1RTT
     (Conn       : in out QUIC_Connection;
      Error_Code : U64;
      Out_Packet : out Datagram;
      Status     : out Status_Code)
   is
      Frame_Buf : Datagram_Buffer := [others => 0];
      Safe_Err  : constant VarInt_Value :=
        (if Error_Code <= Max_VarInt
         then Error_Code
         else Err_Protocol_Violation);
      W         : Natural;
      St        : Status_Code;
   begin
      Out_Packet := Empty_Datagram;
      Encode_App_Connection_Close (Safe_Err, Frame_Buf, 1, W, St);
      if St /= Ok or else W = 0 or else W > Max_Datagram_Size - 32 then
         Status := (if St /= Ok then St else Invalid_Length);
         return;
      end if;
      Send_Conn_Short_Packet (Conn, Frame_Buf (1 .. W), Out_Packet, Status);
   end Send_App_Connection_Close_1RTT;

   procedure Open_Local_App_Stream
     (Conn      : in out QUIC_Connection;
      Pool      : in out Stream_Buf_Pool;
      Is_Uni    : Boolean;
      Stream_ID : out VarInt_Value;
      Status    : out Status_Code)
   is
      Idx : Stream_Index;
   begin
      Ensure_Valid_Manager (Conn.Streams);
      Open_Local_Stream
        (Conn.Streams, Pool, Is_Uni, Conn.Is_Server, Stream_ID, Idx, Status);
      pragma Unreferenced (Idx);
      if Status /= Ok
        and then Conn.Streams.Last_Proto_Status = Stream_Err_Limit
      then
         if Is_Uni then
            Conn.Pending_Stm_Uni_Blk := True;
         else
            Conn.Pending_Stm_Bidi_Blk := True;
         end if;
      end if;
   end Open_Local_App_Stream;

   procedure Build_Graceful_Close
     (Conn       : in out QUIC_Connection;
      Out_Packet : out Datagram;
      Status     : out Status_Code) is
   begin
      Send_Connection_Close_1RTT (Conn, Err_No_Error, Out_Packet, Status);
   end Build_Graceful_Close;

   procedure Append_Alt_CID_And_Token_Frames
     (Conn         : in out QUIC_Connection;
      New_Alt_CID  : Connection_ID;
      Reset_Secret : Byte_Array;
      New_Token    : Byte_Array;
      Frame_Buf    : in out Datagram_Buffer;
      Pos          : in out Positive;
      Status       : out Status_Code)
   with
     Pre  =>
       Conn.Active
       and then Conn.Is_Server
       and then Conn.State = QUIC_Established
       and then New_Alt_CID.Length >= 1
       and then New_Alt_CID.Length <= Protocol_Max_CID_Length
       and then Reset_Secret'Length >= 16
       and then Reset_Secret'Length <= 64
       and then New_Token'Length >= 1
       and then New_Token'Length <= 256
       and then Pos <= Max_Datagram_Size - 32,
     Post =>
       Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then (if Status = Ok then Pos <= Max_Datagram_Size - 31)
   is
      W      : Natural;
      Digest : SHA256_Digest;
      St     : Status_Code;
   begin
      if Conn.Peer_Params.Active_CID_Limit >= 2
        and then Conn.Issued_CID_Seq < Conn.Peer_Params.Active_CID_Limit - 1
      then
         declare
            R_Tok : Frame_Reset_Token;
         begin
            Digest :=
              HMAC (Reset_Secret, New_Alt_CID.Data (1 .. New_Alt_CID.Length));
            for I in 1 .. 16 loop
               pragma Loop_Invariant (True);
               R_Tok (I) := Digest (I);
            end loop;
            Conn.Issued_CID_Seq := Conn.Issued_CID_Seq + 1;
            Conn.Alt_CID := New_Alt_CID;
            Conn.Has_Alt_CID := True;
            Conn.Extra_CIDs (1) :=
              (Active => True, Seq => Conn.Issued_CID_Seq, CID => New_Alt_CID);
            Encode_New_CID
              (Seq_Num         => Conn.Issued_CID_Seq,
               Retire_Prior_To => 0,
               CID_Len         => New_Alt_CID.Length,
               CID_Bytes       => New_Alt_CID.Data (1 .. New_Alt_CID.Length),
               Reset_Token     => R_Tok,
               Buf             => Frame_Buf,
               Offset          => Pos,
               Written         => W,
               Status          => St);
            if St = Ok and then W <= Max_Datagram_Size - 32 - Pos + 1 then
               Pos := Pos + W;
            end if;
         end;
      end if;

      if Pos > Max_Datagram_Size - 32 then
         Status := Buffer_Too_Small;
         return;
      end if;
      Encode_New_Token (New_Token, Frame_Buf, Pos, W, St);
      if St /= Ok or else W > Max_Datagram_Size - 32 - Pos + 1 then
         Status := (if St /= Ok then St else Buffer_Too_Small);
         return;
      end if;
      Pos := Pos + W;
      Status := Ok;
   end Append_Alt_CID_And_Token_Frames;

   procedure Emit_Post_Handshake_Controls
     (Conn         : in out QUIC_Connection;
      New_Alt_CID  : Connection_ID;
      Reset_Secret : Byte_Array;
      New_Token    : Byte_Array;
      Out_Packet   : out Datagram;
      Status       : out Status_Code)
   is
      Frame_Buf : Datagram_Buffer := [others => 0];
      Pos       : Positive := 1;
      St        : Status_Code;
   begin
      Out_Packet := Empty_Datagram;
      Append_Alt_CID_And_Token_Frames
        (Conn, New_Alt_CID, Reset_Secret, New_Token, Frame_Buf, Pos, St);
      if St /= Ok or else Pos = 1 then
         Status := (if St /= Ok then St else Invalid_Length);
         return;
      end if;
      Send_Conn_Short_Packet
        (Conn, Frame_Buf (1 .. Pos - 1), Out_Packet, Status);
   end Emit_Post_Handshake_Controls;

   procedure Record_Rx_ECN (Conn : in out QUIC_Connection; ECN : ECN_Codepoint)
   is
   begin
      case ECN is
         when ECN_ECT0    =>
            if Conn.ECN_ECT0_Rx < Max_VarInt then
               Conn.ECN_ECT0_Rx := Conn.ECN_ECT0_Rx + 1;
            end if;

         when ECN_ECT1    =>
            if Conn.ECN_ECT1_Rx < Max_VarInt then
               Conn.ECN_ECT1_Rx := Conn.ECN_ECT1_Rx + 1;
            end if;

         when ECN_CE      =>
            if Conn.ECN_CE_Rx < Max_VarInt then
               Conn.ECN_CE_Rx := Conn.ECN_CE_Rx + 1;
            end if;

         when ECN_Not_ECT =>
            null;
      end case;
   end Record_Rx_ECN;

   procedure Server_Accept_Initial_TLS13_0RTT
     (Conn               : out QUIC_Connection;
      HS                 : out Handshake_Buffer;
      Client_Peer        : Endpoint;
      Server_CID         : Connection_ID;
      Server_Secret      : X25519_Key;
      Server_Random      : Random_Bytes;
      TLS_Cfg            : Server_TLS_Config;
      Ticket_Key         : Sparquic.AES_GCM.AES128_Key;
      Replay             : in out Early_Data_Replay_Filter;
      In_Initial         : Datagram;
      Out_Initial        : out Datagram;
      Out_Handshake      : out Datagram;
      Out_Handshake_2    : out Datagram;
      Out_Handshake_3    : out Datagram;
      Out_Handshake_4    : out Datagram;
      Status             : out Status_Code;
      Used_Retry         : Boolean := False;
      Orig_DCID_Override : Connection_ID := Empty_CID;
      Cur_Ms             : U64 := 0) is
   begin
      Server_Accept_Initial_TLS13_Internal
        (Conn               => Conn,
         HS                 => HS,
         Client_Peer        => Client_Peer,
         Server_CID         => Server_CID,
         Server_Secret      => Server_Secret,
         Server_Random      => Server_Random,
         TLS_Cfg            => TLS_Cfg,
         Use_0RTT           => True,
         Ticket_Key         => Ticket_Key,
         Replay             => Replay,
         In_Initial         => In_Initial,
         Out_Initial        => Out_Initial,
         Out_Handshake      => Out_Handshake,
         Out_Handshake_2    => Out_Handshake_2,
         Out_Handshake_3    => Out_Handshake_3,
         Out_Handshake_4    => Out_Handshake_4,
         Status             => Status,
         Used_Retry         => Used_Retry,
         Orig_DCID_Override => Orig_DCID_Override,
         Cur_Ms             => Cur_Ms);
   end Server_Accept_Initial_TLS13_0RTT;

   procedure Server_Accept_Initial_TLS13_0RTT_In_Slot
     (Conn               : in out QUIC_Connection;
      HS                 : out Handshake_Buffer;
      Client_Peer        : Endpoint;
      Server_CID         : Connection_ID;
      Server_Secret      : X25519_Key;
      Server_Random      : Random_Bytes;
      TLS_Cfg            : Server_TLS_Config;
      Ticket_Key         : Sparquic.AES_GCM.AES128_Key;
      Replay             : in out Early_Data_Replay_Filter;
      In_Initial         : Datagram;
      Out_Initial        : out Datagram;
      Out_Handshake      : out Datagram;
      Out_Handshake_2    : out Datagram;
      Out_Handshake_3    : out Datagram;
      Out_Handshake_4    : out Datagram;
      Status             : out Status_Code;
      Used_Retry         : Boolean := False;
      Orig_DCID_Override : Connection_ID := Empty_CID;
      App_Cfg            : Server_App_Config := Default_Server_App_Config;
      Cur_Ms             : U64 := 0) is
   begin
      Server_Accept_Initial_TLS13_Internal
        (Conn               => Conn,
         HS                 => HS,
         Client_Peer        => Client_Peer,
         Server_CID         => Server_CID,
         Server_Secret      => Server_Secret,
         Server_Random      => Server_Random,
         TLS_Cfg            => TLS_Cfg,
         Use_0RTT           => True,
         Ticket_Key         => Ticket_Key,
         Replay             => Replay,
         In_Initial         => In_Initial,
         Out_Initial        => Out_Initial,
         Out_Handshake      => Out_Handshake,
         Out_Handshake_2    => Out_Handshake_2,
         Out_Handshake_3    => Out_Handshake_3,
         Out_Handshake_4    => Out_Handshake_4,
         Status             => Status,
         Used_Retry         => Used_Retry,
         Orig_DCID_Override => Orig_DCID_Override,
         App_Cfg            => App_Cfg,
         Cur_Ms             => Cur_Ms);
   end Server_Accept_Initial_TLS13_0RTT_In_Slot;

   procedure Server_Process_Zero_RTT_Packet
     (Conn         : in out QUIC_Connection;
      Pool         : in out Stream_Buf_Pool;
      From_Peer    : Endpoint;
      In_Zero_RTT  : Datagram;
      Events       : out App_Packet_Events;
      Packet_Bytes : out Natural;
      Status       : out Status_Code)
   is
      pragma Unreferenced (From_Peer);
      Parsed    : Parsed_Handshake;
      F_Info    : Frame_Info;
      F_Cons    : Natural;
      FPos      : Positive;
      St        : Status_Code;
      Stop_Loop : Boolean;
      Res_Sm    : Natural := 0;
      Res_Lg    : Natural := 0;
      Dummy_Def : Boolean;
   begin
      Events := Empty_App_Events;
      Packet_Bytes := 0;

      if not Conn.Has_Zero_RTT_Keys then
         Status := Auth_Failed;
         return;
      end if;

      Parse_Protected_Zero_RTT
        (Wire        => In_Zero_RTT,
         Keys        => Conn.Zero_RTT_Client_Keys,
         Largest_PN  => Conn.Largest_Zero_RTT_PN,
         Has_Largest => Conn.Has_Recv_Zero_RTT_PN,
         Result      => Parsed,
         Status      => St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      Packet_Bytes := Parsed.Packet_Bytes;
      if Conn.Has_Recv_Zero_RTT_PN
        and then Parsed.Packet_Number <= Conn.Largest_Zero_RTT_PN
      then
         Events.Replay_Dropped := True;
         Status := Ok;
         return;
      end if;
      Conn.Has_Recv_Zero_RTT_PN := True;
      Conn.Largest_Zero_RTT_PN := Parsed.Packet_Number;

      Ensure_Valid_Manager (Conn.Streams);
      FPos := 1;
      while FPos <= Parsed.Payload.Length loop
         pragma
           Loop_Invariant
             (FPos >= 1
              and then FPos <= Parsed.Payload.Length
              and then Is_Valid_Manager (Conn.Streams)
              and then Is_Valid_Pool (Pool));
         pragma Loop_Variant (Increases => FPos);
         declare
            F_Err : U64;
         begin
            Decode_Frame_Ex
              (Parsed.Payload.Data,
               FPos,
               Parsed.Payload.Length,
               F_Info,
               F_Cons,
               F_Err,
               St);
            if St /= Ok or else F_Cons = 0 then
               if F_Err /= Err_No_Error then
                  Events.Got_Proto_Error := True;
                  Events.Proto_Error := F_Err;
               end if;
               exit;
            end if;
            if not Is_Frame_Allowed_In_Space (F_Info.Kind, App_Data_Space) then
               Events.Got_Proto_Error := True;
               Events.Proto_Error := Err_Protocol_Violation;
               exit;
            end if;
         end;

         if F_Info.Kind = Stream_Frame then
            Process_1RTT_Stream
              (Conn.Streams,
               Pool,
               Conn.Is_Server,
               Parsed.Payload.Data,
               Parsed.Payload.Length,
               F_Info,
               Conn.Total_Stream_Rx,
               Conn.Max_Data_Limit,
               Events,
               Stop_Loop,
               Check_Backpressure => False,
               Reserved_Small     => Res_Sm,
               Reserved_Large     => Res_Lg,
               Deferred           => Dummy_Def);
            exit when Stop_Loop;
         elsif F_Info.Kind = Reset_Stream_Frame
           or else F_Info.Kind = Stop_Sending_Frame
           or else F_Info.Kind = Max_Data_Frame
           or else F_Info.Kind = Max_Stream_Data_Frame
           or else F_Info.Kind = Data_Blocked_Frame
           or else F_Info.Kind = Stream_Data_Blocked_Frame
           or else F_Info.Kind = Streams_Blocked_Bidi_Frame
           or else F_Info.Kind = Streams_Blocked_Uni_Frame
           or else F_Info.Kind = Ping_Frame
           or else F_Info.Kind = Padding_Frame
         then
            Process_1RTT_Control_Frame
              (Conn.Streams, Pool, Conn.Is_Server, F_Info, Events, Stop_Loop);
            exit when Stop_Loop;
         else
            Events.Got_Proto_Error := True;
            Events.Proto_Error := Err_Protocol_Violation;
            exit;
         end if;

         exit when F_Cons > Parsed.Payload.Length - FPos;
         FPos := FPos + F_Cons;
      end loop;

      Status := Ok;
   end Server_Process_Zero_RTT_Packet;

   procedure Append_New_Session_Ticket_Frame
     (Conn       : QUIC_Connection;
      Ticket_Key : Sparquic.AES_GCM.AES128_Key;
      Ticket_IV  : Sparquic.AES_GCM.GCM_Nonce;
      Age_Add    : U32;
      Frame_B    : in out Datagram_Buffer;
      Pos        : in out Positive;
      Status     : out Status_Code;
      Cur_Ms     : U64 := 0)
   with
     Pre  =>
       Conn.Active
       and then Conn.Is_Server
       and then Pos <= Max_Datagram_Size - 31,
     Post => (if Status = Ok then Pos <= Max_Datagram_Size - 31)
   is
      Tkt_Msg : Byte_Array (1 .. 180);
      Tkt_Len : Natural;
      FW      : Natural;
      St      : Status_Code;
   begin
      if not Conn.Has_Full_HS_Hash or else Pos > Max_Datagram_Size - 32 then
         Status := Invalid_Header;
         return;
      end if;

      Build_New_Session_Ticket
        (Handshake_Secret     => Conn.Handshake_Secret,
         Handshake_Secret_384 => Conn.Handshake_Secret_384,
         Full_HS_Hash         => Conn.Full_HS_Hash,
         Full_HS_Hash_384     => Conn.Full_HS_Hash_384,
         Alg                  => Conn.Negotiated_Cipher,
         ALPN                 => Conn.Negotiated_Proto,
         Is_V2                => (Conn.Version = QUIC_Version_2),
         Ticket_AEAD_Key      => Ticket_Key,
         Ticket_Nonce_IV      => Ticket_IV,
         Ticket_Age_Add       => Age_Add,
         Out_Msg              => Tkt_Msg,
         Out_Len              => Tkt_Len,
         Status               => St,
         Issued_Ms            => Cur_Ms);
      if St /= Ok or else Tkt_Len = 0 or else Tkt_Len > Max_Datagram_Size - 64
      then
         Status := (if St /= Ok then St else Buffer_Too_Small);
         return;
      end if;

      Encode_Crypto (0, Tkt_Msg (1 .. Tkt_Len), Frame_B, Pos, FW, St);
      if St /= Ok or else FW = 0 or else FW > Max_Datagram_Size - 32 - Pos + 1
      then
         Status := (if St /= Ok then St else Buffer_Too_Small);
         return;
      end if;
      Pos := Pos + FW;
      Status := Ok;
   end Append_New_Session_Ticket_Frame;

   procedure Emit_New_Session_Ticket
     (Conn       : in out QUIC_Connection;
      Ticket_Key : Sparquic.AES_GCM.AES128_Key;
      Ticket_IV  : Sparquic.AES_GCM.GCM_Nonce;
      Age_Add    : U32;
      Out_Packet : out Datagram;
      Status     : out Status_Code;
      Cur_Ms     : U64 := 0)
   is
      Frame_B : Datagram_Buffer := [others => 0];
      Pos     : Positive := 1;
      St      : Status_Code;
   begin
      Out_Packet := Empty_Datagram;
      Append_New_Session_Ticket_Frame
        (Conn, Ticket_Key, Ticket_IV, Age_Add, Frame_B, Pos, St, Cur_Ms);
      if St /= Ok or else Pos = 1 then
         Status := (if St /= Ok then St else Invalid_Length);
         return;
      end if;

      Send_Conn_Short_Packet
        (Conn, Frame_B (1 .. Pos - 1), Out_Packet, Status);
   end Emit_New_Session_Ticket;

   procedure Emit_Post_Handshake_Bundle
     (Conn                   : in out QUIC_Connection;
      New_Alt_CID            : Connection_ID;
      Reset_Secret           : Byte_Array;
      New_Token              : Byte_Array;
      Ticket_Key             : Sparquic.AES_GCM.AES128_Key;
      Ticket_IV              : Sparquic.AES_GCM.GCM_Nonce;
      Age_Add                : U32;
      Out_Packet             : out Datagram;
      Status                 : out Status_Code;
      Include_Handshake_Done : Boolean := True;
      Cur_Ms                 : U64 := 0;
      Issue_Ticket           : Boolean := True)
   is
      Frame_Buf : Datagram_Buffer := [others => 0];
      Pos       : Positive := 1;
      W         : Natural;
      St        : Status_Code;
   begin
      Out_Packet := Empty_Datagram;

      if Include_Handshake_Done then
         Encode_Handshake_Done (Frame_Buf, Pos, W, St);
         if St /= Ok then
            Status := St;
            return;
         end if;
         Pos := Pos + W;
      end if;

      if Pos <= Max_Datagram_Size - 32 then
         Append_Alt_CID_And_Token_Frames
           (Conn, New_Alt_CID, Reset_Secret, New_Token, Frame_Buf, Pos, St);
      else
         St := Buffer_Too_Small;
      end if;

      if St /= Ok then
         --  Ensure HANDSHAKE_DONE is never lost even if control frames overflow
         if Include_Handshake_Done
           and then Pos >= 2
           and then Pos - 1 <= Max_Datagram_Size - 32
         then
            Send_Conn_Short_Packet
              (Conn, Frame_Buf (1 .. Pos - 1), Out_Packet, Status);
         else
            Status := St;
         end if;
         return;
      end if;

      if Issue_Ticket and then Pos <= Max_Datagram_Size - 32 then
         declare
            Pos_With_Tkt : Positive := Pos;
            Tkt_St       : Status_Code;
         begin
            Append_New_Session_Ticket_Frame
              (Conn,
               Ticket_Key,
               Ticket_IV,
               Age_Add,
               Frame_Buf,
               Pos_With_Tkt,
               Tkt_St,
               Cur_Ms);
            if Tkt_St = Ok and then Pos_With_Tkt - 1 <= Max_Datagram_Size - 32
            then
               Pos := Pos_With_Tkt;
            end if;
         end;
      end if;

      if Pos = 1 or else Pos - 1 > Max_Datagram_Size - 32 then
         Status := Buffer_Too_Small;
         return;
      end if;

      Send_Conn_Short_Packet
        (Conn, Frame_Buf (1 .. Pos - 1), Out_Packet, Status);
   end Emit_Post_Handshake_Bundle;

   procedure Maybe_Build_MTU_Probe
     (Conn      : in out QUIC_Connection;
      Now_Ms    : U64;
      Out_Probe : out Datagram;
      Sent      : out Boolean)
   is
      Target_MTU : Positive;
      Overhead   : constant Positive :=
        1 + Conn.Remote_CID.Length + 2 + Sparquic.AES_GCM.Tag_Size;
      Plain_Len  : Natural;
      Buf        : Datagram_Buffer := [others => 0];
      Sent_PN    : Packet_Number_Value;
      St         : Status_Code;
      Rec_St     : Status_Code;
   begin
      Out_Probe := Empty_Datagram;
      Sent := False;

      if Conn.MTU_Probe_Stage >= 2
        or else Conn.MTU_Probe_In_Flight
        or else not Can_Send_Congestion (Conn.Rec, 1472)
      then
         return;
      end if;

      Target_MTU := (if Conn.MTU_Probe_Stage = 0 then 1472 else 1360);
      if Conn.Peer_Params.Max_UDP_Payload_Size < U64 (Target_MTU) then
         if Conn.MTU_Probe_Stage = 0
           and then Conn.Peer_Params.Max_UDP_Payload_Size >= 1360
         then
            Conn.MTU_Probe_Stage := 1;
            Target_MTU := 1360;
         else
            Conn.MTU_Probe_Stage := 2;
            return;
         end if;
      end if;
      if Target_MTU > Max_Datagram_Size or else Target_MTU <= Overhead + 1 then
         Conn.MTU_Probe_Stage := 2;
         return;
      end if;

      Plain_Len := Target_MTU - Overhead;
      if Plain_Len > Max_Datagram_Size - 32 then
         return;
      end if;
      Buf (1) := 16#01#; --  PING + zero PADDING up to Target_MTU
      Sent_PN := Conn.Next_App_PN;
      Send_Conn_Short_Packet (Conn, Buf (1 .. Plain_Len), Out_Probe, St);
      if St = Ok and then Out_Probe.Length > 0 then
         On_Packet_Sent
           (Conn.Rec,
            Sent_PN,
            Now_Ms,
            Out_Probe.Length,
            Rec_St,
            Is_MTU_Probe => True);
         if Rec_St = Ok then
            Conn.MTU_Probe_In_Flight := True;
            Sent := True;
         end if;
      end if;
   end Maybe_Build_MTU_Probe;

   procedure Send_App_Datagram
     (Conn       : in out QUIC_Connection;
      Data       : Byte_Array;
      Out_Packet : out Datagram;
      Status     : out Status_Code)
   is
      Frame_Buf : Datagram_Buffer := [others => 0];
      W         : Natural;
      St        : Status_Code;
   begin
      Out_Packet := Empty_Datagram;
      if Conn.Peer_Params.Max_Datagram_Frame_Size = 0
        or else U64 (1 + Data'Length) > Conn.Peer_Params.Max_Datagram_Frame_Size
      then
         Status := Invalid_Length;
         return;
      end if;

      Encode_Datagram (Data, With_Length => False, Buf => Frame_Buf, Offset => 1, Written => W, Status => St);
      if St /= Ok or else W = 0 or else W > Max_Datagram_Size - 32 then
         Status := (if St /= Ok then St else Buffer_Too_Small);
         return;
      end if;

      Send_Conn_Short_Packet (Conn, Frame_Buf (1 .. W), Out_Packet, Status);
   end Send_App_Datagram;

   procedure Send_Stop_Sending_1RTT
     (Conn       : in out QUIC_Connection;
      Stream_ID  : VarInt_Value;
      Error_Code : VarInt_Value;
      Out_Packet : out Datagram;
      Status     : out Status_Code)
   is
      Frame_Buf : Datagram_Buffer := [others => 0];
      W         : Natural;
      St        : Status_Code;
   begin
      Out_Packet := Empty_Datagram;
      Encode_Stop_Sending (Stream_ID, Error_Code, Frame_Buf, 1, W, St);
      if St /= Ok or else W = 0 or else W > Max_Datagram_Size - 32 then
         Status := (if St /= Ok then St else Buffer_Too_Small);
         return;
      end if;
      Send_Conn_Short_Packet (Conn, Frame_Buf (1 .. W), Out_Packet, Status);
   end Send_Stop_Sending_1RTT;

   procedure Issue_New_Local_CID
     (Conn         : in out QUIC_Connection;
      New_CID      : Connection_ID;
      Reset_Secret : Byte_Array;
      Out_Packet   : out Datagram;
      Status       : out Status_Code)
   is
      Frame_Buf : Datagram_Buffer := [others => 0];
      Slot_Idx  : Extra_CID_Index := Extra_CID_Index'First;
      Got_Slot  : Boolean := False;
      Digest    : SHA256_Digest;
      R_Tok     : Frame_Reset_Token;
      W         : Natural;
      St        : Status_Code;
   begin
      Out_Packet := Empty_Datagram;
      for K in Extra_CID_Index loop
         pragma Loop_Invariant (not Got_Slot);
         if not Conn.Extra_CIDs (K).Active then
            Slot_Idx := K;
            Got_Slot := True;
            exit;
         end if;
      end loop;
      if not Got_Slot then
         Status := Table_Full;
         return;
      end if;
      if Conn.Issued_CID_Seq >= Max_VarInt then
         Status := Invalid_Length;
         return;
      end if;

      Digest := HMAC (Reset_Secret, New_CID.Data (1 .. New_CID.Length));
      for I in 1 .. 16 loop
         pragma Loop_Invariant (True);
         R_Tok (I) := Digest (I);
      end loop;
      Conn.Issued_CID_Seq := Conn.Issued_CID_Seq + 1;
      Conn.Extra_CIDs (Slot_Idx) :=
        (Active => True, Seq => Conn.Issued_CID_Seq, CID => New_CID);
      if Slot_Idx = 1 then
         Conn.Alt_CID     := New_CID;
         Conn.Has_Alt_CID := True;
      end if;

      Encode_New_CID
        (Seq_Num         => Conn.Issued_CID_Seq,
         Retire_Prior_To => 0,
         CID_Len         => New_CID.Length,
         CID_Bytes       => New_CID.Data (1 .. New_CID.Length),
         Reset_Token     => R_Tok,
         Buf             => Frame_Buf,
         Offset          => 1,
         Written         => W,
         Status          => St);
      if St /= Ok or else W = 0 or else W > Max_Datagram_Size - 32 then
         Status := (if St /= Ok then St else Buffer_Too_Small);
         return;
      end if;

      Send_Conn_Short_Packet (Conn, Frame_Buf (1 .. W), Out_Packet, Status);
   end Issue_New_Local_CID;

   function Get_Stats (Conn : QUIC_Connection) return Connection_Stats is
   begin
      return
        (State            => Conn.State,
         Negotiated_Proto => Conn.Negotiated_Proto,
         CC_Algo          => Conn.Rec.Algo,
         Bytes_Received   => Conn.Bytes_Received,
         Bytes_Sent       => Conn.Bytes_Sent,
         Min_RTT_Ms       => Conn.Rec.RTT.Min_RTT_Ms,
         Smoothed_RTT_Ms  => Conn.Rec.RTT.Smoothed_RTT_Ms,
         RTTVar_Ms        => Conn.Rec.RTT.RTT_Var_Ms,
         CWND             => Conn.Rec.Congestion_Window,
         Bytes_In_Flight  => Conn.Rec.Bytes_In_Flight,
         Path_MTU         => Positive'Max (1, Conn.Current_PLPMTU),
         Active_Streams   => Conn.Streams.Active_Count,
         Key_Phase        => Conn.Current_Key_Phase);
   end Get_Stats;

end Sparquic.Connection;
