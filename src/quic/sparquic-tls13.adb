pragma SPARK_Mode (On);

package body Sparquic.TLS13 is

   --  SHA-256("") & SHA-384("") per FIPS 180-4 (RFC 8446 Section 7.1 "derived" step)
   Empty_SHA256 : constant SHA256_Digest :=
     [16#E3#, 16#B0#, 16#C4#, 16#42#, 16#98#, 16#FC#, 16#1C#, 16#14#,
      16#9A#, 16#FB#, 16#F4#, 16#C8#, 16#99#, 16#6F#, 16#B9#, 16#24#,
      16#27#, 16#AE#, 16#41#, 16#E4#, 16#64#, 16#9B#, 16#93#, 16#4C#,
      16#A4#, 16#95#, 16#99#, 16#1B#, 16#78#, 16#52#, 16#B8#, 16#55#];

   Empty_SHA384 : constant SHA384_Digest :=
     [16#38#, 16#B0#, 16#60#, 16#A7#, 16#51#, 16#AC#, 16#96#, 16#38#,
      16#4C#, 16#D9#, 16#32#, 16#7E#, 16#B1#, 16#B1#, 16#E3#, 16#6A#,
      16#21#, 16#FD#, 16#B7#, 16#11#, 16#14#, 16#BE#, 16#07#, 16#43#,
      16#4C#, 16#0C#, 16#C7#, 16#BF#, 16#63#, 16#F6#, 16#E1#, 16#DA#,
      16#27#, 16#4E#, 16#DE#, 16#BF#, 16#E7#, 16#6F#, 16#65#, 16#FB#,
      16#D5#, 16#1A#, 16#D2#, 16#F1#, 16#48#, 16#98#, 16#B9#, 16#5B#];

   function Read_U16 (B : Byte_Array; Off : Positive) return U16 is
     (U16 (B (Off)) * 256 + U16 (B (Off + 1)))
   with
     Pre => Off >= B'First and then Off < B'Last;

   function Read_U24 (B : Byte_Array; Off : Positive) return Natural is
     (Natural (B (Off)) * 65536
      + Natural (B (Off + 1)) * 256
      + Natural (B (Off + 2)))
   with
     Pre => Off >= B'First and then Off <= B'Last and then B'Last - Off >= 2;

   procedure Write_U16 (B : in out Byte_Array; Off : Positive; V : U16) with
     Pre  => Off >= B'First and then Off < B'Last,
     Post => (for all I in B'Range =>
                (if I < Off or else I > Off + 1 then B (I) = B'Old (I)))
   is
   begin
      B (Off)     := Byte (V / 256);
      B (Off + 1) := Byte (V mod 256);
   end Write_U16;

   procedure Write_U24 (B : in out Byte_Array; Off : Positive; V : Natural) with
     Pre  => Off >= B'First and then Off <= B'Last
       and then B'Last - Off >= 2 and then V < 2**24,
     Post => (for all I in B'Range =>
                (if I < Off or else I > Off + 2 then B (I) = B'Old (I)))
   is
   begin
      B (Off)     := Byte (V / 65536);
      B (Off + 1) := Byte ((V / 256) mod 256);
      B (Off + 2) := Byte (V mod 256);
   end Write_U24;

   function Derive_Secret
     (Secret          : SHA256_Digest;
      Label           : String;
      Transcript_Hash : SHA256_Digest) return SHA256_Digest
   is
      Out_Digest : SHA256_Digest;
   begin
      HKDF_Expand_Label_Context (Secret, Label, Transcript_Hash, Out_Digest);
      return Out_Digest;
   end Derive_Secret;

   function Derive_Secret_384
     (Secret          : SHA384_Digest;
      Label           : String;
      Transcript_Hash : SHA384_Digest) return SHA384_Digest
   is
      Out_Digest : SHA384_Digest;
   begin
      HKDF_Expand_Label_Context_384 (Secret, Label, Transcript_Hash, Out_Digest);
      return Out_Digest;
   end Derive_Secret_384;

   procedure Compute_Handshake_Keys_Alg
     (Shared_Secret    : Byte_Array;
      CH_SH_Hash       : SHA256_Digest;
      Alg              : AEAD_Algorithm;
      Handshake_Secret : out SHA256_Digest;
      Client_HS_Keys   : out QUIC_Keys;
      Server_HS_Keys   : out QUIC_Keys;
      Is_V2            : Boolean := False)
   is
      Early_Secret : constant SHA256_Digest :=
        HKDF_Extract (Salt => Zero_Digest, IKM => Zero_Digest);
      Derived      : constant SHA256_Digest :=
        Derive_Secret (Early_Secret, "derived", Empty_SHA256);
      Cli_HS_Sec   : SHA256_Digest;
      Srv_HS_Sec   : SHA256_Digest;
   begin
      Handshake_Secret := HKDF_Extract (Salt => Derived, IKM => Shared_Secret);
      Cli_HS_Sec       := Derive_Secret (Handshake_Secret, "c hs traffic", CH_SH_Hash);
      Srv_HS_Sec       := Derive_Secret (Handshake_Secret, "s hs traffic", CH_SH_Hash);

      Derive_Packet_Keys_Alg (Cli_HS_Sec, Alg, Client_HS_Keys, Is_V2 => Is_V2);
      Derive_Packet_Keys_Alg (Srv_HS_Sec, Alg, Server_HS_Keys, Is_V2 => Is_V2);
   end Compute_Handshake_Keys_Alg;

   procedure Compute_Handshake_Keys_384
     (Shared_Secret        : Byte_Array;
      CH_SH_Hash           : SHA384_Digest;
      Handshake_Secret_384 : out SHA384_Digest;
      Client_HS_Keys       : out QUIC_Keys;
      Server_HS_Keys       : out QUIC_Keys;
      Is_V2                : Boolean := False)
   is
      Early_Secret : constant SHA384_Digest :=
        HKDF_Extract_384 (Salt => Zero_Digest_384, IKM => Zero_Digest_384);
      Derived      : constant SHA384_Digest :=
        Derive_Secret_384 (Early_Secret, "derived", Empty_SHA384);
      Cli_HS_Sec   : SHA384_Digest;
      Srv_HS_Sec   : SHA384_Digest;
   begin
      Handshake_Secret_384 := HKDF_Extract_384 (Salt => Derived, IKM => Shared_Secret);
      Cli_HS_Sec           := Derive_Secret_384 (Handshake_Secret_384, "c hs traffic", CH_SH_Hash);
      Srv_HS_Sec           := Derive_Secret_384 (Handshake_Secret_384, "s hs traffic", CH_SH_Hash);

      Derive_Packet_Keys_384 (Cli_HS_Sec, Client_HS_Keys, Is_V2 => Is_V2);
      Derive_Packet_Keys_384 (Srv_HS_Sec, Server_HS_Keys, Is_V2 => Is_V2);
   end Compute_Handshake_Keys_384;

   procedure Compute_Handshake_Keys
     (Shared_Secret    : X25519_Key;
      CH_SH_Hash       : SHA256_Digest;
      Handshake_Secret : out SHA256_Digest;
      Client_HS_Keys   : out QUIC_Keys;
      Server_HS_Keys   : out QUIC_Keys)
   is
   begin
      Compute_Handshake_Keys_Alg
        (Shared_Secret, CH_SH_Hash, AEAD_AES_128_GCM,
         Handshake_Secret, Client_HS_Keys, Server_HS_Keys);
   end Compute_Handshake_Keys;

   procedure Compute_Application_Keys_Alg
     (Handshake_Secret : SHA256_Digest;
      Server_HS_Hash   : SHA256_Digest;
      Alg              : AEAD_Algorithm;
      Client_App_Keys  : out QUIC_Keys;
      Server_App_Keys  : out QUIC_Keys;
      Is_V2            : Boolean := False)
   is
      Derived       : constant SHA256_Digest :=
        Derive_Secret (Handshake_Secret, "derived", Empty_SHA256);
      Master_Secret : constant SHA256_Digest :=
        HKDF_Extract (Salt => Derived, IKM => Zero_Digest);
      Cli_App_Sec   : constant SHA256_Digest :=
        Derive_Secret (Master_Secret, "c ap traffic", Server_HS_Hash);
      Srv_App_Sec   : constant SHA256_Digest :=
        Derive_Secret (Master_Secret, "s ap traffic", Server_HS_Hash);
   begin
      Derive_Packet_Keys_Alg (Cli_App_Sec, Alg, Client_App_Keys, Is_V2 => Is_V2);
      Derive_Packet_Keys_Alg (Srv_App_Sec, Alg, Server_App_Keys, Is_V2 => Is_V2);
   end Compute_Application_Keys_Alg;

   procedure Compute_Application_Keys_384
     (Handshake_Secret_384 : SHA384_Digest;
      Server_HS_Hash       : SHA384_Digest;
      Client_App_Keys      : out QUIC_Keys;
      Server_App_Keys      : out QUIC_Keys;
      Is_V2                : Boolean := False)
   is
      Derived       : constant SHA384_Digest :=
        Derive_Secret_384 (Handshake_Secret_384, "derived", Empty_SHA384);
      Master_Secret : constant SHA384_Digest :=
        HKDF_Extract_384 (Salt => Derived, IKM => Zero_Digest_384);
      Cli_App_Sec   : constant SHA384_Digest :=
        Derive_Secret_384 (Master_Secret, "c ap traffic", Server_HS_Hash);
      Srv_App_Sec   : constant SHA384_Digest :=
        Derive_Secret_384 (Master_Secret, "s ap traffic", Server_HS_Hash);
   begin
      Derive_Packet_Keys_384 (Cli_App_Sec, Client_App_Keys, Is_V2 => Is_V2);
      Derive_Packet_Keys_384 (Srv_App_Sec, Server_App_Keys, Is_V2 => Is_V2);
   end Compute_Application_Keys_384;

   procedure Compute_Application_Keys
     (Handshake_Secret : SHA256_Digest;
      Server_HS_Hash   : SHA256_Digest;
      Client_App_Keys  : out QUIC_Keys;
      Server_App_Keys  : out QUIC_Keys)
   is
   begin
      Compute_Application_Keys_Alg
        (Handshake_Secret, Server_HS_Hash, AEAD_AES_128_GCM, Client_App_Keys, Server_App_Keys);
   end Compute_Application_Keys;

   procedure Derive_Next_App_Keys
     (Current : QUIC_Keys;
      Next    : out QUIC_Keys)
   is
      KU_Label : constant String :=
        (if Current.Is_V2 then "quicv2 ku" else "quic ku");
   begin
      if Current.Alg = AEAD_AES_256_GCM then
         declare
            Next_Sec_384 : SHA384_Digest;
         begin
            HKDF_Expand_Label_384 (Current.Secret_384, KU_Label, Next_Sec_384);
            Derive_Packet_Keys_384 (Next_Sec_384, Next, Is_V2 => Current.Is_V2);
         end;
      else
         declare
            Next_Secret : SHA256_Digest;
         begin
            HKDF_Expand_Label (Current.Secret, KU_Label, Next_Secret);
            Derive_Packet_Keys_Alg (Next_Secret, Current.Alg, Next, Is_V2 => Current.Is_V2);
         end;
      end if;
      Next.HP     := Current.HP;     --  RFC 9001 Section 6.1: HP key is not updated
      Next.HP_256 := Current.HP_256;
      Next.HP_RK  := Current.HP_RK;
   end Derive_Next_App_Keys;

   function Compute_Finished_Verify_Data
     (Traffic_Secret  : SHA256_Digest;
      Transcript_Hash : SHA256_Digest) return SHA256_Digest
   is
      Finished_Key : SHA256_Digest;
   begin
      HKDF_Expand_Label (Traffic_Secret, "finished", Finished_Key);
      return HMAC (Finished_Key, Transcript_Hash);
   end Compute_Finished_Verify_Data;

   function Compute_Finished_Verify_Data_384
     (Traffic_Secret  : SHA384_Digest;
      Transcript_Hash : SHA384_Digest) return SHA384_Digest
   is
      Finished_Key : SHA384_Digest;
   begin
      HKDF_Expand_Label_384 (Traffic_Secret, "finished", Finished_Key);
      return HMAC_384 (Finished_Key, Transcript_Hash);
   end Compute_Finished_Verify_Data_384;

   function Digests_Equal_CT (A, B : SHA256_Digest) return Boolean is
      Diff : Byte := 0;
   begin
      for I in A'Range loop
         Diff := Diff or (A (I) xor B (I));
         pragma Loop_Invariant
           ((Diff = 0) = (for all J in A'First .. I => A (J) = B (J)));
      end loop;
      return Diff = 0;
   end Digests_Equal_CT;

   function Digests_384_Equal_CT (A, B : SHA384_Digest) return Boolean is
      Diff : Byte := 0;
   begin
      for I in A'Range loop
         Diff := Diff or (A (I) xor B (I));
         pragma Loop_Invariant
           ((Diff = 0) = (for all J in A'First .. I => A (J) = B (J)));
      end loop;
      return Diff = 0;
   end Digests_384_Equal_CT;

   procedure Append_TP_VarInt
     (Param_ID : VarInt_Value;
      Val      : VarInt_Value;
      Buf      : in out Byte_Array;
      Pos      : in out Positive;
      Status   : out Status_Code)
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Post =>
       (if Status = Ok then Pos > Pos'Old and then Pos <= Buf'Last + 1)
   is
      Val_Len : constant VarInt_Length := Encoded_Length (Val);
      Need    : constant Positive := Encoded_Length (Param_ID) + 1 + Val_Len;
      W       : Natural;
      St      : Status_Code;
   begin
      if Pos > Buf'Last or else Buf'Last - Pos + 1 < Need then
         Status := Buffer_Too_Small;
         return;
      end if;

      Encode (Param_ID, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;

      Buf (Pos) := Byte (Val_Len);
      Pos       := Pos + 1;

      Encode (Val, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos    := Pos + W;
      Status := Ok;
   end Append_TP_VarInt;

   procedure Encode_Transport_Params
     (Params  : Transport_Params;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   is
      Pos : Positive := Offset;
      St  : Status_Code;
   begin
      Written := 0;
      if Offset > Buf'Last then
         Status := Buffer_Too_Small;
         return;
      end if;

      --  0x00: original_destination_connection_id (mandatory for servers per RFC 9000 18.2)
      if Params.Has_Original_DCID then
         if Pos > Buf'Last or else Buf'Last - Pos + 1 < 2 + Params.Original_DCID.Length then
            Status := Buffer_Too_Small;
            return;
         end if;
         Buf (Pos)     := 16#00#;
         Buf (Pos + 1) := Byte (Params.Original_DCID.Length);
         Pos           := Pos + 2;
         for I in 1 .. Params.Original_DCID.Length loop
            pragma Loop_Invariant (Pos <= Buf'Last - Params.Original_DCID.Length + 1);
            Buf (Pos + I - 1) := Params.Original_DCID.Data (I);
         end loop;
         Pos := Pos + Params.Original_DCID.Length;
      end if;

      --  0x01: max_idle_timeout
      Append_TP_VarInt (TP_Max_Idle_Timeout, Params.Max_Idle_Timeout, Buf, Pos, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  0x03: max_udp_payload_size
      Append_TP_VarInt (TP_Max_UDP_Payload_Size, Params.Max_UDP_Payload_Size, Buf, Pos, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  0x04: initial_max_data
      Append_TP_VarInt (TP_Initial_Max_Data, Params.Initial_Max_Data, Buf, Pos, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  0x05: initial_max_stream_data_bidi_local
      Append_TP_VarInt (TP_Initial_Max_Stream_Data_Bidi_Local, Params.Initial_Max_Stream_Data, Buf, Pos, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  0x06: initial_max_stream_data_bidi_remote
      Append_TP_VarInt (TP_Initial_Max_Stream_Data_Bidi_Rem, Params.Initial_Max_Stream_Data_Bidi_Rem, Buf, Pos, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  0x07: initial_max_stream_data_uni
      Append_TP_VarInt (TP_Initial_Max_Stream_Data_Uni, Params.Initial_Max_Stream_Data_Uni, Buf, Pos, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  0x08: initial_max_streams_bidi
      Append_TP_VarInt (TP_Initial_Max_Streams_Bidi, Params.Initial_Max_Streams_Bidi, Buf, Pos, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  0x09: initial_max_streams_uni
      Append_TP_VarInt (TP_Initial_Max_Streams_Uni, Params.Initial_Max_Streams_Uni, Buf, Pos, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  0x0A: ack_delay_exponent
      Append_TP_VarInt (TP_Ack_Delay_Exponent, Params.Ack_Delay_Exponent, Buf, Pos, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  0x0B: max_ack_delay
      Append_TP_VarInt (TP_Max_Ack_Delay, Params.Max_Ack_Delay_Ms, Buf, Pos, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  0x0D: preferred_address (4+2 + 16+2 + 1+CID.Length + 16 = 41 + CID.Length)
      if Params.Has_Preferred_Address then
         declare
            PLen : constant Positive := 41 + Params.Preferred_Address.CID.Length;
         begin
            if Pos > Buf'Last or else Buf'Last - Pos + 1 < 2 + PLen then
               Status := Buffer_Too_Small;
               return;
            end if;
            Buf (Pos)     := 16#0D#;
            Buf (Pos + 1) := Byte (PLen);
            Pos           := Pos + 2;
            for I in 1 .. 4 loop
               pragma Loop_Invariant (Pos <= Buf'Last - PLen + 1);
               Buf (Pos + I - 1) := Params.Preferred_Address.IPv4 (I);
            end loop;
            Write_U16 (Buf, Pos + 4, Params.Preferred_Address.Port4);
            for I in 1 .. 16 loop
               pragma Loop_Invariant (Pos <= Buf'Last - PLen + 1);
               Buf (Pos + 6 + I - 1) := Params.Preferred_Address.IPv6 (I);
            end loop;
            Write_U16 (Buf, Pos + 22, Params.Preferred_Address.Port6);
            Buf (Pos + 24) := Byte (Params.Preferred_Address.CID.Length);
            for I in 1 .. Params.Preferred_Address.CID.Length loop
               pragma Loop_Invariant (Pos <= Buf'Last - PLen + 1);
               Buf (Pos + 25 + I - 1) := Params.Preferred_Address.CID.Data (I);
            end loop;
            for I in 1 .. 16 loop
               pragma Loop_Invariant (Pos <= Buf'Last - PLen + 1);
               Buf (Pos + 25 + Params.Preferred_Address.CID.Length + I - 1) :=
                 Params.Preferred_Address.Reset_Token (I);
            end loop;
            Pos := Pos + PLen;
         end;
      end if;

      --  0x0E: active_connection_id_limit
      Append_TP_VarInt (TP_Active_Connection_ID_Limit, Params.Active_CID_Limit, Buf, Pos, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  0x0F: initial_source_connection_id
      if Pos > Buf'Last or else Buf'Last - Pos + 1 < 2 + Params.Initial_SCID.Length then
         Status := Buffer_Too_Small;
         return;
      end if;
      Buf (Pos)     := 16#0F#;
      Buf (Pos + 1) := Byte (Params.Initial_SCID.Length);
      Pos           := Pos + 2;
      for I in 1 .. Params.Initial_SCID.Length loop
         pragma Loop_Invariant (Pos <= Buf'Last - Params.Initial_SCID.Length + 1);
         Buf (Pos + I - 1) := Params.Initial_SCID.Data (I);
      end loop;
      Pos := Pos + Params.Initial_SCID.Length;

      --  0x10: retry_source_connection_id (mandatory after Stateless Retry per RFC 9000 18.2)
      if Params.Has_Retry_SCID then
         if Pos > Buf'Last or else Buf'Last - Pos + 1 < 2 + Params.Retry_SCID.Length then
            Status := Buffer_Too_Small;
            return;
         end if;
         Buf (Pos)     := 16#10#;
         Buf (Pos + 1) := Byte (Params.Retry_SCID.Length);
         Pos           := Pos + 2;
         for I in 1 .. Params.Retry_SCID.Length loop
            pragma Loop_Invariant (Pos <= Buf'Last - Params.Retry_SCID.Length + 1);
            Buf (Pos + I - 1) := Params.Retry_SCID.Data (I);
         end loop;
         Pos := Pos + Params.Retry_SCID.Length;
      end if;

      --  0x20: max_datagram_frame_size (RFC 9221)
      if Params.Max_Datagram_Frame_Size > 0 then
         Append_TP_VarInt
           (TP_Max_Datagram_Frame_Size, Params.Max_Datagram_Frame_Size, Buf, Pos, St);
         if St /= Ok then
            Status := St;
            return;
         end if;
      end if;

      --  0x2AB2: grease_quic_bit (RFC 9287, zero-length value)
      if Params.Grease_QUIC_Bit then
         if Pos > Buf'Last or else Buf'Last - Pos + 1 < 3 then
            Status := Buffer_Too_Small;
            return;
         end if;
         Buf (Pos)     := 16#6A#;
         Buf (Pos + 1) := 16#B2#;
         Buf (Pos + 2) := 16#00#;
         Pos           := Pos + 3;
      end if;

      Written := Pos - Offset;
      Status  := Ok;
   end Encode_Transport_Params;

   procedure Decode_Transport_Params
     (Buf    : Byte_Array;
      Offset : Positive;
      Limit  : Natural;
      Params : out Transport_Params;
      Status : out Status_Code)
   is
      Pos       : Positive := Offset;
      Param_ID  : VarInt_Value;
      Param_L   : VarInt_Value;
      Val       : VarInt_Value;
      C         : Natural;
      St        : Status_Code;
      PLen      : Natural;
      Seen_Core : array (0 .. 31) of Boolean := [others => False];
      Ext_Seen  : array (1 .. 16) of U64     := [others => 0];
      Ext_Count : Natural                    := 0;

      procedure Fail_TP is
      begin
         Params          := Default_Transport_Params;
         Params.TP_Error := Err_Transport_Parameter_Error;
         Status          := Invalid_Header;
      end Fail_TP;
   begin
      Params := Default_Transport_Params;
      --  Wire defaults per RFC 9000 Section 18.2 when absent from peer's extension
      Params.Max_Idle_Timeout                 := Protocol_Default_Idle_Timeout_Ms;
      Params.Max_UDP_Payload_Size             := Protocol_Default_Max_UDP_Payload;
      Params.Initial_Max_Data                 := Protocol_Default_Initial_Max_Data;
      Params.Initial_Max_Stream_Data          := Protocol_Default_Initial_Stream_Data;
      Params.Initial_Max_Stream_Data_Bidi_Rem := Protocol_Default_Initial_Stream_Data;
      Params.Initial_Max_Stream_Data_Uni      := Protocol_Default_Initial_Stream_Data;
      Params.Initial_Max_Streams_Bidi         := Protocol_Default_Initial_Max_Streams;
      Params.Initial_Max_Streams_Uni          := Protocol_Default_Initial_Max_Streams;
      Params.Ack_Delay_Exponent               := Protocol_Default_Ack_Delay_Exponent;
      Params.Max_Ack_Delay_Ms                 := Protocol_Default_Max_Ack_Delay_Ms;
      Params.Active_CID_Limit                 := Protocol_Default_Active_CID_Limit;

      while Pos <= Limit loop
         pragma Loop_Invariant (Pos >= Offset and then Pos <= Limit);
         pragma Loop_Invariant (Ext_Count <= 16);
         pragma Loop_Variant (Increases => Pos);

         Decode (Buf, Pos, Limit, Param_ID, C, St);
         if St /= Ok or else Pos + C - 1 >= Limit then
            Fail_TP;
            return;
         end if;
         Pos := Pos + C;

         --  RFC 9000 Section 7.4: reject duplicate transport parameters
         if Param_ID <= 31 then
            if Seen_Core (Natural (Param_ID)) then
               Fail_TP;
               return;
            end if;
            Seen_Core (Natural (Param_ID)) := True;
         else
            for K in 1 .. Ext_Count loop
               pragma Loop_Invariant (Ext_Count <= 16);
               if Ext_Seen (K) = Param_ID then
                  Fail_TP;
                  return;
               end if;
            end loop;
            if Ext_Count < 16 then
               Ext_Count            := Ext_Count + 1;
               Ext_Seen (Ext_Count) := Param_ID;
            end if;
         end if;

         Decode (Buf, Pos, Limit, Param_L, C, St);
         if St /= Ok then
            Fail_TP;
            return;
         end if;
         Pos := Pos + C;
         pragma Assert (Pos <= Limit + 1);

         if Param_L > U64 (Max_Handshake_Buf) then
            Fail_TP;
            return;
         end if;
         PLen := Natural (Param_L);
         if PLen > Limit - Pos + 1 then
            Fail_TP;
            return;
         end if;
         pragma Assert (PLen <= Limit - Pos + 1);

         if Param_ID = TP_Original_Destination_Connection_ID then
            if PLen > Max_CID_Length then
               Fail_TP;
               return;
            end if;
            Params.Has_Original_DCID    := True;
            Params.Original_DCID.Length := PLen;
            for I in 1 .. PLen loop
               pragma Loop_Invariant (PLen <= Limit - Pos + 1);
               Params.Original_DCID.Data (I) := Buf (Pos + I - 1);
            end loop;

         elsif Param_ID = TP_Max_Idle_Timeout then
            if PLen = 0 then
               Fail_TP;
               return;
            end if;
            Decode (Buf, Pos, Pos + PLen - 1, Val, C, St);
            if St /= Ok or else C /= PLen then
               Fail_TP;
               return;
            end if;
            Params.Max_Idle_Timeout := Val;

         elsif Param_ID = TP_Stateless_Reset_Token then
            if PLen /= Protocol_Reset_Token_Len then
               Fail_TP;
               return;
            end if;
            Params.Has_Reset_Token := True;
            for I in 1 .. 16 loop
               pragma Loop_Invariant (PLen = 16 and then PLen <= Limit - Pos + 1);
               Params.Reset_Token (I) := Buf (Pos + I - 1);
            end loop;

         elsif Param_ID = TP_Max_UDP_Payload_Size then
            if PLen = 0 then
               Fail_TP;
               return;
            end if;
            Decode (Buf, Pos, Pos + PLen - 1, Val, C, St);
            if St /= Ok or else C /= PLen or else not Is_Valid_Max_UDP_Payload_Size (Val) then
               Fail_TP;
               return;
            end if;
            Params.Max_UDP_Payload_Size := Val;

         elsif Param_ID = TP_Initial_Max_Data then
            if PLen = 0 then
               Fail_TP;
               return;
            end if;
            Decode (Buf, Pos, Pos + PLen - 1, Val, C, St);
            if St /= Ok or else C /= PLen then
               Fail_TP;
               return;
            end if;
            Params.Initial_Max_Data := Val;

         elsif Param_ID = TP_Initial_Max_Stream_Data_Bidi_Local then
            if PLen = 0 then
               Fail_TP;
               return;
            end if;
            Decode (Buf, Pos, Pos + PLen - 1, Val, C, St);
            if St /= Ok or else C /= PLen then
               Fail_TP;
               return;
            end if;
            Params.Initial_Max_Stream_Data := Val;

         elsif Param_ID = TP_Initial_Max_Stream_Data_Bidi_Rem then
            if PLen = 0 then
               Fail_TP;
               return;
            end if;
            Decode (Buf, Pos, Pos + PLen - 1, Val, C, St);
            if St /= Ok or else C /= PLen then
               Fail_TP;
               return;
            end if;
            Params.Initial_Max_Stream_Data_Bidi_Rem := Val;

         elsif Param_ID = TP_Initial_Max_Stream_Data_Uni then
            if PLen = 0 then
               Fail_TP;
               return;
            end if;
            Decode (Buf, Pos, Pos + PLen - 1, Val, C, St);
            if St /= Ok or else C /= PLen then
               Fail_TP;
               return;
            end if;
            Params.Initial_Max_Stream_Data_Uni := Val;

         elsif Param_ID = TP_Initial_Max_Streams_Bidi then
            if PLen = 0 then
               Fail_TP;
               return;
            end if;
            Decode (Buf, Pos, Pos + PLen - 1, Val, C, St);
            if St /= Ok or else C /= PLen or else not Is_Valid_Protocol_Max_Streams (Val) then
               Fail_TP;
               return;
            end if;
            Params.Initial_Max_Streams_Bidi := Val;

         elsif Param_ID = TP_Initial_Max_Streams_Uni then
            if PLen = 0 then
               Fail_TP;
               return;
            end if;
            Decode (Buf, Pos, Pos + PLen - 1, Val, C, St);
            if St /= Ok or else C /= PLen or else not Is_Valid_Protocol_Max_Streams (Val) then
               Fail_TP;
               return;
            end if;
            Params.Initial_Max_Streams_Uni := Val;

         elsif Param_ID = TP_Ack_Delay_Exponent then
            if PLen = 0 then
               Fail_TP;
               return;
            end if;
            Decode (Buf, Pos, Pos + PLen - 1, Val, C, St);
            if St /= Ok or else C /= PLen or else not Is_Valid_Ack_Delay_Exponent (Val) then
               Fail_TP;
               return;
            end if;
            Params.Ack_Delay_Exponent := Val;

         elsif Param_ID = TP_Max_Ack_Delay then
            if PLen = 0 then
               Fail_TP;
               return;
            end if;
            Decode (Buf, Pos, Pos + PLen - 1, Val, C, St);
            if St /= Ok or else C /= PLen or else not Is_Valid_Max_Ack_Delay_Ms (Val) then
               Fail_TP;
               return;
            end if;
            Params.Max_Ack_Delay_Ms := Val;

         elsif Param_ID = TP_Disable_Active_Migration then
            if PLen /= 0 then
               Fail_TP;
               return;
            end if;
            Params.Disable_Active_Migration := True;

         elsif Param_ID = TP_Active_Connection_ID_Limit then
            if PLen = 0 then
               Fail_TP;
               return;
            end if;
            Decode (Buf, Pos, Pos + PLen - 1, Val, C, St);
            if St /= Ok or else C /= PLen or else not Is_Valid_Active_CID_Limit (Val) then
               Fail_TP;
               return;
            end if;
            Params.Active_CID_Limit := Val;

         elsif Param_ID = TP_Max_Datagram_Frame_Size then
            if PLen = 0 then
               Fail_TP;
               return;
            end if;
            Decode (Buf, Pos, Pos + PLen - 1, Val, C, St);
            if St /= Ok or else C /= PLen then
               Fail_TP;
               return;
            end if;
            Params.Max_Datagram_Frame_Size := Val;

         elsif Param_ID = TP_Grease_QUIC_Bit then
            if PLen /= 0 then
               Fail_TP;
               return;
            end if;
            Params.Grease_QUIC_Bit := True;

         elsif Param_ID = TP_Initial_Source_Connection_ID then
            if PLen > Max_CID_Length then
               Fail_TP;
               return;
            end if;
            Params.Has_Initial_SCID    := True;
            Params.Initial_SCID.Length := PLen;
            for I in 1 .. PLen loop
               pragma Loop_Invariant (PLen <= Limit - Pos + 1);
               Params.Initial_SCID.Data (I) := Buf (Pos + I - 1);
            end loop;

         elsif Param_ID = TP_Retry_Source_Connection_ID then
            if PLen > Max_CID_Length then
               Fail_TP;
               return;
            end if;
            Params.Has_Retry_SCID    := True;
            Params.Retry_SCID.Length := PLen;
            for I in 1 .. PLen loop
               pragma Loop_Invariant (PLen <= Limit - Pos + 1);
               Params.Retry_SCID.Data (I) := Buf (Pos + I - 1);
            end loop;

         elsif Param_ID = TP_Preferred_Address then
            if PLen < 41 then
               Fail_TP;
               return;
            end if;
            declare
               CLen : constant Natural := Natural (Buf (Pos + 24));
            begin
               if CLen > Max_CID_Length or else PLen /= 41 + CLen then
                  Fail_TP;
                  return;
               end if;
               Params.Has_Preferred_Address      := True;
               for I in 1 .. 4 loop
                  pragma Loop_Invariant (PLen = 41 + CLen and then PLen <= Limit - Pos + 1);
                  Params.Preferred_Address.IPv4 (I) := Buf (Pos + I - 1);
               end loop;
               Params.Preferred_Address.Port4 := Read_U16 (Buf, Pos + 4);
               for I in 1 .. 16 loop
                  pragma Loop_Invariant (PLen = 41 + CLen and then PLen <= Limit - Pos + 1);
                  Params.Preferred_Address.IPv6 (I) := Buf (Pos + 6 + I - 1);
               end loop;
               Params.Preferred_Address.Port6      := Read_U16 (Buf, Pos + 22);
               Params.Preferred_Address.CID.Length := CLen;
               for I in 1 .. CLen loop
                  pragma Loop_Invariant (PLen = 41 + CLen and then PLen <= Limit - Pos + 1);
                  Params.Preferred_Address.CID.Data (I) := Buf (Pos + 25 + I - 1);
               end loop;
               for I in 1 .. 16 loop
                  pragma Loop_Invariant (PLen = 41 + CLen and then PLen <= Limit - Pos + 1);
                  Params.Preferred_Address.Reset_Token (I) := Buf (Pos + 25 + CLen + I - 1);
               end loop;
            end;
         end if;

         exit when PLen > Limit - Pos;
         Pos := Pos + PLen;
      end loop;

      Status := Ok;
   end Decode_Transport_Params;

   procedure Encode_Client_Hello
     (Client_Random : Random_Bytes;
      Client_PubKey : X25519_Key;
      Params        : Transport_Params;
      Buf           : in out Byte_Array;
      Offset        : Positive;
      Written       : out Natural;
      Status        : out Status_Code)
   is
      TP_Buf    : Byte_Array (1 .. 512) := [others => 0];
      TP_Len    : Natural;
      St        : Status_Code;
      Ext_Len   : Natural;
      Body_Len  : Natural;
      Total_Len : Natural;
      Pos       : Positive;
   begin
      Written := 0;
      Encode_Transport_Params (Params, TP_Buf, 1, TP_Len, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  Extensions:
      --    supported_versions (7B): type(2) + len(2=3) + list_len(1=2) + 0x0304(2)
      --    key_share (42B): type(2) + len(2=38) + list_len(2=36) + group(2) + klen(2=32) + key(32)
      --    quic_transport_params (4 + TP_Len): type(2) + len(2) + TP_Buf(1..TP_Len)
      Ext_Len   := 7 + 42 + 4 + TP_Len;
      --  Body: legacy_ver(2) + random(32) + sid_len(1) + cs_len(2) + cs(2) + comp_len(1) + comp(1) + ext_len(2) + ext
      Body_Len  := 43 + Ext_Len;
      Total_Len := 4 + Body_Len;

      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Pos := Offset;
      Buf (Pos) := HS_Client_Hello;
      Write_U24 (Buf, Pos + 1, Body_Len);
      Pos := Pos + 4;

      --  legacy_version = 0x0303 (TLS 1.2)
      Write_U16 (Buf, Pos, 16#0303#);
      Pos := Pos + 2;

      for I in 1 .. 32 loop
         pragma Loop_Invariant (Buf (Offset) = HS_Client_Hello);
         Buf (Pos + I - 1) := Client_Random (I);
      end loop;
      Pos := Pos + 32;

      Buf (Pos) := 0; --  legacy_session_id length = 0
      Pos       := Pos + 1;

      Write_U16 (Buf, Pos, 2); --  cipher_suites length = 2
      Write_U16 (Buf, Pos + 2, Cipher_AES_128_GCM_SHA256);
      Pos := Pos + 4;

      Buf (Pos)     := 1; --  legacy_compression_methods length = 1
      Buf (Pos + 1) := 0; --  null compression
      Pos           := Pos + 2;

      Write_U16 (Buf, Pos, U16 (Ext_Len));
      Pos := Pos + 2;

      --  Ext 1: supported_versions = [0x0304]
      Write_U16 (Buf, Pos, Ext_Supported_Versions);
      Write_U16 (Buf, Pos + 2, 3);
      Buf (Pos + 4) := 2;
      Write_U16 (Buf, Pos + 5, TLS_Version_1_3);
      Pos := Pos + 7;

      --  Ext 2: key_share (X25519)
      Write_U16 (Buf, Pos, Ext_Key_Share);
      Write_U16 (Buf, Pos + 2, 38);
      Write_U16 (Buf, Pos + 4, 36);
      Write_U16 (Buf, Pos + 6, Group_X25519);
      Write_U16 (Buf, Pos + 8, 32);
      Pos := Pos + 10;
      for I in 1 .. 32 loop
         pragma Loop_Invariant (Buf (Offset) = HS_Client_Hello);
         Buf (Pos + I - 1) := Client_PubKey (I);
      end loop;
      Pos := Pos + 32;

      --  Ext 3: quic_transport_parameters
      Write_U16 (Buf, Pos, Ext_QUIC_Transport_Params);
      Write_U16 (Buf, Pos + 2, U16 (TP_Len));
      Pos := Pos + 4;
      for I in 1 .. TP_Len loop
         pragma Loop_Invariant (Buf (Offset) = HS_Client_Hello);
         Buf (Pos + I - 1) := TP_Buf (I);
      end loop;

      Written := Total_Len;
      Status  := Ok;
   end Encode_Client_Hello;

   function Matches_Bytes
     (Buf    : Byte_Array;
      Offset : Positive;
      Target : String) return Boolean
   with
     Pre => Offset >= Buf'First
       and then Offset <= Buf'Last
       and then Target'Length > 0
       and then Target'Length <= Buf'Last - Offset + 1
   is
   begin
      for I in 0 .. Target'Length - 1 loop
         pragma Loop_Invariant (True);
         if Buf (Offset + I) /= Byte (Character'Pos (Target (Target'First + I))) then
            return False;
         end if;
      end loop;
      return True;
   end Matches_Bytes;

   procedure Decode_Client_Hello_Full
     (Buf              : Byte_Array;
      Offset           : Positive;
      Limit            : Natural;
      Client_Random    : out Random_Bytes;
      Client_PubKey    : out X25519_Key;
      Params           : out Transport_Params;
      Negotiated_AEAD  : out AEAD_Algorithm;
      Supports_Ed25519 : out Boolean;
      Supports_P256    : out Boolean;
      Offered_ALPN     : out Boolean;
      Matched_ALPN     : out Negotiated_ALPN;
      Consumed         : out Natural;
      Status           : out Status_Code)
   is
      Body_Len   : Natural;
      Msg_End    : Natural;
      Pos        : Positive;
      SID_Len    : Natural;
      CS_Len     : Natural;
      Got_Cipher : Boolean := False;
      Saw_SigExt : Boolean := False;
      TLS13_Offered : Boolean := False;
      Comp_Len   : Natural;
      Ext_Len    : Natural;
      Ext_End    : Natural;
      Ext_Type   : U16;
      E_Len      : Natural;
      Got_Key    : Boolean := False;
      St         : Status_Code;
   begin
      Client_Random    := Zero_Random;
      Client_PubKey    := Zero_Key;
      Params           := Default_Transport_Params;
      Negotiated_AEAD  := AEAD_AES_128_GCM;
      Supports_Ed25519 := True;
      Supports_P256    := False;
      Offered_ALPN     := False;
      Matched_ALPN     := ALPN_None;
      Consumed         := 0;

      if Offset > Limit or else Limit - Offset + 1 < 47 then
         Status := Buffer_Too_Small;
         return;
      end if;

      if Buf (Offset) /= HS_Client_Hello then
         Status := Invalid_Header;
         return;
      end if;

      Body_Len := Read_U24 (Buf, Offset + 1);
      if Body_Len < 43 or else Body_Len > Limit - Offset - 3 then
         Status := Invalid_Length;
         return;
      end if;
      Msg_End := Offset + 3 + Body_Len;

      Pos := Offset + 6;
      for I in 1 .. 32 loop
         pragma Loop_Invariant (True);
         Client_Random (I) := Buf (Pos + I - 1);
      end loop;
      Pos := Pos + 32;

      --  Skip legacy_session_id
      SID_Len := Natural (Buf (Pos));
      if Pos >= Msg_End or else SID_Len > Msg_End - Pos then
         Status := Invalid_Length;
         return;
      end if;
      Pos := Pos + 1 + SID_Len;

      --  Parse cipher_suites in client preference order (0x1301 AES-128-GCM or 0x1303 ChaCha20)
      if Pos > Msg_End - 1 then
         Status := Invalid_Length;
         return;
      end if;
      CS_Len := Natural (Read_U16 (Buf, Pos));
      if CS_Len < 2 or else CS_Len mod 2 /= 0 or else CS_Len > Msg_End - Pos - 1 then
         Status := Invalid_Length;
         return;
      end if;
      declare
         Num_CS : constant Natural := CS_Len / 2;
         CS_ID  : U16;
      begin
         for I in 0 .. Num_CS - 1 loop
            pragma Loop_Invariant (Pos + 2 + CS_Len - 1 <= Msg_End);
            CS_ID := Read_U16 (Buf, Pos + 2 + 2 * I);
            if not Got_Cipher then
               if CS_ID = Cipher_AES_128_GCM_SHA256 then
                  Negotiated_AEAD := AEAD_AES_128_GCM;
                  Got_Cipher      := True;
               elsif CS_ID = Cipher_AES_256_GCM_SHA384 then
                  Negotiated_AEAD := AEAD_AES_256_GCM;
                  Got_Cipher      := True;
               elsif CS_ID = Cipher_ChaCha20_Poly1305_SHA256 then
                  Negotiated_AEAD := AEAD_ChaCha20_Poly1305;
                  Got_Cipher      := True;
               end if;
            end if;
         end loop;
      end;
      if not Got_Cipher then
         Status := Invalid_Header;
         return;
      end if;
      Pos := Pos + 2 + CS_Len;

      --  Skip compression_methods
      if Pos > Msg_End then
         Status := Invalid_Length;
         return;
      end if;
      Comp_Len := Natural (Buf (Pos));
      if Comp_Len > Msg_End - Pos then
         Status := Invalid_Length;
         return;
      end if;
      Pos := Pos + 1 + Comp_Len;

      --  Parse extensions
      if Pos > Msg_End - 1 then
         Status := Invalid_Length;
         return;
      end if;
      Ext_Len := Natural (Read_U16 (Buf, Pos));
      Pos     := Pos + 2;
      if Ext_Len > Msg_End - Pos + 1 then
         Status := Invalid_Length;
         return;
      end if;
      Ext_End := Pos + Ext_Len - 1;

      while Pos <= Ext_End - 3 loop
         pragma Loop_Invariant (Pos >= Offset and then Pos <= Ext_End);
         pragma Loop_Variant (Increases => Pos);

         Ext_Type := Read_U16 (Buf, Pos);
         E_Len    := Natural (Read_U16 (Buf, Pos + 2));
         Pos      := Pos + 4;
         if E_Len > Ext_End - Pos + 1 then
            Status := Invalid_Length;
            return;
         end if;

         if Ext_Type = Ext_Supported_Versions then
            if TLS13_Offered or else E_Len < 3
              or else not Offers_TLS13 (Buf (Pos .. Pos + E_Len - 1))
            then
               Status := Invalid_Header;
               return;
            end if;
            TLS13_Offered := True;
         elsif Ext_Type = Ext_Key_Share and then E_Len >= 6 then
            declare
               List_Len : constant Natural := Natural (Read_U16 (Buf, Pos));
               KPos     : Positive := Pos + 2;
               KEnd     : Natural;
               Grp      : U16;
               KLen     : Natural;
            begin
               if List_Len <= E_Len - 2 and then List_Len >= 4 then
                  KEnd := KPos + List_Len - 1;
                  while KPos <= KEnd - 3 loop
                     pragma Loop_Invariant (KPos >= Pos + 2 and then KPos <= KEnd);
                     pragma Loop_Variant (Increases => KPos);
                     Grp  := Read_U16 (Buf, KPos);
                     KLen := Natural (Read_U16 (Buf, KPos + 2));
                     KPos := KPos + 4;
                     if KLen > KEnd - KPos + 1 then
                        exit;
                     end if;
                     if Grp = Group_X25519 and then KLen = 32 then
                        for I in 1 .. 32 loop
                           pragma Loop_Invariant (KPos + 31 <= KEnd);
                           Client_PubKey (I) := Buf (KPos + I - 1);
                        end loop;
                        Got_Key := True;
                     end if;
                     exit when KLen > KEnd - KPos;
                     KPos := KPos + KLen;
                  end loop;
               end if;
            end;

         elsif Ext_Type = Ext_Signature_Algorithms and then E_Len >= 4 then
            declare
               SList_Len : constant Natural := Natural (Read_U16 (Buf, Pos));
               Num_Sigs  : Natural;
               Sig_Val   : U16;
            begin
               if SList_Len >= 2 and then SList_Len mod 2 = 0 and then SList_Len <= E_Len - 2 then
                  Saw_SigExt       := True;
                  Supports_Ed25519 := False;
                  Supports_P256    := False;
                  Num_Sigs         := SList_Len / 2;
                  for I in 0 .. Num_Sigs - 1 loop
                     pragma Loop_Invariant (Pos + 2 + SList_Len - 1 <= Ext_End);
                     Sig_Val := Read_U16 (Buf, Pos + 2 + 2 * I);
                     if Sig_Val = Sig_Ed25519 then
                        Supports_Ed25519 := True;
                     elsif Sig_Val = Sig_ECDSA_P256_SHA256 then
                        Supports_P256 := True;
                     end if;
                  end loop;
               end if;
            end;

         elsif Ext_Type = Ext_ALPN and then E_Len >= 3 then
            Offered_ALPN := True;
            declare
               AList_Len : constant Natural := Natural (Read_U16 (Buf, Pos));
               APos      : Positive := Pos + 2;
               AEnd      : Natural;
               PLen      : Natural;
            begin
               if AList_Len <= E_Len - 2 and then AList_Len >= 2 then
                  AEnd := APos + AList_Len - 1;
                  while APos <= AEnd loop
                     pragma Loop_Invariant (APos >= Pos + 2 and then APos <= AEnd);
                     pragma Loop_Variant (Increases => APos);
                     PLen := Natural (Buf (APos));
                     APos := APos + 1;
                     if PLen > AEnd - APos + 1 then
                        exit;
                     end if;
                     if Matched_ALPN = ALPN_None then
                        if PLen = H3_ALPN'Length
                          and then Matches_Bytes (Buf, APos, H3_ALPN)
                        then
                           Matched_ALPN := ALPN_H3;
                        elsif PLen = Default_ALPN'Length
                          and then Matches_Bytes (Buf, APos, Default_ALPN)
                        then
                           Matched_ALPN := ALPN_Spark_QUIC;
                        elsif PLen = HQ_Interop_ALPN'Length
                          and then Matches_Bytes (Buf, APos, HQ_Interop_ALPN)
                        then
                           Matched_ALPN := ALPN_HQ_Interop;
                        elsif PLen = HQ_29_ALPN'Length
                          and then Matches_Bytes (Buf, APos, HQ_29_ALPN)
                        then
                           Matched_ALPN := ALPN_HQ_29;
                        end if;
                     end if;
                     exit when PLen > AEnd - APos;
                     APos := APos + PLen;
                  end loop;
               end if;
            end;

         elsif Ext_Type = Ext_QUIC_Transport_Params and then E_Len > 0 then
            Decode_Transport_Params (Buf, Pos, Pos + E_Len - 1, Params, St);
            if St /= Ok then
               Status := St;
               return;
            end if;
         end if;

         exit when E_Len > Ext_End - Pos;
         Pos := Pos + E_Len;
      end loop;

      if not TLS13_Offered or else not Got_Key
        or else (Saw_SigExt and then not Supports_Ed25519 and then not Supports_P256)
      then
         Status := Invalid_Header;
         return;
      end if;

      Consumed := 4 + Body_Len;
      Status   := Ok;
   end Decode_Client_Hello_Full;

   procedure Decode_Client_Hello_Ex
     (Buf            : Byte_Array;
      Offset         : Positive;
      Limit          : Natural;
      Client_Random  : out Random_Bytes;
      Client_PubKey  : out X25519_Key;
      Params         : out Transport_Params;
      Offered_ALPN   : out Boolean;
      Matched_ALPN   : out Negotiated_ALPN;
      Consumed       : out Natural;
      Status         : out Status_Code)
   is
      Neg_AEAD : AEAD_Algorithm;
      Sup_Ed   : Boolean;
      Sup_P256 : Boolean;
   begin
      Decode_Client_Hello_Full
        (Buf              => Buf,
         Offset           => Offset,
         Limit            => Limit,
         Client_Random    => Client_Random,
         Client_PubKey    => Client_PubKey,
         Params           => Params,
         Negotiated_AEAD  => Neg_AEAD,
         Supports_Ed25519 => Sup_Ed,
         Supports_P256    => Sup_P256,
         Offered_ALPN     => Offered_ALPN,
         Matched_ALPN     => Matched_ALPN,
         Consumed         => Consumed,
         Status           => Status);
      if Status = Ok
        and then (Neg_AEAD /= AEAD_AES_128_GCM or else (not Sup_Ed and then not Sup_P256))
      then
         Consumed := 0;
         Status   := Invalid_Header;
      end if;
   end Decode_Client_Hello_Ex;

   procedure Decode_Client_Hello
     (Buf           : Byte_Array;
      Offset        : Positive;
      Limit         : Natural;
      Client_Random : out Random_Bytes;
      Client_PubKey : out X25519_Key;
      Params        : out Transport_Params;
      Consumed      : out Natural;
      Status        : out Status_Code)
   is
      Off_ALPN : Boolean;
      Mat_ALPN : Negotiated_ALPN;
   begin
      Decode_Client_Hello_Ex
        (Buf           => Buf,
         Offset        => Offset,
         Limit         => Limit,
         Client_Random => Client_Random,
         Client_PubKey => Client_PubKey,
         Params        => Params,
         Offered_ALPN  => Off_ALPN,
         Matched_ALPN  => Mat_ALPN,
         Consumed      => Consumed,
         Status        => Status);
      if Status = Ok and then Off_ALPN and then Mat_ALPN = ALPN_None then
         Status   := Invalid_Header;
         Consumed := 0;
      end if;
   end Decode_Client_Hello;

   procedure Encode_Server_Hello_Alg
     (Server_Random   : Random_Bytes;
      Server_PubKey   : X25519_Key;
      Alg             : AEAD_Algorithm;
      Buf             : in out Byte_Array;
      Offset          : Positive;
      Written         : out Natural;
      Status          : out Status_Code;
      Include_PSK_Ext : Boolean           := False;
      Session_ID      : Session_ID_Bytes  := Zero_Session_ID;
      Session_ID_Len  : Session_ID_Length := 0)
   is
      PSK_Len   : constant Natural := (if Include_PSK_Ext then 6 else 0);
      Ext_Total : constant Natural := 46 + PSK_Len;
      Body_Len  : constant Natural := 40 + Session_ID_Len + Ext_Total;
      Total_Len : constant Natural := 4 + Body_Len;
      CS_Code   : constant U16 :=
        (case Alg is
           when AEAD_AES_128_GCM       => Cipher_AES_128_GCM_SHA256,
           when AEAD_AES_256_GCM       => Cipher_AES_256_GCM_SHA384,
           when AEAD_ChaCha20_Poly1305 => Cipher_ChaCha20_Poly1305_SHA256);
      Pos       : Positive;
   begin
      Written := 0;
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Pos := Offset;
      Buf (Pos) := HS_Server_Hello;
      Write_U24 (Buf, Pos + 1, Body_Len);
      Pos := Pos + 4;

      Write_U16 (Buf, Pos, 16#0303#);
      Pos := Pos + 2;

      for I in 1 .. 32 loop
         pragma Loop_Invariant (Buf (Offset) = HS_Server_Hello);
         Buf (Pos + I - 1) := Server_Random (I);
      end loop;
      Pos := Pos + 32;

      Buf (Pos) := Byte (Session_ID_Len);
      Pos       := Pos + 1;
      for I in 1 .. Session_ID_Len loop
         pragma Loop_Invariant (Buf (Offset) = HS_Server_Hello);
         Buf (Pos + I - 1) := Session_ID (I);
      end loop;
      Pos := Pos + Session_ID_Len;

      Write_U16 (Buf, Pos, CS_Code);
      Buf (Pos + 2) := 0;
      Write_U16 (Buf, Pos + 3, U16 (Ext_Total));
      Pos := Pos + 5;

      Write_U16 (Buf, Pos, Ext_Supported_Versions);
      Write_U16 (Buf, Pos + 2, 2);
      Write_U16 (Buf, Pos + 4, TLS_Version_1_3);
      Pos := Pos + 6;

      Write_U16 (Buf, Pos, Ext_Key_Share);
      Write_U16 (Buf, Pos + 2, 36);
      Write_U16 (Buf, Pos + 4, Group_X25519);
      Write_U16 (Buf, Pos + 6, 32);
      Pos := Pos + 8;

      for I in 1 .. 32 loop
         pragma Loop_Invariant (Buf (Offset) = HS_Server_Hello);
         Buf (Pos + I - 1) := Server_PubKey (I);
      end loop;
      Pos := Pos + 32;

      if Include_PSK_Ext then
         Write_U16 (Buf, Pos, Ext_Pre_Shared_Key);
         Write_U16 (Buf, Pos + 2, 2);
         Write_U16 (Buf, Pos + 4, 0);
      end if;

      Written := Total_Len;
      Status  := Ok;
   end Encode_Server_Hello_Alg;

   procedure Encode_Server_Hello
     (Server_Random : Random_Bytes;
      Server_PubKey : X25519_Key;
      Buf           : in out Byte_Array;
      Offset        : Positive;
      Written       : out Natural;
      Status        : out Status_Code)
   is
   begin
      Encode_Server_Hello_Alg
        (Server_Random, Server_PubKey, AEAD_AES_128_GCM, Buf, Offset, Written, Status);
   end Encode_Server_Hello;

   procedure Decode_Server_Hello
     (Buf           : Byte_Array;
      Offset        : Positive;
      Limit         : Natural;
      Server_Random : out Random_Bytes;
      Server_PubKey : out X25519_Key;
      Consumed      : out Natural;
      Status        : out Status_Code)
   is
      Body_Len : Natural;
      Msg_End  : Natural;
      Pos      : Positive;
      SID_Len  : Natural;
      Ext_Len  : Natural;
      Ext_End  : Natural;
      Ext_Type : U16;
      E_Len    : Natural;
      Got_Key  : Boolean := False;
   begin
      Server_Random := Zero_Random;
      Server_PubKey := Zero_Key;
      Consumed      := 0;

      if Offset > Limit or else Limit - Offset + 1 < 44 then
         Status := Buffer_Too_Small;
         return;
      end if;

      if Buf (Offset) /= HS_Server_Hello then
         Status := Invalid_Header;
         return;
      end if;

      Body_Len := Read_U24 (Buf, Offset + 1);
      if Body_Len < 40 or else Body_Len > Limit - Offset - 3 then
         Status := Invalid_Length;
         return;
      end if;
      Msg_End := Offset + 3 + Body_Len;

      Pos := Offset + 6;
      for I in 1 .. 32 loop
         pragma Loop_Invariant (True);
         Server_Random (I) := Buf (Pos + I - 1);
      end loop;
      Pos := Pos + 32;

      SID_Len := Natural (Buf (Pos));
      if Pos >= Msg_End or else SID_Len + 4 > Msg_End - Pos then
         Status := Invalid_Length;
         return;
      end if;
      Pos := Pos + 1 + SID_Len;

      --  Verify cipher suite = TLS_AES_128_GCM_SHA256 or TLS_CHACHA20_POLY1305_SHA256
      if Read_U16 (Buf, Pos) /= Cipher_AES_128_GCM_SHA256
        and then Read_U16 (Buf, Pos) /= Cipher_ChaCha20_Poly1305_SHA256
      then
         Status := Invalid_Header;
         return;
      end if;
      Pos := Pos + 3; --  cipher(2) + compression(1)

      if Pos > Msg_End - 1 then
         Status := Invalid_Length;
         return;
      end if;
      Ext_Len := Natural (Read_U16 (Buf, Pos));
      Pos     := Pos + 2;
      if Ext_Len > Msg_End - Pos + 1 then
         Status := Invalid_Length;
         return;
      end if;
      Ext_End := Pos + Ext_Len - 1;

      while Pos <= Ext_End - 3 loop
         pragma Loop_Invariant (Pos >= Offset and then Pos <= Ext_End);
         pragma Loop_Variant (Increases => Pos);

         Ext_Type := Read_U16 (Buf, Pos);
         E_Len    := Natural (Read_U16 (Buf, Pos + 2));
         Pos      := Pos + 4;
         if E_Len > Ext_End - Pos + 1 then
            Status := Invalid_Length;
            return;
         end if;

         if Ext_Type = Ext_Key_Share and then E_Len = 36
           and then Read_U16 (Buf, Pos) = Group_X25519
           and then Read_U16 (Buf, Pos + 2) = 32
         then
            for I in 1 .. 32 loop
               pragma Loop_Invariant (Pos + 3 + 32 <= Ext_End + 1);
               Server_PubKey (I) := Buf (Pos + 4 + I - 1);
            end loop;
            Got_Key := True;
         end if;

         exit when E_Len > Ext_End - Pos;
         Pos := Pos + E_Len;
      end loop;

      if not Got_Key then
         Status := Invalid_Header;
         return;
      end if;

      Consumed := 4 + Body_Len;
      Status   := Ok;
   end Decode_Server_Hello;

   function ALPN_String (A : Negotiated_ALPN) return String is
     (case A is
        when ALPN_Spark_QUIC => Default_ALPN,
        when ALPN_HQ_Interop => HQ_Interop_ALPN,
        when ALPN_HQ_29      => HQ_29_ALPN,
        when ALPN_H3         => H3_ALPN,
        when ALPN_None       => "");

   procedure Encode_Encrypted_Extensions_ALPN
     (Params             : Transport_Params;
      ALPN               : Negotiated_ALPN;
      Buf                : in out Byte_Array;
      Offset             : Positive;
      Written            : out Natural;
      Status             : out Status_Code;
      Include_Early_Data : Boolean := False)
   is
      TP_Buf       : Byte_Array (1 .. 512) := [others => 0];
      TP_Len       : Natural;
      St           : Status_Code;
      Proto        : constant String := ALPN_String (ALPN);
      ALPN_Ext_Len : constant Natural := (if ALPN /= ALPN_None then 7 + Proto'Length else 0);
      ED_Ext_Len   : constant Natural := (if Include_Early_Data then 4 else 0);
      Ext_Len      : Natural;
      Body_Len     : Natural;
      Total_Len    : Natural;
      Pos          : Positive;
   begin
      Written := 0;
      Encode_Transport_Params (Params, TP_Buf, 1, TP_Len, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      Ext_Len   := ALPN_Ext_Len + ED_Ext_Len + 4 + TP_Len;
      Body_Len  := 2 + Ext_Len;
      Total_Len := 4 + Body_Len;

      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Pos := Offset;
      Buf (Pos) := HS_Encrypted_Extensions;
      Write_U24 (Buf, Pos + 1, Body_Len);
      Write_U16 (Buf, Pos + 4, U16 (Ext_Len));
      Pos := Pos + 6;

      if ALPN /= ALPN_None then
         Write_U16 (Buf, Pos, Ext_ALPN);
         Write_U16 (Buf, Pos + 2, U16 (3 + Proto'Length));
         Write_U16 (Buf, Pos + 4, U16 (1 + Proto'Length));
         Buf (Pos + 6) := Byte (Proto'Length);
         Pos := Pos + 7;
         for I in 0 .. Proto'Length - 1 loop
            pragma Loop_Invariant (Buf (Offset) = HS_Encrypted_Extensions);
            Buf (Pos + I) := Byte (Character'Pos (Proto (Proto'First + I)));
         end loop;
         Pos := Pos + Proto'Length;
      end if;

      if Include_Early_Data then
         Write_U16 (Buf, Pos, Ext_Early_Data);
         Write_U16 (Buf, Pos + 2, 0);
         Pos := Pos + 4;
      end if;

      Write_U16 (Buf, Pos, Ext_QUIC_Transport_Params);
      Write_U16 (Buf, Pos + 2, U16 (TP_Len));
      Pos := Pos + 4;

      for I in 1 .. TP_Len loop
         pragma Loop_Invariant (Buf (Offset) = HS_Encrypted_Extensions);
         Buf (Pos + I - 1) := TP_Buf (I);
      end loop;

      Written := Total_Len;
      Status  := Ok;
   end Encode_Encrypted_Extensions_ALPN;

   procedure Encode_Encrypted_Extensions
     (Params  : Transport_Params;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   is
   begin
      Encode_Encrypted_Extensions_ALPN (Params, ALPN_None, Buf, Offset, Written, Status);
   end Encode_Encrypted_Extensions;

   Max_Cert_Chain_Entries : constant := 6;

   type Chain_Span is record
      Start_Off : Natural := 0;
      Length    : Natural := 0;
   end record;

   type Chain_Span_Array is array (1 .. Max_Cert_Chain_Entries) of Chain_Span;

   procedure Next_DER_Sequence_Len
     (Cert_DER : Byte_Array;
      Off      : Natural;
      Seq_Len  : out Natural;
      Valid    : out Boolean)
   with
     Pre  => Cert_DER'Length in 1 .. App_Max_Cert_Size
       and then Off < Cert_DER'Length,
     Post => (if Valid then
                Seq_Len >= 2 and then Seq_Len <= Cert_DER'Length - Off
              else
                Seq_Len = 0)
   is
      Rem_Bytes : constant Positive := Cert_DER'Length - Off;
      B0        : Byte;
      B1        : Byte;
      L_Val     : Natural;
   begin
      Seq_Len := 0;
      Valid   := False;
      if Rem_Bytes < 2 then
         return;
      end if;
      B0 := Cert_DER (Cert_DER'First + Off);
      B1 := Cert_DER (Cert_DER'First + Off + 1);
      if B0 /= 16#30# then
         return;
      end if;
      if B1 < 16#80# then
         L_Val := Natural (B1);
         if L_Val >= 1 and then 2 + L_Val <= Rem_Bytes then
            Seq_Len := 2 + L_Val;
            Valid   := True;
         end if;
      elsif B1 = 16#81# then
         if Rem_Bytes >= 3 then
            L_Val := Natural (Cert_DER (Cert_DER'First + Off + 2));
            if L_Val >= 128 and then 3 + L_Val <= Rem_Bytes then
               Seq_Len := 3 + L_Val;
               Valid   := True;
            end if;
         end if;
      elsif B1 = 16#82# then
         if Rem_Bytes >= 4 then
            L_Val :=
              Natural (Cert_DER (Cert_DER'First + Off + 2)) * 256
              + Natural (Cert_DER (Cert_DER'First + Off + 3));
            if L_Val >= 256 and then 4 + L_Val <= Rem_Bytes then
               Seq_Len := 4 + L_Val;
               Valid   := True;
            end if;
         end if;
      end if;
   end Next_DER_Sequence_Len;

   procedure Split_DER_Chain
     (Cert_DER : Byte_Array;
      Spans    : out Chain_Span_Array;
      Count    : out Positive)
   with
     Pre  => Cert_DER'Length in 1 .. App_Max_Cert_Size,
     Post => Count in 1 .. Max_Cert_Chain_Entries
       and then Spans (1).Start_Off = 0
       and then
         (for all K in 1 .. Count =>
            Spans (K).Length in 1 .. Cert_DER'Length
            and then Spans (K).Start_Off <= Cert_DER'Length - Spans (K).Length)
       and then
         (for all K in 1 .. Count - 1 =>
            Spans (K + 1).Start_Off = Spans (K).Start_Off + Spans (K).Length)
       and then Spans (Count).Start_Off + Spans (Count).Length = Cert_DER'Length
   is
      Tmp   : Chain_Span_Array := [others => (Start_Off => 0, Length => 0)];
      Off   : Natural := 0;
      SLen  : Natural;
      Valid : Boolean;
   begin
      Spans     := [others => (Start_Off => 0, Length => 0)];
      Spans (1) := (Start_Off => 0, Length => Cert_DER'Length);
      Count     := 1;

      for N in 1 .. Max_Cert_Chain_Entries loop
         pragma Loop_Invariant
           (Off < Cert_DER'Length
            and then (if N = 1 then Off = 0 else Tmp (1).Start_Off = 0)
            and then
              (for all K in 1 .. N - 1 =>
                 Tmp (K).Length in 1 .. Cert_DER'Length
                 and then Tmp (K).Start_Off <= Cert_DER'Length - Tmp (K).Length)
            and then
              (for all K in 1 .. N - 2 =>
                 Tmp (K + 1).Start_Off = Tmp (K).Start_Off + Tmp (K).Length)
            and then
              (if N > 1 then
                 Off = Tmp (N - 1).Start_Off + Tmp (N - 1).Length));
         Next_DER_Sequence_Len (Cert_DER, Off, SLen, Valid);
         if not Valid then
            return;
         end if;
         Tmp (N) := (Start_Off => Off, Length => SLen);
         Off     := Off + SLen;
         if Off = Cert_DER'Length then
            Spans := Tmp;
            Count := N;
            return;
         end if;
      end loop;
   end Split_DER_Chain;

   procedure Encode_Certificate
     (Cert_DER : Byte_Array;
      Buf      : in out Byte_Array;
      Offset   : Positive;
      Written  : out Natural;
      Status   : out Status_Code)
   is
      Empty_OCSP : constant Byte_Array (1 .. 0) := [others => 0];
   begin
      Encode_Certificate_With_OCSP
        (Cert_DER => Cert_DER,
         Has_OCSP => False,
         OCSP_DER => Empty_OCSP,
         Buf      => Buf,
         Offset   => Offset,
         Written  => Written,
         Status   => Status);
   end Encode_Certificate;

   --  Shared RFC 8446 §4.4.3 signed-content builder (64 x 0x20 || Ctx || 0x00 || TH).
   function Build_CV_Input_Generic
     (Ctx : String;
      TH  : Byte_Array) return Byte_Array
   with
     Pre  => Ctx'First = 1
       and then Ctx'Length = 33
       and then TH'First = 1
       and then TH'Length <= 48,
     Post => Is_CV_Input_Layout (Build_CV_Input_Generic'Result, Ctx, TH)
   is
      Res : Byte_Array (1 .. 98 + TH'Length) := [1 .. 64 => 16#20#, others => 0];
   begin
      for I in 0 .. 32 loop
         Res (65 + I) := Byte (Character'Pos (Ctx (1 + I)));
         pragma Loop_Invariant
           ((for all J in 1 .. 64 => Res (J) = 16#20#)
            and then (for all J in 0 .. I => Res (65 + J) = Byte (Character'Pos (Ctx (1 + J)))));
      end loop;
      Res (98) := 0;
      for I in 1 .. TH'Length loop
         Res (98 + I) := TH (I);
         pragma Loop_Invariant
           ((for all J in 1 .. 64 => Res (J) = 16#20#)
            and then (for all J in 0 .. 32 => Res (65 + J) = Byte (Character'Pos (Ctx (1 + J))))
            and then Res (98) = 0
            and then (for all J in 1 .. I => Res (98 + J) = TH (J)));
      end loop;
      return Res;
   end Build_CV_Input_Generic;

   function Build_Cert_Verify_Input
     (Transcript_Hash : SHA256_Digest) return Cert_Verify_Input
   is
   begin
      return Build_CV_Input_Generic (Server_CV_Context, Transcript_Hash);
   end Build_Cert_Verify_Input;

   function Build_Cert_Verify_Input_384
     (Transcript_Hash : SHA384_Digest) return Cert_Verify_Input_384
   is
   begin
      return Build_CV_Input_Generic (Server_CV_Context, Transcript_Hash);
   end Build_Cert_Verify_Input_384;

   procedure Encode_Certificate_Verify_Scheme
     (Sig_Alg_ID : U16;
      Signature  : Byte_Array;
      Buf        : in out Byte_Array;
      Offset     : Positive;
      Written    : out Natural;
      Status     : out Status_Code)
   is
      Total_Len : constant Natural := 8 + Signature'Length;
      Pos       : Positive;
   begin
      Written := 0;
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Pos := Offset;
      Buf (Pos) := HS_Certificate_Verify;
      Write_U24 (Buf, Pos + 1, 4 + Signature'Length);
      Write_U16 (Buf, Pos + 4, Sig_Alg_ID);
      Write_U16 (Buf, Pos + 6, U16 (Signature'Length));
      Pos := Pos + 8;

      for I in 0 .. Signature'Length - 1 loop
         pragma Loop_Invariant (Buf (Offset) = HS_Certificate_Verify);
         Buf (Pos + I) := Signature (Signature'First + I);
      end loop;

      Written := Total_Len;
      Status  := Ok;
   end Encode_Certificate_Verify_Scheme;

   procedure Encode_Certificate_Verify
     (Signature : Ed25519_Signature;
      Buf       : in out Byte_Array;
      Offset    : Positive;
      Written   : out Natural;
      Status    : out Status_Code)
   is
   begin
      Encode_Certificate_Verify_Scheme
        (Sig_Ed25519, Signature, Buf, Offset, Written, Status);
   end Encode_Certificate_Verify;

   function Cert_Is_ECDSA_P256 (Cert_DER : Byte_Array) return Boolean is
      --  ASN.1 OID 1.2.840.10045.3.1.7 (prime256v1): 06 08 2A 86 48 CE 3D 03 01 07
      OID_P256 : constant Byte_Array (1 .. 10) :=
        [16#06#, 16#08#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#03#, 16#01#, 16#07#];
      Spans    : Chain_Span_Array;
      Count    : Positive;
      Leaf_Len : Natural;
   begin
      if Cert_DER'Length < 10 then
         return False;
      end if;
      Split_DER_Chain (Cert_DER, Spans, Count);
      if Count > 1 then
         Leaf_Len := Spans (1).Length;
      else
         Leaf_Len := Cert_DER'Length;
      end if;
      if Leaf_Len < 10 then
         return False;
      end if;
      for I in 0 .. Leaf_Len - 10 loop
         pragma Loop_Invariant (Leaf_Len <= Cert_DER'Length);
         if (for all K in 0 .. 9 => Cert_DER (Cert_DER'First + I + K) = OID_P256 (1 + K)) then
            return True;
         end if;
      end loop;
      return False;
   end Cert_Is_ECDSA_P256;

   procedure Decode_Encrypted_Extensions
     (Buf      : Byte_Array;
      Offset   : Positive;
      Limit    : Natural;
      Params   : out Transport_Params;
      Consumed : out Natural;
      Status   : out Status_Code)
   is
      Body_Len : Natural;
      Msg_End  : Natural;
      Ext_Len  : Natural;
      Ext_End  : Natural;
      Pos      : Positive;
      Ext_Type : U16;
      E_Len    : Natural;
      St       : Status_Code;
   begin
      Params   := Default_Transport_Params;
      Consumed := 0;

      if Offset > Limit or else Limit - Offset + 1 < 6 then
         Status := Buffer_Too_Small;
         return;
      end if;

      if Buf (Offset) /= HS_Encrypted_Extensions then
         Status := Invalid_Header;
         return;
      end if;

      Body_Len := Read_U24 (Buf, Offset + 1);
      if Body_Len < 2 or else Body_Len > Limit - Offset - 3 then
         Status := Invalid_Length;
         return;
      end if;
      Msg_End := Offset + 3 + Body_Len;

      Ext_Len := Natural (Read_U16 (Buf, Offset + 4));
      Pos     := Offset + 6;
      if Ext_Len > Msg_End - Pos + 1 then
         Status := Invalid_Length;
         return;
      end if;

      if Ext_Len > 0 then
         Ext_End := Pos + Ext_Len - 1;
         while Pos <= Ext_End - 3 loop
            pragma Loop_Invariant (Pos >= Offset + 6 and then Pos <= Ext_End);
            pragma Loop_Variant (Increases => Pos);

            Ext_Type := Read_U16 (Buf, Pos);
            E_Len    := Natural (Read_U16 (Buf, Pos + 2));
            Pos      := Pos + 4;
            if E_Len > Ext_End - Pos + 1 then
               Status := Invalid_Length;
               return;
            end if;

            if Ext_Type = Ext_QUIC_Transport_Params and then E_Len > 0 then
               Decode_Transport_Params (Buf, Pos, Pos + E_Len - 1, Params, St);
               if St /= Ok then
                  Status := St;
                  return;
               end if;
            end if;

            exit when E_Len > Ext_End - Pos;
            Pos := Pos + E_Len;
         end loop;
      end if;

      Consumed := 4 + Body_Len;
      Status   := Ok;
   end Decode_Encrypted_Extensions;

   procedure Encode_Finished
     (Verify_Data : SHA256_Digest;
      Buf         : in out Byte_Array;
      Offset      : Positive;
      Written     : out Natural;
      Status      : out Status_Code)
   is
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < 36 then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset)     := HS_Finished;
      Buf (Offset + 1) := 0;
      Buf (Offset + 2) := 0;
      Buf (Offset + 3) := 32;

      for I in 1 .. 32 loop
         Buf (Offset + 3 + I) := Verify_Data (I);
         pragma Loop_Invariant
           (Buf (Offset) = HS_Finished
            and then Buf (Offset + 1) = 0
            and then Buf (Offset + 2) = 0
            and then Buf (Offset + 3) = 32
            and then (for all J in 1 .. I => Buf (Offset + 3 + J) = Verify_Data (J))
            and then (for all J in Buf'Range =>
                        (if J < Offset or else J > Offset + 35 then
                           Buf (J) = Buf'Loop_Entry (J))));
      end loop;

      Written := 36;
      Status  := Ok;
   end Encode_Finished;

   procedure Decode_Finished
     (Buf         : Byte_Array;
      Offset      : Positive;
      Limit       : Natural;
      Verify_Data : out SHA256_Digest;
      Consumed    : out Natural;
      Status      : out Status_Code)
   is
   begin
      Verify_Data := Zero_Digest;
      Consumed    := 0;

      if Offset > Limit or else Limit - Offset + 1 < 36 then
         Status := Buffer_Too_Small;
         return;
      end if;

      if Buf (Offset) /= HS_Finished or else Read_U24 (Buf, Offset + 1) /= 32 then
         Status := Invalid_Header;
         return;
      end if;

      for I in 1 .. 32 loop
         Verify_Data (I) := Buf (Offset + 3 + I);
         pragma Loop_Invariant
           (for all J in 1 .. I => Verify_Data (J) = Buf (Offset + 3 + J));
      end loop;

      Consumed := 36;
      Status   := Ok;
   end Decode_Finished;

   procedure Encode_Finished_384
     (Verify_Data : SHA384_Digest;
      Buf         : in out Byte_Array;
      Offset      : Positive;
      Written     : out Natural;
      Status      : out Status_Code)
   is
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < 52 then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset)     := HS_Finished;
      Buf (Offset + 1) := 0;
      Buf (Offset + 2) := 0;
      Buf (Offset + 3) := 48;

      for I in 1 .. 48 loop
         pragma Loop_Invariant (Buf (Offset) = HS_Finished);
         Buf (Offset + 3 + I) := Verify_Data (I);
      end loop;

      Written := 52;
      Status  := Ok;
   end Encode_Finished_384;

   procedure Decode_Finished_384
     (Buf         : Byte_Array;
      Offset      : Positive;
      Limit       : Natural;
      Verify_Data : out SHA384_Digest;
      Consumed    : out Natural;
      Status      : out Status_Code)
   is
   begin
      Verify_Data := Zero_Digest_384;
      Consumed    := 0;

      if Offset > Limit or else Limit - Offset + 1 < 52 then
         Status := Buffer_Too_Small;
         return;
      end if;

      if Buf (Offset) /= HS_Finished or else Read_U24 (Buf, Offset + 1) /= 48 then
         Status := Invalid_Header;
         return;
      end if;

      for I in 1 .. 48 loop
         pragma Loop_Invariant (True);
         Verify_Data (I) := Buf (Offset + 3 + I);
      end loop;

      Consumed := 52;
      Status   := Ok;
   end Decode_Finished_384;

   Ticket_AAD : constant Byte_Array (1 .. 11) :=
     [Byte (Character'Pos ('S')), Byte (Character'Pos ('P')), Byte (Character'Pos ('A')),
      Byte (Character'Pos ('R')), Byte (Character'Pos ('K')), Byte (Character'Pos ('0')),
      Byte (Character'Pos ('R')), Byte (Character'Pos ('T')), Byte (Character'Pos ('T')),
      Byte (Character'Pos ('v')), Byte (Character'Pos ('1'))];

   function Cipher_To_Code (Alg : AEAD_Algorithm) return U16 is
     (case Alg is
        when AEAD_AES_128_GCM       => Cipher_AES_128_GCM_SHA256,
        when AEAD_AES_256_GCM       => Cipher_AES_256_GCM_SHA384,
        when AEAD_ChaCha20_Poly1305 => Cipher_ChaCha20_Poly1305_SHA256);

   procedure Compute_Handshake_Keys_Early_Alg
     (Early_Secret     : SHA256_Digest;
      Shared_Secret    : X25519_Key;
      CH_SH_Hash       : SHA256_Digest;
      Alg              : AEAD_Algorithm;
      Handshake_Secret : out SHA256_Digest;
      Client_HS_Keys   : out QUIC_Keys;
      Server_HS_Keys   : out QUIC_Keys;
      Is_V2            : Boolean := False)
   is
      Derived    : constant SHA256_Digest :=
        Derive_Secret (Early_Secret, "derived", Empty_SHA256);
      Cli_HS_Sec : SHA256_Digest;
      Srv_HS_Sec : SHA256_Digest;
   begin
      Handshake_Secret := HKDF_Extract (Salt => Derived, IKM => Shared_Secret);
      Cli_HS_Sec       := Derive_Secret (Handshake_Secret, "c hs traffic", CH_SH_Hash);
      Srv_HS_Sec       := Derive_Secret (Handshake_Secret, "s hs traffic", CH_SH_Hash);

      Derive_Packet_Keys_Alg (Cli_HS_Sec, Alg, Client_HS_Keys, Is_V2 => Is_V2);
      Derive_Packet_Keys_Alg (Srv_HS_Sec, Alg, Server_HS_Keys, Is_V2 => Is_V2);
   end Compute_Handshake_Keys_Early_Alg;

   procedure Compute_Handshake_Keys_Early_384
     (Early_Secret_384     : SHA384_Digest;
      Shared_Secret        : X25519_Key;
      CH_SH_Hash           : SHA384_Digest;
      Handshake_Secret_384 : out SHA384_Digest;
      Client_HS_Keys       : out QUIC_Keys;
      Server_HS_Keys       : out QUIC_Keys;
      Is_V2                : Boolean := False)
   is
      Derived    : constant SHA384_Digest :=
        Derive_Secret_384 (Early_Secret_384, "derived", Empty_SHA384);
      Cli_HS_Sec : SHA384_Digest;
      Srv_HS_Sec : SHA384_Digest;
   begin
      Handshake_Secret_384 := HKDF_Extract_384 (Salt => Derived, IKM => Shared_Secret);
      Cli_HS_Sec           := Derive_Secret_384 (Handshake_Secret_384, "c hs traffic", CH_SH_Hash);
      Srv_HS_Sec           := Derive_Secret_384 (Handshake_Secret_384, "s hs traffic", CH_SH_Hash);

      Derive_Packet_Keys_384 (Cli_HS_Sec, Client_HS_Keys, Is_V2 => Is_V2);
      Derive_Packet_Keys_384 (Srv_HS_Sec, Server_HS_Keys, Is_V2 => Is_V2);
   end Compute_Handshake_Keys_Early_384;

   procedure Build_New_Session_Ticket
     (Handshake_Secret     : SHA256_Digest;
      Handshake_Secret_384 : SHA384_Digest;
      Full_HS_Hash         : SHA256_Digest;
      Full_HS_Hash_384     : SHA384_Digest;
      Alg                  : AEAD_Algorithm;
      ALPN                 : Negotiated_ALPN;
      Is_V2                : Boolean;
      Ticket_AEAD_Key      : Sparquic.AES_GCM.AES128_Key;
      Ticket_Nonce_IV      : Sparquic.AES_GCM.GCM_Nonce;
      Ticket_Age_Add       : U32;
      Out_Msg              : out Byte_Array;
      Out_Len              : out Natural;
      Status               : out Status_Code;
      Issued_Ms            : U64 := 0)
   is
      Nonce_Ctx  : constant Byte_Array (1 .. 1) := [1 => 16#01#];
      Plain_Len  : constant Natural := (if Alg = AEAD_AES_256_GCM then 64 else 48);
      PSK_Len    : constant Natural := (if Alg = AEAD_AES_256_GCM then 48 else 32);
      Plain      : Byte_Array (1 .. Plain_Len) := [others => 0];
      CT         : Byte_Array (1 .. Plain_Len);
      Tag        : Sparquic.AES_GCM.GCM_Tag;
      Ticket_Len : constant Natural := 12 + Plain_Len + 16;
      Body_Len   : constant Natural := 22 + Ticket_Len;
      CS_Code    : constant U16 := Cipher_To_Code (Alg);
      Pos        : Positive;
   begin
      Out_Msg := [others => 0];

      if Alg = AEAD_AES_256_GCM then
         declare
            Derived_M  : constant SHA384_Digest :=
              Derive_Secret_384 (Handshake_Secret_384, "derived", Empty_SHA384);
            Master_384 : constant SHA384_Digest :=
              HKDF_Extract_384 (Salt => Derived_M, IKM => Zero_Digest_384);
            RMS_384    : constant SHA384_Digest :=
              Derive_Secret_384 (Master_384, "res master", Full_HS_Hash_384);
            PSK_48     : SHA384_Digest;
         begin
            HKDF_Expand_Label_Context_384 (RMS_384, "resumption", Nonce_Ctx, PSK_48);
            for I in 1 .. 48 loop
               Plain (I) := PSK_48 (I);
            end loop;
         end;
      else
         declare
            Derived_M : constant SHA256_Digest :=
              Derive_Secret (Handshake_Secret, "derived", Empty_SHA256);
            Master_32 : constant SHA256_Digest :=
              HKDF_Extract (Salt => Derived_M, IKM => Zero_Digest);
            RMS_32    : constant SHA256_Digest :=
              Derive_Secret (Master_32, "res master", Full_HS_Hash);
            PSK_32    : SHA256_Digest;
         begin
            HKDF_Expand_Label_Context (RMS_32, "resumption", Nonce_Ctx, PSK_32);
            for I in 1 .. 32 loop
               Plain (I) := PSK_32 (I);
            end loop;
         end;
      end if;

      Plain (PSK_Len + 1) := Byte (CS_Code / 256);
      Plain (PSK_Len + 2) := Byte (CS_Code mod 256);
      Plain (PSK_Len + 3) := Byte (Negotiated_ALPN'Pos (ALPN));
      Plain (PSK_Len + 4) := (if Is_V2 then 1 else 0);
      Plain (PSK_Len + 5) := Byte (Ticket_Age_Add / 2**24);
      Plain (PSK_Len + 6) := Byte ((Ticket_Age_Add / 2**16) mod 256);
      Plain (PSK_Len + 7) := Byte ((Ticket_Age_Add / 256) mod 256);
      Plain (PSK_Len + 8) := Byte (Ticket_Age_Add mod 256);
      for I in 0 .. 7 loop
         Plain (PSK_Len + 9 + I) := Byte ((Issued_Ms / (2**(8 * (7 - I)))) mod 256);
      end loop;

      Sparquic.AES_GCM.Seal
        (Key        => Ticket_AEAD_Key,
         Nonce      => Ticket_Nonce_IV,
         AAD        => Ticket_AAD,
         Plaintext  => Plain,
         Ciphertext => CT,
         Tag        => Tag);

      --  Encode RFC 8446 Section 4.6.1 NewSessionTicket (0x04)
      Out_Msg (1) := HS_New_Session_Ticket;
      Write_U24 (Out_Msg, 2, Body_Len);
      --  ticket_lifetime = 3600s
      Out_Msg (5) := 0;
      Out_Msg (6) := 0;
      Out_Msg (7) := 14;
      Out_Msg (8) := 16;
      --  ticket_age_add
      Out_Msg (9)  := Plain (PSK_Len + 5);
      Out_Msg (10) := Plain (PSK_Len + 6);
      Out_Msg (11) := Plain (PSK_Len + 7);
      Out_Msg (12) := Plain (PSK_Len + 8);
      --  ticket_nonce = [1]
      Out_Msg (13) := 1;
      Out_Msg (14) := 1;
      --  opaque ticket<1..2^16-1> = Nonce(12) || CT(Plain_Len) || Tag(16)
      Write_U16 (Out_Msg, 15, U16 (Ticket_Len));
      Pos := 17;
      for I in 1 .. 12 loop
         pragma Loop_Invariant (Out_Msg (1) = HS_New_Session_Ticket);
         Out_Msg (Pos + I - 1) := Ticket_Nonce_IV (I);
      end loop;
      Pos := Pos + 12;
      for I in 1 .. Plain_Len loop
         pragma Loop_Invariant (Out_Msg (1) = HS_New_Session_Ticket);
         Out_Msg (Pos + I - 1) := CT (I);
      end loop;
      Pos := Pos + Plain_Len;
      for I in 1 .. 16 loop
         pragma Loop_Invariant (Out_Msg (1) = HS_New_Session_Ticket);
         Out_Msg (Pos + I - 1) := Tag (I);
      end loop;
      Pos := Pos + 16;

      --  Extensions: early_data (0x002A), max_early_data_size = 0xFFFFFFFF (RFC 9001 4.6.1)
      Write_U16 (Out_Msg, Pos, 8);
      Write_U16 (Out_Msg, Pos + 2, Ext_Early_Data);
      Write_U16 (Out_Msg, Pos + 4, 4);
      Out_Msg (Pos + 6) := 16#FF#;
      Out_Msg (Pos + 7) := 16#FF#;
      Out_Msg (Pos + 8) := 16#FF#;
      Out_Msg (Pos + 9) := 16#FF#;

      Out_Len := 4 + Body_Len;
      Status  := Ok;
   end Build_New_Session_Ticket;

   procedure Decode_Client_Hello_0RTT
     (Buf                : Byte_Array;
      Offset             : Positive;
      Limit              : Natural;
      Offered_Early_Data : out Boolean;
      Has_PSK            : out Boolean;
      PSK_Identity       : out Ticket_Buffer;
      PSK_Identity_Len   : out Natural;
      PSK_Binder         : out Binder_Buffer;
      PSK_Binder_Len     : out Natural;
      Truncated_CH_Len   : out Natural;
      Consumed           : out Natural;
      Status             : out Status_Code)
   is
      Body_Len : Natural;
      Msg_End  : Natural;
      Pos      : Positive;
      SID_Len  : Natural;
      CS_Len   : Natural;
      Comp_Len : Natural;
      Ext_Len  : Natural;
      Ext_End  : Natural;
      Ext_Type : U16;
      E_Len    : Natural;
   begin
      Offered_Early_Data := False;
      Has_PSK            := False;
      PSK_Identity       := [others => 0];
      PSK_Identity_Len   := 0;
      PSK_Binder         := [others => 0];
      PSK_Binder_Len     := 0;
      Truncated_CH_Len   := 0;
      Consumed           := 0;

      if Offset > Limit or else Limit - Offset + 1 < 47 then
         Status := Buffer_Too_Small;
         return;
      end if;
      if Buf (Offset) /= HS_Client_Hello then
         Status := Invalid_Header;
         return;
      end if;
      Body_Len := Read_U24 (Buf, Offset + 1);
      if Body_Len < 43 or else Body_Len > Limit - Offset - 3 then
         Status := Invalid_Length;
         return;
      end if;
      Msg_End := Offset + 3 + Body_Len;

      Pos := Offset + 38;
      SID_Len := Natural (Buf (Pos));
      if Pos >= Msg_End or else SID_Len > Msg_End - Pos then
         Status := Invalid_Length;
         return;
      end if;
      Pos := Pos + 1 + SID_Len;

      if Pos > Msg_End - 1 then
         Status := Invalid_Length;
         return;
      end if;
      CS_Len := Natural (Read_U16 (Buf, Pos));
      if CS_Len < 2 or else CS_Len mod 2 /= 0 or else CS_Len > Msg_End - Pos - 1 then
         Status := Invalid_Length;
         return;
      end if;
      Pos := Pos + 2 + CS_Len;

      if Pos > Msg_End then
         Status := Invalid_Length;
         return;
      end if;
      Comp_Len := Natural (Buf (Pos));
      if Comp_Len > Msg_End - Pos then
         Status := Invalid_Length;
         return;
      end if;
      Pos := Pos + 1 + Comp_Len;

      if Pos > Msg_End - 1 then
         Status := Invalid_Length;
         return;
      end if;
      Ext_Len := Natural (Read_U16 (Buf, Pos));
      Pos     := Pos + 2;
      if Ext_Len = 0 or else Ext_Len > Msg_End - Pos + 1 then
         Consumed := 4 + Body_Len;
         Status   := Ok;
         return;
      end if;
      Ext_End := Pos + Ext_Len - 1;

      while Pos <= Ext_End - 3 loop
         pragma Loop_Invariant (Pos >= Offset and then Pos <= Ext_End);
         pragma Loop_Variant (Increases => Pos);

         Ext_Type := Read_U16 (Buf, Pos);
         E_Len    := Natural (Read_U16 (Buf, Pos + 2));
         Pos      := Pos + 4;
         if E_Len > Ext_End - Pos + 1 then
            Status := Invalid_Length;
            return;
         end if;

         if Ext_Type = Ext_Early_Data and then E_Len = 0 then
            Offered_Early_Data := True;
         elsif Ext_Type = Ext_Pre_Shared_Key
           and then E_Len >= 10
           and then Pos + E_Len - 1 = Ext_End
         then
            declare
               Ident_Len  : constant Natural := Natural (Read_U16 (Buf, Pos));
               ID_Len     : Natural;
               Binder_Pos : Positive;
               BList_Len  : Natural;
               BLen       : Natural;
            begin
               if Ident_Len >= 7 and then Ident_Len <= E_Len - 5 then
                  ID_Len     := Natural (Read_U16 (Buf, Pos + 2));
                  Binder_Pos := Pos + 2 + Ident_Len;
                  if ID_Len >= 1
                    and then ID_Len <= Max_Ticket_Len
                    and then 2 + ID_Len + 4 <= Ident_Len
                    and then Binder_Pos <= Ext_End - 3
                  then
                     BList_Len := Natural (Read_U16 (Buf, Binder_Pos));
                     BLen      := Natural (Buf (Binder_Pos + 2));
                     if BList_Len = Ext_End - Binder_Pos - 1
                       and then (BLen = 32 or else BLen = 48)
                       and then BLen <= Ext_End - (Binder_Pos + 2)
                     then
                        for I in 1 .. ID_Len loop
                           pragma Loop_Invariant (Pos + 3 + ID_Len <= Ext_End);
                           PSK_Identity (I) := Buf (Pos + 3 + I);
                        end loop;
                        for I in 1 .. BLen loop
                           pragma Loop_Invariant (Binder_Pos + 2 + BLen <= Ext_End);
                           PSK_Binder (I) := Buf (Binder_Pos + 2 + I);
                        end loop;
                        PSK_Identity_Len := ID_Len;
                        PSK_Binder_Len   := BLen;
                        Truncated_CH_Len := Binder_Pos - Offset;
                        Has_PSK          := True;
                     end if;
                  end if;
               end if;
            end;
         end if;

         exit when E_Len > Ext_End - Pos;
         Pos := Pos + E_Len;
      end loop;

      Consumed := 4 + Body_Len;
      Status   := Ok;
   end Decode_Client_Hello_0RTT;

   procedure Verify_PSK_And_Derive_0RTT
     (Buf                : Byte_Array;
      Offset             : Positive;
      Full_CH_Len        : Positive;
      Truncated_CH_Len   : Natural;
      Negotiated_AEAD    : AEAD_Algorithm;
      Is_V2              : Boolean;
      Ticket_AEAD_Key    : Sparquic.AES_GCM.AES128_Key;
      PSK_Identity       : Ticket_Buffer;
      PSK_Identity_Len   : Natural;
      PSK_Binder         : Binder_Buffer;
      PSK_Binder_Len     : Natural;
      Offered_Early_Data : Boolean;
      Early_Secret       : out SHA256_Digest;
      Early_Secret_384   : out SHA384_Digest;
      Client_0RTT_Keys   : out QUIC_Keys;
      Issued_Ms          : out U64;
      Accepted_PSK       : out Boolean;
      Accepted_Early     : out Boolean;
      Now_Ms             : U64 := 0;
      Max_Early_Age_Ms   : U64 := 60_000)
   is
      Expected_Plain : constant Natural :=
        (if Negotiated_AEAD = AEAD_AES_256_GCM then 64 else 48);
      Expected_Tkt   : constant Natural := 12 + Expected_Plain + 16;
      Expected_Bnd   : constant Natural := (if Negotiated_AEAD = AEAD_AES_256_GCM then 48 else 32);
      Nonce          : Sparquic.AES_GCM.GCM_Nonce;
      Tag            : Sparquic.AES_GCM.GCM_Tag;
      Plain          : Byte_Array (1 .. Expected_Plain);
      Open_St        : Status_Code;
      PSK_Off        : constant Natural := (if Negotiated_AEAD = AEAD_AES_256_GCM then 48 else 32);
      Ticket_CS      : U16;
      Ticket_V2      : Boolean;
      Tkt_Issued     : U64 := 0;
      Early_Fresh    : Boolean;
   begin
      Early_Secret     := Zero_Digest;
      Early_Secret_384 := Zero_Digest_384;
      Client_0RTT_Keys := Zero_Keys;
      Issued_Ms        := 0;
      Accepted_PSK     := False;
      Accepted_Early   := False;

      if PSK_Identity_Len /= Expected_Tkt
        or else PSK_Binder_Len /= Expected_Bnd
        or else Truncated_CH_Len < 47
        or else Truncated_CH_Len >= Full_CH_Len
      then
         return;
      end if;

      for I in 1 .. 12 loop
         Nonce (I) := PSK_Identity (I);
      end loop;
      for I in 1 .. 16 loop
         Tag (I) := PSK_Identity (12 + Expected_Plain + I);
      end loop;

      Sparquic.AES_GCM.Open
        (Key        => Ticket_AEAD_Key,
         Nonce      => Nonce,
         AAD        => Ticket_AAD,
         Ciphertext => PSK_Identity (13 .. 12 + Expected_Plain),
         Tag        => Tag,
         Plaintext  => Plain,
         Status     => Open_St);
      if Open_St /= Ok then
         return;
      end if;

      Ticket_CS := Read_U16 (Plain, PSK_Off + 1);
      Ticket_V2 := Plain (PSK_Off + 4) = 1;
      for I in 0 .. 7 loop
         pragma Loop_Invariant (PSK_Off + 9 + I <= Plain'Last);
         Tkt_Issued := Tkt_Issued * 256 + U64 (Plain (PSK_Off + 9 + I));
      end loop;
      Issued_Ms := Tkt_Issued;

      --  Enforce ticket issuance monotonicity and 3600s max PSK lifetime.
      if Ticket_CS /= Cipher_To_Code (Negotiated_AEAD)
        or else Ticket_V2 /= Is_V2
        or else Now_Ms < Tkt_Issued
        or else Now_Ms - Tkt_Issued > 3_600_000
      then
         return;
      end if;
      Early_Fresh := (Now_Ms - Tkt_Issued <= Max_Early_Age_Ms);

      if Negotiated_AEAD = AEAD_AES_256_GCM then
         declare
            PSK_48     : SHA384_Digest;
            Bnd_Key    : SHA384_Digest;
            Fin_Key    : SHA384_Digest;
            Trunc_Hash : SHA384_Digest;
            Exp_Binder : SHA384_Digest;
            Got_Binder : SHA384_Digest;
            Early_Hash : SHA384_Digest;
            Cli_Early  : SHA384_Digest;
         begin
            for I in 1 .. 48 loop
               PSK_48 (I) := Plain (I);
            end loop;
            Early_Secret_384 := HKDF_Extract_384 (Salt => Zero_Digest_384, IKM => PSK_48);
            Bnd_Key          := Derive_Secret_384 (Early_Secret_384, "res binder", Empty_SHA384);
            HKDF_Expand_Label_384 (Bnd_Key, "finished", Fin_Key);
            Trunc_Hash       := SHA512.Hash_384 (Buf (Offset .. Offset + Truncated_CH_Len - 1));
            Exp_Binder       := SHA512.HMAC_384 (Fin_Key, Trunc_Hash);
            for I in 1 .. 48 loop
               Got_Binder (I) := PSK_Binder (I);
            end loop;
            if not Digests_384_Equal_CT (Got_Binder, Exp_Binder) then
               Early_Secret_384 := Zero_Digest_384;
               return;
            end if;
            Accepted_PSK := True;
            if Offered_Early_Data and then Early_Fresh then
               Early_Hash := SHA512.Hash_384 (Buf (Offset .. Offset + Full_CH_Len - 1));
               Cli_Early  := Derive_Secret_384 (Early_Secret_384, "c e traffic", Early_Hash);
               Derive_Packet_Keys_384 (Cli_Early, Client_0RTT_Keys, Is_V2 => Is_V2);
               Accepted_Early := True;
            end if;
         end;
      else
         declare
            PSK_32     : SHA256_Digest;
            Bnd_Key    : SHA256_Digest;
            Fin_Key    : SHA256_Digest;
            Trunc_Hash : SHA256_Digest;
            Exp_Binder : SHA256_Digest;
            Got_Binder : SHA256_Digest;
            Early_Hash : SHA256_Digest;
            Cli_Early  : SHA256_Digest;
         begin
            for I in 1 .. 32 loop
               PSK_32 (I) := Plain (I);
            end loop;
            Early_Secret := HKDF_Extract (Salt => Zero_Digest, IKM => PSK_32);
            Bnd_Key      := Derive_Secret (Early_Secret, "res binder", Empty_SHA256);
            HKDF_Expand_Label (Bnd_Key, "finished", Fin_Key);
            Trunc_Hash   := SHA256.Hash (Buf (Offset .. Offset + Truncated_CH_Len - 1));
            Exp_Binder   := HMAC (Fin_Key, Trunc_Hash);
            for I in 1 .. 32 loop
               Got_Binder (I) := PSK_Binder (I);
            end loop;
            if not Digests_Equal_CT (Got_Binder, Exp_Binder) then
               Early_Secret := Zero_Digest;
               return;
            end if;
            Accepted_PSK := True;
            if Offered_Early_Data and then Early_Fresh then
               Early_Hash := SHA256.Hash (Buf (Offset .. Offset + Full_CH_Len - 1));
               Cli_Early  := Derive_Secret (Early_Secret, "c e traffic", Early_Hash);
               Derive_Packet_Keys_Alg
                 (Cli_Early, Negotiated_AEAD, Client_0RTT_Keys, Is_V2 => Is_V2);
               Accepted_Early := True;
            end if;
         end;
      end if;
   end Verify_PSK_And_Derive_0RTT;

   procedure Decode_New_Session_Ticket
     (Buf        : Byte_Array;
      Offset     : Positive;
      Limit      : Natural;
      Ticket     : out Ticket_Buffer;
      Ticket_Len : out Natural;
      Consumed   : out Natural;
      Status     : out Status_Code)
   is
      Body_Len : Natural;
      Msg_End  : Natural;
      Pos      : Positive;
      NLen     : Natural;
      TLen     : Natural;
   begin
      Ticket     := [others => 0];
      Ticket_Len := 0;
      Consumed   := 0;

      if Offset > Limit or else Limit - Offset + 1 < 16 then
         Status := Buffer_Too_Small;
         return;
      end if;
      if Buf (Offset) /= HS_New_Session_Ticket then
         Status := Invalid_Header;
         return;
      end if;
      Body_Len := Read_U24 (Buf, Offset + 1);
      if Body_Len < 13 or else Body_Len > Limit - Offset - 3 then
         Status := Invalid_Length;
         return;
      end if;
      Msg_End := Offset + 3 + Body_Len;

      Pos  := Offset + 12;
      NLen := Natural (Buf (Pos));
      Pos  := Pos + 1;
      if NLen > Msg_End - Pos then
         Status := Invalid_Length;
         return;
      end if;
      Pos := Pos + NLen;

      if Pos > Msg_End - 1 or else Pos > Positive'Last - 2 then
         Status := Invalid_Length;
         return;
      end if;
      TLen := Natural (Read_U16 (Buf, Pos));
      Pos  := Pos + 2;
      if TLen = 0 or else TLen > Max_Ticket_Len or else TLen > Msg_End - Pos + 1
        or else Pos > Positive'Last - TLen
      then
         Status := Invalid_Length;
         return;
      end if;
      for I in 1 .. TLen loop
         pragma Loop_Invariant (Pos + TLen - 1 <= Msg_End);
         Ticket (I) := Buf (Pos + I - 1);
      end loop;
      Ticket_Len := TLen;
      Consumed   := 4 + Body_Len;
      Status     := Ok;
   end Decode_New_Session_Ticket;

   procedure Encode_Client_Hello_0RTT
     (Client_Random      : Random_Bytes;
      Client_PubKey      : X25519_Key;
      Params             : Transport_Params;
      Ticket             : Byte_Array;
      Handshake_Secret   : SHA256_Digest;
      Full_HS_Hash       : SHA256_Digest;
      Buf                : in out Byte_Array;
      Offset             : Positive;
      Written            : out Natural;
      Zero_RTT_Keys      : out QUIC_Keys;
      Status             : out Status_Code;
      Is_V2              : Boolean := False)
   is
      TP_Buf      : Byte_Array (1 .. 512) := [others => 0];
      TP_Len      : Natural;
      St          : Status_Code;
      PSK_Ext_Len : constant Natural := 4 + (2 + 2 + Ticket'Length + 4) + (2 + 1 + 32);
      Ext_Len     : Natural;
      Body_Len    : Natural;
      Total_Len   : Natural;
      Pos         : Positive;
      Binder_Pos  : Positive;
      Nonce_Ctx   : constant Byte_Array (1 .. 1) := [1 => 16#01#];
      Derived_M   : SHA256_Digest;
      Master_32   : SHA256_Digest;
      RMS_32      : SHA256_Digest;
      PSK_32      : SHA256_Digest;
      Early_Sec   : SHA256_Digest;
      Bnd_Key     : SHA256_Digest;
      Fin_Key     : SHA256_Digest;
      Trunc_Hash  : SHA256_Digest;
      Binder      : SHA256_Digest;
      CH_Hash     : SHA256_Digest;
      Cli_Early   : SHA256_Digest;
   begin
      Written       := 0;
      Zero_RTT_Keys := Zero_Keys;

      Encode_Transport_Params (Params, TP_Buf, 1, TP_Len, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      --  Extensions: supported_versions(7) + key_share(42) + tp(4+TP_Len) + early_data(4) + psk
      Ext_Len   := 7 + 42 + (4 + TP_Len) + 4 + PSK_Ext_Len;
      Body_Len  := 43 + Ext_Len;
      Total_Len := 4 + Body_Len;

      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Pos := Offset;
      Buf (Pos) := HS_Client_Hello;
      Write_U24 (Buf, Pos + 1, Body_Len);
      Pos := Pos + 4;

      Write_U16 (Buf, Pos, 16#0303#);
      Pos := Pos + 2;

      for I in 1 .. 32 loop
         pragma Loop_Invariant (Buf (Offset) = HS_Client_Hello);
         Buf (Pos + I - 1) := Client_Random (I);
      end loop;
      Pos := Pos + 32;

      Buf (Pos) := 0;
      Pos       := Pos + 1;

      Write_U16 (Buf, Pos, 2);
      Write_U16 (Buf, Pos + 2, Cipher_AES_128_GCM_SHA256);
      Pos := Pos + 4;

      Buf (Pos)     := 1;
      Buf (Pos + 1) := 0;
      Pos           := Pos + 2;

      Write_U16 (Buf, Pos, U16 (Ext_Len));
      Pos := Pos + 2;

      Write_U16 (Buf, Pos, Ext_Supported_Versions);
      Write_U16 (Buf, Pos + 2, 3);
      Buf (Pos + 4) := 2;
      Write_U16 (Buf, Pos + 5, TLS_Version_1_3);
      Pos := Pos + 7;

      Write_U16 (Buf, Pos, Ext_Key_Share);
      Write_U16 (Buf, Pos + 2, 38);
      Write_U16 (Buf, Pos + 4, 36);
      Write_U16 (Buf, Pos + 6, Group_X25519);
      Write_U16 (Buf, Pos + 8, 32);
      Pos := Pos + 10;
      for I in 1 .. 32 loop
         pragma Loop_Invariant (Buf (Offset) = HS_Client_Hello);
         Buf (Pos + I - 1) := Client_PubKey (I);
      end loop;
      Pos := Pos + 32;

      Write_U16 (Buf, Pos, Ext_QUIC_Transport_Params);
      Write_U16 (Buf, Pos + 2, U16 (TP_Len));
      Pos := Pos + 4;
      for I in 1 .. TP_Len loop
         pragma Loop_Invariant (Buf (Offset) = HS_Client_Hello);
         Buf (Pos + I - 1) := TP_Buf (I);
      end loop;
      Pos := Pos + TP_Len;

      Write_U16 (Buf, Pos, Ext_Early_Data);
      Write_U16 (Buf, Pos + 2, 0);
      Pos := Pos + 4;

      --  pre_shared_key extension (MUST be last per RFC 8446 4.2.11)
      Write_U16 (Buf, Pos, Ext_Pre_Shared_Key);
      Write_U16 (Buf, Pos + 2, U16 (PSK_Ext_Len - 4));
      Write_U16 (Buf, Pos + 4, U16 (2 + Ticket'Length + 4));
      Write_U16 (Buf, Pos + 6, U16 (Ticket'Length));
      Pos := Pos + 8;
      for I in 0 .. Ticket'Length - 1 loop
         pragma Loop_Invariant (Buf (Offset) = HS_Client_Hello);
         Buf (Pos + I) := Ticket (Ticket'First + I);
      end loop;
      Pos := Pos + Ticket'Length;
      Buf (Pos)     := 0;
      Buf (Pos + 1) := 0;
      Buf (Pos + 2) := 0;
      Buf (Pos + 3) := 1;
      Binder_Pos    := Pos + 4;

      Derived_M := Derive_Secret (Handshake_Secret, "derived", Empty_SHA256);
      Master_32 := HKDF_Extract (Salt => Derived_M, IKM => Zero_Digest);
      RMS_32    := Derive_Secret (Master_32, "res master", Full_HS_Hash);
      HKDF_Expand_Label_Context (RMS_32, "resumption", Nonce_Ctx, PSK_32);

      Early_Sec  := HKDF_Extract (Salt => Zero_Digest, IKM => PSK_32);
      Bnd_Key    := Derive_Secret (Early_Sec, "res binder", Empty_SHA256);
      HKDF_Expand_Label (Bnd_Key, "finished", Fin_Key);
      Trunc_Hash := SHA256.Hash (Buf (Offset .. Binder_Pos - 1));
      Binder     := HMAC (Fin_Key, Trunc_Hash);

      Write_U16 (Buf, Binder_Pos, 33);
      Buf (Binder_Pos + 2) := 32;
      for I in 1 .. 32 loop
         pragma Loop_Invariant (Buf (Offset) = HS_Client_Hello);
         Buf (Binder_Pos + 2 + I) := Binder (I);
      end loop;

      CH_Hash   := SHA256.Hash (Buf (Offset .. Offset + Total_Len - 1));
      Cli_Early := Derive_Secret (Early_Sec, "c e traffic", CH_Hash);
      Derive_Packet_Keys_Alg (Cli_Early, AEAD_AES_128_GCM, Zero_RTT_Keys, Is_V2 => Is_V2);

      Written := Total_Len;
      Status  := Ok;
   end Encode_Client_Hello_0RTT;

   procedure Encode_Hello_Retry_Request
     (Alg            : AEAD_Algorithm;
      Selected_Group : U16;
      Buf            : in out Byte_Array;
      Offset         : Positive;
      Written        : out Natural;
      Status         : out Status_Code;
      Session_ID     : Session_ID_Bytes  := Zero_Session_ID;
      Session_ID_Len : Session_ID_Length := 0)
   is
      Ext_Total : constant Natural := 12; --  supported_versions (6) + key_share (6)
      Body_Len  : constant Natural := 40 + Session_ID_Len + Ext_Total;
      Total_Len : constant Natural := 4 + Body_Len; --  56 + Session_ID_Len
      CS_Code   : constant U16 :=
        (case Alg is
           when AEAD_AES_128_GCM       => Cipher_AES_128_GCM_SHA256,
           when AEAD_AES_256_GCM       => Cipher_AES_256_GCM_SHA384,
           when AEAD_ChaCha20_Poly1305 => Cipher_ChaCha20_Poly1305_SHA256);
      Pos       : Positive;
   begin
      Written := 0;
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Pos := Offset;
      Buf (Pos) := HS_Server_Hello;
      Write_U24 (Buf, Pos + 1, Body_Len);
      Pos := Pos + 4;

      Write_U16 (Buf, Pos, 16#0303#);
      Pos := Pos + 2;

      for I in 1 .. 32 loop
         pragma Loop_Invariant (Buf (Offset) = HS_Server_Hello);
         Buf (Pos + I - 1) := HRR_Random (I);
      end loop;
      Pos := Pos + 32;

      Buf (Pos) := Byte (Session_ID_Len);
      Pos       := Pos + 1;
      for I in 1 .. Session_ID_Len loop
         pragma Loop_Invariant (Buf (Offset) = HS_Server_Hello);
         Buf (Pos + I - 1) := Session_ID (I);
      end loop;
      Pos := Pos + Session_ID_Len;

      Write_U16 (Buf, Pos, CS_Code);
      Buf (Pos + 2) := 0; --  legacy_compression_method = 0
      Write_U16 (Buf, Pos + 3, U16 (Ext_Total));
      Pos := Pos + 5;

      Write_U16 (Buf, Pos, Ext_Supported_Versions);
      Write_U16 (Buf, Pos + 2, 2);
      Write_U16 (Buf, Pos + 4, TLS_Version_1_3);
      Pos := Pos + 6;

      Write_U16 (Buf, Pos, Ext_Key_Share);
      Write_U16 (Buf, Pos + 2, 2);
      Write_U16 (Buf, Pos + 4, Selected_Group);

      Written := Total_Len;
      Status  := Ok;
   end Encode_Hello_Retry_Request;

   procedure Build_HRR_Message_Hash
     (CH1        : Byte_Array;
      Use_SHA384 : Boolean;
      Out_Buf    : out Byte_Array;
      Out_Len    : out Natural)
   is
   begin
      Out_Buf := [others => 0];
      Out_Buf (1) := HS_Message_Hash;
      Out_Buf (2) := 0;
      Out_Buf (3) := 0;
      if Use_SHA384 then
         declare
            D384 : constant SHA384_Digest := Hash_384 (CH1);
         begin
            Out_Buf (4) := 48;
            for I in 1 .. 48 loop
               Out_Buf (4 + I) := D384 (I);
               pragma Loop_Invariant
                 (Out_Buf (1) = HS_Message_Hash
                  and then Out_Buf (2) = 0
                  and then Out_Buf (3) = 0
                  and then Out_Buf (4) = 48
                  and then (for all J in 1 .. I => Out_Buf (4 + J) = D384 (J)));
            end loop;
            Out_Len := 52;
         end;
      else
         declare
            D256 : constant SHA256_Digest := SHA256.Hash (CH1);
         begin
            Out_Buf (4) := 32;
            for I in 1 .. 32 loop
               Out_Buf (4 + I) := D256 (I);
               pragma Loop_Invariant
                 (Out_Buf (1) = HS_Message_Hash
                  and then Out_Buf (2) = 0
                  and then Out_Buf (3) = 0
                  and then Out_Buf (4) = 32
                  and then (for all J in 1 .. I => Out_Buf (4 + J) = D256 (J)));
            end loop;
            Out_Len := 36;
         end;
      end if;
   end Build_HRR_Message_Hash;

   procedure Encode_Server_Hello_Share
     (Server_Random   : Random_Bytes;
      Server_Share    : Byte_Array;
      Group           : U16;
      Alg             : AEAD_Algorithm;
      Buf             : in out Byte_Array;
      Offset          : Positive;
      Written         : out Natural;
      Status          : out Status_Code;
      Include_PSK_Ext : Boolean           := False;
      Session_ID      : Session_ID_Bytes  := Zero_Session_ID;
      Session_ID_Len  : Session_ID_Length := 0)
   with
     Pre => Buf'First = 1 and then Buf'Length <= Max_Handshake_Buf
       and then Server_Share'First = 1 and then Server_Share'Length in 65 | 1120,
     Post => (if Status = Ok then Offset <= Buf'Last
       and then Written <= Buf'Last - Offset + 1
       and then Written = 58 + Server_Share'Length + Session_ID_Len
         + (if Include_PSK_Ext then 6 else 0)
       and then Buf (Offset) = HS_Server_Hello else Written = 0)
   is
      PSK_Len   : constant Natural := (if Include_PSK_Ext then 6 else 0);
      Ext_Total : constant Natural := 14 + Server_Share'Length + PSK_Len;
      Body_Len  : constant Natural := 40 + Session_ID_Len + Ext_Total;
      Total_Len : constant Natural := 4 + Body_Len;
      CS_Code   : constant U16 :=
        (case Alg is
           when AEAD_AES_128_GCM       => Cipher_AES_128_GCM_SHA256,
           when AEAD_AES_256_GCM       => Cipher_AES_256_GCM_SHA384,
           when AEAD_ChaCha20_Poly1305 => Cipher_ChaCha20_Poly1305_SHA256);
      Pos       : Positive;
   begin
      Written := 0;
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Pos := Offset;
      Buf (Pos) := HS_Server_Hello;
      Write_U24 (Buf, Pos + 1, Body_Len);
      Pos := Pos + 4;

      Write_U16 (Buf, Pos, 16#0303#);
      Pos := Pos + 2;

      for I in 1 .. 32 loop
         pragma Loop_Invariant (Buf (Offset) = HS_Server_Hello);
         Buf (Pos + I - 1) := Server_Random (I);
      end loop;
      Pos := Pos + 32;

      Buf (Pos) := Byte (Session_ID_Len);
      Pos       := Pos + 1;
      for I in 1 .. Session_ID_Len loop
         pragma Loop_Invariant (Buf (Offset) = HS_Server_Hello);
         Buf (Pos + I - 1) := Session_ID (I);
      end loop;
      Pos := Pos + Session_ID_Len;

      Write_U16 (Buf, Pos, CS_Code);
      Buf (Pos + 2) := 0;
      Write_U16 (Buf, Pos + 3, U16 (Ext_Total));
      Pos := Pos + 5;

      Write_U16 (Buf, Pos, Ext_Supported_Versions);
      Write_U16 (Buf, Pos + 2, 2);
      Write_U16 (Buf, Pos + 4, TLS_Version_1_3);
      Pos := Pos + 6;

      Write_U16 (Buf, Pos, Ext_Key_Share);
      Write_U16 (Buf, Pos + 2, U16 (4 + Server_Share'Length));
      Write_U16 (Buf, Pos + 4, Group);
      Write_U16 (Buf, Pos + 6, U16 (Server_Share'Length));
      Pos := Pos + 8;

      for I in 1 .. Server_Share'Length loop
         pragma Loop_Invariant (Buf (Offset) = HS_Server_Hello);
         Buf (Pos + I - 1) := Server_Share (I);
      end loop;
      Pos := Pos + Server_Share'Length;

      if Include_PSK_Ext then
         Write_U16 (Buf, Pos, Ext_Pre_Shared_Key);
         Write_U16 (Buf, Pos + 2, 2);
         Write_U16 (Buf, Pos + 4, 0);
      end if;

      Written := Total_Len;
      Status  := Ok;
   end Encode_Server_Hello_Share;

   procedure Encode_Server_Hello_P256
     (Server_Random   : Random_Bytes;
      Server_Pub_P256 : P256_Public_Point;
      Alg             : AEAD_Algorithm;
      Buf             : in out Byte_Array;
      Offset          : Positive;
      Written         : out Natural;
      Status          : out Status_Code;
      Include_PSK_Ext : Boolean           := False;
      Session_ID      : Session_ID_Bytes  := Zero_Session_ID;
      Session_ID_Len  : Session_ID_Length := 0)
   is
   begin
      Encode_Server_Hello_Share
        (Server_Random, Server_Pub_P256, Group_SECP256R1, Alg, Buf, Offset,
         Written, Status, Include_PSK_Ext, Session_ID, Session_ID_Len);
   end Encode_Server_Hello_P256;

   procedure Encode_Server_Hello_Hybrid
     (Server_Random   : Random_Bytes;
      Server_Share    : Hybrid_Server_Share;
      Alg             : AEAD_Algorithm;
      Buf             : in out Byte_Array;
      Offset          : Positive;
      Written         : out Natural;
      Status          : out Status_Code;
      Session_ID      : Session_ID_Bytes;
      Session_ID_Len  : Session_ID_Length)
   is
   begin
      Encode_Server_Hello_Share
        (Server_Random, Server_Share, Group_X25519MLKEM768, Alg, Buf, Offset,
         Written, Status, False, Session_ID, Session_ID_Len);
   end Encode_Server_Hello_Hybrid;

   procedure Decode_Client_Hello_KEX
     (Buf              : Byte_Array;
      Offset           : Positive;
      Limit            : Natural;
      Client_Random    : out Random_Bytes;
      Session_ID       : out Session_ID_Bytes;
      Session_ID_Len   : out Session_ID_Length;
      Selected_KEX     : out Key_Exchange_Group;
      Client_X25519    : out X25519_Key;
      Client_P256      : out P256_Public_Point;
      Client_Hybrid    : out Hybrid_Client_Share;
      Hybrid_Only      : Boolean;
      Needs_HRR        : out Boolean;
      HRR_Group        : out U16;
      Params           : out Transport_Params;
      Negotiated_AEAD  : out AEAD_Algorithm;
      Supports_Ed25519 : out Boolean;
      Supports_P256    : out Boolean;
      Supports_RSA_PSS : out Boolean;
      SNI_Host         : out SNI_Host_Bytes;
      SNI_Len          : out SNI_Host_Length;
      Wants_OCSP       : out Boolean;
      Offered_ALPN     : out Boolean;
      Matched_ALPN     : out Negotiated_ALPN;
      Consumed         : out Natural;
      Status           : out Status_Code)
   is
      Body_Len     : Natural;
      Msg_End      : Natural;
      Pos          : Positive;
      SID_Len      : Natural;
      CS_Len       : Natural;
      Comp_Len     : Natural;
      Ext_Len      : Natural;
      Ext_End      : Natural;
      Ext_Type     : U16;
      E_Len        : Natural;
      Got_Hybrid   : Boolean := False;
      Grp_Has_Hybrid : Boolean := False;
      Got_X25519   : Boolean := False;
      Got_P256     : Boolean := False;
      Grp_Has_X25  : Boolean := False;
      Grp_Has_P256 : Boolean := False;
      Saw_SigExt   : Boolean := False;
      TLS13_Offered : Boolean := False;
      Saw_AES128   : Boolean := False;
      Saw_AES256   : Boolean := False;
      Saw_ChaCha   : Boolean := False;
      St           : Status_Code;
   begin
      Client_Random    := Zero_Random;
      Session_ID       := Zero_Session_ID;
      Session_ID_Len   := 0;
      Selected_KEX     := KEX_X25519;
      Client_X25519    := Zero_Key;
      Client_P256      := Zero_P256_Point;
      Client_Hybrid    := [others => 0];
      Needs_HRR        := False;
      HRR_Group        := Group_X25519;
      Params           := Default_Transport_Params;
      Negotiated_AEAD  := AEAD_AES_128_GCM;
      Supports_Ed25519 := True;
      Supports_P256    := False;
      Supports_RSA_PSS := False;
      SNI_Host         := Zero_SNI_Host;
      SNI_Len          := 0;
      Wants_OCSP       := False;
      Offered_ALPN     := False;
      Matched_ALPN     := ALPN_None;
      Consumed         := 0;

      if Offset > Limit or else Limit - Offset + 1 < 44 then
         Status := Buffer_Too_Small;
         return;
      end if;
      if Buf (Offset) /= HS_Client_Hello then
         Status := Invalid_Header;
         return;
      end if;

      Body_Len := Read_U24 (Buf, Offset + 1);
      if Body_Len < 40 or else Body_Len > Limit - Offset - 3 then
         Status := Buffer_Too_Small;
         return;
      end if;
      Msg_End := Offset + 3 + Body_Len;

      Pos := Offset + 4 + 2;
      for I in 1 .. 32 loop
         pragma Loop_Invariant (Pos + 31 <= Msg_End);
         Client_Random (I) := Buf (Pos + I - 1);
      end loop;
      Pos := Pos + 32;

      if Pos > Msg_End then
         Status := Invalid_Length;
         return;
      end if;
      SID_Len := Natural (Buf (Pos));
      if SID_Len > 32 or else SID_Len > Msg_End - Pos then
         Status := Invalid_Length;
         return;
      end if;
      Session_ID_Len := SID_Len;
      for I in 1 .. SID_Len loop
         pragma Loop_Invariant (Pos + SID_Len <= Msg_End and then SID_Len <= 32);
         Session_ID (I) := Buf (Pos + I);
      end loop;
      Pos := Pos + 1 + SID_Len;

      if Pos > Msg_End - 1 then
         Status := Invalid_Length;
         return;
      end if;
      CS_Len := Natural (Read_U16 (Buf, Pos));
      if CS_Len < 2 or else CS_Len mod 2 /= 0 or else CS_Len > Msg_End - Pos - 1 then
         Status := Invalid_Length;
         return;
      end if;
      declare
         Num_CS : constant Natural := CS_Len / 2;
         CS_Val : U16;
      begin
         for I in 0 .. Num_CS - 1 loop
            pragma Loop_Invariant (Pos + 2 + CS_Len - 1 <= Msg_End);
            CS_Val := Read_U16 (Buf, Pos + 2 + 2 * I);
            if CS_Val = Cipher_AES_128_GCM_SHA256 then
               Saw_AES128 := True;
            elsif CS_Val = Cipher_AES_256_GCM_SHA384 then
               Saw_AES256 := True;
            elsif CS_Val = Cipher_ChaCha20_Poly1305_SHA256 then
               Saw_ChaCha := True;
            end if;
         end loop;
      end;
      if Saw_AES128 then
         Negotiated_AEAD := AEAD_AES_128_GCM;
      elsif Saw_ChaCha then
         Negotiated_AEAD := AEAD_ChaCha20_Poly1305;
      elsif Saw_AES256 then
         Negotiated_AEAD := AEAD_AES_256_GCM;
      else
         Status := Invalid_Header;
         return;
      end if;
      Pos := Pos + 2 + CS_Len;

      if Pos > Msg_End then
         Status := Invalid_Length;
         return;
      end if;
      Comp_Len := Natural (Buf (Pos));
      if Comp_Len > Msg_End - Pos then
         Status := Invalid_Length;
         return;
      end if;
      Pos := Pos + 1 + Comp_Len;

      if Pos > Msg_End - 1 then
         Status := Invalid_Length;
         return;
      end if;
      Ext_Len := Natural (Read_U16 (Buf, Pos));
      Pos     := Pos + 2;
      if Ext_Len > Msg_End - Pos + 1 then
         Status := Invalid_Length;
         return;
      end if;
      Ext_End := Pos + Ext_Len - 1;

      while Pos <= Ext_End - 3 loop
         pragma Loop_Invariant (Pos >= Offset and then Pos <= Ext_End);
         pragma Loop_Variant (Increases => Pos);

         Ext_Type := Read_U16 (Buf, Pos);
         E_Len    := Natural (Read_U16 (Buf, Pos + 2));
         Pos      := Pos + 4;
         if E_Len > Ext_End - Pos + 1 then
            Status := Invalid_Length;
            return;
         end if;

         if Ext_Type = Ext_Supported_Versions then
            if TLS13_Offered or else E_Len < 3
              or else not Offers_TLS13 (Buf (Pos .. Pos + E_Len - 1))
            then
               Status := Invalid_Header;
               return;
            end if;
            TLS13_Offered := True;
         elsif Ext_Type = Ext_Key_Share and then E_Len >= 6 then
            declare
               List_Len : constant Natural := Natural (Read_U16 (Buf, Pos));
               KPos     : Positive := Pos + 2;
               KEnd     : Natural;
               Grp      : U16;
               KLen     : Natural;
            begin
               if Hybrid_Only and then List_Len /= E_Len - 2 then
                  Status := Invalid_Length;
                  return;
               end if;
               if List_Len <= E_Len - 2 and then List_Len >= 4 then
                  KEnd := KPos + List_Len - 1;
                  while KPos <= KEnd - 3 loop
                     pragma Loop_Invariant (KPos >= Pos + 2 and then KPos <= KEnd);
                     pragma Loop_Variant (Increases => KPos);
                     Grp  := Read_U16 (Buf, KPos);
                     KLen := Natural (Read_U16 (Buf, KPos + 2));
                     KPos := KPos + 4;
                     if KLen > KEnd - KPos + 1 then
                        if Hybrid_Only then
                           Status := Invalid_Length;
                           return;
                        end if;
                        exit;
                     end if;
                     if Hybrid_Only and then Grp = Group_X25519MLKEM768 then
                        if Got_Hybrid or else KLen /= Client_Hybrid'Length then
                           Status := Invalid_Header;
                           return;
                        end if;
                        for I in Client_Hybrid'Range loop
                           pragma Loop_Invariant (KPos + 1215 <= KEnd);
                           Client_Hybrid (I) := Buf (KPos + I - 1);
                        end loop;
                        Got_Hybrid := True;
                     elsif Grp = Group_X25519 and then KLen = 32 then
                        for I in 1 .. 32 loop
                           pragma Loop_Invariant (KPos + 31 <= KEnd);
                           Client_X25519 (I) := Buf (KPos + I - 1);
                        end loop;
                        Got_X25519 := True;
                     elsif Grp = Group_SECP256R1 and then KLen = 65 then
                        for I in 1 .. 65 loop
                           pragma Loop_Invariant (KPos + 64 <= KEnd);
                           Client_P256 (I) := Buf (KPos + I - 1);
                        end loop;
                        Got_P256 := True;
                     end if;
                     exit when KLen > KEnd - KPos;
                     KPos := KPos + KLen;
                  end loop;
               end if;
            end;

         elsif Ext_Type = Ext_Supported_Groups and then E_Len >= 4 then
            declare
               GList_Len : constant Natural := Natural (Read_U16 (Buf, Pos));
               Num_G     : Natural;
               G_Val     : U16;
            begin
               if GList_Len >= 2 and then GList_Len mod 2 = 0 and then GList_Len <= E_Len - 2 then
                  Num_G := GList_Len / 2;
                  for I in 0 .. Num_G - 1 loop
                     pragma Loop_Invariant (Pos + 2 + GList_Len - 1 <= Ext_End);
                     G_Val := Read_U16 (Buf, Pos + 2 + 2 * I);
                     if G_Val = Group_X25519MLKEM768 then
                        Grp_Has_Hybrid := True;
                     elsif G_Val = Group_X25519 then
                        Grp_Has_X25 := True;
                     elsif G_Val = Group_SECP256R1 then
                        Grp_Has_P256 := True;
                     end if;
                  end loop;
               end if;
            end;

         elsif Ext_Type = Ext_Server_Name and then E_Len >= 5 then
            declare
               SNL_Len : constant Natural := Natural (Read_U16 (Buf, Pos));
               N_Type  : constant Byte    := Buf (Pos + 2);
               N_Len   : constant Natural := Natural (Read_U16 (Buf, Pos + 3));
            begin
               if SNL_Len <= E_Len - 2
                 and then SNL_Len >= 3
                 and then N_Type = 0
                 and then N_Len in 1 .. 128
                 and then N_Len <= SNL_Len - 3
               then
                  SNI_Len := N_Len;
                  for I in 1 .. N_Len loop
                     pragma Loop_Invariant (Pos + 4 + N_Len <= Ext_End and then N_Len <= 128);
                     declare
                        B : constant Byte := Buf (Pos + 4 + I);
                     begin
                        if B >= Character'Pos ('A') and then B <= Character'Pos ('Z') then
                           SNI_Host (I) := B + 32;
                        else
                           SNI_Host (I) := B;
                        end if;
                     end;
                  end loop;
               end if;
            end;

         elsif Ext_Type = Ext_Status_Request and then E_Len >= 1 then
            if Buf (Pos) = 1 then
               Wants_OCSP := True;
            end if;

         elsif Ext_Type = Ext_Signature_Algorithms and then E_Len >= 4 then
            declare
               SList_Len : constant Natural := Natural (Read_U16 (Buf, Pos));
               Num_Sigs  : Natural;
               Sig_Val   : U16;
            begin
               if SList_Len >= 2 and then SList_Len mod 2 = 0 and then SList_Len <= E_Len - 2 then
                  Saw_SigExt       := True;
                  Supports_Ed25519 := False;
                  Supports_P256    := False;
                  Supports_RSA_PSS := False;
                  Num_Sigs         := SList_Len / 2;
                  for I in 0 .. Num_Sigs - 1 loop
                     pragma Loop_Invariant (Pos + 2 + SList_Len - 1 <= Ext_End);
                     Sig_Val := Read_U16 (Buf, Pos + 2 + 2 * I);
                     if Sig_Val = Sig_Ed25519 then
                        Supports_Ed25519 := True;
                     elsif Sig_Val = Sig_ECDSA_P256_SHA256 then
                        Supports_P256 := True;
                     elsif Sig_Val = Sig_RSA_PSS_RSAE_SHA256
                       or else Sig_Val = Sig_RSA_PSS_RSAE_SHA384
                     then
                        Supports_RSA_PSS := True;
                     end if;
                  end loop;
               end if;
            end;

         elsif Ext_Type = Ext_ALPN and then E_Len >= 3 then
            Offered_ALPN := True;
            declare
               AList_Len : constant Natural := Natural (Read_U16 (Buf, Pos));
               APos      : Positive := Pos + 2;
               AEnd      : Natural;
               PLen      : Natural;
            begin
               if AList_Len <= E_Len - 2 and then AList_Len >= 2 then
                  AEnd := APos + AList_Len - 1;
                  while APos <= AEnd loop
                     pragma Loop_Invariant (APos >= Pos + 2 and then APos <= AEnd);
                     pragma Loop_Variant (Increases => APos);
                     PLen := Natural (Buf (APos));
                     APos := APos + 1;
                     if PLen > AEnd - APos + 1 then
                        exit;
                     end if;
                     if Matched_ALPN = ALPN_None then
                        if PLen = H3_ALPN'Length
                          and then Matches_Bytes (Buf, APos, H3_ALPN)
                        then
                           Matched_ALPN := ALPN_H3;
                        elsif PLen = Default_ALPN'Length
                          and then Matches_Bytes (Buf, APos, Default_ALPN)
                        then
                           Matched_ALPN := ALPN_Spark_QUIC;
                        elsif PLen = HQ_Interop_ALPN'Length
                          and then Matches_Bytes (Buf, APos, HQ_Interop_ALPN)
                        then
                           Matched_ALPN := ALPN_HQ_Interop;
                        elsif PLen = HQ_29_ALPN'Length
                          and then Matches_Bytes (Buf, APos, HQ_29_ALPN)
                        then
                           Matched_ALPN := ALPN_HQ_29;
                        end if;
                     end if;
                     exit when PLen > AEnd - APos;
                     APos := APos + PLen;
                  end loop;
               end if;
            end;

         elsif Ext_Type = Ext_QUIC_Transport_Params and then E_Len > 0 then
            Decode_Transport_Params (Buf, Pos, Pos + E_Len - 1, Params, St);
            if St /= Ok then
               Status := St;
               return;
            end if;
         end if;

         exit when E_Len > Ext_End - Pos;
         Pos := Pos + E_Len;
      end loop;

      if not TLS13_Offered then
         Status := Invalid_Header;
         return;
      end if;

      if Saw_SigExt
        and then not Supports_Ed25519
        and then not Supports_P256
        and then not Supports_RSA_PSS
      then
         Status := Invalid_Header;
         return;
      end if;

      if Hybrid_Only then
         if not Grp_Has_Hybrid then
            Status := Auth_Failed;
            return;
         end if;
         Selected_KEX := KEX_X25519MLKEM768;
         Needs_HRR := not Got_Hybrid;
         HRR_Group := Group_X25519MLKEM768;
      elsif Got_X25519 then
         Selected_KEX := KEX_X25519;
      elsif Got_P256 then
         Selected_KEX := KEX_SECP256R1;
      elsif Grp_Has_X25 then
         Needs_HRR := True;
         HRR_Group := Group_X25519;
      elsif Grp_Has_P256 then
         Needs_HRR := True;
         HRR_Group := Group_SECP256R1;
      else
         Status := Invalid_Header;
         return;
      end if;

      Consumed := 4 + Body_Len;
      Status   := Ok;
   end Decode_Client_Hello_KEX;

   function Cert_Is_RSA (Cert_DER : Byte_Array) return Boolean is
      --  ASN.1 OID 1.2.840.113549.1.1.1 (rsaEncryption): 06 09 2A 86 48 86 F7 0D 01 01 01
      OID_RSA  : constant Byte_Array (1 .. 11) :=
        [16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#,
         16#F7#, 16#0D#, 16#01#, 16#01#, 16#01#];
      Spans    : Chain_Span_Array;
      Count    : Positive;
      Leaf_Len : Natural;
   begin
      if Cert_DER'Length < 11 then
         return False;
      end if;
      Split_DER_Chain (Cert_DER, Spans, Count);
      if Count > 1 then
         Leaf_Len := Spans (1).Length;
      else
         Leaf_Len := Cert_DER'Length;
      end if;
      if Leaf_Len < 11 then
         return False;
      end if;
      for I in 0 .. Leaf_Len - 11 loop
         pragma Loop_Invariant (Leaf_Len <= Cert_DER'Length);
         if (for all K in 0 .. 10 => Cert_DER (Cert_DER'First + I + K) = OID_RSA (1 + K)) then
            return True;
         end if;
      end loop;
      return False;
   end Cert_Is_RSA;

   procedure Encode_Certificate_With_OCSP
     (Cert_DER : Byte_Array;
      Has_OCSP : Boolean;
      OCSP_DER : Byte_Array;
      Buf      : in out Byte_Array;
      Offset   : Positive;
      Written  : out Natural;
      Status   : out Status_Code)
   is
      Spans     : Chain_Span_Array;
      Count     : Positive;
      Use_OCSP  : constant Boolean := (Has_OCSP and then OCSP_DER'Length > 0);
      Ext_Bytes : constant Natural := (if Use_OCSP then 8 + OCSP_DER'Length else 0);
      List_Len  : Natural;
      Body_Len  : Natural;
      Total_Len : Natural;
      Pos       : Positive;
   begin
      Written := 0;
      Split_DER_Chain (Cert_DER, Spans, Count);
      List_Len  := Cert_DER'Length + 5 * Count + Ext_Bytes;
      Body_Len  := 4 + List_Len;
      Total_Len := 4 + Body_Len;

      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Pos := Offset;
      Buf (Pos) := HS_Certificate;
      Write_U24 (Buf, Pos + 1, Body_Len);
      Buf (Pos + 4) := 0;
      Write_U24 (Buf, Pos + 5, List_Len);
      Pos := Offset + 8;

      for K in 1 .. Count loop
         pragma Loop_Invariant
           (Buf (Offset) = HS_Certificate
            and then Pos =
              Offset + 8 + (if K = 1 then 0 else Ext_Bytes)
              + 5 * (K - 1) + Spans (K).Start_Off);
         declare
            CLen : constant Positive := Spans (K).Length;
            SOff : constant Natural  := Spans (K).Start_Off;
         begin
            Write_U24 (Buf, Pos, CLen);
            Pos := Pos + 3;
            for I in 0 .. CLen - 1 loop
               pragma Loop_Invariant
                 (Buf (Offset) = HS_Certificate
                  and then Pos =
                    Offset + 8 + (if K = 1 then 0 else Ext_Bytes)
                    + 5 * (K - 1) + SOff + 3);
               Buf (Pos + I) := Cert_DER (Cert_DER'First + SOff + I);
            end loop;
            Pos := Pos + CLen;

            if K = 1 and then Use_OCSP then
               Write_U16 (Buf, Pos, U16 (Ext_Bytes));
               Pos := Pos + 2;
               Write_U16 (Buf, Pos, Ext_Status_Request);
               Write_U16 (Buf, Pos + 2, U16 (4 + OCSP_DER'Length));
               Buf (Pos + 4) := 1; --  CertificateStatusType = ocsp (1)
               Write_U24 (Buf, Pos + 5, OCSP_DER'Length);
               Pos := Pos + 8;
               for I in 0 .. OCSP_DER'Length - 1 loop
                  pragma Loop_Invariant
                    (Buf (Offset) = HS_Certificate
                     and then Pos = Offset + 8 + SOff + CLen + 5 + 8);
                  Buf (Pos + I) := OCSP_DER (OCSP_DER'First + I);
               end loop;
               Pos := Pos + OCSP_DER'Length;
            else
               Write_U16 (Buf, Pos, 0);
               Pos := Pos + 2;
            end if;
         end;
      end loop;

      Written := Total_Len;
      Status  := Ok;
   end Encode_Certificate_With_OCSP;

   procedure Encode_Certificate_Request
     (Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   is
      Pos : Positive;
   begin
      Written := 0;
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < 21 then
         Status := Buffer_Too_Small;
         return;
      end if;

      Pos := Offset;
      Buf (Pos) := HS_Certificate_Request;
      Write_U24 (Buf, Pos + 1, 17);
      Buf (Pos + 4) := 0; --  empty certificate_request_context
      Write_U16 (Buf, Pos + 5, 14);
      Write_U16 (Buf, Pos + 7, Ext_Signature_Algorithms);
      Write_U16 (Buf, Pos + 9, 10);
      Write_U16 (Buf, Pos + 11, 8);
      Write_U16 (Buf, Pos + 13, Sig_Ed25519);
      Write_U16 (Buf, Pos + 15, Sig_ECDSA_P256_SHA256);
      Write_U16 (Buf, Pos + 17, Sig_RSA_PSS_RSAE_SHA256);
      Write_U16 (Buf, Pos + 19, Sig_RSA_PSS_RSAE_SHA384);

      Written := 21;
      Status  := Ok;
   end Encode_Certificate_Request;

   function Build_Client_Cert_Verify_Input
     (Transcript_Hash : SHA256_Digest) return Cert_Verify_Input
   is
   begin
      return Build_CV_Input_Generic (Client_CV_Context, Transcript_Hash);
   end Build_Client_Cert_Verify_Input;

   function Build_Client_Cert_Verify_Input_384
     (Transcript_Hash : SHA384_Digest) return Cert_Verify_Input_384
   is
   begin
      return Build_CV_Input_Generic (Client_CV_Context, Transcript_Hash);
   end Build_Client_Cert_Verify_Input_384;

   procedure Decode_Client_Cert_Flight
     (Buf          : Byte_Array;
      Offset       : Positive;
      Limit        : Natural;
      Cert_Msg_Len : out Natural;
      Leaf_Offset  : out Positive;
      Leaf_Len     : out Natural;
      CV_Msg_Len   : out Natural;
      Sig_Alg      : out U16;
      Sig_Offset   : out Positive;
      Sig_Len      : out Natural;
      Consumed     : out Natural;
      Status       : out Status_Code)
   is
      C_Body   : Natural;
      Ctx_Len  : Natural;
      List_Len : Natural;
      L_Pos    : Positive;
      CV_Pos   : Positive;
      CV_Body  : Natural;
      S_Len    : Natural;
   begin
      Cert_Msg_Len := 0;
      Leaf_Offset  := 1;
      Leaf_Len     := 0;
      CV_Msg_Len   := 0;
      Sig_Alg      := 0;
      Sig_Offset   := 1;
      Sig_Len      := 0;
      Consumed     := 0;
      Status       := Invalid_Header;

      if Offset > Limit or else Limit - Offset + 1 < 30 then
         Status := Buffer_Too_Small;
         return;
      end if;

      if Buf (Offset) /= HS_Certificate then
         return;
      end if;
      C_Body := Read_U24 (Buf, Offset + 1);
      if C_Body < 9 or else C_Body > Limit - Offset - 3 then
         return;
      end if;
      Cert_Msg_Len := 4 + C_Body;

      Ctx_Len := Natural (Buf (Offset + 4));
      if Ctx_Len > C_Body - 8 then
         return;
      end if;
      List_Len := Read_U24 (Buf, Offset + 5 + Ctx_Len);
      if List_Len < 5 or else List_Len > C_Body - 4 - Ctx_Len then
         return;
      end if;
      L_Pos    := Offset + 8 + Ctx_Len;
      Leaf_Len := Read_U24 (Buf, L_Pos);
      if Leaf_Len = 0
        or else Leaf_Len > App_Max_Cert_Size
        or else Leaf_Len > List_Len - 5
      then
         return;
      end if;
      Leaf_Offset := L_Pos + 3;

      if Cert_Msg_Len > Limit - Offset + 1 - 16 then
         return;
      end if;
      CV_Pos := Offset + Cert_Msg_Len;
      if Buf (CV_Pos) /= HS_Certificate_Verify then
         return;
      end if;
      CV_Body := Read_U24 (Buf, CV_Pos + 1);
      if CV_Body < 12 or else CV_Body > Limit - CV_Pos - 3 then
         return;
      end if;
      CV_Msg_Len := 4 + CV_Body;
      Sig_Alg    := Read_U16 (Buf, CV_Pos + 4);
      S_Len      := Natural (Read_U16 (Buf, CV_Pos + 6));
      if S_Len < 8 or else S_Len > 512 or else 4 + S_Len /= CV_Body then
         return;
      end if;
      Sig_Offset := CV_Pos + 8;
      Sig_Len    := S_Len;
      Consumed   := Cert_Msg_Len + CV_Msg_Len;
      Status     := Ok;
   end Decode_Client_Cert_Flight;

end Sparquic.TLS13;
