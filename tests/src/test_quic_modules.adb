with Ada.Text_IO;
with Sparquic.Types;  use Sparquic.Types;
with Sparquic.VarInt; use Sparquic.VarInt;
with Sparquic.Header; use Sparquic.Header;
with Sparquic.Frame;           use Sparquic.Frame;
with Sparquic.Protocol_Config; use Sparquic.Protocol_Config;
with Sparquic.TLS13;           use Sparquic.TLS13;
with Test_Runner;              use Test_Runner;

package body Test_QUIC_Modules is

   procedure Run_VarInt_Tests is
      Buf      : Datagram_Buffer := [others => 0];
      Written  : Natural;
      Decoded  : VarInt_Value;
      Consumed : Natural;
      Status   : Status_Code;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: Sparquic.VarInt (RFC 9000 Section 16 & A.1) ===");

      --  1. RFC 9000 Section A.1: 1-byte vector 37 == 0x25
      Encode (37, Buf, 1, Written, Status);
      Check ("RFC 9000 A.1: Encode(37) == 0x25 (1 byte)",
             Status = Ok and then Written = 1 and then Buf (1) = 16#25#);
      Decode (Buf, 1, Written, Decoded, Consumed, Status);
      Check ("RFC 9000 A.1: Decode(0x25) == 37",
             Status = Ok and then Consumed = 1 and then Decoded = 37);

      --  2. RFC 9000 Section A.1: non-minimal 2-byte 0x40 0x25 decodes to 37
      Buf (1) := 16#40#;
      Buf (2) := 16#25#;
      Decode (Buf, 1, 2, Decoded, Consumed, Status);
      Check ("RFC 9000 A.1: Non-minimal 0x4025 decodes to 37",
             Status = Ok and then Consumed = 2 and then Decoded = 37);

      --  3. RFC 9000 Section A.1: 2-byte vector 15293 == 0x7B 0xBD
      Encode (15_293, Buf, 1, Written, Status);
      Check ("RFC 9000 A.1: Encode(15293) == 0x7BBD (2 bytes)",
             Status = Ok and then Written = 2
             and then Buf (1) = 16#7B# and then Buf (2) = 16#BD#);
      Decode (Buf, 1, Written, Decoded, Consumed, Status);
      Check ("RFC 9000 A.1: Decode(0x7BBD) == 15293",
             Status = Ok and then Consumed = 2 and then Decoded = 15_293);

      --  4. RFC 9000 Section A.1: 4-byte vector 494878333 == 0x9D 0x7F 0x3E 0x7D
      Encode (494_878_333, Buf, 1, Written, Status);
      Check ("RFC 9000 A.1: Encode(494878333) == 0x9D7F3E7D (4 bytes)",
             Status = Ok and then Written = 4
             and then Buf (1) = 16#9D# and then Buf (2) = 16#7F#
             and then Buf (3) = 16#3E# and then Buf (4) = 16#7D#);
      Decode (Buf, 1, Written, Decoded, Consumed, Status);
      Check ("RFC 9000 A.1: Decode(0x9D7F3E7D) == 494878333",
             Status = Ok and then Consumed = 4 and then Decoded = 494_878_333);

      --  5. RFC 9000 Section A.1: 8-byte vector 151288809941952652 == C2 19 7C 5E FF 14 E8 8C
      Encode (151_288_809_941_952_652, Buf, 1, Written, Status);
      Check ("RFC 9000 A.1: Encode(151288809941952652) == 0xC2197C5EFF14E88C (8 bytes)",
             Status = Ok and then Written = 8
             and then Buf (1) = 16#C2# and then Buf (2) = 16#19#
             and then Buf (3) = 16#7C# and then Buf (4) = 16#5E#
             and then Buf (5) = 16#FF# and then Buf (6) = 16#14#
             and then Buf (7) = 16#E8# and then Buf (8) = 16#8C#);
      Decode (Buf, 1, Written, Decoded, Consumed, Status);
      Check ("RFC 9000 A.1: Decode(0xC2197C5EFF14E88C) == 151288809941952652",
             Status = Ok and then Consumed = 8 and then Decoded = 151_288_809_941_952_652);

      --  6. Boundary values: 0 and Max_VarInt (2**62 - 1)
      Encode (Max_VarInt, Buf, 10, Written, Status);
      Decode (Buf, 10, 17, Decoded, Consumed, Status);
      Check ("Max_VarInt (2**62 - 1) round-trip at non-zero offset",
             Status = Ok and then Written = 8 and then Consumed = 8
             and then Decoded = Max_VarInt);

      --  7. Truncated buffer errors
      Decode (Buf, 10, 14, Decoded, Consumed, Status);
      Check ("Truncated 8-byte VarInt returns Buffer_Too_Small",
             Status = Buffer_Too_Small and then Consumed = 0);

      declare
         Small : Byte_Array (1 .. 3) := [others => 0];
      begin
         Encode (494_878_333, Small, 1, Written, Status);
         Check ("4-byte VarInt in 3-byte buffer returns Buffer_Too_Small",
                Status = Buffer_Too_Small and then Written = 0);
      end;
   end Run_VarInt_Tests;

   procedure Run_Header_Tests is
      Buf      : Datagram_Buffer := [others => 0];
      LH_In    : Long_Header_Info;
      LH_Out   : Long_Header_Info;
      SH_In    : Short_Header_Info;
      SH_Out   : Short_Header_Info;
      Written  : Natural;
      Consumed : Natural;
      Status   : Status_Code;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: Sparquic.Header (RFC 9000 Section 17) ===");

      --  1. Initial Long Header (QUIC v1, 8-byte DCID, 4-byte SCID)
      LH_In :=
        (Packet_Type   => Initial,
         Version       => QUIC_Version_1,
         DCID          => (Length => 8,
                           Data   => [16#83#, 16#94#, 16#C8#, 16#F0#,
                                      16#3E#, 16#51#, 16#57#, 16#08#, others => 0]),
         SCID          => (Length => 4,
                           Data   => [16#AA#, 16#BB#, 16#CC#, 16#DD#, others => 0]),
         Type_Specific => 16#03#);

      Encode_Long_Header (LH_In, Buf, 1, Written, Status);
      Check ("Encode QUIC v1 Initial Long Header (19 bytes, first byte 0xC3)",
             Status = Ok and then Written = 19 and then Buf (1) = 16#C3#);

      Decode_Long_Header (Buf, 1, Written, LH_Out, Consumed, Status);
      Check ("Decode QUIC v1 Initial Long Header round-trip matches",
             Status = Ok and then Consumed = 19
             and then LH_Out.Packet_Type = Initial
             and then LH_Out.Version = QUIC_Version_1
             and then LH_Out.Type_Specific = 16#03#
             and then CIDs_Equal (LH_Out.DCID, LH_In.DCID)
             and then CIDs_Equal (LH_Out.SCID, LH_In.SCID));

      --  2. Handshake Long Header (QUIC v2)
      LH_In.Packet_Type := Handshake;
      LH_In.Version     := QUIC_Version_2;
      Encode_Long_Header (LH_In, Buf, 1, Written, Status);
      Decode_Long_Header (Buf, 1, Written, LH_Out, Consumed, Status);
      Check ("QUIC v2 Handshake Long Header round-trip matches",
             Status = Ok and then LH_Out.Packet_Type = Handshake
             and then LH_Out.Version = QUIC_Version_2);

      --  3. Invalid fixed bit (0x80 instead of 0xC0) -> Invalid_Header
      Buf (1) := 16#80#;
      Decode_Long_Header (Buf, 1, Written, LH_Out, Consumed, Status);
      Check ("Long Header with cleared Fixed bit rejected as Invalid_Header",
             Status = Invalid_Header);

      --  4. Oversized DCID (> 20 bytes) -> Invalid_Length
      Buf (1) := 16#C0#;
      Buf (6) := 21;
      Decode_Long_Header (Buf, 1, 50, LH_Out, Consumed, Status);
      Check ("Long Header with DCID length 21 (> 20) rejected as Invalid_Length",
             Status = Invalid_Length);

      --  5. Short Header (1-RTT, Spin=True, Key_Phase=True, 8-byte DCID)
      SH_In :=
        (Spin_Bit      => True,
         Key_Phase     => True,
         DCID          => LH_In.DCID,
         Type_Specific => 16#01#);
      Encode_Short_Header (SH_In, Buf, 1, Written, Status);
      Check ("Encode Short Header (9 bytes, flags 0x65)",
             Status = Ok and then Written = 9 and then Buf (1) = 16#65#);

      Decode_Short_Header (Buf, 1, Written, 8, SH_Out, Consumed, Status);
      Check ("Decode Short Header round-trip matches",
             Status = Ok and then Consumed = 9
             and then SH_Out.Spin_Bit and then SH_Out.Key_Phase
             and then SH_Out.Type_Specific = 16#01#
             and then CIDs_Equal (SH_Out.DCID, SH_In.DCID));

      --  6. Short Header with Long Header Form bit set (0xC0) -> Invalid_Header
      Buf (1) := 16#C0#;
      Decode_Short_Header (Buf, 1, 9, 8, SH_Out, Consumed, Status);
      Check ("Short Header decoder rejects Long Header first byte",
             Status = Invalid_Header);
   end Run_Header_Tests;

   procedure Run_Frame_Tests is
      Buf      : Datagram_Buffer := [others => 0];
      Payload  : constant Byte_Array (1 .. 4) := [16#51#, 16#55#, 16#49#, 16#43#]; -- "QUIC"
      Info     : Frame_Info;
      Written  : Natural;
      Consumed : Natural;
      Status   : Status_Code;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: Sparquic.Frame (RFC 9000 Section 19) ===");

      declare
         Token : constant Byte_Array (3 .. 10) := [1, 2, 3, 4, 5, 6, 7, 8];
         Wire  : Byte_Array (1 .. 11) := [others => 99];
      begin
         Encode_Path_Challenge (Token, Wire, 2, Written, Status);
         Check ("PATH_CHALLENGE preserves both adjacent bytes",
                Status = Ok and then Written = 9 and then Wire (2) = 16#1A#
                and then Wire (3 .. 10) = Token and then Wire (1) = 99 and then Wire (11) = 99);
         Encode_Path_Response (Token, Wire, 2, Written, Status);
         Check ("PATH_RESPONSE preserves both adjacent bytes",
                Status = Ok and then Written = 9 and then Wire (2) = 16#1B#
                and then Wire (3 .. 10) = Token and then Wire (1) = 99 and then Wire (11) = 99);
      end;

      --  1. PING frame
      Encode_Ping (Buf, 1, Written, Status);
      Decode_Frame (Buf, 1, Written, Info, Consumed, Status);
      Check ("PING frame encode/decode round-trip",
             Status = Ok and then Written = 1 and then Consumed = 1
             and then Info.Kind = Ping_Frame);

      --  2. PADDING frame (coalesced run of 5 zero bytes followed by PING)
      Encode_Padding (5, Buf, 1, Written, Status);
      Encode_Ping (Buf, 6, Consumed, Status);
      Decode_Frame (Buf, 1, 6, Info, Consumed, Status);
      Check ("PADDING frame consumes 5 contiguous zero bytes, stops before PING",
             Status = Ok and then Info.Kind = Padding_Frame and then Consumed = 5);

      --  3. ACK frame
      Encode_Ack (Largest_Ack => 42, Ack_Delay => 1000, First_Ack_Range => 7,
                  Buf => Buf, Offset => 1, Written => Written, Status => Status);
      Decode_Frame (Buf, 1, Written, Info, Consumed, Status);
      Check ("ACK frame encode/decode round-trip",
             Status = Ok and then Consumed = Written
             and then Info.Kind = Ack_Frame
             and then Info.Largest_Ack = 42
             and then Info.Ack_Delay = 1000
             and then Info.Ack_Range_Count = 0
             and then Info.First_Ack_Range = 7);

      --  4. CRYPTO frame
      Encode_Crypto (Crypto_Offset => 128, Payload => Payload,
                     Buf => Buf, Offset => 1, Written => Written, Status => Status);
      Decode_Frame (Buf, 1, Written, Info, Consumed, Status);
      Check ("CRYPTO frame encode/decode round-trip + payload bytes",
             Status = Ok and then Consumed = Written
             and then Info.Kind = Crypto_Frame
             and then Info.Stream_Offset = 128
             and then Info.Data_Length = 4
             and then Buf (Info.Data_Offset) = 16#51#
             and then Buf (Info.Data_Offset + 3) = 16#43#);

      --  5. STREAM frame (OFF=1, LEN=1, FIN=1)
      Encode_Stream (Stream_ID => 4, Stream_Offset => 512, Is_Fin => True,
                     Payload => Payload, Buf => Buf, Offset => 1,
                     Written => Written, Status => Status);
      Decode_Frame (Buf, 1, Written, Info, Consumed, Status);
      Check ("STREAM frame (OFF+LEN+FIN) encode/decode round-trip",
             Status = Ok and then Consumed = Written
             and then Info.Kind = Stream_Frame
             and then Info.Stream_ID = 4
             and then Info.Stream_Offset = 512
             and then Info.Has_Offset and then Info.Has_Length and then Info.Is_Fin
             and then Info.Data_Length = 4
             and then Buf (Info.Data_Offset) = 16#51#);

      --  6. CONNECTION_CLOSE frame (0x1C transport close with 4-byte reason)
      Buf (1) := 16#1C#; --  Transport CONNECTION_CLOSE
      Buf (2) := 16#0A#; --  Error code = 10 (PROTOCOL_VIOLATION)
      Buf (3) := 16#06#; --  Offending frame = CRYPTO
      Buf (4) := 16#04#; --  Reason length = 4
      Buf (5 .. 8) := Payload;
      Decode_Frame (Buf, 1, 8, Info, Consumed, Status);
      Check ("CONNECTION_CLOSE (0x1C) decode recovers error code, frame type, reason",
             Status = Ok and then Consumed = 8
             and then Info.Kind = Connection_Close_Frame
             and then not Info.Is_Application
             and then Info.Error_Code = 10
             and then Info.Offending_Frame = 6
             and then Info.Data_Length = 4
             and then Info.Data_Offset = 5);

      --  7. Unknown frame type (0xFF) -> Invalid_Header
      Buf (1) := 16#FF#;
      Decode_Frame (Buf, 1, 1, Info, Consumed, Status);
      Check ("Unknown frame type 0xFF rejected as Invalid_Header",
             Status = Invalid_Header and then Consumed = 0);
   end Run_Frame_Tests;

   procedure Run_Protocol_Limit_Tests is
      Buf      : Datagram_Buffer := [others => 0];
      TP_Buf   : Byte_Array (1 .. 128) := [others => 0];
      Pos      : Positive;
      W        : Natural;
      Info     : Frame_Info;
      Consumed : Natural;
      F_Err    : U64;
      Params   : Transport_Params;
      Status   : Status_Code;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: RFC 9000 Bounds (2^60 Streams, Duplicate TP, Spaces) ===");

      --  1. MAX_STREAMS_BIDI = 2^60 (valid) vs 2^60 + 1 (FRAME_ENCODING_ERROR 0x07)
      Buf (1) := Frame_Max_Streams_Bidi;
      Encode (Protocol_Max_Streams, Buf, 2, W, Status);
      Decode_Frame_Ex (Buf, 1, 1 + W, Info, Consumed, F_Err, Status);
      Check ("MAX_STREAMS_BIDI = 2^60 accepted (Ok)",
             Status = Ok and then Info.Kind = Max_Streams_Bidi_Frame
             and then Info.Frame_Value = Protocol_Max_Streams);

      Buf (1) := Frame_Max_Streams_Bidi;
      Encode (Protocol_Max_Streams + 1, Buf, 2, W, Status);
      Decode_Frame_Ex (Buf, 1, 1 + W, Info, Consumed, F_Err, Status);
      Check ("MAX_STREAMS_BIDI = 2^60 + 1 rejected with FRAME_ENCODING_ERROR (0x07)",
             Status = Invalid_Header and then F_Err = Err_Frame_Encoding_Error);

      --  2. Packet-space frame allowlists (RFC 9000 Section 12.4)
      Check ("RFC 9000 12.4: STREAM disallowed in Initial/Handshake, allowed in App_Data",
             (not Is_Frame_Allowed_In_Space (Stream_Frame, Initial_Space))
             and then (not Is_Frame_Allowed_In_Space (Stream_Frame, Handshake_Space))
             and then Is_Frame_Allowed_In_Space (Stream_Frame, App_Data_Space)
             and then (not Is_Frame_Allowed_In_Space (Handshake_Done_Frame, Handshake_Space)));

      --  3. Transport Parameters: initial_max_streams_bidi = 2^60 + 1 => TRANSPORT_PARAMETER_ERROR
      Pos := 1;
      Encode (TP_Initial_Max_Streams_Bidi, TP_Buf, Pos, W, Status); Pos := Pos + W;
      Encode (8, TP_Buf, Pos, W, Status); Pos := Pos + W;
      Encode (Protocol_Max_Streams + 1, TP_Buf, Pos, W, Status); Pos := Pos + W;
      Decode_Transport_Params (TP_Buf, 1, Pos - 1, Params, Status);
      Check ("TP initial_max_streams_bidi > 2^60 flagged TRANSPORT_PARAMETER_ERROR (0x08)",
             Status = Invalid_Header and then Params.TP_Error = Err_Transport_Parameter_Error);

      --  4. Duplicate Transport Parameter => TRANSPORT_PARAMETER_ERROR
      Pos := 1;
      Encode (TP_Max_UDP_Payload_Size, TP_Buf, Pos, W, Status); Pos := Pos + W;
      Encode (2, TP_Buf, Pos, W, Status); Pos := Pos + W;
      Encode (1472, TP_Buf, Pos, W, Status); Pos := Pos + W;
      Encode (TP_Max_UDP_Payload_Size, TP_Buf, Pos, W, Status); Pos := Pos + W;
      Encode (2, TP_Buf, Pos, W, Status); Pos := Pos + W;
      Encode (1472, TP_Buf, Pos, W, Status); Pos := Pos + W;
      Decode_Transport_Params (TP_Buf, 1, Pos - 1, Params, Status);
      Check ("Duplicate Transport Parameter flagged TRANSPORT_PARAMETER_ERROR (0x08)",
             Status = Invalid_Header and then Params.TP_Error = Err_Transport_Parameter_Error);
   end Run_Protocol_Limit_Tests;

   procedure Run_V2_And_Extended_Tests is
      Buf      : Datagram_Buffer := [others => 0];
      LH_In    : Long_Header_Info;
      LH_Out   : Long_Header_Info;
      VN_Pkt   : Datagram;
      FI       : Frame_Info;
      W, Cons  : Natural;
      F_Err    : U64;
      P_In     : Transport_Params := Default_Transport_Params;
      P_Out    : Transport_Params;
      TP_Buf   : Byte_Array (1 .. 512) := [others => 0];
      St       : Status_Code;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: QUIC v2 Headers, ECN, Blocked Frames & Preferred Address ===");

      --  1. RFC 9369 §3.2 QUIC v2 flipped Long Header Packet Types
      for PT in Long_Packet_Type loop
         LH_In :=
           (Packet_Type   => PT,
            Version       => QUIC_Version_2,
            DCID          => (Length => 4, Data => [1 .. 4 => 16#22#, others => 0]),
            SCID          => (Length => 4, Data => [1 .. 4 => 16#11#, others => 0]),
            Type_Specific => 16#01#);
         Encode_Long_Header (LH_In, Buf, 1, W, St);
         Decode_Long_Header (Buf, 1, W, LH_Out, Cons, St);
         Check ("RFC 9369 QUIC v2 Long Header round-trip (" & Long_Packet_Type'Image (PT) & ")",
                St = Ok and then LH_Out.Version = QUIC_Version_2
                and then LH_Out.Packet_Type = PT);
      end loop;

      --  2. Build_Version_Negotiation advertises both QUIC v2 (0x6B3343CF) and QUIC v1
      Build_Version_Negotiation
        (Client_DCID => (Length => 4, Data => [1 .. 4 => 16#AA#, others => 0]),
         Client_SCID => (Length => 4, Data => [1 .. 4 => 16#BB#, others => 0]),
         Out_Packet  => VN_Pkt);
      Check ("Version Negotiation packet advertises v2 + v1 (Length = 23)",
             VN_Pkt.Length = 23
             and then VN_Pkt.Data (16) = 16#6B# and then VN_Pkt.Data (19) = 16#CF#
             and then VN_Pkt.Data (20) = 0 and then VN_Pkt.Data (23) = 1);

      --  3. ACK_ECN (0x03) round-trip
      Encode_Ack_ECN_From_Window (12, 0, 7, 5, 1, 2, Buf, 1, W, St);
      Decode_Frame_Ex (Buf, 1, W, FI, Cons, F_Err, St);
      Check ("Encode_Ack_ECN_From_Window / Decode_Frame_Ex recovers ECT0=5, ECT1=1, CE=2",
             St = Ok and then Cons = W and then FI.Kind = Ack_Frame and then FI.Has_ECN
             and then FI.ECN_ECT0 = 5 and then FI.ECN_ECT1 = 1 and then FI.ECN_CE = 2);

      --  4. Blocked frames (0x14, 0x15, 0x16, 0x17) round-trips
      Encode_Data_Blocked (4096, Buf, 1, W, St);
      Decode_Frame_Ex (Buf, 1, W, FI, Cons, F_Err, St);
      Check ("DATA_BLOCKED (0x14) round-trip",
             St = Ok and then FI.Kind = Data_Blocked_Frame and then FI.Frame_Value = 4096);

      Encode_Stream_Data_Blocked (4, 8192, Buf, 1, W, St);
      Decode_Frame_Ex (Buf, 1, W, FI, Cons, F_Err, St);
      Check ("STREAM_DATA_BLOCKED (0x15) round-trip",
             St = Ok and then FI.Kind = Stream_Data_Blocked_Frame
             and then FI.Stream_ID = 4 and then FI.Frame_Value = 8192);

      Encode_Streams_Blocked (True, 16, Buf, 1, W, St);
      Decode_Frame_Ex (Buf, 1, W, FI, Cons, F_Err, St);
      Check ("STREAMS_BLOCKED bidi (0x16) round-trip",
             St = Ok and then FI.Kind = Streams_Blocked_Bidi_Frame and then FI.Frame_Value = 16);

      Encode_Streams_Blocked (False, 8, Buf, 1, W, St);
      Decode_Frame_Ex (Buf, 1, W, FI, Cons, F_Err, St);
      Check ("STREAMS_BLOCKED uni (0x17) round-trip",
             St = Ok and then FI.Kind = Streams_Blocked_Uni_Frame and then FI.Frame_Value = 8);

      --  5. TP_Preferred_Address (0x0D) encode/decode round-trip
      P_In.Has_Preferred_Address := True;
      P_In.Preferred_Address     :=
        (IPv4        => [127, 0, 0, 1],
         Port4       => 4439,
         IPv6        => [16 => 1, others => 0],
         Port6       => 4440,
         CID         => (Length => 8, Data => [1 .. 8 => 16#5E#, others => 0]),
         Reset_Token => [others => 16#A1#]);
      Encode_Transport_Params (P_In, TP_Buf, 1, W, St);
      Decode_Transport_Params (TP_Buf, 1, W, P_Out, St);
      Check ("TP_Preferred_Address (0x0D) round-trip",
             St = Ok and then P_Out.Has_Preferred_Address
             and then P_Out.Preferred_Address.Port4 = 4439
             and then P_Out.Preferred_Address.Port6 = 4440
             and then P_Out.Preferred_Address.IPv4 (1) = 127
             and then CIDs_Equal (P_Out.Preferred_Address.CID, P_In.Preferred_Address.CID));
   end Run_V2_And_Extended_Tests;

   procedure Run is
   begin
      Run_VarInt_Tests;
      Run_Header_Tests;
      Run_Frame_Tests;
      Run_Protocol_Limit_Tests;
      Run_V2_And_Extended_Tests;
   end Run;

end Test_QUIC_Modules;
