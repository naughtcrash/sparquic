pragma SPARK_Mode (On);

with Sparquic.Types;           use Sparquic.Types;
with Sparquic.VarInt;          use Sparquic.VarInt;
with Sparquic.Protocol_Config; use Sparquic.Protocol_Config;
with Sparquic.App_Config;      use Sparquic.App_Config;

--  Pluggable QUIC module: RFC 9000 Section 19 Complete Frame Codec & Validation.
package Sparquic.Frame is
   type Frame_Kind is
     (Unknown_Frame,
      Padding_Frame,
      Ping_Frame,
      Ack_Frame,
      Reset_Stream_Frame,
      Stop_Sending_Frame,
      Crypto_Frame,
      New_Token_Frame,
      Stream_Frame,
      Max_Data_Frame,
      Max_Stream_Data_Frame,
      Max_Streams_Bidi_Frame,
      Max_Streams_Uni_Frame,
      Data_Blocked_Frame,
      Stream_Data_Blocked_Frame,
      Streams_Blocked_Bidi_Frame,
      Streams_Blocked_Uni_Frame,
      New_CID_Frame,
      Retire_CID_Frame,
      Connection_Close_Frame,
      Handshake_Done_Frame,
      Path_Challenge_Frame,
      Path_Response_Frame,
      Datagram_Frame,
      Ignored_Frame);

   type Packet_Space_Kind is (Initial_Space, Handshake_Space, App_Data_Space);

   function Is_Frame_Allowed_In_Space
     (Kind  : Frame_Kind;
      Space : Packet_Space_Kind) return Boolean
   is
     (case Space is
         when Initial_Space | Handshake_Space =>
           Kind in Padding_Frame | Ping_Frame | Ack_Frame | Crypto_Frame | Connection_Close_Frame,
         when App_Data_Space =>
           Kind /= Unknown_Frame);

   Max_Extra_Ack_Ranges : constant := App_Max_Extra_Ack_Ranges;

   subtype Frame_CID_Length   is Natural    range 0 .. Protocol_Max_CID_Length;
   subtype Frame_CID_Buffer   is Byte_Array (1 .. Protocol_Max_CID_Length);
   subtype Frame_Reset_Token  is Byte_Array (1 .. Protocol_Reset_Token_Len);

   type Ack_Range_Item is record
      Lo : VarInt_Value := 0;
      Hi : VarInt_Value := 0;
   end record;

   Empty_Ack_Range : constant Ack_Range_Item := (Lo => 0, Hi => 0);
   subtype Extra_Ack_Count is Natural range 0 .. Max_Extra_Ack_Ranges;
   type Ack_Range_List is array (1 .. Max_Extra_Ack_Ranges) of Ack_Range_Item;

   type Frame_Info is record
      Kind              : Frame_Kind        := Unknown_Frame;
      --  ACK / ACK_ECN fields (RFC 9000 Section 19.3)
      Largest_Ack       : VarInt_Value      := 0;
      Ack_Delay         : VarInt_Value      := 0;
      Ack_Range_Count   : VarInt_Value      := 0;
      First_Ack_Range   : VarInt_Value      := 0;
      Extra_Range_Count : Extra_Ack_Count   := 0;
      Extra_Ranges      : Ack_Range_List    := [others => Empty_Ack_Range];
      Has_ECN           : Boolean           := False;
      ECN_ECT0          : VarInt_Value      := 0;
      ECN_ECT1          : VarInt_Value      := 0;
      ECN_CE            : VarInt_Value      := 0;
      --  CRYPTO / STREAM / Control fields (RFC 9000 Section 19)
      Stream_ID         : VarInt_Value      := 0;
      Stream_Offset     : VarInt_Value      := 0;
      Frame_Value       : VarInt_Value      := 0;
      CID_Seq           : VarInt_Value      := 0;
      CID_Len           : Frame_CID_Length  := 0;
      CID_Data          : Frame_CID_Buffer  := [others => 0];
      Reset_Token       : Frame_Reset_Token := [others => 0];
      Has_Offset        : Boolean           := False;
      Has_Length        : Boolean           := False;
      Is_Fin            : Boolean           := False;
      Data_Offset       : Positive          := 1;
      Data_Length       : Natural           := 0;
      --  CONNECTION_CLOSE fields (RFC 9000 Section 19.19)
      Is_Application    : Boolean           := False;
      Error_Code        : VarInt_Value      := 0;
      Offending_Frame   : VarInt_Value      := 0;
   end record;

   Empty_Frame : constant Frame_Info :=
     (Kind              => Unknown_Frame,
      Largest_Ack       => 0,
      Ack_Delay         => 0,
      Ack_Range_Count   => 0,
      First_Ack_Range   => 0,
      Extra_Range_Count => 0,
      Extra_Ranges      => [others => Empty_Ack_Range],
      Has_ECN           => False,
      ECN_ECT0          => 0,
      ECN_ECT1          => 0,
      ECN_CE            => 0,
      Stream_ID         => 0,
      Stream_Offset     => 0,
      Frame_Value       => 0,
      CID_Seq           => 0,
      CID_Len           => 0,
      CID_Data          => [others => 0],
      Reset_Token       => [others => 0],
      Has_Offset        => False,
      Has_Length        => False,
      Is_Fin            => False,
      Data_Offset       => 1,
      Data_Length       => 0,
      Is_Application    => False,
      Error_Code        => 0,
      Offending_Frame   => 0);

   --  Encode a single-byte PING frame (0x01).
   procedure Encode_Ping
     (Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   with
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = 1
          and then Buf (Offset) = 16#01#
          and then (for all I in Buf'Range =>
                      (if I /= Offset then Buf (I) = Buf'Old (I))));

   --  Encode Count PADDING bytes (0x00).
   procedure Encode_Padding
     (Count   : Positive;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   with
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Count <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last or else Buf'Last - Offset + 1 < Count =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = Count
          and then (for all I in 0 .. Count - 1 => Buf (Offset + I) = 16#00#)
          and then (for all I in Buf'Range =>
                      (if I < Offset or else I >= Offset + Count then
                         Buf (I) = Buf'Old (I))));

   --  Encode a single-range ACK frame (0x02, Ack_Range_Count = 0).
   function Ack_Encoded_Size
     (Largest_Ack, Ack_Delay, First_Ack_Range : VarInt_Value) return Positive
   is
     (1 + Encoded_Length (Largest_Ack)
        + Encoded_Length (Ack_Delay)
        + 1
        + Encoded_Length (First_Ack_Range));

   procedure Encode_Ack
     (Largest_Ack     : VarInt_Value;
      Ack_Delay       : VarInt_Value;
      First_Ack_Range : VarInt_Value;
      Buf             : in out Byte_Array;
      Offset          : Positive;
      Written         : out Natural;
      Status          : out Status_Code)
   with
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 <
                  Ack_Encoded_Size (Largest_Ack, Ack_Delay, First_Ack_Range) =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = Ack_Encoded_Size (Largest_Ack, Ack_Delay, First_Ack_Range)
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) = 16#02#
          and then (for all I in Buf'Range =>
                      (if I < Offset or else I >= Offset + Written then
                         Buf (I) = Buf'Old (I))));

   --  Encode a multi-range SACK frame (0x02) directly from a 64-bit sliding PN window
   --  (bit 0 = Largest_Ack, bit k = Largest_Ack - k).
   procedure Encode_Ack_From_Window
     (Largest_Ack : VarInt_Value;
      Ack_Delay   : VarInt_Value;
      PN_Window   : U64;
      Buf         : in out Byte_Array;
      Offset      : Positive;
      Written     : out Natural;
      Status      : out Status_Code)
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Post =>
       (if Status = Ok then
          Offset <= Buf'Last
          and then Written >= 5
          and then Written <= Buf'Last - Offset + 1
          and then Buf (Offset) = 16#02#
        else
          Written = 0);

   --  Encode a multi-range ACK_ECN frame (0x03, RFC 9000 Section 19.3.2) from a 64-bit window.
   procedure Encode_Ack_ECN_From_Window
     (Largest_Ack : VarInt_Value;
      Ack_Delay   : VarInt_Value;
      PN_Window   : U64;
      ECT0_Count  : VarInt_Value;
      ECT1_Count  : VarInt_Value;
      CE_Count    : VarInt_Value;
      Buf         : in out Byte_Array;
      Offset      : Positive;
      Written     : out Natural;
      Status      : out Status_Code)
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Post =>
       (if Status = Ok then
          Offset <= Buf'Last
          and then Written >= 8
          and then Written <= Buf'Last - Offset + 1
          and then Buf (Offset) = 16#03#
        else
          Written = 0);

   --  Encode a CRYPTO frame (0x06 + Offset + Length + Payload bytes).
   function Crypto_Encoded_Size
     (Crypto_Offset : VarInt_Value;
      Payload_Len   : Datagram_Length) return Positive
   is
     (1 + Encoded_Length (Crypto_Offset)
        + Encoded_Length (VarInt_Value (Payload_Len))
        + Payload_Len);

   procedure Encode_Crypto
     (Crypto_Offset : VarInt_Value;
      Payload       : Byte_Array;
      Buf           : in out Byte_Array;
      Offset        : Positive;
      Written       : out Natural;
      Status        : out Status_Code)
   with
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Payload'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 <
                  Crypto_Encoded_Size (Crypto_Offset, Payload'Length) =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = Crypto_Encoded_Size (Crypto_Offset, Payload'Length)
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) = 16#06#
          and then (for all I in Buf'Range =>
                      (if I < Offset or else I >= Offset + Written then
                         Buf (I) = Buf'Old (I))));

   --  Encode a STREAM frame header (0x08 | OFF | LEN | FIN + Stream_ID + [Offset] + Length).
   function Stream_Header_Size
     (Stream_ID     : VarInt_Value;
      Stream_Offset : VarInt_Value;
      Payload_Len   : Datagram_Length) return Positive
   is
     (1 + Encoded_Length (Stream_ID)
        + (if Stream_Offset > 0 then Encoded_Length (Stream_Offset) else 0)
        + Encoded_Length (VarInt_Value (Payload_Len)));

   procedure Encode_Stream_Header
     (Stream_ID     : VarInt_Value;
      Stream_Offset : VarInt_Value;
      Is_Fin        : Boolean;
      Payload_Len   : Datagram_Length;
      Buf           : in out Byte_Array;
      Offset        : Positive;
      Written       : out Natural;
      Status        : out Status_Code)
   with
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 <
                  Stream_Header_Size (Stream_ID, Stream_Offset, Payload_Len) =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = Stream_Header_Size (Stream_ID, Stream_Offset, Payload_Len)
          and then Offset + Written - 1 <= Buf'Last
          and then (Buf (Offset) and 16#F8#) = 16#08#
          and then (for all I in Buf'Range =>
                      (if I < Offset or else I >= Offset + Written then
                         Buf (I) = Buf'Old (I))));

   --  Encode a STREAM frame with explicit OFF (if Stream_Offset > 0) and LEN bits set.
   function Stream_Encoded_Size
     (Stream_ID     : VarInt_Value;
      Stream_Offset : VarInt_Value;
      Payload_Len   : Datagram_Length) return Positive
   is
     (Stream_Header_Size (Stream_ID, Stream_Offset, Payload_Len) + Payload_Len);

   procedure Encode_Stream
     (Stream_ID     : VarInt_Value;
      Stream_Offset : VarInt_Value;
      Is_Fin        : Boolean;
      Payload       : Byte_Array;
      Buf           : in out Byte_Array;
      Offset        : Positive;
      Written       : out Natural;
      Status        : out Status_Code)
   with
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Payload'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 <
                  Stream_Encoded_Size (Stream_ID, Stream_Offset, Payload'Length) =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = Stream_Encoded_Size (Stream_ID, Stream_Offset, Payload'Length)
          and then Offset + Written - 1 <= Buf'Last
          and then (Buf (Offset) and 16#F8#) = 16#08#
          and then (for all I in Buf'Range =>
                      (if I < Offset or else I >= Offset + Written then
                         Buf (I) = Buf'Old (I))));

   --  Encode a single-byte HANDSHAKE_DONE frame (0x1E, RFC 9000 Section 19.20).
   procedure Encode_Handshake_Done
     (Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   with
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = 1
          and then Buf (Offset) = 16#1E#
          and then (for all I in Buf'Range =>
                      (if I /= Offset then Buf (I) = Buf'Old (I))));

   --  Encode a 9-byte PATH_CHALLENGE frame (0x1A + 8-byte opaque data).
   procedure Encode_Path_Challenge
     (Challenge : Byte_Array;
      Buf       : in out Byte_Array;
      Offset    : Positive;
      Written   : out Natural;
      Status    : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Challenge'Length = 8,
     Contract_Cases =>
       (Offset > Buf'Last or else Buf'Last - Offset + 1 < 9 =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = 9
          and then Buf (Offset) = 16#1A#
          and then (for all I in 0 .. 7 =>
                      Buf (Offset + 1 + I) = Challenge (Challenge'First + I))
          and then (for all J in Buf'Range =>
                      (if J < Offset or else J > Offset + 8 then Buf (J) = Buf'Old (J))));

   --  Encode a MAX_DATA frame (0x10 + Max_Data VarInt, RFC 9000 Section 19.9).
   procedure Encode_Max_Data
     (Max_Data : VarInt_Value;
      Buf      : in out Byte_Array;
      Offset   : Positive;
      Written  : out Natural;
      Status   : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 < 1 + Encoded_Length (Max_Data) =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = 1 + Encoded_Length (Max_Data)
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) = 16#10#);

   --  Encode a MAX_STREAM_DATA frame (0x11 + Stream_ID + Max_Stream_Data, RFC 9000 19.10).
   procedure Encode_Max_Stream_Data
     (Stream_ID       : VarInt_Value;
      Max_Stream_Data : VarInt_Value;
      Buf             : in out Byte_Array;
      Offset          : Positive;
      Written         : out Natural;
      Status          : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 <
                  1 + Encoded_Length (Stream_ID) + Encoded_Length (Max_Stream_Data) =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written =
                     1 + Encoded_Length (Stream_ID) + Encoded_Length (Max_Stream_Data)
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) = 16#11#);

   --  Encode a 9-byte PATH_RESPONSE frame (0x1B + 8-byte opaque data).
   procedure Encode_Path_Response
     (Challenge : Byte_Array;
      Buf       : in out Byte_Array;
      Offset    : Positive;
      Written   : out Natural;
      Status    : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Challenge'Length = 8,
     Contract_Cases =>
       (Offset > Buf'Last or else Buf'Last - Offset + 1 < 9 =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = 9
          and then Buf (Offset) = 16#1B#
          and then (for all I in 0 .. 7 =>
                      Buf (Offset + 1 + I) = Challenge (Challenge'First + I))
          and then (for all J in Buf'Range =>
                      (if J < Offset or else J > Offset + 8 then Buf (J) = Buf'Old (J))));

   --  Encode a RESET_STREAM frame (0x04, RFC 9000 Section 19.4).
   procedure Encode_Reset_Stream
     (Stream_ID  : VarInt_Value;
      Error_Code : VarInt_Value;
      Final_Size : VarInt_Value;
      Buf        : in out Byte_Array;
      Offset     : Positive;
      Written    : out Natural;
      Status     : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 <
                  1 + Encoded_Length (Stream_ID)
                    + Encoded_Length (Error_Code)
                    + Encoded_Length (Final_Size) =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written =
                     1 + Encoded_Length (Stream_ID)
                       + Encoded_Length (Error_Code)
                       + Encoded_Length (Final_Size)
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) = 16#04#);

   --  Encode a STOP_SENDING frame (0x05 + Stream_ID + Error_Code, RFC 9000 Section 19.5).
   procedure Encode_Stop_Sending
     (Stream_ID  : VarInt_Value;
      Error_Code : VarInt_Value;
      Buf        : in out Byte_Array;
      Offset     : Positive;
      Written    : out Natural;
      Status     : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 <
                  1 + Encoded_Length (Stream_ID) + Encoded_Length (Error_Code) =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written =
                     1 + Encoded_Length (Stream_ID) + Encoded_Length (Error_Code)
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) = 16#05#);

   --  Encode an RFC 9221 DATAGRAM frame (0x30 without length, or 0x31 + Length + Data).
   procedure Encode_Datagram
     (Payload     : Byte_Array;
      With_Length : Boolean;
      Buf         : in out Byte_Array;
      Offset      : Positive;
      Written     : out Natural;
      Status      : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Payload'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 <
                  1 + (if With_Length
                       then Encoded_Length (VarInt_Value (Payload'Length))
                       else 0) + Payload'Length =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written =
                     1 + (if With_Length
                          then Encoded_Length (VarInt_Value (Payload'Length))
                          else 0) + Payload'Length
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) =
                     (if With_Length then Frame_Datagram_With_Len else Frame_Datagram_No_Len));

   --  Encode a MAX_STREAMS frame (0x12 bidi / 0x13 uni, RFC 9000 Section 19.11).
   procedure Encode_Max_Streams
     (Is_Bidi     : Boolean;
      Max_Streams : VarInt_Value;
      Buf         : in out Byte_Array;
      Offset      : Positive;
      Written     : out Natural;
      Status      : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Is_Valid_Protocol_Max_Streams (Max_Streams),
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 < 1 + Encoded_Length (Max_Streams) =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = 1 + Encoded_Length (Max_Streams)
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) =
                     (if Is_Bidi then Frame_Max_Streams_Bidi else Frame_Max_Streams_Uni));

   --  Encode a NEW_TOKEN frame (0x07, RFC 9000 Section 19.7).
   procedure Encode_New_Token
     (Token   : Byte_Array;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Token'Length >= 1
       and then Token'Length <= 256,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 <
                  1 + Encoded_Length (U64 (Token'Length)) + Token'Length =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = 1 + Encoded_Length (U64 (Token'Length)) + Token'Length
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) = Frame_New_Token);

   --  Encode a NEW_CONNECTION_ID frame (0x18, RFC 9000 Section 19.15).
   procedure Encode_New_CID
     (Seq_Num         : VarInt_Value;
      Retire_Prior_To : VarInt_Value;
      CID_Len         : Positive;
      CID_Bytes       : Byte_Array;
      Reset_Token     : Frame_Reset_Token;
      Buf             : in out Byte_Array;
      Offset          : Positive;
      Written         : out Natural;
      Status          : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then CID_Len <= Protocol_Max_CID_Length
       and then CID_Bytes'Length >= CID_Len
       and then Retire_Prior_To <= Seq_Num,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 <
                  1 + Encoded_Length (Seq_Num)
                    + Encoded_Length (Retire_Prior_To) + 1 + CID_Len + 16 =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written =
                     1 + Encoded_Length (Seq_Num)
                       + Encoded_Length (Retire_Prior_To) + 1 + CID_Len + 16
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) = 16#18#);

   --  Encode a transport CONNECTION_CLOSE frame (0x1C + Error_Code + Frame_Type=0 + Reason_Len=0).
   procedure Encode_Connection_Close
     (Error_Code : VarInt_Value;
      Buf        : in out Byte_Array;
      Offset     : Positive;
      Written    : out Natural;
      Status     : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 < 3 + Encoded_Length (Error_Code) =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = 3 + Encoded_Length (Error_Code)
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) = 16#1C#);

   --  Encode an application CONNECTION_CLOSE frame (0x1D + Error_Code + Reason_Len=0, RFC 9000 §19.19).
   procedure Encode_App_Connection_Close
     (Error_Code : VarInt_Value;
      Buf        : in out Byte_Array;
      Offset     : Positive;
      Written    : out Natural;
      Status     : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 < 2 + Encoded_Length (Error_Code) =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = 2 + Encoded_Length (Error_Code)
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) = 16#1D#);

   --  Encode a DATA_BLOCKED frame (0x14 + Max_Data, RFC 9000 Section 19.12).
   procedure Encode_Data_Blocked
     (Max_Data : VarInt_Value;
      Buf      : in out Byte_Array;
      Offset   : Positive;
      Written  : out Natural;
      Status   : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 < 1 + Encoded_Length (Max_Data) =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = 1 + Encoded_Length (Max_Data)
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) = 16#14#);

   --  Encode a STREAM_DATA_BLOCKED frame (0x15 + Stream_ID + Max_Stream_Data, RFC 9000 Section 19.13).
   procedure Encode_Stream_Data_Blocked
     (Stream_ID       : VarInt_Value;
      Max_Stream_Data : VarInt_Value;
      Buf             : in out Byte_Array;
      Offset          : Positive;
      Written         : out Natural;
      Status          : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 <
                  1 + Encoded_Length (Stream_ID) + Encoded_Length (Max_Stream_Data) =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written =
                     1 + Encoded_Length (Stream_ID) + Encoded_Length (Max_Stream_Data)
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) = 16#15#);

   --  Encode a STREAMS_BLOCKED frame (0x16 bidi / 0x17 uni + Max_Streams, RFC 9000 Section 19.14).
   procedure Encode_Streams_Blocked
     (Is_Bidi     : Boolean;
      Max_Streams : VarInt_Value;
      Buf         : in out Byte_Array;
      Offset      : Positive;
      Written     : out Natural;
      Status      : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Is_Valid_Protocol_Max_Streams (Max_Streams),
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 < 1 + Encoded_Length (Max_Streams) =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = 1 + Encoded_Length (Max_Streams)
          and then Offset + Written - 1 <= Buf'Last
          and then Buf (Offset) = (if Is_Bidi then 16#16# else 16#17#));

   --  Decode one QUIC frame with RFC 9000 §19 validation & exact §20 wire error code.
   procedure Decode_Frame_Ex
     (Buf         : Byte_Array;
      Offset      : Positive;
      Limit       : Natural;
      Info        : out Frame_Info;
      Consumed    : out Natural;
      Proto_Error : out U64;
      Status      : out Status_Code)
   with
     Global => null,
     Pre    => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Limit <= Buf'Last,
     Post   =>
       (Status in Ok | Buffer_Too_Small | Invalid_Header)
       and then
       (if Status = Ok then
          Offset <= Limit
          and then Consumed >= 1
          and then Consumed <= Limit - Offset + 1
          and then Info.Kind /= Unknown_Frame
          and then Proto_Error = Err_No_Error
          and then (if Info.Data_Length > 0 then
                      Info.Data_Offset >= Offset
                      and then Info.Data_Offset <= Limit
                      and then Info.Data_Length <= Limit - Info.Data_Offset + 1)
          and then (if Info.Kind = Ack_Frame then
                      Info.Ack_Range_Count <= 64
                      and then Info.First_Ack_Range <= Info.Largest_Ack
                      and then (for all R in 1 .. Info.Extra_Range_Count =>
                                  Info.Extra_Ranges (R).Lo <= Info.Extra_Ranges (R).Hi))
          and then (if Info.Kind in Max_Streams_Bidi_Frame | Max_Streams_Uni_Frame
                                  | Streams_Blocked_Bidi_Frame | Streams_Blocked_Uni_Frame
                    then Is_Valid_Protocol_Max_Streams (Info.Frame_Value))
          and then (if Info.Kind = New_CID_Frame then
                      Info.CID_Len in 1 .. Protocol_Max_CID_Length
                      and then Info.Frame_Value <= Info.CID_Seq)
          and then (if Info.Kind = New_Token_Frame then Info.Data_Length >= 1)
          and then (if Info.Kind in Crypto_Frame | Stream_Frame then
                      Info.Stream_Offset <= Max_VarInt - U64 (Info.Data_Length))
        elsif Status = Invalid_Header then
          Consumed = 0
          and then Info = Empty_Frame
          and then Proto_Error = Err_Frame_Encoding_Error
        else
          Consumed = 0
          and then Info = Empty_Frame
          and then Proto_Error = Err_No_Error)
       and then
         (if Offset <= Limit and then Buf (Offset) = 16#01# then
            Status = Ok and then Consumed = 1 and then Info.Kind = Ping_Frame);

   --  Decode one QUIC frame from Buf (Offset .. Limit).
   procedure Decode_Frame
     (Buf      : Byte_Array;
      Offset   : Positive;
      Limit    : Natural;
      Info     : out Frame_Info;
      Consumed : out Natural;
      Status   : out Status_Code)
   with
     Global => null,
     Pre    => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Limit <= Buf'Last,
     Post   =>
       (Status in Ok | Buffer_Too_Small | Invalid_Header)
       and then
       (if Status = Ok then
          Offset <= Limit
          and then Consumed >= 1
          and then Consumed <= Limit - Offset + 1
          and then Info.Kind /= Unknown_Frame
          and then (if Info.Data_Length > 0 then
                      Info.Data_Offset >= Offset
                      and then Info.Data_Offset <= Limit
                      and then Info.Data_Length <= Limit - Info.Data_Offset + 1)
        else
          Consumed = 0 and then Info = Empty_Frame)
       and then
         (if Offset <= Limit and then Buf (Offset) = 16#01# then
            Status = Ok and then Consumed = 1 and then Info.Kind = Ping_Frame);

   --  Platinum Ghost Lemma: Encode_Ping followed by Decode_Frame yields Ping_Frame.
   procedure Lemma_Ping_Roundtrip (Offset : Buffer_Index) with
     Ghost, Global => null;

end Sparquic.Frame;
