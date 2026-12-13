pragma SPARK_Mode (On);

with Interfaces;

package body Sparquic.Frame is

   procedure Encode_Ping
     (Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   is
   begin
      if Offset > Buf'Last then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := 16#01#;
      Written      := 1;
      Status       := Ok;
   end Encode_Ping;

   procedure Encode_Padding
     (Count   : Positive;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   is
      Buf_Old : constant Byte_Array := Buf with Ghost;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Count then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      for I in 0 .. Count - 1 loop
         Buf (Offset + I) := 16#00#;
         pragma Loop_Invariant
           ((for all J in 0 .. I => Buf (Offset + J) = 16#00#)
            and then (for all J in Buf'Range =>
                        (if J < Offset or else J >= Offset + Count then
                           Buf (J) = Buf_Old (J))));
      end loop;

      Written := Count;
      Status  := Ok;
   end Encode_Padding;

   procedure Encode_Ack
     (Largest_Ack     : VarInt_Value;
      Ack_Delay       : VarInt_Value;
      First_Ack_Range : VarInt_Value;
      Buf             : in out Byte_Array;
      Offset          : Positive;
      Written         : out Natural;
      Status          : out Status_Code)
   is
      Total : constant Positive :=
        Ack_Encoded_Size (Largest_Ack, Ack_Delay, First_Ack_Range);
      Pos   : Positive;
      W     : Natural;
      St    : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := 16#02#;
      Pos          := Offset + 1;

      Encode (Largest_Ack, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;

      Encode (Ack_Delay, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;

      Buf (Pos) := 0; --  Ack_Range_Count = 0
      Pos       := Pos + 1;

      Encode (First_Ack_Range, Buf, Pos, W, St);
      pragma Assert (St = Ok);

      Written := (Pos + W) - Offset;
      Status  := Ok;
   end Encode_Ack;

   procedure Encode_Ack_From_Window
     (Largest_Ack : VarInt_Value;
      Ack_Delay   : VarInt_Value;
      PN_Window   : U64;
      Buf         : in out Byte_Array;
      Offset      : Positive;
      Written     : out Natural;
      Status      : out Status_Code)
   is
      use type Interfaces.Unsigned_64;
      W_Bits      : constant Interfaces.Unsigned_64 := Interfaces.Unsigned_64 (PN_Window);
      Max_Bit     : constant Natural :=
        (if Largest_Ack >= 63 then 63 else Natural (Largest_Ack));
      First_Range : Natural := 0;
      Cur_Bit     : Natural;
      type Pair_Rec is record
         Gap : Natural := 0;
         Len : Natural := 0;
      end record;
      Pairs       : array (1 .. 4) of Pair_Rec := [others => (0, 0)];
      Pair_Count  : Natural := 0;
      Zero_Run    : Natural;
      One_Run     : Natural;
      Total_Need  : Positive;
      Pos         : Positive;
      W           : Natural;
      St          : Status_Code;
   begin
      if W_Bits = Interfaces.Unsigned_64'Last then
         First_Range := Max_Bit;
      else
         for B in 1 .. Max_Bit loop
            pragma Loop_Invariant (First_Range = B - 1);
            exit when (Interfaces.Shift_Right (W_Bits, B) and 1) = 0;
            First_Range := B;
         end loop;

         --  O(1) fast skip when all higher window bits are zero (contiguous in-order delivery)
         if First_Range < Max_Bit
           and then Interfaces.Shift_Right (W_Bits, First_Range + 1) /= 0
         then
            Cur_Bit := First_Range + 1;
            while Cur_Bit <= Max_Bit and then Pair_Count < 4 loop
               pragma Loop_Invariant
                 (for all P in 1 .. Pair_Count =>
                    Pairs (P).Gap <= 63 and then Pairs (P).Len <= 63);
               pragma Loop_Variant (Increases => Cur_Bit);

               Zero_Run := 0;
               while Cur_Bit + Zero_Run <= Max_Bit
                 and then (Interfaces.Shift_Right (W_Bits, Cur_Bit + Zero_Run) and 1) = 0
               loop
                  pragma Loop_Invariant (Zero_Run <= Max_Bit);
                  pragma Loop_Variant (Increases => Zero_Run);
                  Zero_Run := Zero_Run + 1;
               end loop;

               exit when Cur_Bit + Zero_Run > Max_Bit or else Zero_Run = 0;
               Cur_Bit := Cur_Bit + Zero_Run;

               One_Run := 0;
               while Cur_Bit + One_Run <= Max_Bit
                 and then (Interfaces.Shift_Right (W_Bits, Cur_Bit + One_Run) and 1) = 1
               loop
                  pragma Loop_Invariant (One_Run <= Max_Bit);
                  pragma Loop_Variant (Increases => One_Run);
                  One_Run := One_Run + 1;
               end loop;

               exit when One_Run = 0;
               Pair_Count         := Pair_Count + 1;
               Pairs (Pair_Count) := (Gap => Zero_Run - 1, Len => One_Run - 1);
               Cur_Bit            := Cur_Bit + One_Run;
            end loop;
         end if;
      end if;

      --  Each Gap/Len <= 63 encodes as 1 byte!
      Total_Need :=
        1 + Encoded_Length (Largest_Ack)
          + Encoded_Length (Ack_Delay)
          + 1
          + 1
          + 2 * Pair_Count;

      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total_Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := 16#02#;
      Pos          := Offset + 1;

      Encode (Largest_Ack, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;

      Encode (Ack_Delay, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;

      Buf (Pos)     := Byte (Pair_Count);
      Buf (Pos + 1) := Byte (First_Range);
      Pos           := Pos + 2;

      for P in 1 .. Pair_Count loop
         pragma Loop_Invariant
           (Pos = Offset + 1 + Encoded_Length (Largest_Ack)
                    + Encoded_Length (Ack_Delay) + 2 + 2 * (P - 1)
            and then Buf (Offset) = 16#02#);
         Buf (Pos)     := Byte (Pairs (P).Gap);
         Buf (Pos + 1) := Byte (Pairs (P).Len);
         Pos           := Pos + 2;
      end loop;

      Written := Total_Need;
      Status  := Ok;
   end Encode_Ack_From_Window;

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
   is
      use type Interfaces.Unsigned_64;
      W_Bits      : constant Interfaces.Unsigned_64 := Interfaces.Unsigned_64 (PN_Window);
      Max_Bit     : constant Natural :=
        (if Largest_Ack >= 63 then 63 else Natural (Largest_Ack));
      First_Range : Natural := 0;
      Cur_Bit     : Natural;
      type Pair_Rec is record
         Gap : Natural := 0;
         Len : Natural := 0;
      end record;
      Pairs       : array (1 .. 4) of Pair_Rec := [others => (0, 0)];
      Pair_Count  : Natural := 0;
      Zero_Run    : Natural;
      One_Run     : Natural;
      ECN_Need    : constant Positive :=
        Encoded_Length (ECT0_Count)
          + Encoded_Length (ECT1_Count)
          + Encoded_Length (CE_Count);
      Total_Need  : Positive;
      Pos         : Positive;
      W           : Natural;
      St          : Status_Code;
   begin
      if W_Bits = Interfaces.Unsigned_64'Last then
         First_Range := Max_Bit;
      else
         for B in 1 .. Max_Bit loop
            pragma Loop_Invariant (First_Range = B - 1);
            exit when (Interfaces.Shift_Right (W_Bits, B) and 1) = 0;
            First_Range := B;
         end loop;

         --  O(1) fast skip when all higher window bits are zero (contiguous in-order delivery)
         if First_Range < Max_Bit
           and then Interfaces.Shift_Right (W_Bits, First_Range + 1) /= 0
         then
            Cur_Bit := First_Range + 1;
            while Cur_Bit <= Max_Bit and then Pair_Count < 4 loop
               pragma Loop_Invariant
                 (for all P in 1 .. Pair_Count =>
                    Pairs (P).Gap <= 63 and then Pairs (P).Len <= 63);
               pragma Loop_Variant (Increases => Cur_Bit);

               Zero_Run := 0;
               while Cur_Bit + Zero_Run <= Max_Bit
                 and then (Interfaces.Shift_Right (W_Bits, Cur_Bit + Zero_Run) and 1) = 0
               loop
                  pragma Loop_Invariant (Zero_Run <= Max_Bit);
                  pragma Loop_Variant (Increases => Zero_Run);
                  Zero_Run := Zero_Run + 1;
               end loop;

               exit when Cur_Bit + Zero_Run > Max_Bit or else Zero_Run = 0;
               Cur_Bit := Cur_Bit + Zero_Run;

               One_Run := 0;
               while Cur_Bit + One_Run <= Max_Bit
                 and then (Interfaces.Shift_Right (W_Bits, Cur_Bit + One_Run) and 1) = 1
               loop
                  pragma Loop_Invariant (One_Run <= Max_Bit);
                  pragma Loop_Variant (Increases => One_Run);
                  One_Run := One_Run + 1;
               end loop;

               exit when One_Run = 0;
               Pair_Count         := Pair_Count + 1;
               Pairs (Pair_Count) := (Gap => Zero_Run - 1, Len => One_Run - 1);
               Cur_Bit            := Cur_Bit + One_Run;
            end loop;
         end if;
      end if;

      Total_Need :=
        1 + Encoded_Length (Largest_Ack)
          + Encoded_Length (Ack_Delay)
          + 2
          + 2 * Pair_Count
          + ECN_Need;

      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total_Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := 16#03#;
      Pos          := Offset + 1;

      Encode (Largest_Ack, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;

      Encode (Ack_Delay, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;

      Buf (Pos)     := Byte (Pair_Count);
      Buf (Pos + 1) := Byte (First_Range);
      Pos           := Pos + 2;

      for P in 1 .. Pair_Count loop
         pragma Loop_Invariant
           (Pos = Offset + 1 + Encoded_Length (Largest_Ack)
                    + Encoded_Length (Ack_Delay) + 2 + 2 * (P - 1)
            and then Buf (Offset) = 16#03#);
         Buf (Pos)     := Byte (Pairs (P).Gap);
         Buf (Pos + 1) := Byte (Pairs (P).Len);
         Pos           := Pos + 2;
      end loop;

      Encode (ECT0_Count, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;

      Encode (ECT1_Count, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;

      Encode (CE_Count, Buf, Pos, W, St);
      pragma Assert (St = Ok and then W >= 1);
      Pos := Pos + W;
      pragma Assert (Pos - Offset = Total_Need);

      Written := Pos - Offset;
      Status  := Ok;
   end Encode_Ack_ECN_From_Window;

   procedure Encode_Crypto
     (Crypto_Offset : VarInt_Value;
      Payload       : Byte_Array;
      Buf           : in out Byte_Array;
      Offset        : Positive;
      Written       : out Natural;
      Status        : out Status_Code)
   is
      Total   : constant Positive :=
        Crypto_Encoded_Size (Crypto_Offset, Payload'Length);
      Pos     : Positive;
      W       : Natural;
      St      : Status_Code;
      Buf_Old : constant Byte_Array := Buf with Ghost;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := 16#06#;
      Pos          := Offset + 1;

      Encode (Crypto_Offset, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;

      Encode (VarInt_Value (Payload'Length), Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;

      for I in 0 .. Payload'Length - 1 loop
         Buf (Pos + I) := Payload (Payload'First + I);
         pragma Loop_Invariant
           (Buf (Offset) = 16#06#
            and then (for all J in Buf'Range =>
                        (if J < Offset or else J >= Offset + Total then
                           Buf (J) = Buf_Old (J))));
      end loop;

      Written := Total;
      Status  := Ok;
   end Encode_Crypto;

   procedure Encode_Stream_Header
     (Stream_ID     : VarInt_Value;
      Stream_Offset : VarInt_Value;
      Is_Fin        : Boolean;
      Payload_Len   : Datagram_Length;
      Buf           : in out Byte_Array;
      Offset        : Positive;
      Written       : out Natural;
      Status        : out Status_Code)
   is
      Total : constant Positive :=
        Stream_Header_Size (Stream_ID, Stream_Offset, Payload_Len);
      FT    : Byte := 16#0A#; --  0x08 | LEN(0x02)
      Pos   : Positive;
      W     : Natural;
      St    : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      if Stream_Offset > 0 then
         FT := FT or 16#04#; --  OFF bit
      end if;
      if Is_Fin then
         FT := FT or 16#01#; --  FIN bit
      end if;

      Buf (Offset) := FT;
      Pos          := Offset + 1;

      Encode (Stream_ID, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;

      if Stream_Offset > 0 then
         Encode (Stream_Offset, Buf, Pos, W, St);
         pragma Assert (St = Ok);
         Pos := Pos + W;
      end if;

      Encode (VarInt_Value (Payload_Len), Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;

      Written := Pos - Offset;
      Status  := Ok;
   end Encode_Stream_Header;

   procedure Encode_Stream
     (Stream_ID     : VarInt_Value;
      Stream_Offset : VarInt_Value;
      Is_Fin        : Boolean;
      Payload       : Byte_Array;
      Buf           : in out Byte_Array;
      Offset        : Positive;
      Written       : out Natural;
      Status        : out Status_Code)
   is
      Hdr_Len : constant Positive :=
        Stream_Header_Size (Stream_ID, Stream_Offset, Payload'Length);
      Total   : constant Positive := Hdr_Len + Payload'Length;
      W       : Natural;
      St      : Status_Code;
      Buf_Old : constant Byte_Array := Buf with Ghost;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Encode_Stream_Header
        (Stream_ID     => Stream_ID,
         Stream_Offset => Stream_Offset,
         Is_Fin        => Is_Fin,
         Payload_Len   => Payload'Length,
         Buf           => Buf,
         Offset        => Offset,
         Written       => W,
         Status        => St);
      pragma Assert (St = Ok and then W = Hdr_Len);

      for I in 0 .. Payload'Length - 1 loop
         Buf (Offset + Hdr_Len + I) := Payload (Payload'First + I);
         pragma Loop_Invariant
           ((Buf (Offset) and 16#F8#) = 16#08#
            and then (for all J in Buf'Range =>
                        (if J < Offset or else J >= Offset + Total then
                           Buf (J) = Buf_Old (J))));
      end loop;

      Written := Total;
      Status  := Ok;
   end Encode_Stream;

   procedure Encode_Handshake_Done
     (Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   is
   begin
      if Offset > Buf'Last then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := 16#1E#;
      Written      := 1;
      Status       := Ok;
   end Encode_Handshake_Done;

   procedure Encode_Path_Challenge
     (Challenge : Byte_Array;
      Buf       : in out Byte_Array;
      Offset    : Positive;
      Written   : out Natural;
      Status    : out Status_Code)
   is
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < 9 then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := 16#1A#;
      for I in 0 .. 7 loop
         pragma Loop_Invariant
           (Buf (Offset) = 16#1A#
            and then (for all J in 0 .. I - 1 =>
                        Buf (Offset + 1 + J) = Challenge (Challenge'First + J)));
         pragma Loop_Invariant
           (for all J in Buf'Range =>
              (if J < Offset or else J > Offset + 8 then Buf (J) = Buf'Loop_Entry (J)));
         Buf (Offset + 1 + I) := Challenge (Challenge'First + I);
      end loop;
      Written := 9;
      Status  := Ok;
   end Encode_Path_Challenge;

   procedure Encode_Max_Data
     (Max_Data : VarInt_Value;
      Buf      : in out Byte_Array;
      Offset   : Positive;
      Written  : out Natural;
      Status   : out Status_Code)
   is
      Need : constant Positive := 1 + Encoded_Length (Max_Data);
      W    : Natural;
      St   : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;
      Buf (Offset) := 16#10#;
      Encode (Max_Data, Buf, Offset + 1, W, St);
      pragma Assert (St = Ok);
      Written := 1 + W;
      Status  := Ok;
   end Encode_Max_Data;

   procedure Encode_Max_Stream_Data
     (Stream_ID       : VarInt_Value;
      Max_Stream_Data : VarInt_Value;
      Buf             : in out Byte_Array;
      Offset          : Positive;
      Written         : out Natural;
      Status          : out Status_Code)
   is
      Need   : constant Positive :=
        1 + Encoded_Length (Stream_ID) + Encoded_Length (Max_Stream_Data);
      W1, W2 : Natural;
      St     : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;
      Buf (Offset) := 16#11#;
      Encode (Stream_ID, Buf, Offset + 1, W1, St);
      pragma Assert (St = Ok);
      Encode (Max_Stream_Data, Buf, Offset + 1 + W1, W2, St);
      pragma Assert (St = Ok);
      Written := 1 + W1 + W2;
      Status  := Ok;
   end Encode_Max_Stream_Data;

   procedure Encode_Path_Response
     (Challenge : Byte_Array;
      Buf       : in out Byte_Array;
      Offset    : Positive;
      Written   : out Natural;
      Status    : out Status_Code)
   is
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < 9 then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := 16#1B#;
      for I in 0 .. 7 loop
         pragma Loop_Invariant
           (Buf (Offset) = 16#1B#
            and then (for all J in 0 .. I - 1 =>
                        Buf (Offset + 1 + J) = Challenge (Challenge'First + J)));
         pragma Loop_Invariant
           (for all J in Buf'Range =>
              (if J < Offset or else J > Offset + 8 then Buf (J) = Buf'Loop_Entry (J)));
         Buf (Offset + 1 + I) := Challenge (Challenge'First + I);
      end loop;
      Written := 9;
      Status  := Ok;
   end Encode_Path_Response;

   procedure Encode_Reset_Stream
     (Stream_ID  : VarInt_Value;
      Error_Code : VarInt_Value;
      Final_Size : VarInt_Value;
      Buf        : in out Byte_Array;
      Offset     : Positive;
      Written    : out Natural;
      Status     : out Status_Code)
   is
      Need       : constant Positive :=
        1 + Encoded_Length (Stream_ID) + Encoded_Length (Error_Code) + Encoded_Length (Final_Size);
      W1, W2, W3 : Natural;
      St         : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;
      Buf (Offset) := Frame_Reset_Stream;
      Encode (Stream_ID, Buf, Offset + 1, W1, St);
      pragma Assert (St = Ok);
      Encode (Error_Code, Buf, Offset + 1 + W1, W2, St);
      pragma Assert (St = Ok);
      Encode (Final_Size, Buf, Offset + 1 + W1 + W2, W3, St);
      pragma Assert (St = Ok);
      Written := 1 + W1 + W2 + W3;
      Status  := Ok;
   end Encode_Reset_Stream;

   procedure Encode_Max_Streams
     (Is_Bidi     : Boolean;
      Max_Streams : VarInt_Value;
      Buf         : in out Byte_Array;
      Offset      : Positive;
      Written     : out Natural;
      Status      : out Status_Code)
   is
      Need : constant Positive := 1 + Encoded_Length (Max_Streams);
      W    : Natural;
      St   : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;
      Buf (Offset) := (if Is_Bidi then Frame_Max_Streams_Bidi else Frame_Max_Streams_Uni);
      Encode (Max_Streams, Buf, Offset + 1, W, St);
      pragma Assert (St = Ok);
      Written := 1 + W;
      Status  := Ok;
   end Encode_Max_Streams;

   procedure Encode_New_Token
     (Token   : Byte_Array;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   is
      Need : constant Positive :=
        1 + Encoded_Length (U64 (Token'Length)) + Token'Length;
      Pos  : Positive;
      W    : Natural;
      St   : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;
      Buf (Offset) := Frame_New_Token;
      Encode (U64 (Token'Length), Buf, Offset + 1, W, St);
      pragma Assert (St = Ok);
      Pos := Offset + 1 + W;
      for I in 0 .. Token'Length - 1 loop
         pragma Loop_Invariant (Buf (Offset) = Frame_New_Token);
         Buf (Pos + I) := Token (Token'First + I);
      end loop;
      Written := Need;
      Status  := Ok;
   end Encode_New_Token;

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
   is
      Need   : constant Positive :=
        1 + Encoded_Length (Seq_Num) + Encoded_Length (Retire_Prior_To) + 1 + CID_Len + 16;
      Pos    : Positive;
      W1, W2 : Natural;
      St     : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;
      Buf (Offset) := Frame_New_CID;
      Encode (Seq_Num, Buf, Offset + 1, W1, St);
      pragma Assert (St = Ok);
      Encode (Retire_Prior_To, Buf, Offset + 1 + W1, W2, St);
      pragma Assert (St = Ok);
      Pos          := Offset + 1 + W1 + W2;
      Buf (Pos)    := Byte (CID_Len);
      Pos          := Pos + 1;
      for I in 0 .. CID_Len - 1 loop
         pragma Loop_Invariant (Buf (Offset) = Frame_New_CID);
         Buf (Pos + I) := CID_Bytes (CID_Bytes'First + I);
      end loop;
      Pos := Pos + CID_Len;
      for I in 1 .. 16 loop
         pragma Loop_Invariant (Buf (Offset) = Frame_New_CID);
         Buf (Pos + I - 1) := Reset_Token (I);
      end loop;
      Written := Need;
      Status  := Ok;
   end Encode_New_CID;

   procedure Encode_Connection_Close
     (Error_Code : VarInt_Value;
      Buf        : in out Byte_Array;
      Offset     : Positive;
      Written    : out Natural;
      Status     : out Status_Code)
   is
      Need : constant Positive := 1 + Encoded_Length (Error_Code) + 2;
      W    : Natural;
      St   : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := 16#1C#;
      Encode (Error_Code, Buf, Offset + 1, W, St);
      pragma Assert (St = Ok);
      Buf (Offset + 1 + W)     := 0; --  Frame type = 0
      Buf (Offset + 1 + W + 1) := 0; --  Reason phrase length = 0
      Written := 1 + W + 2;
      Status  := Ok;
   end Encode_Connection_Close;

   procedure Encode_App_Connection_Close
     (Error_Code : VarInt_Value;
      Buf        : in out Byte_Array;
      Offset     : Positive;
      Written    : out Natural;
      Status     : out Status_Code)
   is
      Need : constant Positive := 1 + Encoded_Length (Error_Code) + 1;
      W    : Natural;
      St   : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := 16#1D#;
      Encode (Error_Code, Buf, Offset + 1, W, St);
      pragma Assert (St = Ok);
      Buf (Offset + 1 + W) := 0; --  Reason phrase length = 0
      Written := 1 + W + 1;
      Status  := Ok;
   end Encode_App_Connection_Close;

   procedure Encode_Data_Blocked
     (Max_Data : VarInt_Value;
      Buf      : in out Byte_Array;
      Offset   : Positive;
      Written  : out Natural;
      Status   : out Status_Code)
   is
      Need : constant Positive := 1 + Encoded_Length (Max_Data);
      W    : Natural;
      St   : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := 16#14#;
      Encode (Max_Data, Buf, Offset + 1, W, St);
      pragma Assert (St = Ok);
      Written := 1 + W;
      Status  := Ok;
   end Encode_Data_Blocked;

   procedure Encode_Stream_Data_Blocked
     (Stream_ID       : VarInt_Value;
      Max_Stream_Data : VarInt_Value;
      Buf             : in out Byte_Array;
      Offset          : Positive;
      Written         : out Natural;
      Status          : out Status_Code)
   is
      Need : constant Positive :=
        1 + Encoded_Length (Stream_ID) + Encoded_Length (Max_Stream_Data);
      Pos  : Positive;
      W    : Natural;
      St   : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := 16#15#;
      Pos          := Offset + 1;
      Encode (Stream_ID, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;
      Encode (Max_Stream_Data, Buf, Pos, W, St);
      pragma Assert (St = Ok and then W >= 1);
      Pos := Pos + W;
      pragma Assert (Pos - Offset = Need);
      Written := Pos - Offset;
      Status  := Ok;
   end Encode_Stream_Data_Blocked;

   procedure Encode_Streams_Blocked
     (Is_Bidi     : Boolean;
      Max_Streams : VarInt_Value;
      Buf         : in out Byte_Array;
      Offset      : Positive;
      Written     : out Natural;
      Status      : out Status_Code)
   is
      Need : constant Positive := 1 + Encoded_Length (Max_Streams);
      W    : Natural;
      St   : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := (if Is_Bidi then 16#16# else 16#17#);
      Encode (Max_Streams, Buf, Offset + 1, W, St);
      pragma Assert (St = Ok);
      Written := 1 + W;
      Status  := Ok;
   end Encode_Streams_Blocked;

   procedure Encode_Stop_Sending
     (Stream_ID  : VarInt_Value;
      Error_Code : VarInt_Value;
      Buf        : in out Byte_Array;
      Offset     : Positive;
      Written    : out Natural;
      Status     : out Status_Code)
   is
      Need : constant Positive :=
        1 + Encoded_Length (Stream_ID) + Encoded_Length (Error_Code);
      Pos  : Positive;
      W    : Natural;
      St   : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := Frame_Stop_Sending;
      Pos          := Offset + 1;
      Encode (Stream_ID, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos := Pos + W;
      Encode (Error_Code, Buf, Pos, W, St);
      pragma Assert (St = Ok);
      Pos     := Pos + W;
      Written := Pos - Offset;
      Status  := Ok;
   end Encode_Stop_Sending;

   procedure Encode_Datagram
     (Payload     : Byte_Array;
      With_Length : Boolean;
      Buf         : in out Byte_Array;
      Offset      : Positive;
      Written     : out Natural;
      Status      : out Status_Code)
   is
      Len_Size : constant Natural :=
        (if With_Length then Encoded_Length (VarInt_Value (Payload'Length)) else 0);
      Need     : constant Positive := 1 + Len_Size + Payload'Length;
      Pos      : Positive;
      W        : Natural;
      St       : Status_Code;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Need then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      Buf (Offset) := (if With_Length then Frame_Datagram_With_Len else Frame_Datagram_No_Len);
      Pos          := Offset + 1;
      if With_Length then
         Encode (VarInt_Value (Payload'Length), Buf, Pos, W, St);
         pragma Assert (St = Ok and then W = Len_Size);
         Pos := Pos + W;
      end if;
      for I in 0 .. Payload'Length - 1 loop
         pragma Loop_Invariant (Pos + Payload'Length - 1 <= Buf'Last);
         pragma Loop_Invariant
           (Buf (Offset) =
              (if With_Length then Frame_Datagram_With_Len else Frame_Datagram_No_Len));
         Buf (Pos + I) := Payload (Payload'First + I);
      end loop;
      Written := Need;
      Status  := Ok;
   end Encode_Datagram;

   procedure Decode_Frame_Ex
     (Buf         : Byte_Array;
      Offset      : Positive;
      Limit       : Natural;
      Info        : out Frame_Info;
      Consumed    : out Natural;
      Proto_Error : out U64;
      Status      : out Status_Code)
   is
      FT  : Byte;
      Pos : Positive;
      V   : VarInt_Value;
      V2  : VarInt_Value;
      C   : Natural;
      St  : Status_Code;
      Len : Natural;
   begin
      Info        := Empty_Frame;
      Consumed    := 0;
      Proto_Error := Err_No_Error;

      if Offset > Limit then
         Status := Buffer_Too_Small;
         return;
      end if;

      FT := Buf (Offset);

      if FT = 16#00# then
         --  PADDING: consume contiguous zero bytes
         Pos := Offset;
         while Pos < Limit and then Buf (Pos + 1) = 16#00# loop
            pragma Loop_Invariant (Pos >= Offset and Pos < Limit);
            pragma Loop_Variant (Increases => Pos);
            Pos := Pos + 1;
         end loop;
         Info.Kind := Padding_Frame;
         pragma Assert (Pos <= Limit);
         Consumed  := Pos - Offset + 1;
         pragma Assert (Consumed <= Limit - Offset + 1);
         Status    := Ok;
         return;

      elsif FT = 16#01# then
         --  PING
         Info.Kind := Ping_Frame;
         Consumed  := 1;
         Status    := Ok;
         return;

      elsif FT = 16#02# or else FT = 16#03# then
         --  ACK (0x02) or ACK_ECN (0x03)
         if Offset = Limit then
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Offset + 1;

         Decode (Buf, Pos, Limit, Info.Largest_Ack, C, St);
         if St /= Ok or else Pos + C - 1 >= Limit then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Pos + C;

         Decode (Buf, Pos, Limit, Info.Ack_Delay, C, St);
         if St /= Ok or else Pos + C - 1 >= Limit then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Pos + C;

         Decode (Buf, Pos, Limit, Info.Ack_Range_Count, C, St);
         if St /= Ok or else Pos + C - 1 >= Limit then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         if Info.Ack_Range_Count > 64 then
            Info        := Empty_Frame;
            Proto_Error := Err_Frame_Encoding_Error;
            Status      := Invalid_Header;
            return;
         end if;
         Pos := Pos + C;

         Decode (Buf, Pos, Limit, Info.First_Ack_Range, C, St);
         if St /= Ok then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         if Info.First_Ack_Range > Info.Largest_Ack then
            Info        := Empty_Frame;
            Proto_Error := Err_Frame_Encoding_Error;
            Status      := Invalid_Header;
            return;
         end if;
         Pos := Pos + C;

         --  Decode additional (Gap, Ack_Range) SACK blocks per RFC 9000 Section 19.3.1
         declare
            Smallest : VarInt_Value := Info.Largest_Ack - Info.First_Ack_Range;
            Gap_Val  : VarInt_Value;
            Len_Val  : VarInt_Value;
            R_Hi     : VarInt_Value;
         begin
            for R in 1 .. Natural (Info.Ack_Range_Count) loop
               pragma Loop_Invariant
                 (Pos >= Offset + 1
                  and then Pos <= Limit + 1
                  and then Info.Ack_Range_Count <= 64
                  and then Info.First_Ack_Range <= Info.Largest_Ack
                  and then Info.Extra_Range_Count <= Max_Extra_Ack_Ranges
                  and then (for all K in 1 .. Info.Extra_Range_Count =>
                              Info.Extra_Ranges (K).Lo <= Info.Extra_Ranges (K).Hi));
               if Pos > Limit then
                  Info   := Empty_Frame;
                  Status := Buffer_Too_Small;
                  return;
               end if;
               Decode (Buf, Pos, Limit, Gap_Val, C, St);
               if St /= Ok or else Pos + C - 1 >= Limit then
                  Info   := Empty_Frame;
                  Status := Buffer_Too_Small;
                  return;
               end if;
               if Gap_Val > Max_VarInt - 2 or else Smallest < Gap_Val + 2 then
                  Info        := Empty_Frame;
                  Proto_Error := Err_Frame_Encoding_Error;
                  Status      := Invalid_Header;
                  return;
               end if;
               Pos  := Pos + C;
               R_Hi := Smallest - Gap_Val - 2;

               Decode (Buf, Pos, Limit, Len_Val, C, St);
               if St /= Ok then
                  Info   := Empty_Frame;
                  Status := Buffer_Too_Small;
                  return;
               end if;
               if Len_Val > R_Hi then
                  Info        := Empty_Frame;
                  Proto_Error := Err_Frame_Encoding_Error;
                  Status      := Invalid_Header;
                  return;
               end if;
               Pos      := Pos + C;
               Smallest := R_Hi - Len_Val;

               if Info.Extra_Range_Count < Max_Extra_Ack_Ranges then
                  Info.Extra_Range_Count := Info.Extra_Range_Count + 1;
                  Info.Extra_Ranges (Info.Extra_Range_Count) :=
                    (Lo => Smallest, Hi => R_Hi);
               end if;
            end loop;
         end;

         if FT = 16#03# then
            Info.Has_ECN := True;
            if Pos > Limit then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
            Decode (Buf, Pos, Limit, Info.ECN_ECT0, C, St);
            if St /= Ok or else Pos + C - 1 >= Limit then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
            Pos := Pos + C;

            Decode (Buf, Pos, Limit, Info.ECN_ECT1, C, St);
            if St /= Ok or else Pos + C - 1 >= Limit then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
            Pos := Pos + C;

            Decode (Buf, Pos, Limit, Info.ECN_CE, C, St);
            if St /= Ok then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
            Pos := Pos + C;
         end if;

         Info.Kind := Ack_Frame;
         pragma Assert (Pos <= Limit + 1);
         Consumed  := Pos - Offset;
         pragma Assert (Consumed >= 1 and then Consumed <= Limit - Offset + 1);
         Status    := Ok;
         return;

      elsif FT = 16#06# then
         --  CRYPTO: Offset + Length + Data
         if Offset = Limit then
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Offset + 1;

         Decode (Buf, Pos, Limit, Info.Stream_Offset, C, St);
         if St /= Ok or else Pos + C - 1 >= Limit then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Pos + C;

         Decode (Buf, Pos, Limit, V, C, St);
         if St /= Ok then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;

         if V > U64 (Limit - (Pos + C - 1)) then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;

         Len := Natural (V);
         if Info.Stream_Offset > Max_VarInt - U64 (Len) then
            Info        := Empty_Frame;
            Proto_Error := Err_Frame_Encoding_Error;
            Status      := Invalid_Header;
            return;
         end if;
         pragma Assert (Len <= Limit - (Pos + C - 1));
         Info.Kind        := Crypto_Frame;
         Info.Has_Offset  := True;
         Info.Has_Length  := True;
         Info.Data_Length := Len;
         if Len > 0 then
            Info.Data_Offset := Pos + C;
         else
            Info.Data_Offset := Offset;
         end if;
         Consumed := (Pos + C - 1 + Len) - Offset + 1;
         pragma Assert (Consumed <= Limit - Offset + 1);
         Status   := Ok;
         return;

      elsif (FT and 16#F8#) = 16#08# then
         --  STREAM (0x08..0x0F): OFF=0x04, LEN=0x02, FIN=0x01
         if Offset = Limit then
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Offset + 1;

         Info.Has_Offset := (FT and 16#04#) /= 0;
         Info.Has_Length := (FT and 16#02#) /= 0;
         Info.Is_Fin     := (FT and 16#01#) /= 0;

         Decode (Buf, Pos, Limit, Info.Stream_ID, C, St);
         if St /= Ok then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Pos + C;

         if Info.Has_Offset then
            if Pos > Limit then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
            Decode (Buf, Pos, Limit, Info.Stream_Offset, C, St);
            if St /= Ok then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
            Pos := Pos + C;
         end if;

         if Info.Has_Length then
            if Pos > Limit then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
            Decode (Buf, Pos, Limit, V, C, St);
            if St /= Ok then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
            Pos := Pos + C;
            pragma Assert (Pos <= Limit + 1);
            if V > U64 (Max_Datagram_Size) then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
            Len := Natural (V);
            if Len > Limit - Pos + 1 then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
         else
            --  RFC 9000 Section 19.8: without LEN bit, stream data extends to Limit.
            pragma Assert (Pos <= Limit + 1);
            if Pos > Limit then
               Len := 0;
            else
               Len := Limit - Pos + 1;
            end if;
         end if;

         if Info.Stream_Offset > Max_VarInt - U64 (Len) then
            Info        := Empty_Frame;
            Proto_Error := Err_Frame_Encoding_Error;
            Status      := Invalid_Header;
            return;
         end if;

         Info.Kind        := Stream_Frame;
         Info.Data_Length := Len;
         if Len > 0 then
            Info.Data_Offset := Pos;
         else
            Info.Data_Offset := Offset;
         end if;
         pragma Assert (Pos <= Limit + 1);
         pragma Assert (Len <= Limit - Pos + 1);
         pragma Assert (Pos - 1 + Len <= Limit);
         Consumed := (Pos - 1 + Len) - Offset + 1;
         Status   := Ok;
         return;

      elsif FT = 16#1C# or else FT = 16#1D# then
         --  CONNECTION_CLOSE (0x1C transport, 0x1D application)
         if Offset = Limit then
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos                 := Offset + 1;
         Info.Is_Application := (FT = 16#1D#);

         Decode (Buf, Pos, Limit, Info.Error_Code, C, St);
         if St /= Ok or else Pos + C - 1 >= Limit then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Pos + C;

         if not Info.Is_Application then
            Decode (Buf, Pos, Limit, Info.Offending_Frame, C, St);
            if St /= Ok or else Pos + C - 1 >= Limit then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
            Pos := Pos + C;
         end if;

         Decode (Buf, Pos, Limit, V, C, St);
         if St /= Ok then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         if V > U64 (Limit - (Pos + C - 1)) then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;

         Len              := Natural (V);
         Info.Kind        := Connection_Close_Frame;
         Info.Data_Length := Len;
         if Len > 0 then
            Info.Data_Offset := Pos + C;
         else
            Info.Data_Offset := Offset;
         end if;
         Consumed := (Pos + C - 1 + Len) - Offset + 1;
         pragma Assert (Consumed <= Limit - Offset + 1);
         Status   := Ok;
         return;

      elsif FT = 16#1E# then
         Info.Kind := Handshake_Done_Frame;
         Consumed  := 1;
         Status    := Ok;
         return;

      elsif FT = 16#1A# or else FT = 16#1B# then
         if Limit - Offset + 1 < 9 then
            Status := Buffer_Too_Small;
            return;
         end if;
         Info.Kind := (if FT = 16#1A# then Path_Challenge_Frame else Path_Response_Frame);
         Info.Data_Offset := Offset + 1;
         Info.Data_Length := 8;
         Consumed         := 9;
         Status           := Ok;
         return;

      elsif FT = Frame_Max_Data or else FT = Frame_Max_Streams_Bidi
        or else FT = Frame_Max_Streams_Uni or else FT = Frame_Data_Blocked
        or else FT = Frame_Streams_Blocked_Bi or else FT = Frame_Streams_Blocked_Uni
        or else FT = Frame_Retire_CID
      then
         if Offset = Limit then
            Status := Buffer_Too_Small;
            return;
         end if;
         Decode (Buf, Offset + 1, Limit, V, C, St);
         if St /= Ok then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         if (FT = Frame_Max_Streams_Bidi or else FT = Frame_Max_Streams_Uni
             or else FT = Frame_Streams_Blocked_Bi or else FT = Frame_Streams_Blocked_Uni)
           and then not Is_Valid_Protocol_Max_Streams (V)
         then
            Info        := Empty_Frame;
            Proto_Error := Err_Frame_Encoding_Error;
            Status      := Invalid_Header;
            return;
         end if;
         Info.Frame_Value := V;
         if FT = Frame_Max_Data then
            Info.Kind := Max_Data_Frame;
         elsif FT = Frame_Max_Streams_Bidi then
            Info.Kind := Max_Streams_Bidi_Frame;
         elsif FT = Frame_Max_Streams_Uni then
            Info.Kind := Max_Streams_Uni_Frame;
         elsif FT = Frame_Data_Blocked then
            Info.Kind := Data_Blocked_Frame;
         elsif FT = Frame_Streams_Blocked_Bi then
            Info.Kind := Streams_Blocked_Bidi_Frame;
         elsif FT = Frame_Streams_Blocked_Uni then
            Info.Kind := Streams_Blocked_Uni_Frame;
         else
            Info.Kind := Retire_CID_Frame;
         end if;
         Consumed := 1 + C;
         Status   := Ok;
         return;

      elsif FT = Frame_Stop_Sending or else FT = Frame_Max_Stream_Data
        or else FT = Frame_Stream_Data_Blocked
      then
         if Offset = Limit then
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Offset + 1;
         Decode (Buf, Pos, Limit, Info.Stream_ID, C, St);
         if St /= Ok or else Pos + C - 1 >= Limit then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Pos + C;
         Decode (Buf, Pos, Limit, V2, C, St);
         if St /= Ok then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         if FT = Frame_Stop_Sending then
            Info.Kind       := Stop_Sending_Frame;
            Info.Error_Code := V2;
         elsif FT = Frame_Max_Stream_Data then
            Info.Kind        := Max_Stream_Data_Frame;
            Info.Frame_Value := V2;
         else
            Info.Kind        := Stream_Data_Blocked_Frame;
            Info.Frame_Value := V2;
         end if;
         Consumed := (Pos + C) - Offset;
         Status   := Ok;
         return;

      elsif FT = Frame_Reset_Stream then
         --  RESET_STREAM: Stream_ID(VarInt) + Error_Code(VarInt) + Final_Size(VarInt)
         if Offset = Limit then
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Offset + 1;
         Decode (Buf, Pos, Limit, Info.Stream_ID, C, St);
         if St /= Ok or else Pos + C - 1 >= Limit then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Pos + C;
         Decode (Buf, Pos, Limit, Info.Error_Code, C, St);
         if St /= Ok or else Pos + C - 1 >= Limit then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Pos + C;
         Decode (Buf, Pos, Limit, Info.Frame_Value, C, St);
         if St /= Ok then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         Info.Kind := Reset_Stream_Frame;
         Consumed  := (Pos + C) - Offset;
         Status    := Ok;
         return;

      elsif FT = Frame_New_Token then
         if Offset = Limit then
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Offset + 1;
         Decode (Buf, Pos, Limit, V, C, St);
         if St /= Ok or else V > U64 (Limit - (Pos + C - 1)) then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         if V = 0 then
            Info        := Empty_Frame;
            Proto_Error := Err_Frame_Encoding_Error;
            Status      := Invalid_Header;
            return;
         end if;
         Len              := Natural (V);
         pragma Assert (Len <= Limit - (Pos + C - 1));
         Info.Kind        := New_Token_Frame;
         Info.Data_Length := Len;
         Info.Data_Offset := Pos + C;
         Consumed         := (Pos + C - 1 + Len) - Offset + 1;
         pragma Assert (Consumed <= Limit - Offset + 1);
         Status           := Ok;
         return;

      elsif FT = Frame_New_CID then
         --  NEW_CONNECTION_ID: Seq(VarInt) + Retire(VarInt) + Len(1B) + CID(1..20) + ResetToken(16B)
         if Offset = Limit then
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Offset + 1;
         Decode (Buf, Pos, Limit, V, C, St);
         if St /= Ok or else Pos + C - 1 >= Limit then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Pos + C;
         Decode (Buf, Pos, Limit, V2, C, St);
         if St /= Ok or else Pos + C - 1 >= Limit then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Pos + C;
         Len := Natural (Buf (Pos));
         Pos := Pos + 1;
         if Len = 0 or else Len > Protocol_Max_CID_Length or else V2 > V then
            Info        := Empty_Frame;
            Proto_Error := Err_Frame_Encoding_Error;
            Status      := Invalid_Header;
            return;
         end if;
         if Pos > Limit or else Limit - Pos + 1 < Len + 16 then
            Info   := Empty_Frame;
            Status := Buffer_Too_Small;
            return;
         end if;
         Info.Kind        := New_CID_Frame;
         Info.CID_Seq     := V;
         Info.Frame_Value := V2;
         Info.CID_Len     := Len;
         for I in 1 .. Len loop
            pragma Loop_Invariant (Len <= Protocol_Max_CID_Length and then Pos + Len + 15 <= Limit);
            Info.CID_Data (I) := Buf (Pos + I - 1);
         end loop;
         for I in 1 .. 16 loop
            pragma Loop_Invariant (Pos + Len + 15 <= Limit);
            Info.Reset_Token (I) := Buf (Pos + Len + I - 1);
         end loop;
         Consumed := (Pos + Len + 16) - Offset;
         pragma Assert (Consumed <= Limit - Offset + 1);
         Status   := Ok;
         return;

      elsif FT = Frame_Datagram_No_Len or else FT = Frame_Datagram_With_Len then
         --  RFC 9221 Section 4: DATAGRAM frame (0x30 without length, 0x31 with length)
         Pos := Offset + 1;
         if FT = Frame_Datagram_With_Len then
            if Pos > Limit then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
            Decode (Buf, Pos, Limit, V, C, St);
            if St /= Ok then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
            Pos := Pos + C;
            pragma Assert (Pos <= Limit + 1);
            if V > U64 (Max_Datagram_Size) then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
            Len := Natural (V);
            if Len > Limit - Pos + 1 then
               Info   := Empty_Frame;
               Status := Buffer_Too_Small;
               return;
            end if;
            Info.Has_Length := True;
         else
            Info.Has_Length := False;
            if Pos > Limit then
               Len := 0;
            else
               Len := Limit - Pos + 1;
            end if;
         end if;
         Info.Kind        := Datagram_Frame;
         Info.Data_Length := Len;
         if Len > 0 then
            Info.Data_Offset := Pos;
         else
            Info.Data_Offset := Offset;
         end if;
         pragma Assert (Pos <= Limit + 1);
         pragma Assert (Len <= Limit - Pos + 1);
         Consumed := (Pos - 1 + Len) - Offset + 1;
         Status   := Ok;
         return;

      else
         Proto_Error := Err_Frame_Encoding_Error;
         Status      := Invalid_Header;
         return;
      end if;
   end Decode_Frame_Ex;

   procedure Decode_Frame
     (Buf      : Byte_Array;
      Offset   : Positive;
      Limit    : Natural;
      Info     : out Frame_Info;
      Consumed : out Natural;
      Status   : out Status_Code)
   is
      Ignored_Err : U64;
   begin
      Decode_Frame_Ex (Buf, Offset, Limit, Info, Consumed, Ignored_Err, Status);
   end Decode_Frame;

   procedure Lemma_Ping_Roundtrip (Offset : Buffer_Index) is
      Buf      : Datagram_Buffer := [others => 0];
      Written  : Natural;
      Info     : Frame_Info;
      Consumed : Natural;
      Status   : Status_Code;
   begin
      Encode_Ping (Buf, Offset, Written, Status);
      pragma Assert (Status = Ok);
      pragma Assert (Written = 1);

      Decode_Frame (Buf, Offset, Offset, Info, Consumed, Status);
      pragma Assert (Status = Ok);
      pragma Assert (Consumed = 1);
      pragma Assert (Info.Kind = Ping_Frame);
   end Lemma_Ping_Roundtrip;

end Sparquic.Frame;
