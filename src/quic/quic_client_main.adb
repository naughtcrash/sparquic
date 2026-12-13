pragma SPARK_Mode (On);

with Ada.Text_IO;
with Sparquic.Types;            use Sparquic.Types;
with Sparquic.VarInt;           use Sparquic.VarInt;
with Sparquic.Header;           use Sparquic.Header;
with Sparquic.Packet_Number;    use Sparquic.Packet_Number;
with Sparquic.Frame;            use Sparquic.Frame;
with Sparquic.Protected_Packet; use Sparquic.Protected_Packet;
with Sparquic.X25519;           use Sparquic.X25519;
with Sparquic.TLS13;            use Sparquic.TLS13;
with Sparquic.Client;           use Sparquic.Client;
with Sparquic.Connection;       use Sparquic.Connection;
with Sparquic.Transport;        use Sparquic.Transport;

--  100% SPARK Platinum live QUIC v1 Client over IPv4 or IPv6
--  (honoring --bind <ip>, --port <port>, --ipv6, --ca <path>, --host <name>, --dev-cert).
procedure QUIC_Client_Main with
  SPARK_Mode => On
is
   Server_Addr : IP_Address;
   Server_Port : Port_Number;
   Server_Peer : Endpoint;

   Rand_Material : Byte_Array (1 .. 80);
   Client_CID    : Connection_ID;
   Init_DCID     : Connection_ID;
   Client_Secret : X25519_Key;
   Client_Random : Random_Bytes;

   function Hex_Byte_Char (Nib : Byte) return Byte is
     (if Nib < 10 then Byte (Character'Pos ('0')) + Nib
      else Byte (Character'Pos ('a')) + (Nib - 10))
   with Pre => Nib < 16;

   procedure Format_Addr_Identity
     (Addr : IP_Address;
      Buf  : out Byte_Array;
      Len  : out Natural)
   with
     Pre  => Buf'First = 1 and then Buf'Length = 255,
     Post => Len in 3 .. 39
   is
      Pos : Positive := 1;
   begin
      Buf := [others => 0];
      case Addr.Family is
         when IPv4 =>
            for K in 1 .. 4 loop
               pragma Loop_Invariant
                 (Pos >= 1 + (K - 1) * 2 and then Pos <= 1 + (K - 1) * 4);
               declare
                  B : constant Byte := Addr.V4 (K);
               begin
                  if B >= 100 then
                     Buf (Pos)     := Byte (Character'Pos ('0')) + (B / 100);
                     Buf (Pos + 1) := Byte (Character'Pos ('0')) + ((B / 10) mod 10);
                     Buf (Pos + 2) := Byte (Character'Pos ('0')) + (B mod 10);
                     Pos := Pos + 3;
                  elsif B >= 10 then
                     Buf (Pos)     := Byte (Character'Pos ('0')) + (B / 10);
                     Buf (Pos + 1) := Byte (Character'Pos ('0')) + (B mod 10);
                     Pos := Pos + 2;
                  else
                     Buf (Pos) := Byte (Character'Pos ('0')) + B;
                     Pos := Pos + 1;
                  end if;
                  if K < 4 then
                     Buf (Pos) := Byte (Character'Pos ('.'));
                     Pos := Pos + 1;
                  end if;
               end;
            end loop;
            Len := Pos - 1;
         when IPv6 =>
            if Addr.V6 = Loopback_IPv6 then
               Buf (1) := Byte (Character'Pos (':'));
               Buf (2) := Byte (Character'Pos (':'));
               Buf (3) := Byte (Character'Pos ('1'));
               Len := 3;
            else
               for G in 1 .. 8 loop
                  pragma Loop_Invariant (Pos = 1 + (G - 1) * 5);
                  declare
                     Hi : constant Byte := Addr.V6 (G * 2 - 1);
                     Lo : constant Byte := Addr.V6 (G * 2);
                  begin
                     Buf (Pos)     := Hex_Byte_Char (Hi / 16);
                     Buf (Pos + 1) := Hex_Byte_Char (Hi mod 16);
                     Buf (Pos + 2) := Hex_Byte_Char (Lo / 16);
                     Buf (Pos + 3) := Hex_Byte_Char (Lo mod 16);
                     Pos := Pos + 4;
                     if G < 8 then
                        Buf (Pos) := Byte (Character'Pos (':'));
                        Pos := Pos + 1;
                     end if;
                  end;
               end loop;
               Len := 39;
            end if;
      end case;
   end Format_Addr_Identity;

   Conn      : QUIC_Connection := Empty_Connection;
   HS        : Handshake_Buffer;
   Out_Pkt   : Datagram;
   In_Pkt    : Datagram;
   From      : Endpoint;
   Status    : Status_Code;
   All_Ok    : Boolean := True;

   procedure Send_And_Expect
     (Stream_ID : VarInt_Value;
      Msg       : String;
      Expected  : String;
      Ok_Flag   : in out Boolean)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established
       and then Msg'Length > 0
       and then Msg'Length <= Max_Datagram_Size - 64
       and then Expected'Length <= Max_Datagram_Size,
     Post => Conn.Active
       and then Conn.State = QUIC_Established
   is
      Req       : Datagram;
      Pkt       : Datagram;
      Reply_Pkt : Datagram;
      Reply     : Datagram;
      Peer_From : Endpoint;
      R_SID     : VarInt_Value;
      R_Off     : VarInt_Value;
      R_Fin     : Boolean;
      St        : Status_Code;
   begin
      Build_Datagram (Msg, Req, St);
      if St /= Ok or else Req.Length = 0 or else Req.Length > Max_Datagram_Size - 64 then
         Ok_Flag := False;
         return;
      end if;

      Send_App_Stream
        (Conn          => Conn,
         Stream_ID     => Stream_ID,
         Stream_Offset => 0,
         Is_Fin        => True,
         Data          => Req.Data (1 .. Req.Length),
         Out_Packet    => Pkt,
         Status        => St);
      if St /= Ok then
         Ok_Flag := False;
         return;
      end if;

      Send_To (Server_Peer, Pkt, St);
      if St /= Ok then
         Ok_Flag := False;
         return;
      end if;

      for Attempt in 1 .. 8 loop
         pragma Loop_Invariant (Conn.Active and then Conn.State = QUIC_Established);
         Receive_From (Peer_From, Reply_Pkt, Timeout_Ms => 2000, Status => St);
         if St /= Ok then
            Ada.Text_IO.Put_Line ("QUIC client: timeout waiting for 1-RTT reply");
            Ok_Flag := False;
            return;
         end if;

         if Reply_Pkt.Length >= 20 and then (Reply_Pkt.Data (1) and 16#80#) /= 0 then
            declare
               Parsed_HS : Parsed_Handshake;
               F_Inf     : Frame_Info;
               F_Cons    : Natural;
               HS_St     : Status_Code;
            begin
               Parse_Protected_Handshake
                 (Wire        => Reply_Pkt,
                  Keys        => Conn.HS_Server_Keys,
                  Largest_PN  => Conn.Largest_HS_PN,
                  Has_Largest => Conn.Has_Recv_HS_PN,
                  Result      => Parsed_HS,
                  Status      => HS_St);
               if HS_St = Ok and then Parsed_HS.Payload.Length >= 1 then
                  Decode_Frame
                    (Parsed_HS.Payload.Data, 1, Parsed_HS.Payload.Length,
                     F_Inf, F_Cons, HS_St);
                  if HS_St = Ok
                    and then F_Cons >= 1
                    and then F_Inf.Kind = Connection_Close_Frame
                  then
                     Ada.Text_IO.Put_Line
                       ("QUIC client: server rejected connection with CONNECTION_CLOSE");
                     Ok_Flag := False;
                     return;
                  end if;
               end if;
            end;
         end if;

         Receive_App_Stream
           (Conn          => Conn,
            From_Peer     => Peer_From,
            In_Packet     => Reply_Pkt,
            Stream_ID     => R_SID,
            Stream_Offset => R_Off,
            Is_Fin        => R_Fin,
            Out_Data      => Reply,
            Status        => St);
         exit when St = Ok and then R_SID = Stream_ID;
      end loop;

      if St = Ok
        and then R_SID = Stream_ID
        and then R_Off = 0
        and then R_Fin
        and then Matches_String (Reply, Expected)
      then
         Ada.Text_IO.Put_Line ("QUIC 1-RTT OK: " & Msg & " -> " & Expected);
      else
         Ada.Text_IO.Put_Line ("QUIC 1-RTT FAIL for: " & Msg);
         Ok_Flag := False;
      end if;
   end Send_And_Expect;

   CA_Buf   : Cert_Buffer := [others => 0];
   CA_Len   : Natural;
   CA_Ok    : Boolean;
   Host_Buf : Byte_Array (1 .. 255);
   Host_Len : Natural;
   Has_Host : Boolean;
begin
   CLI_Bind_Config (Server_Addr, Server_Port);
   if (Server_Addr.Family = IPv4 and then Server_Addr.V4 = Any_IPv4)
     or else (Server_Addr.Family = IPv6 and then Server_Addr.V6 = Any_IPv6)
   then
      Ada.Text_IO.Put_Line ("Refusing unspecified destination IP address for QUIC client");
      Set_Process_Failure;
      return;
   end if;
   Server_Peer := (Addr => Server_Addr, Port => Server_Port);

   if CLI_Has_Client_CA_Flag then
      Load_Client_CA_Or_Pinned (CA_Buf, CA_Len, CA_Ok);
      if not CA_Ok or else CA_Len = 0 then
         Ada.Text_IO.Put_Line ("Failed to load --ca certificate file");
         Set_Process_Failure;
         return;
      end if;
   elsif CLI_Dev_Cert then
      CA_Len := Server_Cert_DER'Length;
      CA_Buf (1 .. CA_Len) := Server_Cert_DER;
   else
      Ada.Text_IO.Put_Line ("Client requires --ca <cert.der/pem> or --dev-cert to authenticate server");
      Set_Process_Failure;
      return;
   end if;

   CLI_Expected_Host (Host_Buf, Host_Len, Has_Host);
   if not Has_Host or else Host_Len = 0 then
      Format_Addr_Identity (Server_Addr, Host_Buf, Host_Len);
   end if;

   Random_Bytes_OS (Rand_Material, Status);
   if Status /= Ok then
      Ada.Text_IO.Put_Line ("Failed to obtain cryptographic randomness from OS CSPRNG");
      Set_Process_Failure;
      return;
   end if;
   Client_Secret := Rand_Material (1 .. 32);
   Client_Random := Rand_Material (33 .. 64);
   Client_CID.Length := 8;
   Client_CID.Data := [others => 0];
   Client_CID.Data (1 .. 8) := Rand_Material (65 .. 72);
   Init_DCID.Length := 8;
   Init_DCID.Data := [others => 0];
   Init_DCID.Data (1 .. 8) := Rand_Material (73 .. 80);

   if Is_All_Zero (Client_Secret) then
      Ada.Text_IO.Put_Line ("CSPRNG returned invalid all-zero ephemeral key");
      Set_Process_Failure;
      return;
   end if;

   Open_Client (Server_Addr.Family, Status);
   if Status /= Ok then
      Ada.Text_IO.Put_Line ("Failed to open QUIC client socket");
      Set_Process_Failure;
      return;
   end if;

   --  1. Send Client Initial (1200B protected ClientHello)
   Client_Start_Handshake
     (Conn          => Conn,
      HS            => HS,
      Server_Peer   => Server_Peer,
      Client_CID    => Client_CID,
      Initial_DCID  => Init_DCID,
      Client_Secret => Client_Secret,
      Client_Random => Client_Random,
      Out_Initial   => Out_Pkt,
      Status        => Status);
   if Status /= Ok then
      Set_Process_Failure;
      Close;
      return;
   end if;

   Send_To (Server_Peer, Out_Pkt, Status);
   if Status /= Ok then
      Set_Process_Failure;
      Close;
      return;
   end if;

   --  2. Receive & process Server Initial (ServerHello)
   Receive_From (From, In_Pkt, Timeout_Ms => 2000, Status => Status);
   if Status /= Ok or else From /= Server_Peer then
      Ada.Text_IO.Put_Line
        ((if Status /= Ok then "Receive failed (" & Status_Code'Image (Status) & ")"
          else "Unexpected peer") & " waiting for Server Initial");
      Set_Process_Failure;
      Close;
      return;
   end if;

   Client_Process_Server_Initial (Conn, HS, In_Pkt, Status);
   if Status /= Ok then
      Ada.Text_IO.Put_Line ("Failed to process Server Initial");
      Set_Process_Failure;
      Close;
      return;
   end if;

   --  3. Extract coalesced Server Handshake if already in In_Pkt, else receive next datagram(s)
   declare
      Init_Bytes : Natural;
      Skip_St    : Status_Code;
   begin
      Skip_Long_Packet (In_Pkt.Data, 1, In_Pkt.Length, Init_Bytes, Skip_St);
      if Skip_St /= Ok or else Init_Bytes >= In_Pkt.Length then
         Receive_From (From, In_Pkt, Timeout_Ms => 2000, Status => Status);
         if Status /= Ok or else From /= Server_Peer then
            Ada.Text_IO.Put_Line
              ((if Status /= Ok then "Receive failed (" & Status_Code'Image (Status) & ")"
                else "Unexpected peer") & " waiting for Server Handshake");
            Set_Process_Failure;
            Close;
            return;
         end if;
      end if;
   end;

   for HS_Step in 1 .. 4 loop
      pragma Loop_Invariant
        (Conn.Active
         and then not Conn.Is_Server
         and then Conn.State = QUIC_Handshake
         and then CA_Len in 1 .. Cert_Buffer'Last
         and then Host_Len in 1 .. 255);
      Client_Process_Server_Handshake_Ex
        (Conn          => Conn,
         HS            => HS,
         In_Handshake  => In_Pkt,
         Trusted_CA    => CA_Buf (1 .. CA_Len),
         Expected_Host => Host_Buf (1 .. Host_Len),
         Out_Handshake => Out_Pkt,
         Status        => Status);
      exit when Status /= Buffer_Too_Small or else HS_Step = 4;

      --  Multi-packet Server Handshake flight (e.g. fullchain.pem): send ACK & await next chunk
      declare
         Ack_Fr  : Datagram_Buffer := [others => 0];
         Ack_W   : Natural;
         Ack_Pkt : Datagram;
         Ack_St  : Status_Code;
      begin
         if Conn.Has_Recv_HS_PN then
            Encode_Ack (Conn.Largest_HS_PN, 0, 0, Ack_Fr, 1, Ack_W, Ack_St);
            if Ack_St = Ok and then Ack_W > 0 then
               Build_Protected_Handshake
                 (DCID         => Conn.Remote_CID,
                  SCID         => Conn.Local_CID,
                  PN           => Conn.Next_HS_PN,
                  PN_Len       => 2,
                  Plain_Frames => Ack_Fr (1 .. Ack_W),
                  Keys         => Conn.HS_Client_Keys,
                  Out_Packet   => Ack_Pkt,
                  Status       => Ack_St);
               if Ack_St = Ok and then Ack_Pkt.Length > 0 then
                  if Conn.Next_HS_PN < Max_Packet_Number then
                     Conn.Next_HS_PN := Conn.Next_HS_PN + 1;
                  end if;
                  Send_To (Server_Peer, Ack_Pkt, Ack_St);
                  if Ack_St /= Ok then
                     Set_Process_Failure;
                     Close;
                     return;
                  end if;
               end if;
            end if;
         end if;
      end;

      Receive_From (From, In_Pkt, Timeout_Ms => 2000, Status => Status);
      if Status /= Ok or else From /= Server_Peer then
         Ada.Text_IO.Put_Line
           ((if Status /= Ok then "Receive failed (" & Status_Code'Image (Status) & ")"
             else "Unexpected peer") & " waiting for remaining Server Handshake");
         Set_Process_Failure;
         Close;
         return;
      end if;
   end loop;

   if Status /= Ok or else HS.Transcript_Len = 0 then
      Ada.Text_IO.Put_Line ("Failed server TLS authentication / Handshake verification");
      Set_Process_Failure;
      Close;
      return;
   end if;

   Send_To (Server_Peer, Out_Pkt, Status);
   if Status /= Ok then
      Set_Process_Failure;
      Close;
      return;
   end if;

   Ada.Text_IO.Put_Line ("QUIC: Handshake & Server Certificate verified -> QUIC_Established (1-RTT)");

   --  4. Exchange encrypted 1-RTT STREAM application data
   Send_And_Expect (0, "Hello Live QUIC", "QUIC ECHO: Hello Live QUIC", All_Ok);
   Send_And_Expect (4, "QUIT", "QUIC ECHO: QUIT", All_Ok);

   Close;

   if All_Ok and then Conn.State = QUIC_Established then
      Ada.Text_IO.Put_Line ("All live QUIC v1 1-RTT exchanges succeeded.");
   else
      Ada.Text_IO.Put_Line ("One or more live QUIC v1 exchanges failed.");
      Set_Process_Failure;
   end if;
end QUIC_Client_Main;
