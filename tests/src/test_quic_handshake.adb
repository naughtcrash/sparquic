with Ada.Text_IO;
with Sparquic.Types;      use Sparquic.Types;
with Sparquic.VarInt;         use Sparquic.VarInt;
with Sparquic.Packet_Number;  use Sparquic.Packet_Number;
with Sparquic.Header;         use Sparquic.Header;
with Sparquic.AES_GCM;
with Sparquic.SHA256;
with Sparquic.Crypto;         use Sparquic.Crypto;
with Sparquic.Initial_Packet; use Sparquic.Initial_Packet;
with Sparquic.Protected_Packet; use Sparquic.Protected_Packet;
with Sparquic.X25519;           use Sparquic.X25519;
with Sparquic.Ed25519;
with Sparquic.HW_Crypto;        use Sparquic.HW_Crypto;
with Sparquic.TLS13;           use Sparquic.TLS13;
with Sparquic.Frame;           use Sparquic.Frame;
with Sparquic.Protocol_Config; use Sparquic.Protocol_Config;
with Sparquic.Stream;          use Sparquic.Stream;
with Sparquic.Connection;      use Sparquic.Connection;
with Sparquic.Transport;       use Sparquic.Transport;
with Test_Runner;              use Test_Runner;

package body Test_QUIC_Handshake is

   --  RFC 7748 Section 6.1 Official Alice & Bob X25519 Test Vectors
   Alice_Priv : constant X25519_Key :=
     [16#77#, 16#07#, 16#6D#, 16#0A#, 16#73#, 16#18#, 16#A5#, 16#7D#,
      16#3C#, 16#16#, 16#C1#, 16#72#, 16#51#, 16#B2#, 16#66#, 16#45#,
      16#DF#, 16#4C#, 16#2F#, 16#87#, 16#EB#, 16#C0#, 16#99#, 16#2A#,
      16#B1#, 16#77#, 16#FB#, 16#A5#, 16#1D#, 16#B9#, 16#2C#, 16#2A#];

   Exp_Alice_Pub : constant X25519_Key :=
     [16#85#, 16#20#, 16#F0#, 16#09#, 16#89#, 16#30#, 16#A7#, 16#54#,
      16#74#, 16#8B#, 16#7D#, 16#DC#, 16#B4#, 16#3E#, 16#F7#, 16#5A#,
      16#0D#, 16#BF#, 16#3A#, 16#0D#, 16#26#, 16#38#, 16#1A#, 16#F4#,
      16#EB#, 16#A4#, 16#A9#, 16#8E#, 16#AA#, 16#9B#, 16#4E#, 16#6A#];

   Bob_Priv : constant X25519_Key :=
     [16#5D#, 16#AB#, 16#08#, 16#7E#, 16#62#, 16#4A#, 16#8A#, 16#4B#,
      16#79#, 16#E1#, 16#7F#, 16#8B#, 16#83#, 16#80#, 16#0E#, 16#E6#,
      16#6F#, 16#3B#, 16#B1#, 16#29#, 16#26#, 16#18#, 16#B6#, 16#FD#,
      16#1C#, 16#2F#, 16#8B#, 16#27#, 16#FF#, 16#88#, 16#E0#, 16#EB#];

   Exp_Bob_Pub : constant X25519_Key :=
     [16#DE#, 16#9E#, 16#DB#, 16#7D#, 16#7B#, 16#7D#, 16#C1#, 16#B4#,
      16#D3#, 16#5B#, 16#61#, 16#C2#, 16#EC#, 16#E4#, 16#35#, 16#37#,
      16#3F#, 16#83#, 16#43#, 16#C8#, 16#5B#, 16#78#, 16#67#, 16#4D#,
      16#AD#, 16#FC#, 16#7E#, 16#14#, 16#6F#, 16#88#, 16#2B#, 16#4F#];

   Exp_Shared : constant X25519_Key :=
     [16#4A#, 16#5D#, 16#9D#, 16#5B#, 16#A4#, 16#CE#, 16#2D#, 16#E1#,
      16#72#, 16#8E#, 16#3B#, 16#F4#, 16#80#, 16#35#, 16#0F#, 16#25#,
      16#E0#, 16#7E#, 16#21#, 16#C9#, 16#47#, 16#D1#, 16#9E#, 16#33#,
      16#76#, 16#F0#, 16#9B#, 16#3C#, 16#1E#, 16#16#, 16#17#, 16#42#];

   Table : Connection_Table;
   Conns : Conn_Array;
   Pool  : Stream_Buf_Pool;

   procedure Run is
      Alice_Pub   : constant X25519_Key := Public_Key (Alice_Priv);
      Bob_Pub     : constant X25519_Key := Public_Key (Bob_Priv);
      Shared_AB   : constant X25519_Key := Scalar_Mult (Alice_Priv, Bob_Pub);
      Shared_BA   : constant X25519_Key := Scalar_Mult (Bob_Priv, Alice_Pub);

      Cli_Conn    : QUIC_Connection;
      Srv_Conn    : QUIC_Connection;
      Cli_HS      : Handshake_Buffer;
      Srv_HS      : Handshake_Buffer;
      Found       : Boolean;
      Slot_Idx    : Conn_Index;

      Client_EP   : constant Endpoint := (Addr => Loopback_V4_Addr, Port => 55001);
      Migrated_EP : constant Endpoint := (Addr => Loopback_V6_Addr, Port => 55002);
      Server_EP   : constant Endpoint := (Addr => Loopback_V4_Addr, Port => Default_Server_Port);

      Client_CID  : constant Connection_ID :=
        (Length => 8, Data => [1, 2, 3, 4, 5, 6, 7, 8, others => 0]);
      Init_DCID   : constant Connection_ID :=
        (Length => 8, Data => [16#83#, 16#94#, 16#C8#, 16#F0#,
                               16#3E#, 16#51#, 16#57#, 16#08#, others => 0]);
      Server_CID  : constant Connection_ID :=
        (Length => 8, Data => [16#A1#, 16#B2#, 16#C3#, 16#D4#,
                               16#E5#, 16#F6#, 16#07#, 16#18#, others => 0]);

      Cli_Rand    : constant Random_Bytes := [others => 16#11#];
      Srv_Rand    : constant Random_Bytes := [others => 16#22#];

      Cli_Init_Pkt : Datagram;
      Srv_Init_Pkt : Datagram;
      Srv_HS_Pkt   : Datagram;
      Cli_HS_Pkt   : Datagram;
      App_Pkt      : Datagram;
      Recv_Data    : Datagram;
      Recv_SID     : VarInt_Value;
      Recv_Off     : VarInt_Value;
      Recv_Fin     : Boolean;
      Status       : Status_Code;

      App_Msg : constant Byte_Array (1 .. 15) :=
        [Character'Pos ('H'), Character'Pos ('e'), Character'Pos ('l'),
         Character'Pos ('l'), Character'Pos ('o'), Character'Pos (' '),
         Character'Pos ('Q'), Character'Pos ('U'), Character'Pos ('I'),
         Character'Pos ('C'), Character'Pos (' '), Character'Pos ('1'),
         Character'Pos ('R'), Character'Pos ('T'), Character'Pos ('T')];
   begin
      Ada.Text_IO.Put_Line ("=== Suite: X25519 (RFC 7748) & Full QUIC v1 + TLS 1.3 Handshake ===");

      --  1. RFC 7748 Section 6.1 X25519 official test vectors
      Check ("TLS 1.3 version offer accepts known version alongside unknown versions",
             Offers_TLS13 ([6, 16#AB#, 16#CD#, 3, 4, 3, 3]));
      Check ("TLS 1.3 version offer rejects a TLS 1.2-only list",
             not Offers_TLS13 ([2, 3, 3]));
      Check ("TLS 1.3 version offer rejects an odd-sized version vector",
             not Offers_TLS13 ([3, 3, 4, 0]));
      Check ("TLS 1.3 version offer rejects an inconsistent vector length",
             not Offers_TLS13 ([4, 3, 4]));
      declare
         Hello    : Datagram_Buffer := [others => 0];
         Written  : Natural;
         Used     : Natural;
         Random   : Random_Bytes;
         Peer_Key : X25519_Key;
         Params   : Transport_Params;
         St       : Status_Code;
         Version_Field : Natural := 0;
      begin
         Encode_Client_Hello
           (Cli_Rand, Alice_Pub, Default_Transport_Params, Hello, 1, Written, St);
         if St = Ok and then Written >= 7 then
            for Offset in 1 .. Written - 6 loop
               if Hello (Offset .. Offset + 6) = Byte_Array'([0, 16#2B#, 0, 3, 2, 3, 4]) then
                  Version_Field := Offset + 6;
                  exit;
               end if;
            end loop;
         end if;
         Check ("ClientHello fixture contains an explicit TLS 1.3 offer", Version_Field /= 0);
         if Version_Field /= 0 then
            Hello (Version_Field) := 3;
            Decode_Client_Hello (Hello, 1, Written, Random, Peer_Key, Params, Used, St);
            Check ("RFC 8446 4.2.1: ClientHello decoder rejects a TLS 1.2-only offer",
                   St = Invalid_Header and then Used = 0);
         end if;
      end;
      Check ("RFC 7748 6.1: Alice X25519 public key exact match", Alice_Pub = Exp_Alice_Pub);
      Check ("RFC 7748 6.1: Bob X25519 public key exact match",   Bob_Pub = Exp_Bob_Pub);
      Check ("RFC 7748 6.1: Alice*Bob shared secret exact match", Shared_AB = Exp_Shared);
      Check ("RFC 7748 6.1: Bob*Alice shared secret exact match", Shared_BA = Exp_Shared);

      --  2. Full QUIC v1 + TLS 1.3 Handshake (Client -> Server -> Client -> Server)
      Client_Start_Handshake
        (Conn          => Cli_Conn,
         HS            => Cli_HS,
         Server_Peer   => Server_EP,
         Client_CID    => Client_CID,
         Initial_DCID  => Init_DCID,
         Client_Secret => Alice_Priv,
         Client_Random => Cli_Rand,
         Out_Initial   => Cli_Init_Pkt,
         Status        => Status);
      Check ("Step 1: Client_Start_Handshake emits >= 1200B protected Initial",
             Status = Ok and then Cli_Conn.State = QUIC_Initial
             and then Cli_Init_Pkt.Length >= Min_QUIC_Initial_Size);

      Server_Accept_Initial
        (Conn          => Srv_Conn,
         HS            => Srv_HS,
         Client_Peer   => Client_EP,
         Server_CID    => Server_CID,
         Server_Secret => Bob_Priv,
         Server_Random => Srv_Rand,
         In_Initial    => Cli_Init_Pkt,
         Out_Initial   => Srv_Init_Pkt,
         Out_Handshake => Srv_HS_Pkt,
         Status        => Status);
      Check ("Step 2: Server_Accept_Initial emits Server Initial + Server Handshake",
             Status = Ok and then Srv_Conn.State = QUIC_Handshake
             and then Srv_Init_Pkt.Length >= 27 and then Srv_HS_Pkt.Length >= 27);

      Client_Process_Server_Initial (Cli_Conn, Cli_HS, Srv_Init_Pkt, Status);
      Check ("Step 3: Client processes ServerHello and derives matching Handshake keys",
             Status = Ok and then Cli_Conn.State = QUIC_Handshake
             and then Cli_Conn.HS_Server_Keys.Key = Srv_Conn.HS_Server_Keys.Key
             and then Cli_Conn.HS_Client_Keys.Key = Srv_Conn.HS_Client_Keys.Key);

      Client_Process_Server_Handshake (Cli_Conn, Cli_HS, Srv_HS_Pkt, Cli_HS_Pkt, Status);
      Check ("Step 4: Client verifies Server Cert + CertificateVerify + Finished -> QUIC_Established",
             Status = Ok and then Cli_Conn.State = QUIC_Established
             and then Cli_Conn.App_Client_Keys.Key = Srv_Conn.App_Client_Keys.Key
             and then Cli_Conn.App_Server_Keys.Key = Srv_Conn.App_Server_Keys.Key);

      --  4b. Client_Process_Server_Handshake_Ex negative server-auth checks (hostname & CA pin)
      declare
         Bad_Host_Conn : QUIC_Connection := Empty_Connection;
         Bad_Host_HS   : Handshake_Buffer;
         Bad_CA_Conn   : QUIC_Connection := Empty_Connection;
         Bad_CA_HS     : Handshake_Buffer;
         Good_Host_Conn : QUIC_Connection := Empty_Connection;
         Good_Host_HS  : Handshake_Buffer;
         Tmp_Init      : Datagram;
         Tmp_Out       : Datagram;
         Tmp_St        : Status_Code;
         Good_Host     : constant Byte_Array (1 .. 9) :=
           [Character'Pos ('l'), Character'Pos ('o'), Character'Pos ('c'),
            Character'Pos ('a'), Character'Pos ('l'), Character'Pos ('h'),
            Character'Pos ('o'), Character'Pos ('s'), Character'Pos ('t')];
         Evil_Host     : constant Byte_Array (1 .. 12) :=
           [Character'Pos ('e'), Character'Pos ('v'), Character'Pos ('i'),
            Character'Pos ('l'), Character'Pos ('.'), Character'Pos ('e'),
            Character'Pos ('x'), Character'Pos ('a'), Character'Pos ('m'),
            Character'Pos ('p'), Character'Pos ('l'), Character'Pos ('e')];
         No_Host       : constant Byte_Array (1 .. 0) := [others => 0];
      begin
         Client_Start_Handshake
           (Good_Host_Conn, Good_Host_HS, Server_EP, Client_CID, Init_DCID,
            Alice_Priv, Cli_Rand, Tmp_Init, Tmp_St);
         Client_Process_Server_Initial (Good_Host_Conn, Good_Host_HS, Srv_Init_Pkt, Tmp_St);
         Bad_Host_Conn := Good_Host_Conn;
         Bad_Host_HS   := Good_Host_HS;
         Bad_CA_Conn   := Good_Host_Conn;
         Bad_CA_HS     := Good_Host_HS;

         Client_Process_Server_Handshake_Ex
           (Good_Host_Conn, Good_Host_HS, Srv_HS_Pkt, Server_Cert_DER, Good_Host, Tmp_Out, Tmp_St);
         Check ("Client_Process_Server_Handshake_Ex accepts matching SAN hostname 'localhost'",
                Tmp_St = Ok and then Good_Host_Conn.State = QUIC_Established);

         Client_Process_Server_Handshake_Ex
           (Bad_Host_Conn, Bad_Host_HS, Srv_HS_Pkt, Server_Cert_DER, Evil_Host, Tmp_Out, Tmp_St);
         Check ("Client_Process_Server_Handshake_Ex rejects mismatched hostname 'evil.example'",
                Tmp_St = Auth_Failed and then Bad_Host_Conn.State /= QUIC_Established);

         Client_Process_Server_Handshake_Ex
           (Bad_CA_Conn, Bad_CA_HS, Srv_HS_Pkt, Server_P256_Cert_DER, No_Host, Tmp_Out, Tmp_St);
         Check ("Client_Process_Server_Handshake_Ex rejects untrusted/wrong server certificate",
                Tmp_St = Auth_Failed and then Bad_CA_Conn.State /= QUIC_Established);
      end;

      Server_Process_Client_Handshake (Srv_Conn, Srv_HS, Client_EP, Cli_HS_Pkt, Status);
      Check ("Step 5: Server verifies Client Finished -> QUIC_Established",
             Status = Ok and then Srv_Conn.State = QUIC_Established);

      declare
         Path_Conn : QUIC_Connection := Srv_Conn;
         Packet    : Datagram;
         Path_St   : Status_Code;
         Challenge : constant Challenge_Bytes := [others => 42];
      begin
         Send_App_Control
           (Path_Conn, Include_Ack => False, Include_Path_Resp => False,
            Challenge_Data => Challenge, Include_Path_Chal => True,
            Out_Challenge => Challenge, Out_Packet => Packet, Status => Path_St);
         Check ("RFC 9000 8.2.1: path challenge is padded to 1200 bytes",
                Path_St = Ok and then Packet.Length = Min_QUIC_Initial_Size);
         Send_App_Control
           (Path_Conn, Include_Ack => False, Include_Path_Resp => True,
            Challenge_Data => Challenge, Out_Packet => Packet, Status => Path_St);
         Check ("RFC 9000 8.2.2: path response is padded to 1200 bytes",
                Path_St = Ok and then Packet.Length = Min_QUIC_Initial_Size);
         Send_App_Control
           (Path_Conn, Include_Ack => False, Include_Path_Resp => True,
            Challenge_Data => Challenge, Out_Packet => Packet, Status => Path_St,
            Pad_Path_Validation => False);
         Check ("RFC 9000 8.2.2: path response can stay short if the path budget forbids padding",
                Path_St = Ok and then Packet.Length < Min_QUIC_Initial_Size);
      end;

      --  3. CID-routed Connection_Table + IPv4->IPv6 connection migration with 1-RTT STREAM
      Init_Table (Table);
      Init_Pool (Pool);
      Conns (1)  := Srv_Conn;
      Table.Count      := 1;
      Table.High_Water := 1;
      Find_By_Local_CID (Table, Conns, Server_CID, Found, Slot_Idx);
      Check ("Connection_Table routes incoming packet by Local_CID",
             Found and then Slot_Idx = 1);

      Send_App_Stream (Cli_Conn, Stream_ID => 0, Stream_Offset => 0, Is_Fin => True,
                       Data => App_Msg, Out_Packet => App_Pkt, Status => Status);
      Check ("Client encrypts 1-RTT Short Header STREAM packet",
             Status = Ok and then App_Pkt.Length >= 21);

      --  Deliver from a migrated IPv6 endpoint (connection migration!)
      Receive_App_Stream (Conns (Slot_Idx), Migrated_EP, App_Pkt,
                          Recv_SID, Recv_Off, Recv_Fin, Recv_Data, Status);
      Check ("Server decrypts 1-RTT STREAM after IPv4->IPv6 migration & recovers exact data",
             Status = Ok
             and then Recv_SID = 0 and then Recv_Off = 0 and then Recv_Fin
             and then Matches_String (Recv_Data, "Hello QUIC 1RTT")
             and then Conn_Peer (Conns (Slot_Idx)) = Migrated_EP);

      --  Server replies on 1-RTT Short Header STREAM back to client
      Send_App_Stream (Conns (Slot_Idx), Stream_ID => 0, Stream_Offset => 0, Is_Fin => True,
                       Data => App_Msg, Out_Packet => App_Pkt, Status => Status);
      Receive_App_Stream (Cli_Conn, Server_EP, App_Pkt,
                          Recv_SID, Recv_Off, Recv_Fin, Recv_Data, Status);
      Check ("Client decrypts Server 1-RTT STREAM reply accurately",
             Status = Ok and then Matches_String (Recv_Data, "Hello QUIC 1RTT"));

      --  4. 64-bit Sliding Replay / Duplicate PN Filter (RFC 9000 Section 13.2.3)
      declare
         App_Pkt2 : Datagram;
         Ev1      : App_Packet_Events;
         Ev2      : App_Packet_Events;
         St1      : Status_Code;
         St2      : Status_Code;
      begin
         Send_App_Stream (Cli_Conn, Stream_ID => 4, Stream_Offset => 0, Is_Fin => True,
                          Data => App_Msg, Out_Packet => App_Pkt2, Status => Status);
         Server_Process_1RTT_Packet (Conns (Slot_Idx), Pool, Migrated_EP, App_Pkt2, Ev1, St1);
         Server_Process_1RTT_Packet (Conns (Slot_Idx), Pool, Migrated_EP, App_Pkt2, Ev2, St2);
         Check ("64-bit PN replay filter accepts first packet and drops exact replay",
                St1 = Ok and then not Ev1.Replay_Dropped
                and then St2 = Auth_Failed and then Ev2.Replay_Dropped);
      end;

      --  5. Stateless RFC 9000 Retry Token & Retry Integrity Tag Packet
      declare
         R_Secret : constant Retry_Secret_Key := [others => 16#A5#];
         Tok      : Initial_Token;
         Rec_CID  : Connection_ID;
         Tok_Ok   : Boolean;
         Bad_Ok   : Boolean;
         Retry_Pkt : Datagram;
         R_St     : Status_Code;
      begin
         Build_Retry_Token (R_Secret, Client_EP, Server_CID, Client_CID, Tok, Issued_Sec => 100);
         Verify_Retry_Token (R_Secret, Client_EP, Server_CID, Tok, Rec_CID, Tok_Ok, Now_Sec => 125);
         Verify_Retry_Token (R_Secret, Migrated_EP, Server_CID, Tok, Rec_CID, Bad_Ok, Now_Sec => 125);
         Build_Retry_Packet (Client_CID, Client_CID, Server_CID, Tok, Retry_Pkt, R_St);
         Check ("RFC 9000 Retry token authenticates peer, rejects spoofed IP, builds Retry packet",
                Tok_Ok and then not Bad_Ok and then R_St = Ok and then Retry_Pkt.Length >= 50);

         declare
            Exp_Ok : Boolean;
            Fut_Ok : Boolean;
         begin
            Verify_Retry_Token (R_Secret, Client_EP, Server_CID, Tok, Rec_CID, Exp_Ok, Now_Sec => 131);
            Verify_Retry_Token (R_Secret, Client_EP, Server_CID, Tok, Rec_CID, Fut_Ok, Now_Sec => 99);
            Check ("Retry token TTL rejects expired (>30s) and future-dated tokens",
                   not Exp_Ok and then not Fut_Ok);
         end;
      end;

      --  6. Integration Test: Lossy/Reordered Stream + Fresh-PN PTO Retransmission (RFC 9000 12.3)
      --     & WebPKI P-256 Server TLS Config Auto-Detection
      declare
         P1, P2    : Datagram;
         Ev_OOO1   : App_Packet_Events;
         Ev_OOO2   : App_Packet_Events;
         Part_A    : constant Byte_Array (1 .. 5) := [72, 69, 76, 76, 79]; -- "HELLO"
         Part_B    : constant Byte_Array (1 .. 6) := [32, 87, 79, 82, 76, 68]; -- " WORLD"
         Tx_Pkt1   : Datagram;
         Probe_Pkt : Datagram;
         Inc_Ack   : Boolean := False;
         Flushed   : Boolean;
         Fired     : Boolean;
         PN_Before : Packet_Number_Value;
         PN_After  : Packet_Number_Value;
         P256_Cfg  : constant Server_TLS_Config := Default_P256_Server_TLS_Config;
         S1, S2    : Status_Code;
      begin
         --  Client builds two packets on Stream 12: Part_A [0..5) and Part_B [5..11)+FIN,
         --  but delivers Part_B FIRST (out-of-order!) and Part_A SECOND!
         Send_App_Stream (Cli_Conn, 12, 0, False, Part_A, P1, S1);
         Send_App_Stream (Cli_Conn, 12, 5, True,  Part_B, P2, S2);

         Server_Process_1RTT_Packet (Conns (Slot_Idx), Pool, Migrated_EP, P2, Ev_OOO1, S1, 100);
         Server_Process_1RTT_Packet (Conns (Slot_Idx), Pool, Migrated_EP, P1, Ev_OOO2, S2, 110);
         Check ("Integration: Server withholds OOO [5..11)+FIN, then reassembles 'HELLO WORLD'",
                S1 = Ok and then Ev_OOO1.Stream_Count = 0
                and then S2 = Ok and then Ev_OOO2.Stream_Count = 1
                and then Ev_OOO2.Streams (1).Is_Fin
                and then Matches_String (Ev_OOO2.Streams (1).Data, "HELLO WORLD"));

         --  Server queues reply on Stream 12, flushes Tx_Pkt1 at t=200ms, Tx_Pkt1 is LOST,
         --  and at t=2000ms PTO fires -> Handle_App_PTO retransmits on a BRAND-NEW Next_App_PN!
         Queue_App_Stream (Conns (Slot_Idx), Pool, 12, Part_A, True, S1);
         PN_Before := Conns (Slot_Idx).Next_App_PN;
         Flush_Next_App_Tx (Conns (Slot_Idx), Pool, Inc_Ack, 200, Tx_Pkt1, Flushed);
         PN_After  := Conns (Slot_Idx).Next_App_PN;
         Handle_App_PTO (Conns (Slot_Idx), Pool, 2_000, Probe_Pkt, Fired);

         --  Deliver the fresh-PN PTO retransmit (NOT the dropped Tx_Pkt1!) to Client!
         Receive_App_Stream (Cli_Conn, Server_EP, Probe_Pkt,
                             Recv_SID, Recv_Off, Recv_Fin, Recv_Data, S2);
         Check ("Integration: PTO retransmits lost STREAM on fresh PN (RFC 9000 12.3) & client decrypts",
                Flushed and then Fired
                and then PN_After = PN_Before + 1
                and then Conns (Slot_Idx).Next_App_PN = PN_After + 1
                and then S2 = Ok and then Recv_SID = 12 and then Recv_Fin
                and then Matches_String (Recv_Data, "HELLO")
                and then P256_Cfg.Scheme = Scheme_ECDSA_P256
                and then Cert_Is_ECDSA_P256 (P256_Cfg.Cert_DER (1 .. P256_Cfg.Cert_Len)));
      end;

      --  7. Post-Handshake Controls (NEW_CONNECTION_ID + NEW_TOKEN), Alt_CID routing,
      --     CID/Stream RFC 9000 Error Enforcement, & kqueue Wait_Readable/Receive_Nonblock
      declare
         Alt_CID   : constant Connection_ID :=
           (Length => 8, Data => [16#B1#, 16#B2#, 16#B3#, 16#B4#, 16#B5#, 16#B6#, 16#B7#, 16#B8#, others => 0]);
         R_Secret  : constant Byte_Array (1 .. 16) := [others => 16#77#];
         New_Tok   : constant Byte_Array (1 .. 24) := [others => 16#88#];
         Ctrl_Pkt  : Datagram;
         Alt_Found : Boolean;
         Alt_Idx   : Conn_Index;
         Alt_Pkt   : Datagram;
         Bad_Pkt   : Datagram;
         FBuf      : Datagram_Buffer := [others => 0];
         FW        : Natural;
         Ev        : App_Packet_Events;
         St        : Status_Code;

         M_Srv     : Stream_Manager;
         L_SID1    : VarInt_Value;
         L_SID2    : VarInt_Value;
         L_Idx     : Stream_Index;
         R_Found   : Boolean;
         R_ID      : VarInt_Value;
         R_Err     : U64;
         R_Fin     : VarInt_Value;

         Kq_Read   : Boolean;
         Got_Pkt   : Boolean;
         Dummy_EP  : Endpoint;
         Dummy_Pkt : Datagram;
      begin
         Emit_Post_Handshake_Controls
           (Conns (Slot_Idx), Alt_CID, R_Secret, New_Tok, Ctrl_Pkt, St);
         Register_Alt_CID (Table, Slot_Idx, Alt_CID);
         Find_By_Local_CID_Any (Table, Conns, Alt_CID, Alt_Found, Alt_Idx);
         Check ("Emit_Post_Handshake_Controls registers Alt_CID and NEW_TOKEN",
                St = Ok and then Ctrl_Pkt.Length >= 40
                and then Conns (Slot_Idx).Has_Alt_CID
                and then Alt_Found and then Alt_Idx = Slot_Idx);

         Cli_Conn.Remote_CID := Alt_CID;
         Send_App_Stream (Cli_Conn, 8, 0, False, [1 => 65, 2 => 66], Alt_Pkt, St);
         Cli_Conn.Remote_CID := Server_CID;
         Server_Process_1RTT_Packet (Conns (Slot_Idx), Pool, Migrated_EP, Alt_Pkt, Ev, St, 2_100);
         Check ("1-RTT packet addressed to rotated Alt_CID is accepted & decrypted",
                St = Ok and then not Ev.Got_Proto_Error);

         --  Client-initiated uni stream ID = 2 accepted
         Send_App_Stream (Cli_Conn, 2, 0, True, [1 => 90], Alt_Pkt, St);
         Server_Process_1RTT_Packet (Conns (Slot_Idx), Pool, Migrated_EP, Alt_Pkt, Ev, St, 2_110);
         Check ("Client unidirectional stream (ID=2) accepted cleanly",
                St = Ok and then not Ev.Got_Proto_Error and then Ev.Stream_Count = 1);

         --  Server-initiated bidi stream ID = 1 sent by client -> STREAM_STATE_ERROR (0x05)
         Send_App_Stream (Cli_Conn, 1, 0, True, [1 => 90], Bad_Pkt, St);
         Server_Process_1RTT_Packet (Conns (Slot_Idx), Pool, Migrated_EP, Bad_Pkt, Ev, St, 2_120);
         Check ("Client sending on server-initiated stream (ID=1) -> STREAM_STATE_ERROR",
                St = Ok and then Ev.Got_Proto_Error and then Ev.Proto_Error = Err_Stream_State_Error);

         --  Exceeding initial_max_streams_bidi (ID=400 >= 100*4) -> STREAM_LIMIT_ERROR (0x04)
         Send_App_Stream (Cli_Conn, 400, 0, True, [1 => 90], Bad_Pkt, St);
         Server_Process_1RTT_Packet (Conns (Slot_Idx), Pool, Migrated_EP, Bad_Pkt, Ev, St, 2_130);
         Check ("Stream ID=400 exceeding max_streams_bidi (100) -> STREAM_LIMIT_ERROR",
                St = Ok and then Ev.Got_Proto_Error and then Ev.Proto_Error = Err_Stream_Limit_Error);

         --  RETIRE_CONNECTION_ID for unissued seq=99 -> PROTOCOL_VIOLATION (0x0A)
         FBuf (1 .. 3) := [16#19#, 16#40#, 16#63#];
         Build_Protected_Short
           (Server_CID, False, Cli_Conn.Current_Key_Phase, Cli_Conn.Next_App_PN, 2,
            FBuf (1 .. 3), Cli_Conn.App_Client_Keys, Bad_Pkt, St);
         Cli_Conn.Next_App_PN := Cli_Conn.Next_App_PN + 1;
         Server_Process_1RTT_Packet (Conns (Slot_Idx), Pool, Migrated_EP, Bad_Pkt, Ev, St, 2_140);
         Check ("RETIRE_CONNECTION_ID for unissued seq -> PROTOCOL_VIOLATION",
                St = Ok and then Ev.Got_Proto_Error and then Ev.Proto_Error = Err_Protocol_Violation);

         --  RESET_STREAM violating known Final_Size on stream 20 -> FINAL_SIZE_ERROR (0x06)
         Send_App_Stream (Cli_Conn, 20, 0, True, [1 .. 5 => 65], Alt_Pkt, St);
         Server_Process_1RTT_Packet (Conns (Slot_Idx), Pool, Migrated_EP, Alt_Pkt, Ev, St, 2_150);
         Encode_Reset_Stream (20, 0, 10, FBuf, 1, FW, St);
         Build_Protected_Short
           (Server_CID, False, Cli_Conn.Current_Key_Phase, Cli_Conn.Next_App_PN, 2,
            FBuf (1 .. FW), Cli_Conn.App_Client_Keys, Bad_Pkt, St);
         Cli_Conn.Next_App_PN := Cli_Conn.Next_App_PN + 1;
         Server_Process_1RTT_Packet (Conns (Slot_Idx), Pool, Migrated_EP, Bad_Pkt, Ev, St, 2_160);
         Check ("RESET_STREAM changing final_size (5 -> 10) -> FINAL_SIZE_ERROR",
                St = Ok and then Ev.Got_Proto_Error and then Ev.Proto_Error = Err_Final_Size_Error);

         --  Local server bidi/uni stream allocation & STOP_SENDING -> queued RESET_STREAM
         Init (M_Srv, 4096, 1024);
         Configure_Limits (M_Srv, 4096, 4096, 1024, 1024, 1024, 8, 8, 8, 8);
         Open_Local_Stream (M_Srv, Pool, False, True, L_SID1, L_Idx, St);
         Open_Local_Stream (M_Srv, Pool, True,  True, L_SID2, L_Idx, St);
         Handle_Stop_Sending (M_Srv, Pool, L_SID1, 42, True, St);
         Next_Reset_Frame (M_Srv, Pool, R_Found, R_ID, R_Err, R_Fin);
         Check ("Open_Local_Stream allocates ID=1(bidi)/ID=3(uni) & STOP_SENDING queues RESET",
                L_SID1 = 1 and then L_SID2 = 3 and then R_Found
                and then R_ID = L_SID1 and then R_Err = 42);

         --  kqueue Wait_Readable & Receive_Nonblock event-driven transport test
         Bind (Loopback_V4_Addr, 14433, St);
         if St = Ok then
            Wait_Readable (Timeout_Ms => 1, Readable => Kq_Read, Status => St);
            Check ("kqueue Wait_Readable returns Timeout when socket idle",
                   not Kq_Read and then St = Timeout);
            Receive_Nonblock (Dummy_EP, Dummy_Pkt, Got_Pkt, St);
            Check ("Receive_Nonblock returns Got_Packet=False cleanly on empty UDP queue",
                   not Got_Pkt and then St = Ok);
            Close;
         else
            Check ("kqueue loopback Bind(14433) succeeded", False);
         end if;
      end;

      --  8. Full 0-RTT NewSessionTicket + PSK Resumption + Early Data + Anti-Replay Filter
      declare
         Tkt_Key    : constant Sparquic.AES_GCM.AES128_Key := [others => 16#55#];
         Tkt_IV     : constant Sparquic.AES_GCM.GCM_Nonce  := [others => 16#12#];
         Tkt_Pkt    : Datagram;
         Parsed_1   : Parsed_Short;
         F_I        : Frame_Info;
         F_C        : Natural;
         Tkt_Buf    : Ticket_Buffer;
         Tkt_Len    : Natural;
         Replay     : Early_Data_Replay_Filter;
         HS_Hash    : Sparquic.SHA256.SHA256_Digest;
         CH0_Buf    : Byte_Array (1 .. 1024) := [others => 0];
         CH0_Len    : Natural;
         Z0_Keys    : QUIC_Keys := Zero_Keys;
         I0_C, I0_S : QUIC_Keys := Zero_Keys;
         C0_Init    : Datagram;
         Z0_Frame   : Datagram_Buffer := [others => 0];
         Z0_FW      : Natural;
         Z0_Pkt     : Datagram;
         Conn_Z     : QUIC_Connection := Empty_Connection;
         Conn_R     : QUIC_Connection := Empty_Connection;
         HS_Z       : Handshake_Buffer := Empty_Handshake_Buffer;
         HS_R       : Handshake_Buffer := Empty_Handshake_Buffer;
         O_I, O_H1, O_H2, O_H3, O_H4 : Datagram;
         Z_Ev       : App_Packet_Events;
         Z_Len      : Natural;
         CF         : Byte_Array (1 .. 1024) := [others => 0];
         CF_W       : Natural;
         Z_DCID     : constant Connection_ID :=
           (Length => 8, Data => [16#D1#, 16#D2#, 16#D3#, 16#D4#, 16#D5#, 16#D6#, 16#D7#, 16#D8#, others => 0]);
         Z_SCID     : constant Connection_ID :=
           (Length => 8, Data => [16#C1#, 16#C2#, 16#C3#, 16#C4#, 16#C5#, 16#C6#, 16#C7#, 16#C8#, others => 0]);
         Z_Params   : Transport_Params := Default_Transport_Params;
         Early_Msg  : constant Byte_Array (1 .. 5) := [69, 65, 82, 76, 89]; -- "EARLY"
         Z_St       : Status_Code;
      begin
         Emit_New_Session_Ticket
           (Conns (Slot_Idx), Tkt_Key, Tkt_IV, 123_456, Tkt_Pkt, Z_St, Cur_Ms => 1_000);
         Parse_Protected_Short
           (Tkt_Pkt, 8, Cli_Conn.App_Server_Keys, Cli_Conn.Largest_App_PN,
            Cli_Conn.Has_Recv_App_PN, Parsed_1, Z_St);
         Decode_Frame (Parsed_1.Payload.Data, 1, Parsed_1.Payload.Length, F_I, F_C, Z_St);
         Decode_New_Session_Ticket
           (Parsed_1.Payload.Data, F_I.Data_Offset,
            F_I.Data_Offset + F_I.Data_Length - 1, Tkt_Buf, Tkt_Len, F_C, Z_St);
         Check ("Emit_New_Session_Ticket emits valid decryptable 0-RTT session ticket",
                Z_St = Ok and then F_I.Kind = Crypto_Frame and then Tkt_Len = 76);

         HS_Hash := Conns (Slot_Idx).Full_HS_Hash;
         Z_Params.Has_Initial_SCID := True;
         Z_Params.Initial_SCID     := Z_SCID;
         Encode_Client_Hello_0RTT
           (Client_Random    => Cli_Rand,
            Client_PubKey    => Alice_Pub,
            Params           => Z_Params,
            Ticket           => Tkt_Buf (1 .. Tkt_Len),
            Handshake_Secret => Conns (Slot_Idx).Handshake_Secret,
            Full_HS_Hash     => HS_Hash,
            Buf              => CH0_Buf,
            Offset           => 1,
            Written          => CH0_Len,
            Zero_RTT_Keys    => Z0_Keys,
            Status           => Z_St);
         Encode_Crypto (0, CH0_Buf (1 .. CH0_Len), CF, 1, CF_W, Z_St);
         Derive_Initial_Keys_Version (QUIC_Version_1, Z_DCID, I0_C, I0_S);
         Build_Protected_Initial
           (Z_DCID, Z_SCID, Empty_Token, 0, 2, CF (1 .. CF_W), I0_C, True, C0_Init, Z_St);

         Server_Accept_Initial_TLS13_0RTT
           (Conn            => Conn_Z,
            HS              => HS_Z,
            Client_Peer     => Client_EP,
            Server_CID      => Server_CID,
            Server_Secret   => Bob_Priv,
            Server_Random   => Srv_Rand,
            TLS_Cfg         => Default_Server_TLS_Config,
            Ticket_Key      => Tkt_Key,
            Replay          => Replay,
            In_Initial      => C0_Init,
            Out_Initial     => O_I,
            Out_Handshake   => O_H1,
            Out_Handshake_2 => O_H2,
            Out_Handshake_3 => O_H3,
            Out_Handshake_4 => O_H4,
            Status          => Z_St,
            Cur_Ms          => 15_000);
         Check ("Server_Accept_Initial_TLS13_0RTT verifies PSK binder & accepts early data",
                Z_St = Ok and then Conn_Z.Accepted_PSK
                and then Conn_Z.Accepted_Early_Data and then Conn_Z.Has_Zero_RTT_Keys);

         Encode_Stream (0, 0, True, Early_Msg, Z0_Frame, 1, Z0_FW, Z_St);
         Build_Protected_Zero_RTT
           (Z_DCID, Z_SCID, 0, 2, Z0_Frame (1 .. Z0_FW), Z0_Keys, Z0_Pkt, Z_St);
         Server_Process_Zero_RTT_Packet (Conn_Z, Pool, Client_EP, Z0_Pkt, Z_Ev, Z_Len, Z_St);
         Check ("Server_Process_Zero_RTT_Packet decrypts 0-RTT STREAM('EARLY') before handshake finishes",
                Z_St = Ok and then Z_Ev.Stream_Count = 1
                and then Matches_String (Z_Ev.Streams (1).Data, "EARLY"));

         --  Replaying the same ticket on ANOTHER worker shard must still reject 0-RTT!
         declare
            Replay_Shard2 : Early_Data_Replay_Filter;
            Conn_Exp      : QUIC_Connection := Empty_Connection;
            HS_Exp        : Handshake_Buffer := Empty_Handshake_Buffer;
            Conn_Dead     : QUIC_Connection := Empty_Connection;
            HS_Dead       : Handshake_Buffer := Empty_Handshake_Buffer;
            Tkt_IV2       : constant Sparquic.AES_GCM.GCM_Nonce := [1 => 99, others => 7];
            Tkt_Pkt2      : Datagram;
            Tkt_Buf2      : Ticket_Buffer;
            Tkt_Len2      : Natural;
            C0_Init2      : Datagram;
         begin
            Server_Accept_Initial_TLS13_0RTT
              (Conn            => Conn_R,
               HS              => HS_R,
               Client_Peer     => Client_EP,
               Server_CID      => Server_CID,
               Server_Secret   => Bob_Priv,
               Server_Random   => Srv_Rand,
               TLS_Cfg         => Default_Server_TLS_Config,
               Ticket_Key      => Tkt_Key,
               Replay          => Replay_Shard2,
               In_Initial      => C0_Init,
               Out_Initial     => O_I,
               Out_Handshake   => O_H1,
               Out_Handshake_2 => O_H2,
               Out_Handshake_3 => O_H3,
               Out_Handshake_4 => O_H4,
               Status          => Z_St,
               Cur_Ms          => 15_050);
            Check ("Cross-shard 0-RTT strike register rejects replayed ticket across shards",
                   Z_St = Ok and then Conn_R.Accepted_PSK and then not Conn_R.Accepted_Early_Data);

            --  Fresh distinct ticket tested past 60s 0-RTT freshness window & past 3600s PSK lifetime
            Emit_New_Session_Ticket
              (Conns (Slot_Idx), Tkt_Key, Tkt_IV2, 654_321, Tkt_Pkt2, Z_St, Cur_Ms => 2_000);
            Parse_Protected_Short
              (Tkt_Pkt2, 8, Cli_Conn.App_Server_Keys, Cli_Conn.Largest_App_PN,
               Cli_Conn.Has_Recv_App_PN, Parsed_1, Z_St);
            Decode_Frame (Parsed_1.Payload.Data, 1, Parsed_1.Payload.Length, F_I, F_C, Z_St);
            Decode_New_Session_Ticket
              (Parsed_1.Payload.Data, F_I.Data_Offset,
               F_I.Data_Offset + F_I.Data_Length - 1, Tkt_Buf2, Tkt_Len2, F_C, Z_St);
            Encode_Client_Hello_0RTT
              (Cli_Rand, Alice_Pub, Z_Params, Tkt_Buf2 (1 .. Tkt_Len2),
               Conns (Slot_Idx).Handshake_Secret, HS_Hash, CH0_Buf, 1, CH0_Len, Z0_Keys, Z_St);
            Encode_Crypto (0, CH0_Buf (1 .. CH0_Len), CF, 1, CF_W, Z_St);
            Build_Protected_Initial
              (Z_DCID, Z_SCID, Empty_Token, 0, 2, CF (1 .. CF_W), I0_C, True, C0_Init2, Z_St);

            Server_Accept_Initial_TLS13_0RTT
              (Conn_Exp, HS_Exp, Client_EP, Server_CID, Bob_Priv, Srv_Rand,
               Default_Server_TLS_Config, Tkt_Key, Replay, C0_Init2,
               O_I, O_H1, O_H2, O_H3, O_H4, Z_St, Cur_Ms => 70_000);
            Check ("0-RTT ticket freshness rejects early_data past 60s window while allowing 1-RTT PSK",
                   Z_St = Ok and then Conn_Exp.Accepted_PSK and then not Conn_Exp.Accepted_Early_Data);

            Server_Accept_Initial_TLS13_0RTT
              (Conn_Dead, HS_Dead, Client_EP, Server_CID, Bob_Priv, Srv_Rand,
               Default_Server_TLS_Config, Tkt_Key, Replay, C0_Init2,
               O_I, O_H1, O_H2, O_H3, O_H4, Z_St, Cur_Ms => 3_610_000);
            Check ("PSK ticket lifetime rejects expired tickets past 3600s",
                   Z_St = Ok and then not Conn_Dead.Accepted_PSK
                   and then not Conn_Dead.Accepted_Early_Data);
         end;
      end;

      --  9. Phase 2 Extensions: RFC 9221 DATAGRAM, RFC 9287 GREASE QUIC Bit,
      --     RFC 9000 Spin Bit reflection, Multi-CID Pool (4 CIDs), STOP_SENDING TX,
      --     and Automatic MAX_STREAMS replenishment.
      declare
         DG_Msg      : constant Byte_Array (1 .. 10) :=
           [68, 65, 84, 65, 71, 82, 65, 77, 33, 33]; -- "DATAGRAM!!"
         DG_Pkt      : Datagram;
         DG_Ev       : App_Packet_Events;
         Grease_Pkt  : Datagram;
         Grease_Ev   : App_Packet_Events;
         Spin_Parsed : Parsed_Short;
         CID2        : constant Connection_ID :=
           (Length => 8, Data => [16#21#, 16#22#, 16#23#, 16#24#, 16#25#, 16#26#, 16#27#, 16#28#, others => 0]);
         CID3        : constant Connection_ID :=
           (Length => 8, Data => [16#31#, 16#32#, 16#33#, 16#34#, 16#35#, 16#36#, 16#37#, 16#38#, others => 0]);
         R_Sec       : constant Byte_Array (1 .. 16) := [others => 16#77#];
         CID_Pkt     : Datagram;
         SS_Pkt      : Datagram;
         F_SS        : Frame_Info;
         F_SS_C      : Natural;
         Found2, Found3 : Boolean;
         Idx2, Idx3  : Conn_Index;
         TP_In       : Transport_Params := Default_Transport_Params;
         TP_Out      : Transport_Params;
         TP_Buf      : Byte_Array (1 .. 256) := [others => 0];
         TP_W        : Natural;
         P2_St       : Status_Code;
         Need_Bi, Need_Uni : Boolean;
         Bi_Max, Uni_Max   : VarInt_Value;
         S_Tmp_Idx   : Stream_Index;
      begin
         --  TP roundtrip for max_datagram_frame_size (0x20) + grease_quic_bit (0x2AB2)
         TP_In.Max_Datagram_Frame_Size := 1200;
         TP_In.Grease_QUIC_Bit         := True;
         Encode_Transport_Params (TP_In, TP_Buf, 1, TP_W, P2_St);
         Decode_Transport_Params (TP_Buf, 1, TP_W, TP_Out, P2_St);
         Check ("RFC 9221/9287: Transport Parameters encode/decode max_datagram_frame_size & grease_quic_bit",
                P2_St = Ok and then TP_Out.Max_Datagram_Frame_Size = 1200 and then TP_Out.Grease_QUIC_Bit);

         --  RFC 9221 DATAGRAM 1-RTT round-trip
         Cli_Conn.Peer_Params.Max_Datagram_Frame_Size := 1200;
         Conns (Slot_Idx).Local_Params.Max_Datagram_Frame_Size := 1200;
         Conns (Slot_Idx).Local_Params.Grease_QUIC_Bit := True;
         Cli_Conn.Remote_CID := Server_CID;
         Send_App_Datagram (Cli_Conn, DG_Msg, DG_Pkt, P2_St);
         Server_Process_1RTT_Packet (Conns (Slot_Idx), Pool, Migrated_EP, DG_Pkt, DG_Ev, P2_St);
         Check ("RFC 9221: 1-RTT DATAGRAM frame round-trip delivers exact payload",
                P2_St = Ok and then DG_Ev.Has_Datagram
                and then Matches_String (DG_Ev.Datagram_Data, "DATAGRAM!!"));

         --  RFC 9287 Greased fixed bit (0x40 cleared) + Spin Bit reflection
         declare
            Ping_B : constant Byte_Array (1 .. 1) := [16#01#];
         begin
            Build_Protected_Short
              (DCID             => Server_CID,
               Spin_Bit         => True,
               Key_Phase        => Cli_Conn.Current_Key_Phase,
               PN               => Cli_Conn.Next_App_PN,
               PN_Len           => 2,
               Plain_Frames     => Ping_B,
               Keys             => Cli_Conn.App_Client_Keys,
               Out_Packet       => Grease_Pkt,
               Status           => P2_St,
               Grease_Fixed_Bit => True);
            Cli_Conn.Next_App_PN := Cli_Conn.Next_App_PN + 1;
            Server_Process_1RTT_Packet (Conns (Slot_Idx), Pool, Migrated_EP, Grease_Pkt, Grease_Ev, P2_St);
            Check ("RFC 9287: Server accepts 1-RTT packet with greased (0) fixed bit & captures Spin=True",
                   P2_St = Ok and then (Grease_Pkt.Data (1) and 16#40#) = 0
                   and then Conns (Slot_Idx).Last_Rx_Spin_Bit);

            Send_Stop_Sending_1RTT (Conns (Slot_Idx), 0, 16#42#, SS_Pkt, P2_St);
            Parse_Protected_Short
              (SS_Pkt, Client_CID.Length, Cli_Conn.App_Server_Keys,
               Cli_Conn.Largest_App_PN, Cli_Conn.Has_Recv_App_PN, Spin_Parsed, P2_St);
            Decode_Frame (Spin_Parsed.Payload.Data, 1, Spin_Parsed.Payload.Length, F_SS, F_SS_C, P2_St);
            Check ("RFC 9000: Server reflects Spin=True and encodes valid STOP_SENDING(0, 0x42)",
                   P2_St = Ok and then Spin_Parsed.Header.Spin_Bit
                   and then F_SS.Kind = Stop_Sending_Frame
                   and then F_SS.Stream_ID = 0 and then F_SS.Error_Code = 16#42#);
         end;

         --  Multi-CID Pool (issue CID2 + CID3 -> 4 active local CIDs total)
         Issue_New_Local_CID (Conns (Slot_Idx), CID2, R_Sec, CID_Pkt, P2_St);
         Issue_New_Local_CID (Conns (Slot_Idx), CID3, R_Sec, CID_Pkt, P2_St);
         Register_Alt_CID (Table, Slot_Idx, CID2);
         Register_Alt_CID (Table, Slot_Idx, CID3);
         Find_By_Local_CID_Any (Table, Conns, CID2, Found2, Idx2);
         Find_By_Local_CID_Any (Table, Conns, CID3, Found3, Idx3);
         Check ("Multi-CID Pool: Connection routes 4 concurrent active Local CIDs",
                P2_St = Ok and then Found2 and then Idx2 = Slot_Idx
                and then Found3 and then Idx3 = Slot_Idx);

         --  Automatic MAX_STREAMS replenishment after 8 peer bidi streams close
         declare
            SM_Auto : Stream_Manager;
            Empty_D : constant Byte_Array (1 .. 1) := [65];
         begin
            Init (SM_Auto, Conn_Limit => 1_000_000, Stream_Limit => 65_536);
            for K in 0 .. 7 loop
               Receive_Data
                 (SM_Auto, Pool, VarInt_Value (K * 4), 0, Empty_D, True, S_Tmp_Idx, P2_St, Is_Server => True);
               Write_Send (SM_Auto, Pool, S_Tmp_Idx, Empty_D, True, P2_St);
            end loop;
            Consume_Stream_Limit_Updates (SM_Auto, Need_Bi, Bi_Max, Need_Uni, Uni_Max);
            Check ("RFC 9000: Automatic MAX_STREAMS replenishment raises bidi limit after 8 closed streams",
                   Need_Bi and then Bi_Max = U64 (Sparquic.Stream.Max_Streams) + 8
                   and then not Need_Uni);
            Release_All_Buffers (SM_Auto, Pool);
         end;

         --  Certificate Purpose Enforcement, Multi-Cert TLS 1.3 Chains, RNG & Global Metrics
         declare
            Zero_H    : constant Sparquic.SHA256.SHA256_Digest := Sparquic.SHA256.Zero_Digest;
            Srv_CV_In : constant Cert_Verify_Input := Build_Cert_Verify_Input (Zero_H);
            Cli_CV_In : constant Cert_Verify_Input := Build_Client_Cert_Verify_Input (Zero_H);
            Srv_Sig   : constant Sparquic.Ed25519.Ed25519_Signature :=
              Sparquic.Ed25519.Sign (Server_Ed25519_Seed, Srv_CV_In);
            Cli_Sig   : constant Sparquic.Ed25519.Ed25519_Signature :=
              Sparquic.Ed25519.Sign (Server_Ed25519_Seed, Cli_CV_In);
            No_Host    : constant Byte_Array (1 .. 0) := [others => 0];
            Local_Host : constant Byte_Array (1 .. 9) :=
              [Character'Pos ('l'), Character'Pos ('o'), Character'Pos ('c'),
               Character'Pos ('a'), Character'Pos ('l'), Character'Pos ('h'),
               Character'Pos ('o'), Character'Pos ('s'), Character'Pos ('t')];
            IP4_Host   : constant Byte_Array (1 .. 9) :=
              [Character'Pos ('1'), Character'Pos ('2'), Character'Pos ('7'),
               Character'Pos ('.'), Character'Pos ('0'), Character'Pos ('.'),
               Character'Pos ('0'), Character'Pos ('.'), Character'Pos ('1')];
            IP6_Host   : constant Byte_Array (1 .. 3) :=
              [Character'Pos (':'), Character'Pos (':'), Character'Pos ('1')];
            Wrong_Host : constant Byte_Array (1 .. 13) :=
              [Character'Pos ('o'), Character'Pos ('t'), Character'Pos ('h'),
               Character'Pos ('e'), Character'Pos ('r'), Character'Pos ('.'),
               Character'Pos ('e'), Character'Pos ('x'), Character'Pos ('a'),
               Character'Pos ('m'), Character'Pos ('p'), Character'Pos ('l'),
               Character'Pos ('e')];
            Bad_Seed   : Byte_Array (1 .. 32) := Server_Ed25519_Seed;
            Dummy_RSA  : constant Byte_Array (1 .. 1) := [1 => 0];
            App_CC_Buf : Byte_Array (1 .. 16) := [others => 0];
            App_CC_W   : Natural;
            Chain_DER  : Byte_Array (1 .. Server_Cert_DER'Length + Server_P256_Cert_DER'Length);
            OCSP_Stub  : constant Byte_Array (1 .. 12) := [others => 16#30#];
            Flight_B   : Byte_Array (1 .. 2048) := [others => 0];
            Cert_W     : Natural;
            OCSP_W     : Natural;
            CV_W       : Natural;
            Dec_CMsg   : Natural;
            Dec_LOff   : Positive;
            Dec_LLen   : Natural;
            Dec_CVMsg  : Natural;
            Dec_Alg    : U16;
            Dec_SOff   : Positive;
            Dec_SLen   : Natural;
            Dec_Cons   : Natural;
            St_C       : Status_Code;
            Rng_B      : Byte_Array (1 .. 32);
            Rng_St     : Status_Code;
            M_Rx, M_Tx, M_Hs, M_Act, M_Ret, M_Vn, M_Rst, M_Rep, M_Ku, M_Pto, M_Err : U64;
         begin
            --  1. Server_Cert_DER has serverAuth EKU + SANs (localhost, 127.0.0.1, ::1):
            --     accepted with matching DNS/IP identity, REJECTED with empty or wrong host!
            Check ("X.509 purpose+SAN: serverAuth cert accepted for DNS:localhost, IP:127.0.0.1, IP:::1",
                   Verify_Server_Cert_And_Sig
                     (Server_Cert_DER, Server_Cert_DER, Local_Host, Sig_Ed25519, Srv_CV_In, Srv_Sig)
                   and then Verify_Server_Cert_And_Sig
                     (Server_Cert_DER, Server_Cert_DER, IP4_Host, Sig_Ed25519, Srv_CV_In, Srv_Sig)
                   and then Verify_Server_Cert_And_Sig
                     (Server_Cert_DER, Server_Cert_DER, IP6_Host, Sig_Ed25519, Srv_CV_In, Srv_Sig));
            Check ("X.509 hostname fail-closed: empty host and 'other.example' REJECTED",
                   not Verify_Server_Cert_And_Sig
                     (Server_Cert_DER, Server_Cert_DER, No_Host, Sig_Ed25519, Srv_CV_In, Srv_Sig)
                   and then not Verify_Server_Cert_And_Sig
                     (Server_Cert_DER, Server_Cert_DER, Wrong_Host, Sig_Ed25519, Srv_CV_In, Srv_Sig));
            Check ("X.509 purpose: serverAuth-only cert REJECTED by mTLS Verify_Client_Cert_And_Sig (pinned)",
                   not Verify_Client_Cert_And_Sig
                     (Server_Cert_DER, Server_Cert_DER, Sig_Ed25519, Cli_CV_In, Cli_Sig));

            --  2. Multi-certificate chain encoding & leaf-only key-type inspection
            Chain_DER (1 .. Server_Cert_DER'Length) := Server_Cert_DER;
            Chain_DER (Server_Cert_DER'Length + 1 .. Chain_DER'Last) := Server_P256_Cert_DER;

            Check ("Chain leaf OID check ignores intermediate P-256 cert when leaf is Ed25519",
                   not Cert_Is_ECDSA_P256 (Chain_DER) and then not Cert_Is_RSA (Chain_DER));

            Encode_Certificate (Chain_DER, Flight_B, 1, Cert_W, St_C);
            Check ("Encode_Certificate emits 2 separate TLS 1.3 CertificateEntry records for 2-cert chain",
                   St_C = Ok and then Cert_W = 8 + 5 * 2 + Chain_DER'Length);

            Encode_Certificate_Verify (Srv_Sig, Flight_B, 1 + Cert_W, CV_W, St_C);
            Decode_Client_Cert_Flight
              (Flight_B, 1, Cert_W + CV_W,
               Dec_CMsg, Dec_LOff, Dec_LLen, Dec_CVMsg, Dec_Alg, Dec_SOff, Dec_SLen, Dec_Cons, St_C);
            Check ("Decode_Client_Cert_Flight parses multi-entry Certificate chain + CertificateVerify",
                   St_C = Ok
                   and then Dec_CMsg = Cert_W
                   and then Dec_LLen = Server_Cert_DER'Length
                   and then Dec_Cons = Cert_W + CV_W);

            Check ("Verify_Server_Cert_And_Sig accepts full 2-entry TLS Certificate message with localhost",
                   Verify_Server_Cert_And_Sig
                     (Server_Cert_DER, Flight_B (1 .. Cert_W), Local_Host,
                      Sig_Ed25519, Srv_CV_In, Flight_B (Dec_SOff .. Dec_SOff + Dec_SLen - 1)));
            Check ("Verify_Client_Cert_And_Sig rejects serverAuth 2-entry TLS Certificate message",
                   not Verify_Client_Cert_And_Sig
                     (Server_Cert_DER, Flight_B (1 .. Cert_W),
                      Sig_Ed25519, Cli_CV_In, Cli_Sig));

            --  2b. Cryptographic Cert/Key Pair & Chain-Linkage Validation (startup + SIGHUP defense)
            Bad_Seed (1) := Bad_Seed (1) xor 16#FF#;
            Check ("Validate_Server_Cert_And_Key accepts matching Ed25519 & P-256 pairs",
                   Validate_Server_Cert_And_Key
                     (Server_Cert_DER, 1, Server_Ed25519_Seed, Dummy_RSA, 0)
                   and then Validate_Server_Cert_And_Key
                     (Server_P256_Cert_DER, 2, Server_P256_PrivKey, Dummy_RSA, 0));
            Check ("Validate_Server_Cert_And_Key rejects mismatched keys, wrong key kind & unlinked chains",
                   not Validate_Server_Cert_And_Key
                     (Server_Cert_DER, 1, Bad_Seed, Dummy_RSA, 0)
                   and then not Validate_Server_Cert_And_Key
                     (Server_P256_Cert_DER, 2, Server_Ed25519_Seed, Dummy_RSA, 0)
                   and then not Validate_Server_Cert_And_Key
                     (Server_Cert_DER, 2, Server_P256_PrivKey, Dummy_RSA, 0)
                   and then not Validate_Server_Cert_And_Key
                     (Chain_DER, 1, Server_Ed25519_Seed, Dummy_RSA, 0));

            Encode_App_Connection_Close (16#010E#, App_CC_Buf, 1, App_CC_W, St_C);
            Check ("Encode_App_Connection_Close emits RFC 9000 0x1D frame for H3_MESSAGE_ERROR (0x010E)",
                   St_C = Ok and then App_CC_W = 4
                   and then App_CC_Buf (1) = 16#1D#
                   and then App_CC_Buf (2) = 16#41#
                   and then App_CC_Buf (3) = 16#0E#
                   and then App_CC_Buf (4) = 0);

            Encode_Certificate_With_OCSP (Chain_DER, True, OCSP_Stub, Flight_B, 1, OCSP_W, St_C);
            Check ("Encode_Certificate_With_OCSP staples OCSP on leaf only in 2-cert chain",
                   St_C = Ok and then OCSP_W = 8 + 5 * 2 + Chain_DER'Length + 8 + OCSP_Stub'Length);

            --  3. RNG EINTR retry vs permanent-failure fail-closed classifier
            Random_Bytes_OS (Rng_B, Rng_St);
            Check ("OS CSPRNG: EINTR=4 retries (0) while permanent errors/EOF fail closed (-1)",
                   Rng_St = Ok
                   and then Classify_RNG_Result (32, 0) = 1
                   and then Classify_RNG_Result (-1, 4) = 0
                   and then Classify_RNG_Result (-1, 5) = -1
                   and then Classify_RNG_Result (-1, 22) = -1
                   and then Classify_RNG_Result (0, 0) = -1);

            --  4. Cross-shard /metrics atomic aggregator
            Reset_Shard_Metrics (1, 4);
            Publish_Shard_Metrics (1, 10, 20, 3, 2, 1, 0, 0, 1, 2, 3, 0);
            Publish_Shard_Metrics (2, 15, 25, 4, 3, 0, 1, 0, 0, 1, 1, 1);
            Publish_Shard_Metrics (3, 20, 30, 5, 1, 2, 0, 1, 2, 0, 0, 0);
            Publish_Shard_Metrics (4,  5, 10, 2, 1, 0, 0, 0, 0, 1, 2, 0);
            Get_Global_Metrics_Totals
              (4, M_Rx, M_Tx, M_Hs, M_Act, M_Ret, M_Vn, M_Rst, M_Rep, M_Ku, M_Pto, M_Err);
            Check ("Cross-shard /metrics aggregator sums counters accurately across 4 shards",
                   M_Rx = 50 and then M_Tx = 85 and then M_Hs = 14 and then M_Act = 7
                   and then M_Ret = 3 and then M_Vn = 1 and then M_Rst = 1
                   and then M_Rep = 3 and then M_Ku = 4 and then M_Pto = 6 and then M_Err = 1);
         end;

         --  11. RFC 9000 §13.1 / §19.3.1 Encrypted Unsent-ACK Rejection Suite
         --      (1-RTT + Key-Update + Handshake + Initial spaces)
         declare
            Cli_A      : QUIC_Connection := Empty_Connection;
            Srv_A      : QUIC_Connection := Empty_Connection;
            CHS_A      : Handshake_Buffer := Empty_Handshake_Buffer;
            SHS_A      : Handshake_Buffer := Empty_Handshake_Buffer;
            CI_Pkt     : Datagram;
            SI_Pkt     : Datagram;
            SH_Pkt     : Datagram;
            CH_Pkt     : Datagram;
            Out_Pkt0   : Datagram;
            Bad_1RTT   : Datagram;
            Bad_KU_Pkt : Datagram;
            Good_1RTT  : Datagram;
            Frm_Buf    : Byte_Array (1 .. 128) := [others => 0];
            Frm_W      : Natural;
            Sent_0     : Boolean;
            Incl_Ack   : Boolean := False;
            St_A       : Status_Code;
            Ev_A       : App_Packet_Events;
            Saved_BIF  : U64;
            Saved_Phase : Boolean;
            Payload_9  : constant Byte_Array (1 .. 9) := [1, 2, 3, 4, 5, 6, 7, 8, 9];
         begin
            Init_Pool (Pool);
            Client_Start_Handshake
              (Cli_A, CHS_A, Server_EP, Client_CID, Init_DCID, Alice_Priv, Cli_Rand, CI_Pkt, St_A);
            Server_Accept_Initial
              (Srv_A, SHS_A, Client_EP, Server_CID, Bob_Priv, Srv_Rand, CI_Pkt, SI_Pkt, SH_Pkt, St_A);
            Client_Process_Server_Initial (Cli_A, CHS_A, SI_Pkt, St_A);
            Client_Process_Server_Handshake (Cli_A, CHS_A, SH_Pkt, CH_Pkt, St_A);
            Server_Process_Client_Handshake (Srv_A, SHS_A, Client_EP, CH_Pkt, St_A);
            Check ("Unsent-ACK setup: clean 1-RTT session established with zero app packets sent",
                   St_A = Ok and then Srv_A.State = QUIC_Established and then Srv_A.Next_App_PN = 0);

            --  Queue outbound stream data and send ONLY packet 0 (Next_App_PN becomes 1)
            Queue_App_Stream (Srv_A, Pool, 0, Payload_9, True, St_A);
            Flush_Next_App_Tx (Srv_A, Pool, Incl_Ack, 100, Out_Pkt0, Sent_0);
            Saved_BIF   := Srv_A.Rec.Bytes_In_Flight;
            Saved_Phase := Srv_A.Current_Key_Phase;
            Srv_A.Key_Update_Pending := True;
            Srv_A.Key_Update_Min_PN  := 1;
            Check ("Unsent-ACK setup: only server 1-RTT packet 0 is in flight",
                   Sent_0 and then Srv_A.Next_App_PN = 1
                   and then Srv_A.Rec.In_Flight_Count = 1
                   and then Saved_BIF > 0);

            --  11a. Authenticated 1-RTT packet acknowledging packet 1,000,000 when only 0 was sent
            Encode_Ack (1_000_000, 0, 1_000_000, Frm_Buf, 1, Frm_W, St_A);
            Build_Protected_Short
              (DCID         => Server_CID,
               Spin_Bit     => False,
               Key_Phase    => Cli_A.Current_Key_Phase,
               PN           => 0,
               PN_Len       => 2,
               Plain_Frames => Frm_Buf (1 .. Frm_W),
               Keys         => Cli_A.App_Client_Keys,
               Out_Packet   => Bad_1RTT,
               Status       => St_A);
            Server_Process_1RTT_Packet (Srv_A, Pool, Client_EP, Bad_1RTT, Ev_A, St_A, Now_Ms => 120);
            Check ("Encrypted 1-RTT ACK for unsent packet 1,000,000 rejected with PROTOCOL_VIOLATION (0x0A)",
                   St_A = Ok
                   and then Ev_A.Got_Proto_Error
                   and then Ev_A.Proto_Error = Err_Protocol_Violation);
            Check ("Encrypted 1-RTT unsent ACK leaves packet 0 in flight and Key_Update_Pending intact",
                   Srv_A.Rec.In_Flight_Count = 1
                   and then Srv_A.Rec.Bytes_In_Flight = Saved_BIF
                   and then Srv_A.Rec.Largest_Acked = 0
                   and then Srv_A.Key_Update_Pending);

            --  11b. Key-Updated authenticated 1-RTT packet carrying unsent ACK 1,000,000:
            --       must NOT mutate key-update state OR recovery state!
            Srv_A.Key_Update_Pending := False;
            Build_Protected_Short
              (DCID         => Server_CID,
               Spin_Bit     => False,
               Key_Phase    => not Cli_A.Current_Key_Phase,
               PN           => 1,
               PN_Len       => 2,
               Plain_Frames => Frm_Buf (1 .. Frm_W),
               Keys         => Cli_A.App_Client_Next_Keys,
               Out_Packet   => Bad_KU_Pkt,
               Status       => St_A);
            Server_Process_1RTT_Packet (Srv_A, Pool, Client_EP, Bad_KU_Pkt, Ev_A, St_A, Now_Ms => 130);
            Check ("Encrypted Key-Update 1-RTT packet with unsent ACK rejected without mutating keys or recovery",
                   St_A = Ok
                   and then Ev_A.Got_Proto_Error
                   and then Ev_A.Proto_Error = Err_Protocol_Violation
                   and then not Ev_A.Key_Updated
                   and then Srv_A.Current_Key_Phase = Saved_Phase
                   and then not Srv_A.Key_Update_Pending
                   and then Srv_A.Rec.In_Flight_Count = 1
                   and then Srv_A.Rec.Bytes_In_Flight = Saved_BIF);

            --  11c. Valid authenticated 1-RTT ACK for packet 0 still succeeds and clears in-flight packet 0
            Encode_Ack (0, 0, 0, Frm_Buf, 1, Frm_W, St_A);
            Build_Protected_Short
              (DCID         => Server_CID,
               Spin_Bit     => False,
               Key_Phase    => Cli_A.Current_Key_Phase,
               PN           => 2,
               PN_Len       => 2,
               Plain_Frames => Frm_Buf (1 .. Frm_W),
               Keys         => Cli_A.App_Client_Keys,
               Out_Packet   => Good_1RTT,
               Status       => St_A);
            Server_Process_1RTT_Packet (Srv_A, Pool, Client_EP, Good_1RTT, Ev_A, St_A, Now_Ms => 140);
            Check ("Valid encrypted 1-RTT ACK for sent packet 0 succeeds and retires packet 0 from flight",
                   St_A = Ok
                   and then not Ev_A.Got_Proto_Error
                   and then Srv_A.Rec.In_Flight_Count = 0
                   and then Srv_A.Rec.Bytes_In_Flight = 0);

            --  11d. Handshake & Initial unsent ACKs rejected with CONNECTION_CLOSE(PROTOCOL_VIOLATION)
            declare
               Cli_H    : QUIC_Connection := Empty_Connection;
               Srv_H    : QUIC_Connection := Empty_Connection;
               CHS_H    : Handshake_Buffer := Empty_Handshake_Buffer;
               SHS_H    : Handshake_Buffer := Empty_Handshake_Buffer;
               Srv_I    : QUIC_Connection := Empty_Connection;
               SHS_I    : Handshake_Buffer := Empty_Handshake_Buffer;
               P_Init   : Parsed_Initial;
               Init_C   : QUIC_Keys;
               Init_S   : QUIC_Keys;
               Bad_Init : Datagram;
               Bad_HS   : Datagram;
               Out_HSA  : Datagram;
               Out_Done : Datagram;
               OI, OH1, OH2, OH3, OH4 : Datagram;
               Cons_B   : Natural;
               Mix_Buf  : Byte_Array (1 .. 1400) := [others => 0];
               Ack_W    : Natural;
            begin
               Client_Start_Handshake
                 (Cli_H, CHS_H, Server_EP, Client_CID, Init_DCID, Alice_Priv, Cli_Rand, CI_Pkt, St_A);
               --  Inject ACK(0) into client's very first Initial before server has sent any Initial!
               Derive_Initial_Keys (Init_DCID, Init_C, Init_S);
               Parse_Protected_Initial (CI_Pkt, Init_C, 0, False, P_Init, St_A);
               Encode_Ack (0, 0, 0, Mix_Buf, 1, Ack_W, St_A);
               for K in 1 .. Natural'Min (900, P_Init.Payload.Length) loop
                  Mix_Buf (Ack_W + K) := P_Init.Payload.Data (K);
               end loop;
               Build_Protected_Initial
                 (Init_DCID, Client_CID, Empty_Token, 1, 2,
                  Mix_Buf (1 .. Ack_W + Natural'Min (900, P_Init.Payload.Length)),
                  Init_C, True, Bad_Init, St_A);
               Server_Accept_Initial_TLS13
                 (Srv_I, SHS_I, Client_EP, Server_CID, Bob_Priv, Srv_Rand,
                  Default_Server_TLS_Config, Bad_Init,
                  OI, OH1, OH2, OH3, OH4, St_A);
               Check ("Encrypted Initial packet carrying ACK before server Initial rejected with CONNECTION_CLOSE",
                      St_A /= Ok and then not Srv_I.Active and then OI.Length > 0);

               --  Handshake packet carrying CRYPTO(Finished) + trailing ACK(999) when Next_HS_PN = 1
               Server_Accept_Initial
                 (Srv_H, SHS_H, Client_EP, Server_CID, Bob_Priv, Srv_Rand, CI_Pkt, SI_Pkt, SH_Pkt, St_A);
               Client_Process_Server_Initial (Cli_H, CHS_H, SI_Pkt, St_A);
               Client_Process_Server_Handshake (Cli_H, CHS_H, SH_Pkt, CH_Pkt, St_A);
               declare
                  P_HS : Parsed_Handshake;
               begin
                  Parse_Protected_Handshake (CH_Pkt, Srv_H.HS_Client_Keys, 0, False, P_HS, St_A);
                  for K in 1 .. P_HS.Payload.Length loop
                     Mix_Buf (K) := P_HS.Payload.Data (K);
                  end loop;
                  Encode_Ack (999, 0, 0, Mix_Buf, P_HS.Payload.Length + 1, Ack_W, St_A);
                  Build_Protected_Handshake
                    (Server_CID, Client_CID, 1, 2,
                     Mix_Buf (1 .. P_HS.Payload.Length + Ack_W),
                     Cli_H.HS_Client_Keys, Bad_HS, St_A);
               end;
               Server_Process_Client_Handshake_Ex
                 (Srv_H, SHS_H, Client_EP, Bad_HS, Out_HSA, Out_Done, Cons_B, St_A);
               Check ("Encrypted Handshake packet with Finished + trailing unsent ACK(999) rejected",
                      St_A = Invalid_Header
                      and then Srv_H.State = QUIC_Handshake
                      and then Out_HSA.Length > 0
                      and then Out_Done.Length = 0);
            end;
         end;
      end;
   end Run;

end Test_QUIC_Handshake;
