pragma SPARK_Mode (On);

with Sparquic.Types;           use Sparquic.Types;
with Sparquic.VarInt;          use Sparquic.VarInt;
with Sparquic.Header;          use Sparquic.Header;
with Sparquic.Packet_Number;   use Sparquic.Packet_Number;
with Sparquic.SHA256;          use Sparquic.SHA256;
with Sparquic.SHA512;
with Sparquic.X25519;          use Sparquic.X25519;
with Sparquic.Ed25519;         use Sparquic.Ed25519;
with Sparquic.ECDSA_P256;      use Sparquic.ECDSA_P256;
with Sparquic.AES_GCM;
with Sparquic.Crypto;          use Sparquic.Crypto;
with Sparquic.TLS13;           use Sparquic.TLS13;
with Sparquic.Stream;          use Sparquic.Stream;
with Sparquic.Recovery;         use Sparquic.Recovery;
with Sparquic.Protected_Packet; use Sparquic.Protected_Packet;
with Sparquic.Protocol_Config;  use Sparquic.Protocol_Config;
with Sparquic.App_Config;       use Sparquic.App_Config;
with Sparquic.CID_Hash;         use Sparquic.CID_Hash;

--  Pluggable QUIC module: Complete QUIC v1 + TLS 1.3 Connection State Machine
--  and Hash-Indexed CID-Routed Connection Table (supports IPv4/IPv6 migration,
--  TLS 1.3 Key Updates, anti-amplification, path validation, replay filtering,
--  RFC 9002 recovery/cwnd, OOO ClientHello reassembly, and secret zeroization).
package Sparquic.Connection is
   Max_Transcript_Size : constant := App_Max_Transcript_Size;
   Max_Connections     : constant := App_Max_Connections;

   subtype Transcript_Length is Natural range 0 .. Max_Transcript_Size;
   subtype Transcript_Buffer is Byte_Array (1 .. Max_Transcript_Size);
   subtype Conn_Index        is Positive range 1 .. Max_Connections;
   subtype Conn_Count        is Natural  range 0 .. Max_Connections;
   subtype Challenge_Bytes   is Byte_Array (1 .. 8);

   subtype Cert_Buffer is Byte_Array (1 .. App_Max_Cert_Size);

   --  Out-of-order Initial CRYPTO interval tracker (up to 4 fragments in any order).
   type Init_Range is record
      Active : Boolean;
      Lo     : Transcript_Length;
      Hi     : Transcript_Length;
   end record;

   Empty_Init_Range : constant Init_Range := (Active => False, Lo => 0, Hi => 0);
   type Init_Range_Array is array (1 .. 64) of Init_Range;

   subtype HRR_Prefix_Index  is Positive range 1 .. 160;
   subtype HRR_Prefix_Length is Natural  range 0 .. 160;
   subtype HRR_Prefix_Buffer is Byte_Array (HRR_Prefix_Index);

   --  Pooled transient TLS 1.3 handshake transcript & OOO Initial fragment buffer (~8.4 KB).
   --  Released immediately upon reaching QUIC_Established so idle/active connections pay 0 B.
   type Handshake_Buffer is record
      Init_Ranges        : Init_Range_Array;
      Server_Initial_Continuation : Datagram;
      Transcript         : Transcript_Buffer;
      Transcript_Len     : Transcript_Length;
      Max_Client_Init_PN : Packet_Number_Value;
      Init_PN_Window     : U64;
      HRR_Sent           : Boolean;
      HRR_CH1_End        : Transcript_Length;
      HRR_Prefix_Len     : HRR_Prefix_Length;
      HRR_Prefix         : HRR_Prefix_Buffer;
      HRR_Srv_Crypto_Off : Natural;
      Srv_Transcript_End : Transcript_Length;
      Cli_HS_Ranges      : Init_Range_Array;
   end record;

   Empty_Handshake_Buffer : constant Handshake_Buffer :=
     (Init_Ranges        => [others => Empty_Init_Range],
      Server_Initial_Continuation => Empty_Datagram,
      Transcript         => [others => 0],
      Transcript_Len     => 0,
      Max_Client_Init_PN => 0,
      Init_PN_Window     => 0,
      HRR_Sent           => False,
      HRR_CH1_End        => 0,
      HRR_Prefix_Len     => 0,
      HRR_Prefix         => [others => 0],
      HRR_Srv_Crypto_Off => 0,
      Srv_Transcript_End => 0,
      Cli_HS_Ranges      => [others => Empty_Init_Range]);

   procedure Zeroize_Handshake_Buffer (HS : in out Handshake_Buffer) with
     Post => HS.Transcript_Len = 0;

   subtype RSA_Key_Buffer is Byte_Array (1 .. 2600);
   subtype OCSP_Buffer    is Byte_Array (1 .. 1600);
   subtype CA_Cert_Buffer is Byte_Array (1 .. App_Max_Cert_Size);

   Max_SNI_Certs : constant := 4;
   subtype SNI_Cert_Index is Positive range 1 .. Max_SNI_Certs;
   subtype SNI_Cert_Slot  is Natural  range 0 .. Max_SNI_Certs;

   type SNI_Cert_Entry is record
      Active      : Boolean          := False;
      Host        : SNI_Host_Bytes   := Zero_SNI_Host;
      Host_Len    : SNI_Host_Length  := 0;
      Scheme      : Signature_Scheme := Scheme_Ed25519;
      Cert_DER    : Cert_Buffer      := [others => 0];
      Cert_Len    : Natural          := 0;
      Sign_Seed   : Ed25519_Seed     := Zero_Seed;
      RSA_Key_DER : RSA_Key_Buffer   := [others => 0];
      RSA_Key_Len : Natural          := 0;
   end record;

   Empty_SNI_Cert : constant SNI_Cert_Entry :=
     (Active      => False,
      Host        => Zero_SNI_Host,
      Host_Len    => 0,
      Scheme      => Scheme_Ed25519,
      Cert_DER    => [others => 0],
      Cert_Len    => 0,
      Sign_Seed   => Zero_Seed,
      RSA_Key_DER => [others => 0],
      RSA_Key_Len => 0);

   type SNI_Cert_Array is array (SNI_Cert_Index) of SNI_Cert_Entry;

   type Server_TLS_Config is record
      Require_Hybrid_KEX  : Boolean          := False;
      Scheme              : Signature_Scheme := Scheme_Ed25519;
      Cert_DER            : Cert_Buffer      := [others => 0];
      Cert_Len            : Natural          := 0;
      Sign_Seed           : Ed25519_Seed     := Zero_Seed;
      P256_Cert_DER       : Cert_Buffer      := [others => 0];
      P256_Cert_Len       : Natural          := 0;
      P256_PrivKey        : P256_Scalar      := Zero_P256_Scalar;
      RSA_Key_DER         : RSA_Key_Buffer   := [others => 0];
      RSA_Key_Len         : Natural          := 0;
      Has_OCSP            : Boolean          := False;
      OCSP_DER            : OCSP_Buffer      := [others => 0];
      OCSP_Len            : Natural          := 0;
      Require_Client_Auth : Boolean          := False;
      Client_CA_DER       : CA_Cert_Buffer   := [others => 0];
      Client_CA_Len       : Natural          := 0;
      SNI_Certs           : SNI_Cert_Array   := [others => Empty_SNI_Cert];
   end record;

   function Default_Server_TLS_Config return Server_TLS_Config with
     Post => Default_Server_TLS_Config'Result.Cert_Len = Server_Cert_DER'Length
       and then Default_Server_TLS_Config'Result.P256_Cert_Len = Server_P256_Cert_DER'Length;

   function Default_P256_Server_TLS_Config return Server_TLS_Config with
     Post => Default_P256_Server_TLS_Config'Result.Cert_Len = Server_P256_Cert_DER'Length
       and then Default_P256_Server_TLS_Config'Result.Scheme = Scheme_ECDSA_P256;

   Initial_Recovery : constant Recovery_Context := Sparquic.Recovery.Initial_Recovery;

   --  RFC 9000 Section 5.1: Multi-CID pool (primary Local_CID + up to 3 extra active CIDs = 4 total).
   subtype Extra_CID_Index is Sparquic.CID_Hash.Extra_CID_Index;

   type Local_CID_Slot is record
      Active : Boolean;
      Seq    : U64;
      CID    : Connection_ID;
   end record;

   Empty_CID_Slot : constant Local_CID_Slot :=
     (Active => False, Seq => 0, CID => Empty_CID);
   type Local_CID_Pool is array (Extra_CID_Index) of Local_CID_Slot;

   type QUIC_Connection is record
      Active                : Boolean;
      Tombstone             : Boolean;
      Is_Server             : Boolean;
      State                 : Session_State;
      Peer_Data             : Flat_Endpoint;
      Local_CID             : Connection_ID;
      Remote_CID            : Connection_ID;
      Local_Secret          : X25519_Key;
      Peer_Random           : Random_Bytes;
      Handshake_Secret      : SHA256_Digest;
      Handshake_Secret_384  : SHA512.SHA384_Digest;
      Init_Client_Keys      : QUIC_Keys;
      Init_Server_Keys      : QUIC_Keys;
      HS_Client_Keys        : QUIC_Keys;
      HS_Server_Keys        : QUIC_Keys;
      App_Client_Keys       : QUIC_Keys;
      App_Server_Keys       : QUIC_Keys;
      App_Client_Next_Keys  : QUIC_Keys;
      App_Server_Next_Keys  : QUIC_Keys;
      Current_Key_Phase     : Boolean;
      Key_Update_Pending    : Boolean;
      Key_Update_Min_PN     : U64;
      AEAD_Enc_Count        : U64;
      AEAD_Dec_Fail_Count   : U64;
      Local_Params          : Transport_Params;
      Peer_Params           : Transport_Params;
      Next_Init_PN          : Packet_Number_Value;
      Next_HS_PN            : Packet_Number_Value;
      Next_App_PN           : Packet_Number_Value;
      Has_Recv_HS_PN        : Boolean;
      Largest_HS_PN         : Packet_Number_Value;
      Has_Recv_App_PN       : Boolean;
      Largest_App_PN        : Packet_Number_Value;
      Recv_App_PN_Window    : U64;
      Negotiated_Proto      : Negotiated_ALPN;
      Negotiated_Cipher     : AEAD_Algorithm;
      Negotiated_Sig        : Signature_Scheme;
      Original_DCID         : Connection_ID;
      Has_Retry_SCID        : Boolean;
      Retry_SCID            : Connection_ID;
      Alt_CID               : Connection_ID;
      Has_Alt_CID           : Boolean;
      Extra_CIDs            : Local_CID_Pool;
      Issued_CID_Seq        : U64;
      Peer_CID_Count        : U64;
      Last_Rx_Spin_Bit      : Boolean;
      Server_Random         : Random_Bytes;
      --  RFC 9000 Section 8.1 & 9.3: 3x anti-amplification (handshake + unvalidated migration path)
      Address_Validated     : Boolean;
      Bytes_Received        : U64;
      Bytes_Sent            : U64;
      Unvalidated_Rx_Bytes  : U64;
      Unvalidated_Tx_Bytes  : U64;
      --  RFC 9000 Section 8.2 / 9: path validation on migration
      Has_Pending_Challenge : Boolean;
      Pending_Peer_Data     : Flat_Endpoint;
      Pending_Challenge     : Challenge_Bytes;
      --  Flow-control window replenishment + OOO reassembly & fresh-PN retransmit manager
      Total_Stream_Rx       : U64;
      Max_Data_Limit        : VarInt_Value;
      --  RFC 9002 Recovery, congestion window & PTO retransmission state
      Rec                   : Recovery_Context;
      Last_Activity_Ms      : U64;
      Last_HS_Sent_Ms       : U64;
      HS_Retries            : Natural;
      Draining_Until_Ms     : U64;
      --  Compact post-handshake transcript hash for NewSessionTicket (replaces 8 KB Transcript)
      Full_HS_Hash          : SHA256_Digest;
      Full_HS_Hash_384      : SHA512.SHA384_Digest;
      Has_Full_HS_Hash      : Boolean;
      Version               : U32;
      Accepted_PSK          : Boolean;
      Accepted_Early_Data   : Boolean;
      Has_Zero_RTT_Keys     : Boolean;
      Zero_RTT_Client_Keys  : QUIC_Keys;
      Zero_RTT_Early_Sec    : SHA256_Digest;
      Zero_RTT_Early_384    : SHA512.SHA384_Digest;
      Largest_Zero_RTT_PN   : Packet_Number_Value;
      Has_Recv_Zero_RTT_PN  : Boolean;
      ECN_ECT0_Rx           : U64;
      ECN_ECT1_Rx           : U64;
      ECN_CE_Rx             : U64;
      ECN_Capable_Tx        : Boolean;
      ECN_Validated         : Boolean;
      Current_PLPMTU        : Natural;
      MTU_Probe_Stage       : Natural;
      MTU_Probe_In_Flight   : Boolean;
      Pending_Flow_Blocked  : Boolean;
      Pending_Stm_Bidi_Blk  : Boolean;
      Pending_Stm_Uni_Blk   : Boolean;
      Client_Auth_Requested : Boolean;
      --  RFC 9000 Section 13.2.1: Delayed ACK coalescing state
      Ack_Eliciting_Rx      : Natural;
      First_Unacked_Ms      : U64;
      Streams               : Stream_Manager;
   end record;

   function Conn_Peer (Conn : QUIC_Connection) return Endpoint is
     (To_Endpoint (Conn.Peer_Data))
   with Inline;

   function Conn_Pending_Peer (Conn : QUIC_Connection) return Endpoint is
     (To_Endpoint (Conn.Pending_Peer_Data))
   with Inline;

   Empty_Connection : constant QUIC_Connection :=
     (Active                => False,
      Tombstone             => False,
      Is_Server             => False,
      State                 => Idle,
      Peer_Data             => Null_Flat_Endpoint,
      Local_CID             => Empty_CID,
      Remote_CID            => Empty_CID,
      Local_Secret          => Zero_Key,
      Peer_Random           => Zero_Random,
      Handshake_Secret      => Zero_Digest,
      Handshake_Secret_384  => SHA512.Zero_Digest_384,
      Init_Client_Keys      => Zero_Keys,
      Init_Server_Keys      => Zero_Keys,
      HS_Client_Keys        => Zero_Keys,
      HS_Server_Keys        => Zero_Keys,
      App_Client_Keys       => Zero_Keys,
      App_Server_Keys       => Zero_Keys,
      App_Client_Next_Keys  => Zero_Keys,
      App_Server_Next_Keys  => Zero_Keys,
      Current_Key_Phase     => False,
      Key_Update_Pending    => False,
      Key_Update_Min_PN     => 0,
      AEAD_Enc_Count        => 0,
      AEAD_Dec_Fail_Count   => 0,
      Local_Params          => Default_Transport_Params,
      Peer_Params           => Default_Transport_Params,
      Next_Init_PN          => 0,
      Next_HS_PN            => 0,
      Next_App_PN           => 0,
      Has_Recv_HS_PN        => False,
      Largest_HS_PN         => 0,
      Has_Recv_App_PN       => False,
      Largest_App_PN        => 0,
      Recv_App_PN_Window    => 0,
      Negotiated_Proto      => ALPN_None,
      Negotiated_Cipher     => AEAD_AES_128_GCM,
      Negotiated_Sig        => Scheme_Ed25519,
      Original_DCID         => Empty_CID,
      Has_Retry_SCID        => False,
      Retry_SCID            => Empty_CID,
      Alt_CID               => Empty_CID,
      Has_Alt_CID           => False,
      Extra_CIDs            => [others => Empty_CID_Slot],
      Issued_CID_Seq        => 0,
      Peer_CID_Count        => 1,
      Last_Rx_Spin_Bit      => False,
      Server_Random         => Zero_Random,
      Address_Validated     => False,
      Bytes_Received        => 0,
      Bytes_Sent            => 0,
      Unvalidated_Rx_Bytes  => 0,
      Unvalidated_Tx_Bytes  => 0,
      Has_Pending_Challenge => False,
      Pending_Peer_Data     => Null_Flat_Endpoint,
      Pending_Challenge     => [others => 0],
      Total_Stream_Rx       => 0,
      Max_Data_Limit        => Default_Server_App_Config.Initial_Max_Data,
      Rec                   => Initial_Recovery,
      Last_Activity_Ms      => 0,
      Last_HS_Sent_Ms       => 0,
      HS_Retries            => 0,
      Draining_Until_Ms     => 0,
      Full_HS_Hash          => Zero_Digest,
      Full_HS_Hash_384      => SHA512.Zero_Digest_384,
      Has_Full_HS_Hash      => False,
      Version               => QUIC_Version_1,
      Accepted_PSK          => False,
      Accepted_Early_Data   => False,
      Has_Zero_RTT_Keys     => False,
      Zero_RTT_Client_Keys  => Zero_Keys,
      Zero_RTT_Early_Sec    => Zero_Digest,
      Zero_RTT_Early_384    => SHA512.Zero_Digest_384,
      Largest_Zero_RTT_PN   => 0,
      Has_Recv_Zero_RTT_PN  => False,
      ECN_ECT0_Rx           => 0,
      ECN_ECT1_Rx           => 0,
      ECN_CE_Rx             => 0,
      ECN_Capable_Tx        => True,
      ECN_Validated         => False,
      Current_PLPMTU        => 1200,
      MTU_Probe_Stage       => 0,
      MTU_Probe_In_Flight   => False,
      Pending_Flow_Blocked  => False,
      Pending_Stm_Bidi_Blk  => False,
      Pending_Stm_Uni_Blk   => False,
      Client_Auth_Requested => False,
      Ack_Eliciting_Rx      => 0,
      First_Unacked_Ms      => 0,
      Streams               => Default_Stream_Manager);

   --  Logically zeroize all cryptographic secrets & state in a connection slot: every key
   --  epoch (Initial, Handshake, 1-RTT current/next, 0-RTT) becomes Zero_Keys.  This is a
   --  value-level guarantee only; it does not prove physical erasure of prior memory
   --  contents (compiler dead-store elimination, swap, or cache residues are out of scope).
   procedure Zeroize_Connection (Conn : out QUIC_Connection) with
     Global => null,
     Post   => Conn = Empty_Connection
       and then not Conn.Active
       and then Conn.Local_Secret = Zero_Key
       and then Conn.Handshake_Secret = Zero_Digest
       and then Conn.Handshake_Secret_384 = SHA512.Zero_Digest_384
       and then Conn.Init_Client_Keys = Zero_Keys
       and then Conn.Init_Server_Keys = Zero_Keys
       and then Conn.HS_Client_Keys = Zero_Keys
       and then Conn.HS_Server_Keys = Zero_Keys
       and then Conn.App_Client_Keys = Zero_Keys
       and then Conn.App_Server_Keys = Zero_Keys
       and then Conn.App_Client_Next_Keys = Zero_Keys
       and then Conn.App_Server_Next_Keys = Zero_Keys
       and then Conn.Zero_RTT_Client_Keys = Zero_Keys
       and then Conn.Zero_RTT_Early_Sec = Zero_Digest
       and then Conn.Zero_RTT_Early_384 = SHA512.Zero_Digest_384;

   --  RFC 9000 Section 8.1: Enforce 3x anti-amplification limit before address validation.
   function Can_Send_Bytes (Conn : QUIC_Connection; Len : Datagram_Length) return Boolean is
     (Conn.Address_Validated
      or else (Conn.Bytes_Received <= U64'Last / 3
               and then Conn.Bytes_Sent <= U64'Last - U64 (Len)
               and then Conn.Bytes_Sent + U64 (Len) <= 3 * Conn.Bytes_Received));

   --  RFC 9000 Section 9.3: Enforce separate 3x limit on an unvalidated migration path.
   function Can_Send_To_Peer
     (Conn : QUIC_Connection;
      Dest : Endpoint;
      Len  : Datagram_Length) return Boolean is
     (if Dest = Conn_Peer (Conn) then
        Can_Send_Bytes (Conn, Len)
      else
        (Conn.Unvalidated_Rx_Bytes <= U64'Last / 3
         and then Conn.Unvalidated_Tx_Bytes <= U64'Last - U64 (Len)
         and then Conn.Unvalidated_Tx_Bytes + U64 (Len) <= 3 * Conn.Unvalidated_Rx_Bytes));

   subtype Conn_Slot_Val    is Natural range 0 .. Max_Connections;
   Used_Word_Count  : constant := (Max_Connections + 63) / 64;
   subtype Used_Word_Index  is Natural range 0 .. Used_Word_Count - 1;
   type Used_Bit_Array      is array (Used_Word_Index) of U64;
   type Conn_Array          is array (Conn_Index) of QUIC_Connection;
   type Active_Slot_List    is array (Conn_Index) of Conn_Slot_Val;
   subtype Active_Pos_Val   is Natural range 0 .. Max_Connections;
   type Active_Pos_Array    is array (Conn_Index) of Active_Pos_Val;

   type Connection_Table is record
      Count        : Conn_Count;
      Active_List  : Active_Slot_List;
      Active_Pos   : Active_Pos_Array;
      Used_Bits    : Used_Bit_Array;
      High_Water   : Conn_Count;
      Slot_Hash    : Slot_Hash_Array;
      Slot_Bucket  : Slot_Bucket_Array;
      CID_Buckets  : CID_Bucket_Array;
      CID_Tombs    : CID_Tomb_Array;
      Alt_Hash     : Alt_Hash_Matrix;
      Alt_Bucket   : Alt_Bucket_Matrix;
      Alt_Buckets  : CID_Bucket_Array;
      Alt_Tombs    : CID_Tomb_Array;
      Orig_Hash    : Slot_Hash_Array;
      Orig_Bucket  : Slot_Bucket_Array;
      Orig_Buckets : CID_Bucket_Array;
      Orig_Tombs   : CID_Tomb_Array;
      Active_Count : Conn_Count;
   end record;

   pragma Warnings (Off, "condition can only be False if invalid values present");
   function Is_Valid_Table (T : Connection_Table) return Boolean is
     (T.High_Water <= Max_Connections)
   with Ghost;
   pragma Warnings (On, "condition can only be False if invalid values present");

   procedure Init_Table (T : out Connection_Table) with
     Post => Is_Valid_Table (T)
       and then T.Count = 0
       and then T.Active_Count = 0
       and then T.High_Water = 0;

   --  O(1) lowest-slot bitmap allocation (packs active connections low; bumps High_Water lazily).
   procedure Allocate_Slot_For_CID
     (T        : in out Connection_Table;
      Conns    : in out Conn_Array;
      Pool     : in out Stream_Buf_Pool;
      CID      : Connection_ID;
      Found    : out Boolean;
      Idx      : out Conn_Index;
      Soft_Max : Conn_Index := Max_Connections;
      App_Cfg  : Server_App_Config := Default_Server_App_Config)
   with
     Pre  => Is_Valid_Table (T)
       and then Is_Valid_Pool (Pool)
       and then Is_Valid_Server_Config (App_Cfg),
     Post => Is_Valid_Table (T)
       and then Is_Valid_Pool (Pool)
       and then (if Found then
                   Idx <= T.High_Water and then not Conns (Idx).Active);

   --  Shrink High_Water down to highest occupied bitmap slot so trailing pages can be madvised.
   procedure Prepare_Tail_Shrink
     (T      : in out Connection_Table;
      Old_HW : out Conn_Count;
      New_HW : out Conn_Count)
   with
     Pre  => Is_Valid_Table (T),
     Post => Is_Valid_Table (T)
       and then Old_HW = T.High_Water'Old
       and then New_HW = T.High_Water
       and then New_HW <= Old_HW
       and then T.Active_Count = T.Active_Count'Old
       and then T.Count = T.Count'Old;

   --  O(1) hash registration of an alternate / extra Local_CID for Idx.
   procedure Register_Alt_CID
     (T       : in out Connection_Table;
      Idx     : Conn_Index;
      Alt_CID : Connection_ID)
   with
     Pre  => Is_Valid_Table (T)
       and then Idx <= T.High_Water
       and then Alt_CID.Length > 0,
     Post => Is_Valid_Table (T)
       and then T.High_Water = T.High_Water'Old
       and then T.Active_Count = T.Active_Count'Old;

   --  Register an active slot in the compact Active_List for O(active) scans/ticks.
   procedure Register_Active_Slot
     (T     : in out Connection_Table;
      Conns : Conn_Array;
      Idx   : Conn_Index)
   with
     Pre  => Is_Valid_Table (T)
       and then Idx <= T.High_Water,
     Post => Is_Valid_Table (T)
       and then T.High_Water = T.High_Water'Old;

   --  Release stream buffers, zeroize slot & clear lowest-slot bitmap / O(1) hash buckets.
   procedure Release_Slot
     (T     : in out Connection_Table;
      Conns : in out Conn_Array;
      Pool  : in out Stream_Buf_Pool;
      Idx   : Conn_Index)
   with
     Pre  => Is_Valid_Table (T)
       and then Is_Valid_Pool (Pool)
       and then Idx <= T.High_Water,
     Post => Is_Valid_Table (T)
       and then T.High_Water = T.High_Water'Old
       and then Is_Valid_Pool (Pool)
       and then not Conns (Idx).Active
       and then T.Active_Count >=
         (if T.Active_Count'Old > 0 then T.Active_Count'Old - 1 else 0);

   --  Full-table CID lookup (backward compatible with manually-populated test tables).
   procedure Find_By_Local_CID
     (T     : Connection_Table;
      Conns : Conn_Array;
      DCID  : Connection_ID;
      Found : out Boolean;
      Idx   : out Conn_Index)
   with
     Pre  => Is_Valid_Table (T),
     Post =>
       (if Found then
          Idx <= T.High_Water
          and then Conns (Idx).Active
          and then CIDs_Equal (Conns (Idx).Local_CID, DCID));

   --  O(1) average open-addressed hash lookup with tombstone-aware early exit.
   procedure Find_By_Local_CID_Hashed
     (T     : Connection_Table;
      Conns : Conn_Array;
      DCID  : Connection_ID;
      Found : out Boolean;
      Idx   : out Conn_Index)
   with
     Pre  => Is_Valid_Table (T),
     Post =>
       (if Found then
          Idx <= T.High_Water
          and then Conns (Idx).Active
          and then CIDs_Equal (Conns (Idx).Local_CID, DCID));

   function Matches_Local_CID
     (Conn : QUIC_Connection;
      DCID : Connection_ID) return Boolean
   is
     (CIDs_Equal (Conn.Local_CID, DCID)
      or else (Conn.Has_Alt_CID and then CIDs_Equal (Conn.Alt_CID, DCID))
      or else (for some K in Extra_CID_Index =>
                 Conn.Extra_CIDs (K).Active
                 and then CIDs_Equal (Conn.Extra_CIDs (K).CID, DCID)));

   --  Lookup matching either primary Local_CID or any active alternate CID in the pool.
   procedure Find_By_Local_CID_Any
     (T     : Connection_Table;
      Conns : Conn_Array;
      DCID  : Connection_ID;
      Found : out Boolean;
      Idx   : out Conn_Index)
   with
     Pre  => Is_Valid_Table (T),
     Post =>
       (if Found then
          Idx <= T.High_Water
          and then Conns (Idx).Active
          and then Matches_Local_CID (Conns (Idx), DCID));

   --  O(1) hashed lookup by Peer + Original_DCID/Retry_SCID + State for Initial packets.
   procedure Find_By_Initial_CID_Hashed
     (T     : Connection_Table;
      Conns : Conn_Array;
      P     : Endpoint;
      DCID  : Connection_ID;
      S     : Session_State;
      Found : out Boolean;
      Idx   : out Conn_Index)
   with
     Pre  => Is_Valid_Table (T),
     Post =>
       (if Found then
          Idx <= T.High_Water
          and then Conns (Idx).Active
          and then Conns (Idx).Is_Server
          and then Conns (Idx).State = S);

   --  1. Client initiates QUIC v1 + TLS 1.3 handshake -> emits protected Initial (>= 1200B).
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
   with
     Post =>
       (if Status = Ok then
          Conn.Active
          and then not Conn.Is_Server
          and then Conn.State = QUIC_Initial
          and then Out_Initial.Length >= Min_QUIC_Initial_Size
        else
          Out_Initial = Empty_Datagram);

   --  2. Server receives client Initial -> derives Initial + Handshake + App keys,
   --     emits protected Server Initial (ServerHello + ACK) and Server Handshake (EE + Finished).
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
   with
     Post =>
       (if Status = Ok then
          Conn.Active
          and then Conn.Is_Server
          and then Conn.State = QUIC_Handshake
          and then Out_Initial.Length >= 27
          and then Out_Handshake.Length >= 27
        else
          Out_Initial = Empty_Datagram and then Out_Handshake = Empty_Datagram);

   --  3. Client processes server Initial (ServerHello) -> derives Handshake keys.
   procedure Client_Process_Server_Initial
     (Conn       : in out QUIC_Connection;
      HS         : in out Handshake_Buffer;
      In_Initial : Datagram;
      Status     : out Status_Code)
   with
     Pre  => Conn.Active
       and then not Conn.Is_Server
       and then Conn.State = QUIC_Initial,
     Post =>
       (if Status = Ok then
          Conn.Active and then not Conn.Is_Server and then Conn.State = QUIC_Handshake);

   --  4. Client processes server Handshake (EE + Certificate + CertificateVerify + Finished),
   --     authenticates server cert/signature against Trusted_CA/Expected_Host, derives 1-RTT keys,
   --     emits Client Handshake (Finished), -> QUIC_Established.
   procedure Client_Process_Server_Handshake
     (Conn          : in out QUIC_Connection;
      HS            : in out Handshake_Buffer;
      In_Handshake  : Datagram;
      Out_Handshake : out Datagram;
      Status        : out Status_Code)
   with
     Pre  => Conn.Active
       and then not Conn.Is_Server
       and then Conn.State = QUIC_Handshake,
     Post =>
       (if Status = Ok then
          Conn.Active
          and then Conn.State = QUIC_Established
          and then Out_Handshake.Length >= 27
        else
          Out_Handshake = Empty_Datagram);

   procedure Client_Process_Server_Handshake_Ex
     (Conn          : in out QUIC_Connection;
      HS            : in out Handshake_Buffer;
      In_Handshake  : Datagram;
      Trusted_CA    : Byte_Array;
      Expected_Host : Byte_Array;
      Out_Handshake : out Datagram;
      Status        : out Status_Code)
   with
     Pre  => Conn.Active
       and then not Conn.Is_Server
       and then Conn.State = QUIC_Handshake
       and then Trusted_CA'Length in 1 .. 4096
       and then Expected_Host'Length <= 255,
     Post =>
       (if Status = Ok then
          Conn.Active
          and then Conn.State = QUIC_Established
          and then Out_Handshake.Length >= 27
        elsif Status = Buffer_Too_Small then
          Conn.Active
          and then not Conn.Is_Server
          and then Conn.State = QUIC_Handshake
          and then Out_Handshake = Empty_Datagram
        else
          Out_Handshake = Empty_Datagram);

   --  5. Server processes client Handshake (Finished) -> verifies client Finished, -> QUIC_Established.
   procedure Server_Process_Client_Handshake
     (Conn         : in out QUIC_Connection;
      HS           : in out Handshake_Buffer;
      Peer         : Endpoint;
      In_Handshake : Datagram;
      Status       : out Status_Code)
   with
     Pre  => Conn.Active
       and then Conn.Is_Server
       and then Conn.State = QUIC_Handshake,
     Post =>
       (if Status = Ok then
          Conn.Active
          and then Conn.State = QUIC_Established
          and then Conn_Peer (Conn) = Peer);

   --  6. Send encrypted 1-RTT Short Header STREAM packet (client or server).
   procedure Send_App_Stream
     (Conn          : in out QUIC_Connection;
      Stream_ID     : VarInt_Value;
      Stream_Offset : VarInt_Value;
      Is_Fin        : Boolean;
      Data          : Byte_Array;
      Out_Packet    : out Datagram;
      Status        : out Status_Code)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established
       and then Data'Length <= Max_Datagram_Size - 64,
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then (if Status = Ok then Out_Packet.Length >= 21
                 else Out_Packet = Empty_Datagram);

   --  7. Receive & decrypt 1-RTT Short Header STREAM packet (updates Peer on migration).
   procedure Receive_App_Stream
     (Conn          : in out QUIC_Connection;
      From_Peer     : Endpoint;
      In_Packet     : Datagram;
      Stream_ID     : out VarInt_Value;
      Stream_Offset : out VarInt_Value;
      Is_Fin        : out Boolean;
      Out_Data      : out Datagram;
      Status        : out Status_Code)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established,
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then (if Status = Ok then Conn_Peer (Conn) = From_Peer
                 else Out_Data = Empty_Datagram);

   --  Full RFC 9000 / RFC 9001 TLS 1.3 Server Interoperability API:
   --  Includes Ed25519 Certificate + CertificateVerify, ALPN ("spark-quic"),
   --  HANDSHAKE_DONE, ACKs, coalesced packet handling, and multi-frame 1-RTT.

   Max_Streams_Per_Packet : constant := App_Max_Streams_Per_Packet;
   subtype Stream_Chunk_Count is Natural range 0 .. Max_Streams_Per_Packet;
   subtype Stream_Chunk_Index is Positive range 1 .. Max_Streams_Per_Packet;

   type Received_Stream_Chunk is record
      Stream_ID     : VarInt_Value := 0;
      Stream_Offset : VarInt_Value := 0;
      Is_Fin        : Boolean      := False;
      Data          : Datagram     := Empty_Datagram;
   end record;

   Empty_Stream_Chunk : constant Received_Stream_Chunk :=
     (Stream_ID => 0, Stream_Offset => 0, Is_Fin => False, Data => Empty_Datagram);

   type Stream_Chunk_Array is array (Stream_Chunk_Index) of Received_Stream_Chunk;

   type App_Packet_Events is record
      Stream_Count        : Stream_Chunk_Count := 0;
      Streams             : Stream_Chunk_Array := [others => Empty_Stream_Chunk];
      Need_Ack            : Boolean            := False;
      Got_Close           : Boolean            := False;
      Got_Proto_Error     : Boolean            := False;
      Proto_Error         : U64                := Err_No_Error;
      Got_Path_Challenge  : Boolean            := False;
      Challenge_Data      : Challenge_Bytes    := [others => 0];
      Need_Path_Challenge : Boolean            := False;
      Need_Max_Data       : Boolean            := False;
      Key_Updated         : Boolean            := False;
      Replay_Dropped      : Boolean            := False;
      Has_Datagram        : Boolean            := False;
      Datagram_Data       : Datagram           := Empty_Datagram;
   end record;

   Empty_App_Events : constant App_Packet_Events :=
     (Stream_Count        => 0,
      Streams             => [others => Empty_Stream_Chunk],
      Need_Ack            => False,
      Got_Close           => False,
      Got_Proto_Error     => False,
      Proto_Error         => Err_No_Error,
      Got_Path_Challenge  => False,
      Challenge_Data      => [others => 0],
      Need_Path_Challenge => False,
      Need_Max_Data       => False,
      Key_Updated         => False,
      Replay_Dropped      => False,
      Has_Datagram        => False,
      Datagram_Data       => Empty_Datagram);

   --  Full RFC 9001 server Initial handler: supports 1-packet AND out-of-order multi-packet
   --  ClientHello, optional Stateless Retry (0x00 + 0x10 transport params), and 2-packet
   --  Server Handshake splitting for large WebPKI certificate chains (<= App_Max_Cert_Size).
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
   with
     Pre  => TLS_Cfg.Cert_Len > 0 and then TLS_Cfg.Cert_Len <= App_Max_Cert_Size,
     Post =>
       (if Status = Ok then
          Conn.Active
          and then Conn.Is_Server
          and then (Conn.State = QUIC_Handshake or else Conn.State = QUIC_Initial)
          and then (if Conn.State = QUIC_Handshake then
                      Out_Initial.Length >= 27 and then Out_Handshake.Length >= 27)
        else
          not Conn.Active);

   --  Append subsequent Initial CRYPTO fragment(s) (in-order or out-of-order); once
   --  contiguous [0 .. Total_CH_Len) is assembled, emits ServerHello + Handshake (1..4 pkts).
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
   with
     Pre  => Conn.Active
       and then Conn.Is_Server
       and then Conn.State = QUIC_Initial
       and then TLS_Cfg.Cert_Len > 0
       and then TLS_Cfg.Cert_Len <= App_Max_Cert_Size
       and then Is_Valid_Server_Config (App_Cfg),
     Post =>
       (if Status = Ok and then Conn.State = QUIC_Handshake then
          Conn.Active
          and then Conn.Is_Server
          and then Out_Initial.Length >= 27
          and then Out_Handshake.Length >= 27);

   Zero_CA_Bytes : constant Byte_Array (1 .. 0) := [others => 0];

   --  Process Client Handshake packet (supports ACK + PADDING + CRYPTO(Finished) in any order,
   --  plus optional mTLS client Certificate + CertificateVerify when Client_Auth_Requested).
   --  Emits Out_HS_Ack (Handshake ACK) and Out_Done (1-RTT HANDSHAKE_DONE).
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
   with
     Pre  => Conn.Active
       and then Conn.Is_Server
       and then Conn.State = QUIC_Handshake
       and then Client_CA_DER'Length <= 4096,
     Post =>
       (if Status = Ok then
          Conn.Active
          and then (Conn.State = QUIC_Established or else Conn.State = QUIC_Handshake)
          and then (if Conn.State = QUIC_Established then Conn_Peer (Conn) = Peer)
          and then Packet_Bytes <= In_Handshake.Length);

   --  Zero-copy 1-RTT Short Header processor reusing caller-owned Parsed, Ack_Scratch & Events
   --  (eliminates ~55 KB of per-packet zero-initialization on the hot RX path).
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
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established
       and then Is_Valid_Pool (Pool),
     Post => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then (if Status /= Ok then
                   Conn.Has_Recv_App_PN = Conn.Has_Recv_App_PN'Old
                   and then Conn.Largest_App_PN = Conn.Largest_App_PN'Old
                   and then Conn.Recv_App_PN_Window = Conn.Recv_App_PN_Window'Old
                   and then Events.Stream_Count = 0
                   and then not Events.Has_Datagram
                   and then not Events.Need_Ack);

   --  Process any 1-RTT Short Header packet (64-bit PN replay filter, Key Update,
   --  RFC 9002 ACK recovery/cwnd, multi-frame STREAM/PING/PATH_CHALLENGE/PATH_RESPONSE).
   procedure Server_Process_1RTT_Packet
     (Conn      : in out QUIC_Connection;
      Pool      : in out Stream_Buf_Pool;
      From_Peer : Endpoint;
      In_Packet : Datagram;
      Events    : out App_Packet_Events;
      Status    : out Status_Code;
      Now_Ms    : U64 := 0)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established
       and then Is_Valid_Pool (Pool),
     Post => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then (if Status /= Ok then
                   Conn.Has_Recv_App_PN = Conn.Has_Recv_App_PN'Old
                   and then Conn.Largest_App_PN = Conn.Largest_App_PN'Old
                   and then Conn.Recv_App_PN_Window = Conn.Recv_App_PN_Window'Old
                   and then Events.Stream_Count = 0
                   and then not Events.Has_Datagram
                   and then not Events.Need_Ack);

   --  Send a 1-RTT packet with contiguous-range ACK (optional) + STREAM frame.
   procedure Send_App_Ack_And_Stream
     (Conn          : in out QUIC_Connection;
      Include_Ack   : Boolean;
      Stream_ID     : VarInt_Value;
      Stream_Offset : VarInt_Value;
      Is_Fin        : Boolean;
      Data          : Byte_Array;
      Out_Packet    : out Datagram;
      Status        : out Status_Code)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established
       and then Data'Length <= Max_Datagram_Size - 64,
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server;

   --  Send a 1-RTT packet with contiguous-range ACK, PATH_RESPONSE, PATH_CHALLENGE, and/or MAX_DATA.
   procedure Send_App_Control
     (Conn                  : in out QUIC_Connection;
      Include_Ack           : Boolean;
      Include_Path_Resp     : Boolean;
      Challenge_Data        : Challenge_Bytes;
      Include_Path_Chal     : Boolean := False;
      Out_Challenge         : Challenge_Bytes := [others => 0];
      Include_Max_Data      : Boolean := False;
      Out_Packet            : out Datagram;
      Status                : out Status_Code;
      Include_Done          : Boolean := False;
      Pad_Path_Validation   : Boolean := True)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established
       and then (Include_Ack or else Include_Path_Resp
                 or else Include_Path_Chal or else Include_Max_Data
                 or else Include_Done),
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then (if Pad_Path_Validation and then (Include_Path_Resp or else Include_Path_Chal)
                   and then Status = Ok
                 then Out_Packet.Length >= Min_QUIC_Initial_Size);

   --  Queue optional Prefix + Data into a stream in a single lookup/validation pass.
   procedure Queue_App_Stream_Prefixed
     (Conn      : in out QUIC_Connection;
      Pool      : in out Stream_Buf_Pool;
      Stream_ID : VarInt_Value;
      Prefix    : Byte_Array;
      Data      : Byte_Array;
      Is_Fin    : Boolean;
      Status    : out Status_Code)
   with
     Pre  => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then (Conn.State = QUIC_Established or else Conn.State = QUIC_Handshake)
       and then Prefix'Length <= Stream_Buffer_Size
       and then Data'Length <= Stream_Buffer_Size,
     Post => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then Conn.State = Conn'Old.State
       and then Conn.Is_Server = Conn'Old.Is_Server;

   --  Queue outbound application stream bytes into the connection's TX send/retransmit buffer.
   procedure Queue_App_Stream
     (Conn      : in out QUIC_Connection;
      Pool      : in out Stream_Buf_Pool;
      Stream_ID : VarInt_Value;
      Data      : Byte_Array;
      Is_Fin    : Boolean;
      Status    : out Status_Code)
   with
     Pre  => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then (Conn.State = QUIC_Established or else Conn.State = QUIC_Handshake)
       and then Data'Length <= Stream_Buffer_Size,
     Post => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then Conn.State = Conn'Old.State
       and then Conn.Is_Server = Conn'Old.Is_Server;

   procedure Flush_Next_App_Tx_Fast
     (Conn          : in out QUIC_Connection;
      Pool          : in out Stream_Buf_Pool;
      Include_Ack   : in out Boolean;
      Now_Ms        : U64;
      Frame_Scratch : in out Datagram_Buffer;
      Out_Packet    : in out Datagram;
      Sent_Any      : out Boolean)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established
       and then Is_Valid_Manager (Conn.Streams)
       and then Is_Valid_Pool (Pool),
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Is_Valid_Manager (Conn.Streams)
       and then Is_Valid_Pool (Pool)
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then (if Sent_Any then Out_Packet.Length > 0);

   --  Emit the next cwnd-allowed 1-RTT packet from the connection's Retx or TX stream queue
   --  using a strictly fresh monotonically increasing Next_App_PN (RFC 9000 Section 12.3).
   procedure Flush_Next_App_Tx
     (Conn        : in out QUIC_Connection;
      Pool        : in out Stream_Buf_Pool;
      Include_Ack : in out Boolean;
      Now_Ms      : U64;
      Out_Packet  : out Datagram;
      Sent_Any    : out Boolean)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established
       and then Is_Valid_Pool (Pool),
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Is_Valid_Pool (Pool)
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then (if Sent_Any then Out_Packet.Length > 0);

   --  RFC 9002 Section 6.2.4 & 7.5: Check 1-RTT PTO expiry, re-queue unacked STREAM slice(s),
   --  and emit a probe packet on a brand-new Next_App_PN (never reusing old packet numbers).
   procedure Handle_App_PTO
     (Conn      : in out QUIC_Connection;
      Pool      : Stream_Buf_Pool;
      Now_Ms    : U64;
      Out_Probe : out Datagram;
      Triggered : out Boolean)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established
       and then Is_Valid_Pool (Pool),
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server;

   --  Build an encrypted 1-RTT CONNECTION_CLOSE packet with explicit QUIC error code.
   procedure Send_Connection_Close_1RTT
     (Conn       : in out QUIC_Connection;
      Error_Code : U64;
      Out_Packet : out Datagram;
      Status     : out Status_Code)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established,
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server;

   --  Build an encrypted 1-RTT Application CONNECTION_CLOSE (0x1D) packet for HTTP/3 errors.
   procedure Send_App_Connection_Close_1RTT
     (Conn       : in out QUIC_Connection;
      Error_Code : U64;
      Out_Packet : out Datagram;
      Status     : out Status_Code)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established,
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server;

   --  Open a locally-initiated server bidirectional/unidirectional stream (for HTTP/3 & WT).
   procedure Open_Local_App_Stream
     (Conn      : in out QUIC_Connection;
      Pool      : in out Stream_Buf_Pool;
      Is_Uni    : Boolean;
      Stream_ID : out VarInt_Value;
      Status    : out Status_Code)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established
       and then Is_Valid_Pool (Pool),
     Post => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server;

   --  Build an encrypted 1-RTT CONNECTION_CLOSE(0x00) packet for graceful server shutdown.
   procedure Build_Graceful_Close
     (Conn       : in out QUIC_Connection;
      Out_Packet : out Datagram;
      Status     : out Status_Code)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established,
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server;

   --  RFC 9000 §§19.7 & 19.15: Issue post-handshake NEW_CONNECTION_ID + NEW_TOKEN
   --  in a single 1-RTT packet and register New_Alt_CID on the connection.
   procedure Emit_Post_Handshake_Controls
     (Conn         : in out QUIC_Connection;
      New_Alt_CID  : Connection_ID;
      Reset_Secret : Byte_Array;
      New_Token    : Byte_Array;
      Out_Packet   : out Datagram;
      Status       : out Status_Code)
   with
     Pre  => Conn.Active
       and then Conn.Is_Server
       and then Conn.State = QUIC_Established
       and then New_Alt_CID.Length >= 1
       and then New_Alt_CID.Length <= Protocol_Max_CID_Length
       and then Reset_Secret'Length >= 16
       and then Reset_Secret'Length <= 64
       and then New_Token'Length >= 1
       and then New_Token'Length <= 256,
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server;

   --  Stateless anti-replay ring filter for 0-RTT tickets (RFC 9001 Section 4.6.2).
   subtype Replay_Ticket_Tag is Byte_Array (1 .. 16);
   type Replay_Ring_Array is array (1 .. 256) of Replay_Ticket_Tag;
   type Early_Data_Replay_Filter is record
      Tags : Replay_Ring_Array := [others => [others => 0]];
      Next : Positive          := 1;
   end record;

   --  ECN accounting & TX marking helpers (RFC 9000 Section 13.4).  Exactly the counter
   --  for the received codepoint is incremented (saturating at 2^62 - 1); every other
   --  connection field is preserved.
   procedure Record_Rx_ECN (Conn : in out QUIC_Connection; ECN : ECN_Codepoint) with
     Global => null,
     Post   => Conn =
       (Conn'Old with delta
          ECN_ECT0_Rx =>
            (if ECN = ECN_ECT0 and then Conn'Old.ECN_ECT0_Rx < Max_VarInt
             then Conn'Old.ECN_ECT0_Rx + 1 else Conn'Old.ECN_ECT0_Rx),
          ECN_ECT1_Rx =>
            (if ECN = ECN_ECT1 and then Conn'Old.ECN_ECT1_Rx < Max_VarInt
             then Conn'Old.ECN_ECT1_Rx + 1 else Conn'Old.ECN_ECT1_Rx),
          ECN_CE_Rx   =>
            (if ECN = ECN_CE and then Conn'Old.ECN_CE_Rx < Max_VarInt
             then Conn'Old.ECN_CE_Rx + 1 else Conn'Old.ECN_CE_Rx))
       and then Conn.Active = Conn'Old.Active
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then Conn.State = Conn'Old.State;

   function Current_Tx_ECN (Conn : QUIC_Connection) return ECN_Codepoint is
     (if Conn.ECN_Capable_Tx then ECN_ECT0 else ECN_Not_ECT);

   --  Initial TLS 1.3 handler with 0-RTT PSK verification & anti-replay filtering.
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
      Cur_Ms             : U64 := 0)
   with
     Pre  => TLS_Cfg.Cert_Len > 0 and then TLS_Cfg.Cert_Len <= App_Max_Cert_Size,
     Post =>
       (if Status = Ok then
          Conn.Active
          and then Conn.Is_Server
          and then (Conn.State = QUIC_Handshake or else Conn.State = QUIC_Initial)
          and then (if Conn.State = QUIC_Handshake then
                      Out_Initial.Length >= 27 and then Out_Handshake.Length >= 27)
        else
          not Conn.Active);

   --  Zero-allocation in-slot variant of Server_Accept_Initial_TLS13_0RTT for table slots.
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
      Cur_Ms             : U64 := 0)
   with
     Pre  => not Conn.Active
       and then TLS_Cfg.Cert_Len > 0
       and then TLS_Cfg.Cert_Len <= App_Max_Cert_Size
       and then Is_Valid_Server_Config (App_Cfg),
     Post =>
       (if Status = Ok then
          Conn.Active
          and then Conn.Is_Server
          and then (Conn.State = QUIC_Handshake or else Conn.State = QUIC_Initial)
          and then (if Conn.State = QUIC_Handshake then
                      Out_Initial.Length >= 27 and then Out_Handshake.Length >= 27)
        else
          not Conn.Active);

   --  Process incoming 0-RTT Early Data Long-Header packet (RFC 9000 §17.2.3).
   procedure Server_Process_Zero_RTT_Packet
     (Conn         : in out QUIC_Connection;
      Pool         : in out Stream_Buf_Pool;
      From_Peer    : Endpoint;
      In_Zero_RTT  : Datagram;
      Events       : out App_Packet_Events;
      Packet_Bytes : out Natural;
      Status       : out Status_Code)
   with
     Pre  => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then Conn.Is_Server
       and then (Conn.State = QUIC_Handshake or else Conn.State = QUIC_Established),
     Post => Conn.Active
       and then Is_Valid_Pool (Pool)
       and then Conn.Is_Server = Conn'Old.Is_Server
       and then Conn.State = Conn'Old.State;

   --  Emit NewSessionTicket (0x04) in a 1-RTT CRYPTO frame enabling future 0-RTT.
   procedure Emit_New_Session_Ticket
     (Conn       : in out QUIC_Connection;
      Ticket_Key : Sparquic.AES_GCM.AES128_Key;
      Ticket_IV  : Sparquic.AES_GCM.GCM_Nonce;
      Age_Add    : U32;
      Out_Packet : out Datagram;
      Status     : out Status_Code;
      Cur_Ms     : U64 := 0)
   with
     Pre  => Conn.Active
       and then Conn.Is_Server
       and then Conn.State = QUIC_Established,
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server;

   --  Emit HANDSHAKE_DONE (optional) + NEW_CONNECTION_ID + NEW_TOKEN +
   --  CRYPTO(NewSessionTicket) packed in a single 1-RTT packet.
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
   with
     Pre  => Conn.Active
       and then Conn.Is_Server
       and then Conn.State = QUIC_Established
       and then New_Alt_CID.Length >= 1
       and then New_Alt_CID.Length <= Protocol_Max_CID_Length
       and then Reset_Secret'Length >= 16
       and then Reset_Secret'Length <= 64
       and then New_Token'Length >= 1
       and then New_Token'Length <= 256,
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server;

   --  DPLPMTUD (RFC 8899 / RFC 9000 §14.3): emit a 1360 or 1472-byte padded probe packet.
   procedure Maybe_Build_MTU_Probe
     (Conn      : in out QUIC_Connection;
      Now_Ms    : U64;
      Out_Probe : out Datagram;
      Sent      : out Boolean)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established,
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server;

   --  RFC 9221: Send an unreliable QUIC DATAGRAM frame inside a 1-RTT packet.
   procedure Send_App_Datagram
     (Conn       : in out QUIC_Connection;
      Data       : Byte_Array;
      Out_Packet : out Datagram;
      Status     : out Status_Code)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established
       and then Data'Length <= Max_Datagram_Size - 64,
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server;

   --  RFC 9000 Section 19.5: Emit a STOP_SENDING frame in a 1-RTT packet.
   procedure Send_Stop_Sending_1RTT
     (Conn       : in out QUIC_Connection;
      Stream_ID  : VarInt_Value;
      Error_Code : VarInt_Value;
      Out_Packet : out Datagram;
      Status     : out Status_Code)
   with
     Pre  => Conn.Active
       and then Conn.State = QUIC_Established,
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server;

   --  RFC 9000 Section 5.1.1: Issue a new active local CID (up to 4 total active CIDs).
   procedure Issue_New_Local_CID
     (Conn         : in out QUIC_Connection;
      New_CID      : Connection_ID;
      Reset_Secret : Byte_Array;
      Out_Packet   : out Datagram;
      Status       : out Status_Code)
   with
     Pre  => Conn.Active
       and then Conn.Is_Server
       and then Conn.State = QUIC_Established
       and then New_CID.Length >= 1
       and then New_CID.Length <= Protocol_Max_CID_Length
       and then Reset_Secret'Length >= 16
       and then Reset_Secret'Length <= 64,
     Post => Conn.Active
       and then Conn.State = QUIC_Established
       and then Conn.Is_Server = Conn'Old.Is_Server;

   --  Per-connection telemetry snapshot (Cloudflare quiche::Stats parity, zero allocation).
   type Connection_Stats is record
      State            : Session_State   := Idle;
      Negotiated_Proto : Negotiated_ALPN := ALPN_None;
      CC_Algo          : CC_Algorithm    := CC_CUBIC;
      Bytes_Received   : U64             := 0;
      Bytes_Sent       : U64             := 0;
      Min_RTT_Ms       : U64             := 0;
      Smoothed_RTT_Ms  : U64             := 0;
      RTTVar_Ms        : U64             := 0;
      CWND             : U64             := 0;
      Bytes_In_Flight  : U64             := 0;
      Path_MTU         : Positive        := 1200;
      Active_Streams   : Stream_Count    := 0;
      Key_Phase        : Boolean         := False;
   end record;

   --  Field-by-field correspondence of the telemetry snapshot with connection state.
   function Get_Stats (Conn : QUIC_Connection) return Connection_Stats with
     Global => null,
     Post   => Get_Stats'Result.State = Conn.State
       and then Get_Stats'Result.Negotiated_Proto = Conn.Negotiated_Proto
       and then Get_Stats'Result.CC_Algo = Conn.Rec.Algo
       and then Get_Stats'Result.Bytes_Received = Conn.Bytes_Received
       and then Get_Stats'Result.Bytes_Sent = Conn.Bytes_Sent
       and then Get_Stats'Result.Min_RTT_Ms = Conn.Rec.RTT.Min_RTT_Ms
       and then Get_Stats'Result.Smoothed_RTT_Ms = Conn.Rec.RTT.Smoothed_RTT_Ms
       and then Get_Stats'Result.RTTVar_Ms = Conn.Rec.RTT.RTT_Var_Ms
       and then Get_Stats'Result.CWND = Conn.Rec.Congestion_Window
       and then Get_Stats'Result.Bytes_In_Flight = Conn.Rec.Bytes_In_Flight
       and then Get_Stats'Result.Path_MTU = Positive'Max (1, Conn.Current_PLPMTU)
       and then Get_Stats'Result.Active_Streams = Conn.Streams.Active_Count
       and then Get_Stats'Result.Key_Phase = Conn.Current_Key_Phase;

end Sparquic.Connection;
