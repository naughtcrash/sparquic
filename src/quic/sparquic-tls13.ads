pragma SPARK_Mode (On);

with Sparquic.Types;           use Sparquic.Types;
with Sparquic.VarInt;          use Sparquic.VarInt;
with Sparquic.Header;          use Sparquic.Header;
with Sparquic.SHA256;          use Sparquic.SHA256;
with Sparquic.SHA512;          use Sparquic.SHA512;
with Sparquic.X25519;          use Sparquic.X25519;
with Sparquic.Ed25519;         use Sparquic.Ed25519;
with Sparquic.ECDSA_P256;      use Sparquic.ECDSA_P256;
with Sparquic.AES_GCM;
with Sparquic.Crypto;          use Sparquic.Crypto;
with Sparquic.Protocol_Config; use Sparquic.Protocol_Config;
with Sparquic.App_Config;      use Sparquic.App_Config;

--  Pluggable QUIC module: RFC 8446 TLS 1.3 Key Schedule, Handshake Message Codec,
--  and RFC 9000 Section 18 QUIC Transport Parameters (100% Pure SPARK).
package Sparquic.TLS13 is
   --  TLS 1.3 Handshake Message Types (RFC 8446 Section 4)
   HS_Client_Hello         : constant Byte := 16#01#;
   HS_Server_Hello         : constant Byte := 16#02#;
   HS_Encrypted_Extensions : constant Byte := 16#08#;
   HS_Certificate          : constant Byte := 16#0B#;
   HS_Certificate_Request  : constant Byte := 16#0D#;
   HS_Certificate_Verify   : constant Byte := 16#0F#;
   HS_Finished             : constant Byte := 16#14#;
   HS_New_Session_Ticket   : constant Byte := 16#04#;
   HS_Message_Hash         : constant Byte := 16#FE#;

   --  Supported Cipher Suites, Groups, Signature Schemes & Extensions
   Cipher_AES_128_GCM_SHA256       : constant U16 := 16#1301#;
   Cipher_AES_256_GCM_SHA384       : constant U16 := 16#1302#;
   Cipher_ChaCha20_Poly1305_SHA256 : constant U16 := 16#1303#;
   TLS_Version_1_3                 : constant U16 := 16#0304#;
   Group_SECP256R1                 : constant U16 := 16#0017#;
   Group_X25519MLKEM768            : constant U16 := 16#11EC#;
   Group_X25519                    : constant U16 := 16#001D#;
   Sig_ECDSA_P256_SHA256           : constant U16 := 16#0403#;
   Sig_RSA_PSS_RSAE_SHA256         : constant U16 := 16#0804#;
   Sig_RSA_PSS_RSAE_SHA384         : constant U16 := 16#0805#;
   Sig_Ed25519                     : constant U16 := 16#0807#;
   Ext_Server_Name                 : constant U16 := 16#0000#;
   Ext_Status_Request              : constant U16 := 16#0005#;
   Ext_Supported_Groups            : constant U16 := 16#000A#;
   Ext_Signature_Algorithms        : constant U16 := 16#000D#;
   Ext_ALPN                        : constant U16 := 16#0010#;
   Ext_Pre_Shared_Key              : constant U16 := 16#0029#;
   Ext_Early_Data                  : constant U16 := 16#002A#;
   Ext_Supported_Versions          : constant U16 := 16#002B#;
   Ext_Key_Share                   : constant U16 := 16#0033#;
   Ext_QUIC_Transport_Params       : constant U16 := 16#0039#;

   Max_Ticket_Len : constant := 128;
   subtype Ticket_Buffer is Byte_Array (1 .. Max_Ticket_Len);
   subtype Binder_Buffer is Byte_Array (1 .. 48);

   Default_ALPN    : constant String := "spark-quic";
   HQ_Interop_ALPN : constant String := "hq-interop";
   HQ_29_ALPN      : constant String := "hq-29";
   H3_ALPN         : constant String := "h3";

   Max_Handshake_Buf : constant := App_Max_Transcript_Size;

   type Negotiated_ALPN is (ALPN_None, ALPN_Spark_QUIC, ALPN_HQ_Interop, ALPN_HQ_29, ALPN_H3);
   type Signature_Scheme is (Scheme_Ed25519, Scheme_ECDSA_P256, Scheme_RSA_PSS);
   type Key_Exchange_Group is (KEX_X25519, KEX_SECP256R1, KEX_X25519MLKEM768);
   subtype Hybrid_Client_Share is Byte_Array (1 .. 1216);
   subtype Hybrid_Server_Share is Byte_Array (1 .. 1120);

   subtype SNI_Host_Bytes  is Byte_Array (1 .. 128);
   subtype SNI_Host_Length is Natural range 0 .. 128;
   Zero_SNI_Host : constant SNI_Host_Bytes := [others => 0];

   --  RFC 8446 Section 4.1.3 HelloRetryRequest sentinel Random = SHA-256("HelloRetryRequest").
   HRR_Random : constant Byte_Array (1 .. 32) :=
     [16#CF#, 16#21#, 16#AD#, 16#74#, 16#E5#, 16#9A#, 16#61#, 16#11#,
      16#BE#, 16#1D#, 16#8C#, 16#02#, 16#1E#, 16#65#, 16#B8#, 16#91#,
      16#C2#, 16#A2#, 16#11#, 16#16#, 16#7A#, 16#BB#, 16#8C#, 16#5E#,
      16#07#, 16#9E#, 16#09#, 16#E2#, 16#C8#, 16#A8#, 16#33#, 16#9C#];

   function Is_Hello_Retry_Request (R : Byte_Array) return Boolean is
     (R'Length = 32 and then (for all I in 0 .. 31 => R (R'First + I) = HRR_Random (1 + I)));

   --  Deterministic Ed25519 server private seed & matching X.509 v3 self-signed DER cert
   --  (CN=localhost, SAN=DNS:localhost, IP:127.0.0.1, IP:::1, valid 2025-2035).
   Server_Ed25519_Seed : constant Ed25519_Seed :=
     [16#9D#, 16#61#, 16#B1#, 16#9D#, 16#EF#, 16#FD#, 16#5A#, 16#60#,
      16#BA#, 16#84#, 16#4A#, 16#F4#, 16#92#, 16#EC#, 16#2C#, 16#C4#,
      16#44#, 16#49#, 16#C5#, 16#69#, 16#7B#, 16#32#, 16#69#, 16#19#,
      16#70#, 16#3B#, 16#AC#, 16#03#, 16#1C#, 16#AE#, 16#7F#, 16#60#];

   --  End-entity X.509 v3 DER cert (IsCA=False, CN=localhost, SAN=DNS:localhost/127.0.0.1/::1,
   --  valid 2025-2035), signed by tests/interop/server_cert.pem ("SPARK QUIC Test CA").
   Server_Cert_DER : constant Byte_Array (1 .. 362) :=
     [16#30#, 16#82#, 16#01#, 16#66#, 16#30#, 16#82#, 16#01#, 16#18#, 16#A0#, 16#03#, 16#02#, 16#01#,
      16#02#, 16#02#, 16#01#, 16#02#, 16#30#, 16#05#, 16#06#, 16#03#, 16#2B#, 16#65#, 16#70#, 16#30#,
      16#1D#, 16#31#, 16#1B#, 16#30#, 16#19#, 16#06#, 16#03#, 16#55#, 16#04#, 16#03#, 16#13#, 16#12#,
      16#53#, 16#50#, 16#41#, 16#52#, 16#4B#, 16#20#, 16#51#, 16#55#, 16#49#, 16#43#, 16#20#, 16#54#,
      16#65#, 16#73#, 16#74#, 16#20#, 16#43#, 16#41#, 16#30#, 16#1E#, 16#17#, 16#0D#, 16#32#, 16#35#,
      16#30#, 16#31#, 16#30#, 16#31#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#, 16#17#,
      16#0D#, 16#33#, 16#35#, 16#30#, 16#31#, 16#30#, 16#31#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#,
      16#30#, 16#5A#, 16#30#, 16#14#, 16#31#, 16#12#, 16#30#, 16#10#, 16#06#, 16#03#, 16#55#, 16#04#,
      16#03#, 16#13#, 16#09#, 16#6C#, 16#6F#, 16#63#, 16#61#, 16#6C#, 16#68#, 16#6F#, 16#73#, 16#74#,
      16#30#, 16#2A#, 16#30#, 16#05#, 16#06#, 16#03#, 16#2B#, 16#65#, 16#70#, 16#03#, 16#21#, 16#00#,
      16#D7#, 16#5A#, 16#98#, 16#01#, 16#82#, 16#B1#, 16#0A#, 16#B7#, 16#D5#, 16#4B#, 16#FE#, 16#D3#,
      16#C9#, 16#64#, 16#07#, 16#3A#, 16#0E#, 16#E1#, 16#72#, 16#F3#, 16#DA#, 16#A6#, 16#23#, 16#25#,
      16#AF#, 16#02#, 16#1A#, 16#68#, 16#F7#, 16#07#, 16#51#, 16#1A#, 16#A3#, 16#81#, 16#85#, 16#30#,
      16#81#, 16#82#, 16#30#, 16#0E#, 16#06#, 16#03#, 16#55#, 16#1D#, 16#0F#, 16#01#, 16#01#, 16#FF#,
      16#04#, 16#04#, 16#03#, 16#02#, 16#07#, 16#80#, 16#30#, 16#13#, 16#06#, 16#03#, 16#55#, 16#1D#,
      16#25#, 16#04#, 16#0C#, 16#30#, 16#0A#, 16#06#, 16#08#, 16#2B#, 16#06#, 16#01#, 16#05#, 16#05#,
      16#07#, 16#03#, 16#01#, 16#30#, 16#0C#, 16#06#, 16#03#, 16#55#, 16#1D#, 16#13#, 16#01#, 16#01#,
      16#FF#, 16#04#, 16#02#, 16#30#, 16#00#, 16#30#, 16#1F#, 16#06#, 16#03#, 16#55#, 16#1D#, 16#23#,
      16#04#, 16#18#, 16#30#, 16#16#, 16#80#, 16#14#, 16#39#, 16#F7#, 16#13#, 16#D0#, 16#A6#, 16#44#,
      16#25#, 16#3F#, 16#04#, 16#52#, 16#94#, 16#21#, 16#B9#, 16#F5#, 16#1B#, 16#9B#, 16#08#, 16#97#,
      16#9D#, 16#08#, 16#30#, 16#2C#, 16#06#, 16#03#, 16#55#, 16#1D#, 16#11#, 16#04#, 16#25#, 16#30#,
      16#23#, 16#82#, 16#09#, 16#6C#, 16#6F#, 16#63#, 16#61#, 16#6C#, 16#68#, 16#6F#, 16#73#, 16#74#,
      16#87#, 16#04#, 16#7F#, 16#00#, 16#00#, 16#01#, 16#87#, 16#10#, 16#00#, 16#00#, 16#00#, 16#00#,
      16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#,
      16#30#, 16#05#, 16#06#, 16#03#, 16#2B#, 16#65#, 16#70#, 16#03#, 16#41#, 16#00#, 16#92#, 16#3D#,
      16#D5#, 16#44#, 16#55#, 16#A9#, 16#74#, 16#26#, 16#17#, 16#02#, 16#DE#, 16#CE#, 16#B9#, 16#03#,
      16#B9#, 16#36#, 16#70#, 16#47#, 16#8C#, 16#14#, 16#23#, 16#33#, 16#10#, 16#3E#, 16#A8#, 16#7A#,
      16#5A#, 16#82#, 16#4B#, 16#19#, 16#9D#, 16#AA#, 16#2D#, 16#2A#, 16#1F#, 16#0A#, 16#21#, 16#A8#,
      16#64#, 16#E9#, 16#50#, 16#72#, 16#78#, 16#F4#, 16#90#, 16#43#, 16#23#, 16#D4#, 16#64#, 16#14#,
      16#AC#, 16#6B#, 16#00#, 16#D2#, 16#F8#, 16#12#, 16#08#, 16#FC#, 16#84#, 16#60#, 16#FB#, 16#6E#,
      16#B0#, 16#08#];

   --  WebPKI ECDSA P-256 (secp256r1) private scalar & leaf DER cert (signed by server_p256_cert.pem)
   Server_P256_PrivKey : constant P256_Scalar :=
     [16#97#, 16#29#, 16#9E#, 16#B2#, 16#FF#, 16#4B#, 16#C5#, 16#F9#,
      16#47#, 16#93#, 16#B3#, 16#93#, 16#1D#, 16#1B#, 16#62#, 16#6E#,
      16#DC#, 16#F3#, 16#40#, 16#73#, 16#E1#, 16#3D#, 16#F8#, 16#5A#,
      16#FB#, 16#C1#, 16#C2#, 16#43#, 16#DC#, 16#A2#, 16#8D#, 16#29#];

   Server_P256_Cert_DER : constant Byte_Array (1 .. 439) :=
     [16#30#, 16#82#, 16#01#, 16#B3#, 16#30#, 16#82#, 16#01#, 16#59#, 16#A0#, 16#03#, 16#02#, 16#01#,
      16#02#, 16#02#, 16#09#, 16#00#, 16#BF#, 16#4F#, 16#F8#, 16#88#, 16#8C#, 16#E8#, 16#5D#, 16#B9#,
      16#30#, 16#0A#, 16#06#, 16#08#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#04#, 16#03#, 16#02#,
      16#30#, 16#22#, 16#31#, 16#20#, 16#30#, 16#1E#, 16#06#, 16#03#, 16#55#, 16#04#, 16#03#, 16#0C#,
      16#17#, 16#53#, 16#50#, 16#41#, 16#52#, 16#4B#, 16#20#, 16#51#, 16#55#, 16#49#, 16#43#, 16#20#,
      16#50#, 16#32#, 16#35#, 16#36#, 16#20#, 16#52#, 16#6F#, 16#6F#, 16#74#, 16#20#, 16#43#, 16#41#,
      16#30#, 16#1E#, 16#17#, 16#0D#, 16#32#, 16#36#, 16#31#, 16#31#, 16#32#, 16#35#, 16#30#, 16#37#,
      16#31#, 16#32#, 16#30#, 16#30#, 16#5A#, 16#17#, 16#0D#, 16#33#, 16#36#, 16#31#, 16#31#, 16#32#,
      16#32#, 16#30#, 16#37#, 16#31#, 16#32#, 16#30#, 16#30#, 16#5A#, 16#30#, 16#14#, 16#31#, 16#12#,
      16#30#, 16#10#, 16#06#, 16#03#, 16#55#, 16#04#, 16#03#, 16#0C#, 16#09#, 16#6C#, 16#6F#, 16#63#,
      16#61#, 16#6C#, 16#68#, 16#6F#, 16#73#, 16#74#, 16#30#, 16#59#, 16#30#, 16#13#, 16#06#, 16#07#,
      16#2A#, 16#86#,
      16#48#, 16#CE#, 16#3D#, 16#02#, 16#01#, 16#06#, 16#08#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#,
      16#03#, 16#01#, 16#07#, 16#03#, 16#42#, 16#00#, 16#04#, 16#FC#, 16#25#, 16#16#, 16#82#, 16#45#,
      16#B6#, 16#8D#, 16#B5#, 16#0F#, 16#56#, 16#68#, 16#22#, 16#F8#, 16#49#, 16#AD#, 16#81#, 16#5F#,
      16#60#, 16#3B#, 16#2D#, 16#90#, 16#8E#, 16#E6#, 16#41#, 16#2C#, 16#66#, 16#1F#, 16#2F#, 16#E3#,
      16#64#, 16#DD#, 16#DA#, 16#03#, 16#B5#, 16#92#, 16#53#, 16#C8#, 16#1A#, 16#A8#, 16#F3#, 16#8E#,
      16#7B#, 16#B8#, 16#49#, 16#49#, 16#CB#, 16#0C#, 16#58#, 16#E9#, 16#ED#, 16#8E#, 16#58#, 16#DA#,
      16#CD#, 16#F9#, 16#D1#, 16#F3#, 16#F1#, 16#F8#, 16#29#, 16#E4#, 16#06#, 16#78#, 16#C8#, 16#A3#,
      16#81#, 16#85#, 16#30#, 16#81#, 16#82#, 16#30#, 16#0C#, 16#06#, 16#03#, 16#55#, 16#1D#, 16#13#,
      16#01#, 16#01#, 16#FF#, 16#04#, 16#02#, 16#30#, 16#00#, 16#30#, 16#0E#, 16#06#, 16#03#, 16#55#,
      16#1D#, 16#0F#, 16#01#, 16#01#, 16#FF#, 16#04#, 16#04#, 16#03#, 16#02#, 16#07#, 16#80#, 16#30#,
      16#13#, 16#06#, 16#03#, 16#55#, 16#1D#, 16#25#, 16#04#, 16#0C#, 16#30#, 16#0A#, 16#06#, 16#08#,
      16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#03#, 16#01#, 16#30#, 16#1F#, 16#06#, 16#03#,
      16#55#, 16#1D#, 16#23#, 16#04#, 16#18#, 16#30#, 16#16#, 16#80#, 16#14#, 16#22#, 16#21#, 16#AC#,
      16#65#, 16#71#, 16#1B#, 16#12#, 16#2B#, 16#2A#, 16#DD#, 16#32#, 16#3E#, 16#FD#, 16#27#, 16#03#,
      16#05#, 16#51#, 16#8E#, 16#EF#, 16#67#, 16#30#, 16#2C#, 16#06#, 16#03#, 16#55#, 16#1D#, 16#11#,
      16#04#, 16#25#, 16#30#, 16#23#, 16#82#, 16#09#, 16#6C#, 16#6F#, 16#63#, 16#61#, 16#6C#, 16#68#,
      16#6F#, 16#73#, 16#74#, 16#87#, 16#04#, 16#7F#, 16#00#, 16#00#, 16#01#, 16#87#, 16#10#, 16#00#,
      16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
      16#00#, 16#00#, 16#01#, 16#30#, 16#0A#, 16#06#, 16#08#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#,
      16#04#, 16#03#, 16#02#, 16#03#, 16#48#, 16#00#, 16#30#, 16#45#, 16#02#, 16#21#, 16#00#, 16#F0#,
      16#D6#, 16#BB#, 16#E8#, 16#83#, 16#3B#, 16#C3#, 16#D8#, 16#64#, 16#C5#, 16#AB#, 16#CA#, 16#31#,
      16#CA#, 16#36#, 16#F2#, 16#E3#, 16#AB#, 16#79#, 16#8F#, 16#C3#, 16#7F#, 16#AE#, 16#E0#, 16#E2#,
      16#8D#, 16#26#, 16#A3#, 16#1B#, 16#E9#, 16#EC#, 16#CA#, 16#02#, 16#20#, 16#02#, 16#37#, 16#BE#,
      16#50#, 16#03#, 16#F3#, 16#DF#, 16#60#, 16#0A#, 16#7D#, 16#D7#, 16#1E#, 16#41#, 16#49#, 16#11#,
      16#12#, 16#29#, 16#E5#, 16#B6#, 16#23#, 16#50#, 16#EE#, 16#00#, 16#EE#, 16#E0#, 16#89#, 16#FD#,
      16#D6#, 16#D5#, 16#1C#, 16#AB#, 16#12#];

   subtype Random_Bytes      is Byte_Array (1 .. 32);
   subtype Session_ID_Bytes  is Byte_Array (1 .. 32);
   subtype Session_ID_Length is Natural range 0 .. 32;
   Zero_Random     : constant Random_Bytes     := [others => 0];
   Zero_Session_ID : constant Session_ID_Bytes := [others => 0];

   subtype Cert_Verify_Input     is Byte_Array (1 .. 130);
   subtype Cert_Verify_Input_384 is Byte_Array (1 .. 146);

   --  RFC 9000 Section 18.2: QUIC Transport Parameters (defaults from Server_App_Config)
   subtype Reset_Token_Bytes is Byte_Array (1 .. 16);

   --  RFC 9000 Section 18.2.2: Server preferred_address transport parameter (0x0D)
   type Preferred_Address_Info is record
      IPv4        : Byte_Array (1 .. 4);
      Port4       : U16;
      IPv6        : Byte_Array (1 .. 16);
      Port6       : U16;
      CID         : Connection_ID;
      Reset_Token : Reset_Token_Bytes;
   end record;

   Empty_Preferred_Address : constant Preferred_Address_Info :=
     (IPv4        => [others => 0],
      Port4       => 0,
      IPv6        => [others => 0],
      Port6       => 0,
      CID         => Empty_CID,
      Reset_Token => [others => 0]);

   type Transport_Params is record
      Has_Original_DCID                : Boolean;
      Original_DCID                    : Connection_ID;
      Has_Retry_SCID                   : Boolean;
      Retry_SCID                       : Connection_ID;
      Has_Initial_SCID                 : Boolean;
      Initial_SCID                     : Connection_ID;
      Has_Reset_Token                  : Boolean;
      Reset_Token                      : Reset_Token_Bytes;
      Has_Preferred_Address            : Boolean;
      Preferred_Address                : Preferred_Address_Info;
      Max_Idle_Timeout                 : VarInt_Value;
      Max_UDP_Payload_Size             : VarInt_Value;
      Initial_Max_Data                 : VarInt_Value;
      Initial_Max_Stream_Data          : VarInt_Value;
      Initial_Max_Stream_Data_Bidi_Rem : VarInt_Value;
      Initial_Max_Stream_Data_Uni      : VarInt_Value;
      Initial_Max_Streams_Bidi         : VarInt_Value;
      Initial_Max_Streams_Uni          : VarInt_Value;
      Ack_Delay_Exponent               : VarInt_Value;
      Max_Ack_Delay_Ms                 : VarInt_Value;
      Disable_Active_Migration         : Boolean;
      Active_CID_Limit                 : VarInt_Value;
      Max_Datagram_Frame_Size          : VarInt_Value;
      Grease_QUIC_Bit                  : Boolean;
      TP_Error                         : U64;
   end record;

   Default_Transport_Params : constant Transport_Params :=
     (Has_Original_DCID                => False,
      Original_DCID                    => Empty_CID,
      Has_Retry_SCID                   => False,
      Retry_SCID                       => Empty_CID,
      Has_Initial_SCID                 => False,
      Initial_SCID                     => Empty_CID,
      Has_Reset_Token                  => False,
      Reset_Token                      => [others => 0],
      Has_Preferred_Address            => False,
      Preferred_Address                => Empty_Preferred_Address,
      Max_Idle_Timeout                 => Default_Server_App_Config.Idle_Timeout_Ms,
      Max_UDP_Payload_Size             => Default_Server_App_Config.Max_UDP_Payload_Size,
      Initial_Max_Data                 => Default_Server_App_Config.Initial_Max_Data,
      Initial_Max_Stream_Data          => Default_Server_App_Config.Initial_Max_Stream_Data,
      Initial_Max_Stream_Data_Bidi_Rem => Default_Server_App_Config.Initial_Max_Stream_Data,
      Initial_Max_Stream_Data_Uni      => Default_Server_App_Config.Initial_Max_Stream_Data,
      Initial_Max_Streams_Bidi         => Default_Server_App_Config.Initial_Max_Streams_Bidi,
      Initial_Max_Streams_Uni          => Default_Server_App_Config.Initial_Max_Streams_Uni,
      Ack_Delay_Exponent               => Default_Server_App_Config.Ack_Delay_Exponent,
      Max_Ack_Delay_Ms                 => Default_Server_App_Config.Max_Ack_Delay_Ms,
      Disable_Active_Migration         => False,
      Active_CID_Limit                 => Default_Server_App_Config.Active_CID_Limit,
      Max_Datagram_Frame_Size          => 0,
      Grease_QUIC_Bit                  => False,
      TP_Error                         => Err_No_Error);

   --  RFC 8446 Section 7.1: Derive-Secret(Secret, Label, Transcript_Hash) =
   --  HKDF-Expand-Label(Secret, Label, Transcript_Hash, Hash.length), specified
   --  byte-for-byte against the independent RFC 2104 / RFC 8446 HkdfLabel model.
   function Derive_Secret
     (Secret          : SHA256_Digest;
      Label           : String;
      Transcript_Hash : SHA256_Digest) return SHA256_Digest
   with
     Global => null,
     Pre    => Label'Length <= 32,
     Post   => (for all I in 0 .. 31 =>
                  Derive_Secret'Result (1 + I) =
                    Spec_HMAC_SHA256
                      (Secret,
                       Build_TLS13_HKDF_Info (32, Label, Transcript_Hash)) (1 + I));

   function Derive_Secret_384
     (Secret          : SHA384_Digest;
      Label           : String;
      Transcript_Hash : SHA384_Digest) return SHA384_Digest
   with
     Global => null,
     Pre    => Label'Length <= 32,
     Post   => (for all I in 0 .. 47 =>
                  Derive_Secret_384'Result (1 + I) =
                    HMAC_384
                      (Secret,
                       Build_TLS13_HKDF_Info_384 (48, Label, Transcript_Hash)) (1 + I));

   --  RFC 8446 Section 7.1: Derive Handshake Secret & QUIC Handshake keys
   --  from X25519 Shared_Secret and SHA256(ClientHello || ServerHello).
   procedure Compute_Handshake_Keys
     (Shared_Secret    : X25519_Key;
      CH_SH_Hash       : SHA256_Digest;
      Handshake_Secret : out SHA256_Digest;
      Client_HS_Keys   : out QUIC_Keys;
      Server_HS_Keys   : out QUIC_Keys);

   procedure Compute_Handshake_Keys_Alg
     (Shared_Secret    : Byte_Array;
      CH_SH_Hash       : SHA256_Digest;
      Alg              : AEAD_Algorithm;
      Handshake_Secret : out SHA256_Digest;
      Client_HS_Keys   : out QUIC_Keys;
      Server_HS_Keys   : out QUIC_Keys;
      Is_V2            : Boolean := False)
   with Pre => Shared_Secret'Length in 32 | 64;

   procedure Compute_Handshake_Keys_384
     (Shared_Secret        : Byte_Array;
      CH_SH_Hash           : SHA384_Digest;
      Handshake_Secret_384 : out SHA384_Digest;
      Client_HS_Keys       : out QUIC_Keys;
      Server_HS_Keys       : out QUIC_Keys;
      Is_V2                : Boolean := False)
   with Pre => Shared_Secret'Length in 32 | 64;

   --  RFC 8446 Section 7.1: Derive Master Secret & QUIC 1-RTT Application keys
   --  from Handshake_Secret and SHA256(CH || SH || EE || Server_Finished).
   procedure Compute_Application_Keys
     (Handshake_Secret : SHA256_Digest;
      Server_HS_Hash   : SHA256_Digest;
      Client_App_Keys  : out QUIC_Keys;
      Server_App_Keys  : out QUIC_Keys);

   procedure Compute_Application_Keys_Alg
     (Handshake_Secret : SHA256_Digest;
      Server_HS_Hash   : SHA256_Digest;
      Alg              : AEAD_Algorithm;
      Client_App_Keys  : out QUIC_Keys;
      Server_App_Keys  : out QUIC_Keys;
      Is_V2            : Boolean := False);

   procedure Compute_Application_Keys_384
     (Handshake_Secret_384 : SHA384_Digest;
      Server_HS_Hash       : SHA384_Digest;
      Client_App_Keys      : out QUIC_Keys;
      Server_App_Keys      : out QUIC_Keys;
      Is_V2                : Boolean := False);

   --  RFC 9001 Section 6.1: Derive next-generation 1-RTT traffic keys ("quic ku").
   --  Header protection key (HP) is preserved unchanged per RFC 9001 Section 6.1.
   procedure Derive_Next_App_Keys
     (Current : QUIC_Keys;
      Next    : out QUIC_Keys)
   with
     Global => null,
     Post   => Next.Alg = Current.Alg
       and then Next.Is_V2 = Current.Is_V2
       and then Next.HP = Current.HP
       and then Next.HP_256 = Current.HP_256
       and then Next.HP_RK = Current.HP_RK;

   --  RFC 8446 Section 4.4.4: Finished verify_data = HMAC(finished_key, Transcript_Hash).
   function Compute_Finished_Verify_Data
     (Traffic_Secret  : SHA256_Digest;
      Transcript_Hash : SHA256_Digest) return SHA256_Digest;

   function Compute_Finished_Verify_Data_384
     (Traffic_Secret  : SHA384_Digest;
      Transcript_Hash : SHA384_Digest) return SHA384_Digest;

   --  Branch-free comparison of two 32-byte or 48-byte digests.  The postcondition
   --  specifies functional equality only; it does NOT prove constant-time execution.
   function Digests_Equal_CT (A, B : SHA256_Digest) return Boolean
   with
     Global => null,
     Post   => Digests_Equal_CT'Result = (for all I in 1 .. 32 => A (I) = B (I));

   function Digests_384_Equal_CT (A, B : SHA384_Digest) return Boolean
   with
     Global => null,
     Post   => Digests_384_Equal_CT'Result = (for all I in 1 .. 48 => A (I) = B (I));

   --  Encode / Decode RFC 9000 Section 18 QUIC Transport Parameters
   procedure Encode_Transport_Params
     (Params  : Transport_Params;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Post =>
       (if Status = Ok then
          Offset <= Buf'Last
          and then Written >= 1
          and then Written <= Buf'Last - Offset + 1
        else
          Written = 0);

   procedure Decode_Transport_Params
     (Buf    : Byte_Array;
      Offset : Positive;
      Limit  : Natural;
      Params : out Transport_Params;
      Status : out Status_Code)
   with
     Pre => Buf'First = 1
       and then Buf'Length <= Max_Handshake_Buf
       and then Limit <= Buf'Last;

   --  Encode / Decode TLS 1.3 ClientHello (X25519 key_share + QUIC Transport Params)
   procedure Encode_Client_Hello
     (Client_Random : Random_Bytes;
      Client_PubKey : X25519_Key;
      Params        : Transport_Params;
      Buf           : in out Byte_Array;
      Offset        : Positive;
      Written       : out Natural;
      Status        : out Status_Code)
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Post =>
       (if Status = Ok then
          Offset <= Buf'Last
          and then Written >= 4
          and then Written <= Buf'Last - Offset + 1
          and then Buf (Offset) = HS_Client_Hello
        else
          Written = 0);

   procedure Decode_Client_Hello
     (Buf           : Byte_Array;
      Offset        : Positive;
      Limit         : Natural;
      Client_Random : out Random_Bytes;
      Client_PubKey : out X25519_Key;
      Params        : out Transport_Params;
      Consumed      : out Natural;
      Status        : out Status_Code)
   with
     Pre  => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Limit <= Buf'Last,
     Post =>
       (if Status = Ok then
          Offset <= Limit
          and then Consumed >= 4
          and then Consumed <= Limit - Offset + 1
        else
          Consumed = 0);

   --  Encode / Decode TLS 1.3 ServerHello (X25519 key_share + supported_versions 1.3)
   procedure Encode_Server_Hello
     (Server_Random : Random_Bytes;
      Server_PubKey : X25519_Key;
      Buf           : in out Byte_Array;
      Offset        : Positive;
      Written       : out Natural;
      Status        : out Status_Code)
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Post =>
       (if Status = Ok then
          Offset <= Buf'Last
          and then Written >= 4
          and then Written <= Buf'Last - Offset + 1
          and then Buf (Offset) = HS_Server_Hello
        else
          Written = 0);

   procedure Decode_Server_Hello
     (Buf           : Byte_Array;
      Offset        : Positive;
      Limit         : Natural;
      Server_Random : out Random_Bytes;
      Server_PubKey : out X25519_Key;
      Consumed      : out Natural;
      Status        : out Status_Code)
   with
     Pre  => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Limit <= Buf'Last,
     Post =>
       (if Status = Ok then
          Offset <= Limit
          and then Consumed >= 4
          and then Consumed <= Limit - Offset + 1
        else
          Consumed = 0);

   --  Encode / Decode TLS 1.3 EncryptedExtensions (carrying QUIC Transport Params)
   procedure Encode_Encrypted_Extensions
     (Params  : Transport_Params;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Post =>
       (if Status = Ok then
          Offset <= Buf'Last
          and then Written >= 6
          and then Written <= Buf'Last - Offset + 1
          and then Buf (Offset) = HS_Encrypted_Extensions
        else
          Written = 0);

   procedure Decode_Encrypted_Extensions
     (Buf      : Byte_Array;
      Offset   : Positive;
      Limit    : Natural;
      Params   : out Transport_Params;
      Consumed : out Natural;
      Status   : out Status_Code)
   with
     Pre  => Buf'First = 1
       and then Buf'Length <= Max_Handshake_Buf
       and then Limit <= Buf'Last,
     Post =>
       (if Status = Ok then
          Offset <= Limit
          and then Consumed >= 6
          and then Consumed <= Limit - Offset + 1
        else
          Consumed = 0);

   --  Encode / Decode TLS 1.3 Finished message (4-byte header + 32-byte verify_data = 36B)
   procedure Encode_Finished
     (Verify_Data : SHA256_Digest;
      Buf         : in out Byte_Array;
      Offset      : Positive;
      Written     : out Natural;
      Status      : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Handshake_Buf,
     Contract_Cases =>
       (Offset > Buf'Last or else Buf'Last - Offset + 1 < 36 =>
          Status = Buffer_Too_Small and then Written = 0 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = 36
          and then Buf (Offset) = HS_Finished
          and then Buf (Offset + 1) = 0
          and then Buf (Offset + 2) = 0
          and then Buf (Offset + 3) = 32
          and then (for all I in 1 .. 32 => Buf (Offset + 3 + I) = Verify_Data (I))
          and then (for all J in Buf'Range =>
                      (if J < Offset or else J > Offset + 35 then Buf (J) = Buf'Old (J))));

   --  RFC 8446 Section 4.4.4: Finished = HandshakeType(20) || uint24(32) || verify_data.
   procedure Decode_Finished
     (Buf         : Byte_Array;
      Offset      : Positive;
      Limit       : Natural;
      Verify_Data : out SHA256_Digest;
      Consumed    : out Natural;
      Status      : out Status_Code)
   with
     Global => null,
     Pre    => Buf'First = 1
       and then Buf'Length <= Max_Handshake_Buf
       and then Limit <= Buf'Last,
     Post   =>
       (Status in Ok | Buffer_Too_Small | Invalid_Header)
       and then
       (if Offset <= Limit
          and then Limit - Offset + 1 >= 36
          and then Buf (Offset) = HS_Finished
          and then Buf (Offset + 1) = 0
          and then Buf (Offset + 2) = 0
          and then Buf (Offset + 3) = 32
        then Status = Ok)
       and then
       (if Status = Ok then
          Offset <= Limit
          and then Limit - Offset + 1 >= 36
          and then Consumed = 36
          and then Buf (Offset) = HS_Finished
          and then Natural (Buf (Offset + 1)) * 65536
                   + Natural (Buf (Offset + 2)) * 256
                   + Natural (Buf (Offset + 3)) = 32
          and then (for all I in 1 .. 32 => Verify_Data (I) = Buf (Offset + 3 + I))
        else
          Consumed = 0 and then Verify_Data = Zero_Digest);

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
   with
     Pre  => Buf'First = 1
       and then Buf'Length <= Max_Handshake_Buf
       and then Limit <= Buf'Last,
     Post =>
       (if Status = Ok then
          Offset <= Limit
          and then Consumed >= 4
          and then Consumed <= Limit - Offset + 1
        else
          Consumed = 0);

   procedure Encode_Encrypted_Extensions_ALPN
     (Params             : Transport_Params;
      ALPN               : Negotiated_ALPN;
      Buf                : in out Byte_Array;
      Offset             : Positive;
      Written            : out Natural;
      Status             : out Status_Code;
      Include_Early_Data : Boolean := False)
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Handshake_Buf,
     Post =>
       (if Status = Ok then
          Offset <= Buf'Last
          and then Written >= 6
          and then Written <= Buf'Last - Offset + 1
          and then Buf (Offset) = HS_Encrypted_Extensions
        else
          Written = 0);

   --  RFC 8446 Section 4.4.2: Encode TLS 1.3 Certificate message wrapping a DER cert/chain.
   procedure Encode_Certificate
     (Cert_DER : Byte_Array;
      Buf      : in out Byte_Array;
      Offset   : Positive;
      Written  : out Natural;
      Status   : out Status_Code)
   with
     Pre  => Buf'First = 1
       and then Buf'Length <= Max_Handshake_Buf
       and then Cert_DER'Length > 0
       and then Cert_DER'Length <= App_Max_Cert_Size,
     Post =>
       (if Status = Ok then
          Offset <= Buf'Last
          and then Written >= 13 + Cert_DER'Length
          and then Written <= 38 + Cert_DER'Length
          and then Written <= Buf'Last - Offset + 1
          and then Buf (Offset) = HS_Certificate
        else
          Written = 0);

   --  RFC 8446 Section 4.4.3 CertificateVerify context strings (33 bytes each).
   Server_CV_Context : constant String := "TLS 1.3, server CertificateVerify";
   Client_CV_Context : constant String := "TLS 1.3, client CertificateVerify";

   --  Independent RFC 8446 Section 4.4.3 signed-content layout:
   --    64 x 0x20 || context string (33 B) || 0x00 || Transcript-Hash.
   function Is_CV_Input_Layout
     (R   : Byte_Array;
      Ctx : String;
      TH  : Byte_Array) return Boolean
   is
     (R'First = 1
      and then TH'First = 1
      and then TH'Length <= 48
      and then R'Length = 98 + TH'Length
      and then Ctx'First = 1
      and then Ctx'Length = 33
      and then (for all I in 1 .. 64 => R (I) = 16#20#)
      and then (for all I in 0 .. 32 => R (65 + I) = Byte (Character'Pos (Ctx (1 + I))))
      and then R (98) = 0
      and then (for all I in 1 .. TH'Length => R (98 + I) = TH (I)))
   with Ghost, Global => null;

   --  RFC 8446 Section 4.4.3: Build 130-byte (SHA-256) or 146-byte (SHA-384) CertificateVerify input.
   function Build_Cert_Verify_Input
     (Transcript_Hash : SHA256_Digest) return Cert_Verify_Input
   with
     Global => null,
     Post   => Is_CV_Input_Layout
                 (Build_Cert_Verify_Input'Result, Server_CV_Context, Transcript_Hash);

   function Build_Cert_Verify_Input_384
     (Transcript_Hash : SHA384_Digest) return Cert_Verify_Input_384
   with
     Global => null,
     Post   => Is_CV_Input_Layout
                 (Build_Cert_Verify_Input_384'Result, Server_CV_Context, Transcript_Hash);

   procedure Encode_Finished_384
     (Verify_Data : SHA384_Digest;
      Buf         : in out Byte_Array;
      Offset      : Positive;
      Written     : out Natural;
      Status      : out Status_Code)
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Handshake_Buf,
     Post =>
       (if Status = Ok then
          Offset <= Buf'Last
          and then Written = 52
          and then Written <= Buf'Last - Offset + 1
          and then Buf (Offset) = HS_Finished
        else
          Written = 0);

   procedure Decode_Finished_384
     (Buf         : Byte_Array;
      Offset      : Positive;
      Limit       : Natural;
      Verify_Data : out SHA384_Digest;
      Consumed    : out Natural;
      Status      : out Status_Code)
   with
     Pre  => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Limit <= Buf'Last,
     Post =>
       (if Status = Ok then
          Offset <= Limit and then Consumed = 52
        else
          Consumed = 0 and then Verify_Data = Zero_Digest_384);

   --  RFC 8446 Section 4.4.3: Encode TLS 1.3 CertificateVerify (Ed25519 = 0x0807, 64B sig = 72B).
   procedure Encode_Certificate_Verify
     (Signature : Ed25519_Signature;
      Buf       : in out Byte_Array;
      Offset    : Positive;
      Written   : out Natural;
      Status    : out Status_Code)
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Handshake_Buf,
     Post =>
       (if Status = Ok then
          Offset <= Buf'Last
          and then Written = 72
          and then Written <= Buf'Last - Offset + 1
          and then Buf (Offset) = HS_Certificate_Verify
        else
          Written = 0);

   --  Encode TLS 1.3 CertificateVerify for any scheme (0x0807 Ed25519, 0x0403 ECDSA-P256, 0x0804/5 RSA-PSS).
   procedure Encode_Certificate_Verify_Scheme
     (Sig_Alg_ID : U16;
      Signature  : Byte_Array;
      Buf        : in out Byte_Array;
      Offset     : Positive;
      Written    : out Natural;
      Status     : out Status_Code)
   with
     Pre  => Buf'First = 1
       and then Buf'Length <= Max_Handshake_Buf
       and then Signature'Length >= 8
       and then Signature'Length <= 512,
     Post =>
       (if Status = Ok then
          Offset <= Buf'Last
          and then Written = 8 + Signature'Length
          and then Written <= Buf'Last - Offset + 1
          and then Buf (Offset) = HS_Certificate_Verify
        else
          Written = 0);

   --  Encode ServerHello with explicit negotiated AEAD cipher (0x1301, 0x1302, or 0x1303).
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
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Post =>
       (if Status = Ok then
          Offset <= Buf'Last
          and then Written >= 4
          and then Written <= Buf'Last - Offset + 1
          and then Buf (Offset) = HS_Server_Hello
        else
          Written = 0);

   --  Full ClientHello decoder reporting negotiated AEAD cipher + client signature support + ALPN.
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
   with
     Pre  => Buf'First = 1
       and then Buf'Length <= Max_Handshake_Buf
       and then Limit <= Buf'Last,
     Post =>
       (if Status = Ok then
          Offset <= Limit
          and then Consumed >= 4
          and then Consumed <= Limit - Offset + 1
        else
          Consumed = 0);

   --  Auto-detect whether an X.509 DER certificate carries an ECDSA P-256 public key OID.
   function Cert_Is_ECDSA_P256 (Cert_DER : Byte_Array) return Boolean with
     Pre => Cert_DER'Length <= App_Max_Cert_Size;

   --  RFC 8446 Section 7.1: PSK-seeded Handshake key schedule for 0-RTT resumption.
   procedure Compute_Handshake_Keys_Early_Alg
     (Early_Secret     : SHA256_Digest;
      Shared_Secret    : X25519_Key;
      CH_SH_Hash       : SHA256_Digest;
      Alg              : AEAD_Algorithm;
      Handshake_Secret : out SHA256_Digest;
      Client_HS_Keys   : out QUIC_Keys;
      Server_HS_Keys   : out QUIC_Keys;
      Is_V2            : Boolean := False);

   procedure Compute_Handshake_Keys_Early_384
     (Early_Secret_384     : SHA384_Digest;
      Shared_Secret        : X25519_Key;
      CH_SH_Hash           : SHA384_Digest;
      Handshake_Secret_384 : out SHA384_Digest;
      Client_HS_Keys       : out QUIC_Keys;
      Server_HS_Keys       : out QUIC_Keys;
      Is_V2                : Boolean := False);

   --  RFC 8446 Section 4.6.1 / RFC 9001 Section 4.6.1:
   --  Build an encrypted stateless NewSessionTicket (0x04) advertising 0-RTT support.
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
   with
     Pre  => Out_Msg'First = 1 and then Out_Msg'Length >= 160,
     Post =>
       (if Status = Ok then
          Out_Len >= 80 and then Out_Len <= Out_Msg'Last
          and then Out_Msg (1) = HS_New_Session_Ticket
        else
          Out_Len = 0);

   --  Decode pre_shared_key (0x0029) & early_data (0x002A) extensions from ClientHello.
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
   with
     Pre => Buf'First = 1
       and then Buf'Length <= Max_Handshake_Buf
       and then Limit <= Buf'Last;

   --  Decrypt stateless session ticket, verify RFC 8446 PSK binder in constant time,
   --  and derive Early_Secret + Client_0RTT_Keys for 0-RTT early data.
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
   with
     Global => null,
     Pre    => Buf'First = 1
       and then Buf'Length <= Max_Handshake_Buf
       and then Offset <= Buf'Last
       and then Full_CH_Len <= Buf'Last - Offset + 1,
     Post   =>
       --  RFC 8446 §4.2.10 / RFC 9001 §4.6.1: early data is accepted only on an
       --  authenticated PSK, an offered early_data extension, and a fresh ticket.
       (if Accepted_Early then
          Accepted_PSK
          and then Offered_Early_Data
          and then Now_Ms >= Issued_Ms
          and then Now_Ms - Issued_Ms <= Max_Early_Age_Ms)
       and then
       --  Fail-closed: no PSK-derived secret or 0-RTT key escapes a rejected binder.
       (if not Accepted_PSK then
          not Accepted_Early
          and then Early_Secret = Zero_Digest
          and then Early_Secret_384 = Zero_Digest_384)
       and then (if not Accepted_Early then Client_0RTT_Keys = Zero_Keys);

   --  Parse NewSessionTicket (0x04) to recover opaque ticket identity bytes.
   procedure Decode_New_Session_Ticket
     (Buf        : Byte_Array;
      Offset     : Positive;
      Limit      : Natural;
      Ticket     : out Ticket_Buffer;
      Ticket_Len : out Natural;
      Consumed   : out Natural;
      Status     : out Status_Code)
   with
     Pre => Buf'First = 1 and then Limit <= Buf'Last;

   --  Encode ClientHello offering early_data (0x002A) + pre_shared_key (0x0029) with binder.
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
   with
     Pre => Buf'First = 1
       and then Buf'Length <= Max_Handshake_Buf
       and then Ticket'Length >= 1
       and then Ticket'Length <= Max_Ticket_Len;

   --  RFC 8446 Section 4.1.4: Encode HelloRetryRequest ServerHello selecting a key_share group.
   procedure Encode_Hello_Retry_Request
     (Alg            : AEAD_Algorithm;
      Selected_Group : U16;
      Buf            : in out Byte_Array;
      Offset         : Positive;
      Written        : out Natural;
      Status         : out Status_Code;
      Session_ID     : Session_ID_Bytes  := Zero_Session_ID;
      Session_ID_Len : Session_ID_Length := 0)
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Handshake_Buf,
     Post => (if Status = Ok then Written = 56 + Session_ID_Len else Written = 0);

   --  RFC 8446 Section 4.4.1: Synthetic message_hash = [0xFE, 0x00, 0x00, HLen] || Hash(CH1).
   procedure Build_HRR_Message_Hash
     (CH1        : Byte_Array;
      Use_SHA384 : Boolean;
      Out_Buf    : out Byte_Array;
      Out_Len    : out Natural)
   with
     Global => null,
     Pre    => CH1'Length <= Max_Handshake_Buf
       and then Out_Buf'First = 1
       and then Out_Buf'Length >= 52,
     Post   => Out_Len = (if Use_SHA384 then 52 else 36)
       and then Out_Buf (1) = HS_Message_Hash
       and then Out_Buf (2) = 0
       and then Out_Buf (3) = 0
       and then Out_Buf (4) = Byte (Out_Len - 4)
       and then
         (if Use_SHA384 then
            (for all I in 1 .. 48 =>
               Out_Buf (4 + I) = Sparquic.SHA512.Hash_384 (CH1) (I))
          else
            (for all I in 1 .. 32 =>
               Out_Buf (4 + I) = Sparquic.SHA256.Hash (CH1) (I)));

   --  RFC 10024: ServerHello carries the ML-KEM ciphertext followed by the X25519 share.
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
   with
     Pre => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Post => (if Status = Ok then Written = 1178 + Session_ID_Len
              and then Offset <= Buf'Last
              and then Written <= Buf'Last - Offset + 1 else Written = 0);

   --  RFC 8446: Encode ServerHello with a 65-byte uncompressed P-256 key share.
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
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Handshake_Buf,
     Post => (if Status = Ok then
                Written >= 123 and then Written <= 161
              else
                Written = 0);

   --  Extended ClientHello decoder supporting X25519/secp256r1 key_shares, SNI (0x0000),
   --  OCSP status_request (0x0005), Ed25519/P-256/RSA-PSS signature algorithms, and HRR.
   --  RFC 8446 §4.2.1: the ClientHello version vector contains 16-bit values.
   function Offers_TLS13 (Versions : Byte_Array) return Boolean is
     (Versions'Length in 3 .. 255
      and then Versions'Length mod 2 = 1
      and then Natural (Versions (Versions'First)) = Versions'Length - 1
      and then
        (for some I in 0 .. (Versions'Length - 3) / 2 =>
           Versions (Versions'First + 2 * I + 1) = 3
           and then Versions (Versions'First + 2 * I + 2) = 4))
   with Global => null;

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
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Handshake_Buf and then Limit <= Buf'Last,
     Post => (if Status = Ok then
                Offset <= Limit
                and then Consumed >= 4
                and then Consumed <= Limit - Offset + 1
              else
                Consumed = 0);

   --  Auto-detect whether an X.509 DER certificate carries an RSA public key OID (1.2.840.113549.1.1.1).
   function Cert_Is_RSA (Cert_DER : Byte_Array) return Boolean with
     Pre => Cert_DER'Length <= App_Max_Cert_Size;

   --  Encode TLS 1.3 Certificate (0x0B) with optional stapled OCSP status_request (0x0005).
   procedure Encode_Certificate_With_OCSP
     (Cert_DER : Byte_Array;
      Has_OCSP : Boolean;
      OCSP_DER : Byte_Array;
      Buf      : in out Byte_Array;
      Offset   : Positive;
      Written  : out Natural;
      Status   : out Status_Code)
   with
     Pre  => Buf'First = 1
       and then Buf'Length <= Max_Handshake_Buf
       and then Cert_DER'Length in 1 .. App_Max_Cert_Size
       and then OCSP_DER'Length <= 1600,
     Post =>
       (if Status = Ok then
          Offset <= Buf'Last
          and then Written >= 13 + Cert_DER'Length
          and then Written <= 38 + Cert_DER'Length
            + (if Has_OCSP and then OCSP_DER'Length > 0
               then 8 + OCSP_DER'Length else 0)
          and then Written <= Buf'Last - Offset + 1
          and then Buf (Offset) = HS_Certificate
        else
          Written = 0);

   --  Encode TLS 1.3 CertificateRequest (0x0D) requesting mTLS client certificate authentication.
   procedure Encode_Certificate_Request
     (Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   with
     Pre  => Buf'First = 1 and then Buf'Length <= Max_Handshake_Buf,
     Post =>
       (if Status = Ok then
          Offset <= Buf'Last
          and then Written = 21
          and then Written <= Buf'Last - Offset + 1
          and then Buf (Offset) = HS_Certificate_Request
        else
          Written = 0);

   --  Build 130B (SHA-256) or 146B (SHA-384) "TLS 1.3, client CertificateVerify" input.
   function Build_Client_Cert_Verify_Input
     (Transcript_Hash : SHA256_Digest) return Cert_Verify_Input
   with
     Global => null,
     Post   => Is_CV_Input_Layout
                 (Build_Client_Cert_Verify_Input'Result, Client_CV_Context, Transcript_Hash);

   function Build_Client_Cert_Verify_Input_384
     (Transcript_Hash : SHA384_Digest) return Cert_Verify_Input_384
   with
     Global => null,
     Post   => Is_CV_Input_Layout
                 (Build_Client_Cert_Verify_Input_384'Result, Client_CV_Context, Transcript_Hash);

   --  Decode client Certificate (0x0B) + CertificateVerify (0x0F) messages from Handshake CRYPTO.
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
   with
     Pre  => Buf'First = 1
       and then Buf'Length <= Max_Handshake_Buf
       and then Limit <= Buf'Last,
     Post =>
       (if Status = Ok then
          Offset <= Limit
          and then Cert_Msg_Len >= 13
          and then CV_Msg_Len >= 16
          and then Cert_Msg_Len <= Limit - Offset + 1 - CV_Msg_Len
          and then Consumed = Cert_Msg_Len + CV_Msg_Len
          and then Leaf_Len in 1 .. App_Max_Cert_Size
          and then Leaf_Offset >= Offset
          and then Leaf_Offset + Leaf_Len - 1 <= Limit
          and then Sig_Len in 8 .. 512
          and then Sig_Offset >= Offset
          and then Sig_Offset + Sig_Len - 1 <= Limit
        else
          Consumed = 0);

end Sparquic.TLS13;
