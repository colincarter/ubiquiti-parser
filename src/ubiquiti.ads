--  Parser for Ubiquiti device discovery packets.
--
--  The whole package is SPARK. `alr gnatprove` proves that no input can make
--  it read out of bounds, overflow, fail a range check or loop forever, and
--  that the contracts below hold. It uses no heap and no pointers, so
--  use-after-free and dangling pointers cannot happen.

package Ubiquiti with SPARK_Mode is

   type Byte is mod 2**8;
   type Byte_Array is array (Natural range <>) of Byte;

   --  Size of the packet header on the wire: version, cmd and a big-endian
   --  length.
   Header_Size : constant := 4;

   --  Bytes in an IPINFO field: a 6 byte MAC followed by a 4 byte IPv4
   --  address.
   IPInfo_Length : constant := 6 + 4;

   --  Most unique IP/MAC pairs a packet may hold. Storage is fixed, so a
   --  packet with more returns Too_Many_Addresses.
   Max_Addresses : constant := 16;

   --  Field (TLV) types in a v2 packet. Any other type is skipped.
   HW_Addr     : constant Byte := 16#01#;
   IP_Info     : constant Byte := 16#02#;
   FW_Version  : constant Byte := 16#03#;
   Uptime      : constant Byte := 16#0a#;
   Hostname    : constant Byte := 16#0b#;
   Platform    : constant Byte := 16#0c#;
   ESSID       : constant Byte := 16#0d#;
   WMode       : constant Byte := 16#0e#;
   Seq         : constant Byte := 16#12#;
   Source_MAC  : constant Byte := 16#13#;
   Model       : constant Byte := 16#15#;
   Short_Ver   : constant Byte := 16#16#;
   Default     : constant Byte := 16#17#;
   Locating    : constant Byte := 16#18#;
   DHCPC       : constant Byte := 16#19#;
   DHCPC_Bound : constant Byte := 16#1a#;
   Req_FW      : constant Byte := 16#1b#;
   SSHD_Port   : constant Byte := 16#1c#;

   subtype U16 is Natural range 0 .. 65_535;

   type Header is record
      Version : Byte := 0;
      Cmd     : Byte := 0;
      Length  : U16  := 0;
   end record;

   type Protocol is (None, V1, V2);

   type MAC_Address is array (1 .. 6) of Byte;
   type IP4_Address is array (1 .. 4) of Byte;

   type IP_MAC_Address is record
      IP  : IP4_Address := [others => 0];
      MAC : MAC_Address := [others => 0];
   end record;

   subtype Address_Count is Natural range 0 .. Max_Addresses;
   subtype Address_Index is Positive range 1 .. Max_Addresses;
   type Address_Array is array (Address_Index) of IP_MAC_Address;

   type Packet is record
      Head      : Header        := (others => <>);
      Proto     : Protocol      := None;
      --  Addresses (1 .. Count) are the unique IP/MAC pairs, in packet order.
      Count     : Address_Count := 0;
      Addresses : Address_Array := [others => (others => <>)];
   end record;

   Empty_Packet : constant Packet := (others => <>);

   type Status is
     (OK,
      Too_Short,              --  Fewer bytes than a header.
      Length_Past_Buffer,     --  The header's length runs past the buffer.
      Empty_V1,               --  A v1 packet with cmd 0 and no body.
      Truncated_Field_Header, --  Too few bytes for a field's type and length.
      Truncated_Field,        --  A field's length runs past the packet.
      Short_IP_Info,          --  IPINFO too short for a MAC and an IPv4.
      Too_Many_Addresses,     --  More than Max_Addresses unique pairs.
      Unsupported);           --  A version/cmd this parser does not handle.

   function Contains (P : Packet; A : IP_MAC_Address) return Boolean
   is (for some I in 1 .. P.Count => P.Addresses (I) = A);

   function No_Duplicates (P : Packet) return Boolean
   is (for all I in 1 .. P.Count =>
         (for all J in I + 1 .. P.Count => P.Addresses (I) /= P.Addresses (J)));

   --  Parse one discovery packet. Bytes after the length given in the header
   --  are ignored. On error, Result is Empty_Packet.
   procedure Parse (Data : Byte_Array; Result : out Packet; Error : out Status)
   with
     Pre  => Data'Last < Natural'Last,
     Post =>
       No_Duplicates (Result)
       and then (if Error /= OK then Result = Empty_Packet)
       and then (if Error = OK
                 then Result.Proto /= None
                      and then Result.Head.Length <= Data'Length - Header_Size)
       and then (if Result.Proto = V1 then Result.Count = 0);

   --  "192.168.1.20 -> FC:EC:DA:19:63:F0"
   function Image (A : IP_MAC_Address) return String
   with Post => Image'Result'Length <= 36;

end Ubiquiti;
