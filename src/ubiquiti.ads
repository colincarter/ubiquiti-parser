--  Parser for Ubiquiti device discovery packets, in plain Ada (no SPARK).
--
--  Memory safety comes from Ada's runtime checks, which the build keeps on
--  in every profile: every array index, slice and range is checked, and a
--  failed check raises an exception instead of touching the wrong memory.
--  The address list is a standard container, so there is no manual memory
--  management, and restrictions.adc forbids unchecked conversions,
--  deallocation, allocators, raw addresses and suppressing checks.
--
--  Malformed input raises one of the exceptions below, with a message
--  giving the detail.

with Ada.Containers.Vectors;

package Ubiquiti is

   type Byte is mod 2**8;
   type Byte_Array is array (Natural range <>) of Byte;

   --  Size of the packet header on the wire: version, cmd and a big-endian
   --  length.
   Header_Size : constant := 4;

   --  Bytes in an IPINFO field: a 6 byte MAC followed by a 4 byte IPv4
   --  address.
   IPInfo_Length : constant := 6 + 4;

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

   type Protocol is (V1, V2);

   type MAC_Address is array (1 .. 6) of Byte;
   type IP4_Address is array (1 .. 4) of Byte;

   type IP_MAC_Address is record
      IP  : IP4_Address := [others => 0];
      MAC : MAC_Address := [others => 0];
   end record;

   package Address_Vectors is new Ada.Containers.Vectors
     (Index_Type => Positive, Element_Type => IP_MAC_Address);

   type Packet is record
      Head      : Header;
      Proto     : Protocol;
      --  The unique IP/MAC pairs, in the order they appear.
      Addresses : Address_Vectors.Vector;
   end record;

   --  Raised by Parse for malformed or unsupported packets.
   Too_Short              : exception; --  Fewer bytes than a header.
   Length_Past_Buffer     : exception; --  The header's length runs past the data.
   Empty_V1               : exception; --  A v1 packet with cmd 0 and no body.
   Truncated_Field_Header : exception; --  Too few bytes for a field's type and length.
   Truncated_Field        : exception; --  A field's length runs past the packet.
   Short_IP_Info          : exception; --  IPINFO too short for a MAC and an IPv4.
   Unsupported            : exception; --  A version/cmd this parser does not handle.

   function No_Duplicates (Addresses : Address_Vectors.Vector) return Boolean;

   --  Parse one discovery packet. Bytes after the length given in the header
   --  are ignored. Raises one of the exceptions above if the packet is
   --  malformed. The contracts are checked at run time.
   function Parse (Data : Byte_Array) return Packet
   with
     Pre  => Data'Last < Natural'Last,
     Post =>
       Parse'Result.Head.Length <= Data'Length - Header_Size
       and then No_Duplicates (Parse'Result.Addresses)
       and then (if Parse'Result.Proto = V1 then Parse'Result.Addresses.Is_Empty);

   --  "192.168.1.20 -> FC:EC:DA:19:63:F0"
   function Image (A : IP_MAC_Address) return String
   with Post => Image'Result'Length <= 36;

end Ubiquiti;
