// Parser for Ubiquiti device discovery packets, verified with Dafny.
//
// `dafny verify` proves, for every possible input:
// - every sequence index and slice is in bounds, and every number fits its
//   type, so no runtime check can fail;
// - parsing always terminates;
// - a successful result has no duplicate addresses, its header length fits
//   the data, and a v1 packet has no addresses (Parse's postcondition);
// - bytes after the length given in the header never change the result
//   (lemma IgnoresTrailingBytes);
// - an address's text is at most 36 characters.
//
// Data is held in immutable sequences, so there is no aliasing, no manual
// memory management and nothing to free.

module Ubiquiti {

  newtype byte = x: int | 0 <= x < 256
  newtype u16 = x: int | 0 <= x < 65536

  // Size of the packet header on the wire: version, cmd and a big-endian length.
  const HeaderSize := 4

  // An IPINFO field: a 6 byte MAC followed by a 4 byte IPv4 address.
  const MacLength := 6
  const IpLength := 4
  const IpInfoLength := MacLength + IpLength

  // Field (TLV) types in a v2 packet. Any other type is skipped.
  const HwAddr: byte := 0x01
  const IpInfo: byte := 0x02
  const FwVersion: byte := 0x03
  const Uptime: byte := 0x0a
  const Hostname: byte := 0x0b
  const Platform: byte := 0x0c
  const Essid: byte := 0x0d
  const WMode: byte := 0x0e
  const Seq: byte := 0x12
  const SourceMac: byte := 0x13
  const Model: byte := 0x15
  const ShortVer: byte := 0x16
  const Default: byte := 0x17
  const Locating: byte := 0x18
  const Dhcpc: byte := 0x19
  const DhcpcBound: byte := 0x1a
  const ReqFw: byte := 0x1b
  const SshdPort: byte := 0x1c

  datatype Header = Header(version: byte, cmd: byte, length: u16)

  datatype Protocol = V1 | V2

  type Ipv4Address = s: seq<byte> | |s| == IpLength witness [0, 0, 0, 0]
  type MacAddress = s: seq<byte> | |s| == MacLength witness [0, 0, 0, 0, 0, 0]

  // An IPv4 address and the MAC it belongs to.
  datatype IpMacAddress = IpMacAddress(ip: Ipv4Address, mac: MacAddress)

  // The unique IP/MAC pairs are kept in the order they appear.
  datatype Packet = Packet(header: Header, protocol: Protocol, addresses: seq<IpMacAddress>)

  datatype ErrorKind =
    | TooShort              // fewer bytes than the header
    | LengthPastBuffer      // the header's length runs past the data
    | EmptyV1               // a v1 packet with no body
    | TruncatedFieldHeader  // fewer than 3 bytes left for a field's type and length
    | TruncatedField        // a field's length runs past the packet
    | ShortIpInfo           // IPINFO shorter than a MAC and an IPv4 address
    | Unsupported           // a version or cmd this parser doesn't handle

  datatype Result =
    | Ok(packet: Packet)
    | Err(kind: ErrorKind, detail: string)

  predicate NoDuplicates(s: seq<IpMacAddress>) {
    forall i, j :: 0 <= i < j < |s| ==> s[i] != s[j]
  }

  // Parses one discovery packet. Bytes after the length given in the
  // header are ignored.
  function Parse(data: seq<byte>): (r: Result)
    ensures r.Ok? ==>
      && |data| >= HeaderSize
      && r.packet.header.length as int <= |data| - HeaderSize
      && NoDuplicates(r.packet.addresses)
      && (r.packet.protocol == V1 ==> r.packet.addresses == [])
  {
    if |data| < HeaderSize then
      Err(TooShort, NatToString(|data|) + " bytes")
    else
      var header := Header(data[0], data[1], ReadU16(data, 2));
      var length := header.length as int;
      var available := |data| - HeaderSize;
      if length > available then
        Err(LengthPastBuffer,
            "header says " + NatToString(length) + " bytes, " + NatToString(available) + " available")
      else if header.version == 1 && header.cmd == 0 then
        if length == 0 then Err(EmptyV1, "") else Ok(Packet(header, V1, []))
      else if header.version == 2 then
        // Stop at the length the header gives; ignore any bytes after it.
        match ParseFields(data[HeaderSize .. HeaderSize + length], 0, [])
        case Fields(addresses) => Ok(Packet(header, V2, addresses))
        case FieldsError(kind, detail) => Err(kind, detail)
      else
        Err(Unsupported, "version " + NatToString(header.version as int) +
                         " cmd " + NatToString(header.cmd as int))
  }

  // Proof that bytes after the header's length never change the result.
  lemma IgnoresTrailingBytes(data: seq<byte>, extra: seq<byte>)
    requires |data| >= HeaderSize
    requires ReadU16(data, 2) as int <= |data| - HeaderSize
    ensures Parse(data + extra) == Parse(data)
  {
    var length := ReadU16(data, 2) as int;
    assert (data + extra)[..HeaderSize] == data[..HeaderSize];
    assert (data + extra)[HeaderSize .. HeaderSize + length] == data[HeaderSize .. HeaderSize + length];
  }

  datatype FieldsResult =
    | Fields(addresses: seq<IpMacAddress>)
    | FieldsError(kind: ErrorKind, detail: string)

  // Walks the TLV fields from fields[pos], adding each new IP/MAC pair to acc.
  function ParseFields(fields: seq<byte>, pos: nat, acc: seq<IpMacAddress>): (r: FieldsResult)
    requires pos <= |fields|
    requires NoDuplicates(acc)
    ensures r.Fields? ==> NoDuplicates(r.addresses)
    decreases |fields| - pos
  {
    if pos == |fields| then
      Fields(acc)
    else if |fields| - pos < 3 then
      FieldsError(TruncatedFieldHeader, NatToString(|fields| - pos) + " bytes left")
    else
      var kind := fields[pos];
      var length := ReadU16(fields, pos + 1) as int;
      var start := pos + 3;
      if length > |fields| - start then
        FieldsError(TruncatedField,
                    "type " + NatToString(kind as int) + " needs " + NatToString(length) +
                    " bytes, " + NatToString(|fields| - start) + " left")
      else if kind != IpInfo then
        ParseFields(fields, start + length, acc)
      else if length < IpInfoLength then
        FieldsError(ShortIpInfo,
                    NatToString(length) + " bytes, needs " + NatToString(IpInfoLength))
      else
        var address := IpMacAddress(fields[start + MacLength .. start + IpInfoLength],
                                    fields[start .. start + MacLength]);
        if address in acc then
          ParseFields(fields, start + length, acc)
        else
          ParseFields(fields, start + length, acc + [address])
  }

  // Big-endian 16-bit value at data[at] and data[at + 1].
  function ReadU16(data: seq<byte>, at: nat): u16
    requires at + 1 < |data|
  {
    (data[at] as int * 256 + data[at + 1] as int) as u16
  }

  // A short description of an error, with its detail if there is any.
  function Describe(kind: ErrorKind, detail: string): string {
    var text := match kind
      case TooShort => "packet shorter than the header"
      case LengthPastBuffer => "header length runs past the buffer"
      case EmptyV1 => "empty v1 packet"
      case TruncatedFieldHeader => "field header cut off"
      case TruncatedField => "field runs past the end of the packet"
      case ShortIpInfo => "IPINFO field too short"
      case Unsupported => "unsupported packet version or cmd";
    if detail == "" then text else text + ": " + detail
  }

  // "192.168.1.20 -> FC:EC:DA:19:63:F0"
  function Image(a: IpMacAddress): (s: string)
    ensures |s| <= 36
  {
    Dec(a.ip[0]) + "." + Dec(a.ip[1]) + "." + Dec(a.ip[2]) + "." + Dec(a.ip[3]) + " -> " +
    Hex(a.mac[0]) + ":" + Hex(a.mac[1]) + ":" + Hex(a.mac[2]) + ":" +
    Hex(a.mac[3]) + ":" + Hex(a.mac[4]) + ":" + Hex(a.mac[5])
  }

  function Dec(b: byte): (s: string)
    ensures 1 <= |s| <= 3
  {
    var n := b as int;
    if n < 10 then [Digit(n)]
    else if n < 100 then [Digit(n / 10), Digit(n % 10)]
    else [Digit(n / 100), Digit(n / 10 % 10), Digit(n % 10)]
  }

  function Hex(b: byte): (s: string)
    ensures |s| == 2
  {
    ["0123456789ABCDEF"[b as int / 16], "0123456789ABCDEF"[b as int % 16]]
  }

  function Digit(d: nat): char
    requires d < 10
  {
    "0123456789"[d]
  }

  function NatToString(n: nat): string {
    if n < 10 then [Digit(n)] else NatToString(n / 10) + [Digit(n % 10)]
  }
}
