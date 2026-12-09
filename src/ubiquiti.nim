## Parser for Ubiquiti device discovery packets.
##
## Memory safety comes from Nim's runtime checks, which config.nims keeps
## on in every build: every index, slice and range is checked, and a failed
## check stops the program instead of touching the wrong memory. Memory is
## managed automatically (ORC). The module uses no `ptr`, `addr`, `cast` or
## C interop; the audit test enforces that.
##
## Every proc here must declare what it can raise (`push raises: []`), so
## the compiler proves that parse can only fail with a ParseError.

{.push raises: [].}

import std/[hashes, sets, strutils]

const
  HeaderSize* = 4 ## Packet header on the wire: version, cmd and a big-endian length.
  macLength = 6
  ipLength = 4
  ipInfoLength = macLength + ipLength ## An IPINFO field: a MAC then an IPv4 address.

type
  V2Type* = enum ## Field (TLV) types in a v2 packet. Unknown types are skipped.
    hwAddr = 0x01
    ipInfo = 0x02
    fwVersion = 0x03
    uptime = 0x0a
    hostname = 0x0b
    platform = 0x0c
    essid = 0x0d
    wmode = 0x0e
    seq = 0x12
    sourceMac = 0x13
    model = 0x15
    shortVer = 0x16
    default = 0x17
    locating = 0x18
    dhcpc = 0x19
    dhcpcBound = 0x1a
    reqFw = 0x1b
    sshdPort = 0x1c

  Header* = object
    version*: byte
    cmd*: byte
    length*: uint16

  Protocol* = enum
    v1 = 1
    v2 = 2

  MacAddress* = object ## A 6 byte hardware address, held in the low 48 bits.
    value*: uint64

  Ipv4Address* = object
    value*: uint32

  IpMacAddress* = object ## An IPv4 address and the MAC it belongs to.
    ip*: Ipv4Address
    mac*: MacAddress

  Packet* = object
    header*: Header
    protocol*: Protocol
    addresses*: seq[IpMacAddress] ## The unique IP/MAC pairs, in packet order.

  ErrorKind* = enum
    tooShort = "packet shorter than the header"
    lengthPastBuffer = "header length runs past the buffer"
    emptyV1 = "empty v1 packet"
    truncatedFieldHeader = "field header cut off"
    truncatedField = "field runs past the end of the packet"
    shortIpInfo = "IPINFO field too short"
    unsupported = "unsupported packet version or cmd"

  ParseError* = object of ValueError ## Raised by parse for malformed packets.
    kind*: ErrorKind

func `$`*(m: MacAddress): string =
  ## AA:BB:CC:DD:EE:FF
  result = ""
  for shift in countdown(40, 0, 8):
    if result.len > 0:
      result.add ':'
    result.add toHex((m.value shr shift) and 0xFF, 2)

func `$`*(a: Ipv4Address): string =
  ## Dotted decimal.
  result = ""
  for shift in countdown(24, 0, 8):
    if result.len > 0:
      result.add '.'
    result.add $((a.value shr shift) and 0xFF)

func `$`*(a: IpMacAddress): string =
  ## "192.168.1.20 -> FC:EC:DA:19:63:F0"
  $a.ip & " -> " & $a.mac

func hash*(a: IpMacAddress): Hash =
  !$(hash(a.ip.value) !& hash(a.mac.value))

func newParseError(kind: ErrorKind; detail = ""): ref ParseError =
  let message = if detail.len == 0: $kind else: $kind & ": " & detail
  (ref ParseError)(kind: kind, msg: message)

func readU16(data: openArray[byte]; at: int): uint16 =
  ## Big-endian 16-bit value at data[at] and data[at + 1].
  (uint16(data[at]) shl 8) or uint16(data[at + 1])

func parseIpInfo(value: openArray[byte]): IpMacAddress {.raises: [ParseError].} =
  if value.len < ipInfoLength:
    raise newParseError(shortIpInfo, $value.len & " bytes, needs " & $ipInfoLength)

  var mac = 0'u64
  for b in value.toOpenArray(0, macLength - 1):
    mac = (mac shl 8) or uint64(b)

  var ip = 0'u32
  for b in value.toOpenArray(macLength, ipInfoLength - 1):
    ip = (ip shl 8) or uint32(b)

  IpMacAddress(ip: Ipv4Address(value: ip), mac: MacAddress(value: mac))

func parseV2Fields(fields: openArray[byte]): seq[IpMacAddress] {.raises: [ParseError].} =
  ## Walks the TLV fields of a v2 packet body, collecting each new IP/MAC pair.
  result = @[]
  var seen = initHashSet[IpMacAddress]()
  var pos = 0 # start of the next field; always <= fields.len

  while pos < fields.len:
    if fields.len - pos < 3:
      raise newParseError(truncatedFieldHeader, $(fields.len - pos) & " bytes left")

    let kind = fields[pos]
    let length = int(readU16(fields, pos + 1))
    let start = pos + 3

    if length > fields.len - start:
      raise newParseError(truncatedField, "type " & $kind & " needs " & $length &
                          " bytes, " & $(fields.len - start) & " left")

    pos = start + length

    if kind != byte(ord(ipInfo)):
      continue

    let address = parseIpInfo(fields.toOpenArray(start, pos - 1))
    if not seen.containsOrIncl(address):
      result.add address

func parse*(data: openArray[byte]): Packet {.raises: [ParseError].} =
  ## Parses one discovery packet. Bytes after the length given in the header
  ## are ignored. Raises ParseError if the packet is malformed.
  if data.len < HeaderSize:
    raise newParseError(tooShort, $data.len & " bytes")

  let header = Header(version: data[0], cmd: data[1], length: readU16(data, 2))
  let length = int(header.length)
  let available = data.len - HeaderSize
  if length > available:
    raise newParseError(lengthPastBuffer, "header says " & $length & " bytes, " &
                        $available & " available")

  if header.version == 1 and header.cmd == 0:
    if length == 0:
      raise newParseError(emptyV1)
    return Packet(header: header, protocol: v1, addresses: @[])

  if header.version == 2:
    # Stop at the length the header gives; ignore any bytes after it.
    let fields = parseV2Fields(data.toOpenArray(HeaderSize, HeaderSize + length - 1))
    return Packet(header: header, protocol: v2, addresses: fields)

  raise newParseError(unsupported, "version " & $header.version & " cmd " & $header.cmd)

{.pop.}
