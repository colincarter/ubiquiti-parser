## Parser tests: `nimble test`, or `nimble sanitize` for ASan and UBSan.

import std/[os, random, sequtils, strutils, unittest]

import ubiquiti
import ubiquiti/sample

const ipInfoType = byte(ord(ipInfo))

func ipInfoField(macLast, ipLast: byte): seq[byte] =
  ## An IPINFO field for MAC FC:EC:DA:19:63:<macLast> and IP 192.168.1.<ipLast>.
  @[ipInfoType, 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, macLast, 192, 168, 1, ipLast]

func address(macLast, ipLast: byte): IpMacAddress =
  IpMacAddress(ip: Ipv4Address(value: 0xC0A80100'u32 or ipLast),
               mac: MacAddress(value: 0xFCECDA196300'u64 or macLast))

func v2Packet(fields: varargs[seq[byte]]): seq[byte] =
  ## A v2 packet whose header length matches the fields given.
  let body = concat(fields)
  @[2'u8, 6, byte(body.len shr 8), byte(body.len and 0xFF)] & body

proc errorKind(data: openArray[byte]): ErrorKind =
  ## The kind of error parse raises for data, which must fail.
  try:
    discard parse(data)
  except ParseError as e:
    return e.kind
  raise newException(AssertionDefect, "parsed without error")

proc checkInvariants(data: openArray[byte]) =
  ## Parses data and checks what must hold for any input.
  let packet =
    try: parse(data)
    except ParseError: return # the only exception parse may raise

  check int(packet.header.length) <= data.len - HeaderSize
  check packet.protocol != v1 or packet.addresses.len == 0
  for i, a in packet.addresses:
    check a notin packet.addresses[i + 1 .. ^1]
    check len($a) <= 36

suite "parser":
  test "sample packet":
    check samplePacket.len == 159
    let packet = parse(samplePacket)
    check packet.protocol == v2
    check packet.header == Header(version: 2, cmd: 6, length: 155)
    check packet.addresses == @[address(0xF0, 20)]
    check $packet.addresses[0] == "192.168.1.20 -> FC:EC:DA:19:63:F0"

  test "address formatting":
    let widest = IpMacAddress(ip: Ipv4Address(value: 0xFFFFFFFF'u32),
                              mac: MacAddress(value: 0xABABABABABAB'u64))
    let mixed = IpMacAddress(ip: Ipv4Address(value: 0x0A00FF09'u32),
                             mac: MacAddress(value: 0x000102030A0F'u64))
    check $widest == "255.255.255.255 -> AB:AB:AB:AB:AB:AB"
    check $IpMacAddress() == "0.0.0.0 -> 00:00:00:00:00:00"
    check $mixed == "10.0.255.9 -> 00:01:02:03:0A:0F"

  test "malformed packets":
    check errorKind(newSeq[byte]()) == tooShort
    check errorKind([2'u8, 6, 0]) == tooShort
    check errorKind(@[2'u8, 6, 0, 20] & ipInfoField(0xF0, 20)) == lengthPastBuffer
    check errorKind([2'u8, 6, 0, 7, ipInfoType, 0, 10, 1, 2, 3, 4]) == truncatedField
    check errorKind([2'u8, 6, 0, 2, ipInfoType, 0]) == truncatedFieldHeader
    check errorKind(v2Packet(@[ipInfoType, 0, 4, 192, 168, 1, 20])) == shortIpInfo
    check errorKind([1'u8, 0, 0, 0]) == emptyV1
    check errorKind([1'u8, 5, 0, 0]) == unsupported
    check errorKind([3'u8, 0, 0, 0]) == unsupported

  test "error message":
    expect ParseError:
      try:
        discard parse([2'u8, 6, 0, 20])
      except ParseError as e:
        check e.msg == "header length runs past the buffer: header says 20 bytes, 0 available"
        raise

  test "ignores bytes after the packet":
    # The header covers only the first IPINFO; the second must not be parsed.
    let data = v2Packet(ipInfoField(0xF0, 20)) & ipInfoField(0xF1, 21)
    check parse(data).addresses == @[address(0xF0, 20)]

  test "skips duplicates":
    check parse(v2Packet(ipInfoField(0xF0, 20), ipInfoField(0xF0, 20))).addresses ==
      @[address(0xF0, 20)]

  test "keeps distinct pairs in order":
    # Same MAC with two IPs, and a different MAC: three distinct pairs.
    let data = v2Packet(ipInfoField(0xF0, 20), ipInfoField(0xF0, 21), ipInfoField(0xF1, 20))
    check parse(data).addresses == @[address(0xF0, 20), address(0xF0, 21), address(0xF1, 20)]

  test "skips unknown fields":
    let hostnameField = @[byte(ord(hostname)), 0, 4, byte('U'), byte('B'), byte('N'), byte('T')]
    let unknown = @[0x24'u8, 0, 2, 0xAA, 0xBB]
    check parse(v2Packet(hostnameField, unknown, ipInfoField(0xF0, 20))).addresses ==
      @[address(0xF0, 20)]

  test "many addresses":
    # 300 distinct pairs, each sent twice.
    var fields: seq[seq[byte]] = @[]
    var want: seq[IpMacAddress] = @[]
    for i in 0 ..< 300:
      let (mac, ip) = (byte(i div 200), byte(i mod 200))
      fields.add ipInfoField(mac, ip)
      fields.add ipInfoField(mac, ip)
      want.add address(mac, ip)
    check parse(v2Packet(fields)).addresses == want

  test "v1":
    let packet = parse([1'u8, 0, 0, 1, 0])
    check packet.protocol == v1
    check packet.addresses.len == 0

  test "every truncation of the sample fails":
    for n in 0 ..< samplePacket.len:
      expect ParseError:
        discard parse(samplePacket.toOpenArray(0, n - 1))

  test "single byte corruption never crashes":
    for i in 0 ..< samplePacket.len:
      for value in [0x00'u8, 0x01, 0x02, 0x7F, 0xFF]:
        var data = samplePacket
        data[i] = value
        checkInvariants(data)

  test "random input never crashes":
    var rng = initRand(12_345)

    for round in 0 ..< 20_000:
      var data = newSeq[byte](rng.rand(512))
      for b in data.mitems:
        b = byte(rng.rand(255))
      # Half the time give it a plausible v2 header so fields get walked.
      if data.len >= HeaderSize and round mod 2 == 0:
        let body = data.len - HeaderSize
        data[0] = 2
        data[1] = 6
        data[2] = byte(body shr 8)
        data[3] = byte(body and 0xFF)
      checkInvariants(data)

    for round in 0 ..< 20_000:
      var data = samplePacket
      for _ in 0 .. round mod 4:
        data[rng.rand(data.high)] = byte(rng.rand(255))
      checkInvariants(data)

  test "no unsafe code":
    # The ways around Nim's checks. fuzz/fuzz.nim is exempt: libFuzzer
    # calls in from C with a raw pointer.
    let forbidden = ["ptr", "addr", "unsafeAddr", "cast[", "pointer", "{.emit",
                     "importc", "exportc", "importcpp", "dynlib", "copyMem", "moveMem",
                     "zeroMem", "alloc", "dealloc", "noinit", "checks:", "boundChecks",
                     "rangeChecks", "overflowChecks", "danger", "UncheckedArray"]
    let srcDir = currentSourcePath().parentDir / ".." / "src"
    var files = 0
    for file in walkDirRec(srcDir):
      if not file.endsWith(".nim"):
        continue
      inc files
      var lineNo = 0
      for line in lines(file):
        inc lineNo
        let code = line.split('#', maxsplit = 1)[0]
        let words = code.split({' ', '(', ')', ',', ':', '[', ']', '=', '.', '\t'})
        for word in forbidden:
          # Punctuated entries match anywhere; plain words match whole words,
          # so "address" doesn't trip over "addr".
          let found = if word[0] == '{' or word[^1] in {'[', ':'}: word in code
                      else: word in words
          if found:
            checkpoint file & ":" & $lineNo & " uses " & word
            fail()
      if file.endsWith("ubiquiti.nim"):
        check "{.push raises: [].}" in readFile(file)
    check files == 3
