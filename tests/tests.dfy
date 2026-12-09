// Parser tests: `make test`. Each {:test} method runs on the compiled code.
//
// Index safety, termination and Parse's postcondition are already proved
// for every input, so these tests check behaviour the proofs don't state
// (exact results and messages), and exercise the compiled code on many
// inputs as a check on the compiler and runtime.

module Tests {
  import opened Ubiquiti
  import Sample

  // An IPINFO field for MAC FC:EC:DA:19:63:<macLast> and IP 192.168.1.<ipLast>.
  function Info(macLast: byte, ipLast: byte): seq<byte> {
    [IpInfo, 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, macLast, 192, 168, 1, ipLast]
  }

  function Addr(macLast: byte, ipLast: byte): IpMacAddress {
    IpMacAddress([192, 168, 1, ipLast], [0xFC, 0xEC, 0xDA, 0x19, 0x63, macLast])
  }

  // A v2 packet whose header length matches the fields given.
  function V2Packet(fields: seq<byte>): seq<byte>
    requires |fields| < 65536
  {
    [2, 6, (|fields| / 256) as byte, (|fields| % 256) as byte] + fields
  }

  function KindOf(r: Result): string {
    match r
    case Ok(_) => "ok"
    case Err(kind, _) =>
      match kind
      case TooShort => "TooShort"
      case LengthPastBuffer => "LengthPastBuffer"
      case EmptyV1 => "EmptyV1"
      case TruncatedFieldHeader => "TruncatedFieldHeader"
      case TruncatedField => "TruncatedField"
      case ShortIpInfo => "ShortIpInfo"
      case Unsupported => "Unsupported"
  }

  method ExpectError(data: seq<byte>, want: ErrorKind) {
    var r := Parse(data);
    expect r.Err? && r.kind == want, KindOf(r);
  }

  method ExpectAddresses(data: seq<byte>, want: seq<IpMacAddress>) {
    var r := Parse(data);
    expect r.Ok?, KindOf(r);
    expect r.packet.addresses == want;
  }

  method {:test} SamplePacket() {
    expect |Sample.SamplePacket| == 159;
    var r := Parse(Sample.SamplePacket);
    expect r.Ok?;
    expect r.packet.protocol == V2;
    expect r.packet.header == Header(2, 6, 155);
    expect r.packet.addresses == [Addr(0xF0, 20)];
    expect Image(r.packet.addresses[0]) == "192.168.1.20 -> FC:EC:DA:19:63:F0";
  }

  method {:test} AddressFormatting() {
    expect Image(IpMacAddress([255, 255, 255, 255], [0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB]))
      == "255.255.255.255 -> AB:AB:AB:AB:AB:AB";
    expect Image(IpMacAddress([0, 0, 0, 0], [0, 0, 0, 0, 0, 0])) == "0.0.0.0 -> 00:00:00:00:00:00";
    expect Image(IpMacAddress([10, 0, 255, 9], [0, 1, 2, 3, 0x0A, 0x0F]))
      == "10.0.255.9 -> 00:01:02:03:0A:0F";
  }

  method {:test} MalformedPackets() {
    ExpectError([], TooShort);
    ExpectError([2, 6, 0], TooShort);
    ExpectError([2, 6, 0, 20] + Info(0xF0, 20), LengthPastBuffer);
    ExpectError([2, 6, 0, 7, IpInfo, 0, 10, 1, 2, 3, 4], TruncatedField);
    ExpectError([2, 6, 0, 2, IpInfo, 0], TruncatedFieldHeader);
    ExpectError(V2Packet([IpInfo, 0, 4, 192, 168, 1, 20]), ShortIpInfo);
    ExpectError([1, 0, 0, 0], EmptyV1);
    ExpectError([1, 5, 0, 0], Unsupported);
    ExpectError([3, 0, 0, 0], Unsupported);
  }

  method {:test} ErrorMessage() {
    var r := Parse([2, 6, 0, 20]);
    expect r.Err?;
    expect Describe(r.kind, r.detail)
      == "header length runs past the buffer: header says 20 bytes, 0 available";
  }

  method {:test} IgnoresBytesAfterPacket() {
    // The header covers only the first IPINFO; the second must not be parsed.
    // (Lemma IgnoresTrailingBytes proves this for every input.)
    ExpectAddresses(V2Packet(Info(0xF0, 20)) + Info(0xF1, 21), [Addr(0xF0, 20)]);
  }

  method {:test} DuplicatesAndOrder() {
    ExpectAddresses(V2Packet(Info(0xF0, 20) + Info(0xF0, 20)), [Addr(0xF0, 20)]);
    // Same MAC with two IPs, and a different MAC: three distinct pairs.
    ExpectAddresses(V2Packet(Info(0xF0, 20) + Info(0xF0, 21) + Info(0xF1, 20)),
                    [Addr(0xF0, 20), Addr(0xF0, 21), Addr(0xF1, 20)]);
  }

  method {:test} SkipsUnknownFields() {
    ExpectAddresses(V2Packet([Hostname, 0, 4, 85, 66, 78, 84] + [0x24, 0, 2, 0xAA, 0xBB] +
                             Info(0xF0, 20)),
                    [Addr(0xF0, 20)]);
  }

  method {:test} ManyAddresses() {
    // 300 distinct pairs, each sent twice.
    var fields: seq<byte> := [];
    var want: seq<IpMacAddress> := [];
    for i := 0 to 300
      invariant |fields| == 26 * i
    {
      var mac := (i / 200) as byte;
      var ip := (i % 200) as byte;
      fields := fields + Info(mac, ip) + Info(mac, ip);
      want := want + [Addr(mac, ip)];
    }
    ExpectAddresses(V2Packet(fields), want);
  }

  method {:test} Versions() {
    var r := Parse([1, 0, 0, 1, 0]);
    expect r.Ok? && r.packet.protocol == V1 && r.packet.addresses == [];
  }

  method {:test} EveryTruncationOfSampleFails() {
    for n := 0 to |Sample.SamplePacket| {
      expect Parse(Sample.SamplePacket[..n]).Err?;
    }
  }

  method {:test} SingleByteCorruption() {
    var values: seq<byte> := [0x00, 0x01, 0x02, 0x7F, 0xFF];
    for i := 0 to |Sample.SamplePacket| {
      for v := 0 to |values| {
        var r := Parse(Sample.SamplePacket[i := values[v]]);
      }
    }
  }

  // xorshift64, so the random tests repeat exactly.
  class Rng {
    var state: bv64

    constructor (seed: bv64) {
      state := if seed == 0 then 1 else seed;
    }

    method Next() returns (x: bv64)
      modifies this
    {
      x := state;
      x := x ^ (x << 13);
      x := x ^ (x >> 7);
      x := x ^ (x << 17);
      state := x;
    }

    method Below(n: nat) returns (r: nat)
      requires n > 0
      ensures r < n
      modifies this
    {
      var x := Next();
      r := (x as int) % n;
    }
  }

  method {:test} RandomInput() {
    var rng := new Rng(12345);

    for round := 0 to 20000 {
      var n := rng.Below(513);
      var bytes := new byte[n];
      for i := 0 to n {
        var b := rng.Below(256);
        bytes[i] := b as byte;
      }
      // Half the time give it a plausible v2 header so fields get walked.
      if n >= HeaderSize && round % 2 == 0 {
        bytes[0], bytes[1] := 2, 6;
        bytes[2], bytes[3] := ((n - HeaderSize) / 256) as byte, ((n - HeaderSize) % 256) as byte;
      }
      var r := Parse(bytes[..]);
    }

    for round := 0 to 20000 {
      var data := Sample.SamplePacket;
      for hit := 0 to 1 + round % 4
        invariant |data| == |Sample.SamplePacket| == 159
      {
        var i := rng.Below(|data|);
        var b := rng.Below(256);
        data := data[i := b as byte];
      }
      var r := Parse(data);
    }
  }
}
