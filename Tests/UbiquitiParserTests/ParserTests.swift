import Testing
@testable import UbiquitiParser

let ipInfoType = V2Type.ipInfo.rawValue

/// An IPINFO field for MAC FC:EC:DA:19:63:<macLast> and IP 192.168.1.<ipLast>.
func ipInfo(_ macLast: UInt8, _ ipLast: UInt8) -> [UInt8] {
    [ipInfoType, 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, macLast, 192, 168, 1, ipLast]
}

func address(_ macLast: UInt8, _ ipLast: UInt8) -> IPMACAddress {
    IPMACAddress(
        ip: IPv4Address(192, 168, 1, ipLast),
        mac: MACAddress(0xFC, 0xEC, 0xDA, 0x19, 0x63, macLast)
    )
}

/// A v2 packet whose header length matches the fields given.
func v2Packet(_ fields: [UInt8]...) -> [UInt8] {
    let body = fields.flatMap { $0 }
    return [2, 6, UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + body
}

/// A small seeded generator so random tests are repeatable.
struct SplitMix64: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

@Suite struct ParserTests {
    @Test func samplePacketParses() throws {
        let packet = try parse(samplePacket)
        #expect(packet.protocolVersion == .v2)
        #expect(packet.header == Header(version: 2, cmd: 6, length: 155))
        #expect(packet.addresses == [address(0xF0, 20)])
        #expect(packet.addresses.first?.description == "192.168.1.20 -> FC:EC:DA:19:63:F0")
    }

    @Test func addressFormatting() {
        let widest = IPMACAddress(
            ip: IPv4Address(255, 255, 255, 255),
            mac: MACAddress(0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB)
        )
        let narrowest = IPMACAddress(ip: IPv4Address(0, 0, 0, 0), mac: MACAddress(0, 0, 0, 0, 0, 0))
        #expect(widest.description == "255.255.255.255 -> AB:AB:AB:AB:AB:AB")
        #expect(narrowest.description == "0.0.0.0 -> 00:00:00:00:00:00")
    }

    @Test func rejectsShortInput() {
        #expect(throws: ParseError.tooShort) { try parse([UInt8]()) }
        #expect(throws: ParseError.tooShort) { try parse([2, 6, 0] as [UInt8]) }
    }

    @Test func rejectsLengthPastBuffer() {
        let packet: [UInt8] = [2, 6, 0, 20] + ipInfo(0xF0, 20) // claims 20, has 13
        #expect(throws: ParseError.lengthPastBuffer(length: 20, available: 13)) {
            try parse(packet)
        }
    }

    @Test func rejectsTruncatedField() {
        // Field says 10 bytes but the packet ends after 4.
        let packet: [UInt8] = [2, 6, 0, 7, ipInfoType, 0, 10, 1, 2, 3, 4]
        #expect(throws: ParseError.truncatedField(kind: ipInfoType, length: 10)) {
            try parse(packet)
        }
    }

    @Test func rejectsPartialFieldHeader() {
        // Two bytes left: not enough for a type and a length.
        let packet: [UInt8] = [2, 6, 0, 2, ipInfoType, 0]
        #expect(throws: ParseError.truncatedFieldHeader) { try parse(packet) }
    }

    @Test func rejectsShortIPInfo() {
        let packet = v2Packet([ipInfoType, 0, 4, 192, 168, 1, 20])
        #expect(throws: ParseError.shortIPInfo(length: 4)) { try parse(packet) }
    }

    @Test func ignoresBytesAfterPacket() throws {
        // Header covers only the first IPINFO; the second must not be parsed.
        let packet = v2Packet(ipInfo(0xF0, 20)) + ipInfo(0xF1, 21)
        #expect(try parse(packet).addresses == [address(0xF0, 20)])
    }

    @Test func skipsDuplicates() throws {
        let packet = v2Packet(ipInfo(0xF0, 20), ipInfo(0xF0, 20))
        #expect(try parse(packet).addresses == [address(0xF0, 20)])
    }

    @Test func keepsDistinctPairsInOrder() throws {
        // Same MAC with two IPs, and a different MAC: three distinct pairs.
        let packet = v2Packet(ipInfo(0xF0, 20), ipInfo(0xF0, 21), ipInfo(0xF1, 20))
        #expect(try parse(packet).addresses == [address(0xF0, 20), address(0xF0, 21), address(0xF1, 20)])
    }

    @Test func skipsUnknownFields() throws {
        let hostname: [UInt8] = [V2Type.hostname.rawValue, 0, 4] + Array("UBNT".utf8)
        let unknown: [UInt8] = [0x24, 0, 2, 0xAA, 0xBB]
        let packet = v2Packet(hostname, unknown, ipInfo(0xF0, 20))
        #expect(try parse(packet).addresses == [address(0xF0, 20)])
    }

    @Test func versions() throws {
        #expect(throws: ParseError.emptyV1) { try parse([1, 0, 0, 0] as [UInt8]) }

        let v1 = try parse([1, 0, 0, 1, 0] as [UInt8])
        #expect(v1.protocolVersion == .v1)
        #expect(v1.addresses.isEmpty)

        #expect(throws: ParseError.unsupported(version: 1, cmd: 5)) { try parse([1, 5, 0, 0] as [UInt8]) }
        #expect(throws: ParseError.unsupported(version: 3, cmd: 0)) { try parse([3, 0, 0, 0] as [UInt8]) }
    }

    /// Slices keep their parent's indices; parse must not assume they start at 0.
    @Test func acceptsSlices() throws {
        let padded: [UInt8] = [0xEE, 0xEE, 0xEE] + samplePacket
        let slice = padded[3...]
        #expect(slice.startIndex == 3)
        #expect(try parse(slice).addresses == [address(0xF0, 20)])
    }

    @Test(arguments: 0..<samplePacket.count)
    func everyTruncationOfSampleFails(length: Int) {
        #expect(throws: ParseError.self) { try parse(samplePacket.prefix(length)) }
    }

    /// Overwriting any single byte of the sample must not crash.
    @Test func singleByteCorruptionNeverCrashes() {
        for index in samplePacket.indices {
            for value: UInt8 in [0x00, 0x01, 0x02, 0x7F, 0xFF] {
                var packet = samplePacket
                packet[index] = value
                _ = try? parse(packet)
            }
        }
    }

    /// Random buffers and random mutations of the sample must never crash.
    @Test func randomInputNeverCrashes() {
        var rng = SplitMix64(state: 1)

        for round in 0..<20_000 {
            var buffer = (0..<Int.random(in: 0...512, using: &rng)).map { _ in
                UInt8.random(in: 0...255, using: &rng)
            }
            // Half the time give it a plausible v2 header so fields get walked.
            if buffer.count >= headerSize, round.isMultiple(of: 2) {
                let body = buffer.count - headerSize
                buffer.replaceSubrange(0..<4, with: [2, 6, UInt8(body >> 8), UInt8(body & 0xFF)])
            }
            _ = try? parse(buffer)
        }

        for round in 0..<20_000 {
            var packet = samplePacket
            for _ in 0...(round % 4) {
                packet[Int.random(in: packet.indices, using: &rng)] = UInt8.random(in: 0...255, using: &rng)
            }
            _ = try? parse(packet)
        }
    }
}
