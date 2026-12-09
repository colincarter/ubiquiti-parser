/// Parser tests: `make test`, or `make sanitize` for AddressSanitizer.
module parser_test;

@safe:

import std.algorithm : canFind;
import std.conv : to;
import std.exception : assertThrown, collectException;
import std.random : Xorshift, uniform;
import std.range : iota;

import ubiquiti.parser;
import ubiquiti.sample;

private:

enum ubyte ipInfoType = V2Type.ipInfo;

/// An IPINFO field for MAC FC:EC:DA:19:63:<macLast> and IP 192.168.1.<ipLast>.
ubyte[] ipInfo(ubyte macLast, ubyte ipLast)
{
    return [ipInfoType, 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, macLast, 192, 168, 1, ipLast];
}

IPMACAddress address(ubyte macLast, ubyte ipLast)
{
    return IPMACAddress(IPv4Address(0xC0A80100 | ipLast), MACAddress(0xFCECDA196300 | macLast));
}

/// A v2 packet whose header length matches the fields given.
ubyte[] v2Packet(const(ubyte)[][] fields...)
{
    ubyte[] body_;
    foreach (field; fields)
        body_ ~= field;
    ubyte[] header = [2, 6, cast(ubyte)(body_.length >> 8), cast(ubyte)body_.length];
    return header ~ body_;
}

/// The kind of error parse throws for data, which must fail.
ErrorKind errorKind(const(ubyte)[] data)
{
    auto e = collectException!ParseException(parse(data));
    assert(e !is null, "parsed without error");
    return e.kind;
}

/// Parses data and checks what must hold for any input.
void checkInvariants(const(ubyte)[] data)
{
    Packet packet;
    try
        packet = parse(data);
    catch (ParseException)
        return; // the only exception parse may throw

    assert(packet.header.length <= data.length - headerSize);
    assert(packet.protocol != Protocol.v1 || packet.addresses.length == 0);
    foreach (i, a; packet.addresses)
    {
        assert(!packet.addresses[i + 1 .. $].canFind(a), "duplicate " ~ a.toString);
        assert(a.toString.length <= 36);
    }
}

unittest // sample packet
{
    assert(samplePacket.length == 159);
    const packet = parse(samplePacket);
    assert(packet.protocol == Protocol.v2);
    assert(packet.header == Header(2, 6, 155));
    assert(packet.addresses == [address(0xF0, 20)]);
    assert(packet.addresses[0].toString == "192.168.1.20 -> FC:EC:DA:19:63:F0");
}

unittest // address formatting
{
    const widest = IPMACAddress(IPv4Address(0xFFFFFFFF), MACAddress(0xABABABABABAB));
    const narrowest = IPMACAddress();
    const mixed = IPMACAddress(IPv4Address(0x0A00FF09), MACAddress(0x000102030A0F));

    assert(widest.toString == "255.255.255.255 -> AB:AB:AB:AB:AB:AB");
    assert(narrowest.toString == "0.0.0.0 -> 00:00:00:00:00:00");
    assert(mixed.toString == "10.0.255.9 -> 00:01:02:03:0A:0F");
}

unittest // malformed packets
{
    assert(errorKind([]) == ErrorKind.tooShort);
    assert(errorKind([2, 6, 0]) == ErrorKind.tooShort);
    ubyte[] header20 = [2, 6, 0, 20];
    assert(errorKind(header20 ~ ipInfo(0xF0, 20)) == ErrorKind.lengthPastBuffer);
    assert(errorKind([2, 6, 0, 7, ipInfoType, 0, 10, 1, 2, 3, 4]) == ErrorKind.truncatedField);
    assert(errorKind([2, 6, 0, 2, ipInfoType, 0]) == ErrorKind.truncatedFieldHeader);
    assert(errorKind(v2Packet([ipInfoType, 0, 4, 192, 168, 1, 20])) == ErrorKind.shortIPInfo);
    assert(errorKind([1, 0, 0, 0]) == ErrorKind.emptyV1);
    assert(errorKind([1, 5, 0, 0]) == ErrorKind.unsupported);
    assert(errorKind([3, 0, 0, 0]) == ErrorKind.unsupported);
}

unittest // error message
{
    auto e = collectException!ParseException(parse([2, 6, 0, 20]));
    assert(e.msg == "header length runs past the buffer: header says 20 bytes, 0 available", e.msg);
}

unittest // ignores bytes after the packet
{
    // The header covers only the first IPINFO; the second must not be parsed.
    assert(parse(v2Packet(ipInfo(0xF0, 20)) ~ ipInfo(0xF1, 21)).addresses == [address(0xF0, 20)]);
}

unittest // duplicates and order
{
    assert(parse(v2Packet(ipInfo(0xF0, 20), ipInfo(0xF0, 20))).addresses == [address(0xF0, 20)]);

    // Same MAC with two IPs, and a different MAC: three distinct pairs.
    assert(parse(v2Packet(ipInfo(0xF0, 20), ipInfo(0xF0, 21), ipInfo(0xF1, 20))).addresses
            == [address(0xF0, 20), address(0xF0, 21), address(0xF1, 20)]);
}

unittest // skips unknown fields
{
    const ubyte[] hostname = [V2Type.hostname, 0, 4, 'U', 'B', 'N', 'T'];
    const ubyte[] unknown = [0x24, 0, 2, 0xAA, 0xBB];
    assert(parse(v2Packet(hostname, unknown, ipInfo(0xF0, 20))).addresses == [address(0xF0, 20)]);
}

unittest // many addresses: 300 distinct pairs, each sent twice
{
    const(ubyte)[][] fields;
    IPMACAddress[] want;
    foreach (i; 0 .. 300)
    {
        const mac = cast(ubyte)(i / 200), ip = cast(ubyte)(i % 200);
        fields ~= [ipInfo(mac, ip), ipInfo(mac, ip)];
        want ~= address(mac, ip);
    }
    assert(parse(v2Packet(fields)).addresses == want);
}

unittest // v1
{
    const packet = parse([1, 0, 0, 1, 0]);
    assert(packet.protocol == Protocol.v1);
    assert(packet.addresses.length == 0);
}

unittest // the result doesn't refer to the input
{
    auto data = samplePacket.dup;
    const packet = parse(data);
    data[] = 0;
    assert(packet.addresses == [address(0xF0, 20)]);
}

unittest // every truncation of the sample fails
{
    foreach (n; 0 .. samplePacket.length)
        assertThrown!ParseException(parse(samplePacket[0 .. n]), "prefix of " ~ n.to!string);
}

unittest // single byte corruption never crashes
{
    foreach (i; 0 .. samplePacket.length)
        foreach (ubyte value; [0x00, 0x01, 0x02, 0x7F, 0xFF])
        {
            auto data = samplePacket.dup;
            data[i] = value;
            checkInvariants(data);
        }
}

unittest // random input never crashes
{
    auto rng = Xorshift(12_345);

    foreach (round; 0 .. 20_000)
    {
        auto data = new ubyte[uniform(0, 513, rng)];
        foreach (ref b; data)
            b = uniform!ubyte(rng);
        // Half the time give it a plausible v2 header so fields get walked.
        if (data.length >= headerSize && round % 2 == 0)
        {
            const body_ = data.length - headerSize;
            data[0 .. 4] = [2, 6, cast(ubyte)(body_ >> 8), cast(ubyte)body_];
        }
        checkInvariants(data);
    }

    foreach (round; 0 .. 20_000)
    {
        auto data = samplePacket.dup;
        foreach (_; 0 .. 1 + round % 4)
            data[uniform(0, data.length, rng)] = uniform!ubyte(rng);
        checkInvariants(data);
    }
}
