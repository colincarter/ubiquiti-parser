// Parser tests: `make test`. Prints each test and exits 1 if any failed.
//
// Bounds checks are on in every build, so a bad index in the parser would
// abort the run rather than read other memory. `make sanitize` runs these
// tests again with the generated C built under ASan and UBSan.
import std;
import ubiquiti from "../src";
import ubiquiti.sample;

var failures = 0;
var current: u8[>..];

fn check(ok: bool, what: u8[:]) {
    if !ok {
        print("  FAIL in ", current, ": ", what);
        failures++;
    }
}

fn run(name: u8[:]) {
    current.clear();
    current.append(name);
    print("test ", name);
}

// An IPINFO field for MAC FC:EC:DA:19:63:<mac_last> and IP 192.168.1.<ip_last>.
fn info(mac_last: u8, ip_last: u8) -> u8[13] {
    return [ubiquiti::IPINFO, 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, mac_last, 192, 168, 1, ip_last];
}

fn addr(mac_last: u8, ip_last: u8) -> ubiquiti::IpMacAddress {
    return ubiquiti::IpMacAddress { ip: [192, 168, 1, ip_last], mac: [0xFC, 0xEC, 0xDA, 0x19, 0x63, mac_last] };
}

// A v2 packet whose header length matches fields.
fn v2_packet(fields: u8[:]) -> u8[>..] {
    var out: u8[>..] = [2, 6, (fields.len >> 8) as u8, fields.len as! u8];
    out.append(fields);
    return out;
}

fn error_name(e: ubiquiti::ParseError) -> u8[:] {
    match e {
        None => "None",
        TooShort => "TooShort",
        LengthPastBuffer => "LengthPastBuffer",
        EmptyV1 => "EmptyV1",
        TruncatedFieldHeader => "TruncatedFieldHeader",
        TruncatedField => "TruncatedField",
        ShortIpInfo => "ShortIpInfo",
        Unsupported => "Unsupported",
    }
}

fn expect_error(data: u8[:], want: u8[:]) {
    let packet, err = ubiquiti::parse(data);
    check(error_name(err) == want, str("expected ", want, ", got ", error_name(err)));
    check(packet.addresses.len == 0, "addresses left after an error");
}

fn expect_addresses(data: u8[:], want: ubiquiti::IpMacAddress[:]) {
    let packet, err = ubiquiti::parse(data);
    check(err == ubiquiti::ParseError.None, str("unexpected error: ", err));
    check(packet.addresses.len == want.len, str("got ", packet.addresses.len, " addresses, want ", want.len));
    if packet.addresses.len != want.len { return; }
    for a, i in want {
        check(packet.addresses[i] == a, str("address ", i, " is ", packet.addresses[i]));
    }
}

fn test_sample_packet() {
    run("sample packet");
    let packet, err = ubiquiti::parse(sample::PACKET);
    check(err == ubiquiti::ParseError.None, str("error: ", err));
    check(packet.protocol == ubiquiti::Protocol.V2, "protocol");
    check(packet.header.version == 2 && packet.header.cmd == 6 && packet.header.length == 155, "header");
    check(packet.addresses.len == 1, "one address");
    if packet.addresses.len == 1 {
        check(packet.addresses[0] == addr(0xF0, 20), "address bytes");
        check(str(packet.addresses[0]) == "192.168.1.20 -> FC:EC:DA:19:63:F0", "address text");
    }
}

fn test_address_formatting() {
    run("address formatting");
    let widest = ubiquiti::IpMacAddress { ip: [255, 255, 255, 255], mac: [0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB] };
    let zero = ubiquiti::IpMacAddress { ip: [0, 0, 0, 0], mac: [0, 0, 0, 0, 0, 0] };
    let mixed = ubiquiti::IpMacAddress { ip: [10, 0, 255, 9], mac: [0, 1, 2, 3, 0x0A, 0x0F] };
    check(str(widest) == "255.255.255.255 -> AB:AB:AB:AB:AB:AB", str(widest));
    check(str(zero) == "0.0.0.0 -> 00:00:00:00:00:00", str(zero));
    check(str(mixed) == "10.0.255.9 -> 00:01:02:03:0A:0F", str(mixed));
}

fn test_malformed_packets() {
    run("malformed packets");
    let one = info(0xF0, 20);
    expect_error([], "TooShort");
    expect_error([2, 6, 0], "TooShort");
    var past: u8[>..] = [2, 6, 0, 20];
    past.append(one);
    expect_error(past, "LengthPastBuffer");
    expect_error([2, 6, 0, 7, ubiquiti::IPINFO, 0, 10, 1, 2, 3, 4], "TruncatedField");
    expect_error([2, 6, 0, 2, ubiquiti::IPINFO, 0], "TruncatedFieldHeader");
    expect_error(v2_packet([ubiquiti::IPINFO, 0, 4, 192, 168, 1, 20]), "ShortIpInfo");
    expect_error([1, 0, 0, 0], "EmptyV1");
    expect_error([1, 5, 0, 0], "Unsupported");
    expect_error([3, 0, 0, 0], "Unsupported");
    // An error after an address was stored must still leave the packet empty.
    var late: u8[>..] = [];
    late.append(one);
    late.append([ubiquiti::IPINFO, 0]);
    expect_error(v2_packet(late), "TruncatedFieldHeader");
}

fn test_error_message() {
    run("error message");
    let packet, err = ubiquiti::parse([2, 6, 0, 20]);
    check(packet.addresses.len == 0, "no addresses");
    check(str(err) == "header length runs past the buffer: header says 20 bytes, 0 available", str(err));
}

fn test_ignores_bytes_after_packet() {
    run("ignores bytes after packet");
    // The header covers only the first IPINFO; the second must not be parsed.
    var data = v2_packet(info(0xF0, 20));
    data.append(info(0xF1, 21));
    expect_addresses(data, [addr(0xF0, 20)]);
}

fn test_duplicates_and_order() {
    run("duplicates and order");
    var twice: u8[>..] = [];
    twice.append(info(0xF0, 20));
    twice.append(info(0xF0, 20));
    expect_addresses(v2_packet(twice), [addr(0xF0, 20)]);
    // Same MAC with two IPs, and a different MAC: three distinct pairs.
    var three: u8[>..] = [];
    three.append(info(0xF0, 20));
    three.append(info(0xF0, 21));
    three.append(info(0xF1, 20));
    expect_addresses(v2_packet(three), [addr(0xF0, 20), addr(0xF0, 21), addr(0xF1, 20)]);
}

fn test_skips_unknown_fields() {
    run("skips unknown fields");
    var fields: u8[>..] = [ubiquiti::HOSTNAME, 0, 4, 85, 66, 78, 84, 0x24, 0, 2, 0xAA, 0xBB];
    fields.append(info(0xF0, 20));
    expect_addresses(v2_packet(fields), [addr(0xF0, 20)]);
}

fn test_many_addresses() {
    run("300 addresses");
    // 300 distinct pairs, each sent twice.
    var fields: u8[>..]                     = [];
    var want:   ubiquiti::IpMacAddress[>..] = [];
    for i in 300 {
        let mac = (i / 200) as u8;
        let ip = (i % 200) as u8;
        fields.append(info(mac, ip));
        fields.append(info(mac, ip));
        want.push(addr(mac, ip));
    }
    expect_addresses(v2_packet(fields), want);
}

fn test_versions() {
    run("versions");
    let packet, err = ubiquiti::parse([1, 0, 0, 1, 0]);
    check(err == ubiquiti::ParseError.None, "v1 parses");
    check(packet.protocol == ubiquiti::Protocol.V1 && packet.addresses.len == 0, "v1 has no addresses");
}

fn test_every_truncation_fails() {
    run("every truncation of the sample fails");
    for n in sample::PACKET.len {
        let packet, err = ubiquiti::parse(sample::PACKET[..n]);
        check(err != ubiquiti::ParseError.None, str("truncated to ", n, " bytes parsed ok"));
    }
}

fn test_single_byte_corruption() {
    run("single-byte corruption");
    for i in sample::PACKET.len {
        for v in [0x00, 0x01, 0x02, 0x7F, 0xFF] {
            var data = sample::PACKET;
            data[i] = v as u8;
            let packet, err = ubiquiti::parse(data);
        }
    }
}

// xorshift64, so the random tests repeat exactly.
var rng_state: u64 = 12345;

fn next_random() -> u64 {
    var x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

fn below(n: i64) -> i64 { return (next_random() % (n as u64)) as! i64; }

fn test_random_input() {
    run("40,000 random inputs");
    var buffer: u8[512] = [0; 512];
    for round in 20000 {
        let n = below(513);
        for i in n { buffer[i] = below(256) as u8; }
        // Half the time give it a plausible v2 header so fields get walked.
        if n >= ubiquiti::HEADER_SIZE && round % 2 == 0 {
            let length = n - ubiquiti::HEADER_SIZE;
            buffer[0] = 2;
            buffer[1] = 6;
            buffer[2] = (length >> 8) as u8;
            buffer[3] = length as! u8;
        }
        let packet, err = ubiquiti::parse(buffer[..n]);
    }
    for round in 20000 {
        var data = sample::PACKET;
        for hit in 1 + round % 4 { data[below(data.len)] = below(256) as u8; }
        let packet, err = ubiquiti::parse(data);
    }
}

fn main() {
    test_sample_packet();
    test_address_formatting();
    test_malformed_packets();
    test_error_message();
    test_ignores_bytes_after_packet();
    test_duplicates_and_order();
    test_skips_unknown_fields();
    test_many_addresses();
    test_versions();
    test_every_truncation_fails();
    test_single_byte_corruption();
    test_random_input();
    if failures > 0 {
        print(failures, " check(s) failed");
        exit(1);
    }
    print("all tests passed");
}
