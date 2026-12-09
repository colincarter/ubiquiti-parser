#![forbid(unsafe_code)]

use std::net::Ipv4Addr;

use ubiquiti_parser::sample::SAMPLE_PACKET;
use ubiquiti_parser::{Header, IpMacAddress, MacAddress, ParseError, Protocol, V2Type, parse};

const IPINFO: u8 = V2Type::IpInfo as u8;

/// An IPINFO field for MAC FC:EC:DA:19:63:<mac_last> and IP 192.168.1.<ip_last>.
fn ipinfo(mac_last: u8, ip_last: u8) -> [u8; 13] {
    [
        IPINFO, 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, mac_last, 192, 168, 1, ip_last,
    ]
}

fn address(mac_last: u8, ip_last: u8) -> IpMacAddress {
    IpMacAddress {
        ip: Ipv4Addr::new(192, 168, 1, ip_last),
        mac: MacAddress([0xFC, 0xEC, 0xDA, 0x19, 0x63, mac_last]),
    }
}

/// A v2 packet whose header length matches the fields given.
fn v2_packet(fields: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = fields.concat();
    let length = u16::try_from(body.len()).expect("test packet too long");
    let mut packet = vec![2, 6];
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(&body);
    packet
}

#[test]
fn sample_packet() {
    let packet = parse(&SAMPLE_PACKET).expect("sample packet parses");

    assert_eq!(packet.protocol, Protocol::V2);
    assert_eq!(
        packet.header,
        Header {
            version: 2,
            cmd: 6,
            length: 155
        }
    );
    assert_eq!(packet.addresses, [address(0xF0, 20)]);
    assert_eq!(
        packet.addresses.first().map(ToString::to_string).as_deref(),
        Some("192.168.1.20 -> FC:EC:DA:19:63:F0")
    );
}

#[test]
fn rejects_short_input() {
    assert_eq!(parse(&[]), Err(ParseError::TooShort));
    assert_eq!(parse(&[2, 6, 0]), Err(ParseError::TooShort));
}

#[test]
fn rejects_length_past_buffer() {
    let mut packet = vec![2, 6, 0, 20]; // claims 20, has 13
    packet.extend_from_slice(&ipinfo(0xF0, 20));

    assert_eq!(
        parse(&packet),
        Err(ParseError::LengthPastBuffer {
            length: 20,
            available: 13
        })
    );
}

#[test]
fn rejects_truncated_field() {
    // Field says 10 bytes but the packet ends after 4.
    let packet = [2, 6, 0, 7, IPINFO, 0, 10, 1, 2, 3, 4];

    assert_eq!(
        parse(&packet),
        Err(ParseError::TruncatedField {
            kind: IPINFO,
            length: 10
        })
    );
}

#[test]
fn rejects_partial_field_header() {
    // Two bytes left: not enough for a type and a length.
    let packet = [2, 6, 0, 2, IPINFO, 0];

    assert_eq!(parse(&packet), Err(ParseError::TruncatedFieldHeader));
}

#[test]
fn rejects_short_ipinfo() {
    let packet = v2_packet(&[&[IPINFO, 0, 4, 192, 168, 1, 20]]);

    assert_eq!(parse(&packet), Err(ParseError::ShortIpInfo { length: 4 }));
}

#[test]
fn ignores_bytes_after_packet() {
    // Header covers only the first IPINFO; the second must not be parsed.
    let mut packet = v2_packet(&[&ipinfo(0xF0, 20)]);
    packet.extend_from_slice(&ipinfo(0xF1, 21));

    let parsed = parse(&packet).expect("parses");
    assert_eq!(parsed.addresses, [address(0xF0, 20)]);
}

#[test]
fn skips_duplicates() {
    let packet = v2_packet(&[&ipinfo(0xF0, 20), &ipinfo(0xF0, 20)]);

    let parsed = parse(&packet).expect("parses");
    assert_eq!(parsed.addresses, [address(0xF0, 20)]);
}

#[test]
fn keeps_distinct_pairs_in_order() {
    // Same MAC with two IPs, and a different MAC: three distinct pairs.
    let packet = v2_packet(&[&ipinfo(0xF0, 20), &ipinfo(0xF0, 21), &ipinfo(0xF1, 20)]);

    let parsed = parse(&packet).expect("parses");
    assert_eq!(
        parsed.addresses,
        [address(0xF0, 20), address(0xF0, 21), address(0xF1, 20)]
    );
}

#[test]
fn skips_unknown_fields() {
    let hostname = [V2Type::Hostname as u8, 0, 4, b'U', b'B', b'N', b'T'];
    let unknown = [0x24, 0, 2, 0xAA, 0xBB];
    let packet = v2_packet(&[&hostname, &unknown, &ipinfo(0xF0, 20)]);

    let parsed = parse(&packet).expect("parses");
    assert_eq!(parsed.addresses, [address(0xF0, 20)]);
}

#[test]
fn versions() {
    assert_eq!(parse(&[1, 0, 0, 0]), Err(ParseError::EmptyV1));

    let v1 = parse(&[1, 0, 0, 1, 0]).expect("v1 parses");
    assert_eq!(v1.protocol, Protocol::V1);
    assert!(v1.addresses.is_empty());

    assert_eq!(
        parse(&[1, 5, 0, 0]),
        Err(ParseError::Unsupported { version: 1, cmd: 5 })
    );
    assert_eq!(
        parse(&[3, 0, 0, 0]),
        Err(ParseError::Unsupported { version: 3, cmd: 0 })
    );
}

/// Every prefix of the sample packet must return an error, never panic.
#[test]
fn every_truncation_of_sample_is_handled() {
    for len in 0..SAMPLE_PACKET.len() {
        let prefix = SAMPLE_PACKET.get(..len).expect("in range");
        assert!(parse(prefix).is_err(), "prefix of {len} bytes should fail");
    }
}

/// Overwriting any single byte of the sample must not panic.
#[test]
fn single_byte_corruption_never_panics() {
    for i in 0..SAMPLE_PACKET.len() {
        for value in [0x00, 0x01, 0x02, 0x7F, 0xFF] {
            let mut packet = SAMPLE_PACKET;
            if let Some(byte) = packet.get_mut(i) {
                *byte = value;
            }
            let _ = parse(&packet);
        }
    }
}
