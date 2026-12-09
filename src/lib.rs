//! Parser for Ubiquiti device discovery packets.
//!
//! All reads go through bounds-checked slice methods, so malformed input
//! returns a [`ParseError`] instead of reading out of bounds or panicking.

#![forbid(unsafe_code)]

pub mod sample;

use std::fmt;
use std::net::Ipv4Addr;

/// Size of the packet header on the wire: version, cmd and a big-endian length.
pub const HEADER_SIZE: usize = 4;

/// Bytes in an IPINFO field: a 6 byte MAC followed by a 4 byte IPv4 address.
const IPINFO_LENGTH: usize = 6 + 4;

/// Field (TLV) types in a v2 discovery packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum V2Type {
    HwAddr = 0x01,
    IpInfo = 0x02,
    FwVersion = 0x03,
    Uptime = 0x0a,
    Hostname = 0x0b,
    Platform = 0x0c,
    Essid = 0x0d,
    WMode = 0x0e,
    Seq = 0x12,
    SourceMac = 0x13,
    Model = 0x15,
    ShortVer = 0x16,
    Default = 0x17,
    Locating = 0x18,
    Dhcpc = 0x19,
    DhcpcBound = 0x1a,
    ReqFw = 0x1b,
    SshdPort = 0x1c,
}

impl TryFrom<u8> for V2Type {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Ok(match value {
            0x01 => Self::HwAddr,
            0x02 => Self::IpInfo,
            0x03 => Self::FwVersion,
            0x0a => Self::Uptime,
            0x0b => Self::Hostname,
            0x0c => Self::Platform,
            0x0d => Self::Essid,
            0x0e => Self::WMode,
            0x12 => Self::Seq,
            0x13 => Self::SourceMac,
            0x15 => Self::Model,
            0x16 => Self::ShortVer,
            0x17 => Self::Default,
            0x18 => Self::Locating,
            0x19 => Self::Dhcpc,
            0x1a => Self::DhcpcBound,
            0x1b => Self::ReqFw,
            0x1c => Self::SshdPort,
            other => return Err(other),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub cmd: u8,
    pub length: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    V1,
    V2,
}

/// A 6 byte hardware address, shown as `AA:BB:CC:DD:EE:FF`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddress(pub [u8; 6]);

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02X}:{b:02X}:{c:02X}:{d:02X}:{e:02X}:{g:02X}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpMacAddress {
    pub ip: Ipv4Addr,
    pub mac: MacAddress,
}

impl fmt::Display for IpMacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} -> {}", self.ip, self.mac)
    }
}

/// A parsed discovery packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub header: Header,
    pub protocol: Protocol,
    /// Unique IP/MAC pairs, in the order they appear in the packet.
    pub addresses: Vec<IpMacAddress>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Fewer bytes than a header.
    TooShort,
    /// The header's length runs past the end of the buffer.
    LengthPastBuffer { length: u16, available: usize },
    /// A v1 packet with cmd 0 and no body.
    EmptyV1,
    /// Not enough bytes left for a field's type and length.
    TruncatedFieldHeader,
    /// A field's length runs past the end of the packet.
    TruncatedField { kind: u8, length: usize },
    /// An IPINFO field too short to hold a MAC and an IPv4 address.
    ShortIpInfo { length: usize },
    /// A version/cmd combination this parser does not handle.
    Unsupported { version: u8, cmd: u8 },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "packet shorter than the {HEADER_SIZE} byte header"),
            Self::LengthPastBuffer { length, available } => write!(
                f,
                "header says {length} bytes follow but only {available} are present"
            ),
            Self::EmptyV1 => write!(f, "empty v1 packet"),
            Self::TruncatedFieldHeader => write!(f, "field header cut off"),
            Self::TruncatedField { kind, length } => {
                write!(
                    f,
                    "field type {kind} says {length} bytes but the packet ends first"
                )
            }
            Self::ShortIpInfo { length } => {
                write!(f, "IPINFO field is {length} bytes, needs {IPINFO_LENGTH}")
            }
            Self::Unsupported { version, cmd } => {
                write!(f, "unsupported packet version {version} cmd {cmd}")
            }
        }
    }
}

impl std::error::Error for ParseError {}

macro_rules! trace {
    ($($arg:tt)*) => {
        if cfg!(feature = "trace") {
            eprintln!($($arg)*);
        }
    };
}

/// Parse one discovery packet. Bytes after the length given in the header
/// are ignored.
pub fn parse(data: &[u8]) -> Result<Packet, ParseError> {
    let (&[version, cmd, len_hi, len_lo], rest) = data
        .split_first_chunk::<HEADER_SIZE>()
        .ok_or(ParseError::TooShort)?;

    let length = u16::from_be_bytes([len_hi, len_lo]);
    let body = rest
        .get(..usize::from(length))
        .ok_or(ParseError::LengthPastBuffer {
            length,
            available: rest.len(),
        })?;

    let header = Header {
        version,
        cmd,
        length,
    };

    match (version, cmd) {
        (1, 0) if length == 0 => Err(ParseError::EmptyV1),
        (1, 0) => Ok(Packet {
            header,
            protocol: Protocol::V1,
            addresses: Vec::new(),
        }),
        (2, _) => Ok(Packet {
            header,
            protocol: Protocol::V2,
            addresses: parse_v2_fields(body)?,
        }),
        _ => Err(ParseError::Unsupported { version, cmd }),
    }
}

/// Walk the TLV fields of a v2 packet body.
fn parse_v2_fields(mut body: &[u8]) -> Result<Vec<IpMacAddress>, ParseError> {
    let mut addresses = Vec::new();

    while !body.is_empty() {
        let (&[kind, len_hi, len_lo], rest) = body
            .split_first_chunk::<3>()
            .ok_or(ParseError::TruncatedFieldHeader)?;

        let length = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        let (value, rest) = rest
            .split_at_checked(length)
            .ok_or(ParseError::TruncatedField { kind, length })?;

        trace!("type={kind} length={length}");

        if let Ok(V2Type::IpInfo) = V2Type::try_from(kind) {
            let address = parse_ipinfo(value)?;
            if addresses.contains(&address) {
                trace!("{} {} already exists", address.ip, address.mac);
            } else {
                addresses.push(address);
            }
        }

        body = rest;
    }

    Ok(addresses)
}

fn parse_ipinfo(value: &[u8]) -> Result<IpMacAddress, ParseError> {
    let short = ParseError::ShortIpInfo {
        length: value.len(),
    };
    let (mac, rest) = value.split_first_chunk::<6>().ok_or(short)?;
    let (ip, _) = rest.split_first_chunk::<4>().ok_or(short)?;

    Ok(IpMacAddress {
        ip: Ipv4Addr::from(*ip),
        mac: MacAddress(*mac),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_address_display() {
        let mac = MacAddress([0xFC, 0xEC, 0xDA, 0x19, 0x63, 0x0F]);
        assert_eq!(mac.to_string(), "FC:EC:DA:19:63:0F");
    }

    #[test]
    fn v2_type_round_trip() {
        assert_eq!(V2Type::try_from(0x02), Ok(V2Type::IpInfo));
        assert_eq!(V2Type::IpInfo as u8, 0x02);
        assert_eq!(V2Type::try_from(0x24), Err(0x24));
    }
}
