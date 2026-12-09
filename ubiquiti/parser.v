// Module ubiquiti parses Ubiquiti device discovery packets.
//
// Every read checks the remaining length first, so malformed input returns
// a ParseError instead of panicking. V also bounds-checks every index and
// slice. Memory is managed by V (the garbage collector by default; the
// tests also pass with -autofree). The module uses no `unsafe` blocks, C
// calls or `@[direct_array_access]`; test_no_unsafe_code enforces that.
module ubiquiti

import encoding.binary

// header_size is the size of the packet header on the wire: version, cmd
// and a big-endian length.
pub const header_size = 4

// An IPINFO field is a 6 byte MAC followed by a 4 byte IPv4 address.
const mac_length = 6
const ip_length = 4
const ip_info_length = mac_length + ip_length

// V2Type is a field (TLV) type in a v2 discovery packet. Unknown types are
// skipped.
pub enum V2Type as u8 {
	hw_addr     = 0x01
	ip_info     = 0x02
	fw_version  = 0x03
	uptime      = 0x0a
	hostname    = 0x0b
	platform    = 0x0c
	essid       = 0x0d
	wmode       = 0x0e
	seq         = 0x12
	source_mac  = 0x13
	model       = 0x15
	short_ver   = 0x16
	default     = 0x17
	locating    = 0x18
	dhcpc       = 0x19
	dhcpc_bound = 0x1a
	req_fw      = 0x1b
	sshd_port   = 0x1c
}

pub struct Header {
pub:
	version u8
	cmd     u8
	length  u16
}

pub enum Protocol {
	v1 = 1
	v2 = 2
}

// MACAddress is a 6 byte hardware address, held in the low 48 bits.
pub struct MACAddress {
pub:
	value u64
}

// str formats the address as AA:BB:CC:DD:EE:FF.
pub fn (m MACAddress) str() string {
	mut parts := []string{cap: mac_length}
	for shift := 40; shift >= 0; shift -= 8 {
		parts << '${u8(m.value >> u64(shift)):02X}'
	}
	return parts.join(':')
}

pub struct IPv4Address {
pub:
	value u32
}

// str formats the address as dotted decimal.
pub fn (a IPv4Address) str() string {
	return '${u8(a.value >> 24)}.${u8(a.value >> 16)}.${u8(a.value >> 8)}.${u8(a.value)}'
}

// IPMACAddress is an IPv4 address and the MAC it belongs to.
pub struct IPMACAddress {
pub:
	ip  IPv4Address
	mac MACAddress
}

// str formats the pair as "192.168.1.20 -> FC:EC:DA:19:63:F0".
pub fn (a IPMACAddress) str() string {
	return '${a.ip} -> ${a.mac}'
}

// Packet is a parsed discovery packet.
pub struct Packet {
pub:
	header   Header
	protocol Protocol
	// addresses holds the unique IP/MAC pairs, in the order they appear.
	addresses []IPMACAddress
}

pub enum ErrorKind {
	too_short              // fewer bytes than the header
	length_past_buffer     // header length runs past the data
	empty_v1               // v1 packet with no body
	truncated_field_header // fewer than 3 bytes left for a field's type and length
	truncated_field        // field length runs past the packet
	short_ip_info          // IPINFO field shorter than a MAC and an IPv4 address
	unsupported            // unknown version or cmd
}

// ParseError is returned by parse. Check `kind` to see what went wrong.
pub struct ParseError {
	Error
pub:
	kind   ErrorKind
	detail string
}

// msg describes the error, with detail when there is any.
pub fn (e ParseError) msg() string {
	description := match e.kind {
		.too_short { 'packet shorter than the header' }
		.length_past_buffer { 'header length runs past the buffer' }
		.empty_v1 { 'empty v1 packet' }
		.truncated_field_header { 'field header cut off' }
		.truncated_field { 'field runs past the end of the packet' }
		.short_ip_info { 'IPINFO field too short' }
		.unsupported { 'unsupported packet version or cmd' }
	}
	return if e.detail == '' { description } else { '${description}: ${e.detail}' }
}

// code is a number for the error kind, starting at 1.
pub fn (e ParseError) code() int {
	return int(e.kind) + 1
}

fn fail(kind ErrorKind, detail string) IError {
	return ParseError{
		kind:   kind
		detail: detail
	}
}

// parse parses one discovery packet. Bytes after the length given in the
// header are ignored. parse never changes data.
pub fn parse(data []u8) !Packet {
	if data.len < header_size {
		return fail(.too_short, '${data.len} bytes')
	}

	header := Header{
		version: data[0]
		cmd:     data[1]
		length:  binary.big_endian_u16(data[2..4])
	}

	rest := data[header_size..]
	length := int(header.length)
	if length > rest.len {
		return fail(.length_past_buffer, 'header says ${length} bytes, ${rest.len} available')
	}
	body := rest[..length]

	if header.version == 1 && header.cmd == 0 {
		if length == 0 {
			return fail(.empty_v1, '')
		}
		return Packet{
			header:   header
			protocol: .v1
		}
	}

	if header.version == 2 {
		return Packet{
			header:    header
			protocol:  .v2
			addresses: parse_v2_fields(body)!
		}
	}

	return fail(.unsupported, 'version ${header.version} cmd ${header.cmd}')
}

// parse_v2_fields walks the TLV fields of a v2 packet body.
fn parse_v2_fields(body []u8) ![]IPMACAddress {
	mut addresses := []IPMACAddress{}
	mut pos := 0 // start of the next field; always <= body.len

	for pos < body.len {
		if body.len - pos < 3 {
			return fail(.truncated_field_header, '${body.len - pos} bytes left')
		}

		kind := body[pos]
		length := int(binary.big_endian_u16(body[pos + 1..pos + 3]))
		start := pos + 3

		if length > body.len - start {
			return fail(.truncated_field, 'type ${kind} needs ${length} bytes, ${body.len - start} left')
		}
		pos = start + length

		if kind != u8(V2Type.ip_info) {
			continue
		}

		pair := parse_ip_info(body[start..pos])!
		if pair !in addresses {
			addresses << pair
		}
	}

	return addresses
}

fn parse_ip_info(value []u8) !IPMACAddress {
	if value.len < ip_info_length {
		return fail(.short_ip_info, '${value.len} bytes, needs ${ip_info_length}')
	}

	mut mac := u64(0)
	for b in value[..mac_length] {
		mac = mac << 8 | u64(b)
	}

	return IPMACAddress{
		ip:  IPv4Address{binary.big_endian_u32(value[mac_length..ip_info_length])}
		mac: MACAddress{mac}
	}
}
