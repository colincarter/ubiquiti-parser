/*
Parser for Ubiquiti device discovery packets.

Every read is checked against the length of the input, and malformed packets
return an error. Odin also bounds-checks every index and slice at runtime, so
a mistake here stops the program instead of reading past the buffer. This
package uses no raw pointers, type punning, pointer arithmetic or disabled
bounds checks; `make audit` enforces that.
*/
package parser

import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "core:slice"

// Build with -define:TRACE=true to print each field to stderr while parsing.
TRACE :: #config(TRACE, false)

// Size of the packet header on the wire: version, cmd and a big-endian length.
HEADER_SIZE :: 4

// Bytes in an IPINFO field: a 6 byte MAC followed by a 4 byte IPv4 address.
IPINFO_LENGTH :: 6 + 4

// Field (TLV) types in a v2 discovery packet. Any other byte is skipped.
V2_Type :: enum u8 {
	HW_Addr     = 0x01,
	IP_Info     = 0x02,
	FW_Version  = 0x03,
	Uptime      = 0x0a,
	Hostname    = 0x0b,
	Platform    = 0x0c,
	ESSID       = 0x0d,
	WMode       = 0x0e,
	Seq         = 0x12,
	Source_MAC  = 0x13,
	Model       = 0x15,
	Short_Ver   = 0x16,
	Default     = 0x17,
	Locating    = 0x18,
	DHCPC       = 0x19,
	DHCPC_Bound = 0x1a,
	Req_FW      = 0x1b,
	SSHD_Port   = 0x1c,
}

Header :: struct {
	version: u8,
	cmd:     u8,
	length:  u16,
}

Protocol :: enum u8 {
	V1 = 1,
	V2 = 2,
}

MAC_Address :: distinct [6]u8
IP4_Address :: distinct [4]u8

IP_MAC_Address :: struct {
	ip:  IP4_Address,
	mac: MAC_Address,
}

// A parsed discovery packet. Owns its address list: call `packet_destroy`.
Packet :: struct {
	header:    Header,
	protocol:  Protocol,
	// Unique IP/MAC pairs, in the order they appear in the packet.
	addresses: [dynamic]IP_MAC_Address,
}

Parse_Error :: enum {
	None,
	// Fewer bytes than a header.
	Too_Short,
	// The header's length runs past the end of the buffer.
	Length_Past_Buffer,
	// A v1 packet with cmd 0 and no body.
	Empty_V1,
	// Not enough bytes left for a field's type and length.
	Truncated_Field_Header,
	// A field's length runs past the end of the packet.
	Truncated_Field,
	// An IPINFO field too short to hold a MAC and an IPv4 address.
	Short_IP_Info,
	// A version/cmd combination this parser does not handle.
	Unsupported,
}

Error :: union #shared_nil {
	Parse_Error,
	mem.Allocator_Error,
}

/*
Parse one discovery packet. Bytes after the length given in the header are
ignored. On success the caller owns the result and must call
`packet_destroy`. On error nothing is left allocated.
*/
parse :: proc(data: []byte, allocator := context.allocator) -> (packet: Packet, err: Error) {
	if len(data) < HEADER_SIZE {
		return {}, .Too_Short
	}

	length, _ := endian.get_u16(data[2:4], .Big)
	header := Header {
		version = data[0],
		cmd     = data[1],
		length  = length,
	}

	rest := data[HEADER_SIZE:]
	if int(length) > len(rest) {
		return {}, .Length_Past_Buffer
	}
	body := rest[:length]

	switch {
	case header.version == 1 && header.cmd == 0:
		if length == 0 {
			return {}, .Empty_V1
		}
		return Packet{header = header, protocol = .V1}, nil

	case header.version == 2:
		addresses := parse_v2_fields(body, allocator) or_return
		return Packet{header = header, protocol = .V2, addresses = addresses}, nil
	}

	return {}, .Unsupported
}

// Free a packet's address list and reset it to empty.
packet_destroy :: proc(packet: ^Packet) {
	delete(packet.addresses)
	packet^ = {}
}

// Format an address as "192.168.1.20 -> FC:EC:DA:19:63:F0" into buf.
// The result is cut short, never overflowed, if buf is too small.
format_address :: proc(buf: []byte, a: IP_MAC_Address) -> string {
	return fmt.bprintf(
		buf,
		"%d.%d.%d.%d -> %02X:%02X:%02X:%02X:%02X:%02X",
		a.ip[0], a.ip[1], a.ip[2], a.ip[3],
		a.mac[0], a.mac[1], a.mac[2], a.mac[3], a.mac[4], a.mac[5],
	)
}

// Walk the TLV fields of a v2 packet body.
@(private)
parse_v2_fields :: proc(
	body: []byte,
	allocator := context.allocator,
) -> (
	addresses: [dynamic]IP_MAC_Address,
	err: Error,
) {
	addresses = make([dynamic]IP_MAC_Address, allocator)
	defer if err != nil {
		delete(addresses)
		addresses = nil
	}

	rest := body
	for len(rest) > 0 {
		if len(rest) < 3 {
			err = .Truncated_Field_Header
			return
		}

		kind := rest[0]
		length, _ := endian.get_u16(rest[1:3], .Big)
		rest = rest[3:]

		if int(length) > len(rest) {
			err = .Truncated_Field
			return
		}
		value := rest[:length]
		rest = rest[length:]

		when TRACE {
			fmt.eprintfln("type=%d length=%d", kind, length)
		}

		#partial switch V2_Type(kind) {
		case .IP_Info:
			address := parse_ipinfo(value) or_return
			if slice.contains(addresses[:], address) {
				when TRACE {
					fmt.eprintfln("%v already exists", address)
				}
			} else {
				_ = append(&addresses, address) or_return
			}
		}
	}

	return
}

@(private)
parse_ipinfo :: proc(value: []byte) -> (address: IP_MAC_Address, err: Error) {
	if len(value) < IPINFO_LENGTH {
		err = .Short_IP_Info
		return
	}

	copy(address.mac[:], value[0:6])
	copy(address.ip[:], value[6:10])
	return
}
