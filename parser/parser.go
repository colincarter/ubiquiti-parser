// Package parser parses Ubiquiti device discovery packets.
//
// Every read is checked against the remaining length first, so malformed
// input returns an error instead of panicking. Go also bounds-checks every
// index and slice, and memory is garbage collected. The package does not
// import unsafe or use cgo; TestNoUnsafeCode enforces that.
//
// Parsing allocates as little as possible: ParseInto reuses the caller's
// address storage and allocates nothing once that storage is big enough,
// errors are preallocated values, and the AppendText methods format into a
// caller's buffer.
package parser

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
)

// HeaderSize is the size of the packet header on the wire: version, cmd and
// a big-endian length.
const HeaderSize = 4

// ipInfoLength is the size of an IPINFO field: a 6 byte MAC followed by a
// 4 byte IPv4 address.
const ipInfoLength = 6 + 4

// linearScanLimit is how many addresses are checked for duplicates by a
// simple scan before switching to a map. Real packets carry a handful of
// addresses, so the map (which allocates) is only built for unusual ones,
// and a hostile packet with thousands of addresses can't force a slow
// quadratic scan.
const linearScanLimit = 16

// V2Type is a field (TLV) type in a v2 discovery packet. Unknown types are
// skipped.
type V2Type uint8

const (
	HWAddr     V2Type = 0x01
	IPInfo     V2Type = 0x02
	FWVersion  V2Type = 0x03
	Uptime     V2Type = 0x0a
	Hostname   V2Type = 0x0b
	Platform   V2Type = 0x0c
	ESSID      V2Type = 0x0d
	WMode      V2Type = 0x0e
	Seq        V2Type = 0x12
	SourceMAC  V2Type = 0x13
	Model      V2Type = 0x15
	ShortVer   V2Type = 0x16
	Default    V2Type = 0x17
	Locating   V2Type = 0x18
	DHCPC      V2Type = 0x19
	DHCPCBound V2Type = 0x1a
	ReqFW      V2Type = 0x1b
	SSHDPort   V2Type = 0x1c
)

// Header is the fixed packet header.
type Header struct {
	Version uint8
	Cmd     uint8
	Length  uint16
}

// Protocol is the discovery protocol version.
type Protocol int

const (
	V1 Protocol = 1
	V2 Protocol = 2
)

const hexDigits = "0123456789ABCDEF"

// MACAddress is a 6 byte hardware address, formatted as AA:BB:CC:DD:EE:FF.
type MACAddress [6]byte

// AppendText appends the address in AA:BB:CC:DD:EE:FF form to b.
func (m MACAddress) AppendText(b []byte) ([]byte, error) {
	for i, x := range m {
		if i > 0 {
			b = append(b, ':')
		}
		b = append(b, hexDigits[x>>4], hexDigits[x&0x0F])
	}
	return b, nil
}

func (m MACAddress) String() string {
	var buf [17]byte
	b, _ := m.AppendText(buf[:0])
	return string(b)
}

// IPMACAddress is an IPv4 address and the MAC it belongs to.
type IPMACAddress struct {
	IP  netip.Addr
	MAC MACAddress
}

// AppendText appends the address in "192.168.1.20 -> FC:EC:DA:19:63:F0"
// form to b.
func (a IPMACAddress) AppendText(b []byte) ([]byte, error) {
	b = a.IP.AppendTo(b)
	b = append(b, " -> "...)
	return a.MAC.AppendText(b)
}

func (a IPMACAddress) String() string {
	var buf [36]byte
	b, _ := a.AppendText(buf[:0])
	return string(b)
}

// Packet is a parsed discovery packet.
type Packet struct {
	Header   Header
	Protocol Protocol
	// Addresses holds the unique IP/MAC pairs, in the order they appear.
	Addresses []IPMACAddress
}

// Errors returned by Parse and ParseInto. They are fixed values, so
// returning one never allocates; compare with errors.Is.
var (
	ErrTooShort             = errors.New("packet shorter than the header")
	ErrLengthPastBuffer     = errors.New("header length runs past the buffer")
	ErrEmptyV1              = errors.New("empty v1 packet")
	ErrTruncatedFieldHeader = errors.New("field header cut off")
	ErrTruncatedField       = errors.New("field runs past the end of the packet")
	ErrShortIPInfo          = errors.New("IPINFO field too short")
	ErrUnsupported          = errors.New("unsupported packet version or cmd")
)

// Parse parses one discovery packet into a new Packet. Bytes after the
// length given in the header are ignored. Parse does not keep or modify
// data. It allocates only the address list, and nothing for packets without
// addresses or for errors. Use ParseInto to avoid even that.
func Parse(data []byte) (Packet, error) {
	var p Packet
	if err := ParseInto(&p, data); err != nil {
		return Packet{}, err
	}
	return p, nil
}

// ParseInto parses one discovery packet into p, replacing its contents and
// reusing the storage behind p.Addresses. Once that storage is big enough,
// it allocates nothing. Because the storage is reused, a p.Addresses slice
// taken from an earlier call is overwritten; copy it first to keep it.
// On error p is left empty. p must not be nil.
func ParseInto(p *Packet, data []byte) error {
	storage := p.Addresses[:0]
	*p = Packet{Addresses: storage}

	if len(data) < HeaderSize {
		return ErrTooShort
	}

	header := Header{
		Version: data[0],
		Cmd:     data[1],
		Length:  binary.BigEndian.Uint16(data[2:4]),
	}

	rest := data[HeaderSize:]
	length := int(header.Length)
	if length > len(rest) {
		return ErrLengthPastBuffer
	}
	body := rest[:length]

	switch {
	case header.Version == 1 && header.Cmd == 0:
		if length == 0 {
			return ErrEmptyV1
		}
		p.Header, p.Protocol = header, V1
		return nil

	case header.Version == 2:
		addresses, err := appendV2Fields(storage, body)
		// Keep whatever storage grew to, so the next call can reuse it.
		p.Addresses = addresses
		if err != nil {
			p.Addresses = addresses[:0]
			return err
		}
		p.Header, p.Protocol = header, V2
		return nil
	}

	return ErrUnsupported
}

// appendV2Fields walks the TLV fields of a v2 packet body and appends each
// new IP/MAC pair to addresses, which must be empty.
func appendV2Fields(addresses []IPMACAddress, body []byte) ([]IPMACAddress, error) {
	var seen map[IPMACAddress]struct{} // built only past linearScanLimit

	rest := body
	for len(rest) > 0 {
		if len(rest) < 3 {
			return addresses, ErrTruncatedFieldHeader
		}

		kind := V2Type(rest[0])
		length := int(binary.BigEndian.Uint16(rest[1:3]))
		rest = rest[3:]

		if length > len(rest) {
			return addresses, ErrTruncatedField
		}
		value := rest[:length]
		rest = rest[length:]

		if kind != IPInfo {
			continue
		}

		address, err := parseIPInfo(value)
		if err != nil {
			return addresses, err
		}

		if len(addresses) < linearScanLimit {
			if slices.Contains(addresses, address) {
				continue
			}
		} else {
			if seen == nil {
				seen = make(map[IPMACAddress]struct{}, 2*len(addresses))
				for _, a := range addresses {
					seen[a] = struct{}{}
				}
			}
			if _, dup := seen[address]; dup {
				continue
			}
			seen[address] = struct{}{}
		}
		addresses = append(addresses, address)
	}

	return addresses, nil
}

func parseIPInfo(value []byte) (IPMACAddress, error) {
	if len(value) < ipInfoLength {
		return IPMACAddress{}, ErrShortIPInfo
	}

	return IPMACAddress{
		MAC: MACAddress(value[0:6]),
		IP:  netip.AddrFrom4([4]byte(value[6:10])),
	}, nil
}
