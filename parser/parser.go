// Package parser parses Ubiquiti device discovery packets.
//
// Every read is checked against the remaining length first, so malformed
// input returns an error instead of panicking. Go also bounds-checks every
// index and slice, and memory is garbage collected. The package does not
// import unsafe or use cgo; TestNoUnsafeCode enforces that.
package parser

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// HeaderSize is the size of the packet header on the wire: version, cmd and
// a big-endian length.
const HeaderSize = 4

// ipInfoLength is the size of an IPINFO field: a 6 byte MAC followed by a
// 4 byte IPv4 address.
const ipInfoLength = 6 + 4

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

// MACAddress is a 6 byte hardware address, formatted as AA:BB:CC:DD:EE:FF.
type MACAddress [6]byte

func (m MACAddress) String() string {
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5])
}

// IPMACAddress is an IPv4 address and the MAC it belongs to.
type IPMACAddress struct {
	IP  netip.Addr
	MAC MACAddress
}

func (a IPMACAddress) String() string {
	return a.IP.String() + " -> " + a.MAC.String()
}

// Packet is a parsed discovery packet.
type Packet struct {
	Header   Header
	Protocol Protocol
	// Addresses holds the unique IP/MAC pairs, in the order they appear.
	Addresses []IPMACAddress
}

// Errors returned by Parse. Wrapped errors add detail; test with errors.Is.
var (
	ErrTooShort             = errors.New("packet shorter than the header")
	ErrLengthPastBuffer     = errors.New("header length runs past the buffer")
	ErrEmptyV1              = errors.New("empty v1 packet")
	ErrTruncatedFieldHeader = errors.New("field header cut off")
	ErrTruncatedField       = errors.New("field runs past the end of the packet")
	ErrShortIPInfo          = errors.New("IPINFO field too short")
	ErrUnsupported          = errors.New("unsupported packet version")
)

// Parse parses one discovery packet. Bytes after the length given in the
// header are ignored. Parse does not keep or modify data.
func Parse(data []byte) (Packet, error) {
	if len(data) < HeaderSize {
		return Packet{}, ErrTooShort
	}

	header := Header{
		Version: data[0],
		Cmd:     data[1],
		Length:  binary.BigEndian.Uint16(data[2:4]),
	}

	rest := data[HeaderSize:]
	length := int(header.Length)
	if length > len(rest) {
		return Packet{}, fmt.Errorf("%w: header says %d bytes, %d available",
			ErrLengthPastBuffer, length, len(rest))
	}
	body := rest[:length]

	switch {
	case header.Version == 1 && header.Cmd == 0:
		if length == 0 {
			return Packet{}, ErrEmptyV1
		}
		return Packet{Header: header, Protocol: V1}, nil

	case header.Version == 2:
		addresses, err := parseV2Fields(body)
		if err != nil {
			return Packet{}, err
		}
		return Packet{Header: header, Protocol: V2, Addresses: addresses}, nil
	}

	return Packet{}, fmt.Errorf("%w: version %d cmd %d", ErrUnsupported, header.Version, header.Cmd)
}

// parseV2Fields walks the TLV fields of a v2 packet body.
func parseV2Fields(body []byte) ([]IPMACAddress, error) {
	var addresses []IPMACAddress
	seen := make(map[IPMACAddress]bool)

	rest := body
	for len(rest) > 0 {
		if len(rest) < 3 {
			return nil, ErrTruncatedFieldHeader
		}

		kind := V2Type(rest[0])
		length := int(binary.BigEndian.Uint16(rest[1:3]))
		rest = rest[3:]

		if length > len(rest) {
			return nil, fmt.Errorf("%w: type %d needs %d bytes, %d left",
				ErrTruncatedField, kind, length, len(rest))
		}
		value := rest[:length]
		rest = rest[length:]

		if kind == IPInfo {
			address, err := parseIPInfo(value)
			if err != nil {
				return nil, err
			}
			if !seen[address] {
				seen[address] = true
				addresses = append(addresses, address)
			}
		}
	}

	return addresses, nil
}

func parseIPInfo(value []byte) (IPMACAddress, error) {
	if len(value) < ipInfoLength {
		return IPMACAddress{}, fmt.Errorf("%w: %d bytes, needs %d", ErrShortIPInfo, len(value), ipInfoLength)
	}

	return IPMACAddress{
		MAC: MACAddress(value[0:6]),
		IP:  netip.AddrFrom4([4]byte(value[6:10])),
	}, nil
}
