// Package parser parses Ubiquiti device discovery packets, written for
// TinyGo and small devices: it never allocates.
//
// Memory safety comes from Go: every index and slice is bounds-checked
// (TinyGo has no way to turn this off), and the package does not import
// unsafe or use cgo; TestNoUnsafeCode enforces that.
//
// There is no heap use at all. A Packet holds its addresses in a fixed
// array, errors are constant values, and text is formatted into
// fixed-size Text values. `make noheap` builds the program with TinyGo's
// -gc=none, where any code that could allocate fails to link, and runs it
// on an emulated Cortex-M microcontroller.
package parser

// HeaderSize is the size of the packet header on the wire: version, cmd and
// a big-endian length.
const HeaderSize = 4

// MaxAddresses is the most distinct IP/MAC pairs a Packet holds. Addresses
// are stored inline, with no heap, so there is a fixed limit; real packets
// carry a handful. A packet with more fails with ErrTooManyAddresses.
const MaxAddresses = 16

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
type Protocol uint8

const (
	None Protocol = 0
	V1   Protocol = 1
	V2   Protocol = 2
)

// IPv4Address is a 4 byte IPv4 address, formatted as 192.168.1.20.
type IPv4Address [4]byte

// MACAddress is a 6 byte hardware address, formatted as AA:BB:CC:DD:EE:FF.
type MACAddress [6]byte

// IPMACAddress is an IPv4 address and the MAC it belongs to.
type IPMACAddress struct {
	IP  IPv4Address
	MAC MACAddress
}

// Text returns the address as "192.168.1.20 -> FC:EC:DA:19:63:F0".
func (a IPMACAddress) Text() Text {
	var t Text
	for i, x := range a.IP {
		if i > 0 {
			t.AddByte('.')
		}
		t.writeDecimal(int(x))
	}
	t.AddString(" -> ")
	for i, x := range a.MAC {
		if i > 0 {
			t.AddByte(':')
		}
		t.AddByte(hexDigits[x>>4])
		t.AddByte(hexDigits[x&0x0F])
	}
	return t
}

const hexDigits = "0123456789ABCDEF"

// Text is a short piece of text in a fixed buffer, so making one never
// allocates (a growing slice could). It holds up to TextCapacity bytes,
// enough for any address or error message; anything added past that is
// dropped and reported by Truncated.
type Text struct {
	buf       [TextCapacity]byte
	n         uint8
	truncated bool
}

// TextCapacity is the most bytes a Text holds.
const TextCapacity = 96

// Bytes returns the text. The slice points into t.
func (t *Text) Bytes() []byte { return t.buf[:t.n] }

func (t *Text) String() string { return string(t.Bytes()) }

// Truncated reports whether anything was dropped for lack of room.
func (t *Text) Truncated() bool { return t.truncated }

// AddByte adds c, if there is room.
func (t *Text) AddByte(c byte) {
	if int(t.n) == len(t.buf) {
		t.truncated = true
		return
	}
	t.buf[t.n] = c
	t.n++
}

// Add adds b, as much as there is room for.
func (t *Text) Add(b []byte) {
	for _, c := range b {
		t.AddByte(c)
	}
}

// AddString adds s, as much as there is room for.
func (t *Text) AddString(s string) {
	for i := range len(s) {
		t.AddByte(s[i])
	}
}

// writeDecimal adds n, which is never negative here, in decimal.
func (t *Text) writeDecimal(n int) {
	var digits [20]byte
	i := len(digits)
	for {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
		if n <= 0 {
			break
		}
	}
	t.Add(digits[i:])
}

// Packet is a parsed discovery packet. It is a plain value with no
// pointers inside, so it can live on the stack or in a global.
type Packet struct {
	Header   Header
	Protocol Protocol

	addresses [MaxAddresses]IPMACAddress
	count     uint8
	detail    [3]int // the numbers behind the last error, for ErrorText
}

// Addresses returns the unique IP/MAC pairs, in the order they appear. The
// slice points into p, so it changes when p is parsed into again.
func (p *Packet) Addresses() []IPMACAddress {
	return p.addresses[:p.count]
}

// Error is why a packet could not be parsed. The values are constants, so
// returning one never allocates; compare with == or errors.Is.
type Error uint8

const (
	ErrTooShort             Error = iota + 1 // fewer bytes than the header
	ErrLengthPastBuffer                      // the header's length runs past the data
	ErrEmptyV1                               // a v1 packet with no body
	ErrTruncatedFieldHeader                  // too few bytes for a field's type and length
	ErrTruncatedField                        // a field's length runs past the packet
	ErrShortIPInfo                           // IPINFO shorter than a MAC and an IPv4 address
	ErrTooManyAddresses                      // more than MaxAddresses distinct pairs
	ErrUnsupported                           // a version or cmd this parser doesn't handle
)

var errorText = [...]string{
	"unknown error",
	"packet shorter than the header",
	"header length runs past the buffer",
	"empty v1 packet",
	"field header cut off",
	"field runs past the end of the packet",
	"IPINFO field too short",
	"too many addresses",
	"unsupported packet version or cmd",
}

func (e Error) Error() string {
	if int(e) >= len(errorText) {
		return errorText[0]
	}
	return errorText[e]
}

// Parse parses one discovery packet into p, replacing its contents. Bytes
// after the length given in the header are ignored, and data is neither
// kept nor modified. On error p is empty apart from the numbers that
// ErrorText reports. It never allocates.
func Parse(p *Packet, data []byte) error {
	*p = Packet{}

	if len(data) < HeaderSize {
		return p.fail(ErrTooShort, len(data), 0, 0)
	}

	header := Header{
		Version: data[0],
		Cmd:     data[1],
		Length:  readU16(data[2], data[3]),
	}

	rest := data[HeaderSize:]
	length := int(header.Length)
	if length > len(rest) {
		return p.fail(ErrLengthPastBuffer, length, len(rest), 0)
	}
	// Stop at the length the header gives; ignore any bytes after it.
	body := rest[:length]

	switch {
	case header.Version == 1 && header.Cmd == 0:
		if length == 0 {
			return p.fail(ErrEmptyV1, 0, 0, 0)
		}
		p.Header, p.Protocol = header, V1
		return nil

	case header.Version == 2:
		if err := p.parseFields(body); err != nil {
			return err
		}
		p.Header, p.Protocol = header, V2
		return nil
	}

	return p.fail(ErrUnsupported, int(header.Version), int(header.Cmd), 0)
}

// parseFields walks the TLV fields of a v2 packet body, adding each new
// IP/MAC pair to p.
func (p *Packet) parseFields(body []byte) error {
	rest := body
	for len(rest) > 0 {
		if len(rest) < 3 {
			return p.fail(ErrTruncatedFieldHeader, len(rest), 0, 0)
		}
		kind := V2Type(rest[0])
		length := int(readU16(rest[1], rest[2]))
		rest = rest[3:]
		if length > len(rest) {
			return p.fail(ErrTruncatedField, int(kind), length, len(rest))
		}
		value := rest[:length]
		rest = rest[length:]

		if kind != IPInfo {
			continue
		}
		if len(value) < ipInfoLength {
			return p.fail(ErrShortIPInfo, len(value), ipInfoLength, 0)
		}
		address := IPMACAddress{
			MAC: MACAddress(value[0:6]),
			IP:  IPv4Address(value[6:10]),
		}
		if p.contains(address) {
			continue
		}
		if int(p.count) == MaxAddresses {
			return p.fail(ErrTooManyAddresses, MaxAddresses, 0, 0)
		}
		p.addresses[p.count] = address
		p.count++
	}
	return nil
}

func (p *Packet) contains(address IPMACAddress) bool {
	for _, a := range p.Addresses() {
		if a == address {
			return true
		}
	}
	return false
}

// fail empties p, keeps the numbers that describe err, and returns err.
func (p *Packet) fail(err Error, a, b, c int) error {
	*p = Packet{detail: [3]int{a, b, c}}
	return err
}

// ErrorText describes err, an error that Parse just returned for p, with
// its numbers, such as "header length runs past the buffer: header says
// 20 bytes, 0 available".
func (p *Packet) ErrorText(err error) Text {
	var t Text
	e, ok := err.(Error)
	if !ok {
		// Not one of ours. Calling err.Error() could allocate, so don't.
		t.AddString("not a parse error")
		return t
	}
	t.AddString(e.Error())
	d := p.detail
	part := func(before string, n int, after string) {
		t.AddString(before)
		t.writeDecimal(n)
		t.AddString(after)
	}
	switch e {
	case ErrTooShort:
		part(": ", d[0], " bytes")
	case ErrLengthPastBuffer:
		part(": header says ", d[0], " bytes, ")
		part("", d[1], " available")
	case ErrTruncatedFieldHeader:
		part(": ", d[0], " bytes left")
	case ErrTruncatedField:
		part(": type ", d[0], " needs ")
		part("", d[1], " bytes, ")
		part("", d[2], " left")
	case ErrShortIPInfo:
		part(": ", d[0], " bytes, needs ")
		part("", d[1], "")
	case ErrTooManyAddresses:
		part(": more than ", d[0], "")
	case ErrUnsupported:
		part(": version ", d[0], " cmd ")
		part("", d[1], "")
	}
	return t
}

func readU16(high, low byte) uint16 {
	return uint16(high)<<8 | uint16(low)
}
