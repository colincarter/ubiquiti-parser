package parser

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"slices"
	"testing"
)

// These tests run under both `go test` (with -race, and fuzzing) and
// `tinygo test`; see the Makefile.

var ipInfoType = byte(IPInfo)

// ipInfo is an IPINFO field for MAC FC:EC:DA:19:63:<macLast> and IP 192.168.1.<ipLast>.
func ipInfo(macLast, ipLast byte) []byte {
	return []byte{ipInfoType, 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, macLast, 192, 168, 1, ipLast}
}

func address(macLast, ipLast byte) IPMACAddress {
	return IPMACAddress{
		IP:  IPv4Address{192, 168, 1, ipLast},
		MAC: MACAddress{0xFC, 0xEC, 0xDA, 0x19, 0x63, macLast},
	}
}

// v2Packet is a v2 packet whose header length matches the fields given.
func v2Packet(fields ...[]byte) []byte {
	body := bytes.Join(fields, nil)
	return append([]byte{2, 6, byte(len(body) >> 8), byte(len(body))}, body...)
}

func sample() []byte {
	s := SamplePacket()
	return s[:]
}

func mustParse(t *testing.T, data []byte) *Packet {
	t.Helper()
	var p Packet
	if err := Parse(&p, data); err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return &p
}

func TestSamplePacket(t *testing.T) {
	p := mustParse(t, sample())

	if p.Protocol != V2 {
		t.Errorf("protocol = %v, want V2", p.Protocol)
	}
	if want := (Header{Version: 2, Cmd: 6, Length: 155}); p.Header != want {
		t.Errorf("header = %+v, want %+v", p.Header, want)
	}
	if want := []IPMACAddress{address(0xF0, 20)}; !slices.Equal(p.Addresses(), want) {
		t.Fatalf("addresses = %v, want %v", p.Addresses(), want)
	}
	text := p.Addresses()[0].Text()
	if got := text.String(); got != "192.168.1.20 -> FC:EC:DA:19:63:F0" {
		t.Errorf("Text() = %q", got)
	}
}

func TestAddressFormatting(t *testing.T) {
	tests := []struct {
		address IPMACAddress
		want    string
	}{
		{IPMACAddress{IPv4Address{255, 255, 255, 255}, MACAddress{0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB}},
			"255.255.255.255 -> AB:AB:AB:AB:AB:AB"},
		{IPMACAddress{}, "0.0.0.0 -> 00:00:00:00:00:00"},
		{IPMACAddress{IPv4Address{10, 0, 255, 9}, MACAddress{0, 1, 2, 3, 0x0A, 0x0F}},
			"10.0.255.9 -> 00:01:02:03:0A:0F"},
	}
	for _, tt := range tests {
		text := tt.address.Text()
		if got := text.String(); got != tt.want {
			t.Errorf("Text() = %q, want %q", got, tt.want)
		}
	}
}

func TestMalformed(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want error
	}{
		{"empty", nil, ErrTooShort},
		{"three bytes", []byte{2, 6, 0}, ErrTooShort},
		{"length past buffer", append([]byte{2, 6, 0, 20}, ipInfo(0xF0, 20)...), ErrLengthPastBuffer},
		{"truncated field", []byte{2, 6, 0, 7, ipInfoType, 0, 10, 1, 2, 3, 4}, ErrTruncatedField},
		{"partial field header", []byte{2, 6, 0, 2, ipInfoType, 0}, ErrTruncatedFieldHeader},
		{"short ipinfo", v2Packet([]byte{ipInfoType, 0, 4, 192, 168, 1, 20}), ErrShortIPInfo},
		{"empty v1", []byte{1, 0, 0, 0}, ErrEmptyV1},
		{"v1 with cmd 5", []byte{1, 5, 0, 0}, ErrUnsupported},
		{"version 3", []byte{3, 0, 0, 0}, ErrUnsupported},
		// An error after an address was stored must still leave p empty.
		{"error after an address", v2Packet(ipInfo(0xF0, 20), []byte{ipInfoType, 0}), ErrTruncatedFieldHeader},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := Packet{Protocol: V2, count: 1} // leftovers that must be cleared
			err := Parse(&p, tt.data)
			if !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
			if p.Protocol != None || p.Header != (Header{}) || len(p.Addresses()) != 0 {
				t.Errorf("packet on error = %+v, want empty", p)
			}
		})
	}
}

func TestErrorText(t *testing.T) {
	tests := []struct {
		data []byte
		want string
	}{
		{[]byte{2, 6, 0, 20}, "header length runs past the buffer: header says 20 bytes, 0 available"},
		{[]byte{2, 6}, "packet shorter than the header: 2 bytes"},
		{[]byte{2, 6, 0, 7, ipInfoType, 0, 10, 1, 2, 3, 4}, "field runs past the end of the packet: type 2 needs 10 bytes, 4 left"},
		{[]byte{3, 9, 0, 0}, "unsupported packet version or cmd: version 3 cmd 9"},
	}
	for _, tt := range tests {
		var p Packet
		err := Parse(&p, tt.data)
		text := p.ErrorText(err)
		if got := text.String(); got != tt.want {
			t.Errorf("ErrorText = %q, want %q", got, tt.want)
		}
	}
}

// The longest possible message must fit in a Text.
func TestLongestErrorTextFits(t *testing.T) {
	p := Packet{detail: [3]int{255, 65535, 65535}}
	text := p.ErrorText(ErrTruncatedField)
	if text.Truncated() {
		t.Errorf("message truncated to %q", text.String())
	}
	var full Text
	for range TextCapacity + 1 {
		full.AddByte('x')
	}
	if !full.Truncated() || len(full.Bytes()) != TextCapacity {
		t.Error("Text did not stop at its capacity")
	}
}

func TestAddresses(t *testing.T) {
	hostname := append([]byte{byte(Hostname), 0, 4}, "UBNT"...)
	unknown := []byte{0x24, 0, 2, 0xAA, 0xBB}

	tests := []struct {
		name string
		data []byte
		want []IPMACAddress
	}{
		{
			// Header covers only the first IPINFO; the second must not be parsed.
			"ignores bytes after packet",
			append(v2Packet(ipInfo(0xF0, 20)), ipInfo(0xF1, 21)...),
			[]IPMACAddress{address(0xF0, 20)},
		},
		{"skips duplicates", v2Packet(ipInfo(0xF0, 20), ipInfo(0xF0, 20)), []IPMACAddress{address(0xF0, 20)}},
		{
			// Same MAC with two IPs, and a different MAC: three distinct pairs.
			"keeps distinct pairs in order",
			v2Packet(ipInfo(0xF0, 20), ipInfo(0xF0, 21), ipInfo(0xF1, 20)),
			[]IPMACAddress{address(0xF0, 20), address(0xF0, 21), address(0xF1, 20)},
		},
		{"skips unknown fields", v2Packet(hostname, unknown, ipInfo(0xF0, 20)), []IPMACAddress{address(0xF0, 20)}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mustParse(t, tt.data).Addresses(); !slices.Equal(got, tt.want) {
				t.Errorf("addresses = %v, want %v", got, tt.want)
			}
		})
	}
}

// manyAddresses returns a v2 packet with n distinct IPINFO fields, each sent twice.
func manyAddresses(n int) ([]byte, []IPMACAddress) {
	var fields [][]byte
	var want []IPMACAddress
	for i := range n {
		mac, ip := byte(i/200), byte(i%200)
		fields = append(fields, ipInfo(mac, ip), ipInfo(mac, ip))
		want = append(want, address(mac, ip))
	}
	return v2Packet(fields...), want
}

func TestAddressLimit(t *testing.T) {
	data, want := manyAddresses(MaxAddresses)
	if got := mustParse(t, data).Addresses(); !slices.Equal(got, want) {
		t.Errorf("at the limit: got %d addresses, want %d", len(got), len(want))
	}

	counts := []int{MaxAddresses + 1, 300}
	if testing.Short() {
		counts = counts[:1] // 300 needs more memory than a small device has
	}
	for _, n := range counts {
		data, _ := manyAddresses(n)
		var p Packet
		if err := Parse(&p, data); !errors.Is(err, ErrTooManyAddresses) {
			t.Errorf("n=%d: err = %v, want ErrTooManyAddresses", n, err)
		}
	}
}

func TestV1(t *testing.T) {
	p := mustParse(t, []byte{1, 0, 0, 1, 0})
	if p.Protocol != V1 || len(p.Addresses()) != 0 {
		t.Errorf("packet = %+v, want V1 with no addresses", p)
	}
}

func TestDoesNotModifyInput(t *testing.T) {
	data := sample()
	mustParse(t, data)
	if !bytes.Equal(data, sample()) {
		t.Error("Parse modified its input")
	}
}

func TestEveryTruncationOfSampleFails(t *testing.T) {
	s := sample()
	for n := range len(s) {
		var p Packet
		if err := Parse(&p, s[:n]); err == nil {
			t.Errorf("prefix of %d bytes parsed without error", n)
		}
	}
}

func TestSingleByteCorruptionNeverPanics(t *testing.T) {
	for i := range len(sample()) {
		for _, value := range []byte{0x00, 0x01, 0x02, 0x7F, 0xFF} {
			data := sample()
			data[i] = value
			checkInvariants(t, data)
		}
	}
}

func TestRandomInputNeverPanics(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))

	for round := range 20_000 {
		data := make([]byte, rng.IntN(513))
		for i := range data {
			data[i] = byte(rng.Uint32())
		}
		// Half the time give it a plausible v2 header so fields get walked.
		if len(data) >= HeaderSize && round%2 == 0 {
			body := len(data) - HeaderSize
			copy(data, []byte{2, 6, byte(body >> 8), byte(body)})
		}
		checkInvariants(t, data)
	}

	for round := range 20_000 {
		data := sample()
		for range 1 + round%4 {
			data[rng.IntN(len(data))] = byte(rng.Uint32())
		}
		checkInvariants(t, data)
	}
}

// TestNoAllocations checks under `go test` what the no-heap build proves at
// link time: parsing and formatting never allocate.
func TestNoAllocations(t *testing.T) {
	s := sample()
	bad := []byte{2, 6, 0, 7, ipInfoType, 0, 10, 1, 2, 3, 4}
	many, _ := manyAddresses(MaxAddresses)
	var p Packet
	addr := address(0xF0, 20)

	tests := []struct {
		name string
		fn   func()
	}{
		{"Parse", func() { _ = Parse(&p, s) }},
		{"Parse at the address limit", func() { _ = Parse(&p, many) }},
		{"Parse error and its text", func() { _ = p.ErrorText(Parse(&p, bad)) }},
		{"Text", func() { _ = addr.Text() }},
	}
	for _, tt := range tests {
		if got := testing.AllocsPerRun(1000, tt.fn); got != 0 {
			t.Errorf("%s: %v allocations per run, want 0", tt.name, got)
		}
	}
}

// FuzzParse runs the seed corpus with `go test`, and explores new inputs
// with `go test -fuzz=FuzzParse ./parser` (make fuzz).
func FuzzParse(f *testing.F) {
	f.Add(sample())
	f.Add([]byte{})
	f.Add([]byte{1, 0, 0, 1, 0})
	f.Add(v2Packet(ipInfo(0xF0, 20), ipInfo(0xF0, 21)))
	f.Fuzz(checkInvariants)
}

// checkInvariants parses data and checks what must hold for any input:
// no panic, and a successful result is consistent with the input.
func checkInvariants(t *testing.T, data []byte) {
	t.Helper()
	var p Packet
	if err := Parse(&p, data); err != nil {
		if p.Protocol != None || len(p.Addresses()) != 0 {
			t.Fatalf("packet not empty after error %v", err)
		}
		return
	}
	if int(p.Header.Length) > len(data)-HeaderSize {
		t.Fatalf("header length %d exceeds input of %d bytes", p.Header.Length, len(data))
	}
	if p.Protocol == V1 && len(p.Addresses()) != 0 {
		t.Fatalf("v1 packet has addresses: %v", p.Addresses())
	}
	addresses := p.Addresses()
	for i := range addresses {
		for j := i + 1; j < len(addresses); j++ {
			if addresses[i] == addresses[j] {
				t.Fatalf("duplicate address %v", addresses[i])
			}
		}
	}
}
