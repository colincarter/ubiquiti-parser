package parser

import (
	"bytes"
	"errors"
	goparser "go/parser"
	"go/token"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
)

var ipInfoType = byte(IPInfo)

// ipInfo is an IPINFO field for MAC FC:EC:DA:19:63:<macLast> and IP 192.168.1.<ipLast>.
func ipInfo(macLast, ipLast byte) []byte {
	return []byte{ipInfoType, 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, macLast, 192, 168, 1, ipLast}
}

func address(macLast, ipLast byte) IPMACAddress {
	return IPMACAddress{
		IP:  netip.AddrFrom4([4]byte{192, 168, 1, ipLast}),
		MAC: MACAddress{0xFC, 0xEC, 0xDA, 0x19, 0x63, macLast},
	}
}

// v2Packet is a v2 packet whose header length matches the fields given.
func v2Packet(fields ...[]byte) []byte {
	body := bytes.Join(fields, nil)
	return append([]byte{2, 6, byte(len(body) >> 8), byte(len(body))}, body...)
}

func mustParse(t *testing.T, data []byte) Packet {
	t.Helper()
	packet, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return packet
}

func TestSamplePacket(t *testing.T) {
	packet := mustParse(t, SamplePacket())

	if packet.Protocol != V2 {
		t.Errorf("protocol = %v, want V2", packet.Protocol)
	}
	if want := (Header{Version: 2, Cmd: 6, Length: 155}); packet.Header != want {
		t.Errorf("header = %+v, want %+v", packet.Header, want)
	}
	if want := []IPMACAddress{address(0xF0, 20)}; !slices.Equal(packet.Addresses, want) {
		t.Fatalf("addresses = %v, want %v", packet.Addresses, want)
	}
	if got, want := packet.Addresses[0].String(), "192.168.1.20 -> FC:EC:DA:19:63:F0"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func TestAddressFormatting(t *testing.T) {
	widest := IPMACAddress{
		IP:  netip.AddrFrom4([4]byte{255, 255, 255, 255}),
		MAC: MACAddress{0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB},
	}
	narrowest := IPMACAddress{IP: netip.AddrFrom4([4]byte{}), MAC: MACAddress{}}

	if got := widest.String(); got != "255.255.255.255 -> AB:AB:AB:AB:AB:AB" {
		t.Errorf("widest = %q", got)
	}
	if got := narrowest.String(); got != "0.0.0.0 -> 00:00:00:00:00:00" {
		t.Errorf("narrowest = %q", got)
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
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			packet, err := Parse(tt.data)
			if !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
			if err != nil && (packet.Protocol != 0 || packet.Addresses != nil) {
				t.Errorf("packet on error = %+v, want zero value", packet)
			}
		})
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
		{
			"skips duplicates",
			v2Packet(ipInfo(0xF0, 20), ipInfo(0xF0, 20)),
			[]IPMACAddress{address(0xF0, 20)},
		},
		{
			// Same MAC with two IPs, and a different MAC: three distinct pairs.
			"keeps distinct pairs in order",
			v2Packet(ipInfo(0xF0, 20), ipInfo(0xF0, 21), ipInfo(0xF1, 20)),
			[]IPMACAddress{address(0xF0, 20), address(0xF0, 21), address(0xF1, 20)},
		},
		{
			"skips unknown fields",
			v2Packet(hostname, unknown, ipInfo(0xF0, 20)),
			[]IPMACAddress{address(0xF0, 20)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mustParse(t, tt.data).Addresses; !slices.Equal(got, tt.want) {
				t.Errorf("addresses = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestV1(t *testing.T) {
	packet := mustParse(t, []byte{1, 0, 0, 1, 0})
	if packet.Protocol != V1 || len(packet.Addresses) != 0 {
		t.Errorf("packet = %+v, want V1 with no addresses", packet)
	}
}

func TestDoesNotModifyInput(t *testing.T) {
	data := SamplePacket()
	mustParse(t, data)
	if !bytes.Equal(data, SamplePacket()) {
		t.Error("Parse modified its input")
	}
}

func TestEveryTruncationOfSampleFails(t *testing.T) {
	sample := SamplePacket()
	for n := range len(sample) {
		if _, err := Parse(sample[:n]); err == nil {
			t.Errorf("prefix of %d bytes parsed without error", n)
		}
	}
}

func TestSingleByteCorruptionNeverPanics(t *testing.T) {
	for i := range len(SamplePacket()) {
		for _, value := range []byte{0x00, 0x01, 0x02, 0x7F, 0xFF} {
			data := SamplePacket()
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
		data := SamplePacket()
		for range 1 + round%4 {
			data[rng.IntN(len(data))] = byte(rng.Uint32())
		}
		checkInvariants(t, data)
	}
}

// FuzzParse runs the seed corpus with `go test`, and explores new inputs
// with `go test -fuzz=FuzzParse ./parser`.
func FuzzParse(f *testing.F) {
	f.Add(SamplePacket())
	f.Add([]byte{})
	f.Add([]byte{1, 0, 0, 1, 0})
	f.Add(v2Packet(ipInfo(0xF0, 20), ipInfo(0xF0, 21)))
	f.Fuzz(checkInvariants)
}

// checkInvariants parses data and checks what must hold for any input:
// no panic, and a successful result is consistent with the input.
func checkInvariants(t *testing.T, data []byte) {
	t.Helper()
	packet, err := Parse(data)
	if err != nil {
		return
	}
	if int(packet.Header.Length) > len(data)-HeaderSize {
		t.Fatalf("header length %d exceeds input of %d bytes", packet.Header.Length, len(data))
	}
	if packet.Protocol == V1 && len(packet.Addresses) != 0 {
		t.Fatalf("v1 packet has addresses: %v", packet.Addresses)
	}
	seen := make(map[IPMACAddress]bool)
	for _, a := range packet.Addresses {
		if seen[a] {
			t.Fatalf("duplicate address %v", a)
		}
		seen[a] = true
	}
}

// TestNoUnsafeCode fails if the parser or the command imports unsafe or uses
// cgo, the only ways to get unchecked memory access in Go.
func TestNoUnsafeCode(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	cmdFiles, err := filepath.Glob("../cmd/*/*.go")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, cmdFiles...)
	if len(files) < 3 {
		t.Fatalf("found only %d Go files to check: %v", len(files), files)
	}

	fset := token.NewFileSet()
	for _, file := range files {
		f, err := goparser.ParseFile(fset, file, nil, goparser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if path == "unsafe" || path == "C" {
				t.Errorf("%s imports %q", file, path)
			}
		}
	}
}
