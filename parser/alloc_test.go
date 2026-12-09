package parser

import (
	"errors"
	"slices"
	"testing"
)

// manyAddresses returns a v2 packet with n distinct IPINFO fields, each sent
// twice, so duplicate checking runs past linearScanLimit.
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

func TestDuplicatesPastLinearScanLimit(t *testing.T) {
	for _, n := range []int{linearScanLimit - 1, linearScanLimit, linearScanLimit + 1, 300} {
		data, want := manyAddresses(n)
		if got := mustParse(t, data).Addresses; !slices.Equal(got, want) {
			t.Errorf("n=%d: got %d addresses, want %d", n, len(got), len(want))
		}
	}
}

func TestParseIntoReusesStorage(t *testing.T) {
	var p Packet
	big := v2Packet(ipInfo(0xF0, 20), ipInfo(0xF0, 21), ipInfo(0xF1, 20))
	if err := ParseInto(&p, big); err != nil {
		t.Fatal(err)
	}
	first := &p.Addresses[0]

	// A smaller packet reuses the same storage and drops the old entries.
	if err := ParseInto(&p, SamplePacket()); err != nil {
		t.Fatal(err)
	}
	if want := []IPMACAddress{address(0xF0, 20)}; !slices.Equal(p.Addresses, want) {
		t.Errorf("addresses = %v, want %v", p.Addresses, want)
	}
	if &p.Addresses[0] != first {
		t.Error("ParseInto did not reuse the address storage")
	}
}

func TestParseIntoResetsOnError(t *testing.T) {
	var p Packet
	if err := ParseInto(&p, SamplePacket()); err != nil {
		t.Fatal(err)
	}

	err := ParseInto(&p, []byte{2, 6, 0, 7, ipInfoType, 0, 10, 1, 2, 3, 4})
	if !errors.Is(err, ErrTruncatedField) {
		t.Fatalf("err = %v, want ErrTruncatedField", err)
	}
	if p.Header != (Header{}) || p.Protocol != 0 || len(p.Addresses) != 0 {
		t.Errorf("packet after error = %+v, want empty", p)
	}

	// A good packet after an error still parses correctly.
	if err := ParseInto(&p, SamplePacket()); err != nil {
		t.Fatal(err)
	}
	if len(p.Addresses) != 1 {
		t.Errorf("got %d addresses, want 1", len(p.Addresses))
	}
}

// TestAllocations pins down how much each path allocates, so a change that
// adds allocations fails here.
func TestAllocations(t *testing.T) {
	sample := SamplePacket()
	three := v2Packet(ipInfo(0xF0, 20), ipInfo(0xF0, 21), ipInfo(0xF1, 20))
	bad := []byte{2, 6, 0, 7, ipInfoType, 0, 10, 1, 2, 3, 4}
	noAddresses := []byte{1, 0, 0, 1, 0}

	var reused Packet
	if err := ParseInto(&reused, three); err != nil { // grow storage once
		t.Fatal(err)
	}
	var line []byte
	addr := address(0xF0, 20)

	tests := []struct {
		name string
		max  float64
		fn   func()
	}{
		{"ParseInto reusing storage", 0, func() { _ = ParseInto(&reused, sample) }},
		{"ParseInto reusing storage, 3 addresses", 0, func() { _ = ParseInto(&reused, three) }},
		{"ParseInto error", 0, func() { _ = ParseInto(&reused, bad) }},
		{"Parse error", 0, func() { _, _ = Parse(bad) }},
		{"Parse without addresses", 0, func() { _, _ = Parse(noAddresses) }},
		{"Parse with addresses", 1, func() { _, _ = Parse(sample) }},
		{"AppendText into buffer", 0, func() { line, _ = addr.AppendText(line[:0]) }},
		{"String", 1, func() { _ = addr.String() }},
	}

	for _, tt := range tests {
		if got := testing.AllocsPerRun(1000, tt.fn); got > tt.max {
			t.Errorf("%s: %v allocations per run, want at most %v", tt.name, got, tt.max)
		}
	}
}

func BenchmarkParse(b *testing.B) {
	data := SamplePacket()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Parse(data); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseInto(b *testing.B) {
	data := SamplePacket()
	var p Packet
	b.ReportAllocs()
	for b.Loop() {
		if err := ParseInto(&p, data); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseIntoThreeAddresses(b *testing.B) {
	data := v2Packet(ipInfo(0xF0, 20), ipInfo(0xF0, 21), ipInfo(0xF1, 20))
	var p Packet
	b.ReportAllocs()
	for b.Loop() {
		if err := ParseInto(&p, data); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseError(b *testing.B) {
	data := []byte{2, 6, 0, 7, ipInfoType, 0, 10, 1, 2, 3, 4}
	b.ReportAllocs()
	for b.Loop() {
		_, _ = Parse(data)
	}
}

func BenchmarkParseIntoManyAddresses(b *testing.B) {
	data, _ := manyAddresses(300)
	var p Packet
	b.ReportAllocs()
	for b.Loop() {
		if err := ParseInto(&p, data); err != nil {
			b.Fatal(err)
		}
	}
}
