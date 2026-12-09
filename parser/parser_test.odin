/*
Parser tests. `make test` runs them with ODIN_TEST_FAIL_ON_BAD_MEMORY, so
any leak or bad free fails the test that caused it.
*/
package parser

import "core:math/rand"
import "core:mem"
import "core:testing"

// An IPINFO field for MAC FC:EC:DA:19:63:<mac_last> and IP 192.168.1.<ip_last>.
ipinfo :: proc(mac_last, ip_last: u8) -> [13]u8 {
	return {u8(V2_Type.IP_Info), 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, mac_last, 192, 168, 1, ip_last}
}

address :: proc(mac_last, ip_last: u8) -> IP_MAC_Address {
	return {ip = {192, 168, 1, ip_last}, mac = {0xFC, 0xEC, 0xDA, 0x19, 0x63, mac_last}}
}

// Append a v2 packet whose header length matches the fields given.
v2_packet :: proc(out: ^[dynamic]u8, fields: ..[]u8) {
	body_len := 0
	for field in fields {
		body_len += len(field)
	}
	append(out, 2, 6, u8(body_len >> 8), u8(body_len & 0xFF))
	for field in fields {
		append(out, ..field)
	}
}

expect_addresses :: proc(t: ^testing.T, got: []IP_MAC_Address, want: ..IP_MAC_Address, loc := #caller_location) {
	if !testing.expect_value(t, len(got), len(want), loc) {
		return
	}
	for w, i in want {
		testing.expect_value(t, got[i], w, loc)
	}
}

// Parse and free, for tests that only care about "no crash, no leak".
parse_and_free :: proc(data: []byte, allocator := context.allocator) -> Error {
	packet, err := parse(data, allocator)
	packet_destroy(&packet)
	return err
}

@(test)
test_sample_packet :: proc(t: ^testing.T) {
	packet, err := parse(sample_packet[:])
	defer packet_destroy(&packet)

	testing.expect_value(t, err, nil)
	testing.expect_value(t, packet.protocol, Protocol.V2)
	testing.expect_value(t, packet.header, Header{version = 2, cmd = 6, length = 155})
	expect_addresses(t, packet.addresses[:], address(0xF0, 20))

	buf: [64]u8
	if len(packet.addresses) == 1 {
		testing.expect_value(t, format_address(buf[:], packet.addresses[0]), "192.168.1.20 -> FC:EC:DA:19:63:F0")
	}
}

@(test)
test_format_address_never_overflows :: proc(t: ^testing.T) {
	buf: [5]u8
	testing.expect_value(t, format_address(buf[:], address(0xF0, 20)), "192.1")
}

@(test)
test_rejects_short_input :: proc(t: ^testing.T) {
	testing.expect_value(t, parse_and_free({}), Parse_Error.Too_Short)
	testing.expect_value(t, parse_and_free({2, 6, 0}), Parse_Error.Too_Short)
}

@(test)
test_rejects_length_past_buffer :: proc(t: ^testing.T) {
	field := ipinfo(0xF0, 20)
	packet: [dynamic]u8
	defer delete(packet)
	append(&packet, 2, 6, 0, 20) // claims 20, has 13
	append(&packet, ..field[:])

	testing.expect_value(t, parse_and_free(packet[:]), Parse_Error.Length_Past_Buffer)
}

@(test)
test_rejects_truncated_field :: proc(t: ^testing.T) {
	// Field says 10 bytes but the packet ends after 4.
	packet := [?]u8{2, 6, 0, 7, u8(V2_Type.IP_Info), 0, 10, 1, 2, 3, 4}
	testing.expect_value(t, parse_and_free(packet[:]), Parse_Error.Truncated_Field)
}

@(test)
test_rejects_partial_field_header :: proc(t: ^testing.T) {
	// Two bytes left: not enough for a type and a length.
	packet := [?]u8{2, 6, 0, 2, u8(V2_Type.IP_Info), 0}
	testing.expect_value(t, parse_and_free(packet[:]), Parse_Error.Truncated_Field_Header)
}

@(test)
test_rejects_short_ipinfo :: proc(t: ^testing.T) {
	packet := [?]u8{2, 6, 0, 7, u8(V2_Type.IP_Info), 0, 4, 192, 168, 1, 20}
	testing.expect_value(t, parse_and_free(packet[:]), Parse_Error.Short_IP_Info)
}

@(test)
test_ignores_bytes_after_packet :: proc(t: ^testing.T) {
	// Header covers only the first IPINFO; the second must not be parsed.
	first, second := ipinfo(0xF0, 20), ipinfo(0xF1, 21)
	packet: [dynamic]u8
	defer delete(packet)
	v2_packet(&packet, first[:])
	append(&packet, ..second[:])

	parsed, err := parse(packet[:])
	defer packet_destroy(&parsed)
	testing.expect_value(t, err, nil)
	expect_addresses(t, parsed.addresses[:], address(0xF0, 20))
}

@(test)
test_skips_duplicates :: proc(t: ^testing.T) {
	a, b := ipinfo(0xF0, 20), ipinfo(0xF0, 20)
	packet: [dynamic]u8
	defer delete(packet)
	v2_packet(&packet, a[:], b[:])

	parsed, err := parse(packet[:])
	defer packet_destroy(&parsed)
	testing.expect_value(t, err, nil)
	expect_addresses(t, parsed.addresses[:], address(0xF0, 20))
}

@(test)
test_keeps_distinct_pairs_in_order :: proc(t: ^testing.T) {
	// Same MAC with two IPs, and a different MAC: three distinct pairs.
	a, b, c := ipinfo(0xF0, 20), ipinfo(0xF0, 21), ipinfo(0xF1, 20)
	packet: [dynamic]u8
	defer delete(packet)
	v2_packet(&packet, a[:], b[:], c[:])

	parsed, err := parse(packet[:])
	defer packet_destroy(&parsed)
	testing.expect_value(t, err, nil)
	expect_addresses(t, parsed.addresses[:], address(0xF0, 20), address(0xF0, 21), address(0xF1, 20))
}

@(test)
test_skips_unknown_fields :: proc(t: ^testing.T) {
	host := [?]u8{u8(V2_Type.Hostname), 0, 4, 'U', 'B', 'N', 'T'}
	unknown := [?]u8{0x24, 0, 2, 0xAA, 0xBB}
	info := ipinfo(0xF0, 20)
	packet: [dynamic]u8
	defer delete(packet)
	v2_packet(&packet, host[:], unknown[:], info[:])

	parsed, err := parse(packet[:])
	defer packet_destroy(&parsed)
	testing.expect_value(t, err, nil)
	expect_addresses(t, parsed.addresses[:], address(0xF0, 20))
}

@(test)
test_versions :: proc(t: ^testing.T) {
	testing.expect_value(t, parse_and_free({1, 0, 0, 0}), Parse_Error.Empty_V1)

	v1, err := parse({1, 0, 0, 1, 0})
	defer packet_destroy(&v1)
	testing.expect_value(t, err, nil)
	testing.expect_value(t, v1.protocol, Protocol.V1)
	testing.expect_value(t, len(v1.addresses), 0)

	testing.expect_value(t, parse_and_free({1, 5, 0, 0}), Parse_Error.Unsupported)
	testing.expect_value(t, parse_and_free({3, 0, 0, 0}), Parse_Error.Unsupported)
}

@(test)
test_every_truncation_of_sample_fails :: proc(t: ^testing.T) {
	for n in 0 ..< len(sample_packet) {
		err := parse_and_free(sample_packet[:n])
		testing.expectf(t, err != nil, "prefix of %d bytes should fail", n)
	}
}

@(test)
test_single_byte_corruption_never_crashes :: proc(t: ^testing.T) {
	for i in 0 ..< len(sample_packet) {
		for value in ([?]u8{0x00, 0x01, 0x02, 0x7F, 0xFF}) {
			packet := sample_packet
			packet[i] = value
			_ = parse_and_free(packet[:])
		}
	}
}

// Random buffers and random mutations of the sample must never crash or leak.
@(test)
test_random_input_never_crashes :: proc(t: ^testing.T) {
	buf: [512]u8
	for _ in 0 ..< 20_000 {
		n := rand.int_max(len(buf) + 1)
		for &b in buf[:n] {
			b = u8(rand.uint32())
		}
		// Sometimes give it a plausible v2 header so the field walker is exercised.
		if n >= HEADER_SIZE && rand.int_max(2) == 0 {
			body := n - HEADER_SIZE
			buf[0], buf[1] = 2, 6
			buf[2], buf[3] = u8(body >> 8), u8(body & 0xFF)
		}
		_ = parse_and_free(buf[:n])
	}

	for _ in 0 ..< 20_000 {
		packet := sample_packet
		for _ in 0 ..< 1 + rand.int_max(4) {
			packet[rand.int_max(len(packet))] = u8(rand.uint32())
		}
		_ = parse_and_free(packet[:])
	}
}

// An allocator that fails its nth allocation, to test error paths free everything.
Failing_Allocator :: struct {
	backing: mem.Allocator,
	fail_at: int,
	count:   int,
}

failing_allocator_proc :: proc(
	allocator_data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]byte,
	mem.Allocator_Error,
) {
	state := (^Failing_Allocator)(allocator_data)
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		state.count += 1
		if state.count == state.fail_at {
			return nil, .Out_Of_Memory
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, loc)
}

@(test)
test_no_leaks_when_any_allocation_fails :: proc(t: ^testing.T) {
	a, b, c := ipinfo(0xF0, 20), ipinfo(0xF1, 21), ipinfo(0xF2, 22)
	packet: [dynamic]u8
	defer delete(packet)
	v2_packet(&packet, a[:], b[:], c[:])

	// Fail the 1st allocation, then the 2nd, ... until a parse succeeds.
	for fail_at := 1;; fail_at += 1 {
		state := Failing_Allocator{backing = context.allocator, fail_at = fail_at}
		allocator := mem.Allocator{procedure = failing_allocator_proc, data = &state}

		err := parse_and_free(packet[:], allocator)
		if err == nil {
			testing.expect(t, fail_at > 1, "parse should allocate at least once")
			break
		}
		testing.expect_value(t, err, mem.Allocator_Error.Out_Of_Memory)
		if fail_at > 100 {
			testing.fail_now(t, "parse never succeeded")
		}
	}
}
