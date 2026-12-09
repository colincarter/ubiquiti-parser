module ubiquiti

import os
import rand
import rand.pcg32

const ip_info_type = u8(V2Type.ip_info)

// ip_info is an IPINFO field for MAC FC:EC:DA:19:63:<mac_last> and IP 192.168.1.<ip_last>.
fn ip_info(mac_last u8, ip_last u8) []u8 {
	return [ip_info_type, 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, mac_last, 192, 168, 1, ip_last]
}

fn address(mac_last u8, ip_last u8) IPMACAddress {
	return IPMACAddress{
		ip:  IPv4Address{0xC0A80100 | u32(ip_last)}
		mac: MACAddress{0xFCECDA196300 | u64(mac_last)}
	}
}

// v2_packet is a v2 packet whose header length matches the fields given.
fn v2_packet(fields ...[]u8) []u8 {
	mut body := []u8{}
	for field in fields {
		body << field
	}
	mut packet := [u8(2), 6, u8(body.len >> 8), u8(body.len)]
	packet << body
	return packet
}

// error_kind parses data, which must fail, and returns the kind of error.
fn error_kind(data []u8) ?ErrorKind {
	parse(data) or {
		if err is ParseError {
			return err.kind
		}
		assert false, 'unexpected error type: ${err}'
		return none
	}
	return none
}

fn test_sample_packet() {
	assert sample_packet.len == 159
	packet := parse(sample_packet)!
	assert packet.protocol == .v2
	assert packet.header == Header{
		version: 2
		cmd:     6
		length:  155
	}
	assert packet.addresses == [address(0xF0, 20)]
	assert packet.addresses[0].str() == '192.168.1.20 -> FC:EC:DA:19:63:F0'
}

fn test_address_formatting() {
	widest := IPMACAddress{IPv4Address{0xFFFFFFFF}, MACAddress{0xABABABABABAB}}
	narrowest := IPMACAddress{}
	mixed := IPMACAddress{IPv4Address{0x0A00FF09}, MACAddress{0x000102030A0F}}

	assert widest.str() == '255.255.255.255 -> AB:AB:AB:AB:AB:AB'
	assert narrowest.str() == '0.0.0.0 -> 00:00:00:00:00:00'
	assert mixed.str() == '10.0.255.9 -> 00:01:02:03:0A:0F'
}

struct MalformedCase {
	name string
	data []u8
	want ErrorKind
}

fn test_malformed() {
	mut length_past_buffer := [u8(2), 6, 0, 20]
	length_past_buffer << ip_info(0xF0, 20)

	cases := [
		MalformedCase{'empty', []u8{}, .too_short},
		MalformedCase{'three bytes', [u8(2), 6, 0], .too_short},
		MalformedCase{'length past buffer', length_past_buffer, .length_past_buffer},
		MalformedCase{'truncated field', [u8(2), 6, 0, 7, ip_info_type, 0, 10, 1, 2, 3, 4], .truncated_field},
		MalformedCase{'partial field header', [u8(2), 6, 0, 2, ip_info_type, 0], .truncated_field_header},
		MalformedCase{'short ipinfo', v2_packet([ip_info_type, 0, 4, 192, 168, 1, 20]), .short_ip_info},
		MalformedCase{'empty v1', [u8(1), 0, 0, 0], .empty_v1},
		MalformedCase{'v1 with cmd 5', [u8(1), 5, 0, 0], .unsupported},
		MalformedCase{'version 3', [u8(3), 0, 0, 0], .unsupported},
	]

	for c in cases {
		kind := error_kind(c.data) or {
			assert false, '${c.name}: parsed without error'
			continue
		}
		assert kind == c.want, c.name
	}
}

fn test_error_messages() {
	parse([u8(2), 6, 0, 20]) or {
		assert err.msg() == 'header length runs past the buffer: header says 20 bytes, 0 available'
		return
	}
	assert false, 'parsed without error'
}

fn test_ignores_bytes_after_packet() {
	// The header covers only the first IPINFO; the second must not be parsed.
	mut data := v2_packet(ip_info(0xF0, 20))
	data << ip_info(0xF1, 21)
	assert parse(data)!.addresses == [address(0xF0, 20)]
}

fn test_skips_duplicates() {
	assert parse(v2_packet(ip_info(0xF0, 20), ip_info(0xF0, 20)))!.addresses == [
		address(0xF0, 20),
	]
}

fn test_keeps_distinct_pairs_in_order() {
	// Same MAC with two IPs, and a different MAC: three distinct pairs.
	data := v2_packet(ip_info(0xF0, 20), ip_info(0xF0, 21), ip_info(0xF1, 20))
	assert parse(data)!.addresses == [address(0xF0, 20), address(0xF0, 21), address(0xF1, 20)]
}

fn test_skips_unknown_fields() {
	hostname := [u8(V2Type.hostname), 0, 4, `U`, `B`, `N`, `T`]
	unknown := [u8(0x24), 0, 2, 0xAA, 0xBB]
	assert parse(v2_packet(hostname, unknown, ip_info(0xF0, 20)))!.addresses == [
		address(0xF0, 20),
	]
}

fn test_many_addresses() {
	mut fields := [][]u8{}
	mut want := []IPMACAddress{}
	for i in 0 .. 300 {
		mac, ip := u8(i / 200), u8(i % 200)
		fields << ip_info(mac, ip)
		fields << ip_info(mac, ip)
		want << address(mac, ip)
	}
	assert parse(v2_packet(...fields))!.addresses == want
}

fn test_v1() {
	packet := parse([u8(1), 0, 0, 1, 0])!
	assert packet.protocol == .v1
	assert packet.addresses.len == 0
}

fn test_does_not_modify_input() {
	data := sample_packet.clone()
	parse(data)!
	assert data == sample_packet
}

fn test_every_truncation_of_sample_fails() {
	for n in 0 .. sample_packet.len {
		if _ := parse(sample_packet[..n]) {
			assert false, 'prefix of ${n} bytes parsed without error'
		}
	}
}

// check_invariants parses data and checks what must hold for any input.
fn check_invariants(data []u8) {
	packet := parse(data) or {
		assert err is ParseError, 'unexpected error type: ${err}'
		return
	}
	assert int(packet.header.length) <= data.len - header_size
	assert packet.protocol != .v1 || packet.addresses.len == 0
	for i, a in packet.addresses {
		assert a !in packet.addresses[i + 1..], 'duplicate address ${a}'
		assert a.str().len <= 36
	}
}

fn test_single_byte_corruption_never_panics() {
	for i in 0 .. sample_packet.len {
		for value in [u8(0x00), 0x01, 0x02, 0x7F, 0xFF] {
			mut data := sample_packet.clone()
			data[i] = value
			check_invariants(data)
		}
	}
}

fn test_random_input_never_panics() {
	mut rng := &rand.PRNG(&pcg32.PCG32RNG{})
	rng.seed([u32(1), 2, 3, 4])

	for round in 0 .. 20_000 {
		mut data := rng.bytes(rng.intn(513)!)!
		// Half the time give it a plausible v2 header so fields get walked.
		if data.len >= header_size && round % 2 == 0 {
			body := data.len - header_size
			data[0], data[1], data[2], data[3] = 2, 6, u8(body >> 8), u8(body)
		}
		check_invariants(data)
	}

	for round in 0 .. 20_000 {
		mut data := sample_packet.clone()
		for _ in 0 .. 1 + round % 4 {
			data[rng.intn(data.len)!] = rng.u8()
		}
		check_invariants(data)
	}
}

// test_no_unsafe_code fails if the module or the program uses `unsafe`,
// calls C directly, or turns off bounds checks: the ways around V's
// memory safety.
fn test_no_unsafe_code() {
	// os.ls rather than os.glob: in V 0.5.3, os.glob returns nothing under -autofree.
	mut files := os.ls(@DIR)!.filter(it.ends_with('.v')).map(os.join_path(@DIR, it))
	files << os.join_path(@DIR, '..', 'main.v')
	assert files.len >= 4, 'found only ${files.len} V files: ${files}'

	forbidden := ['unsafe', 'C.', '#include', '#flag', 'direct_array_access', 'voidptr', 'memdup',
		'vmemcpy', 'free(']
	for file in files {
		if os.file_name(file) == 'parser_test.v' {
			continue // this file names the forbidden words
		}
		for n, line in os.read_lines(file)! {
			code := line.all_before('//')
			for word in forbidden {
				assert !code.contains(word), '${file}:${n + 1} uses ${word}'
			}
		}
	}
}
