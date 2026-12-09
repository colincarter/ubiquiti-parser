<*
 Parser tests: `make test`.

 Parsing uses the heap allocator (mem), which the test runner tracks: a
 test fails if any memory it allocated isn't freed, including on error
 paths. Run under the address sanitizer with `make sanitize`.
*>
module ubiquiti::tests;
import std::io, ubiquiti, ubiquiti::sample;

// An IPINFO field for MAC FC:EC:DA:19:63:<mac_last> and IP 192.168.1.<ip_last>.
fn char[13] info(char mac_last, char ip_last)
{
	return { ubiquiti::IPINFO, 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, mac_last, 192, 168, 1, ip_last };
}

fn IpMacAddress addr(char mac_last, char ip_last)
{
	return { { 192, 168, 1, ip_last }, { 0xFC, 0xEC, 0xDA, 0x19, 0x63, mac_last } };
}

fn bool same(IpMacAddress a, IpMacAddress b) => a.ip == b.ip && a.mac == b.mac;

// A v2 packet whose header length matches fields, in the temporary allocator.
fn char[] v2_packet(char[] fields)
{
	char[] packet = mem::talloc_array(char, ubiquiti::HEADER_SIZE + fields.len);
	packet[0] = 2;
	packet[1] = 6;
	packet[2] = (char)(fields.len >> 8);
	packet[3] = (char)fields.len;
	packet[ubiquiti::HEADER_SIZE..] = fields[..];
	return packet;
}

fn char[] concat(char[] a, char[] b)
{
	char[] out = mem::talloc_array(char, a.len + b.len);
	out[:a.len] = a[..];
	out[a.len..] = b[..];
	return out;
}

macro void expect_error(char[] data, fault want)
{
	Packet? packet = ubiquiti::parse(data, mem);
	if (catch err = packet)
	{
		test::@check(err == want, "expected %s, got %s", want, err);
		return;
	}
	packet.addresses.free();
	test::@check(false, "expected %s, parsed ok", want);
}

macro void expect_addresses(char[] data, IpMacAddress[] want)
{
	Packet packet = ubiquiti::parse(data, mem)!!;
	defer packet.addresses.free();
	test::eq(packet.addresses.len(), want.len);
	foreach (i, a : want) test::@check(same(packet.addresses[i], a), "address %d differs", i);
}

// Parses data and frees the result, whatever happens.
fn void parse_and_drop(char[] data)
{
	Packet? packet = ubiquiti::parse(data, mem);
	if (try packet) packet.addresses.free();
}

fn void sample_packet() @test
{
	Packet packet = ubiquiti::parse(&sample::PACKET, mem)!!;
	defer packet.addresses.free();
	test::eq(packet.protocol, Protocol.V2);
	test::eq(packet.header.version, 2);
	test::eq(packet.header.cmd, 6);
	test::eq(packet.header.length, 155);
	test::eq(packet.addresses.len(), 1);
	test::@check(same(packet.addresses[0], addr(0xF0, 20)));
	@pool() { test::eq(packet.addresses[0].text(), "192.168.1.20 -> FC:EC:DA:19:63:F0"); };
}

fn void address_formatting() @test
{
	@pool()
	{
		IpMacAddress widest = { { 255, 255, 255, 255 }, { 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB } };
		IpMacAddress zero;
		IpMacAddress mixed = { { 10, 0, 255, 9 }, { 0, 1, 2, 3, 0x0A, 0x0F } };
		test::eq(widest.text(), "255.255.255.255 -> AB:AB:AB:AB:AB:AB");
		test::eq(zero.text(), "0.0.0.0 -> 00:00:00:00:00:00");
		test::eq(mixed.text(), "10.0.255.9 -> 00:01:02:03:0A:0F");
	};
}

fn void malformed_packets() @test
{
	@pool()
	{
		char[13] one = info(0xF0, 20);
		expect_error({}, ubiquiti::TOO_SHORT);
		expect_error({ 2, 6, 0 }, ubiquiti::TOO_SHORT);
		expect_error(concat({ 2, 6, 0, 20 }, &one), ubiquiti::LENGTH_PAST_BUFFER);
		expect_error({ 2, 6, 0, 7, ubiquiti::IPINFO, 0, 10, 1, 2, 3, 4 }, ubiquiti::TRUNCATED_FIELD);
		expect_error({ 2, 6, 0, 2, ubiquiti::IPINFO, 0 }, ubiquiti::TRUNCATED_FIELD_HEADER);
		expect_error(v2_packet({ ubiquiti::IPINFO, 0, 4, 192, 168, 1, 20 }), ubiquiti::SHORT_IPINFO);
		expect_error({ 1, 0, 0, 0 }, ubiquiti::EMPTY_V1);
		expect_error({ 1, 5, 0, 0 }, ubiquiti::UNSUPPORTED);
		expect_error({ 3, 0, 0, 0 }, ubiquiti::UNSUPPORTED);
		// An error after an address was stored must still free it.
		expect_error(v2_packet(concat(&one, { ubiquiti::IPINFO, 0 })), ubiquiti::TRUNCATED_FIELD_HEADER);
	};
}

fn void error_message() @test
{
	@pool()
	{
		ErrorDetail detail;
		Packet? packet = ubiquiti::parse({ 2, 6, 0, 20 }, mem, &detail);
		if (catch err = packet)
		{
			test::eq(ubiquiti::describe(err, detail),
				"header length runs past the buffer: header says 20 bytes, 0 available");
			return;
		}
		test::@check(false, "expected an error");
	};
}

fn void ignores_bytes_after_packet() @test
{
	@pool()
	{
		// The header covers only the first IPINFO; the second must not be parsed.
		char[13] first = info(0xF0, 20);
		char[13] second = info(0xF1, 21);
		expect_addresses(concat(v2_packet(&first), &second), { addr(0xF0, 20) });
	};
}

fn void duplicates_and_order() @test
{
	@pool()
	{
		char[13] a = info(0xF0, 20);
		char[13] b = info(0xF0, 21);
		char[13] c = info(0xF1, 20);
		expect_addresses(v2_packet(concat(&a, &a)), { addr(0xF0, 20) });
		// Same MAC with two IPs, and a different MAC: three distinct pairs.
		expect_addresses(v2_packet(concat(concat(&a, &b), &c)),
			{ addr(0xF0, 20), addr(0xF0, 21), addr(0xF1, 20) });
	};
}

fn void skips_unknown_fields() @test
{
	@pool()
	{
		char[13] a = info(0xF0, 20);
		char[] unknown = { ubiquiti::HOSTNAME, 0, 4, 85, 66, 78, 84, 0x24, 0, 2, 0xAA, 0xBB };
		expect_addresses(v2_packet(concat(unknown, &a)), { addr(0xF0, 20) });
	};
}

fn void many_addresses() @test
{
	@pool()
	{
		// 300 distinct pairs, each sent twice.
		char[] fields = mem::talloc_array(char, 300 * 26);
		IpMacAddress[] want = mem::talloc_array(IpMacAddress, 300);
		for (usz i = 0; i < 300; i++)
		{
			char mac = (char)(i / 200);
			char ip = (char)(i % 200);
			char[13] one = info(mac, ip);
			fields[i * 26 : 13] = one[..];
			fields[i * 26 + 13 : 13] = one[..];
			want[i] = addr(mac, ip);
		}
		expect_addresses(v2_packet(fields), want);
	};
}

fn void versions() @test
{
	Packet packet = ubiquiti::parse({ 1, 0, 0, 1, 0 }, mem)!!;
	defer packet.addresses.free();
	test::eq(packet.protocol, Protocol.V1);
	test::eq(packet.addresses.len(), 0);
}

fn void every_truncation_of_sample_fails() @test
{
	for (usz n = 0; n < sample::PACKET.len; n++)
	{
		char[] data = sample::PACKET[:n];
		test::@check(!@ok(ubiquiti::parse(data, mem)), "truncated to %d bytes parsed ok", n);
	}
}

fn void single_byte_corruption() @test
{
	char[5] values = { 0x00, 0x01, 0x02, 0x7F, 0xFF };
	for (usz i = 0; i < sample::PACKET.len; i++)
	{
		foreach (v : values)
		{
			char[159] data = sample::PACKET;
			data[i] = v;
			parse_and_drop(&data);
		}
	}
}

// xorshift64, so the random tests repeat exactly.
struct Rng
{
	ulong state;
}

fn ulong Rng.next(&self)
{
	ulong x = self.state;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	self.state = x;
	return x;
}

fn usz Rng.below(&self, usz n) => (usz)(self.next() % n);

fn void random_input() @test
{
	Rng rng = { 12345 };
	char[512] buffer;

	for (usz round = 0; round < 20000; round++)
	{
		usz n = rng.below(513);
		char[] data = buffer[:n];
		foreach (&b : data) *b = (char)rng.below(256);
		// Half the time give it a plausible v2 header so fields get walked.
		if (n >= ubiquiti::HEADER_SIZE && round % 2 == 0)
		{
			usz length = n - ubiquiti::HEADER_SIZE;
			data[0] = 2;
			data[1] = 6;
			data[2] = (char)(length >> 8);
			data[3] = (char)length;
		}
		parse_and_drop(data);
	}

	for (usz round = 0; round < 20000; round++)
	{
		char[159] data = sample::PACKET;
		for (usz hit = 0; hit < 1 + round % 4; hit++)
		{
			data[rng.below(data.len)] = (char)rng.below(256);
		}
		parse_and_drop(&data);
	}
}
