<*
 Parser for Ubiquiti device discovery packets.

 Memory safety:
 - Packet data is read only through slices, which are bounds-checked: the
   build always uses --safe=yes, so an out-of-range index or slice stops
   the program instead of reading other memory.
 - No raw pointers, pointer arithmetic, casts between pointer types, or C
   library calls (audit.sh checks this).
 - Addresses are stored in a List from the allocator the caller passes in.
   With the temporary allocator inside @pool() everything is released at
   the end of the pool, so there is nothing to free by hand.
 - Errors are optionals (Packet?), which can't be used without checking.
*>
module ubiquiti;
import std::collections::list;

// Size of the packet header on the wire: version, cmd and a big-endian length.
const usz HEADER_SIZE = 4;

// An IPINFO field: a 6 byte MAC followed by a 4 byte IPv4 address.
const usz MAC_LENGTH = 6;
const usz IP_LENGTH = 4;
const usz IPINFO_LENGTH = MAC_LENGTH + IP_LENGTH;

// Field (TLV) types in a v2 packet. Any other type is skipped.
const char HWADDR = 0x01;
const char IPINFO = 0x02;
const char FWVERSION = 0x03;
const char UPTIME = 0x0a;
const char HOSTNAME = 0x0b;
const char PLATFORM = 0x0c;
const char ESSID = 0x0d;
const char WMODE = 0x0e;
const char SEQ = 0x12;
const char SOURCE_MAC = 0x13;
const char MODEL = 0x15;
const char SHORT_VER = 0x16;
const char DEFAULT = 0x17;
const char LOCATING = 0x18;
const char DHCPC = 0x19;
const char DHCPC_BOUND = 0x1a;
const char REQ_FW = 0x1b;
const char SSHD_PORT = 0x1c;

// Ways a packet can be malformed.
excuse
	TOO_SHORT,              // fewer bytes than the header
	LENGTH_PAST_BUFFER,     // the header's length runs past the data
	EMPTY_V1,               // a v1 packet with no body
	TRUNCATED_FIELD_HEADER, // fewer than 3 bytes left for a field's type and length
	TRUNCATED_FIELD,        // a field's length runs past the packet
	SHORT_IPINFO,           // IPINFO shorter than a MAC and an IPv4 address
	UNSUPPORTED;            // a version or cmd this parser doesn't handle

struct Header
{
	char version;
	char cmd;
	ushort length;
}

enum Protocol : char
{
	V1,
	V2,
}

// An IPv4 address and the MAC it belongs to.
struct IpMacAddress
{
	char[IP_LENGTH] ip;
	char[MAC_LENGTH] mac;
}

alias AddressList = List{IpMacAddress};

struct Packet
{
	Header header;
	Protocol protocol;
	// The unique IP/MAC pairs, in the order they appear.
	AddressList addresses;
}

// The numbers behind an error, for describe().
struct ErrorDetail
{
	usz[3] values;
}

<*
 Parses one discovery packet. Addresses are stored using allocator. Bytes
 after the length given in the header are ignored. On error, detail (if
 given) holds the numbers describe() puts in its message.

 @param [in] data : "The packet as received"
 @param [out] detail : "Where to put error details, or null"
*>
fn Packet? parse(char[] data, Allocator allocator, ErrorDetail* detail = null)
{
	ErrorDetail ignored;
	ErrorDetail* d = detail ?: &ignored;

	if (data.len < HEADER_SIZE)
	{
		d.values = { data.len, 0, 0 };
		return TOO_SHORT~;
	}

	Header header = { data[0], data[1], read_u16(data[2..3]) };
	usz length = header.length;
	usz available = data.len - HEADER_SIZE;
	if (length > available)
	{
		d.values = { length, available, 0 };
		return LENGTH_PAST_BUFFER~;
	}

	if (header.version == 1 && header.cmd == 0)
	{
		if (length == 0) return EMPTY_V1~;
		return { .header = header, .protocol = V1 };
	}
	if (header.version != 2)
	{
		d.values = { header.version, header.cmd, 0 };
		return UNSUPPORTED~;
	}

	Packet packet = { .header = header, .protocol = V2 };
	packet.addresses.init(allocator);
	// Stop at the length the header gives; ignore any bytes after it.
	if (catch err = parse_fields(&packet.addresses, data[HEADER_SIZE:length], d))
	{
		packet.addresses.free();
		return err~;
	}
	return packet;
}

<*
 Walks the TLV fields, adding each new IP/MAC pair to addresses.
*>
fn void? parse_fields(AddressList* addresses, char[] fields, ErrorDetail* d) @private
{
	while (fields.len > 0)
	{
		if (fields.len < 3)
		{
			d.values = { fields.len, 0, 0 };
			return TRUNCATED_FIELD_HEADER~;
		}
		char kind = fields[0];
		usz length = read_u16(fields[1..2]);
		fields = fields[3..];
		if (length > fields.len)
		{
			d.values = { kind, length, fields.len };
			return TRUNCATED_FIELD~;
		}
		char[] value = fields[:length];
		fields = fields[length..];

		if (kind != IPINFO) continue;
		if (value.len < IPINFO_LENGTH)
		{
			d.values = { value.len, IPINFO_LENGTH, 0 };
			return SHORT_IPINFO~;
		}
		IpMacAddress address;
		address.mac[..] = value[:MAC_LENGTH];
		address.ip[..] = value[MAC_LENGTH:IP_LENGTH];
		if (!contains(addresses.array_view(), address)) addresses.push(address);
	}
}

fn bool contains(IpMacAddress[] list, IpMacAddress address) @private
{
	foreach (a : list)
	{
		if (a.ip == address.ip && a.mac == address.mac) return true;
	}
	return false;
}

// Big-endian 16-bit value from exactly two bytes.
fn ushort read_u16(char[] two) @private
{
	return (ushort)two[0] << 8 | two[1];
}

<*
 A short description of an error, with its numbers if it has any.
 The text is in the temporary allocator.
*>
fn String describe(fault err, ErrorDetail detail)
{
	usz[3] v = detail.values;
	switch (err)
	{
		case TOO_SHORT:
			return string::tformat("packet shorter than the header: %d bytes", v[0]);
		case LENGTH_PAST_BUFFER:
			return string::tformat("header length runs past the buffer: header says %d bytes, %d available", v[0], v[1]);
		case EMPTY_V1:
			return "empty v1 packet";
		case TRUNCATED_FIELD_HEADER:
			return string::tformat("field header cut off: %d bytes left", v[0]);
		case TRUNCATED_FIELD:
			return string::tformat("field runs past the end of the packet: type %d needs %d bytes, %d left", v[0], v[1], v[2]);
		case SHORT_IPINFO:
			return string::tformat("IPINFO field too short: %d bytes, needs %d", v[0], v[1]);
		case UNSUPPORTED:
			return string::tformat("unsupported packet version or cmd: version %d cmd %d", v[0], v[1]);
		default:
			return "unknown error";
	}
}

<*
 Formats as "192.168.1.20 -> FC:EC:DA:19:63:F0", in the temporary allocator.
*>
fn String IpMacAddress.text(self)
{
	char[] ip = self.ip[..];
	char[] mac = self.mac[..];
	return string::tformat("%d.%d.%d.%d -> %02X:%02X:%02X:%02X:%02X:%02X",
		ip[0], ip[1], ip[2], ip[3], mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}
