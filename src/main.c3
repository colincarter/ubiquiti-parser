// Parses the sample discovery packet and prints its addresses.
module ubiquiti::main;
import std::io, ubiquiti, ubiquiti::sample;

fn int main()
{
	@pool()
	{
		ErrorDetail detail;
		Packet? packet = ubiquiti::parse(&sample::PACKET, tmem, &detail);
		if (catch err = packet)
		{
			io::eprintfn("Failed to parse: %s", ubiquiti::describe(err, detail));
			return 1;
		}
		foreach (address : packet.addresses) io::printn(address.text());
	};
	return 0;
}
