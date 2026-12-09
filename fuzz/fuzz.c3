<*
 libFuzzer entry point: `make fuzz`. Built with the address sanitizer and
 --safe=yes, so any out-of-bounds access, leak or panic is a crash.
*>
module ubiquiti::fuzz;
import ubiquiti;

// libFuzzer passes a C pointer and length. This is the only place that
// turns a raw pointer into a slice (audit.sh allows it here only).
fn CInt fuzz_one(char* data, usz size) @export("LLVMFuzzerTestOneInput")
{
	char[] input = size == 0 ? {} : data[:size];
	Packet? packet = ubiquiti::parse(input, mem);
	if (try packet) packet.addresses.free();
	return 0;
}
