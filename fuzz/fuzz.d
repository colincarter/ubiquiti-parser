/// libFuzzer entry point: `make fuzz`. Parses each input and checks what
/// must hold for any input. AddressSanitizer watches every memory access.
module fuzz;

import ubiquiti.parser;

/// libFuzzer passes a raw pointer and length, which only @system code may
/// turn into a slice. Everything after that is the @safe check below.
extern (C) int LLVMFuzzerTestOneInput(const(ubyte)* data, size_t size) @system
{
    check(data[0 .. size]);
    return 0;
}

private void check(scope const(ubyte)[] input) @safe
{
    Packet packet;
    try
        packet = parse(input);
    catch (ParseException)
        return; // the only exception parse may throw

    assert(packet.header.length <= input.length - headerSize);
    assert(packet.protocol != Protocol.v1 || packet.addresses.length == 0);
    foreach (i, a; packet.addresses)
    {
        foreach (b; packet.addresses[i + 1 .. $])
            assert(a != b, "duplicate address");
        assert(a.toString.length <= 36);
    }
}
