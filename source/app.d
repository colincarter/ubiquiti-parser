/// Parses the sample discovery packet and prints its addresses.
module app;

@safe:

import std.stdio : stderr, writeln;

import ubiquiti.parser;
import ubiquiti.sample;

int main()
{
    Packet packet;
    try
        packet = parse(samplePacket);
    catch (ParseException e)
    {
        printError("Failed to parse: " ~ e.msg);
        return 1;
    }

    foreach (address; packet.addresses)
        writeln(address);
    return 0;
}

/// Phobos can't mark `stderr` @safe because of how it stores the global
/// (`__gshared`), so the compiler won't call it from @safe code. Writing a
/// string to it is safe; this is the program's only @trusted function.
private void printError(string message) @trusted
{
    stderr.writeln(message);
}
