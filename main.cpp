// Parses the sample discovery packet and prints its addresses.
#include "io.hpp"
#include "parser.hpp"
#include "sample_packet.hpp"

using namespace ubiquiti;

int main() {
    Packet packet;
    if (const Status status = parse(sample_packet, packet); status != Status::ok) {
        (void)io::write(io::Stream::err, literal("Failed to parse: "));
        (void)io::write_line(io::Stream::err, describe(status));
        return 1;
    }

    bool ok = true;
    for (size_t i = 0; i < packet.addresses.size(); ++i) {
        const AddressText text = format(packet.addresses[i]);
        ok = io::write_line(io::Stream::out, text.view()) && ok;
    }
    ok = io::flush(io::Stream::out) && ok;

    return ok ? 0 : 1;
}
