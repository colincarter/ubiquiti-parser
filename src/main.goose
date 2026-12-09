// Parses the sample discovery packet and prints its addresses.
import std;
import ubiquiti;
import sample;

fn main() {
    let packet, err = ubiquiti::parse(sample::PACKET);
    if err != ubiquiti::ParseError.None {
        print("Failed to parse: ", err);
        exit(1);
    }
    for a in packet.addresses { print(a); }
}
