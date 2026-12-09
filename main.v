// Command ubiquiti-parser parses the sample discovery packet and prints its
// addresses.
module main

import os
import ubiquiti

fn main() {
	packet := ubiquiti.parse(ubiquiti.sample_packet) or {
		eprintln('Failed to parse: ${err}')
		exit(1)
	}

	for address in packet.addresses {
		println(address)
	}
	os.flush()
}
