package main

import "core:fmt"
import "core:mem"
import "core:os"
import "parser"

main :: proc() {
	// Debug builds track every allocation and report leaks and bad frees.
	when ODIN_DEBUG {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		context.allocator = mem.tracking_allocator(&track)
	}

	ok := run()

	when ODIN_DEBUG {
		if !memory_ok(&track) {
			ok = false
		}
		mem.tracking_allocator_destroy(&track)
	}

	if !ok {
		os.exit(1)
	}
}

run :: proc() -> bool {
	packet, err := parser.parse(parser.sample_packet[:])
	if err != nil {
		fmt.eprintfln("Failed to parse: %v", err)
		return false
	}
	defer parser.packet_destroy(&packet)

	buf: [64]u8
	for address in packet.addresses {
		fmt.println(parser.format_address(buf[:], address))
	}
	return true
}

// Report leaks and bad frees seen by the tracking allocator.
memory_ok :: proc(track: ^mem.Tracking_Allocator) -> bool {
	for _, entry in track.allocation_map {
		fmt.eprintfln("%v: leaked %v bytes", entry.location, entry.size)
	}
	for entry in track.bad_free_array {
		fmt.eprintfln("%v: bad free", entry.location)
	}
	return len(track.allocation_map) == 0 && len(track.bad_free_array) == 0
}
