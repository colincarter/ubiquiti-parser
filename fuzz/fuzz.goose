// libFuzzer entry point: `make fuzz`. The C in fuzz_main.c hands each
// input to fuzz_parse. The generated C is built with ASan and UBSan, and
// Goose's own bounds checks stay on, so any bad access is a crash.
import ubiquiti from "../src";

export "fuzz_parse" fn fuzz_parse(data: const u8[:]) -> i32 {
    let packet, err = ubiquiti::parse(data);
    return packet.addresses.len as i32;
}
