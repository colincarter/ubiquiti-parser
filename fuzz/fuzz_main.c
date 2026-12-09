// libFuzzer driver for the Goose parser (see fuzz.goose).
#include <stddef.h>
#include <stdint.h>
#include "fuzz.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int started = 0;
    if (!started) {
        goose_init(0, NULL);
        started = 1;
    }
    sl_u8 input = { (uint8_t *)data, (int64_t)size };
    (void)fuzz_parse(input);
    return 0;
}
