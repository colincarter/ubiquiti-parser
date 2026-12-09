#include <stdlib.h>
#include "parser.h"
#include "sample_packet.h"

int main(void) {
    int retcode = EXIT_SUCCESS;

    struct ubiquity *parsed_data = new_parsed_data();
    if (parsed_data == nullptr) {
        retcode = EXIT_FAILURE;
        goto error;
    }

    if (!parse(parsed_data, sample_packet, sizeof sample_packet)) {
        retcode = EXIT_FAILURE;
        goto error;
    }

    print_addresses(parsed_data);

error:
    free_parsed_data(parsed_data);

    return retcode;
}
