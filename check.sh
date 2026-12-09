#!/usr/bin/env bash
# Runs the tests under every memory mode, with and without AddressSanitizer
# and UndefinedBehaviorSanitizer. Warnings and notices are errors (-W -N).
#
# The test file is run directly (`v -stats file_test.v`) rather than with
# `v test`, because `v test -autofree` also builds V's own test runner with
# -autofree, and in V 0.5.3 the runner itself then hits a use-after-free.
set -u
cd "$(dirname "$0")"

V=${V:-v}
SAN="-cc clang -cflags -fsanitize=address,undefined -cflags -fno-sanitize-recover=all -ldflags -fsanitize=address,undefined"
failed=0

for mode in "" "-autofree" "-gc none" "-autofree -gc none" "-prod"; do
    for san in no yes; do
        flags="-W -N $mode"
        label="${mode:-default GC}"
        if [ "$san" = yes ]; then
            flags="$flags $SAN"
            label="$label + sanitizers"
        fi
        printf '%-36s' "$label"
        # shellcheck disable=SC2086 # flags are meant to split
        if out=$("$V" $flags -stats ubiquiti/parser_test.v 2>&1); then
            echo "ok"
        else
            echo "FAILED"
            echo "$out" | grep -E 'FAIL|ERROR|runtime error|error:' | head -5
            failed=1
        fi
    done
done

exit "$failed"
