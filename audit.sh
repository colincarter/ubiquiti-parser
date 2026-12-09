#!/bin/sh
# Checks what the D compiler can't enforce by itself: that every module is
# @safe and that no code opts out of the checks.
set -eu
cd "$(dirname "$0")"

status=0

# Code only: drop // comments so prose can't trigger or hide a match.
strip() { sed 's://.*$::' "$1"; }

for f in source/*.d source/ubiquiti/*.d tests/*.d; do
    if ! strip "$f" | grep -qE '^@safe:'; then
        echo "audit: $f does not start its code with @safe:" >&2
        status=1
    fi
    if strip "$f" | grep -vE '^private void printError\(string message\) @trusted$' |
        grep -nE '@trusted|@system|__gshared|\basm\b|extern *\(C|\.ptr\b|core\.stdc|core\.memory|\bmalloc\b|\bfree\b|boundscheck'; then
        echo "audit: $f opts out of a safety check (above)" >&2
        status=1
    fi
done

# source/app.d may have exactly one @trusted function, printError, because
# Phobos doesn't mark stderr @safe. It is exempted by its exact line above.
if [ "$(strip source/app.d | grep -c '@trusted')" -ne 1 ]; then
    echo "audit: source/app.d should hold exactly one @trusted function (printError)" >&2
    status=1
fi

# fuzz/fuzz.d is the other exception: libFuzzer hands it a raw C pointer,
# which only @system code may slice. It must do nothing else.
if [ "$(strip fuzz/fuzz.d | grep -cE '@system|\[0 *\.\. *size\]')" -ne 2 ]; then
    echo "audit: fuzz/fuzz.d should hold exactly one @system function slicing data[0 .. size]" >&2
    status=1
fi

[ "$status" -eq 0 ] && echo "audit: ok"
exit "$status"
