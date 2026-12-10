#!/bin/sh
# Checks what the compiler flags can't: no unchecked regions outside
# fuzz.cpp, and no manual memory management, unsafe casts or C string and
# memory functions anywhere. Memory is owned by standard containers only.
set -eu
cd "$(dirname "$0")"

status=0
sources="parser.hpp parser.cpp sample_packet.hpp main.cpp tests.cpp fuzz.cpp"

# Code only: drop // comments so prose can't trigger or hide a match.
strip() { sed 's://.*$::' "$1"; }

for f in $sources; do
    if [ "$f" != fuzz.cpp ] && strip "$f" | grep -n 'unsafe_buffer_usage' >/dev/null; then
        echo "audit: $f has an unchecked region" >&2
        status=1
    fi

    if strip "$f" | grep -nE '\bnew\b|\bdelete\b|\b(malloc|calloc|realloc|free|alloca)\b|\b(mem(cpy|move|set)|str(cpy|cat|len)|s?printf)\b|reinterpret_cast|const_cast|\bunion\b|\bgoto\b|\.data\(\)|unique_ptr|shared_ptr|<cstring>|<string\.h>' |
        grep -vE '= *default|= *delete *;'; then
        echo "audit: $f uses something forbidden (above)" >&2
        status=1
    fi
done

[ "$status" -eq 0 ] && echo "audit: ok"
exit "$status"
