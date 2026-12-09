#!/bin/sh
# Checks what the compiler flags can't: unchecked regions only in the
# audited files, and no manual memory management or unsafe casts anywhere.
set -eu
cd "$(dirname "$0")"

status=0
sources="safe.hpp parser.hpp parser.cpp io.hpp io.cpp sample_packet.hpp main.cpp tests.cpp fuzz.cpp"

# Code only: drop // comments so prose can't trigger or hide a match.
strip() { sed 's://.*$::' "$1"; }

for f in $sources; do
    case "$f" in
        safe.hpp | io.cpp | fuzz.cpp) ;;
        *)
            if strip "$f" | grep -n 'unsafe_buffer_usage' >/dev/null; then
                echo "audit: $f has an unchecked region or marks code unsafe" >&2
                status=1
            fi
            ;;
    esac

    if strip "$f" | grep -nE '\bnew\b|\bdelete\b|\b(malloc|calloc|realloc|free|alloca)\b|reinterpret_cast|const_cast|\bunion\b|\bgoto\b|\bthrow\b|\btry\b|\bcatch\b|#include <[a-z_]+>' |
        grep -vE '#include <(stddef|stdint|stdio)\.h>|operator== *\(.*\) *const *= *default|= *delete *;'; then
        echo "audit: $f uses something forbidden (above)" >&2
        status=1
    fi
done

[ "$status" -eq 0 ] && echo "audit: ok"
exit "$status"
