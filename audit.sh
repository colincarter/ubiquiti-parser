#!/bin/sh
# Checks that the C3 sources keep to the memory-safe subset:
# - no C library, external functions, inline assembly or compiler builtins;
# - no manual allocation or freeing except a List's own free();
# - no casts between pointer types, uninitialised memory or unaligned access;
# - raw pointers only as the two pinned parameter types below, which are
#   never indexed or offset (no `*` anywhere else, and src has no
#   multiplication, so any `*` is a pointer);
# - every build line uses --safe=yes.
set -eu
cd "$(dirname "$0")"

status=0
fail() { echo "audit: $1" >&2; status=1; }

# Code only: drop // comments and <* ... *> doc comments.
code() { perl -0pe 's{<\*.*?\*>}{}gs; s{//[^\n]*}{}g' "$1"; }

for f in src/*.c3 tests/*.c3; do
    if code "$f" | grep -nE '\b(extern|libc|asm|malloc|calloc|realloc|bitcast|@noinit|@unaligned|@pure)\b|\$\$|\bmem::(new|alloc|free|copy|set|move|clear)\b|\(void\*\)'; then
        fail "$f uses an unsafe construct (above)"
    fi
done

for f in src/*.c3; do
    if code "$f" | grep -vE '\b(ErrorDetail|AddressList)\* *(detail|d|addresses)\b' | grep -nF '*'; then
        fail "$f uses a raw pointer or multiplication outside the allowed parameters (above)"
    fi
    if code "$f" | grep -nE '\b(detail|d|addresses) *(\[|\+|-[^>])'; then
        fail "$f indexes or offsets a pointer (above)"
    fi
done

# The fuzz entry point may turn libFuzzer's pointer into a slice, nothing else.
if code fuzz/fuzz.c3 | grep -nF '*' | grep -vE 'char\* data, usz size|data\[:size\]'; then
    fail "fuzz/fuzz.c3 uses a raw pointer beyond the entry point (above)"
fi

grep -q -- '--safe=yes' Makefile || fail "Makefile must build with --safe=yes"
if grep -nE -- '--safe=no|-O[2-5s z]' Makefile; then
    fail "Makefile turns off safety checks (above)"
fi

[ "$status" -eq 0 ] && echo "audit: ok"
exit "$status"
