#!/bin/sh
# Goose is memory safe by design: no heap, no pointers, no `unsafe`, and
# bounds checks in every build. The one way around that is calling C, so
# the parser, program and tests must not declare `extern` functions or
# compile in C of their own. Only fuzz/ talks to C, and only to be called.
set -eu
cd "$(dirname "$0")"

status=0
for f in src/*.goose tests/*.goose; do
    # Code only: drop // comments.
    if sed 's://.*$::' "$f" | grep -nE '\bextern\b|--include|embed_c|\bffi\b|unsafe'; then
        echo "audit: $f calls C or turns off a check (above)" >&2
        status=1
    fi
done
if sed 's://.*$::' fuzz/fuzz.goose | grep -nE '\bextern\b|\bffi\b'; then
    echo "audit: fuzz/fuzz.goose may export to C but not call it (above)" >&2
    status=1
fi
if grep -nE -- '--no-bce|--unsafe' Makefile; then
    echo "audit: Makefile turns off a safety check (above)" >&2
    status=1
fi

[ "$status" -eq 0 ] && echo "audit: ok"
exit "$status"
