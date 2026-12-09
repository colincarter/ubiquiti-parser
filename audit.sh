#!/bin/sh
# Checks for the ways to make Dafny accept code it hasn't proved: assumed
# facts, axioms, external (unverified) code, skipped verification or
# termination checks. None are allowed anywhere.
set -eu
cd "$(dirname "$0")"

status=0
for f in src/*.dfy tests/*.dfy; do
    # Code only: drop // comments so prose can't trigger or hide a match.
    if sed 's://.*$::' "$f" |
        grep -nE '\bassume\b|\{:axiom|\{:extern|\{:verify +false|\{:only|\{:termination +false|decreases +\*|\{:opaque|\{:compile +false'; then
        echo "audit: $f skips or weakens verification (above)" >&2
        status=1
    fi
    # Runtime `expect` checks belong in tests only; src must be proved.
    case "$f" in
        src/*)
            if sed 's://.*$::' "$f" | grep -nE '\bexpect\b'; then
                echo "audit: $f uses expect (a runtime check) instead of a proof" >&2
                status=1
            fi
            ;;
    esac
done

[ "$status" -eq 0 ] && echo "audit: ok"
exit "$status"
