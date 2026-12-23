#!/bin/sh
# Traces a scan: it must open no socket and start no other program.
set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
.github/scripts/make-samples.sh "$dir"
status=0
strace -f -qq -e trace=execve,execveat,socket,connect -o "$dir/trace" sekisho scan all "$dir" || status=$?
[ "$status" -eq 1 ] || { echo "expected a blocked scan, got exit $status" >&2; exit 1; }
if grep -E 'socket|connect' "$dir/trace"; then echo "the scan used the network" >&2; exit 1; fi
[ "$(grep -c 'execve.* = 0' "$dir/trace")" -eq 1 ] || { cat "$dir/trace"; echo "the scan started a program" >&2; exit 1; }
echo "no network, no subprocess"
