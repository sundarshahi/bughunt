#!/bin/sh
# Proves one language's runner against the real fuzzer, using examples/<language>:
# the sound target must come out clean and the planted bug must be found.
#   BUGHUNT=target/release/bughunt SECONDS_PER_TARGET=20 tests/e2e.sh python
set -u
lang=${1:?usage: tests/e2e.sh <language>}
bin=${BUGHUNT:-bughunt}
secs=${SECONDS_PER_TARGET:-20}
shift
examples=${EXAMPLES:-$(cd "$(dirname "$0")/.." && pwd)/examples}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM

# Anything after the language goes to `bughunt fuzz`, e.g. `tests/e2e.sh afl --only custom`.
out=$("$bin" fuzz "$examples/$lang" --seconds "$secs" --out-dir "$work" "$@" 2>&1)
status=$?
echo "$out"
fail() { echo "e2e $lang: $1" >&2; exit 1; }
echo "$out" | grep -q 'did not run' && fail "a group of targets did not run"
echo "$out" | grep -qi '^clean   .*sound' || fail "the sound target did not come out clean"
echo "$out" | grep -qi '^FAILED  .*planted' || fail "the planted bug was not found"
# "Failed before it tried any input" is a target that never ran, not a bug that was found.
echo "$out" | grep -q 'the target failed after [0-9,]* inputs' || fail "the planted target failed without running"
echo "$out" | grep -qi '^FAILED  .*sound' && fail "the sound target failed"
[ "$status" = 1 ] || fail "expected exit status 1 (one planted bug), got $status"
echo "e2e $lang: ok"
