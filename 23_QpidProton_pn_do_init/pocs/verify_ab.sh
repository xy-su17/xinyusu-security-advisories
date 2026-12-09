#!/bin/bash
# A/B verification: Qpid Proton SASL-INIT NULL dereference.
#
#   ./verify_ab.sh <unfixed-fuzz_amqp> <fixed-fuzz_amqp>
#
# Both binaries must be libFuzzer targets built from c/src/sasl/sasl.c.
# Expected: POC crashes on the unfixed binary and executes cleanly on the
# fixed one; CTRL executes cleanly on both.
set -u
UNFIXED="${1:?usage: verify_ab.sh <unfixed-bin> <fixed-bin>}"
FIXED="${2:?usage: verify_ab.sh <unfixed-bin> <fixed-bin>}"
DIR="$(cd "$(dirname "$0")" && pwd)"
POC="$DIR/POC-list8-short.bin"
CTRL="$DIR/CTRL-list8-correct.bin"

[ -f "$POC" ] || python3 "$DIR/gen_poc.py" >/dev/null

export ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:symbolize=1"

run() { # $1=binary $2=input
  "$1" "$2" 2>&1 | grep -E "ERROR: AddressSanitizer: SEGV|Executed" | head -1
}

printf '%-6s %-26s %s\n' "BUILD" "INPUT" "RESULT"
for b in "$UNFIXED" "$FIXED"; do
  label=$(basename "$b")
  printf '%-6s %-26s %s\n' "$label" "POC-list8-short.bin"  "$(run "$b" "$POC")"
  printf '%-6s %-26s %s\n' "$label" "CTRL-list8-correct.bin" "$(run "$b" "$CTRL")"
done
