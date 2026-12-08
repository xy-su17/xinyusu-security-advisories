#!/bin/bash
# ---------------------------------------------------------------------------
# Build and run the two-phase (cross-message) Exim expansion harness.
#
# Uses a tree with the companion fixes as the object base: `memmove`, `n > 0` and
# `value1 == 0` are already fixed there, so the fuzzer is not stopped by
# known findings. Reuses the exact link line recovered from `make -n`.
# ---------------------------------------------------------------------------
set -u
F=WORK/exim-fuzz
OUT=WORK/exim-builds
BASE=$F/src-with-companion-fixes
PB=$BASE/build-Linux-x86_64
BIN=$OUT/exim_uaf_fuzzer
W=$F/uaf_fuzz

if [ ! -d "$BASE" ]; then echo "BASE_MISSING $BASE"; exit 1; fi
if [ ! -f "$F/exim_uaf_harness.c" ]; then echo "HARNESS_MISSING"; exit 1; fi

rm -rf "$W"; mkdir -p "$W"/seeds "$W"/out "$W"/artifacts "$W"/logs

echo "=== [1] compile two-phase harness ==="
clang -g -O1 -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer \
  -I"$PB" -I"$BASE/src" \
  -c "$F/exim_uaf_harness.c" -o "$PB/wb_uaf_harness.o" > "$W/logs/cc.log" 2>&1
echo "CC_RC=$?"; tail -n 6 "$W/logs/cc.log"

echo "=== [2] link ==="
LINK_ARGS=$(cat "$F/link_args.txt" | sed "s|$F/src/build-|$BASE/build-|g")
clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer \
  "$PB/wb_uaf_harness.o" $LINK_ARGS -o "$BIN" > "$W/logs/link.log" 2>&1
echo "LINK_RC=$?"; tail -n 8 "$W/logs/link.log"
if [ ! -x "$BIN" ]; then echo "LINK_FAILED"; exit 1; fi

echo "=== [3] seed corpus (A\\nB pairs) ==="
python3 - "$W/seeds" <<'PY'
import sys, os
W = sys.argv[1]
# Phase-1 strings: complete a regex/map/reduce operator (which populates
# expand_nstring[]) but then FAIL via a missing closing brace, so the
# EXPAND_FAILED path is taken before restore_expand_strings().
A = [
 b"${if match{abcdef}{(a)(b)}{Y}{N}",
 b"${if match{abcdef}{(a)(b)}{Y}{N}}",
 b"${sg{abcdef}{(a)(b)}{$1$2}",
 b"${sg{abcdef}{(a)(b)}{$1$2}}",
 b"${map{a:b:c}{$item}",
 b"${map{a:b:c}{$item}}",
 b"${extract{1}{:}{a:b}",
 b"${extract{1}{:}{a:b}}",
 b"${reduce{a:b}{$item}{$item}",
 b"${if eq{${sg{abcdef}{(a)(b)}{$1$2}}}{ab}{Y}{N}",
 b"${if eq{x}{x}{Y}{N}",
]
# Phase-2 strings: reference the numeric/list variables left behind.
B = [
 b"$1", b"$2", b"$item", b"$value", b"$0",
 b"${if eq{$1}{a}{Y}{N}}",
 b"${length_1_$1:abc}",
 b"${if def:$1 {Y}{N}}",
]
n = 0
for i, a in enumerate(A):
    for j, b in enumerate(B):
        open(os.path.join(W, "s%02d_%02d" % (i, j)), "wb").write(a + b"\n" + b)
        n += 1
print("seeds=%d" % n)
PY

echo "=== [4] fuzz (single process, ASan fatal, artifacts saved) ==="
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1:allocator_may_return_null=1
export UBSAN_OPTIONS=halt_on_error=0:print_stacktrace=0
timeout 210 "$BIN" -max_total_time=150 -max_len=4096 -timeout=10 \
  -rss_limit_mb=4096 -dict="$F/exim.dict" \
  -artifact_prefix="$W/artifacts/" -print_final_stats=1 \
  "$W/out" "$W/seeds" > "$W/logs/fuzz.log" 2>&1
echo "FUZZ_RC=$?"

echo "=== [5] results ==="
grep -E "^#[0-9]+:" "$W/logs/fuzz.log" | tail -1
echo "-- ASan types --"
grep -o "AddressSanitizer: [a-zA-Z-]*" "$W/logs/fuzz.log" | sort | uniq -c
echo "-- UAF report (first) --"
grep -n -A28 "heap-use-after-free" "$W/logs/fuzz.log" | head -40
echo "-- artifacts --"; ls "$W/artifacts" | head -10
echo "-- artifact count --"; ls "$W/artifacts" | wc -l
echo "DONE $W"
