#!/bin/bash
# ---------------------------------------------------------------------------
# Round-6: complete the known-fix set on the two-phase harness base and rerun.
#
# The first two-phase run stopped at a $auth<big> out-of-bounds-read report because
# src-with-companion-fixes was derived from src-patched (prior fixes only) and therefore lacked the
# `$auth<n>` index fix. This script adds both numeric-variable index guards, recompiles expand.o, relinks and
# reruns with longer, dynamically-built subjects so fuzzing can reach the
# gstring_grow / store-reset path seen in the captured UAF report.
# ---------------------------------------------------------------------------
set -u
F=WORK/exim-fuzz
OUT=WORK/exim-builds
BASE=$F/src-with-companion-fixes
PB=$BASE/build-Linux-x86_64
BIN=$OUT/exim_uaf_fuzzer
W=$F/uaf_fuzz
mkdir -p "$W"/seeds "$W"/out "$W"/artifacts "$W"/logs

echo "=== [1] add `$auth<n>` / `$regex<n>` index guards ==="
python3 - "$BASE/src/expand.c" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
a = "if (!*endptr && n != 0 && n <= AUTH_VARS)"
b = "if (!*endptr && n != 0 && n <= REGEX_VARS)"
print("auth anchors=%d regex anchors=%d" % (s.count(a), s.count(b)))
s = s.replace(a, "if (!*endptr && n > 0 && n <= AUTH_VARS)   /* WB-E05-FIX */")
s = s.replace(b, "if (!*endptr && n > 0 && n <= REGEX_VARS)  /* WB-E05-FIX */")
open(p, "w").write(s)
PY
grep -n "WB-E05-FIX\|WB-E06-FIX" "$BASE/src/expand.c"

echo "=== [2] recompile + relink ==="
clang -g -O1 -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer \
  -I"$PB" -I"$BASE/src" -c "$BASE/src/expand.c" -o "$PB/expand.o" \
  > "$W/logs/cc2.log" 2>&1
echo "CC_RC=$?"; tail -n 3 "$W/logs/cc2.log"
LINK_ARGS=$(cat "$F/link_args.txt" | sed "s|$F/src/build-|$BASE/build-|g")
clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer \
  "$PB/wb_uaf_harness.o" $LINK_ARGS -o "$BIN" > "$W/logs/link2.log" 2>&1
echo "LINK_RC=$?"; tail -n 4 "$W/logs/link2.log"

echo "=== [3] known-trigger control: the known OOB-read and divide-by-zero triggers must be clean ==="
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1
export UBSAN_OPTIONS=halt_on_error=0:print_stacktrace=0
printf '%s\n%s' '$auth111111111111111111111113' '$1' > "$W/control_e05"
timeout 20 "$BIN" -runs=1 "$W/control_e05" > "$W/logs/control_e05.log" 2>&1
echo "E05_CONTROL_RC=$? $(grep -m1 -o 'ERROR: AddressSanitizer: [a-zA-Z-]*' "$W/logs/control_e05.log")"
printf '%s\n%s' '${nh_0:abc}' '$1' > "$W/control_e06"
timeout 20 "$BIN" -runs=1 "$W/control_e06" > "$W/logs/control_e06.log" 2>&1
echo "E06_CONTROL_RC=$? $(grep -m1 -o 'ERROR: AddressSanitizer: [a-zA-Z-]*' "$W/logs/control_e06.log")"

echo "=== [4] add seeds with LONG dynamically-built subjects ==="
python3 - "$W/seeds" <<'PY'
import sys, os
W = sys.argv[1]
long_subject = b"A" * 1500
cases = [
 # phase 1 builds a >1400-byte subject via ${sg}/${map}, then fails so the
 # EXPAND_FAILED path is taken before restore_expand_strings().
 b"${if match{" + long_subject + b"}{(.)(.)}{Y}{N}",
 b"${sg{" + long_subject + b"}{(.)(.)}{$1$2}",
 b"${map{" + long_subject + b"}{$item}",
 b"${if eq{${sg{" + long_subject + b"}{(.)(.)}{$1$2}}}{x}{Y}{N}",
 b"${extract{1}{:}{" + long_subject + b"}",
]
probes = [b"$1", b"$2", b"$0", b"$item", b"${if eq{$1}{A}{Y}{N}}", b"$value"]
for i, a in enumerate(cases):
    for j, b in enumerate(probes):
        open(os.path.join(W, "L%02d_%02d" % (i, j)), "wb").write(a + b"\n" + b)
print("long seeds added=%d" % (len(cases) * len(probes)))
PY

echo "=== [5] rerun two-phase fuzz ==="
timeout 230 "$BIN" -max_total_time=180 -max_len=4096 -timeout=10 \
  -rss_limit_mb=4096 -dict="$F/exim.dict" \
  -artifact_prefix="$W/artifacts/" -print_final_stats=1 \
  "$W/out" "$W/seeds" > "$W/logs/fuzz2.log" 2>&1
echo "FUZZ_RC=$?"
grep -E "^#[0-9]+:" "$W/logs/fuzz2.log" | tail -1
echo "-- ASan types --"
grep -o "AddressSanitizer: [a-zA-Z-]*" "$W/logs/fuzz2.log" | sort | uniq -c
echo "-- UAF report --"
grep -n -A26 "heap-use-after-free" "$W/logs/fuzz2.log" | head -34
echo "-- artifacts --"; ls "$W/artifacts" | wc -l
echo "DONE"
