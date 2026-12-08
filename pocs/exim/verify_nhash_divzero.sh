#!/bin/bash
# ---------------------------------------------------------------------------
# Divide-by-zero verification: division by zero in compute_nhash(), expand.c:1596
#
#   if (value2 < 0)
#     s = string_sprintf("%lu", total % value1);   <-- no value1==0 check
#   else if (value1 == 0 || value2 == 0)
#     return NULL;                                 <-- guarded branch
#
# `${nh_0:...}`, `${nhash_0:...}` and `${nh_::...}` give value1=0, value2=-1
# and reach the unguarded modulo. Confirmed in the stock -be binary by
# the companion verification script. This script closes the loop with a verified fix.
# ---------------------------------------------------------------------------
set -u
F=WORK/exim-fuzz
OUT=WORK/exim-builds
LOG=WORK/logs
W=$F/e06
mkdir -p "$W" "$LOG"

python3 - <<'PY'
W = "WORK/exim-fuzz/e06"
cases = {
 "trig_nh_0":     b"${nh_0:abc}",
 "trig_nhash_0":  b"${nhash_0:abc}",
 "trig_nh_empty": b"${nh_::abc}",
 "ok_nh_3":       b"${nh_3:abc}",
 "ok_nh_3_2":     b"${nh_3_2:abc}",
 "ok_hash_0":     b"${h_0:abc}",
 "ok_nhash_3":    b"${nhash_3:abc}",
}
for k, v in cases.items():
    open(W + "/" + k, "wb").write(v + b"\n")
print("cases:", " ".join(cases))
PY

export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1
export UBSAN_OPTIONS=halt_on_error=0:print_stacktrace=1

runset() { # $1=binary $2=label
  local bin=$1 lab=$2 n rc hit
  for n in trig_nh_0 trig_nhash_0 trig_nh_empty ok_nh_3 ok_nh_3_2 ok_hash_0 ok_nhash_3; do
    timeout 25 "$bin" -runs=1 "$W/$n" > "$W/${lab}_${n}.log" 2>&1
    rc=$?
    hit=$(grep -cE "division by zero|FPE|AddressSanitizer" "$W/${lab}_${n}.log" 2>/dev/null || true)
    printf "  %-6s %-14s RC=%-4s fpe_hits=%-2s %s\n" "$lab" "$n" "$rc" "$hit" \
      "$(grep -m1 'runtime error:' "$W/${lab}_${n}.log" 2>/dev/null | cut -c1-66)"
  done
}

echo "=== [1] BEFORE: unpatched (prior-fix-only) harness ==="
runset "$OUT/exim_expand_fuzzer_patched" before

echo ""
echo "=== [2] build patched binary ==="
BASE=$F/src-patched
if [ ! -d "$BASE" ]; then echo "BASE_MISSING $BASE"; exit 1; fi
rm -rf "$F/src-with-companion-fixes"
cp -a "$BASE" "$F/src-with-companion-fixes"
python3 - <<'PY'
p = "WORK/exim-fuzz/src-with-companion-fixes/src/expand.c"
s = open(p).read()
old = '''if (value2 < 0)
  s = string_sprintf("%lu", total % value1);'''
new = '''if (value2 < 0)
  {
  if (value1 == 0) return NULL;   /* WB-E06-FIX: guard the single-arg case */
  s = string_sprintf("%lu", total % value1);
  }'''
assert s.count(old) == 1, "anchor count %d" % s.count(old)
open(p, "w").write(s.replace(old, new, 1))
print("PATCHED", p)
PY
grep -n -A4 -B2 "WB-E06-FIX" "$F/src-with-companion-fixes/src/expand.c"

PB=$F/src-with-companion-fixes/build-Linux-x86_64
clang -g -O1 -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer \
  -I"$PB" -I"$F/src-with-companion-fixes/src" \
  -c "$F/src-with-companion-fixes/src/expand.c" -o "$PB/expand.o" > "$LOG/e06_cc.log" 2>&1
echo "CC_RC=$?"; tail -n 5 "$LOG/e06_cc.log"
LINK_ARGS=$(cat "$F/link_args.txt" | sed "s|$F/src/build-|$F/src-with-companion-fixes/build-|g")
clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer \
  "$F/src/build-Linux-x86_64/wb_harness.o" $LINK_ARGS \
  -o "$OUT/exim_expand_fuzzer_e06fix" > "$LOG/e06_link.log" 2>&1
echo "LINK_RC=$?"; tail -n 6 "$LOG/e06_link.log"

echo ""
echo "=== [3] AFTER: Patched harness ==="
runset "$OUT/exim_expand_fuzzer_e06fix" after

echo ""
echo "=== [4] patch diff ==="
diff -u "$BASE/src/expand.c" "$F/src-with-companion-fixes/src/expand.c" | head -30
echo "DONE $W"
