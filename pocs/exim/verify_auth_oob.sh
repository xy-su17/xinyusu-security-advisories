#!/bin/bash
# ---------------------------------------------------------------------------
# Round-5 verification for the two NEW deterministic crash clusters found
# after the Exim fuzzer passed 9.4M executions:
#
#   (A) FPE / division by zero in compute_nhash(), expand.c:1596
#       value2 < 0 branch does `total % value1` with NO value1==0 check,
#       while the value2 >= 0 branch explicitly guards it.
#   (B) heap-buffer-overflow READ at Ustrlen(s), expand.c:4843
#       recursive expansion walks `s` past the NUL terminator.
#
# Every input is replayed through the REAL stock binaries:
#   exim-asan  -C <config> -be   (ASan+UBSan instrumented)
#   exim-plain -C <config> -be   (production-like, no sanitizer)
# A harness-only crash is NOT a vulnerability. This script is the gate.
# ---------------------------------------------------------------------------
set -u
F=WORK/exim-fuzz
C=$F/classify_v2
S=$F/artifacts_snap
W=$F/verification
OUT=WORK/exim-builds
CFG=WORK/exim_proxy_poc/configure
EX_ASAN=$OUT/exim-asan
EX_PLAIN=$OUT/exim-plain

rm -rf "$W"; mkdir -p "$W/min"

# --- [1] select the exact artifacts from the classified snapshot -----------
python3 - "$C/summary.tsv" "$S" "$W" <<'PY'
import sys, os
tsv, snap, W = sys.argv[1:4]
rows = []
for line in open(tsv, errors="replace").read().splitlines()[1:]:
    p = line.split("\t")
    if len(p) >= 5:
        rows.append(p)
sel = []
for p in rows:
    if p[3] == "strlen" and p[4] == "expand.c:4843":
        sel.append(("strlen4843", p[0]))
for p in rows:
    if p[2] == "FPE":
        sel.append(("fpe_nhash", p[0]))

# Minimal hand-built candidates for the division-by-zero path.
mins = [
    b"${nhash::abc}", b"${nh_::abc}", b"${nhash_0:abc}", b"${nh_0:abc}",
    b"${hash::abc}", b"${h_::abc}", b"${nhash_0_1:abc}",
    # control: legal nhash
    b"${nhash_3:abc}", b"${nhash_3_2:abc}",
]
for i, m in enumerate(mins, 1):
    open(os.path.join(W, "min", "m%02d" % i), "wb").write(m + b"\n")
    print("min m%02d = %s" % (i, m.decode()))

for tag, name in sel:
    data = open(os.path.join(snap, name), "rb").read()
    # -be reads lines; normalise embedded NUL/newlines exactly like the harness
    data = data.replace(b"\x00", b" ").replace(b"\r", b" ").replace(b"\n", b" ")
    open(os.path.join(W, tag + "_" + name[:12]), "wb").write(data + b"\n")
    print("selected %-12s %s (%d bytes)" % (tag, name, len(data)))
PY

export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1
export UBSAN_OPTIONS=halt_on_error=0:print_stacktrace=1

echo "=== CONFIG CHECK ==="
if [ -r "$CFG" ]; then echo "CFG_OK $CFG"; else echo "CFG_MISSING $CFG"; fi
echo "ASAN_BINARY=$EX_ASAN"; ls -l "$EX_ASAN" | awk '{print $5, $9}'
echo "PLAIN_BINARY=$EX_PLAIN"; ls -l "$EX_PLAIN" | awk '{print $5, $9}'

replay() { # $1=file $2=tag
    local f=$1 tag=$2 b ra rp hits
    b=$(basename "$f")
    ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 timeout 25 \
        "$EX_ASAN" -C "$CFG" -be < "$f" > "$W/asan_${tag}_${b}.log" 2>&1
    ra=$?
    timeout 25 "$EX_PLAIN" -C "$CFG" -be < "$f" > "$W/plain_${tag}_${b}.log" 2>&1
    rp=$?
    hits=$(grep -cE "ERROR: AddressSanitizer|runtime error:|SUMMARY: AddressSanitizer" \
           "$W/asan_${tag}_${b}.log" 2>/dev/null || true)
    printf "%-11s %-34s ASAN_RC=%-4s hits=%-3s PLAIN_RC=%-4s %s\n" \
        "$tag" "$b" "$ra" "$hits" "$rp" \
        "$(grep -m1 -E 'SUMMARY: AddressSanitizer|runtime error:' "$W/asan_${tag}_${b}.log" 2>/dev/null | cut -c1-105)"
}

echo ""
echo "=== [2] minimal division-by-zero candidates (REAL binaries) ==="
for f in "$W"/min/m*; do replay "$f" "min"; done

echo ""
echo "=== [3] fuzz artifacts (REAL binaries) ==="
for f in "$W"/strlen4843_* "$W"/fpe_nhash_*; do
    [ -f "$f" ] || continue
    replay "$f" "artifact"
done

echo ""
echo "=== [4] plaintext outputs of any crashing minimal case ==="
for f in "$W"/min/m*; do
    b=$(basename "$f")
    if grep -qE "division by zero|FPE|AddressSanitizer" "$W/asan_min_${b}.log" 2>/dev/null; then
        echo "--- $b INPUT=$(cat "$f") ---"
        head -c 260 "$W/plain_min_${b}.log" | tr '\n' ' '; echo
    fi
done
echo "DONE $W"
