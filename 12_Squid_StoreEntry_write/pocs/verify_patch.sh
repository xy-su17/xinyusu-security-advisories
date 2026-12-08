#!/bin/bash
# Controlled patch A/B for the Squid 7.8 Content-Range offset overflow.
#
# 1. Save the pristine source.
# 2. Add an upper-bound check in httpHdrContRangeParseInit().
# 3. Incrementally rebuild the ASan binary, keep a copy as squid-patched.
# 4. Replay the full A/B matrix against the patched binary.
# 5. Restore the pristine source and rebuild, so the research tree is clean.
set -u
SRC=WORK/squid/squid-7.8/src/HttpHdrContRange.cc
BAK=WORK/squid/HttpHdrContRange.cc.pristine
B=WORK/squid/build-asan
SQ=$B/src/squid
PATCHED=WORK/squid/build-asan/src/squid-patched
AB=WORK/poc/verify_squid_conrange_ab.sh
L=WORK/squid/patch_verify.log

: > "$L"
if [ ! -f "$BAK" ]; then
    cp "$SRC" "$BAK"
fi
cp "$BAK" "$SRC"   # always start from pristine

python3 - <<'PYEOF'
p = "WORK/squid/squid-7.8/src/HttpHdrContRange.cc"
s = open(p).read()
needle = """    // reject unsatisfied-range and such; we only use well-defined ranges today
    if (!known_spec(range->spec.offset) || !known_spec(range->spec.length)) {
        debugs(68, 2, "unwanted content-range-spec near: '" << str << "'");
        return 0;
    }
"""
insert = needle + """
    // WB-SQ01-FIX: StoreEntry::write() adds the reply header size to
    // spec.offset and downstream range math adds further deltas. Reject
    // offsets near INT64_MAX so none of those additions can overflow.
    if (range->spec.offset > std::numeric_limits<int64_t>::max() - 65536) {
        debugs(68, 2, "unsupported (content offset too large) content-range-spec near: '" << str << "'");
        return 0;
    }
"""
if "WB-SQ01-FIX" in s:
    print("ALREADY_PATCHED")
elif needle not in s:
    print("NEEDLE_NOT_FOUND")
    raise SystemExit(2)
else:
    open(p, "w").write(s.replace(needle, insert, 1))
    print("PATCH_APPLIED")
PYEOF
patch_rc=$?
echo "PATCH_RC=$patch_rc" >> "$L"
if [ "$patch_rc" -ne 0 ]; then
    echo "PATCH_FAILED" >> "$L"
    exit 2
fi
grep -n -A8 "WB-SQ01-FIX" "$SRC" >> "$L"

echo "=== incremental build (patched) ===" >> "$L"
(cd "$B" && make -j"$(nproc)") >> "$L" 2>&1
mk=$?
echo "MAKE_RC=$mk" >> "$L"
if [ "$mk" -ne 0 ]; then
    tail -30 "$L"
    cp "$BAK" "$SRC"
    exit 3
fi
cp "$SQ" "$PATCHED"
echo "PATCHED_BINARY=$PATCHED size=$(stat -c %s "$PATCHED")" >> "$L"

echo "=== A/B on patched binary ===" >> "$L"
timeout 420 bash "$AB" "$PATCHED" WORK/squid-cr/ab_patched.txt \
    >> "$L" 2>&1
grep '^RESULT=' WORK/squid-cr/ab_patched.txt >> "$L"

echo "=== restore pristine source ===" >> "$L"
cp "$BAK" "$SRC"
(cd "$B" && make -j"$(nproc)") >> "$L" 2>&1
echo "RESTORE_MAKE_RC=$?" >> "$L"

echo "=== FINAL ===" >> "$L"
grep -E "PATCH_RC|MAKE_RC|RESTORE_MAKE_RC|^RESULT=" "$L" | tail -40
