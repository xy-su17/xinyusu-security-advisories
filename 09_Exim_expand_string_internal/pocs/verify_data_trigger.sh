#!/bin/bash
# ---------------------------------------------------------------------------
# Verification: does a DATA-TRIGGERED expansion failure leave global $n state
# behind in a STOCK Exim binary?
#
# An earlier run proved the leak only with a MALFORMED expansion string (a missing
# closing brace), which would have to appear in administrator configuration.
# Here the expansion string is syntactically PERFECT.  The failure is caused
# purely by data: ${rfc2047d:...} calls rfc2047_decode() with the default
# headers_charset "ISO-8859-1"; an RFC 2047 word naming an unsupported
# charset makes iconv_open() fail, sets *error, and expand.c:8132 executes
# `goto EXPAND_FAILED`.  That data can arrive in an unauthenticated message
# header (Subject:, From:, ...) via $h_* or ${rfc2047d:$h_subject:}.
#
# Method: `exim-asan -be` keeps one process across input lines.  Line 1 is
# the candidate expansion, lines 2-6 probe $1/$2/$item/$value/$0.
# ---------------------------------------------------------------------------
set -u
EX=WORK/exim-builds/exim-asan
CFG=WORK/exim_proxy_poc/configure
W=WORK/exim-fuzz/e07_data_trigger
rm -rf "$W"; mkdir -p "$W"

export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1:allocator_may_return_null=1
export UBSAN_OPTIONS=halt_on_error=0:print_stacktrace=0

python3 - "$W" <<'PY'
import sys, os
W = sys.argv[1]
BAD  = "=?ZZZINVALID?Q?abc?="   # unsupported charset -> iconv_open() fails
GOOD = "=?UTF-8?Q?abc?="        # supported charset  -> success

cases = [
 ("ctl_ok_if",       "${if match{abcdef}{(a)(b)}{Y}{N}}"),
 ("ctl_ok_rfc",      "${if match{abcdef}{(a)(b)}{${rfc2047d:%s}}{N}}" % GOOD),
 ("fail_plain_rfc",  "${rfc2047d:%s}" % BAD),
 ("fail_nested_rfc", "${if match{abcdef}{(a)(b)}{${rfc2047d:%s}}{N}}" % BAD),
 ("fail_nested_sg",  "${sg{abcdef}{(a)(b)}{${rfc2047d:%s}}}" % BAD),
 ("fail_map",        "${map{a:b}{${rfc2047d:%s}}}" % BAD),
]
probes = ["$1", "$2", "$item", "$value", "$0"]
for name, a in cases:
    with open(os.path.join(W, name), "w") as f:
        f.write(a + "\n" + "\n".join(probes) + "\n")
    print("case %-18s %s" % (name, a))
PY

echo ""
echo "=== exim-asan -be : default config, headers_charset=ISO-8859-1 ==="
for f in "$W"/ctl_* "$W"/fail_*; do
  [ -f "$f" ] || continue
  b=$(basename "$f")
  timeout 20 "$EX" -C "$CFG" -be < "$f" > "$W/out_$b" 2>&1
  rc=$?
  printf -- "--- %-18s RC=%-4s ---\n" "$b" "$rc"
  sed -n '1,6p' "$W/out_$b" | sed 's/^/    /'
done

echo ""
echo "=== SUMMARY : probe lines only (line 2 onward) ==="
for f in "$W"/ctl_* "$W"/fail_*; do
  [ -f "$f" ] || continue
  b=$(basename "$f")
  printf "%-18s | %s\n" "$b" \
    "$(tail -n +2 "$W/out_$b" | head -5 | tr '\n' '|' | cut -c1-160)"
done
echo "DONE $W"
