#!/bin/bash
# Strict A/B matrix for the Squid 7.8 Content-Range integer-overflow finding.
# Usage: verify_squid_conrange_ab.sh [path/to/squid] [result_file]
set -u
PY=WORK/poc/verify_squid_conrange.py
SQ=${1:-WORK/squid/build-asan/src/squid}
R=${2:-WORK/squid-cr/ab_results.txt}
mkdir -p WORK/squid-cr
: > "$R"

run() {
    label=$1
    cr=$2
    status=${3:-206 Partial Content}
    echo "===== CASE $label :: CR=[$cr] STATUS=[$status] =====" >> "$R"
    timeout 70 python3 "$PY" --label "$label" --content-range "$cr" \
        --status "$status" --squid "$SQ" >> "$R" 2>&1
}

# A. no Content-Range at all, ordinary 200 response
run control_no_cr "-" "200 OK"
# B. well-formed 206 with a small range
run control_small_206 "bytes 0-3/4"
run control_mid_206 "bytes 100-103/1000"
# C. the exact value 7.8's patch rejects (last_pos == INT64_MAX)
run patched_int64max "bytes 0-9223372036854775807/9223372036854775807"
# D. last_pos = INT64_MAX-1 -- the patch lets this through
run triggered_max_minus_1 "bytes 9223372036854775806-9223372036854775806/9223372036854775807"
# E. boundary scan around hdr_sz (~152 bytes)
run boundary_m2 "bytes 9223372036854775805-9223372036854775805/9223372036854775807"
run boundary_m50 "bytes 9223372036854775757-9223372036854775757/9223372036854775807"
run boundary_m151 "bytes 9223372036854775656-9223372036854775656/9223372036854775807"
run boundary_m152 "bytes 9223372036854775655-9223372036854775655/9223372036854775807"
run boundary_m200 "bytes 9223372036854775607-9223372036854775607/9223372036854775807"
run boundary_m1000 "bytes 9223372036854774807-9223372036854774807/9223372036854775807"
# F. a 206 whose offset is large but whose last-pos is small (should be rejected)
run invalid_last_lt_first "bytes 9223372036854775806-0/9223372036854775807"

echo "=== VERDICT SUMMARY ===" >> "$R"
grep '^RESULT=' "$R" >> "$R"
cat "$R"
