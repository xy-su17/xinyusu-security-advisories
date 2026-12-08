#!/bin/bash
# ---------------------------------------------------------------------------
# Long-running parallel fuzz of Exim 4.100.1 expand_string().
#
#   * -fork=3 gives 3 isolated workers (a crash in one cannot poison the
#     corpus of the others) while sharing the merged corpus directory.
#   * detect_leaks=0: Exim's global stores intentionally live for process
#     lifetime; LSan would report them as leaks and mask real findings.
#   * UBSan halt_on_error=0: integer wraparound inside ${eval:} is by design;
#     we still grep the log for "runtime error" separately.
#   * ASan remains fatal -> any OOB read/write, UAF or overflow aborts and is
#     written to artifacts/.
# ---------------------------------------------------------------------------
set -u
F=WORK/exim-fuzz
# Default to the patched binary: the one-line memcpy->memmove fix removes the
# a known `string_catn()` overlap UB so the fuzzer can explore deeper instead of aborting
# on the same report repeatedly. Pass the unpatched path as $2 to reproduce.
BIN=${2:-WORK/exim-builds/exim_expand_fuzzer_patched}
mkdir -p "$F/out" "$F/logs" "$F/artifacts"

# libFuzzer dictionary: expansion operators and structural tokens.
cat > "$F/exim.dict" <<'EOF'
"${if"
"${eval:"
"eq{"
"match{"
"and{{"
"or{{"
"def:"
"${sg{"
"${tr{"
"${substr_"
"${extract{"
"${lookup{"
"lsearch{"
"partial-lsearch{"
"${map{"
"${filter{"
"${reduce{"
"${sort{"
"${length:"
"${lc:"
"${uc:"
"${md5:"
"${sha1:"
"${sha256:"
"${base64:"
"${base64d:"
"${quote:"
"${escape:"
"${hmac{"
"${prx{"
"${listnamed:"
"${listextract{"
"${listcount:"
"${time:"
"${sprintf{"
"${hexdump:"
"${hex:"
"${str2b64:"
"$local_part"
"$domain"
"$sender_address"
"$recipients"
"$message_id"
"$acl_m0"
"$acl_c0"
"$1"
"$2"
"$0"
"$value"
"$item"
"}{"
"}{$"
"}}"
"}else{"
"{"
"}"
"\\"
"$$"
"%s"
"%n"
"%99999999d"
"999999999999999999"
"9223372036854775807"
"-9223372036854775808"
"2147483647"
"0x7fffffffffffffff"
"-1"
"2147483647_2147483647"
EOF

export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1:allocator_may_return_null=1
export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=0

cd "$F" || exit 1
"$BIN" \
  -max_total_time=${1:-1800} \
  -max_len=4096 -timeout=10 -rss_limit_mb=4096 \
  -dict="$F/exim.dict" \
  -artifact_prefix="$F/artifacts/" \
  -fork=3 -ignore_ooms=1 -ignore_timeouts=1 -ignore_crashes=1 \
  -print_final_stats=1 \
  "$F/out" "$F/corpus" \
  > "$F/logs/fuzz_v2_patched.log" 2>&1

echo "FUZZ_EXIT=$? $(date '+%F %T %Z')" >> "$F/logs/fuzz.log"
