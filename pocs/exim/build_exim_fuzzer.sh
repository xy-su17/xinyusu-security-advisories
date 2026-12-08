#!/bin/bash
# ---------------------------------------------------------------------------
# Build an in-process libFuzzer harness for Exim 4.100.1 expand_string().
#
# Strategy:
#   * Rebuild the whole Exim object set with
#       -fsanitize=fuzzer-no-link,address,undefined
#     using the same "cc wrapper on PATH" trick the project's OS makefiles
#     require (they hard-assign CC=cc).
#   * The only linked object defining main() is exim.o. Rename that symbol
#     with objcopy so libFuzzer can supply its own main().
#   * Link harness.o + the exact official object/library list.
#
# Nothing here touches the network or any host other than this one.
# ---------------------------------------------------------------------------
set -u
SRC=SRC/newtargets/exim-4.100.1
FUZZ=WORK/exim-fuzz
BIN=WORK/bin-fuzz
LOG=WORK/logs
OUT=WORK/exim-builds
POC=WORK/poc

mkdir -p "$BIN" "$LOG" "$OUT" "$FUZZ/harness" "$FUZZ/seeds" "$FUZZ/corpus" "$FUZZ/artifacts"

echo "=== [1/6] cc wrapper ==="
cat > "$BIN/cc" <<'EOF'
#!/bin/sh
exec clang -g -O1 -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer "$@"
EOF
chmod +x "$BIN/cc"
cat "$BIN/cc"

echo "=== [2/6] fresh source copy (leave existing builds untouched) ==="
rm -rf "$FUZZ/src"
cp -a "$SRC" "$FUZZ/src"
D=$FUZZ/src
rm -rf "$D"/build-*
# Reuse the known-good Local/Makefile, redirect install paths into our sandbox.
sed -i 's|^BIN_DIRECTORY=.*|BIN_DIRECTORY=WORK/exim-fuzz/install/bin|' "$D/Local/Makefile"
sed -i 's|^CONFIGURE_FILE=.*|CONFIGURE_FILE=WORK/exim-fuzz/install/configure|' "$D/Local/Makefile"
mkdir -p "$FUZZ/install/bin"

echo "=== [3/6] full instrumented rebuild ==="
cd "$D" || exit 1
PATH="$BIN:$PATH" make -j4 -k > "$LOG/exim_fuzz_build.log" 2>&1
RC=$?
echo "MAKE_RC=$RC (final exim link may fail; only .o files matter)"
B=$(echo "$D"/build-* | awk '{print $1}')
echo "BUILDDIR=$B"
echo "OBJ_COUNT=$(find "$B" -maxdepth 1 -name '*.o' | wc -l)"
echo "--- build log tail ---"
tail -n 18 "$LOG/exim_fuzz_build.log"

echo "=== [4/6] compile harness + neutralise exim.o main ==="
objcopy --redefine-sym main=exim_disabled_main "$B/exim.o" "$B/exim_nomain.o" || exit 1
echo "renamed main:"; nm "$B/exim_nomain.o" | grep -E " T (main|exim_disabled_main)" | head

clang -g -O1 -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer \
      -I"$B" -I"$D/src" \
      -c "$POC/exim_expand_harness.c" -o "$B/wb_harness.o" \
      > "$LOG/exim_harness_cc.log" 2>&1
echo "HARNESS_CC_RC=$?"
tail -n 25 "$LOG/exim_harness_cc.log"

echo "=== [5/6] derive official object/library list, then link fuzzer ==="
python3 - <<'PY' > "$FUZZ/link_args.txt"
import re, subprocess, os
D = "WORK/exim-fuzz/src"
B = subprocess.check_output("echo %s/build-*" % D, shell=True, text=True).split()[0]
out = subprocess.run(["make", "-n"], cwd=D, capture_output=True, text=True).stdout
# join backslash continuations, find the "cc -o exim" command
joined = out.replace("\\\n", " ")
cmd = None
for line in joined.splitlines():
    if re.match(r"^cc -o exim\s", line.strip()):
        cmd = line.strip(); break
if cmd is None:
    raise SystemExit("LINK_LINE_NOT_FOUND")
toks = cmd.split()[3:]           # drop: cc -o exim  (keep acl.o, the first object)
objs, libs = [], []
for t in toks:
    if t.endswith(".o"):
        objs.append(os.path.join(B, "exim_nomain.o" if t == "exim.o" else t))
    elif t.endswith(".a"):
        objs.append(os.path.join(B, t))
    elif t.startswith("-l") or t.startswith("-L") or t.startswith("-Wl,"):
        libs.append(t)
# supplement with libs seen via ldd but possibly omitted on the dry-run line
for extra in ["-lresolv", "-lcrypt", "-lm", "-ldb", "-lssl", "-lcrypto",
              "-lpcre2-8", "-ldl", "-lpthread"]:
    if extra not in libs:
        libs.append(extra)
print(" ".join(objs + libs))
PY
LINK_ARGS=$(cat "$FUZZ/link_args.txt")
echo "OBJ/LIB tokens: $(echo "$LINK_ARGS" | wc -w)"

clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer \
      "$B/wb_harness.o" $LINK_ARGS \
      -o "$OUT/exim_expand_fuzzer" > "$LOG/exim_fuzz_link.log" 2>&1
echo "LINK_RC=$?"
tail -n 30 "$LOG/exim_fuzz_link.log"

echo "=== [6/6] verify ==="
if [ -x "$OUT/exim_expand_fuzzer" ]; then
  ls -la "$OUT/exim_expand_fuzzer"
  nm "$OUT/exim_expand_fuzzer" | grep -c " T LLVMFuzzerTestOneInput"
  echo BUILD_FUZZ_OK
else
  echo BUILD_FUZZ_FAIL
fi
echo DONE
