#!/bin/bash
# ---------------------------------------------------------------------------
# Round-5 full re-classification of libFuzzer crash artifacts.
#
# Differences from v1:
#   * takes a stable SNAPSHOT of artifacts (the fuzz service is still running)
#   * keeps the artifact basename in the results (so a cluster can be replayed)
#   * records the first four in-binary frames and the printable input prefix
#   * prints every non-heap-buffer-overflow cluster explicitly, so new classes
#     (UAF / negative-size-param / FPE) cannot hide inside a count table
# ---------------------------------------------------------------------------
set -u
F=WORK/exim-fuzz
BIN=WORK/exim-builds/exim_expand_fuzzer_patched
W=$F/classify_v2
SNAP=$F/artifacts_snap

rm -rf "$W" "$SNAP"
mkdir -p "$W" "$SNAP"
cp "$F"/artifacts/crash-* "$SNAP"/ 2>/dev/null

export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1
export UBSAN_OPTIONS=halt_on_error=0:print_stacktrace=0

i=0
for f in "$SNAP"/crash-*; do
  [ -f "$f" ] || continue
  i=$((i+1))
  b=$(basename "$f")
  timeout 20 "$BIN" -runs=1 "$f" > "$W/$b.log" 2>&1
  printf '%s' "$?" > "$W/$b.rc"
done
echo "replayed=$i  snapshot=$(ls "$SNAP" | wc -l)"

python3 - "$W" "$SNAP" <<'PY'
import re, os, sys, glob, collections
W, SNAP = sys.argv[1], sys.argv[2]
rows = []
for rp in sorted(glob.glob(os.path.join(W, "*.rc"))):
    base = os.path.basename(rp)[:-3]
    txt = open(os.path.join(W, base + ".log"), errors="replace").read()
    rc = open(rp).read().strip()
    m = re.search(r"ERROR: AddressSanitizer: ([A-Za-z0-9_-]+)", txt)
    typ = m.group(1) if m else ("CLEAN" if rc == "0" else "OTHER")
    frames = re.findall(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+([^\s]+)", txt)
    sites = re.findall(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+\S+\s+([^\s:]+):(\d+)", txt)
    site = (os.path.basename(sites[0][0]) + ":" + sites[0][1]) if sites else "-"
    sm = re.search(r"SUMMARY: AddressSanitizer:.*", txt)
    summ = sm.group(0)[:200] if sm else ""
    inp = open(os.path.join(SNAP, base), "rb").read(160)
    show = "".join(chr(c) if 32 <= c < 127 else "." for c in inp)
    rows.append(dict(base=base, rc=rc, typ=typ,
                     top=frames[0] if frames else "-", site=site,
                     frames=",".join(frames[:4]), inp=show, summ=summ))

with open(os.path.join(W, "summary.tsv"), "w") as o:
    o.write("artifact\trc\ttype\ttop_frame\tsite\tframes\tinput\tSUMMARY\n")
    for r in rows:
        o.write("\t".join([r["base"], r["rc"], r["typ"], r["top"],
                           r["site"], r["frames"], r["inp"], r["summ"]]) + "\n")

c = collections.Counter((r["typ"], r["top"], r["site"]) for r in rows)
print("=== GROUPED (type | top frame | site) ===")
for k, v in c.most_common():
    print("%4d | %-26s | %-34s | %s" % (v, k[0], k[1], k[2]))

print("=== NEW / NON-ROUTINE CLUSTERS ===")
for r in rows:
    if r["typ"] not in ("heap-buffer-overflow", "global-buffer-overflow", "CLEAN"):
        print("%s rc=%s %-24s frames=%s" % (r["base"][:22], r["rc"], r["typ"], r["frames"]))
        print("    site=%s  input=%s" % (r["site"], r["inp"][:110]))
        print("    %s" % r["summ"][:170])

print("=== heap-buffer-overflow sites ===")
h = collections.Counter((r["top"], r["site"], r["frames"]) for r in rows
                        if r["typ"] == "heap-buffer-overflow")
for k, v in h.most_common():
    print("%4d | %s | %s | %s" % (v, k[0], k[1], k[2]))
PY
