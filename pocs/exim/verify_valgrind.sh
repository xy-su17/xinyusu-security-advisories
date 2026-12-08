#!/bin/bash
# ---------------------------------------------------------------------------
# Valgrind verification: observe the logical use-after-free in a REAL Exim daemon
# with Valgrind/memcheck, using the non-sanitizer binary (exim-plain).
#
# Why ASan could not see it (rounds 7 & 8)
#   Exim's store is an arena. internal_store_reset() only rewinds
#   pp->next_yield; it does NOT free the current block. A stale $1 pointing
#   into that block stays addressable, so ASan reports nothing.
#
# Why Valgrind CAN see it
#   store.c:889 executes
#       VALGRIND_MAKE_MEM_NOACCESS(ptr, newlength)
#   on the whole rewound region. memcheck marks those bytes unaddressable.
#   A later ACL expansion of the stale global $1 must then produce
#   "Invalid read of size N" (or an uninitialised-value report if the arena
#   was re-handed-out by store_get with MAKE_MEM_UNDEFINED).  Blocks that WERE
#   really free()d are additionally caught as use-after-free by memcheck.
#
# Controls
#   * CONTROL session uses a well-formed =?UTF-8?Q?...?= Subject: no failed
#     expansion, no leaked $1. Valgrind must show no state-pollution-shaped report.
#   * HOSTILE session uses =?ZZZINVALID?Q?...?= : iconv_open fails, the
#     syntactically valid ACL expression goes to EXPAND_FAILED and leaves a
#     large $1 behind; RSET crosses the message boundary.
#   * All traffic is local (127.0.0.1) against a locally built binary.
#
# NOTE: no --error-exitcode. OpenSSL startup noise would kill the daemon
# before it ever listens (same lesson as round 3).
#
# IMPORTANT (round-8 rerun): the stock config enables TLS, and OpenSSL's
# tls_openssl_init() makes memcheck emit >10,000,000 "uninitialised value"
# reports. Valgrind then prints "More than 10000000 total errors detected.
# I'm not reporting any more" and TRUNCATES all subsequent reports -- which
# is exactly where our state-pollution finding would appear.  We therefore disable
# undefined-value errors (--undef-value-errors=no) and lift the error limit
# (--error-limit=no).  This does NOT weaken the target signal: the NOACCESS
# annotation and real free() produce "Invalid read of size N", which is an
# ADDRESSABILITY error and is still fully reported.  Track-origins is dropped
# because it only applies to undefined-value errors.
# ---------------------------------------------------------------------------
set -u
W=/tmp/exim_r8_vg
EX=WORK/exim-builds/exim-plain
SRC=/tmp/exim_r8/configure
PORT=2534
EV=$W/evidence_valgrind.txt

rm -rf "$W"
mkdir -p "$W/vg" "$W/logs" "$W/spool" "$W/spool/log" "$W/spool/db" \
         "$W/spool/input" "$W/spool/msglog"
chmod -R 777 "$W"
: > "$EV"
log(){ echo "$*" | tee -a "$EV"; }

log "=== State pollution / Valgrind real-daemon logical UAF  $(date -Iseconds) ==="
log "binary=$EX size=$(stat -c%s "$EX")"
log "asan_symbols=$(nm -D "$EX" 2>/dev/null | grep -c __asan) (must be 0)"

echo "=== [1/7] verify Valgrind client requests are compiled in ==="
# On x86-64 a VALGRIND_* client request is a distinctive chain of rol
# instructions. Confirm internal_store_reset() contains them.
RESET_ADDR=$(nm "$EX" 2>/dev/null | awk '/ internal_store_reset$/{print $1}')
log "internal_store_reset addr=0x$RESET_ADDR"
objdump -d --start-address=0x"$RESET_ADDR" --stop-address=$((0x$RESET_ADDR + 900)) "$EX" 2>/dev/null \
  | grep -cE "\brol\b" | tee -a "$EV" | xargs -I{} echo "rol_insns_in_store_reset={}"

echo "=== [2/7] derive config from round-8 config ==="
python3 - "$SRC" "$W/configure" "$W" <<'PY'
import sys
src, out, W = sys.argv[1], sys.argv[2], sys.argv[3]
t = open(src, errors="replace").read()
t = t.replace("spool_directory = /tmp/exim_r8/spool", "spool_directory = " + W + "/spool")
t = t.replace("log_file_path = /tmp/exim_r8/logs/%slog", "log_file_path = " + W + "/logs/%slog")
open(out, "w").write(t)
PY
chmod 644 "$W/configure"
grep -n "acl_smtp_mail\|acl_check_mail:\|WB_R8\|acl_m_trigger\|spool_directory\|log_file_path" "$W/configure" | head -12 | tee -a "$EV"

echo "=== [3/7] config syntax check ==="
"$EX" -C "$W/configure" -bV > "$W/bV.log" 2>&1
echo "BV_RC=$?" | tee -a "$EV"
tail -n 4 "$W/bV.log" | tee -a "$EV"

echo "=== [4/7] start REAL daemon under Valgrind memcheck ==="
# -bdf forks the listener and the parent exits; --trace-children=yes keeps
# tracking the child. Probe the port instead of watching the original PID.
valgrind --tool=memcheck --undef-value-errors=no --error-limit=no \
         --trace-children=yes --num-callers=40 \
         --log-file="$W/vg/vg.%p.log" \
         "$EX" -C "$W/configure" -bdf -oX "127.0.0.1.$PORT" \
         > "$W/logs/daemon_vg.stdout" 2>&1 &
VGPID=$!
log "VALGRIND_WRAPPER_PID=$VGPID PORT=$PORT"
python3 - "$PORT" <<'PY' | tee -a "$EV"
import socket, time, sys
PORT = int(sys.argv[1])
for i in range(240):
    try:
        s = socket.create_connection(("127.0.0.1", PORT), timeout=2)
        s.close()
        print("PORT_READY after %ds" % i)
        break
    except Exception:
        time.sleep(1)
else:
    print("PORT_NOT_READY")
PY
grep -q "PORT_READY" "$EV" || { log "ABORT: daemon never listened"; tail -30 "$W/logs/daemon_vg.stdout"; exit 1; }

echo "=== [5/7] SMTP sessions: CONTROL then HOSTILE, each crossing RSET ==="
python3 - "$PORT" "$W/smtp.log" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
log = open(sys.argv[2], "w")
def rec(tag, v):
    log.write(tag + ": " + repr(v) + "\n"); log.flush()

def make_subject(nbytes, hostile):
    word = "=?ZZZINVALID?Q?abc?=" if hostile else "=?UTF-8?Q?abc?="
    body = "A" * nbytes
    first = word + " " + body[:800]
    rest = body[800:]
    lines = ["Subject: " + first]
    for i in range(0, len(rest), 900):
        lines.append(" " + rest[i:i+900])
    return ("\r\n".join(lines) + "\r\n").encode()

def session(subj, tag):
    try:
        s = socket.create_connection(("127.0.0.1", port), 30)
        s.settimeout(180)          # memcheck is ~30-50x slower
        f = s.makefile("rb")
        def resp():
            o = []
            while True:
                l = f.readline()
                if not l: break
                t = l.decode(errors="replace").rstrip("\r\n"); o.append(t)
                if len(t) >= 4 and t[3] == " ": break
            return o
        def cmd(c):
            s.sendall((c + "\r\n").encode())
            r = resp(); rec(tag + " C " + c, r[:1]); return r
        # The stock test config sets `hosts_proxy = 127.0.0.1`, i.e. PROXY
        # negotiation is MANDATORY. The PROXY header MUST be the FIRST bytes
        # on the connection, BEFORE reading the greeting. Verified by
        # verify_exim_proxy_order.sh: PROXY_FIRST -> 250 EHLO, GREET_FIRST ->
        # "503 Command refused, required Proxy negotiation failed". Getting
        # this wrong makes the ACLs unreachable and turns a 0-error memcheck
        # run into a false negative.
        s.sendall(b"PROXY TCP4 127.0.0.1 127.0.0.1 12345 " +
                  str(port).encode() + b"\r\n")
        rec(tag + " GREET", resp())
        ehlo = cmd("EHLO r8vg")
        # Guard against a silent false negative: if PROXY negotiation failed,
        # every command returns 503 and no ACL is ever evaluated.
        if not any(x.startswith("250") or x.startswith("250-") for x in ehlo):
            rec(tag, "FATAL_INVALID_SESSION: EHLO did not succeed, ACLs unreachable")
            s.close()
            return
        rec(tag, "VALID_SESSION: EHLO succeeded, ACLs reachable")
        cmd("MAIL FROM:<vga@example.com>")   # acl_check_mail reads $1
        cmd("RCPT TO:<vgb@example.com>")
        cmd("DATA")
        s.sendall(subj +
                  b"From: <vga@example.com>\r\nTo: <vgb@example.com>\r\n"
                  b"\r\nbody\r\n.\r\n")
        rec(tag + " DATA", resp())
        # Cross the message boundary: smtp_reset() -> store_reset() ->
        # VALGRIND_MAKE_MEM_NOACCESS. Then acl_check_mail reads stale $1.
        cmd("RSET")
        cmd("MAIL FROM:<vgc@example.com>")
        cmd("RCPT TO:<vgd@example.com>")
        cmd("QUIT")
        s.close()
        rec(tag, "SESSION_COMPLETE")
    except Exception as e:
        rec(tag, "EXCEPTION " + repr(e))

print("### CONTROL: well-formed encoded word, 16 kB Subject")
session(make_subject(16000, False), "CTRL")
print("### HOSTILE: unsupported charset, 16 kB Subject")
session(make_subject(16000, True), "HOSTILE")
log.close()
PY
cat "$W/smtp.log" | tee -a "$EV"

echo "=== [6/7] Valgrind evidence ==="
if grep -q "FATAL_INVALID_SESSION" "$W/smtp.log"; then
  log "ABORT: SMTP session never reached the ACLs; memcheck result is NOT valid"
  exit 2
fi
if ! grep -q "VALID_SESSION" "$W/smtp.log"; then
  log "ABORT: no valid SMTP session recorded; memcheck result is NOT valid"
  exit 2
fi
log "SESSION_VALIDATED: ACLs were reached (guard passed)"
sleep 5
log "vg_log_count=$(ls "$W"/vg/vg.*.log 2>/dev/null | wc -l)"
ls -la "$W/vg" | tail -n 12 | tee -a "$EV"

log ""
log "--- ALL Invalid read / write / uninitialised lines ---"
grep -hnE "Invalid read of size|Invalid write of size|Conditional jump or move depends on uninitialised|Use of uninitialised value" \
   "$W"/vg/vg.*.log 2>/dev/null | sort | uniq -c | sort -rn | head -30 | tee -a "$EV"

log ""
log "--- STATE-POLLUTION-SHAPED reports (stack touches expand.c / store.c / rfc2047.c / acl.c) ---"
python3 - "$W/vg" <<'PY' | tee -a "$EV"
import glob, re, os, sys
files = sorted(glob.glob(os.path.join(sys.argv[1], "vg.*.log")))
hits = 0
pat = re.compile(r"(Invalid read of size|Invalid write of size|"
                 r"Conditional jump or move depends on uninitialised|"
                 r"Use of uninitialised value)")
for f in files:
    lines = open(f, errors="replace").read().splitlines()
    for i, l in enumerate(lines):
        if not pat.search(l):
            continue
        block = "\n".join(lines[i:i+45])
        if re.search(r"(expand\.c|store\.c|rfc2047\.c|acl\.c|string\.c|read_subs|"
                     r"expand_string_internal|string_catn|internal_store)", block):
            hits += 1
            print("=" * 70)
            print("FILE:", os.path.basename(f), "LINE:", i + 1)
            print(block[:2600])
if not hits:
    print("NO STATE-POLLUTION-SHAPED VALGRIND REPORT FOUND")
print("TOTAL_E07_SHAPED_BLOCKS=%d" % hits)
PY

log ""
log "--- ERROR SUMMARY ---"
grep -h "ERROR SUMMARY" "$W"/vg/vg.*.log 2>/dev/null | tee -a "$EV"

log ""
log "--- daemon mainlog probes (state pollution must still be present) ---"
grep "WB_R8\|failed to expand" "$W/logs/mainlog" 2>/dev/null | tail -12 | tee -a "$EV"

echo "=== [7/7] cleanup ==="
# Kill only the daemon bound to our private port; never pkill -f (would match
# this SSH command line itself).
pids=$(ps -eo pid,args | awk -v p="$PORT" '/[v]algrind|[e]xim-plain/ && $0 ~ ("-oX .*" p) {print $1}')
for p in $pids; do kill -9 "$p" 2>/dev/null && echo "killed $p"; done
kill "$VGPID" 2>/dev/null
log "DONE $(date -Iseconds)  evidence=$EV"
