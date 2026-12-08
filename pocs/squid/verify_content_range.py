#!/usr/bin/env python3
"""Strict single-case A/B verifier for the Squid 7.8 Content-Range defect.

Each invocation starts a fresh Squid process and a fully controlled local
origin, sends exactly one proxy request, and records whether the real binary
survives. This is deliberately per-case (rather than in-process) so that a
fatal assertion cannot be hidden by a shared daemon.

Usage:
  verify_squid_conrange.py --label <tag> --content-range <value>
                           [--squid /path/to/squid] [--port N]
"""
import argparse
import os
import shutil
import socket
import subprocess
import threading
import time

W = "WORK/squid-cr"
DEFAULT_SQ = "WORK/squid/build-asan/src/squid"
MIME_SRC = "WORK/squid/squid-7.8/src/mime.conf.default"
UNLINKD = "WORK/squid/install-asan/libexec/unlinkd"


def log(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def wait_port(port, timeout=15.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), 0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.12)
    return False


class Origin:
    def __init__(self, port, payload):
        self.payload = payload
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(16)
        self.sock.settimeout(0.4)
        self.stop = threading.Event()
        self.requests = 0
        self.th = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self.th.start()

    def _loop(self):
        while not self.stop.is_set():
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        c.settimeout(3.0)
        try:
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                chunk = c.recv(4096)
                if not chunk:
                    break
                buf += chunk
            self.requests += 1
            c.sendall(self.payload)
        except Exception:
            pass
        finally:
            try:
                c.close()
            except Exception:
                pass

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True)
    ap.add_argument("--content-range", required=True)
    ap.add_argument("--squid", default=DEFAULT_SQ)
    ap.add_argument("--unlinkd", default=UNLINKD)
    ap.add_argument("--port", type=int, default=3130)
    ap.add_argument("--origin-port", type=int, default=8090)
    ap.add_argument("--status", default="206 Partial Content")
    ap.add_argument("--cache-default", action="store_true",
                    help="omit 'cache deny all' to test the default caching policy")
    a = ap.parse_args()

    os.makedirs(W + "/spool", exist_ok=True)
    os.makedirs(W + "/asan", exist_ok=True)
    for p in (W, W + "/spool", W + "/asan"):
        os.chmod(p, 0o777)
    for f in os.listdir(W + "/asan"):
        try:
            os.unlink(W + "/asan/" + f)
        except OSError:
            pass

    mime = W + "/mime.conf"
    shutil.copyfile(MIME_SRC, mime)
    os.chmod(mime, 0o644)

    conf = W + "/squid.conf"
    cache_line = "" if a.cache_default else "cache deny all\n"
    conf_text = """\
http_port 127.0.0.1:{port}
mime_table {mime}
unlinkd_program {unlinkd}
visible_hostname wbcr
cache_mgr admin@wbcr
acl localnet src 127.0.0.1/32
acl Safe_ports port {port} {origin}
acl CONNECT method CONNECT
http_access deny !Safe_ports
http_access allow localnet
http_access deny all
{cache}access_log none
cache_store_log none
cache_log {w}/cache.log
pid_filename {w}/squid.pid
coredump_dir {w}/spool
shutdown_lifetime 1 second
""".format(port=a.port, origin=a.origin_port, mime=mime,
           unlinkd=a.unlinkd, w=W, cache=cache_line)
    with open(conf, "w") as fh:
        fh.write(conf_text)

    body = b"ABCD"
    if a.content_range == "-":
        resp = ("HTTP/1.1 %s\r\n"
                "Content-Type: text/plain\r\n"
                "Connection: close\r\n"
                "Content-Length: %d\r\n\r\n" %
                (a.status, len(body))).encode() + body
    else:
        resp = ("HTTP/1.1 %s\r\n"
                "Content-Range: %s\r\n"
                "Content-Type: text/plain\r\n"
                "Connection: close\r\n"
                "Content-Length: %d\r\n\r\n" %
                (a.status, a.content_range, len(body))).encode() + body

    origin = Origin(a.origin_port, resp)
    origin.start()

    slog_path = "%s/%s.squid.log" % (W, a.label)
    slog = open(slog_path, "wb")
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = ("detect_leaks=0:abort_on_error=1:symbolize=1:"
                           "allocator_may_return_null=1:log_path=" + W + "/asan/a")
    env["UBSAN_OPTIONS"] = ("print_stacktrace=1:halt_on_error=0:"
                            "log_path=" + W + "/asan/u")

    sq = subprocess.Popen([a.squid, "-f", conf, "-N", "-d", "1"],
                          stdout=slog, stderr=subprocess.STDOUT, env=env)
    if not wait_port(a.port):
        log("FATAL: squid never listened on %d" % a.port)
        sq.kill()
        origin.close()
        slog.close()
        print("RESULT=SETUP_FAILED label=%s" % a.label, flush=True)
        return 0

    req = ("GET http://127.0.0.1:%d/r/0 HTTP/1.1\r\n"
           "Host: 127.0.0.1\r\n"
           "Connection: close\r\n\r\n" % a.origin_port).encode()
    first = b""
    try:
        s = socket.create_connection(("127.0.0.1", a.port), 2.0)
        s.settimeout(2.0)
        s.sendall(req)
        out = b""
        while len(out) < 262144:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            out += chunk
        first = out.split(b"\r\n", 1)[0][:120]
        s.close()
    except Exception:
        pass

    time.sleep(1.0)
    rc = sq.poll()
    alive = rc is None
    if alive:
        sq.terminate()
        try:
            sq.wait(timeout=5)
        except subprocess.TimeoutExpired:
            sq.kill()
    final_rc = sq.poll()
    origin.close()
    slog.flush()
    slog.close()

    raw = open(slog_path, "rb").read().decode("utf-8", "replace")
    asserts = [ln.strip() for ln in raw.splitlines()
               if "assertion failed" in ln or "FATAL:" in ln]
    ub = [ln.strip() for ln in raw.splitlines() if "runtime error:" in ln]
    asan_logs = sorted(os.listdir(W + "/asan"))
    ub_files = [f for f in asan_logs if "signed integer overflow" in
                open(W + "/asan/" + f, "rb").read().decode("utf-8", "replace")]

    verdict = "PROCESS_TERMINATED" if not alive else "SURVIVED"
    log("http_first_line=%r alive=%s rc=%s" % (first, alive, final_rc))
    for ln in asserts[:4]:
        log("LOG> " + ln[:190])
    for ln in ub[:2]:
        log("UB> " + ln[:190])

    print("RESULT=%s label=%s rc=%s alive=%s assertions=%d ubsan_files=%d "
          "origin_requests=%d http=%r" %
          (verdict, a.label, final_rc, alive, len(asserts), len(ub_files),
           origin.requests, first), flush=True)
    return 0


if __name__ == "__main__":
    main()
