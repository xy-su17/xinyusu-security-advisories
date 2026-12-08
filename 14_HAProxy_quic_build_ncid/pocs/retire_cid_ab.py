#!/usr/bin/env python3
"""A/B runner for HAProxy retired-CID UAF candidate (round 31).

Runs one HAProxy binary at a time against a local HTTP backend and a patched
ngtcp2 gtlsclient that enqueues RETIRE_CONNECTION_ID seq 1 and seq 2 in one
handshake-confirmed write opportunity.
"""

import argparse
import json
import os
import re
import subprocess
import time
from pathlib import Path

BASE = Path("WORK/work/r31")
CERT = Path("/tmp/hpx_probe/haproxy.pem")
CLIENT = BASE / "ngtcp2-0.12.1/examples/gtlsclient"
LIBDIRS = (
    str(BASE / "ngtcp2-0.12.1/lib/.libs")
    + ":"
    + str(BASE / "ngtcp2-0.12.1/crypto/gnutls/.libs")
)


def config_text(case_dir: Path, h3_port: int, be_port: int) -> str:
    stats = case_dir / "stats.sock"
    return f"""global
    nbthread 1
    limited-quic
    maxconn 64
    tune.bufsize 2097152
    tune.maxrewrite 8192
    log stdout format raw local0 info
    stats socket {stats} level admin
    stats timeout 2s

defaults
    mode http
    log global
    option dontlog-normal
    timeout connect 2s
    timeout client  5s
    timeout server  5s
    timeout http-request 5s

frontend fe_h3
    bind quic4@127.0.0.1:{h3_port} ssl crt {CERT} alpn h3
    default_backend be

backend be
    mode http
    server s1 127.0.0.1:{be_port}
"""


def terminate(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3)


def run_case(name: str, binary: Path, h3_port: int, be_port: int,
             no_cache: bool, client_timeout: int) -> dict:
    case_dir = BASE / "results" / name
    case_dir.mkdir(parents=True, exist_ok=True)
    cfg = case_dir / "haproxy.cfg"
    cfg.write_text(config_text(case_dir, h3_port, be_port))
    hap_log = (case_dir / "haproxy.log").open("wb")
    be_log = (case_dir / "backend.log").open("wb")
    client_log = (case_dir / "client.log").open("wb")

    be = subprocess.Popen(
        ["python3", "-m", "http.server", str(be_port), "--bind", "127.0.0.1"],
        stdout=be_log, stderr=subprocess.STDOUT,
    )
    # Bounded readiness poll; no long sleeps.
    for _ in range(40):
        try:
            import socket
            with socket.create_connection(("127.0.0.1", be_port), timeout=0.2):
                break
        except OSError:
            if be.poll() is not None:
                break
            time.sleep(0.05)

    hap_cmd = [str(binary), "-db", "-d"]
    if no_cache:
        hap_cmd.append("-dMno-cache")
    hap_cmd += ["-f", str(cfg)]
    hap = subprocess.Popen(hap_cmd, stdout=hap_log, stderr=subprocess.STDOUT)

    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = LIBDIRS
    retire_seqs = os.environ.get("NGTCP2_DEBUG_RETIRE_SEQS", "1,4")
    env["NGTCP2_DEBUG_RETIRE_SEQS"] = retire_seqs
    client_cmd = [
        str(CLIENT),
        f"--timeout={client_timeout}s",
        "--exit-on-first-stream-close",
        "--no-http-dump",
        "127.0.0.1", str(h3_port), "https://localhost/",
    ]
    try:
        cp = subprocess.run(client_cmd, env=env, stdout=client_log,
                            stderr=subprocess.STDOUT, timeout=client_timeout + 6)
        client_rc = cp.returncode
    except subprocess.TimeoutExpired:
        client_rc = 124

    # Give HAProxy a short bounded window to emit deferred ASan reports.
    for _ in range(20):
        if hap.poll() is not None:
            break
        time.sleep(0.05)
    terminate(hap)
    terminate(be)
    hap_log.close()
    be_log.close()
    client_log.close()

    hap_text = (case_dir / "haproxy.log").read_text(errors="replace")
    cli_text = (case_dir / "client.log").read_text(errors="replace")

    retire_seqs = sorted(set(re.findall(
        r"RETIRE_CONNECTION_ID\(0x19\)\s+seq=(\d+)", cli_text)))
    new_cids = re.findall(r"NEW_CONNECTION_ID\(0x18\)[^\n]*?cid=0x([0-9a-fA-F]+)",
                          cli_text)
    dup_cids = sorted({c for c in new_cids if new_cids.count(c) > 1})
    asan = []
    if "ERROR: AddressSanitizer" in hap_text or "SUMMARY: AddressSanitizer" in hap_text:
        for line in hap_text.splitlines():
            if "AddressSanitizer" in line:
                asan.append(line)

    result = {
        "case": name,
        "binary": str(binary),
        "no_cache": no_cache,
        "retire_seqs_env": retire_seqs,
        "client_rc": client_rc,
        "haproxy_rc": hap.poll(),
        "debug_retire_queued": "DEBUG_RETIRE_SEQS: queued" in cli_text,
        "client_retire_seqs": retire_seqs,
        "client_new_cid_count": len(new_cids),
        "client_duplicate_new_cids": dup_cids,
        "asan_hits": asan,
        "logs": {
            "haproxy": str(case_dir / "haproxy.log"),
            "client": str(case_dir / "client.log"),
            "backend": str(case_dir / "backend.log"),
        },
    }
    (case_dir / "result.json").write_text(json.dumps(result, indent=2))
    return result


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pre", default=str(BASE.parent / "haproxy-3.4.7/haproxy"))
    ap.add_argument("--post", default=str(BASE / "haproxy-post/haproxy"))
    ap.add_argument("--h3-port", type=int, default=18443)
    ap.add_argument("--be-port", type=int, default=19080)
    ap.add_argument("--client-timeout", type=int, default=8)
    ap.add_argument("--only", choices=["pre-cache", "pre-nocache",
                                       "post-cache", "post-nocache"])
    args = ap.parse_args()

    cases = [
        ("pre-cache", Path(args.pre), False),
        ("pre-nocache", Path(args.pre), True),
        ("post-cache", Path(args.post), False),
        ("post-nocache", Path(args.post), True),
    ]
    if args.only:
        cases = [c for c in cases if c[0] == args.only]

    results = []
    for idx, (name, binary, no_cache) in enumerate(cases):
        if not binary.exists():
            print(json.dumps({"case": name, "error": f"missing binary {binary}"}))
            continue
        results.append(run_case(name, binary, args.h3_port + idx,
                                args.be_port + idx, no_cache,
                                args.client_timeout))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
