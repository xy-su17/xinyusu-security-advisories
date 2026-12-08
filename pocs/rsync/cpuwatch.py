#!/usr/bin/env python3
"""Sample per-PID CPU ticks of every rsync process for the duration of one
This case. Written to be started just before the client and SIGTERM'd just
after, so short-lived forked daemon children are still captured.

Output: JSON with per-PID peak CPU seconds and the aggregate across all
observed rsync PIDs. The daemon parent is idle and contributes ~0.
"""
import argparse
import glob
import json
import os
import signal
import time

HZ = os.sysconf("SC_CLK_TCK")
running = True
peak = {}
first = {}
cmds = {}


def snap():
    for path in glob.glob("/proc/[0-9]*/stat"):
        try:
            s = open(path).read()
            i = s.find("(")
            j = s.rfind(")")
            comm = s[i + 1:j]
            if not comm.startswith("rsync"):
                continue
            fields = s[j + 2:].split()
            ticks = int(fields[11]) + int(fields[12])   # utime + stime
            pid = int(s[:i].strip())
            if pid not in first:
                first[pid] = ticks
            if pid not in peak or ticks > peak[pid]:
                peak[pid] = ticks
            if pid not in cmds:
                try:
                    raw = open("/proc/%d/cmdline" % pid, "rb").read()
                    cmds[pid] = raw.replace(b"\x00", b" ").decode(
                        "utf-8", "replace")[:160]
                except OSError:
                    cmds[pid] = "?"
        except (OSError, ValueError, IndexError):
            pass


def stop(_sig, _frame):
    global running
    running = False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    signal.signal(signal.SIGTERM, stop)
    t0 = time.time()
    while running:
        snap()
        time.sleep(0.02)
    elapsed = time.time() - t0
    per_pid = {
        str(pid): {
            "cpu_sec": round((peak[pid] - first.get(pid, peak[pid])) / HZ, 3),
            "cmd": cmds.get(pid, "?"),
        }
        for pid in peak
    }
    vals = [v["cpu_sec"] for v in per_pid.values()]
    result = {
        "elapsed": round(elapsed, 2),
        "hz": HZ,
        "per_pid": per_pid,
        "cpu_total_sec": round(sum(vals), 3),
        "cpu_max_pid_sec": round(max(vals) if vals else 0.0, 3),
    }
    with open(args.out, "w") as f:
        json.dump(result, f, indent=2)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
