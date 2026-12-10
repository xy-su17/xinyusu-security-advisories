#!/usr/bin/env python3
"""Generate a terminal-recording style MP4 from REAL PoC execution on 10.205.1.30.

The commands are executed over SSH for real; stdout/stderr is captured and then
rendered frame-by-frame into an MP4. No AI-generated / fabricated content.
"""
import json
import os
import subprocess
import sys
import time

from PIL import Image, ImageDraw, ImageFont
import imageio_ffmpeg

SERVER = "root@10.205.1.30"
BASE = "/Users/geekfly/WorkBuddy/2026-11-02-20-35-00/recon/druid"
CACHE = os.path.join(BASE, "poc_session.json")
OUT = os.path.join(BASE, "poc_verification.mp4")

COMMANDS = [
    ("ENV", 'java -version 2>&1; javac -version 2>&1'),
    ("ARTIFACTS", 'ls -l DruidVerify.java DruidVerify.class druid-1.2.28.jar'),
    ("COMPILE", 'javac -cp druid-1.2.28.jar DruidVerify.java && echo "[OK] compile succeeded"'),
    ("CONTROL", 'java -cp "druid-1.2.28.jar:." DruidVerify wall 400'),
    ("POC-WALL", 'java -cp "druid-1.2.28.jar:." DruidVerify wall 600'),
    ("CONTROL", 'java -cp "druid-1.2.28.jar:." DruidVerify single 1400'),
    ("POC-SINGLE", 'java -cp "druid-1.2.28.jar:." DruidVerify single 1600'),
    ("CONTROL", 'java -cp "druid-1.2.28.jar:." DruidVerify statements 800'),
    ("POC-STATEMENTS", 'java -cp "druid-1.2.28.jar:." DruidVerify statements 1600'),
    ("VERSION-MATRIX", 'for v in 1.2.20 1.2.24 1.2.26 1.2.28; do echo -n "$v -> "; java -cp "druid-$v.jar:." DruidVerify wall 600; done'),
]

W, H, FPS = 1440, 810, 24
BG = (11, 15, 20)
BAR = (28, 33, 41)
FG = (201, 209, 217)
GREEN = (126, 231, 135)
RED = (255, 107, 107)
YELLOW = (229, 192, 123)
CYAN = (121, 192, 255)
DIM = (110, 118, 129)
MONO = "/System/Library/Fonts/SFNSMono.ttf"
SANS = "/System/Library/Fonts/PingFang.ttc"
PROMPT = "root@10.205.1.30:/opt/hyf# "


def collect():
    session = []
    for tag, cmd in COMMANDS:
        full = "cd /opt/hyf && " + cmd
        t0 = time.time()
        r = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SERVER, full],
            capture_output=True, text=True, timeout=120,
        )
        dur = time.time() - t0
        out = (r.stdout or "") + (r.stderr or "")
        session.append({"tag": tag, "cmd": cmd, "out": out.rstrip("\n"), "dur": round(dur, 2)})
        print(f"  [{tag:<15}] {dur:5.2f}s  out={len(out)} bytes", flush=True)
    with open(CACHE, "w", encoding="utf-8") as f:
        json.dump(session, f, ensure_ascii=False, indent=2)
    return session


def load():
    with open(CACHE, encoding="utf-8") as f:
        return json.load(f)


def build_timeline(session):
    events = []
    t = 0.0
    events.append((t, "card", "title")); t += 2.6
    events.append((t, "card", "term"))
    for s in session:
        for ch in (PROMPT + s["cmd"]):
            events.append((t, "type", ch)); t += 0.017
        t += 0.28
        events.append((t, "commit", PROMPT + s["cmd"])); t += 0.12
        for line in s["out"].split("\n"):
            events.append((t, "out", line)); t += 0.085
        t += 0.55 + min(s["dur"], 0.85)
    events.append((t, "card", "end")); t += 3.4
    events.sort(key=lambda e: e[0])
    return events, t


def color_for(line):
    if "StackOverflowError" in line:
        return RED
    if "result=OK" in line or "[OK]" in line:
        return GREEN
    if line.startswith(PROMPT):
        return FG
    if line.startswith("openjdk") or line.startswith("javac "):
        return CYAN
    return FG


def render_title(img, sub=False):
    d = ImageDraw.Draw(img)
    f_big = ImageFont.truetype(SANS, 46)
    f_mid = ImageFont.truetype(SANS, 27)
    f_small = ImageFont.truetype(SANS, 21)
    if sub:
        d.text((W // 2, 250), "验 证 结 论", font=f_big, fill=GREEN, anchor="mm")
        lines = [
            "StackOverflowError 从 WallProvider.check() 穿透 SQL 防火墙",
            "三个公开解析入口均无递归深度上限",
            "受影响版本：1.2.20 / 1.2.24 / 1.2.26 / 1.2.28",
            "危害：应用级拒绝服务（单请求终止一个工作线程）",
        ]
        y = 350
        for ln in lines:
            d.text((W // 2, y), ln, font=f_mid, fill=FG, anchor="mm")
            y += 62
    else:
        d.text((W // 2, 235), "Alibaba Druid SQL 解析器无界递归漏洞", font=f_big, fill=FG, anchor="mm")
        d.text((W // 2, 320), "PoC 执行验证录像 / CNNVD 报送材料", font=f_mid, fill=GREEN, anchor="mm")
        y = 430
        for ln in [
            "环境：Ubuntu 24.04 · OpenJDK 17.0.21.1",
            "目标：druid 1.2.28（maven com.alibaba:druid）",
            "复现：SELECT + 600 层括号 = 1,208 字节合法 SQL",
            "日期：2026-12-09",
        ]:
            d.text((W // 2, y), ln, font=f_small, fill=DIM, anchor="mm")
            y += 42
    d.text((W // 2, H - 55), "Real execution captured from 10.205.1.30 - output not simulated", font=ImageFont.truetype(MONO, 17), fill=DIM, anchor="mm")


def render_term(img, lines, typing):
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 46], fill=BAR)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([22 + i * 26, 15, 36 + i * 26, 29], fill=c)
    d.text((W // 2, 23), "root@10.205.1.30: /opt/hyf — bash", font=ImageFont.truetype(MONO, 17), fill=DIM, anchor="mm")

    font = ImageFont.truetype(MONO, 18)
    line_h = 26
    visible = lines[-27:]
    y = 70
    for ln in visible:
        if ln.startswith(PROMPT):
            d.text((28, y), PROMPT, font=font, fill=GREEN)
            d.text((28 + d.textlength(PROMPT, font=font), y), ln[len(PROMPT):], font=font, fill=FG)
        else:
            d.text((28, y), ln, font=font, fill=color_for(ln))
        y += line_h
    if typing:
        if typing.startswith(PROMPT):
            d.text((28, y), PROMPT, font=font, fill=GREEN)
            d.text((28 + d.textlength(PROMPT, font=font), y), typing[len(PROMPT):], font=font, fill=FG)
        else:
            d.text((28, y), typing, font=font, fill=FG)
        x = 28 + d.textlength(typing, font=font)
        d.rectangle([x, y + 2, x + 9, y + 20], fill=FG)


def render(session, events, total):
    ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
    cmd = [
        ffmpeg, "-y", "-loglevel", "error",
        "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-",
        "-c:v", "libx264", "-preset", "veryfast", "-crf", "20",
        "-pix_fmt", "yuv420p", "-movflags", "+faststart", OUT,
    ]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    lines, typing, card = [], "", "title"
    ei = 0
    nframes = int(total * FPS)
    for fi in range(nframes):
        t = fi / FPS
        while ei < len(events) and events[ei][0] <= t:
            _, kind, payload = events[ei]
            if kind == "card":
                card = payload
            elif kind == "type":
                typing += payload
            elif kind == "commit":
                lines.append(payload); typing = ""
            elif kind == "out":
                lines.append(payload)
            ei += 1
        img = Image.new("RGB", (W, H), BG)
        if card == "title":
            render_title(img)
        elif card == "end":
            render_title(img, sub=True)
        else:
            render_term(img, lines, typing)
        proc.stdin.write(img.tobytes())
        if fi % (FPS * 5) == 0:
            print(f"  frame {fi}/{nframes}", flush=True)
    proc.stdin.close()
    err = proc.stderr.read().decode(errors="replace")
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"ffmpeg failed ({rc}): {err}")
    print(f"video: {OUT}  ({os.path.getsize(OUT)/1024/1024:.2f} MB, {total:.1f}s)", flush=True)


if __name__ == "__main__":
    if "--reuse" in sys.argv:
        s = load()
    else:
        print("Collecting REAL execution from server ...", flush=True)
        s = collect()
    ev, tot = build_timeline(s)
    print(f"Rendering {tot:.1f}s video from {len(s)} real command runs ...", flush=True)
    render(s, ev, tot)
