#!/bin/sh
# W-01: whisper.cpp v1.9.6 (c331e9c) /load arbitrary local file -> exit(1)
# Build: cmake -B build -DCMAKE_BUILD_TYPE=Release -DWHISPER_BUILD_SERVER=ON && cmake --build build --target whisper-server -j
cd /opt/whisper-src/whisper.cpp-master || exit 1
./build/bin/whisper-server --host 127.0.0.1 --port 18081 -m models/for-tests-ggml-tiny.bin &
PID=$!
sleep 2
curl -sS -w "\nHTTP=%{http_code}\n" http://127.0.0.1:18081/load -F "model=models/for-tests-ggml-tiny.bin"
curl -sS -w "\nHTTP=%{http_code}\n" http://127.0.0.1:18081/load -F "model=/etc/hosts"
wait "$PID"; echo "SERVER_EXIT=$?"
curl -sS http://127.0.0.1:18081/health || echo "health unreachable"
