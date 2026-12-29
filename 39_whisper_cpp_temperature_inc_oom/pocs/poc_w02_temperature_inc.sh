#!/bin/sh
# W-02: whisper.cpp v1.9.6 (c331e9c) tiny temperature_inc -> unbounded loop + mutex lock
cd /opt/whisper-src/whisper.cpp-master || exit 1
./build/bin/whisper-server --host 127.0.0.1 --port 18081 -m models/for-tests-ggml-tiny.bin &
PID=$!
sleep 2
curl -sS --max-time 20 http://127.0.0.1:18081/inference -F file=@samples/jfk.wav
curl -sS --max-time 8 http://127.0.0.1:18081/inference -F file=@samples/jfk.wav \
     -F temperature_inc=0.000000000000000001
echo "--- RSS after 8s ---"; grep VmRSS /proc/$PID/status
curl -sS --max-time 3 http://127.0.0.1:18081/health
curl -sS --max-time 5 http://127.0.0.1:18081/load -F "model=models/for-tests-ggml-tiny.bin"
curl -sS --max-time 5 http://127.0.0.1:18081/inference -F file=@samples/jfk.wav
echo "--- RSS final ---"; grep VmRSS /proc/$PID/status
kill -TERM "$PID" 2>/dev/null; wait "$PID" 2>/dev/null
