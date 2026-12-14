#!/bin/bash
# A/B verification for the SASL-OUTCOME authentication-state bypass.
# Expect: unfixed authenticated=1/outcome=0; guarded authenticated=0/outcome=3.
set -e
SRC=${SRC:-$WORK/qpid-proton-0.41.1}
BLD=$SRC/build
CORE=$BLD/c/CMakeFiles/qpid-proton-core-objects.dir
INC="-I$SRC/c/include -I$SRC/c/src -I$SRC/c/src/sasl -I$SRC/c/src/core -I$SRC/c/src/ssl -I$BLD/c/include -I$BLD/c/src"
OBJS=$(find "$CORE" -name '*.o' | grep -v '/sasl/sasl.c.o' | sort)

python3 gen_poc.py

# Patch a copy of sasl.c with the minimal structural guard.
python3 - <<'PY'
import os
src = os.environ.get("SRC", os.environ.get("WORK", "$WORK") + "/qpid-proton-0.41.1")
p = src + "/c/src/sasl/sasl.c"
s = open(p).read()
old = "  pn_amqp_decode_sasl_outcome(payload, &outcome, &recv);"
new = """  if (payload.size < 7 || payload.start[5] == 0 || payload.start[6] != 0x50) {
    pnx_sasl_error(transport, "Malformed sasl-outcome", "amqp:decode-error");
    sasl->outcome = PN_SASL_PERM;
    pnx_sasl_set_desired_state(transport, SASL_RECVED_FAILURE);
    return 0;
  }
  pn_amqp_decode_sasl_outcome(payload, &outcome, &recv);"""
assert s.count(old) == 1
open(os.environ.get("WORK", "$WORK") + "/qpid/sasl_fixed.c", "w").write(s.replace(old, new))
PY

clang -Dqpid_proton_core_EXPORTS $INC -fsanitize=address,fuzzer-no-link -g -O1 \
  -fno-omit-frame-pointer -fvisibility=hidden -O2 -g -DNDEBUG -std=c99 -flto=thin -fPIC \
  -c "$WORK/qpid/sasl_fixed.c" -o "$WORK/qpid/sasl_fixed.o"

for mode in unfixed fixed; do
  if [ "$mode" = fixed ]; then
    EXTRA="$WORK/qpid/sasl_fixed.o"
    BIN="$WORK/qpid/poc_outcome_fixed"
  else
    EXTRA=$(find "$CORE" -name 'sasl.c.o' | head -1)
    BIN="$WORK/qpid/poc_outcome_auth"
  fi
  clang -flto=thin -fsanitize=address -g -O1 -fno-omit-frame-pointer \
    -I"$SRC/c/include" poc_outcome_auth.c $OBJS $EXTRA \
    -lssl -lcrypto -lsasl2 -lm -lpthread -ldl -o "$BIN"
  echo "=== $mode / malformed ==="
  ASAN_OPTIONS=detect_leaks=0 "$BIN" mechs.bin POC-malformed-outcome.bin 2>&1 | grep STATE
  echo "=== $mode / control ==="
  ASAN_OPTIONS=detect_leaks=0 "$BIN" mechs.bin CTRL-good-outcome.bin 2>&1 | grep STATE
done
