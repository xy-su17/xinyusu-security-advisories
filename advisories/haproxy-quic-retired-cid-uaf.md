# HAProxy QUIC: use-after-free while building NEW_CONNECTION_ID frames from retired CID objects

**Status:** not for public release; upstream has responded and considers the issue resolved  
**Date:** 2026-11-16  
**Affected product:** HAProxy with `USE_QUIC=1` and a reachable `quic4@` listener  
**Confirmed affected version:** HAProxy 3.4.7 (`3.4.7-8872a26`)  
**Primary upstream fix:** commit `827354038df8b6fb4603116ecc85ec2d54478cd5`  
**Related upstream hardening:** commit `a50bb45ba922c588cd2b842e52d7774ea3316293`  
**Upstream classification:** `BUG/MAJOR: quic: don't reference a retired CID from a NEW_CONNECTION_ID frame`  
**Suggested CWE:** CWE-416 (Use After Free)  
**Discoverer / reporter:** Xinyu.Su, Information Engineering University, Zhengzhou, China  
**Contact:** xinyu.su@zut.edu.cn

---

## 1. Summary

HAProxy's QUIC implementation stores a `NEW_CONNECTION_ID` frame as pointers to the originating `quic_connection_id` object and its stateless-reset token. If a peer sends two `RETIRE_CONNECTION_ID` frames in the same QUIC packet, HAProxy can free a connection-ID object whose `NEW_CONNECTION_ID` frame is still queued for transmission. The later frame build dereferences the freed object.

In a build with memory pools disabled (`-dMno-cache`) and AddressSanitizer enabled, this produces a deterministic heap-use-after-free in `quic_build_new_connection_id_frame()`. With the default pool cache enabled, the freed object is recycled into the next CID allocated for the same connection; the client observes two different CID sequence numbers carrying the identical connection ID and stateless-reset token. This confirms that the stale object is still being read after free even when ASan does not abort.

The trigger is reachable from a remote QUIC client that has completed the public QUIC handshake. No application-layer authentication is required.

Upstream replied on 2026-11-16 that the issue has been resolved and pointed to commit `a50bb45ba922c588cd2b842e52d7774ea3316293`. That commit rejects `RETIRE_CONNECTION_ID` for sequence numbers that were never advertised to the peer, which blocks the exact `seq=1,4` wire trigger used here. The primary ownership fix remains `8273540`; the two commits should be tracked together.

---

## 2. Root cause

In affected versions, `struct qf_new_connection_id` stores pointers:

```c
struct qf_new_connection_id {
    uint64_t seq_num;
    uint64_t retire_prior_to;
    struct {
        unsigned char len;
        const unsigned char *data;
    } cid;
    const unsigned char *stateless_reset_token;
};
```

`quic_connection_id_to_frm_cpy()` copies only those pointers:

```c
ncid_frm->cid.data = src->cid.data;
ncid_frm->stateless_reset_token = src->stateless_reset_token;
```

When `RETIRE_CONNECTION_ID` is processed, `qc_parse_pkt_frms()` frees the current CID object and immediately allocates a replacement:

```c
quic_cid_delete(conn_id);
eb64_delete(&conn_id->seq_num);
pool_free(pool_head_quic_connection_id, conn_id);

conn_id = quic_cid_alloc(qc_cid_side(qc));
...
quic_cid_register_seq_num(conn_id, qc);
qc_build_new_connection_id_frm(qc, conn_id);
```

The replacement CID receives the next sequence number. A second retire frame in the same packet can refer to that newly allocated sequence number, freeing the object before the queued `NEW_CONNECTION_ID` frame is built. The queued frame then serializes CID data from freed memory.

The upstream fix changes `struct qf_new_connection_id` to own inline copies of the CID and reset token and copies them in `quic_connection_id_to_frm_cpy()` and the frame parser.

---

## 3. Reproduction

### 3.1 Test environment

* Authorized local lab server only; no third-party systems were contacted.
* HAProxy 3.4.7 built with `USE_OPENSSL=1 USE_QUIC=1 USE_QUIC_OPENSSL_COMPAT=1` and clang/ASan/UBSan.
* A source copy with upstream commit `8273540` backported was built as the POST binary using the same flags.
* A minimal modified ngtcp2 0.12.1 `gtlsclient` was used only to enqueue arbitrary `RETIRE_CONNECTION_ID` frames through ngtcp2's own frame queue and encryption path. The wire-level trigger is a normal QUIC 1-RTT packet; the client modification does not alter HAProxy or the QUIC encryption protocol.

HAProxy frontend (essential part):

```haproxy
global
    nbthread 1
    limited-quic
    maxconn 64

defaults
    mode http
    timeout client 5s
    timeout server 5s

frontend fe_h3
    bind quic4@127.0.0.1:18443 ssl crt <test-cert> alpn h3
    default_backend be

backend be
    mode http
    server s1 127.0.0.1:19080
```

PRE binary was launched in the no-cache configuration:

```sh
haproxy -db -d -dMno-cache -f haproxy.cfg
```

The client was instructed to queue sequence numbers `1,4`:

```sh
NGTCP2_DEBUG_RETIRE_SEQS=1,4 gtlsclient \
  --timeout=8s --exit-on-first-stream-close --no-http-dump \
  127.0.0.1 18443 https://localhost/
```

In this build HAProxy advertises CID sequence numbers 1, 2 and 3 before the retire packet. Sequence 4 becomes valid during processing of the first retire frame because the replacement CID is registered with that next sequence number.

Observed client debug lines show both retire frames in packet number 3:

```text
frm tx 3 1RTT RETIRE_CONNECTION_ID(0x19) seq=1
frm tx 3 1RTT RETIRE_CONNECTION_ID(0x19) seq=4
```

### 3.2 Results

| Build | Pool cache | Client-visible retire sequence | Duplicate NEW_CONNECTION_ID CID | ASan |
|---|---:|---|---:|---|
| PRE 3.4.7 | on | 1, 4 | yes (`e2f28331e5fa5044`, seq 4 and seq 5) | none expected; object recycled |
| PRE 3.4.7 | off (`-dMno-cache`) | 1, 4 | no stable duplicate needed | **heap-use-after-free** |
| POST (backport of `8273540`) | on | 1, 4 | none | none |
| POST (backport of `8273540`) | off | 1, 4 | none | none |

Key ASan stack from PRE / no-cache:

```text
ERROR: AddressSanitizer: heap-use-after-free
READ of size 8
    #0 __asan_memcpy
    #1 quic_build_new_connection_id_frame  src/quic_frame.c:788
    #2 qc_build_frm                        src/quic_frame.c:1335
    #3 qc_build_frm_pkt                    src/quic_frame.c:1368
    #4 qc_do_build_pkt                     src/quic_tx.c:2103
freed by:
    #3 pool_put_to_os_nodec                src/pool.c:543
    #4 __pool_free                         src/pool.c:1118
    #5 qc_parse_pkt_frms                   src/quic_rx.c:1124
previously allocated by:
    #6 quic_cid_alloc                      src/quic_cid.c:132
    #7 qc_parse_pkt_frms                   src/quic_rx.c:1127
```

Duplicate-CID evidence from PRE with the default pool cache:

```text
NEW_CONNECTION_ID seq=4 cid=0xe2f28331e5fa5044 ...
NEW_CONNECTION_ID seq=5 cid=0xe2f28331e5fa5044 ...
```

All four runs used the same HAProxy configuration, binary build flags, client sequence list and client binary. UBSan alignment diagnostics present in both PRE and POST were treated as baseline noise and were not counted as vulnerability evidence.

---

## 4. Impact

* An unauthenticated remote QUIC peer able to complete a handshake with a public QUIC listener can force HAProxy to build queued `NEW_CONNECTION_ID` frames from freed heap memory.
* In an instrumented build, this is a reliable ASan heap-use-after-free and causes the process to abort.
* In default builds, the per-thread pool cache recycles the freed CID object; the client-visible effect is duplicate CID/token advertisement for different sequence numbers. This can corrupt QUIC connection-ID state and, depending on allocator state and pool reuse, may expose stale heap bytes to the peer.
* This report does **not** claim code execution. The demonstrated impact is use-after-free / stale heap read with remote trigger.

---

## 5. Affected and fixed versions

* Confirmed affected: 3.4.7.
* Upstream commit states the bug should be backported to 2.8 and later; all QUIC-enabled builds in that range should be considered potentially affected until checked against the fix.
* Fixed by upstream commit `827354038df8b6fb4603116ecc85ec2d54478cd5` (committed 2026-11-12). The commit is present in the 3.5 development line (`v3.5-dev12` announcement).
* At the time of writing, no tagged 3.4.x stable release containing the fix was found. Please confirm the exact fixed stable versions and backport status.

Related upstream hardening in the same development cycle is commit `a50bb45ba922c588cd2b842e52d7774ea3316293`, `BUG/MINOR: quic: reject RETIRE_CONNECTION_ID for a CID not sent to the peer`. It adds `max_sent_cid_seq_num` and rejects retirements above the highest sequence number actually sent. This directly blocks the reported `seq=1,4` trigger because seq 4 was allocated but not yet advertised when the client retired it.

That protocol check should be treated as complementary, not as a replacement for the ownership fix: the `8273540` fix removes the dangling pointer regardless of whether a queued, in-flight, or retransmitted `NEW_CONNECTION_ID` frame outlives the CID object.

---

## 6. Recommended remediation

1. Apply upstream commit `827354038df8b6fb4603116ecc85ec2d54478cd5` or the corresponding vendor backport.
2. Also apply commit `a50bb45ba922c588cd2b842e52d7774ea3316293` or its backport to reject retirements of never-advertised CID sequence numbers.
3. Ensure `struct qf_new_connection_id` owns inline CID and token bytes rather than pointers into a `quic_connection_id`.
4. Until patched, disable the QUIC listener or restrict it to trusted clients if exposure is not required.

---

## 7. Evidence and artifacts

Local evidence collected in the authorized lab:

* `research/evidence/r31/results/pre-cache/`
* `research/evidence/r31/results/pre-nocache/`
* `research/evidence/r31/results/post-cache/`
* `research/evidence/r31/results/post-nocache/`

Each directory contains `result.json`, `haproxy.log`, `client.log` and `backend.log`.

Please coordinate CVE assignment and disclosure timing with the HAProxy security team. The reporter has not published the PoC publicly and will not submit a self-assigned CVE identifier.
