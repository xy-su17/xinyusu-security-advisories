/*
 * exim_expand_harness.c -- in-process libFuzzer harness for Exim 4.100.1
 *
 * Target: expand_string(), the ${...} string-expansion engine in src/expand.c
 *         (9,299 lines, 1,112 string_sprintf call sites). This is the parser
 *         reached by ACLs, routers, transports, rewrite rules and -be mode,
 *         and it is the single most CVE-dense component in Exim's history.
 *         Upstream ships zero fuzz harnesses, so coverage here is new ground.
 *
 * Build: link against ALL Exim objects compiled with
 *          -fsanitize=fuzzer-no-link,address,undefined -g -O1
 *        with exim.o's main() renamed away (objcopy --redefine-sym).
 *
 * Initialization deliberately mirrors the official STAND_ALONE test main at
 * src/expand.c:9210 (debug_file, big_buffer, store_init, expand_nstring[1]).
 *
 * Taint note: Exim 4.100.1 rejects expansion of tainted strings
 * (expand.c:4834 `if (is_tainted(s))`). is_tainted() is a predicate over
 * Exim's own store pools. A plain libc malloc()/stack buffer is outside those
 * pools and therefore untainted -- exactly what the upstream test main uses.
 *
 * Safety: inputs whose bytes spell out expansion operators that fork/exec,
 * dlopen, or perform network/database I/O are skipped. This keeps the fuzzer
 * in-process and prevents it from touching anything off-host.
 */
#include "exim.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Operators that would escape the process or reach external services. */
static const char *const blocked[] = {
    "run{", "dlfunc", "readsocket", "dnsdb{", "ldap{", "mysql{",
    "pgsql{", "sqlite{", "perl", "spf{", "dmarc{", "authresults",
    "exec{", "system{", NULL
};

static int has_blocked_op(const uschar *s, size_t n)
{
    for (int i = 0; blocked[i]; i++) {
        size_t m = strlen(blocked[i]);
        if (m > n) continue;
        for (size_t j = 0; j + m <= n; j++)
            if (memcmp(s + j, blocked[i], m) == 0) return 1;
    }
    return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;

    debug_file = stderr;
    debug_fd = fileno(debug_file);

    if (!(big_buffer = malloc((size_t)big_buffer_size)))
        _exit(77);

    store_init();

    /* Same seed values as the upstream STAND_ALONE test program, so that
     * $1 / ${1} and numeric capture references resolve deterministically. */
    expand_nstring[1] = US"string 1....";
    expand_nlength[1] = 8;
    expand_nmax = 1;

    /* Exim's own test-harness mode: avoids syslog/real-uid/log-file
     * dependencies and enables the internal consistency assertions. */
    f.running_in_test_harness = TRUE;
    f.enable_dollar_recipients = TRUE;

    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 4096) return 0;

    /* Copy into a NUL-terminated, untainted heap buffer. Embedded NUL bytes
     * are replaced with a space so the whole input still reaches the parser
     * instead of being silently truncated at the first NUL. */
    uschar *buf = (uschar *)malloc(size + 1);
    if (!buf) return 0;
    for (size_t i = 0; i < size; i++)
        buf[i] = data[i] ? (uschar)data[i] : (uschar)' ';
    buf[size] = '\0';

    if (!has_blocked_op(buf, size)) {
        rmark reset_point = store_mark();
        const uschar *yield = expand_string(buf);
        if (yield) {
            /* Force consumption of the result so DCE cannot elide expansion. */
            volatile size_t n = Ustrlen(yield);
            (void)n;
        }
        store_reset(reset_point);
    }

    free(buf);
    return 0;
}
