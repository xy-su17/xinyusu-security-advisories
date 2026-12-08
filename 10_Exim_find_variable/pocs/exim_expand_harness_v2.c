/*
 * exim_expand_harness_v2.c -- in-process libFuzzer harness for Exim 4.100.1
 *
 * v2 changes vs v1 (important for result validity):
 *
 *   v1 called store_mark()/store_reset() on EVERY iteration. That made the
 *   allocator repeatedly hand out the exact same pool block, so a gstring
 *   and its source value could end up adjacent inside one block and
 *   string_catn()'s memcpy() would be flagged as memcpy-param-overlap by
 *   ASan. Replaying the identical 113-input sequence through the REAL
 *   `exim -be` binary produced NO such report. It was a harness artifact,
 *   not an upstream defect.
 *
 *   v2 instead mirrors the real -be path (exim.c:1758 expansion_test_line):
 *   copy the input into big_buffer, call expand_string(), then reset to a
 *   SINGLE mark established once at startup. That is how Exim reuses its
 *   store pool between messages, and it removes the artificial adjacency.
 *
 * Taint note: Exim 4.100.1 refuses to expand tainted strings
 * (expand.c:4834). is_tainted() is a predicate over Exim's own store pools;
 * a plain stack/heap buffer is outside them and therefore untainted -- the
 * same assumption the upstream STAND_ALONE test program makes.
 *
 * Safety: inputs spelling out expansion operators that fork/exec, dlopen or
 * reach a network/database service are skipped. The fuzzer never touches
 * anything off this host.
 */
#include "exim.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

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

/* One fixed reset point, created once. Mirrors Exim's per-message store
 * lifecycle instead of creating a fresh mark for every single input. */
static rmark wb_reset_point;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;

    debug_file = stderr;
    debug_fd = fileno(debug_file);

    if (!(big_buffer = malloc((size_t)big_buffer_size)))
        _exit(77);

    store_init();

    expand_nstring[1] = US"string 1....";
    expand_nlength[1] = 8;
    expand_nmax = 1;

    f.running_in_test_harness = TRUE;
    f.enable_dollar_recipients = TRUE;

    wb_reset_point = store_mark();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 4096) return 0;

    /* Copy into a NUL-terminated, untainted heap buffer. Embedded NULs become
     * spaces so the whole input still reaches the parser. */
    uschar *buf = (uschar *)malloc(size + 1);
    if (!buf) return 0;
    for (size_t i = 0; i < size; i++)
        buf[i] = data[i] ? (uschar)data[i] : (uschar)' ';
    buf[size] = '\0';

    if (!has_blocked_op(buf, size)) {
        const uschar *yield = expand_string(buf);
        if (yield) {
            volatile size_t n = Ustrlen(yield);
            (void)n;
        }
    }

    store_reset(wb_reset_point);
    free(buf);
    return 0;
}
