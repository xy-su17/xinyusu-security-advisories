/*
 * exim_uaf_harness.c -- two-phase harness for cross-message expansion state.
 *
 * Motivation
 * ----------
 * The long-running fuzzer produced heap-use-after-free reports whose stacks
 * are, in full:
 *
 *   READ  strlen <- expand_string_internal expand.c:5004
 *              <- eval_condition  expand.c:3105
 *              <- expand_string_internal expand.c:5166
 *   FREED free <- store_reset_3 <- LLVMFuzzerTestOneInput:98
 *   ALLOC malloc <- gstring_grow <- string_cat
 *               <- expand_string_internal expand.c:6322 <- :6852
 *
 * Static reading of expand.c shows the failure label EXPAND_FAILED (:8781)
 * returns without calling restore_expand_strings(), while the success path at
 * :5198 does restore. The `${if}` failure at :5166 and both process_yesno()
 * failure cases `goto EXPAND_FAILED`, so expand_nstring[] / expand_nmax /
 * lookup_value can be left pointing into store that a later store_reset()
 * frees. A subsequent expansion that references $1/$item/$value then reads
 * freed memory.
 *
 * This harness makes that hazard directly fuzzable: each input is split at
 * the first newline into A and B.
 *   phase 1: expand A                  (may leave state behind)
 *             store_reset(mark)        (HELO / RSET / message boundary)
 *   phase 2: expand B                  (may dereference the stale pointer)
 *
 * It is built against a tree with the companion fixes, which already carries the verified
 * `memmove`, `n > 0` and `value1 == 0` fixes, so known signals do
 * not mask the UAF. Operators requiring a loaded configuration or an external
 * process are blacklisted, exactly as in the v2 harness.
 *
 * IMPORTANT: proving a UAF here does NOT by itself prove reachability in a
 * real daemon. smtp_in.c:3662 resets expand_nmax/auth_vars on every AUTH
 * command; whether some SMTP sequence can leave stale state across a
 * store_reset() must be judged separately.
 */
#include "exim.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const char *const blocked[] = {
    "run{", "dlfunc", "readsocket", "dnsdb{", "ldap{", "mysql{",
    "pgsql{", "sqlite{", "perl", "spf{", "dmarc{", "authresults",
    "exec{", "system{", "acl{", "acl.", NULL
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

static rmark wb_reset_point;

static uschar *mkstr(const uint8_t *d, size_t n)
{
    uschar *b = (uschar *)malloc(n + 1);
    if (!b) return NULL;
    for (size_t i = 0; i < n; i++) {
        uschar c = (uschar)d[i];
        b[i] = (c == 0 || c == '\n' || c == '\r') ? (uschar)' ' : c;
    }
    b[n] = '\0';
    return b;
}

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
    if (size < 3 || size > 4096) return 0;

    size_t k = 0;
    while (k < size && data[k] != '\n') k++;
    if (k == 0 || k + 1 >= size) return 0;

    size_t nb = size - k - 1;
    uschar *a = mkstr(data, k);
    uschar *b = mkstr(data + k + 1, nb);
    if (!a || !b) { free(a); free(b); return 0; }

    if (!has_blocked_op(a, k) && !has_blocked_op(b, nb)) {
        (void)expand_string(a);              /* phase 1: may leak state */
        store_reset(wb_reset_point);         /* message boundary */
        const uschar *yield = expand_string(b);  /* phase 2: stale read? */
        if (yield) {
            volatile size_t n = Ustrlen(yield);
            (void)n;
        }
    }

    store_reset(wb_reset_point);
    free(a);
    free(b);
    return 0;
}
