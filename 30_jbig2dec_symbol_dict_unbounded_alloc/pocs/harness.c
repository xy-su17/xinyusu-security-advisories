#include <stdint.h>
#include <stddef.h>
#include "jbig2.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > (1u << 20)) return 0;
    Jbig2Ctx *ctx = jbig2_ctx_new(NULL, JBIG2_OPTIONS_EMBEDDED, NULL, NULL, NULL);
    if (!ctx) return 0;
    jbig2_data_in(ctx, data, size);
    jbig2_complete_page(ctx);
    for (;;) {
        Jbig2Image *img = jbig2_page_out(ctx);
        if (!img) break;
        jbig2_release_page(ctx, img);
    }
    jbig2_ctx_free(ctx);
    return 0;
}
