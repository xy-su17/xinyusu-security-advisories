#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "jbig2.h"
int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb");
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char *buf = malloc(n); fread(buf, 1, n, f); fclose(f);
    Jbig2Ctx *ctx = jbig2_ctx_new(NULL, JBIG2_OPTIONS_EMBEDDED, NULL, NULL, NULL);
    jbig2_data_in(ctx, buf, n);
    jbig2_complete_page(ctx);
    Jbig2Image *img;
    while ((img = jbig2_page_out(ctx))) jbig2_release_page(ctx, img);
    jbig2_ctx_free(ctx);
    printf("returned cleanly\n");
    return 0;
}
