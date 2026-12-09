#include <stdio.h>
#include <string.h>
#include <htslib/bgzf.h>
int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <bgzf>\n", argv[0]); return 2; }
    BGZF *fp = bgzf_open(argv[1], "r");
    if (!fp) { perror("bgzf_open"); return 1; }
    int rl = bgzf_index_load(fp, argv[1], ".gzi");
    fprintf(stderr, "[poc] bgzf_index_load -> %d\n", rl);
    /* even if load "succeeded", useek with noffs==0 reads offs[-1] */
    int r = bgzf_useek(fp, 100, SEEK_SET);
    fprintf(stderr, "[poc] bgzf_useek -> %d\n", r);
    bgzf_close(fp);
    return 0;
}
