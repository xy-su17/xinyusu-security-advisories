# libarchive ISO9660 writer NULL pointer write in set_directory_record_rr()

Build against a clean libarchive tree:

```sh
gcc -g -O1 -I libarchive -I . poc_libarchive_iso9660_sl_null_write.c \
    ./.libs/libarchive.a -lz -lbz2 -llzma -lzstd -lpthread -ldl -o poc
./poc    # -> Segmentation fault (exit 139)
```
