# libarchive ISO9660 writer NULL pointer dereference (READ) in set_directory_record()

Build against a clean libarchive tree:

```sh
gcc -g -O1 -I libarchive -I . poc_libarchive_iso9660_null_deref.c \
    ./.libs/libarchive.a -lz -lbz2 -llzma -lzstd -lpthread -ldl -o poc
./poc    # -> Segmentation fault (exit 139)
```
