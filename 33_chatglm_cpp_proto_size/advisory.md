# chatglm.cpp — unchecked `proto_size` in model loader leads to negative-size-param / OOB (CWE-125)

**Date:** 2026-12-15
**Target:** li-plus/chatglm.cpp `chatglm.cpp` (`Pipeline` constructor), upstream master
**Reporter:** Xinyu.Su — Information Engineering University, Zhengzhou, China (xinyu.su@zut.edu.cn)
**Status:** New. Upstream master is unfixed (verified 2026-12-15). No matching CVE found.

---

## 1. Summary

`Pipeline::Pipeline()` reads the serialized SentencePiece model size from the
model file with `int proto_size = loader.read_basic<int>()` and builds a
`std::string_view` of that length without any bounds validation:

```cpp
int proto_size = loader.read_basic<int>();
std::string_view serialized_model_proto((char *)mapped_file_->data + loader.tell(), proto_size);
loader.seek(proto_size, SEEK_CUR);
tokenizer = std::make_unique<ChatGLMTokenizer>(serialized_model_proto);
```

`ModelLoader::read_basic<T>()` performs no bounds checking either. A crafted
model file with a negative `proto_size` therefore creates a string_view whose
length is a huge unsigned value, which is passed to SentencePiece's
`LoadFromSerializedProto()` and ends in a `memcpy` with a negative size
(AddressSanitizer: `negative-size-param (size=-1)`), aborting the process.

The same missing validation applies to all other `ModelLoader` reads
(`read_string`, `read_state_dict`, and the model config record fields), so a
malicious checkpoint reaches attacker-controlled sizes and offsets throughout
the loader.

---

## 2. Affected component

| Item | Value |
|---|---|
| Product | li-plus/chatglm.cpp |
| Component | `chatglm.cpp` |
| Functions | `Pipeline::Pipeline()` (chatglm.cpp:2149), `ChatGLMTokenizer::ChatGLMTokenizer()` (chatglm.cpp:964), `ModelLoader::read_basic<T>()` (chatglm.h:857) |
| Version | current master (last commit of the tar as of 2026-12-15); no fix upstream |
| Build | CMake Debug/Release, `-fsanitize=address` build used for the backtrace |

---

## 3. Root cause

### 3.1 Unchecked `proto_size` — `chatglm.cpp:2145-2150`

```cpp
// load tokenizer
int proto_size = loader.read_basic<int>();
std::string_view serialized_model_proto((char *)mapped_file_->data + loader.tell(), proto_size);
loader.seek(proto_size, SEEK_CUR);
tokenizer = std::make_unique<ChatGLMTokenizer>(serialized_model_proto);
```

`proto_size` is read directly from the file and is not checked to be
non-negative or within the mapped file. `std::string_view(ptr, n)` converts
the negative `int` to a huge `size_t`, so any later read of the view is
out of bounds.

### 3.2 `ModelLoader::read_basic` has no bounds check — `chatglm.h:857-861`

```cpp
template <typename T>
T read_basic() {
    T obj = *(T *)ptr;
    ptr += sizeof(T);
    return obj;
}
```

This is a raw pointer walk over the mmapped model file with no check against
`size`. The same pattern is used for `read_string(size_t)` and
`read_state_dict()`.

### 3.3 Observed faults

Debug (assert enabled):

```
main: third_party/sentencepiece/src/../third_party/protobuf-lite/google/protobuf/stubs/stringpiece.h:229:
google::protobuf::StringPiece::StringPiece(const char*, ...): Assertion `len >= 0' failed.
```

Release (NDEBUG + glibc FORTIFY):

```
*** buffer overflow detected ***: terminated
```

ASan:

```
==ERROR: AddressSanitizer: negative-size-param: (size=-1)
    #0 memcpy
    #1 google::protobuf::internal::EpsCopyInputStream::InitFrom(google::protobuf::StringPiece)
    #5 google::protobuf::MessageLite::ParseFromArray
    #6 sentencepiece::SentencePieceProcessor::LoadFromSerializedProto
    #7 chatglm::ChatGLMTokenizer::ChatGLMTokenizer
    #9 chatglm::Pipeline::Pipeline   chatglm.cpp:2149
```

---

## 4. Proof of concept

`pocs/mk_bad_chatglm.py` writes a minimal malicious model:

- magic `ggml`, `model_type=1` (CHATGLM), `version=2`, a `ModelConfigRecordV2`
  with `max_length=4096` (to pass the earlier `max_length <= config.max_length`
  check), then `proto_size = -1`.

```sh
python3 pocs/mk_bad_chatglm.py bad_chatglm.bin
./build/bin/main -m bad_chatglm.bin -p hi
# Debug:   Assertion `len >= 0' failed
# Release: *** buffer overflow detected ***
```

---

## 5. Impact

* **Denial of service** — loading a crafted model aborts `main` (assert / FORTIFY).
* **Memory corruption** — the negative `proto_size` reaches `memcpy` and
  `ParseFromArray`, leading to out-of-bounds reads (ASan `negative-size-param`).

CVSS v3.1 (local, user opens the model file):

`CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H = 5.5`
(CWE-125 Out-of-bounds Read / CWE-787 Out-of-bounds Write)

---

## 6. Fix

Validate before use:

```cpp
int proto_size = loader.read_basic<int>();
if (proto_size <= 0 || loader.tell() + proto_size > (int64_t) mapped_file_->size) {
    throw std::runtime_error("invalid tokenizer proto size");
}
```

and add bounds checks to `ModelLoader::read_basic` / `read_string` /
`read_state_dict` against `size`.

---

## 7. Disclosure notes

* No CVE / GHSA currently covers these chatglm.cpp model-loader defects
  (searched 2026-12-15).
* Report via GitHub issue and the MITRE CNA of Last Resort (`cveform.mitre.org`).
