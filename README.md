# xinyusu-security-advisories

Publicly accessible security advisories for vulnerabilities discovered during
independent security research on open-source network and system software. These
documents serve as the online, publicly reachable references accompanying our
vulnerability submissions to coordinated-disclosure channels and CVE assigners
([VulDB](https://vuldb.com), [VulnCheck](https://www.vulncheck.com)), and to the
respective vendors.

Maintained by Xinyu.Su ([xy-su17](https://github.com/xy-su17)), Information
Engineering University, Zhengzhou, China.

## Contents

| Directory | Product |
|---|---|
| [03_Druid_sql_parser_recursion](03_Druid_sql_parser_recursion/advisory.md) | Alibaba Druid — SQL parser (`com.alibaba.druid.sql.parser`) |
| [04_libarchive_set_directory_record](04_libarchive_set_directory_record/advisory.md) | libarchive — ISO9660 writer `set_directory_record()` |
| [05_libarchive_set_directory_record_rr](05_libarchive_set_directory_record_rr/advisory.md) | libarchive — ISO9660 writer `set_directory_record_rr()` |
| [06_Assimp_TextureTransform_Execute](06_Assimp_TextureTransform_Execute/advisory.md) | assimp — `TextureTransform.cpp:Execute()` |
| [07_Assimp_3DS_ParseHierarchyChunk](07_Assimp_3DS_ParseHierarchyChunk/advisory.md) | assimp — `3DSLoader.cpp:ParseHierarchyChunk()` |
| [08_rsync_receive_data_flength](08_rsync_receive_data_flength/advisory.md) | rsync — `receiver.c:receive_data()` |
| [09_Exim_expand_string_internal](09_Exim_expand_string_internal/advisory.md) | Exim — `expand_string_internal()` |
| [10_Exim_find_variable](10_Exim_find_variable/advisory.md) | Exim — `find_variable()` |
| [11_Exim_compute_nhash](11_Exim_compute_nhash/advisory.md) | Exim — `compute_nhash()` |
| [12_Squid_StoreEntry_write](12_Squid_StoreEntry_write/advisory.md) | Squid — `HttpHdrContRange.cc`, `store.cc` |
| [13_rsync_hash_search](13_rsync_hash_search/advisory.md) | rsync — `match.c:hash_search()` |
| [14_HAProxy_quic_build_ncid](14_HAProxy_quic_build_ncid/advisory.md) | HAProxy — QUIC `NEW_CONNECTION_ID` handling |
| [15_Asterisk_ooQ931Decode](15_Asterisk_ooQ931Decode/advisory.md) | Asterisk — `chan_ooh323` Q.931 decoder |
| [16_Asterisk_gsm_decode](16_Asterisk_gsm_decode/advisory.md) | Asterisk — GSM translator |
| [17_FFmpeg_adrc_eof_short_block](17_FFmpeg_adrc_eof_short_block/advisory.md) | FFmpeg — `af_adrc` filter |
| [18_FFmpeg_apsyclip_eof_short_block](18_FFmpeg_apsyclip_eof_short_block/advisory.md) | FFmpeg — `af_apsyclip` filter |
| [19_FFmpeg_speechnorm_nan_hang](19_FFmpeg_speechnorm_nan_hang/advisory.md) | FFmpeg — `af_speechnorm` filter |
| [20_FFmpeg_drc_channel](20_FFmpeg_drc_channel/advisory.md) | FFmpeg — `af_adrc` filter (`drc_channel()`) |
| [21_Local-MCP_命令注入漏洞](21_Local-MCP_命令注入漏洞/README.md) | basit-devBE/Local-MCP (`@iflow-mcp/basit-devbe-local-mcp-server`) — OS command injection (CWE-78) |
| [22_Mosquitto_send_connect](22_Mosquitto_send_connect/advisory.md) | libmosquitto — `send__connect()` |
| [23_QpidProton_pn_do_init](23_QpidProton_pn_do_init/advisory.md) | Apache Qpid Proton — SASL-INIT handling (`pn_do_init()`) |
| [24_HTSlib_bgzf_index_load_hfile](24_HTSlib_bgzf_index_load_hfile/advisory.md) | HTSlib — `bgzf_index_load_hfile()` |
| [25_FFmpeg_VVC_sh_slice_address](25_FFmpeg_VVC_sh_slice_address/advisory.md) | FFmpeg — VVC decoder (`sh_slice_address()`) |
| [26_QpidProton_pn_do_outcome](26_QpidProton_pn_do_outcome/advisory.md) | Apache Qpid Proton — client SASL-OUTCOME handling (`pn_do_outcome()`) |
| [27_RAGFlow_xlsx_unzip_nolimit](27_RAGFlow_xlsx_unzip_nolimit/advisory.md) | RAGFlow — XLSX parser (`excelize.OpenReader`) decompression limits |
| [28_RAGFlow_docx_cpu_starvation](28_RAGFlow_docx_cpu_starvation/advisory.md) | RAGFlow — document ingestion worker (DOCX/text chunking pipeline) |
| [29_QAnything_noauth_api_takeover](29_QAnything_noauth_api_takeover/advisory.md) | QAnything — knowledge base API (29 routes, missing authentication) |
| [30_jbig2dec_symbol_dict_unbounded_alloc](30_jbig2dec_symbol_dict_unbounded_alloc/advisory.md) | jbig2dec — JBIG2 symbol dictionary (`SDNUMNEWSYMS`) |
| [32_llama2c_checkpoint_config](32_llama2c_checkpoint_config/advisory.md) | karpathy/llama2.c — unchecked checkpoint `Config` fields (CWE-369/125/787) |
| [33_chatglm_cpp_proto_size](33_chatglm_cpp_proto_size/advisory.md) | li-plus/chatglm.cpp — unchecked `proto_size` in model loader (CWE-125) |
| [34_whisper_cpp_hparams_divzero](34_whisper_cpp_hparams_divzero/advisory.md) | ggml-org/whisper.cpp — unchecked `n_audio_head` in model hparams → division by zero (CWE-369) |
| [35_distributed_llama_nsockets_null_write](35_distributed_llama_nsockets_null_write/advisory.md) | b4rtaz/distributed-llama — unauthenticated worker `nSockets=0` NULL pointer dereference/write (CWE-476/787) |
| [36_distributed_diffusion_llm_nsockets_null](36_distributed_diffusion_llm_nsockets_null/advisory.md) | b4rtaz/distributed-diffusion-llm — unauthenticated worker `nSockets=0` NULL pointer dereference (CWE-476/787) |
| [37_fluxgate_deep_json_stack_overflow](37_fluxgate_deep_json_stack_overflow/advisory.md) | Frank1E666/fluxgate — unauthenticated deeply nested JSON causes unbounded recursion and stack exhaustion in admin config parser (CWE-674/306) |
| [38_whisper_cpp_load_exit1](38_whisper_cpp_load_exit1/advisory.md) | ggml-org/whisper.cpp 1.9.6 — unauthenticated arbitrary local file load in `/load` terminates server via `exit(1)` (CWE-73/754/306) |
| [39_whisper_cpp_temperature_inc_oom](39_whisper_cpp_temperature_inc_oom/advisory.md) | ggml-org/whisper.cpp 1.9.6 — tiny `temperature_inc` unbounded loop and permanent inference mutex lock (CWE-835/400/306) |
| [40_distributed_llama_http_content_length_oom](40_distributed_llama_http_content_length_oom/advisory.md) | b4rtaz/distributed-llama — unauthenticated HTTP `Content-Length` header causes unbounded `std::vector<char>` allocation and process termination in the API server (CWE-770/248) |
| [41_distributed_llama_worker_unbounded_alloc](41_distributed_llama_worker_unbounded_alloc/advisory.md) | b4rtaz/distributed-llama — unauthenticated worker protocol wire counts (`nSockets`, `hostLen`, `nPipes`, …) lack upper bounds, causing `std::bad_alloc` termination (CWE-770) |
| [42_distributed_llama_worker_config_heap_overflow](42_distributed_llama_worker_config_heap_overflow/advisory.md) | b4rtaz/distributed-llama — unauthenticated worker config accepts inconsistent `NnSize3D` sizes, causing remote heap buffer overflow (CWE-787/122) |

Folders are named `NN_Project_VulnerableFunction`. The numbering is not
contiguous; a number without a folder has no published advisory.

Each folder contains `advisory.md`, `pocs/` (minimal reproducers and A/B
verification scripts) and, where available, `evidence/` (sanitizer, Valgrind,
guard-page and runtime logs). Scripts use `WORK/` as a writable build directory
and `SRC/` as the checkout of the corresponding upstream source tree.

## Coordinated disclosure

All vulnerabilities described in this repository were reported through
coordinated-disclosure channels, a national vulnerability database and/or the
respective vendors, before publication. Advisory content is limited to the
technical details necessary for defenders to assess exposure; where a vendor fix
becomes available, the affected advisory is updated accordingly. See
[DISCLOSURE.md](DISCLOSURE.md) for the disclosure policy.

Entries 04 and 05 were reported to `security@libarchive.de` on 2026-10-23 via
GitHub private vulnerability report as well; as of 2026-12-10 upstream has not
responded for more than one month, so both are being escalated to VulDB with
CVE requests.

## Disclaimer

This repository is provided "as is", without warranty of any kind. The author is
not responsible for any misuse of the information contained herein. Security
testing against the affected products requires the authorization of the relevant
system owners.

## Contact

xinyu.su@zut.edu.cn
