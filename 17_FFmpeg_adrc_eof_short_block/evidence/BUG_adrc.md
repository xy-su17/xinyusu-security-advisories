# BUG: libavfilter/af_adrc — EOF 短块堆越界读（未报告，已验证）

**发现**: 2026-11-17，自建 avfilter fuzz harness（`target_avaudio_fuzzer`）
**状态**: 端到端 PoC 已验证，上游 issue 跟踪器无重复（checked 2026-11-17）
**类别**: CWE-125 heap-buffer-overflow READ，EOF short-block class（anlmdn #25752 同类的新成员）

## 复现（端到端，未修改二进制）

```
ffmpeg -i poc_adrc.wav -af adrc -f wav out.wav
```
默认参数即可触发。任何总样本数不满足以下整除关系的音频文件都命中：
- sample_rate ≤ 50k：overlap = 256/4 = **64** 样本（44.1kHz 一秒文件 44100%64=4 → 尾块 4 样本）
- > 50k：overlap = 128；> 100k：overlap = 256

ASAN 输出（服务器验证）：
```
ERROR: AddressSanitizer: heap-buffer-overflow
READ of size 256 ... located 0 bytes after 160-byte region
    #1 drc_channel libavfilter/af_adrc.c:331
    #2 drc_channels libavfilter/af_adrc.c:356
```

## 根因

`activate()` (af_adrc.c:409):
```c
ret = ff_inlink_consume_samples(inlink, s->overlap, s->overlap, &in);
```
EOF 时 `ff_inlink_consume_samples()` 将 min 压低到队列剩余样本（avfilter.c: `if (li->status_in) min = FFMIN(min, queued)`），
最后一帧 `in->nb_samples < s->overlap`。

`drc_channel()` (af_adrc.c:331) 不设防：
```c
memcpy(in_buffer, src, sizeof(*in_buffer) * s->overlap);   // 读 overlap*4 字节
```
越界读取输入帧缓冲之后最多 (overlap - nb_samples) 个样本。

**信息泄露面**: 越界读到的数据进入 in_buffer → STFT 处理后影响输出音频样本 → 相邻堆内存内容可能混入输出音频（类似 vmdvideo 信息泄露）。release 构建下为静默越界读。

## 建议修复（与上游 asetnsamples 修复 2c7c0c75 同形）

在 `drc_channel` 或 `filter_frame` 中短块补零：
```c
memcpy(in_buffer, src, sizeof(*in_buffer) * in->nb_samples);
memset(in_buffer + in->nb_samples, 0, (s->overlap - in->nb_samples) * sizeof(float));
```
（并保持 out->nb_samples = in->nb_samples，现逻辑已如此）

## 资产

- harness 最小样本: 服务器 `/root/wb2-ffmpeg/artifacts-af-a/adrc/crash-837051d1...`（518B，6字节头: rate=44100 fmt=s16 stereo 2帧）
- 端到端 PoC: `/root/wb2-ffmpeg/artifacts-af-a/adrc/poc_adrc.wav`（176KB，1秒 44.1kHz 立体声）
- 复现构建: `/root/wb2-ffmpeg/src2`（ASAN+UBSAN, clang-asan-ubsan-fuzz toolchain）
- 快照: FFmpeg 8.0.git 5d5a38a7 (2026-10-29)

## 排除重复的依据

- issue 跟踪器搜索 "adrc" 无相关报告（2026-11-17）
- 上游 master libavfilter 2026-10-25 之后仅 4 个修复提交（fftdnoiz/surround/dynaudnorm/asetnsamples），无 adrc
- git log af_adrc.c 近 20 个月仅 2 个无关提交（slice_pos 重构）
