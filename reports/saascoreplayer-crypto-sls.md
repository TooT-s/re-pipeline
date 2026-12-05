# libsaasCorePlayer.so — 加密/混淆与数据外发证据

样本：`frax/phase3/decoded/lib/arm64-v8a/libsaasCorePlayer.so`（7 033 096 字节，AArch64，已 strip，仅 `.dynsym`）
方法：unicorn 2.1.4 arm64 全函数模拟（`ops/uc-batch.py`）+ `.eh_frame_hdr` 边界恢复（15 760 个函数）+ 静态常量反查 + 逐写重建
日期：2026-12-05

---

## 1. 静态扫描抓不到 SLS endpoint —— 它是运行时逐段拼的

`.rodata` 里以下串 **0 命中**：

```
aliyuncs    log.aliy    cn-h    putlogs    -intranet
```

但模拟 `licenseManager` 系列函数能从内存写记录里抓到三片：

```
'cn-h'   'angzhou.'   'log.aliy'
```

**结论**：endpoint 不是字符串常量，而是运行时拼接，属于刻意规避静态扫描的设计。

## 2. 字节级还原：`cn-hangzhou.log.aliyuncs.com`

写入地址精确对齐（`getDefaultWrapper` @ `0x14bf10`，800 000 条指令，80 676 次写）：

| 地址 | n | 内容 |
|---|---|---|
| `0x7e0ffc80` | 8 | `1c 00 00 00` + `c n - h` |
| `0x7e0ffc88` | 8 | `a n g z h o u .` |
| `0x7e0ffc90` | 8 | `l o g . a l i y` |
| `0x7e0ffc98` | 8 | `u n c s . c o m` |

`0x7e0ffc80` 的首字节 `0x1c = 28`，正是 libc++ `std::string` 短串模式下的 `size<<1`，
而 `"cn-hangzhou.log.aliyuncs.com"` 长度 **正好 28**。
（28 > SSO 容量 22，故运行中会 realloc 到堆，最终快照里 SSO 缓冲已被部分覆盖 ——
这也是为什么必须用「写记录定址 + 长度前缀校验」而不是简单 grep 内存。）

最终状态快照 `0x7e0ffc70..0x7e0ffcd0`：

```
f0 5a 6c 00 00 00 00 00  ef be ad de 34 12 5a 5a   <- 哨兵 CANARY 0x5A5A1234DEADBEEF
0c 63 6f 6d 6d 6f 6e 00                          <- "\x0ccommon"
...
75 6e 63 73 2e 63 6f 6d                          <- "uncs.com"
```

## 3. 同库内嵌阿里云 SLS 日志 SDK（真实数据外发通道）

源码路径泄漏（字符串常量，构建机路径）：

```
/home/admin/.emas/build/43631127/workspace/acpm_build_aio_slslog/
    third_party/src/aliyun_log_c_sdk/log_producer_client.c
                                    .../log_producer_config.c
                                    .../log_producer_manager.c
                                    .../log_producer_sender.c
                                    .../log_api.cc
```

协议常量（vaddr 实测）：

| 地址 | 字符串 |
|---|---|
| `0x59dc7c` | `/logstores/` |
| `0x59dda7` | `/logstores/%s/shards/lb` |
| `0x59dcdb` | `%s.%s`（project.logstore 拼接） |
| — | `x-log-apiversion:0.6.0` |
| — | `x-log-bodyrawsize:%d` |
| — | `x-log-compresstype:lz4` |
| — | `x-log-signaturemethod:hmac-sha1` |
| — | `x-acs-security-token:%s` |
| — | `Content-MD5` |
| — | `application/x-protobuf` |
| — | `log-c-lite_0.1.0` / `aio_slslog` |

SDK 行为串：`create_log_producer`、`log_producer_config_is_valid`、`_try_flush_loggroup`、
`log_producer_flush_thread`、`log_producer_send_fun`、`post_logs_from_lz4buf`、
`LZ4_compress_default`；服务端错误码 `ServerBusy`、`InternalServerError`、`Unauthorized`、
`ShardWriteQuotaExceed`、`RequestTimeExpired`。

## 4. STS 临时凭证 → 上传链路（导出符号，可直接 dlsym）

```
VidStsSource::getAccessKeyId        0x1e4320
VidStsSource::getAccessKeySecret    0x1e4334
LiveStsSource::getAccessKeyId       0x1e52a8
LiveStsSource::getAccessKeySecret   0x1e52bc
VidMpsSource::getAccessKeyId        0x1e60c4
VidMpsSource::getAccessKeySecret    0x1e60d8
AuthInfo::getAuthInfo               0x1e46f4
KeyManager::GetInstance             0x1a56f0
KeyManager::Init(const char*, const char*)          0x1a5768
KeyManager::Init(const char*, int, const char*)     0x1a58b0
KeyManager::setVerifyInfo(const char*, int, const char*)  0x1a58ec
CicadaUtils::base64enc(const char*, int)            0x2e8450
CicadaUtils::base64dec(std::string const&)          0x2e8520
CicadaUtils::hmac_sha1(unsigned char**, unsigned char const*,
                       unsigned int, unsigned char const*, unsigned int)  0x2e8660
```

`hmac_sha1` 存在的理由就是 SLS 的 `x-log-signaturemethod:hmac-sha1` 签名 ——
STS 凭证下发 → `KeyManager::Init` → 签名上传。**库内无硬编码 AK/SK**（`credential=0`），
凭证是运行时从服务端下发的。

## 5. 密码学原语已逐个验证（非推测）

环境：unicorn arm64 模拟 + PLT/GOT 重定位修复（`.rela.plt` 1 429 条、`.rela.dyn` 20 707 条）

| 原语 | 验证 | 结果 |
|---|---|---|
| AES-128 ECB 加密 | NIST FIPS-197 key `2b7e15…4f3c`，pt `6bc1be…172a` | `3ad77bb40d7a3660a89ecaf32466ef97` **match** |
| AES-128 ECB 解密 | 同上反算 | 回到明文 **match** |
| AES-128 CBC 加密 | SP 800-38A，IV `000102…0e0f` | `7649abac8119b246cee98e9b12e9197d` **match** |
| AES-128 CBC 解密 | 同上反算 | 回到明文 **match** |
| `CicadaUtils::base64enc` | 4 例含空串/二进制/43 字节长串 | 4/4 **match** |
| `CicadaUtils::hmac_sha1` | key=`key`, msg=43B | `de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9` **match** |
| `CicadaUtils::hmac_sha1` | key=64×`a`, msg=200×`b` | `ac686f56eb2064a61b425f50b6bec98109ddb476` **match** |
| `hmac_sha1` keylen=0 | — | 库设计为直接返回（`cbz w22`），非缺陷 |

AES 导出 API（均为 `STB_GLOBAL`、`shndx=10`，可被外部 dlsym）：

```
AES_init_ctx            0x180b90    AES_ctx_set_iv           0x180fd8
AES_init_ctx_iv         0x180f94    AES_ECB_encrypt          0x18100c
AES_ECB_decrypt         0x1810dc    AES_CBC_encrypt_buffer   0x181194
AES_CBC_decrypt_buffer  0x181290    AES_CTR_xcrypt_buffer    0x181348
```

**注意**：库内 0 处 `bl` 引用它们，但那是给外部模块 dlsym 用的 —— 导出即活代码。

## 6. 常量反查出的真实实现

按 `.eh_frame_hdr` 逐函数反汇编找 `adrp+add` / `adrp+ldr` 常量引用：

```
AES_SBOX      -> sub_181570 -> sub_181038 -> {AES_ECB_encrypt, AES_CBC_encrypt_buffer,
                                              AES_CTR_xcrypt_buffer}
AES_INV_SBOX  -> sub_181AF8 -> sub_181108 -> {AES_ECB_decrypt, AES_CBC_decrypt_buffer}
SHA1_IV       -> sub_4AB384 <- {sub_49B12C, sub_4B5284} <- sub_4B5314
```

`sub_4AB384` 的 5 个初值字 `67452301 EFCDAB89 98BADCFE 10325476 C3D2E1F0` = **SHA-1 IV**
（不是 MD5，后者只有前 4 个）。

## 7. base64 / HMAC 走 FFmpeg，不自己实现

PLT/GOT 反查（`.plt` 1 426 条，GOT slot 1 429）：

```
0xca9b0 -> av_base64_encode     0xc7eb0 -> av_hmac_alloc
0xc8b70 -> av_hmac_update       0xcb7d0 -> av_hmac_final
0xcca50 -> av_hmac_init         0xcc390 -> av_hmac_free
0xc9920 -> CicadaUtils::base64enc(char const*, int)     <- PLT 转发到自身导出
0xc9930 -> CicadaUtils::hmac_sha1
0xc8680 -> memcpy
```

这解释了为什么常量扫描里找不到完整 base64 表 —— 用的是 libavutil。

## 8. 复现命令

```bash
# 1) 恢复全部函数边界
D:\python.exe ops\uc-batch.py list <so> --eh --limit 0

# 2) PLT/GOT 反查（看谁调 ffmpeg）
D:\python.exe ops\uc-batch.py plt <so> --plt-grep hmac

# 3) 跑 licenseManager 并抓全部写入（endpoint 就在这里）
D:\python.exe tmp\sls_locate.py <so> getDefaultWrapper 800000

# 4) 按定址取拼接缓冲区
D:\python.exe tmp\sls_window.py <so> getDefaultWrapper 800000 "0x7e0ffc70:0x60"

# 5) 密码学原语对照标准库
D:\python.exe tmp\verify_crypto.py <so>
D:\python.exe tmp\aes_harness.py <so>
```

## 9. 判定

| 项 | 结论 |
|---|---|
| 是否存在硬编码密钥 | 否（`credential=0`），凭证运行期 STS 下发 |
| 是否存在真实日志外发通道 | **是**，阿里云 SLS，endpoint `cn-hangzhou.log.aliyuncs.com` |
| 外发内容 | `public.*` / `protected.*` 播放器配置键（模拟中实际抓到 `'&public.'`、`'angzhou.'`） |
| 加密是否自研/弱实现 | 否 —— AES 走标准常量表实现，base64/HMAC 走 libavutil |
| 混淆强度 | 仅 endpoint 等少量敏感串做了运行时拼接；AES 常量表明文在 `.rodata` |

## 10. 逐字节 `sturb` 字符串混淆（静态扫描 100% 漏检）

`checkPlugin` @ `0x14fa9c` 的 IDA 反编译给出的是：

```c
qmemcpy(v29, "Uqjfxj%uwt{nij%htwwjhy%qnhjsxj%pj~%gjktwj%uqf~1%~tz%hfs%{nxny"
             "%,myyux?44mjqu3fqn~zs3htr4", sizeof(v29));
while (v18 != 142) v29[v18++] -= 5;
```

但在整个样本集（96 个文件，UTF-8 与 UTF-16LE 两种形态）搜 `Uqjfxj` /
`uwt{nij` / `htwwjhy` / `m4fuxfwf` / `qnhjsxj` **全部 0 命中**。
`cli-ida strings --filter Uqjfxj` 也是 `count: 0`。

真因：编译器把密文展开成了逐字节的 `mov` 立即数：

```
0x14fd04  mov   w21, #0x6d
0x14fd00  sturb w21, [x29, #-0xd8]
0x14fd04  mov   w10, #0x6c
0x14fd08  sturb w10, [x29, #-0xd7]
...
```

每字节一条 `mov wN, #imm` + 一条 `sturb wN, [x29, #off]`，运行期再整体 `-= K`。
**文件里没有任何明文字节**，`strings` / `grep` / `.rodata` 扫描必然 0 命中；
IDA 显示的 `qmemcpy` 是它把这段模式识别后「美化」出来的结果，字节并不存在于文件。

### 还原方法（`tmp/sturb_deobf.py`）

1. 按 `.eh_frame_hdr` 函数边界逐函数反汇编（不能整段 disasm —— 第一个 PT_LOAD
   从 vaddr 0 起、前 256 字节是 ELF 头，capstone 遇非法编码会立刻停并返回 0 条）；
2. 记录 `mov wN,#imm` 的寄存器值，遇到 `sturb wN,[x29,#off]` 就写入 `slots[off]`；
3. 取 `off` 连续的段（`MINLEN=12`）；
4. **位移量 `K` 从代码里读，不暴破**：找紧邻的 `ldrb wN,[xM,#o]` → `sub wN,wN,#K`
   解密循环，`K` 即位移量；
5. 整体 `-K` 解码，用英文词表打分过滤。

### 全库结果（`tmp/sturb_deobf.py`，`libsaasCorePlayer.so`）

| 函数 | 位移 | 长度 | 明文 |
|---|---|---|---|
| `0x14fa9c` checkPlugin | 5 | 142 | `Please provide correct license key before play, you can visit 'https://help.aliyun.com/zh/apsara-video-sdk/user-guide/license/' for more info.` |
| `0x11a524` | 7 | 112 | `license authorization failed, you can visit 'https://help.aliyun.com/document_detail/434250.html' for more info.` |
| `0x11c388` | 3 | 112 | 同上（另一条路径） |
| **`0x1f6b78`** | **2** | **83** | **`https://videocloud.cn-hangzhou.dualstack.log.aliyuncs.com/logstores/newplayer/track`** |
| `0x1e0360` | 4 | 44 | `https://vod.cn-shanghai.aliyuncs.com/pooooo+` |
| `0x2f2764` | 13 | 30 | `https://dns.alidns.com/resolve` |
| `0x2f927c` | 2 | 61 | `https://alivc-player.oss-cn-shanghai.aliyuncs.com/playerTest/` |

**第 4 条是本报告最关键的补充**：它同时给出了 SLS 的真实 **project =
`videocloud`**、**logstore = `newplayer`**、**topic/track = `track`**，
以及带 `dualstack` 的完整接入域名。前面第 2 节只还原出外层
`cn-hangzhou.log.aliyuncs.com`，这里是完整的上报路径。

### 交叉验证

`cli-ida decompile` 对三条命中分别反编译出 `src[i] -= 2;`（`0x1f6b78`）、
`src[i] -= 7;`（`0x11a524`）、`src[i] -= 5;`（`0x14fa9c`），
与本脚本从 `sub` 立即数读到的位移量逐一吻合 —— 位移量不是猜的。

### 覆盖面

对 52 个 `.so` 批量扫描（`tmp/sturb_batch.py`）：只有 `libsaasCorePlayer.so`
命中 7 条；`libSmartPlayer.so`(105 段) / `libflutter.so`(18) /
`libliteavsdk.so`(34) / `libagora-rtc-sdk.so`(25) 等都有 sturb 段但解不出字符串。
→ **该手法是针对本库定向使用的混淆，不是编译器共性产物**。

### 为什么这个发现重要

静态字符串扫描（`strings` / `grep -a` / IDA 的 Strings 窗口 / `secstring_scan.py`）
对这个库会**系统性漏掉**：授权提示、全部 `aliyun.com` 帮助链接、
SLS 上报端点、DNS 端点、OSS 测试目录。其中 SLS 上报端点是整份报告里
判定「存在真实数据外发通道」的直接证据，而它恰恰是静态扫描看不到的那一类。
