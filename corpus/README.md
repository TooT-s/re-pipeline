# corpus — 逆向样本库

判据的基准面。**不要用单个样本下结论。**

## 为什么需要它

2026-12-05 的教训：CFF（控制流扁平化）判据在单个样本上调不出来。造出阳性对照
（手写 16 状态 CFF 的 AArch64 机器码）后才发现 `ops/ida-batch.py:855-862` 里
`m_goto` 的 `d` 是 `mop_z`、**33 条 goto 边全丢失**，而工具一路输出
`verdict: clean`、块数/边数/圈复杂度全是合理数字。

**阴性结论的价值上限 = 判据的阳性验证强度。** 没有对照时，「工具说不是 X」和
「工具坏了」在证据上完全等价。

## 目录

```
corpus/
  fdroid-index.json   F-Droid 索引缓存（79 MB，走清华镜像；可 git-ignored 重下）
  plan.json           待下载清单（由 plan 动词语义生成）
  manifest.json       ★ 真账：每个样本的 path / sha256 / bytes / 来源
  android/            APK（派生物，不纳入 git）
  native/<abi>/       从 APK 抽出的 .so（派生物）
  windows/            PE 样本（派生物）
```

`manifest.json` 是唯一纳入 git 的部分——有它就能离线校验整个库是否完好，
体积几十 KB。二进制本身从镜像重下即可。

## 用法

```powershell
python ops/samples-batch.py index                  # 拉索引（6 秒 / 79 MB）
python ops/samples-batch.py plan --abi arm64-v8a --native-only --limit 20
python ops/samples-batch.py fetch                  # 下载 + sha256 校验 + 断点续传
python ops/samples-batch.py so                     # APK → native/arm64-v8a/
python ops/samples-batch.py exe                    # PE 样本
python ops/samples-batch.py stat                   # 离线盘点
python ops/samples-batch.py verify                 # 重算全部 sha256
```

## 数据来源

- **APK：F-Droid**（`mirrors.tuna.tsinghua.edu.cn/fdroid/repo/`）。
  `f-droid.org` 与 `d.apkpure.com` 在本机直连均 20 s 超时（2026-12-06 实测）；
  清华镜像 6.1 s 拿到 79 MB 索引、5094 个应用、**2996 个含 native code**。
  索引里每个版本都带 `hashType=sha256` / `hash` / `nativecode` / `size`，
  可以按 ABI 精确筛、下完立刻校验。比 APKPure 可靠得多。
- **PE：公开直链**（`PE_SAMPLES` 常量），每个代表一种编译器/打包器特征：

| 样本 | 特征 |
|---|---|
| notepad++-portable.zip | MSVC C++，大量 native 代码 + NSIS |
| 7z2408-x64.exe | 极简 C/C++，无 CRT 依赖，最小 PE 基线 |
| putty.exe | MinGW/GCC 静态链接，反汇编风格与 MSVC 不同 |
| SysinternalsSuite.zip | 微软签名，多数带 PDB，测符号恢复 |
| PowerShell-7.4.6-win-x64.zip | .NET 单文件，托管/非托管混合，测 de4dot |

## 并发安全（2026-12-06 真实事故）

`fetch` 与 `exe` 并行跑时会**静默丢账**：两者各自在开始读 manifest（10 条 APK），
结束时整份写回，`exe` 用「10 APK + 5 PE」覆盖了 `fetch` 刚写入的 60 APK。
磁盘上有 60 个文件，manifest 里只剩 10 条，`verify` 因此只校验 15 个、
另外 50 个永远不会被发现损坏。

修法：所有 manifest 写入必须走 `manifest_update()`（重读→合并→写回，全程持
`<manifest>.lock` 独占锁）。**不要直接调 `_save_json(mpath, ...)`。**

## 校验的阳性对照

`verify` 本身也要验：向 7z2408-x64.exe 追加 8 字节后重跑，必须报
`bad=1` 且 `problems` 里给出 `sha256 mismatch` + 期望/实际前缀；恢复后必须回到
65/65 pass（实测 0.8 秒）。**没做过这个测试之前，"verify 通过"不能说明什么。**
