# Tare 的 Android 测试 vs ChatGPT "Test Android Apps"：同一套东西吗？能进 DSH 吗？

调研日期 2026-11-23。结论先行：

1. **Tare 和 ChatGPT 的 Test Android Apps 不是同一个东西，但属于同一种做法**：都是「Skill（Markdown 指令 + 少量脚本）+ 用户自己的 adb 设备」，都不自带模拟器。
2. **该插件里没有任何模拟器**，14–15 个文件、共 129 KB，全是文本。它不能替代 MuMu —— 它**依赖** MuMu（或真机、或 SDK emulator）提供 `adb devices` 里的那个设备。
3. 两个技能已经落地到 `C:\Users\20484\.agents\skills\`，DSH / Codex / Trae 三方共用这一目录，**已热加载生效并通过真机端到端验证**。

---

## 1. 两者到底是什么

### 1.1 ChatGPT / Codex 的 "Test Android Apps"

来源：`github.com/openai/plugins` 的 `plugins/test-android-apps`，MIT，OpenAI，v0.1.2。
本机实体（两处，内容一致）：

- Codex 缓存：`C:\Users\20484\.codex\plugins\cache\openai-api-curated\test-android-apps\d420d130\`
- Trae CN 市场：`C:\Users\20484\.trae-cn\plugins\trae-remote-official\test-android-apps\0.1.2\`

全部文件清单（15 个）：

| 文件 | 大小 | 作用 |
|---|---|---|
| `.codex-plugin/plugin.json` | 1780 B | manifest |
| `agents/openai.yaml` | 380 B | 展示元数据 |
| `assets/app-icon.png` / `test-android-apps-small.svg` | 79 KB / 1.9 KB | 图标 |
| `plugin.lock.json` | 621 B | 打包来源 |
| `skills/android-emulator-qa/SKILL.md` | 3342 B | 模拟器 QA 流程 |
| `skills/android-emulator-qa/scripts/ui_pick.py` | 1936 B | 从 UI 树算点击坐标 |
| `skills/android-emulator-qa/scripts/ui_tree_summarize.py` | 3442 B | UI 树压缩成可读摘要 |
| `skills/android-performance/SKILL.md` | 13988 B | Simpleperf/Perfetto/gfxinfo/meminfo |
| `skills/android-performance/scripts/simpleperf_hotspots.sh` | 7506 B | 热点报告 |
| `skills/android-performance/scripts/heapprofd_reports.sh` | 3863 B | native 分配报告 |
| `LICENSE.txt`、`THIRD_PARTY_NOTICES.md`、`.success` | — | 许可与安装记录 |

`plugin.lock.json` 显示 `android-emulator-qa` 来自 `github openai/skills-internal` 的 `.codex/skills/android-emulator-qa`（ref `5a9bf9e14d3e8bdd93f046c01437a2e2f4369b86`）—— 也就是说，这个"插件"是把 OpenAI 内部 skill 打包出来的，不是为插件新写的。

`THIRD_PARTY_NOTICES.md` 进一步说明 Trae 那份是 Codex 生态的转封装：`Ecosystem: codex`、`Source path: /Users/bytedance/project/all-plugins/openai-plugins/plugins/test-android-apps`，只保留 `skills and MCP configuration`，丢掉 `.codex-plugin` 与 `agents`。

### 1.2 Tare

Tare = Simpleyyt（ai-manus 作者）的 AI 编码 agent 桌面端 + 手机 App，通过 `tare-bridge`（npm，`tare-bridge@0.0.5`）在 SSH 目标机上架桥，内置 Claude Agent SDK，其它 agent CLI（Codex / Cursor / Trae）走 ACP 适配。

对本机 tarball 做的否证：解包后全包执行
`Select-String -Pattern 'android|adb |emulator|logcat|uiautomator'` → **零命中**。
`acp/providers/trae.js`、`cursor.js` 证明它是多 agent CLI 的 ACP 桥接层，不含设备能力。
`Simpleyyt` 的公开仓库里也没有 `tare`（404）。作者确实在往容器化 Android 走（`device_redroid` fork + ai-manus roadmap 里的 `manus-sandbox-android`），但那是 roadmap / 私有产品，公开包里拿不到。

### 1.3 判定

| | ChatGPT Test Android Apps | Tare |
|---|---|---|
| 形态 | Skill 包（md + 2 py + 2 sh） | 桌面/手机 App + ACP 桥 |
| 自带模拟器 | ❌ 无 | ❌ 公开包无（roadmap 有 redroid） |
| 设备来源 | 用户的 `adb devices` | 用户机器上的 adb / 未来 sandbox |
| Android 测试能力 | 完整流程指令 | 未公开 |

**同族，不同物。** 都能让 agent「自己看效果、看日志、改错、复验」，但实现路径一个是 skill，一个是产品。

---

## 2. 插件里有没有模拟器？能不能替代 MuMu？

### 2.1 实证：没有

- 整个插件 **129 KB / 15 个文本文件**，最大文件是 79 KB 的 PNG 图标。一个 Android 系统镜像至少 1–4 GB。
- 插件全文正则 `avdmanager|system-image|sdkmanager|emulator\.exe|AVD|system image|qemu|redroid` → **零命中**。
- ChatGPT/Codex 应用包（`C:\Program Files\WindowsApps\OpenAI.Codex_26.1117.4957.0_x64__2p2nqsd0c76g0`）内搜 `emulator.exe|qemu-system*.exe|avdmanager.bat|sdkmanager.bat|adb.exe|scrcpy.exe` → **零命中**。
- 本机也不存在 `~/.android/avd`、`Android/Sdk/system-images`。
- 插件自己在 `skills/android-emulator-qa/agents/openai.yaml` 里把依赖写成外部 CLI：

```yaml
dependencies:
  tools:
    - type: "cli"
      value: "adb"       # Android Debug Bridge for emulator/app control
    - type: "cli"
      value: "python3"   # Run UI tree helper scripts
    - type: "cli"
      value: "gradle"    # Build and install app variants
```

它假设 `adb` 已经在 PATH 上、设备已经在跑。SKILL.md 里唯一与"设备从哪来"有关的一句就是：

> 1) List emulators and pick a serial: `adb devices`

### 2.2 结论：不能替代 MuMu，是 MuMu 的上层

插件只做"驱动 + 取证"：`am start`、`input tap/swipe/text`、`uiautomator dump`、`screencap`、`logcat`、`simpleperf`/`perfetto`/`gfxinfo`/`meminfo`。
这些命令**必须有一个 Android 设备在后面**。本机没有 SDK emulator，所以这个设备只能是 MuMu（或真机、或另装 SDK）。

本次验证正是这个关系：先 `MuMuManager control -v 1 launch` 把模拟器拉起来，`adb connect 127.0.0.1:16416`，插件才开始工作。

---

## 3. 已经落地的改动

### 3.1 安装位置

三方共用同一目录（`~/.codex/skills` 和 `~/.trae-cn/skills` 都是指向它的符号链接）：

```
C:\Users\20484\.agents\skills\
├── android-emulator-qa\   (SKILL.md, LICENSE.txt, agents/, scripts/ui_pick.py, scripts/ui_tree_summarize.py)
└── android-performance\   (SKILL.md, agents/, scripts/simpleperf_hotspots.sh, scripts/heapprofd_reports.sh)
```

DSH 侧通过 `@deepseek-ai/dsh-skill-filesystem` 的 user 层（`SkillSource: 'user-agents'`）加载，**热加载生效，无需重启**。

### 3.2 三处必要修复（上游代码在本机跑不起来）

**① `ui_pick.py` 中文崩溃**（真实 bug，非环境问题）

```python
# 原来：text = path.read_text()          # 用系统默认编码 = zh-CN Windows 上是 GBK
text = path.read_text(encoding="utf-8", errors="replace")
```

不修就报 `'gbk' codec can't decode byte 0xae in position 3154`，任何含中文的 UI 都算不出坐标（而这台机器上 MuMu 桌面全是中文）。

**② `android-performance/SKILL.md` 的 perfetto 启动参数在本机不存在**

Android 12 的 perfetto 不认识 `--background-wait`：

```
perfetto: unrecognized option `--background-wait'
```

改成运行时探测后回退：

```bash
BG_FLAG=--background-wait
adb -s "$SERIAL" shell "perfetto --background-wait --help >/dev/null 2>&1" || BG_FLAG=--background
```

**③ `simpleperf_hotspots.sh` 在 Windows 上找不到宿主 simpleperf**

脚本只 `find` 名为 `simpleperf` 的文件，而 Windows 预编译产物叫 `simpleperf.exe`，于是 NDK 装好了也照样报 `Could not find host Simpleperf on PATH or under: ...`：

```bash
# 原来
find ... -path '*/simpleperf' -type f -print
# 现在（同时补了 C:\Android\Sdk 等 Windows 搜索根）
find ... \( -path '*/simpleperf' -o -path '*/simpleperf.exe' \) -type f -print
```

---

## 4. 端到端验证记录（MuMu，Android 12，1080×1920）

设备：`MuMuManager control -v 1 launch` → `adb connect 127.0.0.1:16416` → `127.0.0.1:16416  device`

| 步骤 | 命令 | 结果 |
|---|---|---|
| 设备信息 | `getprop ro.build.version.release` | `12`；`ro.product.model` = `ALN-AL00`；`wm size` = `Physical size: 1080x1920` |
| 截图 | `exec-out screencap -p` | 1 921 651 B，PNG 有效（签名 + IEND 校验通过） |
| UI 树 | `exec-out uiautomator dump /dev/tty` | 26 489 B，尾部带 `UI hierchary dumped to: /dev/tty` 垃圾 |
| 树摘要 | `ui_tree_summarize.py` | 67 行可读骨架，脚本正确跳过尾部垃圾 |
| 坐标 | `ui_pick.py ui-tty.xml "设置"` | `660 988`（修复编码后） |
| 点击 | `input tap 660 988` | `topResumedActivity=com.android.settings/.Settings` ✅ |
| 启动 | `am force-stop` + `am start -n` | 回到 Settings ✅ |
| 包名 | `cmd package resolve-activity --brief` | `com.android.settings/.Settings` |
| 日志 | `logcat -c` / `--pid=<pid> -d` / `-b crash` | 均可用（`--pid` 需 `=` 形式；用 system_server 验证有输出） |
| 帧数据 | `dumpsys gfxinfo ... reset` / 读头行 | `Total frames rendered: 12`、`Janky frames: 0 (0.00%)`、p50 5 ms / p90 7 ms |
| 内存 | `dumpsys meminfo` | `TOTAL PSS: 56025  TOTAL RSS: 164048` |
| Perfetto | `perfetto --background -o ... -t 5s --app ...` | 1 749 050 B trace 成功落盘并 pull |
| Simpleperf | `simpleperf record -a -e task-clock -f 199 --duration 3` | `Samples recorded: 2 797`，report 出 4 个 `sh` 各 ~25% |
| Simpleperf 调用图 | `--call-graph fp` | 2 004 samples / 859 983 B perf.data，pull 成功 |
| 热点脚本 | `simpleperf_hotspots.sh perf.data . --serial ...` | `simpleperf-self.txt` 11 263 B、`-children.txt` 19 234 B、`.csv` 17 142 B |
| heapprofd 脚本 | `heapprofd_reports.sh heap.pftrace .`（`TRACE_PROCESSOR_SHELL`） | 4 个产物文件 + `heapprofd-health.txt` 带真实 buffer 统计 |

### 工具链依赖：已全部补齐

原先这五个依赖在本机都不存在，现在全部装好并逐个验证过路径解析（`Machine PATH` + `User PATH` 拼接后 `Get-Command`）：

| 依赖 | 现在的状态 | 落地路径 / 版本 |
|---|---|---|
| `rg` | ✅ 已装 | `C:\Tools\ripgrep\rg.exe` — `ripgrep 16.0.0 (rev 669cb4c755)` |
| `simpleperf`（主机） | ✅ 已装 | NDK 自带 `...\ndk\28.2.13676358\simpleperf\bin\windows\x86_64\simpleperf.exe` — `1.build.12821384`（已加进 `PATH`） |
| `simpleperf`（设备） | ✅ 已推 | 同版本 `bin\android\x86_64\simpleperf` → `/data/local/tmp/simpleperf`（MuMu 镜像本身不带） |
| `trace_processor_shell` | ✅ 已装 | `C:\Tools\perfetto\trace_processor_shell.exe` — `Perfetto v59.1` |
| `gradle` | ✅ 已装 | `C:\Tools\gradle\gradle-8.14.3\bin\gradle.bat` — `Gradle 8.14.3` + JDK 21 |
| Android SDK/NDK | ✅ 已装 | `C:\Android\Sdk`（platform-tools、build-tools;36.0.0、platforms;android-36、ndk;28.2.13676358） |

User 环境变量已写入：`ANDROID_HOME` / `ANDROID_SDK_ROOT` = `C:\Android\Sdk`、`ANDROID_NDK_HOME` = `...\ndk\28.2.13676358`、`TRACE_PROCESSOR_SHELL` = `C:\Tools\perfetto\trace_processor_shell.exe`。

**下载通道**（本机 GitHub release 直连被重置，记下来省事）：

| 东西 | 可用源 | 不可用源 |
|---|---|---|
| GitHub release | `https://gh-proxy.com/https://github.com/...`（206） | `github.com` 直连（exit 56）、`ghfast.top`、`ghproxy.net`、`mirror.ghproxy.com` |
| Perfetto 二进制 | `https://storage.googleapis.com/perfetto-luci-artifacts/v59.1/windows-amd64/trace_processor_shell.exe`（15 MB 单文件） | `windows-amd64.zip` 83 MB 走 gh-proxy 只有 ~40 KB/s；`get.perfetto.dev` 超时 |
| Gradle | `https://mirrors.cloud.tencent.com/gradle/gradle-<ver>-bin.zip` | `services.gradle.org` 的 zip（307→重置）、`downloads.gradle-dn.com` |
| Android SDK | `dl.google.com` | — |

`bash` 注意：PATH 上的 `bash` 是 WSL shim（跑起来报代理错误 + syntax error）。真正可用的是 `D:\Git\bin\bash.exe`，它带 `mktemp/grep/sed/awk/find`。两个 `.sh` 已通过 `bash -n` 语法检查。

### 仍然存在的两个物理限制（不是缺依赖）

1. **`heapprofd` 只能采可剖析的进程。** 对系统 app 实测：`approfd_producer.cc:954 3394 (com.android.settings) is not profileable.` — `adb root` 也解不开。必须用 `debuggable` 构建或 `android:profileable="true"` 的 app（也就是"自己测自己的 app"这个正常场景）。`heapprofd_reports.sh` 本身已验证跑通（空 trace 也 exit 0 并产出四个文件）。
2. **模拟器没有 PMU。** `cpu-cycles` / `instructions` 报 `Event type '...' is not supported on the device`；只有 `task-clock` 能出样本，调用图只能用 `--call-graph fp`（`-g` 与 `dwarf` 都报 `Invalid argument`）。所以 CPU 剖面在 MuMu 上做的是**相对热点排序**，不是硬件计数器级精确归因。

---

## 5. MuMu 实例的两个坑（本项目实测）

1. **`MuMuManager info` 必须带 `-v <index>`**，否则只回 `{"errcode": -21, "errmsg": "Missing param <vmindex> error !!!"}`。
2. **index 0 起不来，index 1 可以**：
   - `-v 0`（`vms\MuMuPlayer-12.0-1`）：`launch` 返回 errcode 0，`player_state` 到 `starting_rom` 后自行退出，`is_android_started` 始终 false。`VBox.log` 里有 `VERR_IOM_IOPORTS_ALREADY_MAPPED (-2652)` + 大量 `VAddressTerminateSubDevice` 错误（Hyper-V 已开启，`HypervisorPresent: True`）。
   - `-v 1`（`vms\MuMuPlayer-15.0-0`）：`player_state: start_finished`、`is_android_started: true`、`adb_port: 16416`、`android_version: "12.0"`。**用这个。**
3. adb 端口以 `info -v <n>` 的 `adb_port` 字段为准（16384 / 16416 都出现过），不要照抄 `vm_config.json` 的 port_forward 表。

---

## 6. 怎么用

设备就绪（一次性）：

```powershell
& "C:\MuMuPlayer2\nx_main\MuMuManager.exe" control -v 1 launch
adb connect 127.0.0.1:16416
adb devices
```

然后让 agent 载入 `android-emulator-qa`（UI 驱动/截图/日志）或 `android-performance`（CPU/帧/内存取证）。两者设计为组合使用：performance 的 SKILL.md 明确要求配合 emulator-qa 做设备选择、构建安装、UI 驱动。

一轮环境自检（换机器或重装后先跑这个，全绿就不用再折腾）：

```powershell
rg --version                    # ripgrep 16.0.0
adb --version                   # Android Debug Bridge 1.0.41
gradle --version                # Gradle 8.14.3
simpleperf --version            # Simpleperf 1.build.12821384
trace_processor_shell --version # Perfetto v59.1
sdkmanager --version            # 12.0
adb devices                     # 需要有 127.0.0.1:16416  device
```

---

## 7. 参考

- `https://github.com/openai/plugins` — `plugins/test-android-apps`（MIT）
- 本机 Codex 缓存：`C:\Users\20484\.codex\plugins\cache\openai-api-curated\test-android-apps\d420d130\`
- 本机 Trae 市场副本：`C:\Users\20484\.trae-cn\plugins\trae-remote-official\test-android-apps\0.1.2\`
- `https://www.npmjs.com/package/tare-bridge` — Tare 远程桥（MIT，Simpleyyt）
- `https://github.com/Simpleyyt/ai-manus` — 作者的 agent 项目，roadmap 含 mobile sandbox
