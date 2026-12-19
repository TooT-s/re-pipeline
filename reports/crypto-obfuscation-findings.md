# 加密/混淆能力边界：三平台实测结论

> **读前须知（2026-12-19 补）：本文有一项已撤回的判断** —— `BACKEND_FLAGS["cli-bn"]` 加过 `--timeout`，但驱动里根本没有 timeout（用 `update_analysis_and_wait()`），该参数传上去就丢。撤回见正文的 bug 表第 1 行。

> 2026-12-05。样本 `samples/*.apk` + `samples/_libs/*.so`。
> 这份文件记录的是**实测事实**，不是文档推测。每条都给了复现命令。

## 一句话结论

**JEB 的字符串解密能力只通过 `DECRYPTED_*` 事件流出，没有独立 API。**
所以 `cli-jeb analysis` 的 `crypto` 字段不是"调试信息"，它是 JEB 解密能力的唯一出口。
已把它做成一等公民（一次调用直接给结论），不必再手工拼
`analysis` + `decompiler-events --filter`。

## 一、JEB：6707 个类里，字符串解密器 0 个

扫 `jeb/bin/app/jeb.jar` 全部 6707 个类的**类名**（不看常量池任意字符串，否则
`Context` 会命中 604 个类）：

| 语义组 | 命中 | 说明 |
|---|---|---|
| `string_decrypt` | **0** | `StringDecrypt*/Decryptor/ConstPool/XorString/Unmask` 全无 |
| `antidebug` | **0** | `AntiDebug*/DebugDetect/RootDetect/HookDetect` 全无 |
| `deobfuscation` | 1 | 只有 `ActionAutoRenameAllData` + MCP schema |
| `emulation` | 7 | `IEmulatedAndroid` / `IAndroidEmulationHooks` / `IDexDecEmulator` / `EEmulator` / `IDSandboxHooks` |
| `symbolic` | 2 | **假阳性**：`sig.codeless.Constraint` 是签名匹配，不是符号执行 |

**结论**：JEB 没有"字符串解密器"这个组件，也没有反调试检测器，也没有符号求解。
它走的是**模拟执行**路线（`IEmulatedAndroid` + `EEmulator`），解密结果**只**通过
`DexDecompilerEvent$Type.DECRYPTED_STRING` / `DECRYPTED_BYTES` 流出。

复现：`D:\python.exe tmp\jeb_crypto_scan.py` → `tmp/jeb_crypto.json`

## 二、三平台加密 API 面

`tmp/crypto_survey.py` → `tmp/crypto_survey.json`（注意：脚本里 `JEB_JAR` 路径写错成
`jeb\tools\jeb.jar`，真路径是 `jeb\bin\app\jeb.jar`，故其 jeb 段是空的，
用上面的 `jeb_crypto_scan.py` 替代）。

- **BN**：`pattern_hits = {transform: 151, Transform: 982, encrypted: 5, get_strings: 5}`。
  有 `BNCreateStringDetector` 等 C API，但 Python 侧没有现成的"解混淆字符串"入口。
- **IDA**：`microcode` 命中 242 次（`ida_hexrays` 的 microcode 是手工去混淆的入口），
  `deobf`/`obfusc` 各 5 次（多为注释/文档）。`find_binary_sequence` 1 次。
  → IDA 的路线是**拿 microcode 自己写去混淆**，不是现成能力。

## 三、真实样本实测（决定性证据）

`cli-jeb analysis` 的 `crypto` 字段，三个加固样本：

| 样本 | 事件 | 明文 | 字节 | 结论 |
|---|---|---|---|---|
| `squids_packed_c1.apk`（阿里聚安全） | 241 | 236 | 2 | runtime-decrypt |
| `sui_target_c1.apk` | 1620 | 1311 | 295 | runtime-decrypt |
| `mcp_unlocked_c1.apk` | 588 | 554 | 25 | runtime-decrypt |

**关键对照**（`tmp/probe_crypto_samples.py`）：把解出的明文拿去 JEB 静态 `strings`
里查（34841 条 static strings）：

- `sui_target`：抽样 8 条明文，**8 条全部在静态 strings 里找不到** ——
  例如 `android.support.customtabs.ICustomTabsService`、
  `android.support.customtabs.ICustomTabsCallback`。
- `mcp_unlocked`：抽样 6 条，2 条找不到 —— 例如
  `android.resource://com.junge.algorithmAidePro`。

这是"静态度量看不到"的直接证明。静态扫描看到的字符串是**已经落在文件里的**；
JEB 给的是**代码将要构造出来的**。

## 四、加固壳的劫持链（squids 实测情报）

`squids_packed_c1.apk` 的 `DECRYPTED_STRING` 直接命中壳类
`com.SecShell.SecShell.AP`，解出的明文全部是 `"true"`，宿主是：

```
instantiateClassLoader(ClassLoader, ApplicationInfo) -> ClassLoader
instantiateApplication(ClassLoader, String) -> Application
instantiateProvider(...)
instantiateActivity(ClassLoader, String, Intent) -> Activity
instantiateReceiver(...)
```

这是阿里聚安全的**类加载器劫持链**：所有四大组件实例化都被壳接管。
另外 `com.SecShell.SecShell.H->ns(String)` 里有反射读
`android.app.ResourcesManager->mResourceImpls`，是资源替换点。

## 五、BN：373 秒买到的是什么（别试图"优化掉"）

`samples/_libs/mcp_unlocked__libcore.so`（1.4 MB）：

| 方式 | 字符串 | 耗时 |
|---|---|---|
| 原始字节扫描 | 2125 | **0.012 s** |
| `bn.load(update_analysis=False)` | **0** | 0.64 s |
| `update_analysis_and_wait()` | **7580** | **373.46 s** |

成本比 **30688 倍**。两个反直觉事实：

1. **懒加载拿不到任何东西**：`bv.strings` 和 `bv.functions` 都是 **0**。
   strings 是分析产物，不是文件内容。所以"跳过分析省时间"对任何依赖符号/
   函数的动词都是**功能失效**，不是优化。
2. 多出来的 5455 条**不是** BN 更会找字符串，而是它提取了**代码里的引用**
   （数据段没有连续 ASCII 的那些），并把字符串挂到函数/基本块上。

→ **纯列字符串用字节扫描（毫秒级）；要 xref/归属才开 BN 并接受数百秒。**
已写进 `ops/bn-batch.py:_open_view` 的 docstring，防止后来者加
`--no-analysis` 开关把它"优化"坏。

复现：`tmp/probe_bn_cost.py`、`tmp/probe_bn_lazy.py`

## 六、本轮修的真 bug

| # | bug | 症状 | 修法 |
|---|---|---|---|
| 1 | `BACKEND_FLAGS["cli-bn"]` 加过 `--timeout` | 驱动里**根本没有** timeout（用 `update_analysis_and_wait()`，时限由内核定）→ schema 宣传了传上去就丢的参数 | 撤回，并把这类盲区做进 selfcheck 的 `flags_in_driver_but_undeclared` |
| 2 | selfcheck 两个盲区 | F-05b（声明了却不可达）本轮复发 3 次，自检看不见 | 加 `flags_declared_but_unreachable` + `flags_in_driver_but_undeclared`，都并入 `consistent` |
| 3 | `analysis` 缺加密结论 | 调用方要手工拼两个动词再逐条读事件 | 新增 `_crypto_signals()`，`analysis` 直接给 `verdict`/计数/宿主/样本 |
| 4 | `analysis` 判据缺失 | 无断言，verdict 永远 unknown | 加"结构正确"判据；**不断言"有加密"**（无加密样本 events=0 是合法结论） |
| 5 | `crypto_survey.py` 的 JEB 路径 | `jeb\tools\jeb.jar` 不存在 → jeb 段全空 | 真路径 `jeb\bin\app\jeb.jar`，另写 `jeb_crypto_scan.py` |

## 七、热加载的真实状态（不要过度承诺）

`ops/stack_mcp.py` 有三层：

| 层 | 文件 | 状态 |
|---|---|---|
| L1 注册表 | `cli_backends.py` | **已热**（按 mtime reload，每次取注册表前再调） |
| L2 驱动 | `ops/*-batch.py` | **天生热**（每次调用起一次性子进程） |
| L3 服务本体 | `stack_mcp.py` | `stack_reload` 已实现并测试通过，但**当前进程用不上** |

**自举限制**：正在运行的 `stack_mcp` 是 **pid 5388，启动于 00:18:35**，
而 `stack_reload` 是 02:47 才写进去的。进程不会凭空获得启动时不存在的工具。
`ops/reload.log` 里 02:48–02:51 那四条是**测试脚本的一次性进程**，不是它。

→ 第一次生效必须重启 DSH；之后 L3 才真正热。
Windows 上 `execv` 会弄断 stdin 管道（实测同步服务的三策略全通，但真实
asyncio 服务失败），所以 `auto` 在 Windows 选 `exit` 模式（回包后退出，
客户端重连时拉起新镜像）。

## 八、最终状态

```
驱动语法   9/9 OK
selfcheck  10/10 consistent
动词总数   205
回归       24/24 pass
```

平台动词数：`ghidra 32 · bn 36 · jeb 30 · jadx 30 · idalib 27 · ida 16`
