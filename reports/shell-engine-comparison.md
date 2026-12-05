# shell 执行层对比实测报告

日期：2026-12-05 · 机器：Windows 11 (26200) x64 · DSH 0.2.3-alpha.2 线

## 0. 最重要的前提：`ops_bash` 已经不是 Git Bash

实测 `ops_bash` 内部环境：

```
BASH_VERSION = 5.3.20(1)-release
BASH  = C:/Users/20484/.dsh/dsh-ops/shells/niubash-prepared/e3765d43…4701/niu.exe
$0    = niu
```

`niu --version` → `Niubash 1.5.0 — bash-compatible shell for Windows, Linux, macOS, and Android`
`rubash git 29bbf52481c3` · `winuxcmd WinuxCmd 1.2.1`

即 **dsh-ops 0.5.7 已经把 ops_bash 接到了 niubash（rubash 引擎 + winuxcmd 工具链）上**，
不是 MSYS/Git Bash。所以「找一个比 ops_bash 更强的 bash 替代品」这个问题，
主体部分**已经完成了** —— 下面的实测就是证明它确实更强。

## 1. 语义兼容性：36/39 通过

`reports/shell-compat-probe.sh` 的结果：

| 项目 | 结果 |
|---|---|
| 花括号展开、算术、`for((;;))`、参数默认值/替换/子串/`${v^^}`/间接展开 | PASS |
| 索引数组、关联数组、`case` 通配、`until`、函数 + `local`、返回值 | PASS |
| 管道、`pipefail`、herestring、heredoc、嵌套命令替换、进程替换、`xargs` | PASS |
| fd 重定向、追加、`>\|`、`trap EXIT`、`trap ERR` | PASS |
| `grep` / `sed s///g` / `awk 求和` / `sort -n` / `cut -d` / `tr a-z A-Z` | PASS |
| **CJK 长度 `${#v}`** | **FAIL：得 6（按字节），应 2（按字符）** |
| **`jq`** | **FAIL：未安装** |
| 子 shell 隔离 `x=1;(x=2);echo $x` | PASS = 1（探针的期望值写错了，见下） |

「子 shell 隔离」最初报 FAIL 是**探针写错了期望值**：正确的 bash 行为就是 `1`
（子 shell 里改的 `x` 不外泄）。修正后 niubash 与 Git Bash 都返回 1，行为正确。

## 2. 与 Git Bash 的正面对比（同一台机器，`D:\Git\usr\bin\bash.exe` 5.3.15 cygwin）

### 2.1 POSIX 路径 → 原生路径的改写

```bash
node -e "print argv" /etc/passwd /usr/bin /tmp/x --out=/etc/y --path=/usr/z
```

| 引擎 | 实际到达 node 的 argv |
|---|---|
| **Git Bash** | `D:/Git/etc/passwd` · `D:/Git/usr/bin` · `C:/Users/20484/AppData/Local/Temp/x` · **`--out=D:/Git/etc/y`** · **`--path=D:/Git/usr/z`** |
| **niubash** | `…\winuxcmd\etc\passwd` · `…\winuxcmd\usr\bin` · `C:\Users\20484\AppData\Local\Temp\x` · **`--out=/etc/y`（未被改写）** · **`--path=/usr/z`（未被改写）** |

两者都会把「位置操作数」映射到各自的虚拟根，但**只有 Git Bash 会把 `--flag=value` 里的值也改掉**。
这正是 `MSYS2_ARG_CONV_EXCL='*'` 这类变通存在的原因；niubash 不需要。

### 2.2 awk 程序文本完整性（README 声称 MSYS 会破坏，实测证实）

```bash
printf 'x\n' | awk '/x/{print "yes"}'
```

| 引擎 | 结果 |
|---|---|
| **niubash** | `yes` |
| **Git Bash** | `awk: cmd. line:1: X:/{print "yes"}` → `syntax error` |

Git Bash 把程序文本里的 `/x/` 改成了 `X:/`，直接语法错误。
对一个要写 `awk '/pattern/{...}'` 的 agent 来说，这是**会静默产生错误结果的 bug**，
不是风格差异。

### 2.3 子 shell / 命令替换的开销

```bash
for i in $(seq 1 100); do x=$(echo a); done
```

| 引擎 | real |
|---|---|
| **niubash** | **0.026 s** |
| **Git Bash** | **1.643 s**（63×） |

与插件 README 公布的量级一致（它测得 300 次：11 ms vs 3052 ms）。
原因：MSYS2 每次命令替换/子 shell 都要 fork 一个兼容层进程，rubash 在进程内完成。

### 2.4 文件系统表面

| 根 | niubash 行为 |
|---|---|
| `/`、`/tmp`、`/usr`、`/usr/bin`、`/etc`、`/opt`、`/var` | 虚拟根，映射到 `…\winuxcmd\` 下，`cd` 可用 |
| `/tmp` 写入 | 落到 `%LOCALAPPDATA%\Temp`（`/tmp/niu-t.txt` 真实存在） |
| `/dev/null`、`/dev/urandom`、`/dev/stdin` | 可用 |
| **`/proc`** | **不存在**（依赖 `/proc/self/*` 的脚本会失败） |
| `/c`、`/d` | 真实盘符 |

`sed` 是引擎内建仿真（`type sed` → `sed is a shell emulation of …sed.exe`），
`grep`/`awk`/`find`/`git` 是 winuxcmd 里的真实 exe。

### 2.5 错误信息质量（对 agent 最重要的一项）

niubash：

```
…/shell-quality-probe.sh: line 23: this_command_does_not_exist: command not found
…/shell-quality-probe.sh: eval: line 26: syntax error: unexpected end of file from `if' command on line 25
…/shell-quality-probe.sh: line 27: cat: /nope/nope.txt: No such file or directory
…/shell-quality-probe.sh: line 29: cd: /nope: No such file or directory
```

退出码传播正确：`false→1`、未知命令→`127`、`sh -c 'exit 42'`→`42`。
**诊断前缀是脚本名而不是引擎安装路径**（这正是 rubash 补丁 `151-005` / `152-005` 修的东西）。
Git Bash 的前缀是 `/usr/bin/bash`，可读性差一档。

## 3. 「消耗」这项指标的真实归因

### 3.1 引擎固定开销

| 工具 | 一次 `echo hi` 的完整返回 |
|---|---|
| `ops_bash` | `[cwd: resolvedFrom="…"; cwdSource="workingDirectory"]` + `hi` + `[exit code: 0]` |
| `pwsh` | `hi` |

`ops_bash` 每次多约 2 行 ≈ 100 chars。历史上 632 次 pwsh 调用 ≈ 63K chars ——
**占全部工具输出 2.5%，不是 1.09 MB 的主因**。

### 3.2 真正的消耗闸门：64 KB 输出预算

`dsh-ops/lib/shells/constants.js:32` `DEFAULT_MAX_OUTPUT_BYTES = 64_000`，
`lib/projections/native/render.js:10` `NATIVE_OUTPUT_BYTES = 64 * 1024`。

本次实测执行 `seq 1 20000`（约 108 KB 文本）：

- 输出被 spill 到 `…\dsh-subprocess-…\stdout.log`
- 返回给模型的是**头 + `[...]` + 尾**，但仍有约 **25K token** 进入上下文
- 单次工具调用吃掉整个会话预算的 1/4

**结论：把 20 000 行打印出来这件事，任何 shell 引擎都救不了。**
`ctx_execute`（§4 规则）与 `| wc -l` 才是解法，换引擎无关。

### 3.3 值得装的一个插件：`dsh-pwsh-rtk-rewrite` 1.2.0

npm 上唯一明确以「省 token」为目标的 shell 执行器（MIT，mengqi1436，
`github.com/mengqi1436/DSH-Rtk-rewrite`，SLSA provenance 已验证）。

机制：每条命令先过 `rtk rewrite`（5 s 超时），命中则改写成 rtk 的等价形式再执行；
`RtkShellExecutor extends SandboxPwshExecutor`（win32）/ `SandboxBashExecutor`（linux/darwin）。

失败安全做得对：rtk 缺失 → ENOENT、无等价 → exit 1、被 deny → exit 2、超时/异常
**一律回退原命令**；只有 exit 0 或 3 才采纳改写。递归守卫 `isRtkInvocation` 覆盖
`rtk`/`rtk.exe`/绝对路径/引号/`ENV=x` 前缀/复合命令后段。

已知不覆盖：pwsh cmdlet 与 shell 内建、`sudo`、带重定向或命令替换的命令、
`npm test`/`pnpm test`、`dotnet test`、`ls|wc -l`。
**本机 `rtk` 未安装**，装插件前需先装 rtk 本体，否则所有命令都走回退路径（无收益）。

## 4. 结论

| 维度 | 谁最好 | 说明 |
|---|---|---|
| **更强（兼容性 + 语义）** | **niubash（= 现在的 ops_bash）** | 36/39 探针通过；Git Bash 有两处会**静默产生错误结果**的缺陷（argv 值改写、awk 程序文本破坏） |
| **更快** | niubash | 子 shell/命令替换 63× |
| **更不易出错** | niubash | 不改写 flag 值、诊断带脚本名与行号、退出码正确 |
| **更省 token** | **没有赢家** | 引擎开销差 100 chars/次；真正的闸门是 64 KB 输出预算与「别打印两万行」的纪律 |
| **可再加的增益** | `dsh-pwsh-rtk-rewrite` + `rtk` | 唯一针对「命令输出太啰嗦」做压缩的方案，需先装 rtk |

**所以：不需要换掉 ops_bash。** 它已经是这三个维度上的领先者，
换成 `dsh-bash-native`（另一个 rubash 封装）只会引入重复。
能做的三件事按收益排序：

1. **纪律**：任何可能 >200 行的输出先 `| wc -l` / `| head`，或走 `ctx_execute`。
   这一条比任何插件都省。
2. **装 rtk + `dsh-pwsh-rtk-rewrite`**：如果你确实想让「`git status` 类命令」的输出变短。
   风险低（失败自动回退原命令），但要先装 rtk 本体。
3. **修 locale 默认（真正的 bug，有确切修法）**

   现象：`${#中文}` = **6**（按字节），`${v:0:1}` = 乱码；rubash 补丁 `152-002`
   本意是「未设 locale 时默认按 UTF-8」，但实测没生效。

   根因在 dsh-ops 自己的代码里 —— `lib/shells/constants.js`：

   ```js
   export const ENV_OVERRIDES = Object.freeze({
       NO_COLOR: '1', TERM: 'dumb', PAGER: 'cat',
       GIT_PAGER: 'cat', LC_MESSAGES: 'C',
   });
   export function shellEnvOverrides(ambient = process.env, explicit = {}) {
       const env = { ...ENV_OVERRIDES, ...explicit };
       const all = explicit.LC_ALL ?? ambient.LC_ALL;
       if (typeof all === 'string' && all !== '') {
           env.LC_ALL = '';
           if (!(explicit.LC_CTYPE ?? ambient.LC_CTYPE)) env.LC_CTYPE = all;
       }
       return env;
   }
   ```

   宿主没设 `LC_ALL`（实测 `<unset>`），于是那段 `if` 整块跳过 ——
   **既没有 `LC_ALL`，也没有 `LC_CTYPE`**，引擎落到默认的 C locale，按字节处理。
   注释里声称「`LC_ALL=C` 会把 UTF-8 当字节、`wc -m` 对三个汉字报 9 而不是 3」，
   正是现在实际发生的事，只是原因不同。

   实测修法（不需要改代码）：**只要 `LC_CTYPE` 有值就恢复正常**：

   ```bash
   LC_CTYPE=C.UTF-8 bash -c 'v=中文; echo "${#v} [${v:0:1}]"'   # -> 2 [中]
   bash -c 'v=中文; echo "${#v} [${v:0:1}]"'                     # -> 6 [乱码]
   ```

   `LC_CTYPE` 有值时 `shellEnvOverrides` 的 `if` 里那句
   `if (!(explicit.LC_CTYPE ?? ambient.LC_CTYPE))` 才会被跳过，
   所以只需在**启动 DSH 的环境**里设 `LC_CTYPE=C.UTF-8`（不是 `LC_ALL=C`），
   一行即可，且不会影响消息目录（`LC_MESSAGES=C` 仍然管着拒绝签名匹配）。

不要做的：装 `dsh-bash-native`（与现有 niubash 同源、重复）、
装 `@mzzsfy/dsh-shell-select`（会替换默认 pwsh 工具，与你已装好的 pwsh 7 冲突）、
装 `nushell`（语法不兼容 bash，不能直接顶替）。
