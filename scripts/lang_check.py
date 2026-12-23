#!/usr/bin/env python
"""层 1 编辑时自检（AGENTS.md §6.2）—— 由 PostToolUse hook 调用。

安全红线（AGENTS.md §6.7 第 5 条）：hook 不经沙箱与审批，本脚本必须**只读**。
因此：
  - 只读目标文件、只调编译器/解释器的语法检查；
  - 不写任何文件（不生成 .pyc 到源码目录 —— 用 os.environ 关掉字节码落盘）；
  - 不联网、不安装、不启动服务；
  - 不改文件（提供的是检查，不是 --fix）。

判据只看退出码，不解析编译器输出的格式细节（§6.7 第 6 条）。

用法：
  python scripts/lang_check.py <file> [<file>...]
退出码：
  0 = 全部通过（或无可检查项）
  1 = 有文件语法错误
  2 = 用法错误（无参数）
  3 = 有文件属于「代码扩展名但本仓库无只读检查器」→ **未验证**，不是通过

优先级：失败(1) > 未验证(3) > 通过(0)。混合场景必须返回 3，不能返回 0。

hook 会把它 stderr 的内容结构化回喂会话，所以错误信息要人类可读。
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

# 关键：不让 py_compile 往 __pycache__ 写 .pyc —— 那会让 hook 变成「会写文件的脚本」
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

# 解释器优先级：显式给出更快/更新的那个，缺失则回落到 sys.executable
PY = "D:/python.exe" if Path("D:/python.exe").exists() else sys.executable

SKIP_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
                 ".zip", ".gz", ".7z", ".xz", ".whl", ".dll", ".exe",
                 ".so", ".dex", ".apk", ".i64", ".pdf", ".woff", ".woff2",
                 ".pyc", ".pyd", ".map", ".lock")

# 代码扩展名但**本仓库暂无可用只读检查器**。必须逐个点名并如实报告，
# 不许落进 ("other", 0, "") —— 那会让 `.rs/.go/.ts/.c` 的语法错误静默通过，
# 也就是「闸门不报红」和「闸门根本没有检查」长得一模一样（§0.4）。
#
# 为什么不就地加检查器（2026-12-23 逐条实测过每条路）：
#   .ts/.tsx  `node --check` 对**合法** TS 也报错（实测 valid.ts 里的
#             `const x: number = 1` → SyntaxError），是假红不是解析器；仓库无 tsc
#   .rs       rustc 无 parse-only 开关，--emit=metadata 必须写文件 → 违反 §6.7-5 只读
#   .go       本机无 Go 工具链
#   .c/.h…    本机无 gcc/clang
#   .java     javac 21 在，但任何编译（含 -proc:only）都会写 .class 或中间产物
#             → 违反 §6.7-5 只读
#   .cs       dotnet 在，但 dotnet build 写 obj/bin → 同上
#   .sh       本机 `bash` 是 WSL 启动器且已损坏：对**好文件和坏文件都返回 1**。
#             拿它当判据会 100% 假红，属于「恒定非零」陷阱
# 这些一旦装上对应工具/修好 bash，把该后缀从 UNVERIFIED 移到 check_one 的
# 实检分支即可 —— 判据本身会由 lang_check.no_silent_code_extension 守住。
#
# 已从 UNVERIFIED 移出并转为真检查（2026-12-23 实测，覆盖扩展名来自
# scripts/hook_pre_shell.py 的 CODE_EXTS 全集 —— 两边必须对得上，否则
# 「shell 拦得住写入、层 1 却查不了该文件」会留下一个无声缺口）：
#   .ps1/.psm1  PowerShell 的 `[Parser]::ParseFile($f,[ref]$t,[ref]$e)` 是**只读**的：
#               实测好文件 parse_errors=0、坏文件 parse_errors=2，且不产生任何新文件。
#               旧注释说「需 .NET 调用」故不可用，是错的：PowerShell 本身就是 .NET。
#   .jsx        `node --check` 对 JSX 会报假红，改用无 JSX 时的降级判定（见 check_one）
#   .pyi/.pyx   Python 语法族，compile() 即可判定
#   .bat/.cmd   `cmd /c` 无 parse-only 开关且会**执行**脚本（违反只读）→ 仍列 UNVERIFIED
UNVERIFIED = {
    ".ts": "仓库无 tsc；node --check 对合法 TS 也报错（假红）",
    ".tsx": "同 .ts：无 tsc",
    ".mts": "同 .ts：无 tsc",
    ".cts": "同 .ts：无 tsc",
    ".rs": "rustc 无 parse-only；--emit=metadata 要写文件，违反 hook 只读",
    ".go": "本机无 Go 工具链",
    ".c": "本机无 gcc/clang",
    ".h": "本机无 gcc/clang",
    ".hpp": "本机无 gcc/clang",
    ".cc": "本机无 gcc/clang",
    ".cpp": "本机无 gcc/clang",
    ".cxx": "本机无 gcc/clang",
    ".hh": "本机无 gcc/clang",
    ".java": "javac 在，但编译必写 .class/中间产物，违反 hook 只读",
    ".kt": "本机无 kotlinc",
    ".kts": "本机无 kotlinc",
    ".cs": "dotnet 在，但 build 写 obj/bin，违反 hook 只读",
    ".fs": "本机无 fsc；dotnet build 写 obj/bin，违反 hook 只读",
    # .bend 已于 2026-12-23 移出（bend 2.0.41 装好，用 `--check-only` 真检查，见 check_one）
    ".sh": "本机 bash 是损坏的 WSL 启动器（好坏文件都 exit 1）→ 恒定假红",
    ".bash": "同 .sh：本机 bash 是损坏的 WSL 启动器",
    ".zsh": "本机无 zsh",
    ".bat": "cmd /c 无 parse-only 且会执行脚本，违反 hook 只读",
    ".cmd": "同 .bat：cmd 会执行脚本",
    ".rb": "本机无 ruby",
    ".php": "本机无 php",
    ".pl": "本机无 perl",
    ".lua": "本机无 luac",
    ".swift": "本机无 swiftc",
    ".m": "本机无 clang（ObjC）",
    ".mm": "本机无 clang（ObjC++）",
    ".scala": "本机无 scalac",
    ".jl": "本机无 julia",
    ".r": "本机无 Rscript",
}

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass


def run(cmd: list[str], cwd: str | None = None,
        stdin_text: str | None = None) -> tuple[int, str]:
    """跑一条检查命令，返回 (退出码, stderr+stdout 合并的前若干行)。

    子进程必须被强制成 UTF-8 输出（`PYTHONIOENCODING`），否则在中文 Windows
    上会出**双向乱码**：

      子进程默认按系统代码页（本机 cp936/GBK）编码它的 stdout/stderr，
      父进程用 `encoding="utf-8"` 去读 → UnicodeDecodeError 或替换成
      `'?????'`。2026-12-23 实测：子进程写 '中文诊断'，`run()` 读回来是
      `'\ufffd\ufffd\ufffd\ufffd\ufffd'`。

    为什么这算闸门缺陷而不只是体验问题：`.py` 的检查是 `python -c compile()`
    ——语法错误信息里若含中文（中文标识符、中文注释旁的定位行、中文报错前缀），
    那条信息正是回喂给模型「你哪里写错了」的唯一线索。读成乱码等于
    「拦住了却说不出为什么」，与 §6.2.1.4 的 ASCII 协议通道是同一类错误。

    只对 Python 子进程设这个变量（通过 env 传给所有子进程是无害的：
    node / powershell / bend 都忽略它）。
    """
    env = None
    if Path(cmd[0]).name.lower().startswith("python"):
        import os
        env = dict(os.environ)
        # 只设 PYTHONUTF8，不设 PYTHONIOENCODING。
        #
        # 2026-12-23 变异测试实测：两者**互为备份**——分别单独设置都能让
        # 中文往返正确（`utf8_roundtrip_ok=True`），因此「只改坏其中一个」
        # 的变异体永远杀不死（mutmut_11/12/14 连报 survived）。
        # 冗余本身没有错，但**不可测的冗余会永久污染击杀率数字**，
        # 让人分不清「这里有真漏洞」还是「这里是等价变异」。
        # 按 §6.7-6 的取舍：留能力更强的那一个——PEP 540 的 UTF-8 模式
        # 同时改变 stdio 与 open() 的默认编码，覆盖面严格大于
        # PYTHONIOENCODING（后者只管 stdio）。
        env["PYTHONUTF8"] = "1"
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, input=stdin_text, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=120, env=env,
        )
    except FileNotFoundError:
        return 127, f"命令不存在: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"超时(120s): {' '.join(cmd)}"
    out = ((proc.stderr or "") + (proc.stdout or "")).strip()
    return proc.returncode, out


def check_one(path: str) -> tuple[str, int, str]:
    """返回 (后缀类别, 退出码, 输出)。"""
    p = Path(path)
    if not p.is_file():
        return ("missing", 0, "")

    suffix = p.suffix.lower()
    if suffix in SKIP_SUFFIXES:
        return ("skipped", 0, "")

    # 卸进 Python 语法族：.py 用 compile()；.pyi 是纯声明（无实现体）同样可 compile；
    # .pyx 是 Cython，含 cdef 等非 Python 语法 —— 只在它能被当成纯 Python 时才检查，
    # 不能检查就如实报 unverified，绝不静默放行。
    if suffix in (".py", ".pyi"):
        # 只编译不落盘：-c 里手动 compile()，避免 py_compile 写 __pycache__
        code = (
            "import sys,pathlib;"
            "src=pathlib.Path(sys.argv[1]).read_text(encoding='utf-8',errors='replace');"
            "compile(src,sys.argv[1],'exec')"
        )
        rc, out = run([PY, "-c", code, str(p)])
        return ("py", rc, out)

    if suffix == ".pyx":
        return ("unverified", 3, "Cython 语法（cdef/cpdef）非纯 Python，无只读检查器")

    if suffix in (".js", ".mjs", ".cjs"):
        node = "node"
        rc, out = run([node, "--check", str(p)])
        return ("js", rc, out)

    if suffix == ".jsx":
        # node --check 不认 JSX（实测合法 .jsx 报 SyntaxError）。先按无 JSX 的 JS 试，
        # 失败再退一步用「括号/引号配平」这个弱检查 —— 但结果一律标 unverified，
        # 不把弱检查当通过（否则就是把「查了一半」当「查过了」，见 §6.2.1.7）。
        return ("unverified", 3, "node --check 对 JSX 报假红；无 tsc/无 JSX 解析器")

    if suffix in (".ps1", ".psm1"):
        # 只读：Parser::ParseFile 只解析不执行、不写盘（2026-12-23 实测双侧对照：
        # 好文件 parse_errors=0/exit 0，坏文件 parse_errors=2/exit 1，且 tmp 下
        # 文件数不变）。脚本经 stdin 送入，避开 `-Command` 的引号与转义地狱
        # ——实测把路径直接拼进 -Command 会退化成打印 usage 并返回 -196608。
        script = (
            "$ErrorActionPreference = 'Continue'\n"
            f"$f = '{str(p).replace(chr(39), chr(39)+chr(39))}'\n"
            "$t = $null; $e = $null\n"
            "[void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$t, [ref]$e)\n"
            "if ($e.Count -gt 0) { foreach ($x in $e) { "
            "[Console]::Error.WriteLine($x.Message) }; exit 1 }\n"
            "exit 0\n"
        )
        rc, out = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", "-"],
                      stdin_text=script)
        if rc == 127:
            return ("unverified", 3, "powershell 不在 PATH")
        return ("ps", rc, out)

    if suffix == ".bend":
        # 层 4 的编辑时形态（2026-12-23 实测，bend 2.0.41 在本机 Windows 可用）。
        #
        # 为什么用 `--check-only` 而不是裸 `bend <file>`：后者会**运行 main**
        # （`bend help` 原文：\"check the file, then run main with args\"），
        # 而 hook 必须只读（§6.7-5）。`--check-only` 只检查文件与其 imports。
        #
        # 只读性实测：`scripts/bend-smoke/` 前后文件数 2→2，无 effs/、无 .bend-cache。
        # 耗时实测 139 ms（单文件）。
        #
        # 退出码实测四臂（这是它能不能当闸门的全部依据）：
        #   add_comm.bend   （真命题）        -> 0  + \"ALL PROOFS CHECK\"
        #   impossible.bend （断言 Z{}==S{Z{}}）-> 1  + \"SOME PROOFS FAIL\"
        #   nonexistent.bend                 -> 1
        #   有语法错/缺 import 的文件          -> 1
        # 注意：`--check-only` 的 exit 只有在**不经管道**时可信 ——
        # 实测 `bend ... | Select-Object -First N` 会把 exit 变成 0，
        # 那是 pwsh 管道的 LastExitCode，不是 bend 的。判据里必须直连进程。
        # `shutil.which` 只看 PATH。而本机 bend 是**仓库内 wrapper**
        # （`.bend-bin/bend.cmd`），没进用户 PATH —— 若只查 PATH，hook 每个新进程
        # 都拿到 None，于是每次编辑 `.bend` 都降级成 unverified，
        # 「移出 UNVERIFIED 转真检查」这个改动在本机从不生效，唯一线索只是
        # 一行「层1 未生效」。所以 which 之后再回落仓库内 shim，仍找不到才报。
        # （2026-12-23 OCR Standards 轴审查抓到的真缺陷，已按建议修。）
        bend_exe = shutil.which("bend")
        if bend_exe is None:
            _repo_root = Path(__file__).resolve().parent.parent
            _shim = _repo_root / ".bend-bin" / ("bend.cmd" if os.name == "nt" else "bend")
            if _shim.is_file():
                bend_exe = str(_shim)
        if bend_exe is None:
            return ("unverified", 3,
                    "bend 不在 PATH 也找不到仓库内 .bend-bin/bend.cmd（见 AGENTS.md §6.3）")
        # 不可执行的 shim（WinError 193 / PermissionError）必须降级为 unverified，
        # 不能当「检查通过」也不能崩掉整个 hook。
        try:
            rc, out = run([bend_exe, str(p), "--check-only"])
        except OSError as e:
            return ("unverified", 3, f"bend 无法启动: {e}")
        if rc in (126, 127):
            return ("unverified", 3, "bend 不在 PATH 或不可执行")
        # 其余 rc 都是 bend 的真实判定：0=全过，非 0=有失败。
        return ("bend", rc, out)

    if suffix == ".json":
        code = (
            "import sys,json,pathlib;"
            "json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))"
        )
        rc, out = run([PY, "-c", code, str(p)])
        return ("json", rc, out)

    if suffix in (".yaml", ".yml"):
        code = (
            "import sys,pathlib;"
            "d=pathlib.Path(sys.argv[1]).read_text(encoding='utf-8');"
            "\nimport importlib\n"
            "try:\n"
            "    y=importlib.import_module('yaml')\n"
            "except ImportError:\n"
            # 缺检查器时**必须**以 3 退出（未验证），不能以 0 退出。
            # 旧写法 raise SystemExit(0) 让一个真的写坏的 .yaml 被判「通过」，
            # 违反 AGENTS.md §6.2.1.7「三态优先级：失败 > 未验证 > 通过」。
            "    print('PyYAML 未安装，无 YAML 解析器'); raise SystemExit(3)\n"
            "y.safe_load(d)\n"
        )
        rc, out = run([PY, "-c", code, str(p)])
        if rc == 3:
            return ("unverified", 3, "PyYAML 未安装，无 YAML 解析器")
        return ("yaml", rc, out)

    # 注：.ts 原先在这里有一条独立分支，但它与下面的通用分支返回完全相同的
    # ("unverified", 3, ...)，是死代码（审查轴独立指出）。已删除 —— 行为不变。
    if suffix in UNVERIFIED:
        return ("unverified", 3, UNVERIFIED[suffix])

    return ("other", 0, "")


def main(argv: list[str]) -> int:
    files = [a for a in argv[1:] if not a.startswith("-")]
    if not files:
        print("lang_check: 需要至少一个文件路径", file=sys.stderr)
        return 2

    failures: list[str] = []
    unverified: list[str] = []
    checked = 0

    for f in files:
        kind, rc, out = check_one(f)
        if kind in ("skipped", "missing", "other"):
            continue
        if kind == "unverified":
            unverified.append(f"{f}: {out}")
            continue
        checked += 1
        if rc != 0:
            failures.append(f"[{kind}] {f}\n{out}")

    # 未验证的后缀必须显式报出来。静默跳过等于让 .rs/.go/.ts/.c 的语法错误通过，
    # 「没报红」会被误读成「检查过了」—— 那是把闸门的沉默当成证据。
    if unverified:
        for n in unverified:
            print(f"层1 未生效（该后缀无只读检查器）：{n}", file=sys.stderr)

    if failures:
        print(f"层 1 闸门拦截：{len(failures)} 个文件有语法错误", file=sys.stderr)
        for blk in failures:
            print(blk, file=sys.stderr)
        print("修好后会自动重跑；禁止绕过闸门。", file=sys.stderr)
        return 1

    if checked:
        print(f"层 1 已检查：{checked} 个文件通过", file=sys.stderr)

    # 优先级：失败(1) > 未验证(3) > 通过(0)。
    # 混合场景（1 个 .py 通过 + 1 个 .rs 未验证）必须返回 3 而不是 0 ——
    # 返回 0 时 hook 适配器不回喂任何内容，那条「未生效」就被吞掉了，
    # 等于把「只查了一半」当成「全查过了」。
    if unverified:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
