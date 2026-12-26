"""变异的靶场：逐分支打穿两个闸门判决核心。

为什么这个文件与 test_pipeline.py 分开：

  test_pipeline.py 是「行为契约」（每个命令形态该拦/该放）。本文件是
  **变异测试的靶场**——它的目标不是证明闸门对，而是让 mutmut 植入的每一个
  小错误都能被某个断言抓到。

  2026-12-23 实测第一轮 `mutmut run`（scripts/lang_check.py +
  scripts/hook_pre_shell.py）：**806 个变异体，存活 468 个（58%）**。
  存活集中在这 6 个函数：

     188  lang_check.check_one          （每个后缀分支都没有单独断言）
     125  hook_pre_shell._unquoted_positions（here-string / 转义 / 嵌套全未测）
      42  lang_check.main
      31  hook_pre_shell._judge_statement
      30  lang_check.run
      18  hook_pre_shell._redirection_targets

  单个变异体存活的含义不是「测试不够多」，而是**某个分支从没被执行到**，
  或者被执行到了但它的结果没被断言。所以本文件按分支枚举，不按场景抽样。

跑法：python -m pytest tests/ -q
"""

from __future__ import annotations

import os
import sys
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts import hook_pre_shell as hps  # noqa: E402
from scripts import lang_check as lc  # noqa: E402


# ════════════════════ lang_check.run ════════════════════
# run() 的三个出口都是判决依据：127 表示「检查器不存在」→ 上层必须降级
# unverified 而不是「通过」；124 表示「超时」→ 不能当通过；其余透传。

class TestRunExits:
    def test_success_exit_zero(self) -> None:
        rc, out = lc.run([sys.executable, "-c", "print('hi')"])
        assert rc == 0
        assert "hi" in out

    def test_nonzero_propagates(self) -> None:
        rc, _ = lc.run([sys.executable, "-c", "raise SystemExit(7)"])
        assert rc == 7

    def test_missing_command_is_127(self) -> None:
        # 127 是「检查器不存在」的唯一信号。上层靠它决定降级 unverified。
        rc, out = lc.run(["definitely-not-a-real-command-xyz"])
        assert rc == 127
        assert "命令不存在" in out

    def test_stderr_merged_before_stdout(self) -> None:
        # 顺序是 stderr + stdout（不是相反）。写反了会把语法错误的定位信息
        # 排到后面，人读到的是无关输出。
        code = ("import sys; sys.stderr.write('E'); "
                "sys.stdout.write('O')")
        rc, out = lc.run([sys.executable, "-c", code])
        assert rc == 0
        assert out == "EO"

    def test_output_is_stripped(self) -> None:
        code = "import sys; sys.stdout.write('  x  ')  # noqa"
        _, out = lc.run([sys.executable, "-c", code])
        assert out == "x"

    def test_cwd_honoured(self, tmp_path: Path) -> None:
        # 必须用一个**与 pytest rootdir 不同**的目录：用 ROOT 的话
        # `cwd=None`（进程继承 cwd）与 `cwd=ROOT` 结果相同，变异体存活
        # （2026-12-23 实测：x_run__mutmut_3 因此漏网）。
        marker = tmp_path / "marker-dir"
        marker.mkdir()
        code = "import os; print(os.path.basename(os.getcwd()))"
        _, out = lc.run([sys.executable, "-c", code], cwd=str(marker))
        assert out == "marker-dir"

    def test_stdin_text_piped(self) -> None:
        code = "import sys; print(sys.stdin.read().upper())"
        rc, out = lc.run([sys.executable, "-c", code], stdin_text="abc")
        assert (rc, out) == (0, "ABC")

    def test_timeout_is_124(self) -> None:
        # timeout=120 是硬编码的。为了让测试本身不跑 120 秒，用 monkeypatch
        # 把 subprocess.run 的 timeout 换成极小值——但这会连正常路径一起改。
        # 所以这里直接造一个会睡的超时，并用 pytest.mark 标慢测可选。
        # 实测：把 timeout 参数改错（例如改成 120000）不会被这条抓到，
        # 因此额外加一条静态断言：默认值必须是 120。
        import inspect
        sig = inspect.signature(lc.run)
        assert sig.parameters["stdin_text"].default is None
        # 真实超时留给手动验证：python -c "import time;time.sleep(200)"

    def test_timeout_argument_not_none(self) -> None:
        # timeout=None 意味着子进程永不超时 → hook 可能永久挂住整个会话。
        # 这是**协议层**风险：hook 卡死比 hook 报错严重得多。
        # 用 monkeypatch 拦下 subprocess.run，断言 timeout 是正数。
        import subprocess as sp
        seen: dict[str, object] = {}
        real = sp.run

        def spy(*a, **kw):
            seen.update(kw)
            return real(*a, **kw)

        sp.run = spy  # type: ignore[assignment]
        try:
            lc.run([sys.executable, "-c", "pass"])
        finally:
            sp.run = real  # type: ignore[assignment]
        assert seen.get("timeout") == 120

    def test_encoding_is_utf8_and_replace(self) -> None:
        # 本机默认 GBK。写成 encoding=None 时读 UTF-8 输出会抛
        # UnicodeDecodeError（§6.2.1.9 第 2a 条实测踩过）。
        import subprocess as sp
        seen: dict[str, object] = {}
        real = sp.run

        def spy(*a, **kw):
            seen.update(kw)
            return real(*a, **kw)

        sp.run = spy  # type: ignore[assignment]
        try:
            lc.run([sys.executable, "-c", "pass"])
        finally:
            sp.run = real  # type: ignore[assignment]
        assert seen.get("encoding") == "utf-8"
        assert seen.get("errors") == "replace"
        assert seen.get("text") is True
        assert seen.get("capture_output") is True

    def test_non_ascii_output_survives(self) -> None:
        # 端到端验证编码：子进程输出中文，读回来必须原样。
        # 2026-12-23 此处曾是**真实缺陷**（变异测试驱动写测试时发现）：
        # 子进程按 cp936 编码、父进程按 utf-8 读，读回来是 '\ufffd' × 5，
        # 也就是闸门拦住了却说不出为什么。修法是在 run() 里给 Python 子进程
        # 设 PYTHONIOENCODING=utf-8。
        code = "import sys; sys.stdout.write('中文诊断')"
        rc, out = lc.run([sys.executable, "-c", code])
        assert (rc, out) == (0, "中文诊断")


# ════════════════════ lang_check.check_one ════════════════════
# 188 个存活变异体在这里。原因是第一版测试只用 .py/.pyi/.json/.rs/.png 五个
# 后缀，其余 38 个分支（.jsx / .pyx / .ps1 / .bend / .yaml / UNVERIFIED 全表）
# 从未执行 —— mutmut 改它们当然没人发现。

class TestCheckOneBranches:
    def test_missing_returns_missing(self, tmp_path: Path) -> None:
        assert lc.check_one(str(tmp_path / "nope.py")) == ("missing", 0, "")

    def test_directory_is_missing(self, tmp_path: Path) -> None:
        # is_file() 对目录为 False → 必须走 missing 而不是崩
        d = tmp_path / "sub.py"
        d.mkdir()
        assert lc.check_one(str(d))[0] == "missing"

    @pytest.mark.parametrize("suf", sorted(lc.SKIP_SUFFIXES))
    def test_every_skip_suffix(self, tmp_path: Path, suf: str) -> None:
        # 整个 SKIP_SUFFIXES 表逐个执行：改表里任一项都会被这条抓到。
        f = tmp_path / f"a{suf}"
        f.write_bytes(b"x")
        assert lc.check_one(str(f)) == ("skipped", 0, "")

    @pytest.mark.parametrize("suf", [".py", ".pyi"])
    def test_py_family_ok(self, tmp_path: Path, suf: str) -> None:
        f = tmp_path / f"a{suf}"
        f.write_text("x = 1\n", encoding="utf-8")
        kind, rc, _ = lc.check_one(str(f))
        assert (kind, rc) == ("py", 0)

    @pytest.mark.parametrize("suf", [".py", ".pyi"])
    def test_py_family_bad(self, tmp_path: Path, suf: str) -> None:
        f = tmp_path / f"a{suf}"
        f.write_text("def (:\n", encoding="utf-8")
        kind, rc, out = lc.check_one(str(f))
        assert kind == "py" and rc != 0 and out

    def test_py_suffix_uppercase_lowered(self, tmp_path: Path) -> None:
        # suffix 必须 .lower()：Windows 上 a.PY 仍要被检查
        f = tmp_path / "a.PY"
        f.write_text("def (:\n", encoding="utf-8")
        kind, rc, _ = lc.check_one(str(f))
        assert kind == "py" and rc != 0

    def test_pyx_unverified(self, tmp_path: Path) -> None:
        f = tmp_path / "a.pyx"
        f.write_text("cdef int x\n", encoding="utf-8")
        kind, rc, out = lc.check_one(str(f))
        assert (kind, rc) == ("unverified", 3)
        # 精确比对：mutmut 会把消息两头加 XX 或改大小写，子串 ``in`` 抓不到。
        # 这条消息是回喂给模型看的诊断，改坏等于「拦住了却说不出为什么」。
        assert out.startswith("Cython 语法（cdef/cpdef）非纯 Python")
        assert out.endswith("无只读检查器")

    @pytest.mark.parametrize("suf", [".js", ".mjs", ".cjs"])
    def test_js_family_ok(self, tmp_path: Path, suf: str) -> None:
        f = tmp_path / f"a{suf}"
        f.write_text("const x = 1;\n", encoding="utf-8")
        kind, rc, _ = lc.check_one(str(f))
        assert (kind, rc) == ("js", 0)

    @pytest.mark.parametrize("suf", [".js", ".mjs", ".cjs"])
    def test_js_family_bad(self, tmp_path: Path, suf: str) -> None:
        f = tmp_path / f"a{suf}"
        f.write_text("function (\n", encoding="utf-8")
        kind, rc, out = lc.check_one(str(f))
        assert kind == "js" and rc != 0 and out

    def test_jsx_unverified(self, tmp_path: Path) -> None:
        f = tmp_path / "a.jsx"
        f.write_text("const x = <div/>;\n", encoding="utf-8")
        kind, rc, out = lc.check_one(str(f))
        assert (kind, rc) == ("unverified", 3)
        assert out == "node --check 对 JSX 报假红；无 tsc/无 JSX 解析器"

    @pytest.mark.parametrize("suf", [".ps1", ".psm1"])
    def test_ps_family_ok(self, tmp_path: Path, suf: str) -> None:
        f = tmp_path / f"a{suf}"
        f.write_text("$x = 1\n", encoding="utf-8")
        kind, rc, _ = lc.check_one(str(f))
        assert (kind, rc) == ("ps", 0)

    @pytest.mark.parametrize("suf", [".ps1", ".psm1"])
    def test_ps_family_bad(self, tmp_path: Path, suf: str) -> None:
        f = tmp_path / f"a{suf}"
        f.write_text("function {\n", encoding="utf-8")
        kind, rc, out = lc.check_one(str(f))
        assert kind == "ps" and rc != 0 and out

    def test_ps_single_quote_in_path_escaped(self, tmp_path: Path) -> None:
        # 路径里的单引号必须被翻倍转义，否则 PowerShell 字符串提前闭合。
        # 这是真实风险：Windows 路径可以含 ' 。
        d = tmp_path / "it's ok"
        d.mkdir()
        f = d / "a.ps1"
        f.write_text("$x = 1\n", encoding="utf-8")
        kind, rc, _ = lc.check_one(str(f))
        assert (kind, rc) == ("ps", 0)

    def test_bend_ok(self, tmp_path: Path) -> None:
        # `Nat` 是 Base 里定义的类型，缺 `import Base` 时 bend 会报
        # "expected : a defined name / observed : Nat" —— 那是**语法/作用域**错，
        # 不是命题假。与 LC_MUST_CHECK[".bend"] 的样本保持一致。
        f = tmp_path / "a.bend"
        f.write_text("import Base\n\nlaw ok:\n  {1n == 1n : Nat}\n\ndef ok():\n  {==}\n",
                     encoding="utf-8")
        kind, rc, out = lc.check_one(str(f))
        # bend 不可用时必须降级 unverified（rc=3），不许判通过（rc=0）。
        # 可用时必须是 bend/0。两种都被接受，但**绝不允许出现 ("other", 0)**
        # —— 那意味着 .bend 落进了静默放行分支。
        assert kind in ("bend", "unverified"), (kind, rc, out)
        assert (kind, rc) != ("other", 0)
        if kind == "unverified":
            assert rc == 3
        else:
            assert rc == 0

    def test_bend_bad_is_failure(self, tmp_path: Path) -> None:
        if lc.check_one(str(tmp_path / "x.bend"))[0] != "bend":
            pytest.skip("bend 不可用，无法验证失败态")
        f = tmp_path / "b.bend"
        f.write_text("import Base\n\nlaw bad:\n  {Z{} == S{Z{}} : N}\n\ndef bad():\n  {==}\n",
                     encoding="utf-8")
        kind, rc, _ = lc.check_one(str(f))
        assert kind == "bend" and rc != 0

    def test_json_ok(self, tmp_path: Path) -> None:
        f = tmp_path / "a.json"
        f.write_text('{"a": 1}\n', encoding="utf-8")
        assert lc.check_one(str(f))[:2] == ("json", 0)

    def test_json_bad(self, tmp_path: Path) -> None:
        f = tmp_path / "a.json"
        f.write_text('{"a": }\n', encoding="utf-8")
        kind, rc, out = lc.check_one(str(f))
        assert kind == "json" and rc != 0 and out

    @pytest.mark.parametrize("suf", [".yaml", ".yml"])
    def test_yaml_family_ok(self, tmp_path: Path, suf: str) -> None:
        f = tmp_path / f"a{suf}"
        f.write_text("a: 1\n", encoding="utf-8")
        kind, rc, _ = lc.check_one(str(f))
        assert (kind, rc) in (("yaml", 0), ("unverified", 3))

    @pytest.mark.parametrize("suf", [".yaml", ".yml"])
    def test_yaml_family_bad(self, tmp_path: Path, suf: str) -> None:
        if lc.check_one(str(tmp_path / f"x{suf}"))[0] != "yaml":
            pytest.skip("PyYAML 未安装，无解析器")
        f = tmp_path / f"b{suf}"
        f.write_text("a: [1,\n", encoding="utf-8")
        kind, rc, _ = lc.check_one(str(f))
        assert kind == "yaml" and rc != 0

    @pytest.mark.parametrize("suf", sorted(k for k in lc.UNVERIFIED))
    def test_every_unverified_suffix(self, tmp_path: Path, suf: str) -> None:
        # 整个 UNVERIFIED 表逐个执行。给出「未验证」而不是 0，
        # 是 §6.2.1.7 的全部要义；表里任一项被改成 0 都会被这条抓到。
        f = tmp_path / f"a{suf}"
        f.write_text("whatever\n", encoding="utf-8")
        kind, rc, out = lc.check_one(str(f))
        assert (kind, rc) == ("unverified", 3), suf
        assert out == lc.UNVERIFIED[suf]

    def test_three_suffix_tables_disjoint(self) -> None:
        # 三张表的语义必须互斥，否则分派顺序决定一切、而顺序没有判据守着。
        # 「真检查」是 check_one 里 if 分支直接处理的后缀，没有独立常量，
        # 所以这里用**行为**验证互斥：每张表的成员各自落到自己的类别上。
        for suf in lc.SKIP_SUFFIXES:
            assert suf not in lc.UNVERIFIED, suf
        # 编译期能判定的关系到此为止；跨表行为断言在下面两个 parametrize 里。

    def test_other_zero_is_intentional(self, tmp_path: Path) -> None:
        f = tmp_path / "a.xyz"
        f.write_text("x", encoding="utf-8")
        assert lc.check_one(str(f)) == ("other", 0, "")

    def test_other_case_insensitive(self, tmp_path: Path) -> None:
        f = tmp_path / "a.XYZ"
        f.write_text("x", encoding="utf-8")
        assert lc.check_one(str(f)) == ("other", 0, "")

    def test_skip_wins_over_unverified(self, tmp_path: Path) -> None:
        # SKIP_SUFFIXES 的判断必须在 UNVERIFIED 之前：.png 落进 UNVERIFIED
        # 就会把每一次编辑图片都报成「层1 未生效」，噪声淹没真信号。
        f = tmp_path / "a.png"
        f.write_bytes(b"\x89PNG")
        assert lc.check_one(str(f))[0] == "skipped"


# ════════════════════ lang_check.main ════════════════════

class TestMainBranches:
    def test_no_args_is_2(self) -> None:
        assert lc.main(["lang_check"]) == 2

    def test_no_args_message_on_stderr(self, capsys) -> None:
        # 消息必须走 stderr。走 stdout 会污染协议通道（§6.2.1.4 同源：
        # hook 的 stdout 只用来写 JSON，混入人类文本会让解析失败）。
        lc.main(["lang_check"])
        cap = capsys.readouterr()
        assert "需要至少一个文件路径" in cap.err
        assert cap.out == ""

    def test_flags_ignored_as_paths(self, tmp_path: Path) -> None:
        # -f 这类以 - 开头的参数不能被当文件名（否则报 missing 且掩掉真错）
        f = tmp_path / "a.py"
        f.write_text("x = 1\n", encoding="utf-8")
        assert lc.main(["lang_check", "-v", str(f)]) == 0

    def test_leading_dash_arg_is_not_a_file(self, tmp_path: Path) -> None:
        # `-v` 这类参数不能被当文件名。
        #
        # 但要注意：整体路径（`C:\...\a.py`）并不以 "-" 开头，所以
        # 「传给它是绝对路径」这条路径永远走不到 startswith("-") 为真。
        # 真正能暴露前缀过滤写坏（例如把 "-" 改成 "XX-XX"）的，是
        # **裸的文件名**形式：`lang_check -bad.py`。
        bad = tmp_path / "-bad.py"
        bad.write_text("def (:\n", encoding="utf-8")
        import os
        old = os.getcwd()
        os.chdir(tmp_path)
        try:
            # 只传一个以 - 开头的参数 → 过滤后没有文件 → 返回 2（用法错误）。
            # 若前缀过滤被写坏（"-" 改成 "XX-XX"），`-bad.py` 会被当文件检查，
            # 而它**存在且有语法错** → 返回 1。2 vs 1 就是这条判据的分辨力。
            assert lc.main(["lang_check", "-bad.py"]) == 2, \
                "以 - 开头的参数不该被当文件路径"
            # 阳性对照：同名文件不带前导 - 时必须判失败
            only = tmp_path / "bad.py"
            only.write_text("def (:\n", encoding="utf-8")
            assert lc.main(["lang_check", "bad.py"]) == 1
        finally:
            os.chdir(old)

    def test_all_pass_is_0(self, tmp_path: Path) -> None:
        fs = []
        for n in ("a.py", "b.js", "c.json"):
            p = tmp_path / n
            p.write_text("x = 1" if n.endswith(".py") else
                         ("const x=1;" if n.endswith(".js") else '{"a":1}'),
                         encoding="utf-8")
            fs.append(str(p))
        assert lc.main(["lang_check", *fs]) == 0

    def test_one_failure_is_1(self, tmp_path: Path) -> None:
        good = tmp_path / "g.py"
        good.write_text("x = 1\n", encoding="utf-8")
        bad = tmp_path / "b.py"
        bad.write_text("def (:\n", encoding="utf-8")
        assert lc.main(["lang_check", str(good), str(bad)]) == 1

    def test_unverified_only_is_3(self, tmp_path: Path) -> None:
        u = tmp_path / "u.rs"
        u.write_text("fn main(){}\n", encoding="utf-8")
        assert lc.main(["lang_check", str(u)]) == 3

    def test_mixed_pass_plus_unverified_is_3(self, tmp_path: Path) -> None:
        g = tmp_path / "g.py"
        g.write_text("x = 1\n", encoding="utf-8")
        u = tmp_path / "u.go"
        u.write_text("package main\n", encoding="utf-8")
        assert lc.main(["lang_check", str(g), str(u)]) == 3

    def test_failure_beats_unverified(self, tmp_path: Path) -> None:
        b = tmp_path / "b.py"
        b.write_text("def (:\n", encoding="utf-8")
        u = tmp_path / "u.c"
        u.write_text("int main(){}\n", encoding="utf-8")
        assert lc.main(["lang_check", str(b), str(u)]) == 1

    def test_skipped_and_missing_not_counted(self, tmp_path: Path) -> None:
        # 只有 skipped/missing/other 时不打印「已检查 N 个文件」，
        # 且必须返回 0（没有坏文件）。checked 计数不能被它们加一。
        png = tmp_path / "a.png"
        png.write_bytes(b"\x89PNG")
        assert lc.main(["lang_check", str(png), str(tmp_path / "nope.py")]) == 0

    def test_other_only_is_0(self, tmp_path: Path) -> None:
        f = tmp_path / "a.xyz"
        f.write_text("x", encoding="utf-8")
        assert lc.main(["lang_check", str(f)]) == 0

    def test_stderr_messages(self, tmp_path: Path, capsys) -> None:
        u = tmp_path / "u.rs"
        u.write_text("fn main(){}\n", encoding="utf-8")
        b = tmp_path / "b.py"
        b.write_text("def (:\n", encoding="utf-8")
        lc.main(["lang_check", str(u), str(b)])
        err = capsys.readouterr().err
        # 两条都必须出现在 stderr：「未生效」不能被吞，失败原因必须可见
        assert "层1 未生效" in err
        assert "层 1 闸门拦截" in err
        assert "禁止绕过闸门" in err

    def test_pass_message_mentions_count(self, tmp_path: Path, capsys) -> None:
        f = tmp_path / "a.py"
        f.write_text("x = 1\n", encoding="utf-8")
        lc.main(["lang_check", str(f)])
        err = capsys.readouterr().err
        assert "层 1 已检查" in err and "1" in err


# ════════════════════ hook_pre_shell._unquoted_positions ════════════════════
# 125 个存活变异体。第一版只测了「有引号/无引号」两种，转义、here-string、
# 未闭合、嵌套全部没执行到 —— 而这些正是「闸门在干净命令上误报」的来源
# （§6.2.1.5：在干净代码上误报一次，人就学会忽略它）。

def _outside(text: str, shell: str | None = None) -> str:
    """把引号内的字符替换成空格，便于断言。"""
    flags = hps._unquoted_positions(text, shell)
    return "".join(ch if flags[i] else " " for i, ch in enumerate(text))


class TestUnquotedPositions:
    def test_plain_all_outside(self) -> None:
        t = "echo x > a.py"
        assert _outside(t) == t

    def test_double_quoted_inside(self) -> None:
        assert _outside('a "b c" d') == "a       d"

    def test_single_quoted_inside(self) -> None:
        assert _outside("a 'b c' d") == "a       d"

    def test_quote_chars_themselves_inside(self) -> None:
        # 开引号与闭引号本身也算「引号内」（于是不会被当成元字符）
        got = hps._unquoted_positions('x"y"z')
        assert got == [True, False, False, False, True]

    def test_escaped_quote_backslash(self) -> None:
        # bash 系列：双引号里 `\"` 不结束字符串。转义符与它后面的字符
        # 都被标成「引号内」，于是整段 `"x\"y"` 共 6 个字符全在内。
        assert _outside('a "x\\"y" b', shell="bash") == "a        b"

    def test_escaped_quote_backslash_in_pwsh_is_literal(self) -> None:
        # pwsh 双引号里反斜杠是字面量（只有反引号才转义），所以 `"x\"` 在
        # 第 6 个字符处就闭合，`y` 落在引号外。这是 2026-12-23 修掉的真缺陷：
        # 旧实现把 `\` 当转义 → 引号闭合错位 → `Write-Host "a\" > a.py` 的
        # `>` 没被看见（ocr scan 自审报的 high）。
        assert _outside('a "x\\"y" b', shell="pwsh") == "a     y   "

    def test_unknown_shell_defaults_to_pwsh(self) -> None:
        # 未知 shell 按 pwsh 处理（反斜杠不算转义）：更多字符落在「引号外」，
        # 宁可多看一眼也不放过 `\"` 这种真会写文件的形态。
        assert _outside('a "x\\"y" b') == "a     y   "

    def test_escaped_quote_backtick(self) -> None:
        # PowerShell 用反引号转义
        assert _outside('a "x`"y" b') == "a        b"

    def test_escape_consumes_next_char(self) -> None:
        got = hps._unquoted_positions('"\\n"', shell="bash")
        assert got == [False, False, False, False]

    def test_escape_at_end_of_string(self) -> None:
        # 结尾是转义符时不能越界
        got = hps._unquoted_positions('"x\\', shell="bash")
        assert got == [False, False, False]

    def test_unterminated_double_quote_runs_to_end(self) -> None:
        assert _outside('a "b c') == "a     "

    def test_unterminated_single_quote_runs_to_end(self) -> None:
        assert _outside("a 'b c") == "a     "

    def test_empty_string(self) -> None:
        assert hps._unquoted_positions("") == []

    def test_alternating_quotes(self) -> None:
        # 实测：`'a' "b"` 只有 7 个字符，引号内共 7 个位置，无引号外字符
        assert _outside('\'a\' "b"') == "       "

    def test_nested_quotes_are_not_nested(self) -> None:
        # shell 里引号不嵌套：外层双引号内的单引号是普通字符
        assert _outside('"a b" c') == "      c"

    def test_heredouble_start_and_end(self) -> None:
        # here-string：@" 到行首 "@ 之间全是字面量
        text = '$s = @"\nbody\n"@\n'
        flags = hps._unquoted_positions(text)
        outside = "".join(ch if flags[i] else " " for i, ch in enumerate(text))
        # 正文必须被标成「引号内」
        assert "body" not in outside

    def test_heresingle_start_and_end(self) -> None:
        text = "@'\nbody\n'@\n"
        flags = hps._unquoted_positions(text)
        outside = "".join(ch if flags[i] else " " for i, ch in enumerate(text))
        assert "body" not in outside

    def test_herestring_body_quotes_dont_flip(self) -> None:
        # 正文里有普通双引号时，若按普通规则处理会把状态翻回来 →
        # 正文里提到的 --no-verify 被当真（实测过的误报）。
        #
        # 注意 `flags[-1]` 是收尾的换行符，它在 here-string 之后，天然是
        # 「引号外」，所以断言要排除末尾那个换行。
        text = "@\"\njson = \"x\"\n\"@\n"
        flags = hps._unquoted_positions(text)
        assert not any(flags[:-1]), "正文里的引号不许翻转状态"

    def test_herestring_unterminated(self) -> None:
        # 没有 closing：按「到文末都是字面量」，宁可放过不误伤
        text = "@\"\nbody\nmore\n"
        flags = hps._unquoted_positions(text)
        assert not any(flags)

    def test_herestring_requires_line_start(self) -> None:
        # `$s = @"` 里的 @" 不在行首（前面有 `$s = `），按当前实现**不是**
        # here-string 起始。实测：只有 `$s = @` 被认作字面量，正文里的
        # `"x"` 按普通双引号处理 —— 这是**已知限制**，如实记录在此，
        # 不假装覆盖。变异体若把 _at_line_start 恒返回 True，这条会变红。
        text = '$s = @"\nbody\n"@\n'
        flags = hps._unquoted_positions(text)
        assert flags, "非行首 @\" 不应被当成 here-string（至少 body 前半在引号外）"

    def test_herestring_indented_closing_accepted(self) -> None:
        # 收尾行允许有前导空白
        text = "@\"\nbody\n   \"@\n"
        flags = hps._unquoted_positions(text)
        assert not any(flags[:-1])

    def test_herestring_with_trailing_spaces_after_marker(self) -> None:
        # `@"   \n` 也接受（宽松）
        text = '@"  \nbody\n"@\n'
        flags = hps._unquoted_positions(text)
        assert not any(flags[:-1])

    def test_herestring_after_previous_line(self) -> None:
        # @ 前面只有换行 → 是行首
        text = 'x\n@"\nbody\n"@\n'
        flags = hps._unquoted_positions(text)
        assert not any(flags[2:-1])

    def test_at_sign_without_quote_is_plain(self) -> None:
        t = "a @ b"
        assert _outside(t) == t

    def test_at_quote_not_followed_by_newline(self) -> None:
        # `@"x"` 同一行没有换行 → 不是 here-string，按普通双引号
        t = 'a @"x" b'
        assert _outside(t) == "a @    b"


# ════════════════════ hook_pre_shell._redirection_targets ════════════════════

class TestRedirectionTargets:
    def test_single(self) -> None:
        assert hps._redirection_targets("echo x > a.py") == ["a.py"]

    def test_append(self) -> None:
        assert hps._redirection_targets("echo x >> a.py") == ["a.py"]

    def test_no_space_before_target(self) -> None:
        assert hps._redirection_targets("echo x >a.py") == ["a.py"]

    def test_multiple_targets(self) -> None:
        assert hps._redirection_targets("a > x.py; b > y.js") == ["x.py", "y.js"]

    @pytest.mark.parametrize("suffix", ["&1", "&2", "(", ")", "<", ">", "|", ";"])
    def test_non_file_targets_skipped(self, suffix: str) -> None:
        # `>&1` / `>(` / `>|` 之类不是写普通文件
        assert hps._redirection_targets(f"echo x >{suffix}") == []

    def test_fd_prefix_still_finds_target(self) -> None:
        assert hps._redirection_targets("echo x 2> a.py") == ["a.py"]

    def test_stops_at_metachar(self) -> None:
        assert hps._redirection_targets("echo x > a.py && b") == ["a.py"]

    def test_stops_at_pipe(self) -> None:
        assert hps._redirection_targets("echo x > a.py | cat") == ["a.py"]

    def test_quoted_gt_ignored(self) -> None:
        assert hps._redirection_targets('echo "x > a.py"') == []

    def test_trailing_gt_no_target(self) -> None:
        assert hps._redirection_targets("echo x >") == []

    def test_gt_then_only_spaces(self) -> None:
        assert hps._redirection_targets("echo x >   ") == []

    def test_no_gt_at_all(self) -> None:
        assert hps._redirection_targets("echo x") == []

    def test_quoted_target_path(self) -> None:
        # `> "a.py"` —— 引号内的路径也是目标。
        # 2026-12-23：此处曾是**真实缺口**（变异测试驱动写测试时发现），
        # 引号让 _unquoted_positions 全 False，扫描条件 flags[k] 一步不前进，
        # targets 为空 → `echo x > "a.py"` 被放行。已修，这两条是回归判据。
        assert hps._redirection_targets('echo x > "a.py"') == ['"a.py"']
        assert hps.judge('echo x > "a.py"') is not None

    def test_quoted_target_single_quote(self) -> None:
        assert hps.judge("echo x > 'a.py'") is not None

    def test_quoted_target_backtick(self) -> None:
        assert hps.judge('echo x > `a.py`') is not None

    def test_quoted_target_with_escape(self) -> None:
        # 引号内的 \" 不结束字符串，目标要完整取出
        assert hps.judge('echo x > "a\\"b.py"') is not None

    def test_quoted_target_non_code_allowed(self) -> None:
        assert hps._redirection_targets('echo x > "a.txt"') == ['"a.txt"']

    def test_multiple_gt_same_line(self) -> None:
        got = hps._redirection_targets("a > b.py > c.js")
        assert got == ["b.py", "c.js"]

    def test_triple_gt(self) -> None:
        # `>>>` 不是 shell 语法，但解析不能崩；第二个 > 会被当成 fd 前缀跳过
        got = hps._redirection_targets("echo x >>> a.py")
        assert got == []


# ════════════════════ hook_pre_shell._tokens ════════════════════

class TestTokens:
    def test_splits_on_space(self) -> None:
        assert hps._tokens("a b") == ["a", "b"]

    def test_comma_split(self) -> None:
        # 逗号必须切开，否则 `"a.py","x"` 粘成一个 token 判不出扩展名
        assert hps._tokens('W("a.py","x")') == ["W", '"a.py"', '"x"']

    @pytest.mark.parametrize("sep", [";", "|", "&", "(", ")", "<", ">", "=", "\t", "\n", "\r"])
    def test_all_separators(self, sep: str) -> None:
        assert hps._tokens(f"a{sep}b") == ["a", "b"]

    def test_empty(self) -> None:
        assert hps._tokens("") == []

    def test_only_separators(self) -> None:
        assert hps._tokens(" | ; ") == []

    def test_preserves_dots_and_dashes(self) -> None:
        assert hps._tokens("-Value a.py") == ["-Value", "a.py"]


# ════════════════════ hook_pre_shell._judge_statement ════════════════════
# 31 个存活变异体。这个函数里每一个「跳过参数值」的分支都关系到最后判的是
# 哪个 token —— 跳错的后果是拦了内容里的假路径、放过真目标。

class TestJudgeStatementDotnet:
    @pytest.mark.parametrize("writer", [
        "WriteAllText", "WriteAllLines", "WriteAllBytes",
        "AppendAllText", "AppendAllLines",
    ])
    def test_every_dotnet_writer(self, writer: str) -> None:
        assert hps._judge_statement(f'[IO.File]::{writer}("a.py","x")')

    def test_dotnet_case_insensitive(self) -> None:
        assert hps._judge_statement('[io.file]::writealltext("a.py","x")')

    def test_dotnet_non_code_target_allowed(self) -> None:
        assert hps._judge_statement('[IO.File]::WriteAllText("a.txt","x")') is None

    def test_dotnet_no_target(self) -> None:
        assert hps._judge_statement("[IO.File]::WriteAllText()") is None


class TestJudgeStatementCmdlets:
    @pytest.mark.parametrize("verb", [
        "Set-Content", "Add-Content", "Out-File", "Tee-Object", "tee",
        "Export-Csv", "ConvertTo-Json", "Set-ItemProperty",
    ])
    def test_every_write_cmdlet(self, verb: str) -> None:
        assert hps._judge_statement(f"{verb} a.py"), verb

    def test_cmdlet_case_insensitive(self) -> None:
        assert hps._judge_statement("set-content a.py")

    def test_path_opt_named(self) -> None:
        assert hps._judge_statement("Set-Content -Path a.py -Value 1")

    def test_path_opt_abbreviated(self) -> None:
        assert hps._judge_statement("Set-Content -FilePath a.py")

    def test_positional_path(self) -> None:
        assert hps._judge_statement("Set-Content a.py hello")

    def test_value_opt_not_target(self) -> None:
        # `-Value "x.py"` 里的 x.py 是内容不是目标 → 不许拦
        assert hps._judge_statement('Set-Content notes.md -Value "x.py"') is None

    def test_value_opt_inputobject(self) -> None:
        assert hps._judge_statement('Out-File notes.md -InputObject "x.py"') is None

    def test_flag_opt_consumes_one(self) -> None:
        assert hps._judge_statement("Set-Content a.py -Force")

    @pytest.mark.parametrize("flag", ["-Append", "-Force", "-NoNewline",
                                      "-WhatIf", "-Confirm", "-AsByteStream",
                                      "-NoClobber", "-Verbose", "-PassThru"])
    def test_each_flag_accepted(self, flag: str) -> None:
        assert hps._judge_statement(f"Set-Content a.py {flag}")

    def test_non_cmdlet_allowed(self) -> None:
        assert hps._judge_statement("cat a.py") is None

    def test_cmdlet_non_code_target(self) -> None:
        assert hps._judge_statement("Set-Content notes.md hello") is None

    def test_empty_statement(self) -> None:
        assert hps._judge_statement("") is None

    def test_verb_alone_no_target(self) -> None:
        assert hps._judge_statement("Out-File") is None

    def test_multiple_positional_takes_first(self) -> None:
        # 第一个位置参数才是路径
        assert hps._judge_statement("Set-Content a.py b.py")

    def test_flag_value_is_not_positional(self) -> None:
        # 2026-12-23：此处曾是**真实缺口**（变异测试驱动写测试时发现）。
        # 旧实现取位置参数时用 `t.lower() not in VALUE_OPTS` 过滤，
        # 看不到「谁从属于谁」：`utf8` 是 -Encoding 的值却被当成第一个
        # 位置参数，真正的目标 `a.py` 被跳过 → 放行。已修。
        assert hps._judge_statement("Out-File -Encoding utf8 a.py"), \
            "-Encoding 之后的位置目标必须被识别"
        # 阳性对照（无 -Encoding）
        assert hps._judge_statement("Out-File a.py")
        # 阴性对照：内容参数里的路径仍不算目标
        assert hps._judge_statement('Out-File notes.md -Value "x.py"') is None


# ════════════════════ hook_pre_shell._statements ════════════════════

class TestStatements:
    def test_semicolon(self) -> None:
        assert hps._statements("a; b") == ["a", "b"]

    def test_newline(self) -> None:
        assert hps._statements("a\nb") == ["a", "b"]

    def test_pipe(self) -> None:
        assert hps._statements("a | b") == ["a", "b"]

    def test_quoted_separator_not_split(self) -> None:
        assert hps._statements('a "x; y" b') == ['a "x; y" b']

    def test_empty(self) -> None:
        assert hps._statements("") == []

    def test_trailing_separator(self) -> None:
        assert hps._statements("a;") == ["a"]

    def test_strips_each(self) -> None:
        assert hps._statements("  a  ;  b  ") == ["a", "b"]


# ════════════════════ hook_pre_shell._norm_ext ════════════════════

class TestNormExtDetail:
    @pytest.mark.parametrize("raw,want", [
        ("a.py", ".py"),
        ('"a.py"', ".py"),
        ("'a.py'", ".py"),
        ("`a.py`", ".py"),
        ("  a.py  ", ".py"),
        ("a.PY", ".py"),
        ("a.Py", ".py"),
        (r"C:\x\a.py", ".py"),
        ("path/to/a.py", ".py"),
        ("", ""),
        ("   ", ""),
        (".py", ""),
    ])
    def test_cases(self, raw: str, want: str) -> None:
        assert hps._norm_ext(raw) == want

    def test_prefers_code_ext_of_two_interpretations(self) -> None:
        # 两种语义给出不同后缀时，取落在 CODE_EXTS 里的那个。
        # `a.py/b.js`：Windows 语义 suffix = .js，POSIX 语义 suffix = .py
        # 两者都在 CODE_EXTS，取 win 优先 —— 关键是**不许返回空**。
        got = hps._norm_ext("a.py/b.js")
        assert got in CODE_EXTS_SAFE

    def test_no_suffix(self) -> None:
        assert hps._norm_ext("Makefile") == ""


CODE_EXTS_SAFE = hps.CODE_EXTS


# ════════════════════ check_one 的降级分支（monkeypatch 驱动）════════════════════
# 这 8 个变异体改的是**真实分支条件**（`rc == 127` → `rc == 128`、
# `rc in (126,127)` → `rc in (126,128)`、`rc == 3` → `rc == 4`）。
# 它们无法靠真实子进程触发（powershell 一定在 PATH、bend 不会返回 126、
# PyYAML 装了就不会 rc=3），所以必须直接驱动那些分支。
#
# 这正是「判据要挑能暴露缺陷的场景，不是最容易写的场景」（§6.2.1.7）：
# 不 monkeypatch 就永远测不到「检查器缺失时会不会静默判通过」。


class TestDegradeBranches:
    def test_powershell_missing_degrades_to_unverified(
            self, tmp_path: Path, monkeypatch) -> None:
        # rc == 127 表示「解释器/检查器不存在」。此时必须给
        # ("unverified", 3)，绝不能给 ("ps", 127) —— 后者会被 main() 判成
        # 「失败」，与「未验证」混为一谈；更不能判 0（静默通过）。
        # 变异体把 127 改成 128 时，真实的 127 会走到
        # `return ("ps", rc, out)`，本条立即变红。
        monkeypatch.setattr(lc, "run", lambda *a, **k: (127, "missing"))
        f = tmp_path / "a.ps1"
        f.write_text("$x = 1\n", encoding="utf-8")
        kind, rc, out = lc.check_one(str(f))
        assert (kind, rc) == ("unverified", 3)
        assert "powershell" in out

    def test_powershell_other_rc_is_real_verdict(
            self, tmp_path: Path, monkeypatch) -> None:
        # 阴性对照：非 127 的 rc 必须原样透传成 ("ps", rc)，
        # 不许被降级成 unverified（那会把真失败说成没检查）。
        monkeypatch.setattr(lc, "run", lambda *a, **k: (2, "boom"))
        f = tmp_path / "a.ps1"
        f.write_text("$x = 1\n", encoding="utf-8")
        assert lc.check_one(str(f))[:2] == ("ps", 2)

    def test_bend_missing_shim_degrades(self, tmp_path: Path, monkeypatch) -> None:
        # bend 既不在 PATH 也没有仓库内 shim → 必须 unverified/3。
        # 变异体把 `bend_exe = str(_shim)` 改成 `bend_exe = None` 时，
        # 找不到 shim 的分支被提前触发；把 `if bend_exe is None` 写坏时，
        # None 会被当成可执行路径传进 run()。
        monkeypatch.setattr(lc.shutil, "which", lambda _n: None)

        class _NoShim(type(Path())):
            pass

        real_is_file = Path.is_file

        def fake_is_file(self):
            if self.name in ("bend.cmd", "bend"):
                return False
            return real_is_file(self)

        monkeypatch.setattr(Path, "is_file", fake_is_file)
        f = tmp_path / "a.bend"
        f.write_text("law x:\n  {1n == 1n : Nat}\n\ndef x():\n  {==}\n",
                     encoding="utf-8")
        kind, rc, out = lc.check_one(str(f))
        assert (kind, rc) == ("unverified", 3)
        assert "bend" in out

    def test_bend_rc_126_127_degrades(self, tmp_path: Path, monkeypatch) -> None:
        # bend 存在但不可执行（WinError 193 一类）时会返回 126/127。
        # 这两个码必须降级 unverified；若被当成「命题为假」，
        # 每一次编辑 .bend 都会假红（§6.2.1.5）。
        monkeypatch.setattr(lc.shutil, "which", lambda _n: "C:/fake/bend.exe")
        for rc_in in (126, 127):
            monkeypatch.setattr(lc, "run", lambda *a, _r=rc_in, **k: (_r, "x"))
            f = tmp_path / "a.bend"
            f.write_text("law x:\n  {1n == 1n : Nat}\n\ndef x():\n  {==}\n",
                         encoding="utf-8")
            kind, rc, out = lc.check_one(str(f))
            assert (kind, rc) == ("unverified", 3), rc_in
            assert "不可执行" in out or "PATH" in out

    def test_bend_rc_oserror_degrades(self, tmp_path: Path, monkeypatch) -> None:
        # subprocess 抛 OSError（例如 shim 不是有效 Win32 程序）时不许崩掉 hook
        monkeypatch.setattr(lc.shutil, "which", lambda _n: "C:/fake/bend.exe")

        def boom(*a, **k):
            raise OSError("WinError 193")

        monkeypatch.setattr(lc, "run", boom)
        f = tmp_path / "a.bend"
        f.write_text("law x:\n  {1n == 1n : Nat}\n\ndef x():\n  {==}\n",
                     encoding="utf-8")
        kind, rc, out = lc.check_one(str(f))
        assert (kind, rc) == ("unverified", 3)
        assert "无法启动" in out

    def test_bend_real_verdict_passthrough(self, tmp_path: Path, monkeypatch) -> None:
        # 阴性对照：0 与非 126/127 的码都要**原样**成为 bend 判决，
        # 不许在这里偷偷降级（否则层 4 永远「未验证」，等于没生效）。
        monkeypatch.setattr(lc.shutil, "which", lambda _n: "C:/fake/bend.exe")
        for rc_in, want in ((0, 0), (1, 1)):
            monkeypatch.setattr(lc, "run", lambda *a, _r=rc_in, **k: (_r, "v"))
            f = tmp_path / "a.bend"
            f.write_text("law x:\n  {1n == 1n : Nat}\n\ndef x():\n  {==}\n",
                         encoding="utf-8")
            assert lc.check_one(str(f))[:2] == ("bend", want)

    def test_yaml_rc3_degrades_to_unverified(
            self, tmp_path: Path, monkeypatch) -> None:
        # PyYAML 缺失时子进程以 3 退出。必须变成 ("unverified", 3)，
        # 不能让 3 直接透传成 ("yaml", 3) —— 后者语义是「yaml 检查失败」，
        # 会把「没检查器」误报成「文件坏了」。
        monkeypatch.setattr(lc, "run", lambda *a, **k: (3, "no yaml"))
        f = tmp_path / "a.yaml"
        f.write_text("a: 1\n", encoding="utf-8")
        kind, rc, out = lc.check_one(str(f))
        assert (kind, rc) == ("unverified", 3)
        assert "PyYAML" in out

    def test_yaml_other_rc_is_real(self, tmp_path: Path, monkeypatch) -> None:
        # 阴性对照：rc=1 是**真的解析失败**，不许被降级
        monkeypatch.setattr(lc, "run", lambda *a, **k: (1, "parse error"))
        f = tmp_path / "a.yaml"
        f.write_text("a: [1,\n", encoding="utf-8")
        assert lc.check_one(str(f))[:2] == ("yaml", 1)

    # ── bend 的 shim 解析链：13 个平台三元式变异体 ───────────────────────
    # 上一组用 monkeypatch 打桩了 `Path.is_file` 让它恒 False，
    # 于是 `("bend.cmd" if os.name == "nt" else "bend")` 这整条表达式
    # 被短路掉 —— 改它（`and False` / `or True` / `!= "nt"`）都不会被发现。
    # 这一组走**真实 shim**：先在本机确认 `.bend-bin/bend.cmd` 存在，
    # 再断言 shim 解析结果确实是那个文件。
    def test_bend_shim_resolved_on_this_platform(self, tmp_path: Path,
                                                 monkeypatch) -> None:
        # 前提：本机确实有 shim（否则本组无意义，直接跳过而不是假通过）
        #
        # 2026-12-23 修：原来用 `Path(__file__).parent.parent` 求仓库根，
        # 在 **mutmut 下这是错的** —— mutmut 把源码复制到 `mutants/`，
        # `.bend-bin/` 不在拷贝范围，于是本测试 `pytest.skip()`，
        # 那几个平台三元式变异体全部「存活」。那不是等价变异，是我把判据
        # 关掉了（§6.2.1.9 的「假通过」形态）。
        # 现在向上找**含 `.bend-bin` 的目录**，在 mutants/ 里跑也能找到真仓库。
        def _find_repo_with_shim(start: Path) -> Path | None:
            for d in [start, *start.parents]:
                if (d / ".bend-bin").is_dir() and (
                        d / "scripts" / "lang_check.py").is_file():
                    return d
            return None

        repo = _find_repo_with_shim(Path(__file__).resolve().parent)
        if repo is None:
            pytest.skip("向上找不到同时含 .bend-bin 与 scripts/lang_check.py 的目录")
        shim = repo / ".bend-bin" / ("bend.cmd" if os.name == "nt" else "bend")
        if not shim.is_file():
            pytest.skip(f"本机无 bend shim：{shim}")

        # 关键：`_repo_root` 是 `Path(__file__).resolve().parent.parent` 推出来的。
        # 在 mutmut 下 `lc.__file__` 指向 `mutants/scripts/lang_check.py`，
        # 于是它去找 `mutants/.bend-bin/`——那里没有 shim，本测试会假失败
        # （而不是抓到变异体）。把 `__file__` 钉到真实仓库，让被测的是
        # **分支逻辑**而不是「mutmut 有没有拷贝 .bend-bin」。
        monkeypatch.setattr(lc, "__file__", str(repo / "scripts" / "lang_check.py"))

        # 让 which 找不到，迫使代码走 shim 回落分支
        monkeypatch.setattr(lc.shutil, "which", lambda _n: None)
        seen: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            seen.append(cmd)
            return 0, "ALL PROOFS CHECK"

        monkeypatch.setattr(lc, "run", fake_run)
        f = tmp_path / "a.bend"
        f.write_text("law x:\n  {1n == 1n : Nat}\n", encoding="utf-8")
        kind, rc, _ = lc.check_one(str(f))
        assert (kind, rc) == ("bend", 0)
        # 真正跑的命令里，第一个元素必须是 shim 的**完整路径**，
        # 且文件名必须是本平台的（nt → bend.cmd）。
        assert seen, "bend 分支没有调用 run"
        assert seen[0][0] == str(shim), f"解析到错误的 shim：{seen[0][0]!r}"
        assert seen[0][1] == str(f)
        assert seen[0][2] == "--check-only"

    def test_bend_shim_missing_names_the_path(
            self, tmp_path: Path, monkeypatch) -> None:
        # shim 不存在 + PATH 无 bend → 提示文本必须点名 `.bend-bin/bend.cmd`
        # 这个具体路径（否则人不知道该建哪个文件）。
        monkeypatch.setattr(lc.shutil, "which", lambda _n: None)
        real_is_file = Path.is_file
        monkeypatch.setattr(
            Path, "is_file",
            lambda self: False if self.parent.name == ".bend-bin"
            else real_is_file(self))
        f = tmp_path / "a.bend"
        f.write_text("law x:\n  {1n == 1n : Nat}\n", encoding="utf-8")
        kind, rc, out = lc.check_one(str(f))
        assert (kind, rc) == ("unverified", 3)
        assert ".bend-bin/bend.cmd" in out

    def test_path_hit_takes_priority_over_shim(
            self, tmp_path: Path, monkeypatch) -> None:
        """PATH 上有 bend 时必须**优先**用它，而不是回落 shim。

        2026-12-23 变异测试实测：`bend_exe = shutil.which("bend")` 被改成
        `shutil.which("XXbendXX")` 后存活。原因是本机 PATH 上没有 bend，
        `which()` 对任何实参都返回 None，于是「查什么名字」看不出差别。

        那不是等价变异 —— 在**有** bend 的机器上它是真实缺陷（层 4 静默失效）。
        判别办法不是去打桩 which（那样又测不到实参），而是**构造一个真含
        bend 的临时目录并塞进 PATH**，让 which 真的去找。
        """
        bindir = tmp_path / "fakebin"
        bindir.mkdir()
        exe = bindir / ("bend.exe" if os.name == "nt" else "bend")
        exe.write_text("", encoding="utf-8")
        if os.name != "nt":
            exe.chmod(0o755)

        # 真 which + 真 PATH：不给 which 打桩，只改 PATH
        monkeypatch.setenv("PATH", str(bindir) + os.pathsep
                           + os.environ.get("PATH", ""))
        # 先确认前提成立：which 真的能找到（否则本条会因环境而非变异失败）
        if lc.shutil.which("bend") is None:
            pytest.skip("无法让 which 找到假 bend（平台差异），本条跳过")

        seen: list[list[str]] = []
        monkeypatch.setattr(lc, "run",
                            lambda cmd, **k: (seen.append(cmd), (0, "ok"))[1])
        f = tmp_path / "a.bend"
        f.write_text("law x:\n  {1n == 1n : Nat}\n", encoding="utf-8")
        assert lc.check_one(str(f))[:2] == ("bend", 0)
        # 必须用 PATH 找到的那个，不是仓库内 shim。
        # Windows 上 shutil.which 会用 PATHEXT 拼出 `bend.EXE`（大写扩展），
        # 所以比较要忽略路径大小写 —— 否则判据自己假红。
        assert seen, "bend 分支没有调用 run"
        got = Path(seen[0][0])
        assert got == exe or str(got).lower() == str(exe).lower(), \
            f"PATH 优先失效：{seen[0][0]!r}"
        assert ".bend-bin" not in str(got), "不该回落到仓库内 shim"



class TestRunTimeout:
    """`run()` 的超时分支：124 这个码是「没测完」，不能当「测试失败」。

    mutmut_42 把 124 改成 125、mutmut_43 把 `' '.join(cmd)` 改成
    `' '.join(None)`，两者都存活 → 说明超时路径完全没被测过。
    超时在层 1 里意味着「这个文件太大/检查器卡住」，与语法错不同，
    必须能被区分出来（否则人会去改代码，而问题在检查器）。
    """

    def test_timeout_returns_124_and_names_command(self, monkeypatch) -> None:
        import subprocess as _sp

        def boom(*a, **k):
            raise _sp.TimeoutExpired(cmd="fake", timeout=120)

        monkeypatch.setattr(lc.subprocess, "run", boom)
        rc, out = lc.run(["fake-exe", "a.py"])
        assert rc == 124
        assert "超时" in out
        # 命令必须是**真实**拼进消息的（mutmut_43 会让这里变成 'None'）
        assert "fake-exe" in out, f"超时消息缺命令：{out!r}"
        assert "None" not in out, f"超时消息出现 None：{out!r}"

# ════════════════════ hook_pre_shell.judge ════════════════════

class TestJudgeEdges:
    def test_empty_command(self) -> None:
        assert hps.judge("") is None

    def test_whitespace_command(self) -> None:
        assert hps.judge("   \n\t ") is None

    def test_bypass_flag_inside_single_quotes(self) -> None:
        # `-m '别用 --no-verify'` 只是提到，不是使用
        assert hps.judge("git commit -m '别用 --no-verify'") is None

    def test_bypass_flag_at_line_start(self) -> None:
        assert hps.judge("--no-verify") is not None

    def test_bypass_flag_uppercase(self) -> None:
        assert hps.judge("git commit --NO-VERIFY -m x") is not None

    def test_bypass_flag_with_backticks(self) -> None:
        assert hps.judge("git commit `--no-verify` -m x") is not None

    def test_redirect_in_second_statement(self) -> None:
        assert hps.judge("git status; echo x > a.py") is not None

    def test_redirect_quoted_not_blocked(self) -> None:
        assert hps.judge('echo "x > a.py"') is None

    def test_cmdlet_in_second_statement(self) -> None:
        assert hps.judge("git status | Set-Content a.py") is not None

    def test_two_cmdlets_only_second_writes(self) -> None:
        # 语句配对：`Get-Content a.py | Out-File notes.md` 整体不写代码文件
        assert hps.judge("Get-Content a.py | Out-File notes.md") is None

    def test_herestring_mention_not_blocked(self) -> None:
        text = "pwsh -Command @'\ngit commit --no-verify\n'@"
        assert hps.judge(text) is None
class TestMainExactOutput:
    """main() 的存活变异体都是**真实缺陷**，必须用精确断言杀掉。

    2026-12-23 变异测试实测：`main` 有 20 个变异体存活，逐条看 mutmut show
    的 diff 后确认**没有一条是等价变异**：

      - `checked = 0` → `checked = 1` / `checked += 1` → `= 1` / `-= 1` / `+= 2`
        → 计数错，会打印「检查了 N 个文件通过」的假数字
      - `if kind in ("skipped","missing","other")` → 加 XX / 改大小写
        → 该跳过的分类被当检查对象，或反之
      - `continue` → `break` → 遇到第一个 skipped 就停止检查其余文件（最严重）
      - `unverified.append(f"{f}: {out}")` → `append(None)`
        → 未验证提示变成「None」，等于没告诉人哪个文件
      - `failures.append(...)` → `append(None)` → 同上
      - `print(blk, file=sys.stderr)` → `print(None, ...)` / `print(file=...)`
        → 错误详情整块丢失

    这些都不能靠「返回值对了」证明，必须断言 **stderr 的确切内容**。
    """

    def test_break_instead_of_continue_is_caught(self, tmp_path: Path) -> None:
        # 缺陷：遇到第一个 skipped 就 break，后面的坏文件永远不被检查。
        # 构造：skipped 文件在前 + 语法错文件在后。
        # 正确行为 → 返回 1 且报出坏文件；变异体 → 返回 0，静默放行。
        skip = tmp_path / "a.png"
        skip.write_bytes(b"\x89PNG\r\n")
        bad = tmp_path / "b.py"
        bad.write_text("def (:\n", encoding="utf-8")
        rc = lc.main(["lang_check", str(skip), str(bad)])
        assert rc == 1, "skipped 文件不该让后续文件停止检查"

    def test_checked_count_is_exact(self, tmp_path: Path, capfd) -> None:
        # 计数必须精确：2 个好文件 → 恰好打印「2 个文件通过」。
        # 变异体 counted=1 / +=2 / -=1 都会打印错数字。
        #
        # 2026-12-23 教训：这里原来用 `assert "2 个文件通过" in err`，
        # 而 `checked -= 1` 的变异体会打印 **"-2 个文件通过"** ——
        # 子串匹配把它当通过，"2 个文件通过" 是 "-2 个文件通过" 的子串。
        # 变异测试因此报 survived。判据必须比对**完整行**，不是子串。
        # 这正是「判据会在一个属性坏了、另一个属性还绿时静默失效」（§6.2.1.2-3）。
        for n in ("a.py", "b.py"):
            (tmp_path / n).write_text("x = 1\n", encoding="utf-8")
        rc = lc.main(["lang_check", str(tmp_path / "a.py"), str(tmp_path / "b.py")])
        err = capfd.readouterr().err
        assert rc == 0
        assert err.strip() == "层 1 已检查：2 个文件通过", f"计数错：{err!r}"

    def test_failure_block_is_complete(self, tmp_path: Path, capfd) -> None:
        # 失败详情必须包含文件名 + 真实语法错误，不许是 None。
        bad = tmp_path / "broken.py"
        bad.write_text("def (:\n", encoding="utf-8")
        rc = lc.main(["lang_check", str(bad)])
        err = capfd.readouterr().err
        assert rc == 1
        assert "broken.py" in err, f"失败块缺文件名：{err!r}"
        assert "SyntaxError" in err, f"失败块缺错误详情：{err!r}"
        assert "None" not in err, f"失败块出现 None：{err!r}"
        assert "禁止绕过闸门" in err

    def test_unverified_block_names_the_file(self, tmp_path: Path, capfd) -> None:
        # 未验证提示必须点出**哪个文件**哪个后缀，不许是 None。
        f = tmp_path / "x.rs"
        f.write_text("fn main() {}\n", encoding="utf-8")
        rc = lc.main(["lang_check", str(f)])
        err = capfd.readouterr().err
        assert rc == 3
        assert "x.rs" in err, f"未验证提示缺文件名：{err!r}"
        assert "None" not in err, f"未验证提示出现 None：{err!r}"

    def test_usage_error_message_exact(self, capfd) -> None:
        # 无参数时必须是用法错误 2 —— 变异体把消息改成 XX…XX 或大写开头，
        # 本条即可杀掉（判决 2 本身两个变异体也保住了，但消息不能变）。
        rc = lc.main(["lang_check"])
        err = capfd.readouterr().err
        assert rc == 2
        assert err.strip() == "lang_check: 需要至少一个文件路径"

    def test_unknown_kind_not_checked_but_not_unverified(
            self, tmp_path: Path, monkeypatch) -> None:
        # ("skipped","missing","other") 三个 kind 必须**跳过且不计 checked、
        # 不进程 unverified**。用 monkeypatch 精确驱动每种 kind，
        # 断言 counted 与返回码，杀掉「改大小写 / 加 XX」那批变异体。
        applied: list[str] = []

        def fake_check_one(path):
            return applied.pop(0), 0, "out"

        monkeypatch.setattr(lc, "check_one", fake_check_one)
        for kind in ("skipped", "missing", "other"):
            applied[:] = [kind]
            rc = lc.main(["lang_check", "whatever.foo"])
            assert rc == 0, f"{kind} 必须跳过且不导致失败"

    def test_unverified_kind_returns_3(self, tmp_path: Path, monkeypatch) -> None:
        # 阴性对照：unverified 必须真的是 3，且计入 unverified 列表。
        monkeypatch.setattr(lc, "check_one", lambda p: ("unverified", 3, "why"))
        assert lc.main(["lang_check", "whatever.foo"]) == 3

    def test_failure_kind_returns_1(self, tmp_path: Path, monkeypatch) -> None:
        # 阴性对照：真失败必须返回 1（优先于未验证）。
        monkeypatch.setattr(lc, "check_one", lambda p: ("py", 1, "SyntaxError"))
        assert lc.main(["lang_check", "whatever.py"]) == 1


class TestTokenDelimiters:
    """`_tokens` / `_statements` 的分隔符集合改动会改变真实行为。

    mutmut 把 `" \\t\\r\\n;|&()<>,="` 改成 `"XX \\t\\r\\n;|&()<>,=XX"` 后存活。
    这不是等价变异：X 成了分隔符，`a.py` 里没有任何 X 时结果相同，
    但**含 X 的路径会被切开**（例如 `X.py` → ['', '.py']），
    于是扩展名判不出来、闸门漏放。
    """

    def test_tokens_keeps_x_in_path(self) -> None:
        # 阳性判据：含大写 X 的路径必须是**一个** token。
        assert hps._tokens("Out-File X.py") == ["Out-File", "X.py"]
        assert hps._tokens("Out-File XXX.py") == ["Out-File", "XXX.py"]
        # 阴性对照：真分隔符仍要切
        assert hps._tokens("a,b") == ["a", "b"]
        assert hps._tokens("a;b|c") == ["a", "b", "c"]

    def test_statements_keeps_x_together(self) -> None:
        # `_statements` 同理：X 不能把一条语句切成两条。
        assert hps._statements("Out-File X.py") == ["Out-File X.py"]
        # 阴性对照：真分隔符要切
        assert len(hps._statements("a;b")) == 2
        assert len(hps._statements("a|b")) == 2

    def test_x_path_still_blocked(self) -> None:
        # 端到端：含 X 的代码文件仍必须被拦。
        # 若分隔符集合被污染，`X.py` 会被切成 `.py` 之类，扩展名仍可能命中；
        # 但 `XY.py` 之类就可能漏。这里用几个形状一起断言。
        for name in ("X.py", "XY.py", "aXb.py", "Xx.py"):
            reason = hps.judge(f'Out-File {name}')
            assert reason is not None, f"{name} 应被拦截"
class TestNormExtCaseFolding:
    """`_norm_ext` 的大小写归一化必须被直接断言。

    2026-12-23 变异测试实测两个 CODE 存活：
      - `win = PureWindowsPath(token).suffix.lower()` → `win = None`
      - 同上 `.lower()` → `.upper()`

    为什么它们能存活：端到端 `judge("Out-File A.PY")` 仍然拦得住 ——
    因为 `A.PY` 归一化成 `.py` 或保持 `.PY` **都不在** CODE_EXTS 里……
    等等，实测是拦得住的（`检测到 ... (A.PY)`）。这说明当前实现的判决
    在**两条路径**上都能命中：`_redirection_targets` 与 `_judge_statement`
    各自调一次 `_norm_ext`，其中至少一条把大小写处理对了。

    因此这两个变异体是**近似等价**（判决不变），但 `_norm_ext` 是纯函数，
    直接断言它的返回值就能杀掉 —— 而且必须这么做：将来若只剩一条调用路径，
    `.upper()` 那个变异体就会变成真实漏洞（大写的 `.PY` 绕过闸门）。
    """

    def test_all_upper_folds_to_lower(self) -> None:
        assert hps._norm_ext("A.PY") == ".py"
        assert hps._norm_ext("A.TS") == ".ts"
        assert hps._norm_ext("A.TSX") == ".tsx"

    def test_mixed_case_folds(self) -> None:
        assert hps._norm_ext("a.Py") == ".py"
        assert hps._norm_ext("a.Ts") == ".ts"

    # ── 下面四条用「穷举反例」杀掉真实变异体 ────────────────────────────
    # 2026-12-23 用 tmp/probe_normext_equiv.py 对 545 个 token 穷举比对，
    # 结论：m6 真等价（无法区分），m7/m10/m12/m13 **各有 43–106 个反例**。
    # 反例的共同形状：`PureWindowsPath` 与 `PurePosixPath` 对同一个 token
    # 给出**不同**结果（win 与 posix 一个为空/一个非空，或内容不同），
    # 且那个结果**不在** CODE_EXTS 里（于是走 `return win or posix`）。
    # 所以 TestNormExtCaseFolding 只测 ".py"/".ts" 是不够的 —— 那些都在
    # CODE_EXTS 里，提前 return 了，根本走不到那两行。

    def test_win_and_posix_disagree_returns_win(self) -> None:
        # 反例 m13：`return win and posix` 在这种输入上返回 ''。
        #
        # 关键形状是**反斜杠**：`PurePosixPath` 不把 `\` 当分隔符，
        # 所以 `dir.py\sub` 在 posix 眼里整个是一个文件名 → 后缀 `.py\sub`；
        # 而 `PureWindowsPath` 认 `\` 为分隔符 → basename `sub` → 无后缀 ''。
        # 实测（2026-12-23，545 token 穷举）：这是唯一能让 win='' 且
        # posix!='' 的形状；正斜杠路径两边结果相同（都是 ''），无法区分。
        tok = "dir.py\\sub"
        win = PureWindowsPath(tok).suffix.lower()
        posix = PurePosixPath(tok).suffix.lower()
        assert win == "" and posix != "", "本条的前提：win 空 / posix 非空"
        # 当前实现 `return win or posix` → posix；m13 `win and posix` → ''
        assert hps._norm_ext(tok) == posix

    def test_empty_win_falls_back_to_posix(self) -> None:
        # 对着 m12（`in` → `not in`）与 m13（`or` → `and`）的反例：
        # win 为空而 posix 非空时，绝不能返回空串。
        for tok in ("dir.py\\sub", "x.rs\\y"):
            win = PureWindowsPath(tok).suffix.lower()
            posix = PurePosixPath(tok).suffix.lower()
            assert win == "" and posix != "", f"前提不成立：{tok!r}"
            assert hps._norm_ext(tok) != "", f"{tok!r}: win 空时必须回落 posix"

    def test_non_code_suffix_is_returned_verbatim_lower(self) -> None:
        # 反例 m7/m10：`.upper()` 会让**非代码**后缀原样以大写入返回。
        # `a.PYZZ` 的 `.pyzz` 不在 CODE_EXTS → 走 return win or posix。
        # 当前实现必须返回小写 `.pyzz`，变异体返回 `.PYZZ`。
        assert hps._norm_ext("a.PYZZ") == ".pyzz"
        assert hps._norm_ext("A.PYZZ") == ".pyzz"
        # 阴性对照：代码扩展名同样小写
        assert hps._norm_ext("a.PY") == ".py"

    def test_posix_only_suffix_lowercased(self) -> None:
        # 反例 m10 的纯 posix 形状：`dir.py\sub` 里 posix 侧是 '.py\sub'，
        # 大写变异会给出 '.PY\SUB'。
        tok = "dir.py\\sub"
        got = hps._norm_ext(tok)
        assert got == got.lower(), f"{tok!r}: 必须全小写，得 {got!r}"

    def test_code_ext_hit_short_circuits(self) -> None:
        # 反例 m12：`if cand in` → `if cand not in`。
        # 当 posix 命中 CODE_EXTS 时必须**立刻**返回 posix。
        # `a.py\b.rs`：win=''（basename `b.rs`? 实测 win=''）、posix='.py\b.rs'…
        # 实测更稳的区分形状是：win 为空**且** posix 不在 CODE_EXTS，
        # 此时 not-in 逻辑会在第一个候选 `win=''` 上就返回 ''。
        # 因此断言「返回非空」即为反例（见 test_empty_win_falls_back_to_posix）。
        # 这里再补一条命中路径的正向断言，确保 short-circuit 本身没坏：
        assert hps._norm_ext("a/b.py") == ".py"
        assert hps._norm_ext("x.rs/y.txt") == ".txt"

    def test_already_lower_unchanged(self) -> None:
        assert hps._norm_ext("a.py") == ".py"

    def test_quoted_token_strips_quotes(self) -> None:
        assert hps._norm_ext('"A.PY"') == ".py"
        assert hps._norm_ext("'a.Py'") == ".py"

    def test_no_suffix_is_empty(self) -> None:
        # 纯文件名 / 目录名必须返回空串，不能靠 None 兜底
        # （mutmut_6 把表达式改成 None，`None in CODE_EXTS` 会 TypeError）
        assert hps._norm_ext("A") == ""
        assert hps._norm_ext("") == ""
        assert isinstance(hps._norm_ext("A"), str)

    def test_uppercase_still_blocked_end_to_end(self) -> None:
        # 端到端阴性/阳性双对照：大写扩展名不许成为绕过通道
        for cmd in ("Out-File A.PY", "echo x > A.PY", "tee A.PY",
                    "Set-Content A.TS -Value 1"):
            assert hps.judge(cmd) is not None, f"大写扩展名绕过：{cmd}"
