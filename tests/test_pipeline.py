"""流水线自身代码的 pytest 测试。层 5 变异测试的「杀伤力」来源。

为什么需要这批文件（不是形式主义）：

  AGENTS.md §6.2.2-2 要求「没在植入错误上失败过的测试不算数」。变异测试
  （mutmut，见 setup.cfg）的做法是往源码里植入小错误，然后跑测试：如果测试
  全绿，说明它没发现错误 → 该变异体 SURVIVED → 这条测试是摆设。

  本仓库此前**没有任何 pytest 测试**，于是 mutmut 会把每一个变异体都判成
  SURVIVED —— 那不是「测试太弱」，那是「没有测试」，两者必须区分开。
  这批测试专门盯流水线的**纯函数**（判定逻辑），因为：
    - 纯函数没有 I/O，跑得快（mutmut 每变异一次就要重跑全部测试）；
    - 它们是闸门的**判决核心**，变异活了就意味着闸门会放行坏东西。

覆盖的判定核心（每一处都在 AGENTS.md 里有对应条款）：
  hook_pre_shell.judge()      §6.7-4  写入口拦截（shell 重定向写代码文件）
  hook_pre_shell._norm_ext    扩展名归一（大小写、点号）
  lang_check 的三态优先级     §6.2.1.7  失败 > 未验证 > 通过

跑法：python -m pytest tests/ -q
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# 必须写成 `from scripts import ...` 而不是 `import lang_check`：
# mutmut 按文件路径推断的键是 `scripts.lang_check.x_main` 这一族，裸导入记录的
# 键是 `lang_check.x_main`，两侧不匹配时 mutmut 直接停机（2026-12-23 实测原文：
# "recorded trampoline hits but none match any mutant key"）。
# scripts/__init__.py 就是为此存在的。
from scripts import hook_pre_shell as hps  # noqa: E402
from scripts import lang_check as lc  # noqa: E402


# ───────────────────────── hook_pre_shell.judge ─────────────────────────


class TestJudgeBlocksShellWrites:
    """§6.7-4：禁止用 shell 重定向写代码文件。每条都必须在**真实命令形态**上拦。"""

    @pytest.mark.parametrize(
        "cmd",
        [
            'echo x > a.py',
            'echo x >> a.py',
            'cat > a.py',
            'printf "x" > a.py',
            'Set-Content a.py -Value x',
            'Set-Content -Path "a.py" -Value 1',
            'Add-Content a.py "x"',
            '"x" | Out-File a.py',
            '"x" | Set-Content a.py',
            '"x" | tee a.py',
            'Export-Csv a.csv -Path a.py',
            '[IO.File]::WriteAllText("a.py", "x")',
            '[System.IO.File]::AppendAllText("a.py","x")',
            # 代码扩展名全覆盖的抽样（CODE_EXTS 有 43 个，这里挑分布广的）
            'echo x > a.js',
            'echo x > a.ts',
            'echo x > a.go',
            'echo x > a.rs',
            'echo x > a.bend',
            'echo x > a.ps1',
            'echo x > a.cmd',
            'echo x > a.sh',
            'echo x > a.java',
            'echo x > a.cs',
        ],
    )
    def test_blocks(self, cmd: str) -> None:
        assert hps.judge(cmd) is not None, f"应拦截却放行: {cmd}"

    @pytest.mark.parametrize(
        "cmd",
        [
            # 读命令，不写
            "cat a.py",
            "type a.py",
            "Get-Content a.py",
            # 写到**非代码**文件：放宽到配置文件会产生假阳性（§6.2.1.5）
            "echo x > notes.md",
            'echo x > data.txt',
            'echo x > out.tsv',
            'echo x > log.jsonl',
            # 引号内提及不算（阴性对照：不能按关键字拦）
            'echo "禁止 echo x > a.py"',
            'git commit -m "fix: do not write a.py"',
            # 普通代码命令
            "python scripts/lang_check.py x.py",
            "node --check a.js",
            "git status",
        ],
    )
    def test_allows(self, cmd: str) -> None:
        assert hps.judge(cmd) is None, f"不该拦却拦了: {cmd}"


class TestGateBypass:
    """§6.2.1.12 违规 1 的强制点：拦 --no-verify 一类跳闸门开关。"""

    @pytest.mark.parametrize(
        "cmd",
        [
            "git commit --no-verify -m x",
            "git commit --skip-hooks -m x",
            "git push --nohooks",
        ],
    )
    def test_blocks_bypass(self, cmd: str) -> None:
        assert hps.judge(cmd) is not None, f"应拦截跳闸门: {cmd}"

    def test_negative_short_n(self) -> None:
        # 不收 -n：git log -n 5 会误报（口径取舍见脚本注释）
        assert hps.judge("git log -n 5") is None

    def test_negative_no_gpg_sign(self) -> None:
        # 签名不是闸门
        assert hps.judge("git commit --no-gpg-sign -m x") is None


class TestNormExt:
    """扩展名归一：大小写与多余点号不能成为绕过路径。"""

    @pytest.mark.parametrize(
        "raw,want",
        [
            ("a.py", ".py"),
            ("a.PY", ".py"),
            ("a.Py", ".py"),
            ("a.bend", ".bend"),
            ("a.BEND", ".bend"),
            # 裸 `.py` 在 Windows/POSIX 两种语义下 suffix 都是空串（视作隐藏文件名
            # 而非扩展名），所以归一结果是 ""。这条不是缺陷，是如实记录：
            # `echo x > .py` 不会被拦，但它也不会写出一个有扩展名的代码文件。
            (".py", ""),
            ("path/to/a.py", ".py"),
            (r"C:\x\a.py", ".py"),
        ],
    )
    def test_norm(self, raw: str, want: str) -> None:
        assert hps._norm_ext(raw) == want


class TestRedirectionTargets:
    """重定向目标提取：既要认出真实目标，又不能把引号里的当目标。"""

    def test_simple(self) -> None:
        assert hps._redirection_targets("echo x > a.py") == ["a.py"]

    def test_append(self) -> None:
        assert hps._redirection_targets("echo x >> a.py") == ["a.py"]

    def test_multiple(self) -> None:
        got = hps._redirection_targets("echo x > a.py && echo y > b.js")
        assert "a.py" in got and "b.js" in got

    def test_quoted_not_target(self) -> None:
        # 引号内的 > 不是重定向
        assert hps._redirection_targets('echo "x > a.py"') == []


# ───────────────────── lang_check 三态优先级 ─────────────────────


class TestThreeStatePriority:
    """§6.2.1.7：失败(1) > 未验证(3) > 通过(0)。返回值是本文件的判决核心。"""

    def test_clean_is_0(self, tmp_path: Path) -> None:
        f = tmp_path / "ok.py"
        f.write_text("x = 1\n", encoding="utf-8")
        assert lc.main(["lang_check", str(f)]) == 0

    def test_failure_is_1(self, tmp_path: Path) -> None:
        f = tmp_path / "bad.py"
        f.write_text("def (:\n", encoding="utf-8")
        assert lc.main(["lang_check", str(f)]) == 1

    def test_unverified_is_3(self, tmp_path: Path) -> None:
        f = tmp_path / "x.rs"
        f.write_text("fn main() {}\n", encoding="utf-8")
        assert lc.main(["lang_check", str(f)]) == 3

    def test_mixed_good_plus_unverified_is_3(self, tmp_path: Path) -> None:
        # 混合场景必须 3 而不是 0：返回 0 时 hook 不回喂，「未生效」被吞掉
        g = tmp_path / "g.py"
        g.write_text("x = 1\n", encoding="utf-8")
        u = tmp_path / "u.rs"
        u.write_text("fn main() {}\n", encoding="utf-8")
        assert lc.main(["lang_check", str(g), str(u)]) == 3

    def test_failure_beats_unverified(self, tmp_path: Path) -> None:
        b = tmp_path / "b.py"
        b.write_text("def (:\n", encoding="utf-8")
        u = tmp_path / "u.rs"
        u.write_text("fn main() {}\n", encoding="utf-8")
        assert lc.main(["lang_check", str(b), str(u)]) == 1

    def test_no_args_is_2(self) -> None:
        assert lc.main(["lang_check"]) == 2


class TestSuffixTiers:
    """后缀分档：每个后缀必须落在 {真检查, 未验证}，不许静默放行。"""

    def test_python_family_is_real(self, tmp_path: Path) -> None:
        for suf in (".py", ".pyi"):
            f = tmp_path / f"a{suf}"
            f.write_text("x = 1\n", encoding="utf-8")
            kind, rc, _ = lc.check_one(str(f))
            assert kind == "py", suf
            assert rc == 0, suf

    def test_json_is_real(self, tmp_path: Path) -> None:
        f = tmp_path / "a.json"
        f.write_text('{"a":1}\n', encoding="utf-8")
        kind, rc, _ = lc.check_one(str(f))
        assert kind == "json" and rc == 0

    def test_json_rejects_bad(self, tmp_path: Path) -> None:
        f = tmp_path / "b.json"
        f.write_text("{bad\n", encoding="utf-8")
        kind, rc, _ = lc.check_one(str(f))
        assert kind == "json" and rc != 0

    def test_missing_file(self, tmp_path: Path) -> None:
        kind, rc, _ = lc.check_one(str(tmp_path / "nope.py"))
        assert kind == "missing"

    def test_skip_suffix(self, tmp_path: Path) -> None:
        # 用 SKIP_SUFFIXES 里真实存在的后缀。原来写 .bin 是错的：.bin 不在
        # SKIP_SUFFIXES，也不在 CODE_EXTS，落到 "other"/0。
        f = tmp_path / "a.png"
        f.write_bytes(b"\x89PNG\r\n\x1a\n")
        kind, _, _ = lc.check_one(str(f))
        assert kind == "skipped"

    def test_unknown_suffix_is_other_zero(self, tmp_path: Path) -> None:
        # 非代码扩展名落到 "other", 0 —— 这是**有意的**静默放行，
        # 因为 CODE_EXTS 之外的扩展名不是代码（.md/.txt 等）。
        # 判据 no_silent_code_extension 只对 CODE_EXTS 全集要求非 0。
        f = tmp_path / "a.xyz"
        f.write_text("whatever", encoding="utf-8")
        kind, rc, _ = lc.check_one(str(f))
        assert (kind, rc) == ("other", 0)


class TestUnverifiedTable:
    """UNVERIFIED 表本身是不变量：.bend 已移出（真检查），其余仍在。"""

    def test_bend_not_in_unverified(self) -> None:
        # 2026-12-23：bend 2.0.41 装好，转为真检查
        assert ".bend" not in lc.UNVERIFIED

    def test_bend_smoke_samples_exist(self) -> None:
        # 真检查的证据样本必须在盘上，否则 bend 组判据只能 SKIP
        smoke = ROOT / "scripts" / "bend-smoke"
        assert (smoke / "add_comm.bend").is_file()
        assert (smoke / "impossible.bend").is_file()

    @pytest.mark.parametrize("suf", [".rs", ".go", ".c", ".java", ".cs", ".sh", ".bat"])
    def test_still_unverified(self, suf: str) -> None:
        assert suf in lc.UNVERIFIED


class TestGateStdioEncoding:
    """gate_ocr 的 stdout 编码：CI 的 windows-latest 是 cp1252（本机 GBK 不暴露）。

    2026-12-26 实测（run 51910778166）：ocr review 跑完后在
    `print(f"gate_ocr: {head}（exit {rc}）")` 抛 UnicodeEncodeError（charmap），
    判决没打出来进程已 exit 1。这条用 PYTHONIOENCODING=cp1252 跑真进程；
    把 `_configure_stdio()` 的调用删掉 → 本测试红。
    """

    def test_cp1252_stdout_does_not_crash(self, tmp_path: Path) -> None:
        import os
        import subprocess

        # 只走 --dry-run：它不执行 ocr，但会先 find_ocr()（找不到就 exit 1）。
        # build-and-test job 没装 ocr（装在 standards-ocr job）→ 放一个只返回 0
        # 的 stub 到 PATH 最前面，让本测试只考「stdout 编码」这一件事。
        if os.name == "nt":
            stub = tmp_path / "ocr.cmd"
            stub.write_text("@echo off\r\nexit /b 0\r\n", encoding="ascii")
        else:
            stub = tmp_path / "ocr"
            stub.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            stub.chmod(0o755)
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "cp1252"
        env["PATH"] = str(tmp_path) + os.pathsep + env.get("PATH", "")
        p = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "gate_ocr.py"),
             "--dry-run", "--from", "HEAD"],
            capture_output=True, env=env, cwd=str(ROOT),
        )
        assert p.returncode == 0, p.stderr.decode("utf-8", "replace")[-500:]
        assert b"dry-run" in p.stdout
