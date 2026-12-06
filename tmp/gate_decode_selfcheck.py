#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_decode.py 的自我审查：判据会不会因为「选错编码」而变红？

## 为什么需要这一层

`gate_decode.py` 断言「混合流保住中文」。但它自己也可能恒绿 —— 比如 C 段的
「中文头/中文尾是否出现」在两种情况下都成立（原文出现 / 乱码里恰好含同样字节）。
所以这里做三个**故意翻车**的变异，每个都必须让 gate 出现 FAIL，并指名哪一段：

  M1  退回旧实现（utf-8 strict 失败后全盘改用 cp936）
      -> C 段必须 FAIL（整句 UTF-8 中文被 GBK 误读）
  M2  退回我的第二版（「U+FFFD 最少」择优）
      -> C 段必须 FAIL（latin-1 恒零错误，中文全变 è¶…）
  M3  只加一行注释（对照）
      -> 六段必须全 PASS，证明 M1/M2 的红是变异造成的，不是环境抖动

变异方式：把 `ops/recli.py` 复制到临时目录，做**纯文本替换**，锚点必须恰好
命中一次（0 次 = 变异没生效，多次 = 改到了别处，两者都算自检失败）。
不改动仓库里的真文件。
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OPS = os.path.join(ROOT, "ops")
GATE = os.path.join(ROOT, "tmp", "gate_decode.py")
sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

# 旧实现：一次性押注在 strict 循环上
OLD_IMPL = '''    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    for enc in _DECODE_CHAIN:
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("latin-1", "backslashreplace")'''

# 第二版：按 U+FFFD 个数择优（cp936/latin-1 恒赢）
V2_IMPL = '''    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    if not raw:
        return ""
    best_enc, best_bad = None, None
    for enc in _DECODE_CHAIN:
        try:
            probe = raw.decode(enc, "replace")
        except LookupError:
            continue
        bad = probe.count("\\ufffd")
        if best_bad is None or bad < best_bad:
            best_enc, best_bad = enc, bad
            if bad == 0:
                return probe
    if best_enc is None:
        return raw.decode("latin-1", "backslashreplace")
    return raw.decode(best_enc, "backslashreplace")'''


def _cut(src, start_marker, end_marker):
    """把 src 里从 start_marker 起、到 end_marker 前（含）的整段切出来。"""
    i = src.find(start_marker)
    if i < 0:
        return None
    j = src.find(end_marker, i)
    if j < 0:
        return None
    return src[i:j + len(end_marker)]


def run_case(name, replacement_body=None, expect_fail_on=None):
    tmp = tempfile.mkdtemp(prefix="gate-decode-")
    try:
        dst = os.path.join(tmp, "recli.py")
        src = open(os.path.join(OPS, "recli.py"), encoding="utf-8").read()

        if replacement_body is not None:
            body = _cut(src, "    if raw is None:", 'return raw.decode(best[0], "backslashreplace")')
            if body is None:
                # 兜底：切到函数末尾（下一个顶层 def 之前）
                k = src.find("def _decode(raw):")
                if k < 0:
                    return False, "找不到 _decode 函数"
                m = src.find("\ndef ", k + 10)
                body = src[k:m] if m > 0 else src[k:]
                new_src = src[:k] + src[k:].replace(
                    body, body[:body.find("    if raw is None:")] + replacement_body, 1)
            else:
                new_src = src.replace(body, replacement_body, 1)
            if new_src == src:
                return False, "变异未生效（锚点没命中）"
            open(dst, "w", encoding="utf-8").write(new_src)
        else:
            shutil.copy2(os.path.join(OPS, "recli.py"), dst)

        env = dict(os.environ)
        # gate_decode.py 认 RECLI_DIR，把变异副本所在目录交给它 —— 否则它会
        # 去 import 真实的 ops/recli.py，M1/M2 永远「没抓到」。
        env["RECLI_DIR"] = tmp
        env["PYTHONIOENCODING"] = "utf-8"
        proc = subprocess.run([sys.executable, GATE], cwd=ROOT, env=env,
                              capture_output=True, timeout=120)
        out = (proc.stdout or b"").decode("utf-8", "backslashreplace")

        if expect_fail_on is None:
            ok = (proc.returncode == 0)
            return ok, "rc=%d" % proc.returncode
        # 期望指定段落 FLAG 为 FAIL
        hit = False
        for line in out.splitlines():
            if line.startswith("[FAIL]") and expect_fail_on in line:
                hit = True
                break
        return hit, "rc=%d %s" % (proc.returncode,
                                  "命中 %s FAIL" % expect_fail_on if hit else "未见 %s FAIL" % expect_fail_on)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    results = []

    def check(name, ok, detail):
        results.append(bool(ok))
        print("[%s] %-50s %s" % ("PASS" if ok else "FAIL", name, detail))

    # 先确认基线（未变异）是绿的，否则后面的红没有意义
    ok, detail = run_case("baseline")
    check("M0 基线（真归 recli）必须全绿", ok, detail)

    ok, detail = run_case("M1", OLD_IMPL, expect_fail_on="C 混合流")
    check("M1 退回旧 strict 实现 -> C 段变红", ok, detail)

    ok, detail = run_case("M2", V2_IMPL, expect_fail_on="C 混合流")
    check("M2 退回「U+FFFD 最少」-> C 段变红", ok, detail)

    ok, detail = run_case("M3", None)      # 只复制，不改
    check("M3 对照：不变异时六段全绿", ok, detail)

    bad = results.count(False)
    print("-" * 78)
    print("pass=%d fail=%d (总 %d)" % (len(results) - bad, bad, len(results)))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
