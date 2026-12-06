#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""剑与盾：强防护样本 × 自研动词 的碰撞矩阵。

## 为什么要有这个脚本

对手是**真的在防守**的样本：
  · ACE（AntiCheatExpert）反作弊 —— Rust 写的 70 MB，配内核驱动 .sys
  · UE4 Shipping 166.9 MB —— 商业引擎 + 资源内嵌
  · 各种商业壳 / .NET 混淆 / Electron / Go 二进制

单跑一条命令看不出规律：是「工具不行」还是「样本防守成功」？
所以这里把 **(动词 × 样本)** 排成矩阵，对每一格只记三件事：

    verdict / 真实耗时 / 失败形态（timed_out / crash / not_applicable / 结论）

失败形态是这份报告的全部价值 —— 一次 `verdict=fail` 可能只是「工具坏了」，
而 `verdict=pass + 0 命中` 往往才是「防守生效，我方无从下口」。

## 纪律

· 每格独立进程 + 硬超时，且**监控内存**：capa 在 166 MB 样本上曾吃掉
  8.66 GB 把机器打到 97.8%，不看着跑等于拿整机做赌注。
· 不执行样本（只读静态分析），样本全部来自本机已装软件。
· 输出一行一格，便于肉眼比对；详细 JSON 落到 tmp/。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRIAGE = os.path.join(REPO, "ops", "triage-batch.py")
OUT = os.path.join(REPO, "tmp", "matrix")
sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

WW = "D:/Wuthering Waves/Wuthering Waves Game/Client/Binaries/Win64"
ACE = WW + "/AntiCheatExpert"

# (标签, 路径, 字节数说明)
SAMPLES = [
    ("ACE-Base64.dll",      ACE + "/ACE-Base64.dll",           "70.0MB Rust 反作弊主体"),
    ("ACE-IDS64.dll",       ACE + "/ACE-IDS64.dll",            "4.6MB 入侵检测"),
    ("ShippingBase.dll",    WW + "/Client-Win64-ShippingBase.dll", "38.7MB UE4 基座"),
    ("Shipping.exe",        WW + "/Client-Win64-Shipping.exe", "166.9MB 主程序"),
]

# (动词, 额外参数, 超时秒)
VERBS = [
    ("die",     [],                  90),
    ("yara",    [],                 120),
    ("goresym", [],                  90),
    ("floss",   ["--only", "static"], 240),
    ("capa",    [],                 120),
]


def mem_gb():
    try:
        import psutil
        return psutil.virtual_memory().available / (1024 ** 3)
    except Exception:                                          # noqa: BLE001
        return -1.0


def run_cell(verb, extra, timeout, sample):
    """跑一格，返回 dict。"""
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    argv = [sys.executable, TRIAGE, verb, "--envelope",
            "--timeout", str(timeout)] + list(extra) + [sample]
    t0 = time.time()
    m0 = mem_gb()
    try:
        p = subprocess.run(argv, capture_output=True, env=env,
                           timeout=timeout + 120)
        rc, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return {"verb": verb, "verdict": "HARNESS_TIMEOUT",
                "elapsed": time.time() - t0, "mem0": m0, "mem1": mem_gb(),
                "shape": "外层超时（驱动的硬超时没兜住）"}
    elapsed = time.time() - t0
    m1 = mem_gb()

    doc = None
    try:
        doc = json.loads(out.decode("utf-8", "replace"))
    except Exception:                                          # noqa: BLE001
        doc = None

    if doc is None:
        return {"verb": verb, "verdict": "NO_JSON", "elapsed": elapsed,
                "mem0": m0, "mem1": m1, "rc": rc,
                "shape": ("stdout 不是 JSON：%s"
                          % (err.decode("utf-8", "replace")[-200:] or "空"))}

    pay = doc.get("payload") or {}
    tim = doc.get("timing") or {}
    # 失败形态：这是本脚本的核心产出
    if tim.get("timed_out") or pay.get("timed_out"):
        shape = "超时(%ss)" % pay.get("failure_kind", "?")
    elif pay.get("crashed"):
        shape = "崩溃 rc=0x%08X" % (pay.get("exit_code", 0) & 0xFFFFFFFF)
    elif pay.get("applicable") is False:
        shape = "不适用: %s" % (str(pay.get("reason"))[:48] or "-")
    elif pay.get("failure_kind"):
        shape = pay["failure_kind"]
    elif pay.get("capability_count") is not None:
        shape = "能力=%d 规则=%d" % (pay.get("capability_count"),
                                     pay.get("rule_count") or 0)
    elif pay.get("hit_count") is not None:
        shape = "命中=%d" % pay["hit_count"]
    elif pay.get("string_count") is not None:
        shape = "串=%d" % pay["string_count"]
    elif pay.get("filetype"):
        shape = str(pay["filetype"])
    else:
        shape = "结论见 payload"

    return {"verb": verb, "verdict": doc.get("verdict"), "elapsed": elapsed,
            "mem0": m0, "mem1": m1, "rc": rc, "shape": shape,
            "doc": doc}


def main():
    os.makedirs(OUT, exist_ok=True)
    only_verb = sys.argv[1] if len(sys.argv) > 1 else None
    only_sample = sys.argv[2] if len(sys.argv) > 2 else None

    rows = []
    for label, path, note in SAMPLES:
        if only_sample and only_sample not in label:
            continue
        if not os.path.isfile(path):
            print("[跳过] %s 不存在" % path)
            continue
        print("\n" + "=" * 100)
        print("样本 %s  (%s)  %s" % (label, note,
                                    "%.1f MB" % (os.path.getsize(path) / 1e6)))
        print("=" * 100)
        for verb, extra, timeout in VERBS:
            if only_verb and verb != only_verb:
                continue
            r = run_cell(verb, extra, timeout, path)
            r["sample"] = label
            rows.append(r)
            drop = (r["mem0"] - r["mem1"]) if r["mem0"] > 0 else 0
            print("  %-9s %-8s %6.1fs  mem %+5.2fGB  %s"
                  % (r["verb"], str(r.get("verdict"))[:8], r["elapsed"],
                     -drop, r["shape"]))
            if r.get("doc"):
                fn = os.path.join(OUT, "%s__%s.json"
                                  % (label.replace("/", "_"), verb))
                with open(fn, "w", encoding="utf-8") as fh:
                    json.dump(r["doc"], fh, ensure_ascii=False, indent=2)
            # 内存守门：低于 3 GB 就停手，别把机器拖垮
            if 0 < r["mem1"] < 3.0:
                print("\n  !!! 可用内存降到 %.2f GB，停止后续格子" % r["mem1"])
                return emit(rows)

    return emit(rows)


def emit(rows):
    print("\n" + "=" * 100)
    print("汇总")
    print("=" * 100)
    print("%-20s %-9s %-9s %8s  %s" % ("样本", "动词", "verdict", "耗时", "失败形态"))
    for r in rows:
        print("%-20s %-9s %-9s %7.1fs  %s"
              % (r["sample"], r["verb"], str(r.get("verdict"))[:9],
                 r["elapsed"], r["shape"]))
    with open(os.path.join(OUT, "_summary.json"), "w", encoding="utf-8") as fh:
        json.dump([{k: v for k, v in r.items() if k != "doc"} for r in rows],
                  fh, ensure_ascii=False, indent=2)
    print("\n明细落在 tmp/matrix/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
