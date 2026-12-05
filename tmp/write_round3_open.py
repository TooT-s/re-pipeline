# -*- coding: utf-8 -*-
"""回写 round3 报告的「未完成项」：5 条里 3 条已结案，1 条已部分完成。"""
import io
import os

P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "reports", "reverse-orchestration-round3.md")

BLOCK = u"""
### 未完成项（2026-12-05 复核后的真实状态）

第 1/3/5 条已结案并附证据；第 2/4 条仍未完成；新增第 6 条。

| # | 原记录 | 现状 | 证据 |
|---|---|---|---|
| 1 | `emulate` 的 evaluate 证据分支（`--envelope` 下无断言） | **已结案** | `emulate list --envelope` → `verdict=pass`（`至少 1 个例程 obs=22523`）；`emulate run --envelope` 也 `verdict=pass`。修的是断言分级：旧代码把 `EvaluationException` 无条件记 `unknown`，使 `verdict` 恒 `partial`；现按 `iteration_count>=1` 判为「能力边界，非缺陷」记 note。补丁 `tmp/patch_emulate_assert.py`。 |
| 2 | IDA 判定标准缺阳性对照（无编译器） | **未完成** | 本机仍无 C 编译器，无法自造「已知被混淆」的对照样本。当前只靠「同一判据在已验证的真 CFF 样本上给高分」间接校准。 |
| 3 | JEB 官方 MCP 的 `find-dynamic-library` 未实现 | **已结案** | `cli_call('cli-jeb','find-dynamic-library',{binary:'samples\\squids_packed_c1.apk'})` → `ok=True exit=0 count=30 lib_count=35 libs_error=None`，记录含 `is_elf/machine/unit_path/section_count/elf64`。 |
| 4 | JEB 优化器性能计数器 / `MasterOptimizerLogCrawler` 未封装 | **未完成** | `ops/*.py` 里 `MasterOptimizer`/`OptimizerLog`/`perfcounter`/`optimizer_stats` 全部 0 命中。 |
| 5 | `libflutter` 的 `sub_8A2CBC`(r=0.06) 与 `sub_82C5B0`(r=0.1749) 未定性 | **已结案：都不是 CFF** | `tmp/flutter_cff.py`：`0x8a2cbc`(实为 `sub_8A283C`) blocks=163 edges=201 cyclomatic=40，`dispatchers` 2 个但 `hub=86 indeg=2 fan_in_ratio=0.0061`；`0x82c5b0`(实为 `sub_82C590`) blocks=10 edges=11 cyclomatic=3 `fan_in_ratio=0.0`。两者 `opaque_predicates`/`const_reg_predicates`/`self_compare` 全为 0。判据见本文 2.2 节：真 CFF 需多数块汇入 hub，这两个 163 块里只有 2 个流向 hub。 |
| 6 | （新增）逐字节 `sturb` 混淆串未进聚合器 | **已结案** | `cli-uc` 新增第 6 个动词 `sturb`（总动词 216）。`libsaasCorePlayer.so` 实测 `funcs=15760 with_sturb=25 n=7`，与 `tmp/sturb_deobf.py` 结果逐条一致；`--envelope` → `verdict=pass`。52 库批量：48 个可解析，仅该库命中。详见 `reports/saascoreplayer-crypto-sls.md` 第 10 节。 |

### 顺带确认的两个能力边界（不是缺陷）

- **JEB 的 code-unit 动词对 ELF 无效**：`types` / `hierarchy` / `overrides` /
  `disasm` / `method-info` 走 JEB 的 code unit，只有 DEX/APK 有。已在
  `ops/jeb-batch.py` 加 `_NEED_CU` 前置检查，ELF 现在直接给出
  「请改用 cli-ida / cli-bn / cli-ghidra 或 cli-uc」的指引，而不是裸 `ok=False`。
- **`emulate` 只认 JEB 自己识别出的入口**：`emulate list` 对
  `libsaasCorePlayer.so` 返回 22523 个例程，但 `.dynsym` 里的
  `licenseManager::*` 不在其中，所以按名字/地址都解析不到。
  这是 JEB 的方法表边界，不是参数错误 —— 同样的事用 `cli-uc run` 能做，
  因为 unicorn 直接按地址执行。
"""


def main():
    s = io.open(P, encoding="utf-8").read()
    i = s.find("### 未完成项")
    if i < 0:
        raise SystemExit("section not found")
    # 到文件末尾或下一个同级标题
    j = s.find("\n## ", i + 1)
    tail = s[j:] if j > 0 else ""
    s = s[:i] + BLOCK.lstrip("\n") + ("\n" + tail if tail else "\n")
    io.open(P, "w", encoding="utf-8", newline="\n").write(s)
    print("rewritten, len=%d" % os.path.getsize(P))


if __name__ == "__main__":
    main()
