# -*- coding: utf-8 -*-
"""把 AGENTS.md 里「历史叙事」移出注入路径，只留规则 + 指针。

AGENTS.md 的特征是**每一轮都注入**（实测上限 65244 字节），所以它的每一字节
都要按「每天用几次」摊销：

  * 规则（怎么选通道、用哪个工具）      → 留在 AGENTS.md，每轮都值
  * 历史（某个 commit 修了什么、当时的数字） → 移到 reports/，按需读

判断标准不是「重要不重要」，而是「**不查就做错** vs **查了才知道**」。
前者留下，后者搬走。

搬走的原文逐字保存，不做删改 —— 这些是证据，不是草稿。
"""
import os
import re
import sys

sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "AGENTS.md")
text = open(SRC, encoding="utf-8").read()
lines = text.split("\n")


def section_bounds(prefix):
    """返回以 prefix 开头的 ##/### 小节的 (start, end) 行号（0-based, end 独占）。"""
    start = None
    for i, l in enumerate(lines):
        if start is None:
            if l.startswith(prefix):
                start = i
        elif re.match(r"^#{2,3} ", l):
            return start, i
    if start is None:
        raise SystemExit("找不到小节：%r" % prefix)
    return start, len(lines)


def body(prefix):
    a, b = section_bounds(prefix)
    return "\n".join(lines[a:b])


# ── 要搬走的小节：前缀 -> (归档文件名, 归档里的标题) ──────────────────────
MOVE = [
    ("### 0.5 现状", "sample-library-state.md", "样本库现状与压测历史"),
    ("### 0.6 格式家族碰撞", "format-family-collision.md", "格式家族碰撞：zip 容器喂给 native 前端"),
    ("### 0.7 门禁台账自身的七类缺陷", "gate-ledger-defects.md", "门禁台账自身的七类缺陷"),
    ("### 1A.1 Mainland-China network", "gh-network-in-mainland-china.md", "大陆网络下的 GitHub 访问"),
    ("### 1A.2 Answers the CLI can lie about", "gh-batch-lie-fixes.md", "gh-batch 曾谎报的五件事与修法"),
    ("### 1.1 Measured division of labour", "semble-vs-xerj-division.md", "semble 与 XERJ 的实测分工"),
    ("## 3B. 两层上下文工具", "context-tool-layers.md", "billion-context 与 context-mode 的分层"),
]

os.makedirs(os.path.join(ROOT, "reports"), exist_ok=True)
archived = []
for prefix, fname, title in MOVE:
    txt = body(prefix)
    path = os.path.join(ROOT, "reports", fname)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("> 从 AGENTS.md 移出（2026-12-14）。原文逐字保留，未做删改。\n"
                "> 移出原因：AGENTS.md 每轮都注入（上限 65244 字节），"
                "而本节是历史证据，按需读即可。\n\n")
        f.write(txt.rstrip() + "\n")
    archived.append((prefix, fname, len(txt.encode()), title))
    print("归档 %-46s -> reports/%-34s %6d B" % (prefix[:46], fname, len(txt.encode())))

# ── 用短指针替换 ────────────────────────────────────────────────────────
REPLACE = {
    "### 0.5 现状":
    """### 0.5 样本库现状（详情见 [reports/sample-library-state.md](reports/sample-library-state.md)）

| 桶 | 数量 | 体积 |
|---|---|---|
| `corpus/android/` APK | 60 | 490.5 MB |
| `corpus/windows/` 真 PE / 分发包 ZIP | 2 / 3 | 3.3 / 493.7 MB |
| `corpus/native/arm64-v8a/` .so | 138 | 81.0 MB |

真账是 `corpus/manifest.json`（65 条，已入 git；二进制不入 git，靠它复现）。
**新样本先 `verify` 再用** —— 判据建立在被替换的二进制上是最贵的错误。
`stat` 按**真实 magic** 分桶（2026-12-08 起），`declared_wrong` 会持续报「声明与真实不符」。
""",

    "### 0.6 格式家族碰撞":
    """### 0.6 格式家族碰撞（详情见 [reports/format-family-collision.md](reports/format-family-collision.md)）

**真值只能来自独立实现。** 「两家后端数字相同」不是判据（可以一起错），
「两家 == 第三个独立实现」才是。`cli-bn` 曾把 zip 容器当裸 x86 解析并报 `verdict=pass`；
现在 `ops/bn-batch.py` 有 `_container_kind()`，非映像输入判 `not-applicable`。
""",

    "### 0.7 门禁台账自身的七类缺陷":
    """### 0.7 门禁：按需跑，不要每次全量（详见 [reports/gate-ledger-defects.md](reports/gate-ledger-defects.md)）

**成本是硬事实**：64 条全量实测 **11651 秒（194 分钟）**，前 15 条占 89.1%，
而 30 条 fast 档（<=20s）合计只占 1.1%。每次全量 = 3 小时换不来更多信息。

| 命令 | 跑什么 | 耗时 |
|---|---|---|
| `run_all_gates.py` | **默认**：fast 档 30 条 | **约 2 分钟** |
| `run_all_gates.py --changed` | 只跑 deps 与 git 改动相交的 | 秒级~分钟级 |
| `run_all_gates.py --only a,b` | 点名 | 视情况 |
| `run_all_gates.py --tier medium` | 中档 20 条 | 约 40 分钟 |
| `run_all_gates.py --full` | 全量 64 条 | **约 194 分钟** |

**每次提交后必须跑默认（2 分钟）**；改到哪些 `ops/*.py` 就 `--changed` 补中/慢档；
发版或动 runner/manifest 才 `--full`。**未执行的不是绿** —— runner 会明写
「本轮 GREEN n 条，未执行 m 条」，别把它读成通过。

gate 的描述不在本文档里，在 **`tmp/gates.json`**（机器可读：tier / cost / deps / desc）。
查某条守什么：`D:/python.exe tmp/build_gate_manifest.py`（重算）或直接读 json。
**加 gate 的规则**：必须有 `deps`、有 docstring、有实测耗时，且总数 <= 72；
`tmp/gate_manifest_check.py` 会把不合规的判红 —— 加 gate 的边际成本由所有人承担，
收益只由加的人享受，所以必须先删再增。
""",

    "### 1A.1 Mainland-China network":
    """### 1A.1 大陆网络：默认它随时会断（证据见 [reports/gh-network-in-mainland-china.md](reports/gh-network-in-mainland-china.md)）

- **IP 级间歇封锁**：curl 与 urllib 同拒同恢复，不是 TLS 指纹问题，任何客户端设置都治不了，只能等窗口。
- **`git clone` 可用但不可靠**：批量一律 `--archive-only`（codeload tar.gz），失败快。
- **大页会截断**：`per_page=100` 约 50% 概率 `IncompleteRead`；库会退化 100→50→25 并记 `degraded_to`。
  `stop_reason: transport` 在 25 上 = 窗口真关了，等，不要重试。
- **别循环调 `rate`/`403`**：`payload.retry_after_ms` 是唯一诚实的等待依据。
""",

    "### 1A.2 Answers the CLI can lie about":
    """### 1A.2 gh-batch 曾谎报的五件事（细节见 [reports/gh-batch-lie-fixes.md](reports/gh-batch-lie-fixes.md)）

每条都已修，且各有 gate 断言 + 变异体。**不要「简化」回去**：

1. `Authorization` 在跨源重定向时剥离 —— 比 `(scheme, hostname, port)` **三元组**，只比 hostname 会漏 `:10395→:10396`。
   token 放 `headers[...]`，不放 `add_unredirected_header`（后者任何重定向都不复制，会把泄漏变成私有库静默 404）。
2. **唯一出网接缝 `open_request(req, timeout=)`** —— patch `urlopen` 看不见重定向行为，那正是漏洞活过 356 项检查的原因。
3. `incomplete_results` 绝不静默丢 —— 折叠进 `stop_reason="incomplete"`，且要在 payload 构建**之前**。
4. `--ref` 被 `fetch`/`clone` 尊重，且写回 repo spec（git 路径与 codeload 回退取同一快照）。
5. `stop_reason` 只从结构化字段推导，**绝不从消息子串猜**（`"限流" in str(exc)` 三个方向全错过）。

复现：`tmp/gate_gh_batch.py`（PASS 455 / FAIL 0）+ `tmp/mut/run_mutants2.py`（17/17 KILLED）。
""",

    "### 1.1 Measured division of labour":
    """### 1.1 实测分工（n=17，`plugs` 语料，k=10）

| 引擎 | hit@1 | hit@5 | hit@10 | 中位 token |
|---|---|---|---|---|
| semble | 12/17 | 14/17 | 16/17 | 1 984 |
| `xerj_search` | 9/17 | 14/17 | 15/17 | 5 733 |
| 两者并集 | 12/17 | 15/17 | 16/17 | 7 538 |
| grep + read | 12/17 | — | — | 32 518 |

结论：**自然语言 → semble**（rank1 3/8 vs 0/8，token 只要 1/4）；**已知符号 → `xerj_def`**（9/9 rank1）。
并集只多 1 个命中却要 2 倍 token，**别两个引擎都问**。
完整报告：[reports/semble-vs-xerj-bench.md](reports/semble-vs-xerj-bench.md)。
""",

    "## 3B. 两层上下文工具":
    """## 3B. 两层上下文工具（详见 [reports/context-tool-layers.md](reports/context-tool-layers.md)）

| | **billion-context** | **context-mode** |
|---|---|---|
| 管什么 | **已进上下文的历史**（事后折叠，可逆） | **还没产生的输出**（事前在子进程算完只回一行） |
| 工具 | `compress` / `decompress` / `search_context` / `acp_status` | `ctx_execute` / `ctx_batch` / `ctx_search` / `ctx_resume` |
| 代价 | fold 让折叠点之后的前缀缓存失效，当轮一次性重付 | 原始输出不进上下文；但**执行路径不在 DSH 权限预设内**（§4） |

**顺序规则（这才是本节的价值）：**

1. **先判膨胀在哪一层**：历史已堆很多 → bili；马上要跑一条吐 500 行的命令 → 先砍量，必要时 `ctx_execute`。
2. **mid-task 不要自行折叠**：当前子任务在读的段落要保持可见；只有「已被消费」之后才折。
   判据是 `acp_cache` 的 `n*`（回本轮数），不是「折了没有」—— `n*` 超过剩余轮数就是折亏了。
3. **破坏性 / 要写文件 / 要审批 / workspace 之外** → `ops_bash` 或 `pwsh`，**永不 `ctx_execute`**。
4. 同一份内容别两边重复付：`ctx_execute` 省「新内容」，`compress` 省「历史」，两笔账。
""",
}

out = text
for prefix, new in REPLACE.items():
    a, b = section_bounds(prefix)
    old = "\n".join(lines[a:b])
    assert out.count(old) == 1, "section not uniquely found: %r" % prefix
    out = out.replace(old, new.rstrip("\n") + "\n")

open(SRC + ".bak", "w", encoding="utf-8", newline="\n").write(text)
data = out.encode("utf-8")
open(SRC, "wb").write(data)
print("\nAGENTS.md: %d B -> %d B  (省 %d B, %.0f%%)"
      % (len(text.encode()), len(data),
         len(text.encode()) - len(data),
         100 * (len(text.encode()) - len(data)) / len(text.encode())))
print("注入上限约 65244 B；当前 %d B，余量 %d B" % (len(data), 65244 - len(data)))
