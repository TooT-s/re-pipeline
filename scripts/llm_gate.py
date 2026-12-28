#!/usr/bin/env python
"""层 3 判决层共用件：把「一个 OpenAI 兼容端点」包成可判定的固定入口。

═══════════ 为什么要有这一层 ═══════════

层 3 的三条轴里，Standards 轴有上游 CLI（`ocr`）可包；行为轴与 Spec 轴
**没有上游 CLI** —— 它们的判官是一个模型。直接在本仓库里散着写 HTTP 调用
会带来三个具体问题，本模块就是为它们而存在：

  1. **端点从哪来**：本机走 marvis 桥（`scripts/marvis-openai-bridge.mjs`），
     CI 走 repo secrets。两处的环境变量名不同（本地 ocr 用 `OCR_LLM_*`，
     闸门自己的轴用 `PIPELINE_LLM_*`）。如果每个闸门各写一套回退逻辑，
     迟早两处不一致 —— 于是集中在这里，并且**只读环境变量**（输入侧），
     不去解析任何工具的输出。

  2. **判决必须可判定**：模型输出是文本。要把它变成 0/1/2 三态，必须有一份
     **自己声明的 schema**（`pipeline.judge/v1` / `pipeline.spec/v1`）。
     本模块提供 `require_schema()`：schema 不认识就抛 `Undecidable`，
     绝不「读不懂就当通过」（AGENTS.md §6.7-6 例外条款第 2 条）。

  3. **防腐层**：§6.7-6 例外条款要求「新增一个外部判决层就要新增一个同类探针」。
     探针（`tmp/probe_llm_gate_fields.py`）用 AST 读本文件与两个闸门，
     断言只读声明式键。所以这里的键名必须**集中、字面、可枚举**，
     不要用 f-string 拼键名，也不要从变量里取键。

═══════════ 两态与三态的边界 ═══════════

本模块只区分两类失败：

  * `Undecidable`  —— 闸门没法判断（端点不可达、HTTP 非 200、响应不是 JSON、
                      schema 不认识、字段类型不对、结构自相矛盾到无法解析）。
                     闸门把它映射成 **exit 2**。
  * `Blocked`      —— 判决跑完了，结论是拦（有超阈值发现，或模型自己判 block）。
                     闸门映射成 **exit 1**。

**这两者不许合并**：1 表示「代码/改动有问题」，2 表示「这一轴没跑成」。
把 2 压成 0 就是 §6.2.1.3「把真故障压成通过」；把 2 压成 1 会让人去改一个
根本不坏的 diff。两者都不许静默变成 0，但必须让运维看得出该修代码还是修环境。

注意与 `gate_ocr.py` 的差异（如实记录，不是笔误）：`gate_ocr.py` 在上游 ocr
自己 exit!=0 时判 **exit 1**（它的理由：闸门语义是「不得放行未经完整审查的
改动」）。本模块的闸门没有「跑到一半的上游进程」——它们唯一的基础设施依赖
就是那个 HTTP 端点，端点不可达是**确定性的「这一轴没跑」**，所以判 2。
两者都不放行，区别只在运维该看哪一头。
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request

EXIT_OK = 0
EXIT_BLOCK = 1
EXIT_UNDECIDABLE = 2

# 严重级别的序（单一声明式阶梯）。数字越大越严重。
#
# 为什么有两组同义名：本仓库里同时存在两个词汇表 —— ocr 用
# critical/high/medium/low，判官提示词用 blocker/major/minor。模型偶尔会混用
# （实测：让它在 major/minor 里选，它回过 high）。**把同义词映射到同一 rank**
# 比「遇到不认识的词就 exit 2」更稳：exit 2 会让一次拼写差异把整轴判成
# 「无法判定」，而 rank 映射仍然保住「哪个更严重」这个唯一重要的信息。
# 真正不认识的词（"huge"、"sev1"）依然 exit 2 —— 那是模型没按契约工作。
SEVERITY_RANK = {
    "low": 1,
    "minor": 2,
    "medium": 3,
    "major": 4, "high": 4,
    "blocker": 5, "critical": 5,
}

# rank → 规范名，只用于打印（证据行）。同义名取第一个。
SEVERITY_NAME = {1: "low", 2: "minor", 3: "medium", 4: "major", 5: "blocker"}

# 默认「允许的最高等级」：`medium` → 拦 major + blocker，放行 low/medium。
# 与 gate_ocr 的默认（medium）保持同一语义，但等级名不同（major/blocker）。
DEFAULT_MAX_ALLOWED = "medium"


class Undecidable(Exception):
    """闸门没法判断 —— 映射成 exit 2，永不映射成 0。"""


class Blocked(Exception):
    """判决跑完且结论是拦 —— 映射成 exit 1。"""


def max_allowed_rank(max_allowed: str) -> int:
    """把 `--max-allowed` 的名字翻成序数阈值。

    语义与 `gate_ocr.py` 一致：**「允许的最高等级」**，比它更严重的才拦，
    比较是**严格大于**（`medium` → 拦 major/high 及以上，放行 medium 本身）。
    这一点曾经写错成 `>=`，结果是「把阈值本身也拦掉」—— 默认 `medium` 会连
    medium 一起拦，与文档写的行为不符（自测 J2b/J11 抓到）。

    `none` = 什么都不允许（rank 0 → 任何发现都拦），与 gate_ocr 的同名出口对齐。
    `none` 只作为**阈值**存在，不作为模型可输出的 severity。
    """
    key = (max_allowed or DEFAULT_MAX_ALLOWED).strip().lower()
    if key == "none":
        return 0
    if key not in SEVERITY_RANK:
        raise Undecidable(
            f"无效的 max-allowed={max_allowed!r}；"
            f"可选 ['none', *{sorted(SEVERITY_RANK)}]")
    return SEVERITY_RANK[key]


# ── 端点解析（只读环境变量；输入侧，不碰任何工具输出）──────────────────

ENDPOINT_ENVS = ("PIPELINE_LLM_URL", "OCR_LLM_URL")
TOKEN_ENVS = ("PIPELINE_LLM_TOKEN", "OCR_LLM_TOKEN")
MODEL_ENVS = ("PIPELINE_LLM_MODEL", "OCR_LLM_MODEL")


def _first_env(names: tuple[str, ...]) -> str:
    for n in names:
        v = (os.environ.get(n) or "").strip()
        if v:
            return v
    return ""


def endpoint_config() -> dict:
    """返回 {'url','token','model'}；缺 url 或 model 时 Undecidable。

    token 允许为空：本机 marvis 桥在 127.0.0.1 上不校验 token，但 CI 的
    DeepSeek 端点需要它。空 token 不在这里判死，交给服务端回 401（那会变成
    Undecidable，仍然不绿）。这样同一套代码两处都能跑。
    """
    url = _first_env(ENDPOINT_ENVS)
    model = _first_env(MODEL_ENVS)
    token = _first_env(TOKEN_ENVS)
    if not url:
        raise Undecidable(
            "未配置模型端点：设 PIPELINE_LLM_URL（或 OCR_LLM_URL）。"
            "本机：node scripts/marvis-openai-bridge.mjs 后指向 "
            "http://127.0.0.1:10199/v1；CI：用 repo secrets。")
    if not model:
        raise Undecidable(
            "未配置模型名：设 PIPELINE_LLM_MODEL（或 OCR_LLM_MODEL）。")
    return {"url": url.rstrip("/"), "token": token, "model": model}


def endpoint_fingerprint(cfg: dict) -> str:
    """给证据行用的指纹：host:port + 模型名。**不含** token。"""
    m = re.match(r"^(https?://[^/]+)", cfg["url"])
    host = m.group(1) if m else "(unparsed)"
    return f"{host} model={cfg['model']}"


# ── HTTP（stdlib only：CI 的 runner 上不预装 requests）──────────────────

DEFAULT_TIMEOUT = 600


def chat_json(messages: list[dict], cfg: dict | None = None,
              timeout: int = DEFAULT_TIMEOUT,
              max_tokens: int = 4096) -> dict:
    """POST /chat/completions，要求 JSON 对象，返回解析后的 dict。

    失败一律 Undecidable —— 包括 HTTP 401/429（配额）与 JSON 解析失败。
    调用方不该 try/except 去「兜底成通过」。
    """
    cfg = cfg or endpoint_config()
    # 空 content 属「工具没跑成」，不是「跑成了并给出负面判决」（案例法第 14 条）：
    # 只对这一类**重试一次**（max_tokens 加倍），且把声明式诊断字段记进证据。
    # 真有内容但判 exit 1 的，一次就返回，绝不重试。
    empty = ""
    for tokens in (max_tokens, max_tokens * 2):
        content, finish, ctoks = _post_chat(messages, cfg, timeout, tokens)
        text = _strip_fence(content)
        if text:
            break
        empty = (f"模型返回空 content（finish_reason={finish}, "
                 f"completion_tokens={ctoks}, max_tokens={tokens}）")
    else:
        raise Undecidable(
            f"{empty}；max_tokens 加倍重试 1 次仍为空 —— 端点接受了请求但没产出"
            "内容，判无法判定")
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as e:
        raise Undecidable(
            f"模型没有给出一个 JSON 对象: {e}；前 240 字：{text[:240]}") from None
    if not isinstance(obj, dict):
        raise Undecidable(f"模型输出是 {type(obj).__name__}，不是 JSON 对象")
    return obj


def _strip_fence(content: str) -> str:
    """剥掉 ```json 围栏并 strip。剥围栏是**去格式**，不是解析文案。"""
    text = content.strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    return text.strip()


def _post_chat(messages: list[dict], cfg: dict, timeout: int,
               max_tokens: int) -> tuple[str, str | None, int | None]:
    """一次 POST，只读信封里的**声明式**字段；不做任何判决。"""
    body = {
        "model": cfg["model"],
        "messages": messages,
        "temperature": 0,
        # response_format 是 OpenAI 兼容端点的通用扩展；不支持它的服务端
        # 会忽略未知字段（marvis 桥与 DeepSeek 都支持）。即便被忽略，
        # 我们仍然自己解析 content 里的 JSON —— 不依赖它替我们保证格式。
        "response_format": {"type": "json_object"},
        "max_tokens": max_tokens,
        "stream": False,
    }
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        f"{cfg['url']}/chat/completions", data=data,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {cfg['token']}"} if cfg["token"] else {})},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = e.read().decode("utf-8", "replace")[:300]
        # 读 body 失败不影响判决：detail 留空，错误里只报 HTTP 码。
        except Exception:
            pass
        raise Undecidable(
            f"端点 HTTP {e.code}（{endpoint_fingerprint(cfg)}）: {detail}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise Undecidable(
            f"端点不可达（{endpoint_fingerprint(cfg)}）: "
            f"{type(e).__name__}: {e}") from None

    try:
        envelope = json.loads(raw)
    except json.JSONDecodeError as e:
        raise Undecidable(f"端点返回的不是 JSON 信封: {e}；前 200 字：{raw[:200]}") from None

    # 只读 declared 字段：OpenAI 的 choices[0].message.content。
    try:
        content = envelope["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise Undecidable(
            "信封里没有 choices[0].message.content —— 端点形状不认识") from None
    if not isinstance(content, str):
        raise Undecidable("choices[0].message.content 不是字符串")

    # 两个诊断用的声明式字段：空 content 时必须能说出「为什么空」，
    # 否则证据栏只剩一句「不是 JSON」，等于让闸门闭嘴。
    choice = envelope["choices"][0]
    finish = choice.get("finish_reason")
    usage = envelope.get("usage")
    ctoks = usage.get("completion_tokens") if isinstance(usage, dict) else None
    return (content,
            finish if isinstance(finish, str) else None,
            ctoks if isinstance(ctoks, int) else None)


# ── 自声明 schema 的校验（例外条款第 2 条：白名单 + fail-closed）────────

def require_schema(obj: dict, known: set[str], who: str) -> str:
    """取出并校验 `schema`；不认识就 Undecidable（永不「读不懂就算通过」）。

    加新版本前必须实测它的字段名（例外条款第 3 条），别照着旧版填。
    """
    schema = obj.get("schema")
    if not isinstance(schema, str) or not schema:
        raise Undecidable(f"{who}: 输出缺 `schema` 声明 —— 无法确认契约，不猜")
    if schema not in known:
        raise Undecidable(
            f"{who}: 不认识的 schema={schema!r}；本闸门只认 {sorted(known)}。"
            "上游换了契约 → 先实测字段名再更新白名单，不要放行")
    return schema


def require_verdict(obj: dict, who: str) -> str:
    """`verdict` 只认 ship/block；别的（含缺失）一律 Undecidable。"""
    v = obj.get("verdict")
    if not isinstance(v, str) or v.strip().lower() not in {"ship", "block"}:
        raise Undecidable(
            f"{who}: verdict 必须是 'ship' 或 'block'，收到 {v!r}")
    return v.strip().lower()


def count_findings(items, who: str, allowed_keys: set[str]) -> tuple[dict, list[str]]:
    """把 findings/requirements 数组按 **severity** 分级计数。

    返回 (rank->count, 证据行)。任何一条的 severity 不在枚举里 → Undecidable：
    模型给了个我们不认识的等级，等于判决不可解析。
    """
    counts: dict[int, int] = {}
    lines: list[str] = []
    if not isinstance(items, list):
        raise Undecidable(f"{who}: findings/requirements 不是数组")
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            raise Undecidable(f"{who}: 第 {i} 条不是对象")
        sev = item.get("severity")
        # severity 允许缺省 —— 缺省按 medium（不拦）。但**给了就必须认识**。
        if sev is None:
            sev = "medium"
        if not isinstance(sev, str) or sev.strip().lower() not in SEVERITY_RANK:
            raise Undecidable(
                f"{who}: 第 {i} 条 severity={sev!r} 不在 {sorted(SEVERITY_RANK)}")
        rank = SEVERITY_RANK[sev.strip().lower()]
        counts[rank] = counts.get(rank, 0) + 1
        # 证据行只用 declared 的坏值：severity + 可选 path/line/id。
        bits = [sev.strip().lower()]
        for k in ("axis", "covered", "id", "path"):
            val = item.get(k)
            if isinstance(val, str) and val and k in allowed_keys:
                bits.append(f"{k}={val}")
        ln = item.get("line")
        if isinstance(ln, int) and "line" in allowed_keys:
            bits.append(f"line={ln}")
        lines.append(" ".join(bits))
    return counts, lines


def judge_consistency(verdict: str, counts: dict[int, int], threshold: int,
                      who: str) -> None:
    """判决与明细必须自洽；任何不自洽一律 fail-closed 判 Blocked。

    两条规则（都来自实测：LLM 输出不是程序，会自相矛盾）：

      1. **`verdict=block` 无条件拦。** 判官说 block 就是它要求人看一眼。
         曾把「block 但明细里没有超阈值条目」判成通过 —— 那是「说不清」被当成
         通过，与 §6.2.1.3 同形态。阈值只用来决定「ship 时明细能不能放行」，
         不用来推翻 block。
      2. **`verdict=ship` 但明细里有超阈值发现 → 拦。** 明细比结论更具体，
         以明细为准（这是矛盾里唯一可判定的一侧）。
    """
    over = {r: c for r, c in counts.items() if r > threshold and c}
    if verdict == "block":
        detail = f"明细 {_fmt(counts)}" if counts else "明细为空"
        raise Blocked(f"{who}: 判官判 block（{detail}）—— 必须有人 triage，"
                      f"不许重跑到绿")
    if over:
        raise Blocked(
            f"{who}: 判官判 ship，但明细里有超阈值发现 {_fmt(over)}"
            f"（阈值 rank={threshold}，严格大于才拦）—— 自相矛盾，按明细判拦截")


def _fmt(counts: dict[int, int]) -> str:
    return "、".join(f"{SEVERITY_NAME[r]}={c}" for r, c in sorted(counts.items(), reverse=True))


def report(headline: str, lines: list[str]) -> None:
    """统一的判决打印。编码由调用方保证（各自 _configure_stdio）。"""
    print(headline)
    for ln in lines:
        print(f"  {ln}")
