#!/usr/bin/env python
"""层 1 hook 适配器：把 PostToolUse 事件翻成 lang_check 的调用。

这个脚本是「固定入口」——DSH 的 hooks-claude-code 桥接保证在工具执行后调用它，
并把事件负载以 JSON 从 stdin 送入。我们只依赖这一份**有文档的协议**，
不解析任何外部工具的输出版式（AGENTS.md §6.7 第 6 条）。

安全红线（§6.7 第 5 条）：hook 不经沙箱与审批，必须只读。
本脚本只读 stdin、只调 lang_check（它自身只读），不写文件、不联网、不安装。

区块协议（Claude Code command hook 语义）：
  - 无问题        → exit 0，不输出
  - 有问题要拦下  → 向 stdout 输出 {"decision":"block","reason":"..."}，exit 0
                    桥接把它映射成带反馈的阻塞，模型会看到 reason 并去修
  - 只碰到未验证  → 向 stdout 输出
                     {"hookSpecificOutput":{"hookEventName":"PostToolUse",
                                           "additionalContext":"..."}}
                     **不能**只写 {"reason": ...}：实测 parseHookOutput 只在
                     rank(decision) ∈ {2,3} 时保留 reason，而 {"reason":...} 的
                     rank 是 0 → decision=none、reason=null，反馈整条蒸发。
                     additionalContext 不受该 rank 限制，是唯一能把「未生效」
                     带回模型的通道。
  - 协议读不懂    → exit 0（宁可放过一次，也不因为有 bug 而卡死整个会话）

三种出口对应 lang_check 的三态（§6.2.1.7）：
    exit 0 + 无输出        ← lang_check 0（通过）
    decision:block + reason ← lang_check 1（失败，拦截）
    additionalContext      ← lang_check 3（未验证，只提醒不拦截）
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANG_CHECK = HERE / "lang_check.py"
PY = "D:/python.exe" if Path("D:/python.exe").exists() else sys.executable

# 只有这些工具的参数里有单个文件路径；apply_patch 一次可改多个文件，另处理
SINGLE_FILE_TOOLS = {"Edit", "Write", "write", "edit", "MultiEdit"}

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass


def emit_block(reason: str) -> int:
    # ensure_ascii=True 是硬要求（AGENTS.md §6.2.1.4）：False 时中文按 UTF-8 字节
    # 写 stdout，宿主按系统代码页（本机 GBK/936）解码 → 用户看到乱码，
    # 闸门「拦住了却说不出为什么」。协议通道必须纯 ASCII。
    print(json.dumps({"decision": "block", "reason": reason}, ensure_ascii=True))
    return 0


def emit_context(text: str) -> int:
    """把「未验证」这类非阻塞信息回喂会话。

    形状由 dsh-hook-protocol 的 parseHookOutput/mergeHookOutputs 实测确定
    （2026-12-23，见 AGENTS.md §6.2.1.10）：
      只给 {"reason": ...}        → decision=none, reason=null, ctx=[]   ← 蒸发
      给 {"decision":"block",...} → decision=deny,  reason 保留           ← 会拦截
      给 hookSpecificOutput.additionalContext → ctx 保留但 decision=none  ← 正确
    未验证**不该拦截**（文件本身没语法错），所以只能走 additionalContext。
    """
    print(json.dumps(
        {"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                "additionalContext": text}},
        ensure_ascii=True))
    return 0


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        return 0  # 协议读不懂就放过，绝不误伤会话

    tool = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input") or {}

    targets: list[str] = []
    skipped_reason = ""

    if tool in SINGLE_FILE_TOOLS:
        fp = tool_input.get("file_path") or tool_input.get("path")
        if isinstance(fp, str) and fp:
            targets.append(fp)
        else:
            skipped_reason = "tool_input 里没有 file_path"
    elif tool == "apply_patch":
        # apply_patch 一次可改多个文件，负载里只有 patch 文本。
        # 用固定格式抓 *** Add File:/*** Update File: 行（这是本工具自己的协议，
        # 不是外部闸门的输出格式），再逐个查。
        patch = tool_input.get("input") or tool_input.get("patch") or ""
        if isinstance(patch, str):
            for line in patch.splitlines():
                for marker in ("*** Add File:", "*** Update File:", "*** Move to:"):
                    if line.strip().startswith(marker):
                        targets.append(line.strip()[len(marker):].strip())
        if not targets:
            skipped_reason = "apply_patch 负载里没有可解析的文件行"
    else:
        return 0  # 其他工具不归层 1 管

    if skipped_reason:
        # 如实说没查，不假装查过；但不阻塞（不是错误）
        return emit_context(f"层1/hook: 未检查（{skipped_reason}）")

    if not targets:
        return 0

    # 只跑真实存在的文件；deleted/moved 的目标不查（不制造假红）
    existing = [t for t in dict.fromkeys(targets) if Path(t).is_file()]
    if not existing:
        return 0

    try:
        proc = subprocess.run(
            [PY, str(LANG_CHECK), *existing],
            capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=180,
        )
    except subprocess.TimeoutExpired:
        return emit_block("层1/hook 超时(180s)：检查未能完成，请手动跑 "
                          "python scripts/lang_check.py <文件>")
    except OSError:
        return 0  # 解释器起不来就放过，绝不卡死会话

    if proc.returncode == 3:
        # 只碰到「本仓库没有只读检查器」的后缀（.rs/.go/.ts/.c/.java…）。
        # 这不是通过，也不是失败 —— 必须显式回喂，绝不静默。
        detail = ((proc.stderr or "") + (proc.stdout or "")).strip()
        return emit_context(f"层1 未生效（无可用检查器）：\n{detail}")

    if proc.returncode != 0:
        detail = ((proc.stderr or "") + (proc.stdout or "")).strip()
        return emit_block(f"层 1 硬闸未通过（{len(existing)} 个文件）：\n{detail}\n"
                          "请修好语法错误后继续；禁止绕过闸门。")

    return 0


if __name__ == "__main__":
    sys.exit(main())
