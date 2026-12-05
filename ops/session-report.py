"""Report which model truncated a DSH session, and at how many output tokens.

Use when a chat shows "已达到输出 token 上限" (the provider answered with
`finish_reason: length`, which DSH records as a `max-tokens` step/turn). The
report distinguishes two very different causes:

  * truncated at (or within a few tokens of) the configured `maxTokens`
    -> DSH's own cap fired; raise `models[].maxTokens` for that route.
  * truncated far below it
    -> the endpoint ended the response itself; the cap is not the constraint.

Session logs are append-only files of concatenated zstd frames, so the
decompression walks frame by frame instead of decoding a single frame.

Usage:
    D:\\python.exe ops/session-report.py <session-dir-or-jsonl> [...]
        [--json-out DIR]   write decompressed JSONL next to the report
"""

from __future__ import annotations

import json
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

import zstandard


def decompress(path: Path) -> bytes:
    data = path.read_bytes()
    dctx = zstandard.ZstdDecompressor()
    out = bytearray()
    remaining = data
    while remaining:
        dobj = dctx.decompressobj()
        out += dobj.decompress(remaining)
        remaining = dobj.unused_data
    return bytes(out)


def find(node, key, depth=0):
    if depth > 8:
        return None
    if isinstance(node, dict):
        if key in node:
            return node[key]
        for value in node.values():
            hit = find(value, key, depth + 1)
            if hit is not None:
                return hit
    elif isinstance(node, list):
        for value in node:
            hit = find(value, key, depth + 1)
            if hit is not None:
                return hit
    return None


def block_text(message_event: dict) -> str:
    """Assistant text blocks (reasoning excluded) for one provider call."""
    content = find(message_event, "content") or []
    parts = []
    for block in content if isinstance(content, list) else []:
        if isinstance(block, dict) and block.get("type") == "text":
            parts.append(block.get("text", ""))
    return "".join(parts)


def analyse(path: Path) -> dict:
    messages = []
    ends = []
    header_config = None
    selection = None
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            event = json.loads(line)
            kind = event.get("type")
            data = event.get("data") or {}
            if kind == "assistant/message":
                messages.append(event)
            elif kind == "turn/end":
                ends.append(data)
            elif kind == "request/header":
                header_config = (data.get("header") or {}).get("config")
            elif kind == "model/selection":
                selection = data

    per_model = defaultdict(Counter)
    truncated = []
    for message in messages:
        data = message.get("data") or {}
        usage = find(message, "usage") or {}
        reason = find(message, "reason")
        kind = reason.get("kind") if isinstance(reason, dict) else str(reason)
        provider = find(message, "provider")
        model = find(message, "model")
        route = f"{provider}/{model}" if provider else "?"
        per_model[route][f"finish:{kind}"] += 1
        per_model[route]["messages"] += 1
        if kind == "max-tokens":
            truncated.append(
                {
                    "turn": data.get("turn"),
                    "step": data.get("step"),
                    "route": route,
                    "outputTokens": usage.get("outputTokens"),
                    "inputTokens": usage.get("inputTokens"),
                    "visible_text_chars": len(block_text(message)),
                }
            )

    return {
        "session": path.name,
        "selection": selection,
        "request_config": header_config,
        "turn_end_reasons": Counter(
            json.dumps(end.get("reason"), ensure_ascii=False) for end in ends
        ),
        "per_model": {route: dict(counter) for route, counter in per_model.items()},
        "truncated": truncated,
    }


def main() -> int:
    args = [a for a in sys.argv[1:]]
    targets: list[Path] = []
    for arg in args:
        if arg == "--json-out":
            continue
        path = Path(arg)
        if path.is_dir():
            path = path / "session.v4.jsonl.zstd"
        targets.append(path)

    for path in targets:
        if path.suffix == ".jsonl":
            plain = path
        else:
            out_dir = Path(tempfile.gettempdir()) / "dsh-session-reports"
            out_dir.mkdir(parents=True, exist_ok=True)
            plain = out_dir / (path.parent.name + ".jsonl")
            plain.write_bytes(decompress(path))
        report = analyse(plain)
        config = report["request_config"] or {}
        cap = config.get("maxTokens")
        print(f"\n=== {report['session']} ===")
        print(f"route: {config.get('provider')}/{config.get('model')}  "
              f"effort={config.get('reasoningEffort')}  maxTokens sent={cap}")
        print(f"turn/end: {dict(report['turn_end_reasons'])}")
        for route, counter in sorted(report["per_model"].items()):
            print(f"  {route}: {counter}")
        if not report["truncated"]:
            print("  no max-tokens steps")
            continue
        print("  truncated steps (output tokens vs cap):")
        for item in report["truncated"]:
            share = f"{item['outputTokens']}/{cap}" if cap else str(item["outputTokens"])
            print(
                f"    turn {item['turn']} step {item['step']}: {share} output tokens, "
                f"visible text {item['visible_text_chars']} chars"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
