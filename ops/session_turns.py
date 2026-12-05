"""Print turn boundaries, user messages (with their source) and inbox splices.

Use when a session log must show whether a continuation message came from the
human or from a plugin: `source.kind` on the user message is the discriminator.

Usage:
    D:\\python.exe ops/session_turns.py <session-dir-or-jsonl>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import zstandard

INTERESTING = {
    "turn/start", "turn/end", "user/message", "agent/inbox/spliced",
    "model/selection", "request/header", "assistant/message",
}


def decompress(path: Path) -> str:
    data = path.read_bytes()
    dctx = zstandard.ZstdDecompressor()
    out = bytearray()
    remaining = data
    while remaining:
        dobj = dctx.decompressobj()
        out += dobj.decompress(remaining)
        remaining = dobj.unused_data
    return out.decode("utf-8")


def main() -> int:
    # Session text is UTF-8; a GBK console must not abort the report.
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - older/redirected stdout
        pass
    target = Path(sys.argv[1])
    if target.is_dir():
        target = target / "session.v4.jsonl.zstd"
    text = decompress(target) if target.suffix == ".zstd" else target.read_text(encoding="utf-8")

    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        event = json.loads(line)
        kind = event.get("type")
        if kind not in INTERESTING:
            continue
        data = event.get("data") or {}

        detail = ""
        if kind == "user/message":
            source = data.get("source") or {}
            blocks = data.get("content") or []
            text_part = "".join(
                block.get("text", "") for block in blocks
                if isinstance(block, dict) and block.get("type") == "text"
            )
            detail = f"source={json.dumps(source, ensure_ascii=False)} text={text_part[:80]!r}"
        elif kind == "agent/inbox/spliced":
            inserted = data.get("inserted") or []
            kinds = [((m.get("source") or {}).get("kind")) for m in inserted if isinstance(m, dict)]
            detail = (f"target={data.get('target')} inserted={len(inserted)} "
                      f"sources={kinds} removed={data.get('removedCount')} "
                      f"outcome={data.get('outcome')}")
        elif kind == "assistant/message":
            usage = data.get("usage") or {}
            reason = data.get("reason")
            detail = f"reason={json.dumps(reason, ensure_ascii=False)} out={usage.get('outputTokens')}"
        else:
            detail = json.dumps(data, ensure_ascii=False)[:160]

        print(f"{event.get('seq'):>4} {kind:<22} {detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
