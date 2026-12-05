"""Idempotently (re)apply the MOSI provider route to the live DSH profile patch.

Why this exists: the profile's `cordis.patch.yml` is a user layer that gets
restored/overwritten whenever someone rolls back to a backup, and that silently
dropped the `mosi` route twice. The block itself is kept in
`ops/mosi-provider.snippet.yml`; this script splices it into the `llm-pi-ai`
entry's `providers:` mapping, backs up the file first, and validates the result
(restoring the backup if the edit does not parse or the route is malformed).

Usage:
    D:\\python.exe ops/apply-mosi-provider.py [--patch PATH] [--snippet PATH] [--force]

Exit codes: 0 applied or already present, 1 validation failed (file restored).
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import shutil
import sys
from pathlib import Path

import yaml

DEFAULT_PATCH = Path(
    os.environ.get("DSH_PROFILE_DIR", r"C:\Users\20484\.dsh\profiles\desktop")
) / "cordis.patch.yml"
DEFAULT_SNIPPET = Path(__file__).with_name("mosi-provider.snippet.yml")

PROVIDERS_ENTRY_INDENT = 4  # `    providers:` under `  config:`
CHILD_INDENT = 6            # provider keys (`      mosi:`)
ENTRY_ID = "llm-pi-ai"


class Loader(yaml.SafeLoader):
    """SafeLoader that keeps the profile's `!!js` tags instead of failing them."""


def _keep_unknown(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return ("!!" + suffix, loader.construct_scalar(node))
    if isinstance(node, yaml.SequenceNode):
        return ("!!" + suffix, loader.construct_sequence(node, deep=True))
    return ("!!" + suffix, loader.construct_mapping(node, deep=True))


Loader.add_multi_constructor("!", _keep_unknown)


def indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def find_providers_block(lines: list[str]) -> tuple[int, int]:
    """Return (start, end) line indices of the child lines under `providers:`.

    start is the index of `    providers:`, end is exclusive and points just past
    the last child line (blank lines included in the scanned range).
    """
    in_entry = False
    providers_at = -1
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if indent_of(line) == 0 and stripped.startswith("- id:"):
            in_entry = stripped.split("id:", 1)[1].strip() == ENTRY_ID
            continue
        if in_entry and indent_of(line) == PROVIDERS_ENTRY_INDENT and stripped == "providers:":
            providers_at = i
            break
    if providers_at < 0:
        raise SystemExit(
            f"error: no `providers:` under `- id: {ENTRY_ID}` in the patch file"
        )

    end = providers_at + 1
    while end < len(lines):
        line = lines[end]
        if line.strip() and indent_of(line) < CHILD_INDENT:
            break
        end += 1
    return providers_at, end


def validate(path: Path, expect_models: list[str]) -> None:
    with path.open(encoding="utf-8") as handle:
        doc = yaml.load(handle, Loader=Loader)
    entry = next((e for e in doc if isinstance(e, dict) and e.get("id") == ENTRY_ID), None)
    if entry is None:
        raise AssertionError(f"`- id: {ENTRY_ID}` entry missing after edit")
    providers = entry["config"]["providers"]
    mosi = providers.get("mosi")
    if mosi is None:
        raise AssertionError("providers.mosi missing after edit")
    assert mosi["api"] == "openai-completions", mosi["api"]
    assert mosi["baseURL"] == "https://api.mosi.cn/v1", mosi["baseURL"]
    assert mosi["apiKeyEnv"] == "MOSI_API_KEY", mosi["apiKeyEnv"]
    assert mosi["compat"]["thinkingFormat"] == "deepseek"
    ids = [m["id"] for m in mosi["models"]]
    assert ids == expect_models, ids
    for model in mosi["models"]:
        assert isinstance(model["contextWindow"], int) and model["contextWindow"] > 0
        assert isinstance(model["maxTokens"], int) and model["maxTokens"] > 0
        efforts = model["reasoningEfforts"]
        assert efforts["off"] is None, "off must map to null"
        assert any(level != "off" for level in efforts), "need a real thinking level"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--patch", type=Path, default=DEFAULT_PATCH)
    parser.add_argument("--snippet", type=Path, default=DEFAULT_SNIPPET)
    parser.add_argument("--force", action="store_true", help="replace an existing mosi block")
    args = parser.parse_args()

    patch: Path = args.patch
    snippet: Path = args.snippet
    if not patch.is_file():
        print(f"error: patch file not found: {patch}", file=sys.stderr)
        return 1
    if not snippet.is_file():
        print(f"error: snippet not found: {snippet}", file=sys.stderr)
        return 1

    text = patch.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)

    providers_at, end = find_providers_block(lines)
    child_lines = lines[providers_at + 1:end]
    already = any(
        indent_of(line) == CHILD_INDENT and line.strip().rstrip(":") == "mosi"
        for line in child_lines
        if line.strip() and not line.lstrip().startswith("#")
    )
    if already and not args.force:
        validate(patch, ["nex-n2.6", "nex-n2.6-2026-11-05"])
        print(f"mosi route already present and valid in {patch} (use --force to replace)")
        return 0

    insert_at = providers_at + 1
    for i in range(providers_at + 1, end):
        if lines[i].strip():
            insert_at = i + 1
    block = snippet.read_text(encoding="utf-8")
    if not block.endswith("\n"):
        block += "\n"

    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    # Named `pre-mosi`, not `mosi`: this copy is the state BEFORE the route is
    # spliced in, so a rollback to it would silently drop the route again.
    backup = patch.with_name(f"{patch.name}.bak-pre-mosi-{stamp}")
    shutil.copy2(patch, backup)

    candidate = "".join(lines[:insert_at]) + block + "".join(lines[insert_at:])
    patch.write_text(candidate, encoding="utf-8", newline="")

    try:
        validate(patch, ["nex-n2.6", "nex-n2.6-2026-11-05"])
    except Exception as error:  # noqa: BLE001 - any failure must restore the backup
        shutil.copy2(backup, patch)
        print(f"error: validation failed, restored backup: {error}", file=sys.stderr)
        return 1

    print(f"applied mosi route at line {insert_at + 1} of {patch}")
    print(f"backup: {backup}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
