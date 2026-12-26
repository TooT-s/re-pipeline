#!/usr/bin/env python
"""流水线快照 / 恢复（AGENTS.md 阶段 10 第 3 项）。

升级前必须快照，否则「失败即回滚」是一句空话。
本脚本只复制**流水线自身**的配置，不碰项目代码，也不碰 .git。

快照内容（与阶段 10 清单一致）：
  .dsh/pipeline-inventory.tsv      版本台账
  ~/.dsh/hooks.json                hook 配置（在 DSH_HOME，不在仓库里）
  ~/.dsh/profiles/<p>/cordis.patch.yml  插件与 MCP 的 insert 块
  AGENTS.md                        宪法
  .dsh/skills/**                   六个流水线技能
  .pre-commit-config.yaml          层 2 配置
  verify/ledger.tsv                规则台账
  scripts/**                       闸门脚本

用法：
  python scripts/pipeline_snapshot.py save     [--out DIR]   # 建快照
  python scripts/pipeline_snapshot.py list                   # 列出快照
  python scripts/pipeline_snapshot.py restore --from DIR     # 从快照恢复
  python scripts/pipeline_snapshot.py verify  --from DIR     # 只比对，不写

安全：restore 前会先给当前状态存一份 pre-restore 快照，
      并打印将被覆盖的文件清单；加 --yes 才真的写。
"""
from __future__ import annotations

import argparse
import filecmp
import json
import os
import shutil
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

ROOT = Path(__file__).resolve().parent.parent
DSH_HOME = Path(os.environ.get("DSH_HOME") or Path.home() / ".dsh")
PROFILE = os.environ.get("DSH_PROFILE", "desktop")
UTC8 = timezone(timedelta(hours=8))

# (快照内相对路径, 真实来源)。目录用 "/**" 结尾表示递归。
TARGETS: list[tuple[str, Path]] = [
    ("AGENTS.md", ROOT / "AGENTS.md"),
    (".pre-commit-config.yaml", ROOT / ".pre-commit-config.yaml"),
    (".semgrep.yml", ROOT / ".semgrep.yml"),
    ("verify/ledger.tsv", ROOT / "verify" / "ledger.tsv"),
    (".dsh/pipeline-inventory.tsv", ROOT / ".dsh" / "pipeline-inventory.tsv"),
    (".dsh/skills/**", ROOT / ".dsh" / "skills"),
    (".dsh/commands/**", ROOT / ".dsh" / "commands"),
    ("scripts/**", ROOT / "scripts"),
    ("dsh-home/hooks.json", DSH_HOME / "hooks.json"),
    # mcp.json 是本机 MCP server 注册表；DSH 升级的必查脆点之一（§四.3c）。
    # 缺文件时 save() 会记进 meta["missing"]，不会静默漏掉。
    ("dsh-home/mcp.json", DSH_HOME / "mcp.json"),
    (f"dsh-home/profiles/{PROFILE}/cordis.patch.yml",
     DSH_HOME / "profiles" / PROFILE / "cordis.patch.yml"),
]

# 这些不该进快照（生成物/缓存），递归复制时跳过
SKIP_NAMES = {"__pycache__", ".pytest_cache", "node_modules", ".git"}
SKIP_SUFFIXES = {".pyc", ".pyo"}


def _iter_files(src: Path):
    if src.is_file():
        yield src
        return
    for p in sorted(src.rglob("*")):
        if not p.is_file():
            continue
        if any(part in SKIP_NAMES for part in p.parts):
            continue
        if p.suffix.lower() in SKIP_SUFFIXES:
            continue
        yield p


def _dest_for(rel: str, src_root: Path, src_file: Path, snap: Path) -> Path:
    if rel.endswith("/**"):
        base = rel[: -len("/**")]
        relpath = src_file.relative_to(src_root)
        return snap / base / relpath
    return snap / rel


def save(out_dir: str | None = None) -> int:
    stamp = datetime.now(UTC8).strftime("%Y-%m-%dT%H%M%S")
    snap = Path(out_dir) if out_dir else (ROOT / ".dsh" / "pipeline-snapshots" / stamp)
    snap.mkdir(parents=True, exist_ok=True)

    copied, missing = 0, []
    manifest: list[dict] = []
    for rel, src in TARGETS:
        if not src.exists():
            missing.append(rel)
            continue
        for f in _iter_files(src):
            dst = _dest_for(rel, src, f, snap)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f, dst)
            manifest.append({
                "rel": str(dst.relative_to(snap)).replace("\\", "/"),
                "bytes": f.stat().st_size,
            })
            copied += 1

    meta = {
        "created": datetime.now(UTC8).isoformat(timespec="seconds"),
        "dsh_home": str(DSH_HOME),
        "profile": PROFILE,
        "project_root": str(ROOT),
        "files": len(manifest),
        "missing": missing,
    }
    (snap / "SNAPSHOT.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    (snap / "MANIFEST.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"快照已建：{snap}")
    print(f"  文件 {copied} 个")
    if missing:
        print(f"  缺失（不算失败，但要知道）：{', '.join(missing)}")
    return 0


def list_snaps() -> int:
    base = ROOT / ".dsh" / "pipeline-snapshots"
    if not base.is_dir():
        print("还没有任何快照")
        return 0
    rows = sorted(d for d in base.iterdir() if d.is_dir())
    if not rows:
        print("还没有任何快照")
        return 0
    for d in rows:
        meta_p = d / "SNAPSHOT.json"
        n = "?"
        if meta_p.is_file():
            try:
                n = json.loads(meta_p.read_text(encoding="utf-8")).get("files", "?")
            except Exception:
                pass
        print(f"{d.name}  files={n}  {d}")
    return 0


def _plan(snap: Path) -> list[tuple[str, Path, Path]]:
    """返回 [(rel, snap_file, live_file)] —— **以 MANIFEST 为准**，不以磁盘为准。

    2026-12-23 判官 F3（major）修：原实现只遍历快照目录里**当前还在**的文件。
    后果是删掉快照里的 `hooks.json` 之后，`verify` 完全不知道少了一个文件，
    仍然报「一致 N / 不同 0 / 缺失 0」并 exit 0 —— 一个不含 hook 配置的
    回滚点被认证为完好。回滚点是最后一道保险，它自己说谎比没有更糟。

    现在以 MANIFEST.json 声明的文件清单为真值：
      - 清单里有、快照里没有 → 快照被删改，必须报（本函数返回 None 标记）
      - 清单里没有的额外文件 → 也报（防止有人塞东西进来）
    清单本身缺失/读不出 → 无法认证，返回空并让 verify 报错。
    """
    manifest_p = snap / "MANIFEST.json"
    if not manifest_p.is_file():
        return []
    try:
        declared = [str(e["rel"]).replace("\\", "/")
                    for e in json.loads(manifest_p.read_text(encoding="utf-8"))]
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return []

    plan: list[tuple[str, Path, Path]] = []
    live_by_rel: dict[str, Path] = {}
    for rel, src in TARGETS:
        if rel.endswith("/**"):
            base = rel[: -len("/**")]
            for f in src.rglob("*") if src.is_dir() else []:
                if f.is_file():
                    live_by_rel[f"{base}/{f.relative_to(src)}".replace("\\", "/")] = f
        else:
            live_by_rel[rel] = src

    for rel in declared:
        plan.append((rel, snap / rel, live_by_rel.get(rel, ROOT / rel)))
    return plan


def _declared(snap: Path) -> set[str]:
    """MANIFEST 声明的相对路径集合（读不出时返回空集）。"""
    p = snap / "MANIFEST.json"
    if not p.is_file():
        return set()
    try:
        return {str(e["rel"]).replace("\\", "/")
                for e in json.loads(p.read_text(encoding="utf-8"))}
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return set()


def _orphan_plan(snap: Path) -> list[tuple[str, Path, Path]]:
    """旧实现（仅供对照/回归用，verify 不再使用）。"""
    plan = []
    for rel, src in TARGETS:
        if rel.endswith("/**"):
            base = rel[: -len("/**")]
            sdir = snap / base
            if not sdir.is_dir():
                continue
            for f in sdir.rglob("*"):
                if f.is_file():
                    plan.append((f"{base}/{f.relative_to(sdir)}".replace("\\", "/"),
                                 f, src / f.relative_to(sdir)))
        else:
            sf = snap / rel
            if sf.is_file():
                plan.append((rel, sf, src))
    return plan


def verify(snap: Path) -> int:
    """校验快照是否完好。三态：0 一致 / 1 有差异或缺失 / 2 无法认证。

    判官 F3 之前，`missing`（快照里少了文件）永远不会被计入 —— 只算
    「live 里缺」。现在两面都算：
      lost     MANIFEST 声明了、快照里却没有  → 回滚点已损坏（exit 1）
      extra    快照里有、MANIFEST 没声明      → 快照被污染（exit 1）
      absent   live 里缺                      → 与快照不同（exit 1）
      diff     内容不同（exit 1）
    """
    declared = _declared(snap)
    if not declared:
        print(f"快照缺 MANIFEST.json 或读不出，无法认证：{snap}", file=sys.stderr)
        return 2

    plan = _plan(snap)
    same = diff = absent = lost = 0
    for rel, sf, live in plan:
        if not sf.is_file():
            lost += 1
            print(f"  丢   {rel}   ← MANIFEST 声明了，快照里没有（回滚点已损坏）")
            continue
        if not live.is_file():
            absent += 1
            print(f"  缺   {rel}")
        elif filecmp.cmp(sf, live, shallow=False):
            same += 1
        else:
            diff += 1
            print(f"  变   {rel}")

    # 反向：快照里多出 MANIFEST 没声明的文件（旧实现在这里完全不看）
    extra = 0
    for f in snap.rglob("*"):
        if not f.is_file():
            continue
        rel = str(f.relative_to(snap)).replace("\\", "/")
        if rel in ("SNAPSHOT.json", "MANIFEST.json"):
            continue
        if rel not in declared:
            extra += 1
            print(f"  余   {rel}   ← 快照里有，MANIFEST 没声明")

    print(f"\n比对 {len(plan)} 个文件：一致 {same} / 不同 {diff} / "
          f"live 缺失 {absent} / 快照丢失 {lost} / 未声明 {extra}")
    if lost or extra:
        print("结论：回滚点自身不可信（判官 F3）。修复后重拍快照，"
              "或从别处取回缺失文件。", file=sys.stderr)
    return 0 if not (diff or absent or lost or extra) else 1


def restore(snap: Path, yes: bool) -> int:
    plan = _plan(snap)
    if not plan:
        print(f"快照为空或路径不对：{snap}", file=sys.stderr)
        return 2

    todo = [(rel, sf, live) for rel, sf, live in plan
            if not live.is_file() or not filecmp.cmp(sf, live, shallow=False)]
    if not todo:
        print("当前状态已与快照一致，无需恢复。")
        return 0

    print(f"将覆盖/新建 {len(todo)} 个文件：")
    for rel, _, _ in todo:
        print(f"  {rel}")

    if not yes:
        print("\n这是预演。确认无误后加 --yes 真正写入。")
        return 0

    # 恢复前先给当前状态留一份，避免「恢复」本身不可逆
    pre = ROOT / ".dsh" / "pipeline-snapshots" / (
        "pre-restore-" + datetime.now(UTC8).strftime("%Y-%m-%dT%H%M%S"))
    print(f"\n先存当前状态：{pre}")
    save(str(pre))

    for rel, sf, live in todo:
        live.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(sf, live)
    print(f"已恢复 {len(todo)} 个文件。")
    print("注意：hook 与插件配置在 DSH_HOME，恢复后需重启 harness 才生效。")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("action", choices=["save", "list", "restore", "verify"])
    ap.add_argument("--out", default="", help="save 的目标目录")
    ap.add_argument("--from", dest="src", default="", help="restore/verify 的快照目录")
    ap.add_argument("--yes", action="store_true", help="restore 时真的写")
    a = ap.parse_args(argv[1:])

    if a.action == "save":
        return save(a.out or None)
    if a.action == "list":
        return list_snaps()
    if not a.src:
        print("需要 --from <快照目录>", file=sys.stderr)
        return 2
    snap = Path(a.src)
    if not snap.is_absolute():
        snap = (ROOT / snap).resolve()
    if a.action == "verify":
        return verify(snap)
    return restore(snap, a.yes)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
