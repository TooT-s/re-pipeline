"""Rule ledger: a rule records the hash of the code it covers.

Code changes -> the rule goes stale -> it stays stale until somebody re-verifies.
That is the only thing that stops a rule from outliving the code it was written for.

Subcommands (exit codes are the contract; nothing here parses another tool's output):
  init                     create an empty ledger
  add --id --rule --files --level [--note]
  seal --id                record the CURRENT hash + time, status=current (i.e. re-verified now)
  check                    recompute every hash; exit 1 if any rule is stale/missing
  list                     human-readable table

Ledger file: verify/ledger.tsv, tab separated, one header line.
Fields: rule_id  rule  files  code_hash  level  status  last_verified
  files     comma-separated paths relative to the repo root
  code_hash sha256 over each covered file's bytes, in the order listed, as
            "path\\0sha256\\n" per file, then hashed as a whole
  level     exhaustive | bounded(<why>) | sampled(<n>,<how>)
  status    current | stale | missing
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import sys
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

ROOT = Path(__file__).resolve().parent.parent
LEDGER = ROOT / "verify" / "ledger.tsv"
FIELDS = ["rule_id", "rule", "files", "code_hash", "level", "status", "last_verified"]


def file_hash(paths: list[str]) -> str:
    """Hash the listed files, order included. A missing file changes the hash."""
    h = hashlib.sha256()
    for rel in paths:
        p = ROOT / rel
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        if p.is_file():
            h.update(hashlib.sha256(p.read_bytes()).hexdigest().encode("ascii"))
        else:
            h.update(b"<missing>")
        h.update(b"\n")
    return h.hexdigest()


def read_rows() -> list[dict[str, str]]:
    if not LEDGER.exists():
        return []
    lines = LEDGER.read_text(encoding="utf-8").splitlines()
    if not lines:
        return []
    head = lines[0].split("\t")
    if head != FIELDS:
        raise SystemExit(f"ledger header mismatch: {head} != {FIELDS}")
    rows = []
    for n, line in enumerate(lines[1:], start=2):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != len(FIELDS):
            raise SystemExit(f"ledger line {n}: expected {len(FIELDS)} fields, got {len(parts)}")
        rows.append(dict(zip(FIELDS, parts)))
    return rows


def write_rows(rows: list[dict[str, str]]) -> None:
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    out = ["\t".join(FIELDS)]
    for r in rows:
        out.append("\t".join(r[f] for f in FIELDS))
    LEDGER.write_text("\n".join(out) + "\n", encoding="utf-8")


def now() -> str:
    return _dt.datetime.now().strftime("%Y-%m-%d %H:%M")


def cmd_init(_a) -> int:
    if LEDGER.exists():
        print(f"ledger already exists: {LEDGER}")
        return 0
    write_rows([])
    print(f"created {LEDGER.relative_to(ROOT)} with header only")
    return 0


def cmd_add(a) -> int:
    rows = read_rows()
    if any(r["rule_id"] == a.id for r in rows):
        print(f"rule id already present: {a.id}")
        return 1
    files = [f.strip().replace("\\", "/") for f in a.files.split(",") if f.strip()]
    if not files:
        print("--files must list at least one path")
        return 1
    missing = [f for f in files if not (ROOT / f).exists()]
    if missing:
        print(f"refusing to record a rule over paths that do not exist: {missing}")
        return 1
    rows.append(
        {
            "rule_id": a.id,
            "rule": a.rule.replace("\t", " ").replace("\n", " "),
            "files": ",".join(files),
            "code_hash": file_hash(files),
            "level": a.level,
            "status": "current",
            "last_verified": now(),
        }
    )
    write_rows(rows)
    print(f"added rule {a.id} over {len(files)} file(s), sealed at current content")
    return 0


def cmd_seal(a) -> int:
    rows = read_rows()
    hit = [r for r in rows if r["rule_id"] == a.id]
    if not hit:
        print(f"no such rule: {a.id}")
        return 1
    r = hit[0]
    r["code_hash"] = file_hash(r["files"].split(","))
    r["status"] = "current"
    r["last_verified"] = now()
    write_rows(rows)
    print(f"re-verified {a.id}: hash refreshed, status=current, {r['last_verified']}")
    return 0


def cmd_check(a) -> int:
    # 默认**只读**：只算不写。
    #
    # 2026-12-23 修：原来这里无条件 write_rows(rows)，于是
    #   (a) 契约测试一跑就修改了 verify/ledger.tsv 这个被 git 跟踪的文件
    #       —— 检查器带副作用，`check` 之后工作树就脏了；
    #   (b) status 列被覆盖成「本次计算值」，上一次的验证结论不留痕，
    #       「规则上次是什么时候被验证的」这个信息在每次 check 后消失。
    # 判据本身不依赖 status 列（它每轮都由 code_hash 重算），所以不写不影响
    # 判定力。要落盘请显式加 --write。
    rows = read_rows()
    if not rows:
        print("ledger empty: no rule is being enforced (this is a finding, not a pass)")
        return 1
    stale, missing, ok = [], [], []
    for r in rows:
        files = r["files"].split(",")
        cur = file_hash(files)
        gone = [f for f in files if not (ROOT / f).exists()]
        if gone:
            r["status"] = "missing"
            missing.append((r["rule_id"], gone))
        elif cur != r["code_hash"]:
            r["status"] = "stale"
            stale.append(r["rule_id"])
        else:
            r["status"] = "current"
            ok.append(r["rule_id"])
    if getattr(a, "write", False):
        write_rows(rows)
    print(f"规则台账检查：{len(ok)} current / {len(stale)} stale / {len(missing)} missing")
    for rid in stale:
        print(f"  STALE   {rid}  -> 覆盖的代码已改动，重新验证后用 seal 恢复")
    for rid, gone in missing:
        print(f"  MISSING {rid}  -> 覆盖的文件已不存在: {gone}")
    if stale or missing:
        print("结论：FAIL —— stale/missing 的规则不算数，不许当成仍然成立")
        return 1
    print("结论：PASS —— 每条规则的覆盖代码都与记录时一致")
    return 0


def cmd_list(_a) -> int:
    rows = read_rows()
    if not rows:
        print("ledger empty")
        return 0
    for r in rows:
        print(f"{r['rule_id']:<22} {r['status']:<8} {r['level']:<28} {r['last_verified']}")
        print(f"  rule : {r['rule']}")
        print(f"  files: {r['files']}")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="rule ledger with content-hash staleness")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").set_defaults(fn=cmd_init)
    p = sub.add_parser("add")
    p.add_argument("--id", required=True)
    p.add_argument("--rule", required=True)
    p.add_argument("--files", required=True)
    p.add_argument("--level", required=True)
    p.set_defaults(fn=cmd_add)
    p = sub.add_parser("seal")
    p.add_argument("--id", required=True)
    p.set_defaults(fn=cmd_seal)
    p = sub.add_parser("check")
    # 默认只读；加 --write 才把重算出的 status 落回台账。
    p.add_argument("--write", action="store_true",
                   help="把重算的 status 写回 verify/ledger.tsv（默认不写）")
    p.set_defaults(fn=cmd_check)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
