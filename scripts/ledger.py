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


def bad_paths(paths: list[str]) -> tuple[list[str], list[str]]:
    """把一组覆盖路径分成「不存在的」与「存在但不是普通文件的（目录等）」两类。

    为什么需要它（2026-12-23 `ocr scan` 自审报的两条 high/bug，均已实测复现）：

    1. `add` 原先用 `Path.exists()` 校验覆盖路径，而目录的 `exists()` 也是 True。
       于是 `add --files pkg` 能把一个**目录**记成「覆盖的代码」。`file_hash` 只对
       `is_file()` 的路径读字节，目录一律落到 `b"<missing>"` 哨兵——哨兵是稳定的，
       所以这条规则**永远** `current`，哪怕目录里每个文件都改了。规则记录的不是
       代码内容，是一句恒真的空话。
    2. `seal` 原先无条件刷新哈希并写 `status=current`，覆盖文件已删除时也照写，
       还打印「re-verified」。语义上「重新验证过」和「被验证的代码已不存在」
       是两件事，把后者写成前者就是 §6.4 证据原则要治的那种谎报。stale 要到
       下一次 `check` 才暴露，而 seal 正是人们用来「证明我刚验过」的动作。
    """
    gone = [f for f in paths if not (ROOT / f).exists()]
    not_file = [f for f in paths if (ROOT / f).exists() and not (ROOT / f).is_file()]
    return gone, not_file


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
    # 存在 + 是普通文件，两个条件都要。只查 exists() 会放进目录（见 bad_paths）。
    gone, not_file = bad_paths(files)
    if gone:
        print(f"refusing to record a rule over paths that do not exist: {gone}")
        return 1
    if not_file:
        print(f"refusing to record a rule over paths that are not regular files "
              f"(a directory has a stable hash, so the rule would be current forever): "
              f"{not_file}")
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
    files = r["files"].split(",")
    # 覆盖的代码已经不存在时，不许写「re-verified / current」。
    # 这是撒谎的两种形态之一（另一种见 bad_paths 的 docstring）。
    gone, not_file = bad_paths(files)
    if gone or not_file:
        print(f"refusing to seal {a.id}: the code it covers is not all present "
              f"(the rule would claim to be re-verified against files that are gone)")
        if gone:
            print(f"  missing : {gone}")
        if not_file:
            print(f"  not file: {not_file}")
        print(f"  fix one of: restore the files, or drop the rule, or add it with "
              f"the paths that really hold the code")
        return 1
    r["code_hash"] = file_hash(files)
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
