# -*- coding: utf-8 -*-
"""证明：tar-drop-dotdot 与 extract-no-inside 互为冗余（不是 gate 漏判）。

方法：同时删掉两层。若此时真的逃逸，说明两层各自都能独立拦住 → 单删存活是
冗余防御的正确表现，gate 报 PASS 没错。若双删仍不逃逸，说明还有第三层，
需要找出它，否则「冗余」只是猜的。
"""
import io, os, shutil, sys, tarfile, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
src = open(os.path.join(ROOT, "ops", "gh_batch_lib.py"), encoding="utf-8").read()

M1 = ('            if any(p == ".." for p in parts) or name.startswith("/") or ":" in parts[0]:',
      '            if name.startswith("/") or ":" in parts[0]:')
M2 = ('            if not _inside(target):', '            if False:')


def load(muts):
    code = src
    for old, new in muts:
        assert old in code, "anchor missing"
        code = code.replace(old, new, 1)
    ns = {"__name__": "x"}
    exec(compile(code, "<m>", "exec"), ns)
    return ns["safe_extract_tar"]


def mk_tar(specs):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        ti = tarfile.TarInfo("repo-main/README.md"); d = b"hi\n"
        ti.size = len(d); tf.addfile(ti, io.BytesIO(d))
        for name in specs:
            t2 = tarfile.TarInfo(name); dd = b"pwned\n"
            t2.size = len(dd); t2.mode = 0o644
            tf.addfile(t2, io.BytesIO(dd))
    return buf.getvalue()


for label, muts in (("baseline", []),
                    ("单删 ..", [M1]),
                    ("单删 _inside", [M2]),
                    ("双删", [M1, M2])):
    safe = load(muts)
    d = tempfile.mkdtemp(prefix="db_", dir=HERE)
    work = os.path.join(d, "work"); os.makedirs(work)
    dest = os.path.join(work, "dest"); os.makedirs(dest)
    outside = os.path.join(work, "outside"); os.makedirs(outside)
    buf = mk_tar(["repo-main/../../outside/evil.txt",
                  "repo-main/../evil-shallow.txt"])
    before = set()
    for dp, dn, fn in os.walk(d):
        for f in fn: before.add(os.path.abspath(os.path.join(dp, f)))
    try:
        written, skipped, root = safe(buf, dest)
        exc = ""
    except Exception as e:                                            # noqa: BLE001
        written, skipped, root, exc = [], [], None, type(e).__name__
    after = set()
    for dp, dn, fn in os.walk(d):
        for f in fn: after.add(os.path.abspath(os.path.join(dp, f)))
    destabs = os.path.abspath(dest)
    escaped = sorted(os.path.relpath(p, d) for p in (after - before)
                     if not p.startswith(destabs + os.sep))
    print("%-14s written=%d skipped=%-2d root=%-10r exc=%-12s ESCAPED=%s"
          % (label, len(written), len(skipped), root, exc or "-", escaped or "none"))
    shutil.rmtree(d, ignore_errors=True)
