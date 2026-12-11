# -*- coding: utf-8 -*-
"""诊断：恶意成员到底有没有进 tar、有没有被写、被哪一层拦下。"""
import io, os, shutil, tarfile, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
src = open(os.path.join(ROOT, "ops", "gh_batch_lib.py"), encoding="utf-8").read()


def build_tar(specs):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, kind, extra in specs:
            ti = tarfile.TarInfo(name)
            if kind == "file":
                data = b"pwned\n"; ti.size = len(data); ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(data))
            elif kind == "dir":
                ti.type = tarfile.DIRTYPE; ti.mode = 0o755; tf.addfile(ti)
            elif kind == "sym":
                ti.type = tarfile.SYMTYPE; ti.linkname = extra; tf.addfile(ti)
            elif kind == "hard":
                ti.type = tarfile.LNKTYPE; ti.linkname = extra; tf.addfile(ti)
    return buf.getvalue()


def load(mut):
    code = src
    if mut:
        old, new = mut
        assert old in code
        code = code.replace(old, new, 1)
    ns = {"__name__": "x"}
    exec(compile(code, "<m>", "exec"), ns)
    return ns["safe_extract_tar"]


CASES = {
    "dotdot-escape": [("repo-main/README.md", "file", None),
                      ("repo-main/../../outside/evil.txt", "file", None)],
    "abs-path-rel":  "ABS",
    "symlink-escape": [("repo-main/README.md", "file", None),
                       ("repo-main/link", "sym", "../outside"),
                       ("repo-main/link/evil.txt", "file", None)],
    "hardlink":      [("repo-main/README.md", "file", None),
                      ("repo-main/hard", "hard", "repo-main/README.md")],
}

MUTS = [("baseline", None),
        ("tar-drop-dotdot",
         ('            if any(p == ".." for p in parts) or name.startswith("/") or ":" in parts[0]:',
          '            if name.startswith("/") or ":" in parts[0]:')),
        ("tar-allow-device",
         ('            if not (m.isreg() or m.isdir() or m.issym()):',
          '            if False:'))]

for mname, mut in MUTS:
    safe = load(mut)
    print("=" * 90)
    print("MUTATION:", mname)
    for cname, specs in CASES.items():
        d = tempfile.mkdtemp(prefix="dg_", dir=HERE)
        work = os.path.join(d, "work"); os.makedirs(work)
        dest = os.path.join(work, "dest"); os.makedirs(dest)
        out = os.path.join(work, "outside"); os.makedirs(out)
        if specs == "ABS":
            specs = [("repo-main/README.md", "file", None),
                     (out.replace("\\", "/") + "/evil-abs.txt", "file", None)]
        buf = build_tar(specs)
        # 确认恶意成员真的在 tar 里
        with tarfile.open(fileobj=io.BytesIO(buf), mode="r:gz") as tf:
            names = [m.name for m in tf.getmembers()]
        try:
            written, skipped, root = safe(buf, dest)
            exc = ""
        except Exception as e:                                        # noqa: BLE001
            written, skipped, root, exc = [], [], None, "%s" % type(e).__name__
        landed = []
        for dirpath, dn, fn in os.walk(d):
            for f in fn:
                p = os.path.join(dirpath, f)
                if not os.path.abspath(p).startswith(os.path.abspath(dest) + os.sep):
                    landed.append(os.path.relpath(p, d))
        print("  %-16s tar=%s" % (cname, names[-1] if names else "?"))
        print("     written=%d skipped=%s root=%r exc=%s"
              % (len(written), [(s.get("why")) for s in (skipped or [])][:3], root, exc or "-"))
        print("     OUTSIDE-DEST: %s" % (landed or "none"))
        shutil.rmtree(d, ignore_errors=True)
