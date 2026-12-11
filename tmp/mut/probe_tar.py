# -*- coding: utf-8 -*-
"""三个存活的 tar 变异体：是「冗余防御」还是「真漏」？

判据（这一版是修好的）：先对整个沙箱做文件快照，解包后再快照，
新增的、且**不在 dest 内**的文件 = 逃逸。上一版遍历了 dirname(d)，
把探针脚本自己算成逃逸，每个用例都报 ESCAPE —— 连 baseline 也报，
那种判据等于恒真，证明不了任何事。

逃逸目标全部限制在沙箱 d 内（用 ../outside 这种相对路径），
不往 /etc 写任何东西。
"""
import io, os, shutil, sys, tarfile, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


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


# 布局： d/work/dest 是解包目标；d/work/outside 是「越界」的落点
CASES = {
    # ../ 穿越：从 dest 往上跳两级 → d/work/outside/evil.txt
    "dotdot-escape": [("repo-main/README.md", "file", None),
                      ("repo-main/../../outside/evil.txt", "file", None)],
    # ../ 穿越（浅一层）：→ d/work/evil1.txt
    "dotdot-shallow": [("repo-main/README.md", "file", None),
                       ("repo-main/../evil1.txt", "file", None)],
    # 绝对路径：写死到 d/work/outside 的绝对位置
    "abs-path": None,   # 需要运行时拼绝对路径，见下
    # 软链逃逸：link 指向 ../outside（目录），随后 link/evil.txt 穿过去
    "symlink-escape": [("repo-main/README.md", "file", None),
                       ("repo-main/link", "sym", "../outside"),
                       ("repo-main/link/evil.txt", "file", None)],
    # 硬链：指向归档内成员
    "hardlink": [("repo-main/README.md", "file", None),
                 ("repo-main/hard", "hard", "repo-main/README.md")],
    # 正常内部软链：必须被放行（阴性对照）
    "symlink-internal": [("repo-main/README.md", "file", None),
                         ("repo-main/sub/x.txt", "file", None),
                         ("repo-main/link", "sym", "sub")],
}

MUTATIONS = [
    ("baseline", None),
    ("tar-drop-dotdot", ('            if any(p == ".." for p in parts) or name.startswith("/") or ":" in parts[0]:',
                         '            if name.startswith("/") or ":" in parts[0]:')),
    ("tar-allow-device", ('            if not (m.isreg() or m.isdir() or m.issym()):',
                          '            if False:')),
    ("extract-no-inside", ('            if not _inside(target):',
                           '            if False:')),
]

src = open(os.path.join(ROOT, "ops", "gh_batch_lib.py"), encoding="utf-8").read()


def load_lib(name, mut):
    code = src
    if mut:
        old, new = mut
        assert old in code, "anchor missing for " + name
        code = code.replace(old, new, 1)
    ns = {"__name__": "ghlib_probe"}
    exec(compile(code, "<mut:%s>" % name, "exec"), ns)
    return ns


def snapshot(base):
    out = set()
    for dirpath, dirnames, filenames in os.walk(base):
        for fn in filenames:
            out.add(os.path.abspath(os.path.join(dirpath, fn)))
        for dn in dirnames:
            out.add(os.path.abspath(os.path.join(dirpath, dn)) + os.sep)
    return out


print("=" * 100)
print("%-20s %-18s %-22s %s" % ("mutation", "case", "escaped(outside dest)", "raised"))
print("=" * 100)
findings = []
for name, mut in MUTATIONS:
    ns = load_lib(name, mut)
    safe = ns["safe_extract_tar"]
    for cname in CASES:
        d = tempfile.mkdtemp(prefix="tar_", dir=HERE)
        work = os.path.join(d, "work"); os.makedirs(work)
        dest = os.path.join(work, "dest"); os.makedirs(dest)
        outside = os.path.join(work, "outside"); os.makedirs(outside)
        specs = CASES[cname]
        if specs is None:  # abs-path：运行时才知道绝对路径
            specs = [("repo-main/README.md", "file", None),
                     (os.path.join(outside, "evil-abs.txt").replace("\\", "/"), "file", None)]
        buf = build_tar(specs)
        before = snapshot(d)
        err = ""
        try:
            safe(buf, dest)
        except Exception as e:                                        # noqa: BLE001
            err = "%s: %s" % (type(e).__name__, str(e)[:50])
        after = snapshot(d)
        destabs = os.path.abspath(dest)
        new = sorted(p for p in (after - before)
                     if not (p.rstrip(os.sep) == destabs
                             or p.startswith(destabs + os.sep)))
        if new or err:
            print("%-20s %-18s %-22s %s" % (name, cname,
                  ",".join(os.path.relpath(x, d) for x in new[:3]) or "-", err or "no"))
        if new:
            findings.append((name, cname, [os.path.relpath(x, d) for x in new]))
        shutil.rmtree(d, ignore_errors=True)

print("=" * 100)
if findings:
    print("真实逃逸（变异体 → 用例 → 落盘）:")
    for m, c, e in findings:
        print("  %-20s %-18s %s" % (m, c, e))
else:
    print("三个变异体均未产生 dest 之外的新文件。")
print("=" * 100)
