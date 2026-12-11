# -*- coding: utf-8 -*-
"""硬链的 linkname 不在 dest 内时，`_inside(target)` 能不能拦住？

关键：`_inside()` 查的是**成员自身路径** target，不是 `m.linkname`。
所以若类型闸（拒 hardlink）被去掉，硬链可能指向 dest 之外的真实文件。
这是 gate 没测的那一格。
"""
import io, os, shutil, sys, tarfile, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
src = open(os.path.join(ROOT, "ops", "gh_batch_lib.py"), encoding="utf-8").read()

TYPEGATE = ('            if not (m.isreg() or m.isdir() or m.issym()):', '            if False:')


def load(mut=None):
    code = src
    if mut:
        assert mut[0] in code
        code = code.replace(mut[0], mut[1], 1)
    ns = {"__name__": "x"}
    exec(compile(code, "<m>", "exec"), ns)
    return ns["safe_extract_tar"]


def mk_tar(specs):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, kind, extra in specs:
            ti = tarfile.TarInfo(name)
            if kind == "file":
                d = b"x\n"; ti.size = len(d); tf.addfile(ti, io.BytesIO(d))
            elif kind == "hard":
                ti.type = tarfile.LNKTYPE; ti.linkname = extra; tf.addfile(ti)
            elif kind == "sym":
                ti.type = tarfile.SYMTYPE; ti.linkname = extra; tf.addfile(ti)
    return buf.getvalue()


for label, mut in (("baseline", None), ("tar-allow-device", TYPEGATE)):
    safe = load(mut)
    d = tempfile.mkdtemp(prefix="hl_", dir=HERE)
    work = os.path.join(d, "work"); os.makedirs(work)
    dest = os.path.join(work, "dest"); os.makedirs(dest)
    # 在 dest 之外造一个「敏感文件」
    secret = os.path.join(work, "secret.txt")
    open(secret, "w", encoding="utf-8").write("ORIGINAL\n")
    buf = mk_tar([
        ("repo-main/README.md", "file", None),
        ("repo-main/hard", "hard", secret.replace("\\", "/")),
    ])
    written, skipped, root = safe(buf, dest)
    hard = os.path.join(dest, "hard")
    print("=" * 78)
    print("MUTATION:", label)
    print("  written=%d skipped=%s" % (len(written), [x.get("why") for x in skipped]))
    print("  dest/hard 存在:", os.path.exists(hard))
    if os.path.exists(hard):
        try:
            st = os.stat(hard)
            print("  dest/hard 内容:", open(hard, encoding="utf-8").read().strip())
            # 是否与 secret 同一 inode（真硬链）
            print("  与 secret 同 inode:", os.stat(secret).st_ino == st.st_ino)
            # 攻击演示：通过 dest/hard 写穿到 secret
            open(hard, "a", encoding="utf-8").write("TAMPERED\n")
            print("  >>> secret.txt 现在:", open(secret, encoding="utf-8").read().strip().replace("\n", " | "))
        except OSError as e:
            print("  读失败:", e)
    else:
        print("  >>> 硬链未落盘（被拒）")
    shutil.rmtree(d, ignore_errors=True)
