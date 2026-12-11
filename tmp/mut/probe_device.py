# -*- coding: utf-8 -*-
"""device / fifo / hardlink 三种成员类型：实现声称「拒」，gate 声称「验过」。
gate 的 _mk_tar 只造 file/dir/link，所以这三支**一次都没被造出来过**。
本探针直接造出它们，看实现真的拦不拦。"""
import io, os, shutil, sys, tarfile, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "ops"))
import gh_batch_lib as L


def mk(specs):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, ttype, payload in specs:
            ti = tarfile.TarInfo(name)
            ti.type = ttype
            if ttype in (tarfile.REGTYPE, tarfile.AREGTYPE):
                data = (payload or "x").encode(); ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            elif ttype == tarfile.LNKTYPE:
                ti.linkname = payload; tf.addfile(ti)
            elif ttype == tarfile.SYMTYPE:
                ti.linkname = payload; tf.addfile(ti)
            elif ttype == tarfile.DIRTYPE:
                tf.addfile(ti)
            elif ttype == tarfile.CHRTYPE:
                ti.devmajor = 1; ti.devminor = 3; tf.addfile(ti)   # /dev/null
            elif ttype == tarfile.BLKTYPE:
                ti.devmajor = 8; ti.devminor = 0; tf.addfile(ti)
            elif ttype == tarfile.FIFOTYPE:
                tf.addfile(ti)
    return buf.getvalue()


CASES = [
    ("hardlink(内部)", tarfile.LNKTYPE, "repo-main/README.md"),
    ("chardev(/dev/null)", tarfile.CHRTYPE, None),
    ("blockdev(sda)", tarfile.BLKTYPE, None),
    ("fifo", tarfile.FIFOTYPE, None),
]

print("=" * 90)
print("%-22s %-10s %-26s %s" % ("成员类型", "written", "skipped 原因", "落盘？"))
print("=" * 90)
gaps = []
for label, ttype, payload in CASES:
    d = tempfile.mkdtemp(prefix="dev_", dir=HERE)
    dest = os.path.join(d, "dest"); os.makedirs(dest)
    buf = mk([("repo-main/", tarfile.DIRTYPE, None),
              ("repo-main/README.md", tarfile.REGTYPE, "hi"),
              ("repo-main/evil", ttype, payload)])
    before = set()
    for dp, dn, fn in os.walk(d):
        for f in fn: before.add(os.path.join(dp, f))
    written, skipped, root = L.safe_extract_tar(buf, dest)
    after = set()
    for dp, dn, fn in os.walk(d):
        for f in fn: after.add(os.path.join(dp, f))
    new = sorted(after - before)
    evil = os.path.join(dest, "evil")
    landed = os.path.exists(evil) or os.path.islink(evil)
    why = [s.get("why") for s in skipped] or ["(无)"]
    print("%-22s %-10d %-26s %s" % (label, len(written), "; ".join(why)[:26],
                                    "是 ← 漏了" if landed else "否"))
    if landed:
        gaps.append(label)
    shutil.rmtree(d, ignore_errors=True)

print("=" * 90)
if gaps:
    print("漏拦：", gaps)
else:
    print("四类全部被拒，实现与文档一致。")
print("=" * 90)
