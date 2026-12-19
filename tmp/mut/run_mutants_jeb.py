# -*- coding: utf-8 -*-
"""对 `tmp/gate_jeb_disasm.py` 的判据做变异验证。

只有「把已知正确的代码改坏 → gate 必须 FAIL」才能证明新断言有判别力。
每轮：沙箱 = 完整 ops/ 的硬链接副本（37 MB 拷不动，用 NTFS 硬链接；
上一轮 gh 的变异体就是靠这个跑起来的）+ 改坏的文件 + 原 gate。

变异体清单（全部针对**这一次修的那两个缺陷**）：

  M1  J2 改回 `assert_not_applicable` —— 即修前的第一版：把"参数给错"记成
      恒 pass。这是最危险的一个，因为它让信封显示 `verdict=pass`。
  M2  渲染改回 `toString()` —— 操作数全丢，但指令条数照旧。
  M3  去掉 `applicable is False` 分支 —— 落进"空的且无理由"→ unknown。
      比 M1 好，但仍然是"没产出"被报成"没验完"，gating 会重试而不是报错。
  M4  `render_warning` 不再上报 —— 渲染降级被当成正常输出（pass）。
  M5  判据反向：`applicable is False` 时记 pass（显式静默）。

每个变异体都必须让 gate 的 FAIL 计数 > 0。

用法: python tmp/mut/run_mutants_jeb.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OPS = os.path.join(ROOT, "ops")
GATE = os.path.join(ROOT, "tmp", "gate_jeb_disasm.py")
PY = sys.executable or "python"

# (名字, 相对 ops 的文件, 原文, 改坏后)
MUTANTS = [
    ("M1 J2退回not_applicable", "jeb-batch.py",
     '        ev.record("指令可取", payload.get("disasm_err") or "applicable=False",\n'
     '                  "方法签名", verdict="fail")\n        return',
     '        ev.assert_not_applicable("指令可取",\n'
     '            payload.get("disasm_err") or "applicable=False")\n        return'),

    ("M2 渲染始终toString", "jebdriver/JebProbe.py",
     '    mne = None\n'
     '    try:\n'
     '        mne = _safe(ins.getMnemonic())\n'
     '    except Exception:\n'
     '        mne = None',
     '    return _safe(ins.toString())\n'
     '    mne = None\n'
     '    try:\n'
     '        mne = _safe(ins.getMnemonic())\n'
     '    except Exception:\n'
     '        mne = None'),

    ("M3 去掉applicable分支", "jeb-batch.py",
     '    if payload.get("applicable") is False:\n'
     '        ev.record("指令可取", payload.get("disasm_err") or "applicable=False",\n'
     '                  "方法签名", verdict="fail")\n'
     '        return\n',
     ''),

    ("M4 不上报渲染降级", "jeb-batch.py",
     '    if rw:\n'
     '        ev.assert_unknown("操作数已渲染", rw)\n'
     '    else:\n'
     '        ev.record("操作数已渲染", "有空格分隔的操作数", "有",\n'
     '                  mode="contains", verdict="pass")',
     '    ev.record("操作数已渲染", "有空格分隔的操作数", "有",\n'
     '              mode="contains", verdict="pass")'),

    ("M5 applicable时显式pass", "jeb-batch.py",
     '        ev.record("指令可取", payload.get("disasm_err") or "applicable=False",\n'
     '                  "方法签名", verdict="fail")',
     '        ev.record("指令可取", payload.get("disasm_err") or "applicable=False",\n'
     '                  "方法签名", verdict="pass")'),
]


def link_tree(src, dst):
    """把 src 树硬链接到 dst（同卷秒成，不改原件）。

    Windows 的 os.link 需要目标不存在；目录要逐层建。
    """
    for root, dirs, files in os.walk(src):
        rel = os.path.relpath(root, src)
        tgt = dst if rel == "." else os.path.join(dst, rel)
        if not os.path.isdir(tgt):
            os.makedirs(tgt)
        for f in files:
            s = os.path.join(root, f)
            t = os.path.join(tgt, f)
            if os.path.exists(t):
                continue
            try:
                os.link(s, t)
            except OSError:
                # 跨卷 / 权限 / 占用：退回复制。大文件（37MB ops）只在
                # 少数几个真大文件上发生，可接受。
                try:
                    shutil.copy2(s, t)
                except Exception:
                    pass


def run_gate(root):
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    g = os.path.join(root, "tmp", "gate_jeb_disasm.py")
    r = subprocess.run([PY, g], capture_output=True, cwd=root, env=env,
                       timeout=1800)
    out = (r.stdout or b"").decode("utf-8", "replace")
    err = (r.stderr or b"").decode("utf-8", "replace")
    return r.returncode, out, err


def summarize(out):
    """从 gate 输出里取 (PASS n, FAIL m, GATE 结论)。"""
    import re
    p = f = None
    m = re.search(r"PASS (\d+)\s+FAIL (\d+)", out)
    if m:
        p, f = int(m.group(1)), int(m.group(2))
    g = None
    m2 = re.search(r"GATE \d+ = (PASS|FAIL|SKIP)", out)
    if m2:
        g = m2.group(1)
    return p, f, g


def main():
    print("== 基线 ==")
    rc, out, err = run_gate(ROOT)
    bp, bf, bg = summarize(out)
    print("  基线 rc=%s PASS=%s FAIL=%s GATE=%s" % (rc, bp, bf, bg))
    if bg != "PASS" or rc != 0:
        print("  基线本身没绿，变异体没有意义。先修 gate。")
        return 2

    survived = []
    killed = []
    for name, relf, old, new in MUTANTS:
        print("\n== %s ==" % name)
        sandbox = tempfile.mkdtemp(prefix="jebmut-")
        try:
            link_tree(os.path.join(ROOT, "ops"), os.path.join(sandbox, "ops"))
            os.makedirs(os.path.join(sandbox, "tmp", "mut"), exist_ok=True)
            # gate 与语料都要在沙箱里可达
            for p in (GATE,):
                t = os.path.join(sandbox, os.path.relpath(p, ROOT))
                if not os.path.exists(t):
                    try:
                        os.link(p, t)
                    except OSError:
                        shutil.copy2(p, t)
            apk_rel = os.path.join("corpus", "android",
                                   "app.smallthingz.reverb_10.apk")
            apk_src = os.path.join(ROOT, apk_rel)
            apk_dst = os.path.join(sandbox, apk_rel)
            os.makedirs(os.path.dirname(apk_dst), exist_ok=True)
            if os.path.isfile(apk_src) and not os.path.exists(apk_dst):
                try:
                    os.link(apk_src, apk_dst)
                except OSError:
                    shutil.copy2(apk_src, apk_dst)

            target = os.path.join(sandbox, "ops", relf)
            if not os.path.isfile(target):
                print("  沙箱里没有 %s" % target)
                survived.append(name)
                continue
            # 硬链接改内容会污染原件 → 先断开链接再写
            txt = open(target, "rb").read().decode("utf-8")
            if old not in txt:
                print("  原文没匹配上（变异体失效，不是通过）：%r"
                      % old[:60])
                survived.append(name)
                continue
            txt2 = txt.replace(old, new, 1)
            if txt2 == txt:
                print("  替换没有产生变化")
                survived.append(name)
                continue
            os.unlink(target)
            with open(target, "wb") as fh:
                fh.write(txt2.encode("utf-8"))

            rc2, out2, err2 = run_gate(sandbox)
            p2, f2, g2 = summarize(out2)
            verdict = "KILLED" if (f2 or 0) > 0 or g2 == "FAIL" else "SURVIVED"
            print("  mutant rc=%s PASS=%s FAIL=%s GATE=%s → %s"
                  % (rc2, p2, f2, g2, verdict))
            if verdict == "KILLED":
                killed.append(name)
                # 把失败项打出来，证明杀它的是**对的那条**断言
                for line in out2.splitlines():
                    if "FAIL " in line or line.startswith("  FAIL"):
                        print("     " + line.strip()[:100])
            else:
                survived.append(name)
                print("     输出尾部：%r" % out2[-300:])
        finally:
            shutil.rmtree(sandbox, ignore_errors=True)

    print("\n==== 变异体汇总 ====")
    print("KILLED %d / %d" % (len(killed), len(MUTANTS)))
    if survived:
        print("SURVIVED: %s" % survived)
        print("\nGATE 1 = FAIL")
        return 1
    print("\nGATE 1 = PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
