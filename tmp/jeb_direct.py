# -*- coding: utf-8 -*-
"""直接驱动 JebRunner，把 JEB 的全部 stdout+stderr 落盘（不被 tail(10) 截断）。"""
import importlib.util
import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ops"))

spec = importlib.util.spec_from_file_location(
    "jb", os.path.join(ROOT, "ops", "jeb-batch.py"))
jb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jb)

VERB = sys.argv[1] if len(sys.argv) > 1 else "types"
SO = sys.argv[2] if len(sys.argv) > 2 else \
    r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"


def main():
    jeb_dir, java = jb.find_jeb(), None
    print("jeb_dir=", jeb_dir)
    java = jb.find_java(jeb_dir) if hasattr(jb, "find_java") else None
    print("java=", java)
    if not java:
        return
    script = jb._stage_script(jb._ascii_workdir())
    extra = {"JEB_VERB": VERB, "JEB_LIMIT": "8"}
    r, out_path = jb._call_jeb(jeb_dir, java, script, SO, 1200, extra_env=extra)
    io.open(os.path.join(ROOT, "tmp", "jeb_%s.log" % VERB), "wb").write(
        (r.stdout or b"") + b"\n---STDERR---\n" + (r.stderr or b""))
    print("exit=", r.exit_code, "out=", out_path)
    print("stdout_bytes=", len(r.stdout or b""), "stderr_bytes=", len(r.stderr or b""))
    data = jb._read_out(out_path)
    print("json_read=", bool(data))
    if data:
        print(str(data)[:800])
    print("--- stdout head ---")
    print((r.stdout or b"").decode("utf-8", "replace")[:1500])
    print("--- stderr head ---")
    print((r.stderr or b"").decode("utf-8", "replace")[:2500])


if __name__ == "__main__":
    main()
