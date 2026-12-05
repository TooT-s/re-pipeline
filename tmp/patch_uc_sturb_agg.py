# -*- coding: utf-8 -*-
"""在聚合器里注册 cli-uc 的 sturb 动词。"""
import io
import os

P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "ops", "cli_backends.py")


def main():
    s = io.open(P, encoding="utf-8").read()
    changed = []

    old_note = '5 verbs (list/run/sweep/hunt/plt)'
    if old_note in s:
        s = s.replace(old_note, '6 verbs (list/run/sweep/hunt/plt/sturb)', 1)
        changed.append("note")

    old_v = ('            # PLT/GOT 反查：bl 0xcXXXX -> 外部符号名（memcpy / av_hmac_*）\n'
             '            "plt":   {"needs_binary": True},\n')
    new_v = ('            # PLT/GOT 反查：bl 0xcXXXX -> 外部符号名（memcpy / av_hmac_*）\n'
             '            "plt":   {"needs_binary": True},\n'
             '            # 逐字节 sturb 字符串混淆还原：静态 strings/grep 必然 0 命中\n'
             '            "sturb": {"needs_binary": True},\n')
    if old_v in s and '"sturb"' not in s:
        s = s.replace(old_v, new_v, 1)
        changed.append("verbs")

    old_f = ('    "cli-uc": ("--out", "--limit", "--filter", "--timeout",')
    if "--sturb-min-score" not in s and old_f in s:
        i = s.find(old_f)
        j = s.find("),", i)
        if j > 0:
            s = s[:j] + ', "--sturb-min-score", "--min-len"' + s[j:]
            changed.append("BACKEND_FLAGS")

    if '"--sturb-min-score"' not in s.split("PASSTHROUGH_FLAGS = {")[1] \
            .split("\n}")[0]:
        s = s.replace('PASSTHROUGH_FLAGS = {',
                      'PASSTHROUGH_FLAGS = {\n'
                      '    "--sturb-min-score": "int",\n'
                      '    "--min-len": "int",', 1)
        changed.append("PASSTHROUGH_FLAGS")

    io.open(P, "w", encoding="utf-8", newline="\n").write(s)
    print("changed: %s  len=%d" % (changed, os.path.getsize(P)))


if __name__ == "__main__":
    main()
