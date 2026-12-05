# -*- coding: utf-8 -*-
"""uc-batch: _seedblob 是 bytes, 必须在返回前剥掉, 不能留到 JSON。"""
import io

F = r"ops\uc-batch.py"
s = io.open(F, encoding="utf-8").read()

# 在 emulate 的 return 之前弹出 _seedblob
old = (
    '    return res\n'
    '\n'
    '\n'
    'def _emit(res, args, ev, verb):'
)
new = (
    '    res.pop("_seedblob", None)\n'
    '    return res\n'
    '\n'
    '\n'
    'def _emit(res, args, ev, verb):'
)
assert old in s, "return res anchor"
s = s.replace(old, new, 1)

# sweep 里读取前先拿（emulate 已剥掉）—— 改为在 sweep 内保留副本
old = (
    '        strs = res.get("strings") or []\n'
    '        if args.novel and strs:\n'
    '            blob = res.get("_seedblob") or b""\n'
)
new = (
    '        strs = res.get("strings") or []\n'
    '        if args.novel and strs:\n'
    '            blob = seed_blob\n'
)
assert old in s, "novel blob"
s = s.replace(old, new, 1)

# sweep 里预先算好的 seed_blob
old = (
    '    pat_args = []\n'
)
new = (
    '    seed_blob = b""\n'
    '    for sd in (args.seed or []):\n'
    '        try:\n'
    '            seed_blob += bytes(bytearray.fromhex(sd.split(":", 1)[1]))\n'
    '        except Exception:\n'
    '            pass\n'
    '    pat_args = []\n'
)
assert old in s, "pat_args anchor"
s = s.replace(old, new, 1)

# sweep 结尾的 pop 已经无用, 删掉避免混淆
old = (
    '    for h in hits:\n'
    '        h.pop("_seedblob", None)\n'
)
new = ''
assert old in s, "cleanup block"
s = s.replace(old, new, 1)

io.open(F, "w", encoding="utf-8").write(s)
compile(s, F, "exec")
print("bytes-leak patch ok")
