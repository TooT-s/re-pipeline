# -*- coding: utf-8 -*-
"""deobf 未请求 --levels 时不该把 envelope 拉成 partial。

现状：`ev.assert_unknown("成熟度分层可请求", "未请求 --levels")`。
`assert_unknown` 的语义是「前提没建立」，会让整条 envelope 落 partial/exit 2。
但「调用方没请求分层」不是前提缺失 —— 所有能查的判据都查完并通过了。
这正是 `ops/recli.py:349` 自己写下的反模式：
    「verdict 却被拉成 partial —— 这是判据错, 不是工具错」
and `assert_not_applicable`（ops/recli.py:429）就是为此准备的：
    「工具结构上不适用于该样本 —— 恒 pass，但把理由写进断言。」

后果实测：阳性对照 13 条断言全 pass，却因这一条 unknown 报 partial/exit 2，
下游按退出码门控的调用方会把「判据完全成立」误读成「没验完」。
"""
import io
import os

P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "ops", "ida-batch.py")

OLD = '''            else:
                ev.assert_unknown("成熟度分层可请求", "未请求 --levels")
'''
NEW = '''            else:
                # 没请求分层 = 这一项不适用，不是"前提没建立"。
                # 用 assert_unknown 会把整条 envelope 拉到 partial/exit 2，
                # 让「判据全部成立」被下游误读成「没验完」。见 ops/recli.py:349。
                ev.assert_not_applicable(
                    "成熟度分层扫描", "未请求 --levels；不影响 CFF 判定所用的块结构判据")
'''


def main():
    s = io.open(P, encoding="utf-8").read()
    if "未请求 --levels；不影响 CFF 判定" in s:
        print("already patched")
        return
    if OLD not in s:
        raise SystemExit("anchor not found")
    s = s.replace(OLD, NEW, 1)
    io.open(P, "w", encoding="utf-8", newline="\n").write(s)
    print("patched, len=%d" % os.path.getsize(P))


if __name__ == "__main__":
    main()
