# -*- coding: utf-8 -*-
"""gate: 两份 _decode 必须给出同一个答案。

要抓的缺陷形态（2026-12-06）：`第一个 strict 解通的就用` 的旧逻辑在
recli.py 修好之后，cli_backends.py 里的**拷贝**还留着，docstring 甚至写着
「与 recli._decode 保持同一语义」。注释承诺了，代码没做到。于是 recli
那条路径好了，聚合器这条在同样的输入上给出不同的乱码。

判据不是「_decode 对不对」（那是 recli 的 gate 管的），而是：
**根本没有第二份实现**（`clib._decode is recli._decode`），退一步才是
「同一批字节，两个入口逐字符相等」。

为什么身份判据优先：输出相同只能证明「这批输入下巧合一致」。当初两份拷贝
在 7 类输入里有 6 类一致 —— 分叉藏在第 7 类。只要还有两份代码，就还有
下一次分叉的位置。

## 为什么输入集要包含「混合流」

纯 UTF-8 和纯 GBK 两边都会对，测了也不区分。真正分叉的是
`UTF-8 中文 + 一个非 UTF-8 字节`：旧实现整句改用 cp936（中文全毁），
新实现保住 UTF-8 多数派。这是 2026-12-06 capa 超时告警的现场。
"""
import importlib.util
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OPS = os.path.join(REPO, "ops")
sys.path.insert(0, OPS)
sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

RESULTS = []


def check(name, ok, detail):
    RESULTS.append((name, ok, detail))
    print("[%s] %-50s %s" % ("PASS" if ok else "FAIL", name, detail))
    return ok


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CASES = [
    ("纯 ASCII",            b"hello world",                          "hello world"),
    ("纯 UTF-8 中文",       "函数表非空".encode("utf-8"),            "函数表非空"),
    ("纯 GBK 中文",         "函数表非空".encode("gbk"),              "函数表非空"),
    ("UTF-8 + 1 个坏字节",  "超时未跑完".encode("utf-8") + b"\x81" + "不是能力".encode("utf-8"),
                            None),
    ("UTF-8 + 2 个坏字节",  "函数表非空".encode("utf-8")[:6] + b"\xff\xfe"
                            + "函数表非空".encode("utf-8")[6:],       None),
    ("长 UTF-8 中夹坏字节", ("很长的中文描述" * 40).encode("utf-8") + b"\x80"
                            + ("继续描述" * 40).encode("utf-8"),     None),
    ("空字节串",            b"",                                     ""),
]


def main():
    # 用**模块名**加载，不用 load-from-path 起别名。
    #
    # 第一版用 spec_from_file_location("recli_under_test", ...) 加载，于是
    # cli_backends 内部那句 `from recli import _decode` 又去加载了**第二个**
    # recli 实例。身份判据于是必然红 —— 而代码是对的，错的是 gate 的加载方式：
    # 我用一个能产生重复模块的手段，去测「有没有重复实现」。
    # 走正常 import 路径，被测对象就是真实世界里唯一的那一份。
    import recli                                              # noqa: E402
    import cli_backends as clib                               # noqa: E402

    # ── 0: 同一个函数对象（比"输出相同"更强的判据）──────────────────
    #
    # 输出相同只能证明「这批输入下巧合一致」。当初两份拷贝在 7 类输入上
    # 也有 6 类一致 —— 分叉藏在第 7 类里。所以真正的判据是**没有第二份实现**：
    # cli_backends._decode 必须就是 recli._decode 这个对象本身。
    # 如果哪天有人又把代码贴回去（哪怕贴得一模一样），这条会红，
    # 而那正是要拦住的时刻 —— 从那一刻起两份就可能各自腐烂。
    check("0 cli_backends._decode 就是 recli._decode（无第二份实现）",
          clib._decode is recli._decode,
          "同一对象=%s" % (clib._decode is recli._decode))

    # ── A: 逐案例对账 ──────────────────────────────────────────────
    bad = []
    for label, raw, expect_exact in CASES:
        a = recli._decode(raw)
        b = clib._decode(raw)
        same = (a == b)
        exact_ok = True if expect_exact is None else (a == expect_exact)
        if not same or not exact_ok:
            bad.append((label, a, b, expect_exact))
    check("A 七类输入两份实现逐字符相等（且符合预期文本）",
          not bad,
          "%d/%d 通过" % (len(CASES) - len(bad), len(CASES)))
    for label, a, b, exp in bad:
        print("      · %s\n        recli=%r\n        clib =%r\n        expect=%r"
              % (label, a[:60], b[:60], (exp or "")[:60]))

    # ── B: 混合流必须保住 UTF-8 多数派（这是旧实现翻车的地方）──────
    raw = "超时未跑完".encode("utf-8") + b"\x81" + "不是能力".encode("utf-8")
    a = recli._decode(raw)
    b = clib._decode(raw)
    # 旧实现会把整句当 GBK，中文变成「瓒呮椂...」这类
    keeps = lambda t: ("超时未跑完" in t) and ("不是能力" in t)
    check("B 混合流两份都保住 UTF-8 中文",
          keeps(a) and keeps(b),
          "recli 保住=%s clib 保住=%s -> %r" % (keeps(a), keeps(b), b[:40]))

    # ── C: 坏字节必须可见，不能静默丢失 ────────────────────────────
    visible = (lambda t: ("\\x81" in t) or (chr(0xDC81) in t))
    check("C 坏字节在输出里显式可见（不静默吞掉）",
          visible(a) and visible(b),
          "recli=%s clib=%s -> %r" % (visible(a), visible(b), b[:44]))

    # ── D: 纯 GBK 不能被误判成「污染的 UTF-8」而毁掉 ────────────────
    gbk = "函数表非空不是能力".encode("gbk")
    gd = recli._decode(gbk)
    gc = clib._decode(gbk)
    ok_d = ("函数表非空" in gd) and ("函数表非空" in gc) and gd == gc
    check("D 纯 GBK 流两份都正确还原（不误判为 UTF-8 污染）",
          ok_d, "recli=%r clib=%r" % (gd[:24], gc[:24]))

    # ── E: 阴性对照 —— 把 cli_backends 退回旧实现，A 必须红 ─────────
    #
    # 判据若在旧实现下也全绿，说明 A 段根本没在测「两份是否一致」。
    old_src = '''
def _decode(raw):
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    for enc in _DECODE_CHAIN:
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("latin-1", "backslashreplace")
'''
    ns = {"_DECODE_CHAIN": ("utf-8", "cp936", "latin-1"),
          "UnicodeDecodeError": UnicodeDecodeError, "LookupError": LookupError}
    exec(compile(old_src, "<old>", "exec"), ns)
    old_decode = ns["_decode"]
    diffs = [lbl for lbl, raw, _ in CASES if old_decode(raw) != recli._decode(raw)]
    check("E 阴性对照：旧实现必须与 recli 不一致（证明 A 在测东西）",
          len(diffs) >= 1,
          "不一致案例 %d/%d -> %s" % (len(diffs), len(CASES), diffs[:4]))

    fails = [r for r in RESULTS if not r[1]]
    print("-" * 78)
    print("pass=%d fail=%d (总 %d)" % (len(RESULTS) - len(fails), len(fails),
                                       len(RESULTS)))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
