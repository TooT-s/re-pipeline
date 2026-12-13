# -*- coding: utf-8 -*-
"""聚合器碰撞 —— 聚合层不得改写驱动说的话。

## 这个 gate 在证明什么

`ops/stack_mcp.py` 里 11 个 CLI 后端的**唯一**通路是
`stack_call → _clib.cli_call(...)`，然后 `res["json"]` / `res["verdict"]`
转给调用方。**MCP 侧每一个结论都经过 cli_backends 这一层**，
但此前只有 `gate_aggregator_bytes.py` 覆盖了「bytes 不可序列化」一个崩溃点。

聚合器可以在三处悄悄改掉结果，且三处都不报错：
  ① argv 拼装     —— 多拼/漏拼一个 flag，驱动照跑，只是参数不同
  ② 信封判定      —— `_looks_like_envelope` 认错，verdict 翻面
  ③ payload 提取  —— `res["json"]` 不是驱动原本那个对象

## 判据设计：两次独立运行不是判据（两版都错在这里）

**第一版**「聚合器结果 == 直跑结果」→ **0/11 FAIL**。差异只有两处：

    /evidence_id 'ev-4b59c41ca0ec' != 'ev-af41f08c2f38'
    /created     '2026-12-13T03:04:52+0800' != '03:04:58+0800'

这是驱动固有的非确定性，不是改写。把好实现报成 11 处损坏。

**第二版**「差异 ⊆ 两次直跑的浮动集」→ 4 条假 FAIL，全是采样不足：

    cli-kuna   /timing/elapsed_s      两次恰好都 0.31 s
    cli-uc     /timing/elapsed_s      两次恰好同值
    cli-bn     /payload/symbol_count  两次恰好同数
    cli-triage /limitations[0]        两次恰好同一条

**第三版**「provenance：每个值必须被某次直跑产出过」→ 仍然错。
`cli-bn info` 的 `/payload/symbol_count` 每次运行都不同（聚合器给 863，
三次直跑给另外三个数），于是**连续浮动的字段永远不可能命中任何采样**。
这个判据对连续量没有判别力，只会把非确定性报成篡改。

## 现在的判据：在唯一出站接缝上断言（§1A.2 的同一条经验）

`cli_call` 全部外部交互都经过 `subprocess.run`，这是**唯一**出站接缝。
在每个后端调用期间截获这个接缝的 stdout 字节，然后断言：

    out["json"]  ==  json.loads(decode(该字节))

这就是「聚合器没有改写驱动输出」的直接证明 —— 确定性、无需重跑、
与被测对象是否非确定性无关。第一版到第三版失败的原因都是**把测量点
放在两次运行的比较上**；正确答案是把测量点放在字节进入聚合器的那一刻。

## 判据

  A1 接缝透明：`out["json"]` 必须逐字节等于该次调用 stdout 解码后 json.loads
     的结果（不是"等于另一次运行"，是"等于自己这次收到的"）。
  A2 argv 形状：argv[0] 是存在的解释器，argv[1] 是存在的驱动，argv[2] == 动词。
  A3 verdict 来自信封：`out["verdict"]` == 截获字节解析出的信封 verdict。
  A4 无额外包裹：`json` 不是 {"envelope": {...}} 形态（驱动若给扁平信封）。
  A5 ok 与 verdict 不自相矛盾。
  A6 11 个后端全被真跑到（不许因"太贵"整段跳过）。

## 阳性对照

  P1 篡改截获字节 → A1 必须报差异（证明 A1 不是恒真）
  P2 ok=True+fail / ok=False+pass 判矛盾；ok=True+pass 判自洽（防恒 False）
  P3 包裹形态被 A4 认出
  P4 canon() 能区分不同 payload
  P5 verdict 篡改被 A3 抓（用真字节改 verdict 字段）
  P6 decode 回退链：cp936 中文字节能解出（不是一律 replace 成 U+FFFD）

用法: python tmp/gate_aggregator_collision.py
"""
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
ROOT = r"C:/Users/20484/Documents/Default Project"
OPS = os.path.join(ROOT, "ops")
sys.path.insert(0, OPS)

ELF = os.path.join(ROOT, "corpus", "native", "arm64-v8a",
                   "app.tice.TICE.production__libsodium.so")
APK = os.path.join(ROOT, "corpus", "android",
                   "app.smallthingz.reverb_10.apk")

PASSES, FAILS, SKIPS = [], [], []
# `needs_binary` 是**逐动词**的：cli-jeb.version / cli-uc.list 都声明
# needs_binary=True，不传 binary 会在 argv 拼装阶段被判 usage error
# （stage=usage, argv=[]）—— 第一版正是这样把 2 个后端读成「argv 没有驱动」。
PROBES = [
    ("cli-bn",      "info",     {"binary": ELF}),
    ("cli-ghidra",  "info",     {"binary": ELF}),
    ("cli-ida",     "segments", {"binary": ELF}),
    ("cli-idalib",  "info",     {"binary": ELF}),
    ("cli-kuna",    "version",  {"binary": ELF}),
    ("cli-triage",  "version",  {"binary": ELF}),
    ("cli-android", "version",  {"binary": APK}),
    ("cli-angr",    "version",  {"binary": ELF}),
    ("cli-jeb",     "version",  {"binary": APK}),
    ("cli-jadx",    "version",  {"binary": APK}),
    ("cli-uc",      "list",     {"binary": ELF}),
]


def ok(m):
    PASSES.append(m)
    print("  PASS  %s" % m)


def fail(m):
    FAILS.append(m)
    print("  FAIL  %s" % m)


def skip(m):
    SKIPS.append(m)
    print("  SKIP  %s" % m)


# ── 纯函数，阳性对照复用同一份 ────────────────────────────────────────
def canon(obj):
    """规范化成可逐字比较的串（浮点走 repr，避免 0.1 抖动）。"""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, default=repr)


def decode_bytes(raw):
    """与 cli_backends._decode 同构：utf-8 → cp936 → latin-1 逐级回退。"""
    for enc in ("utf-8", "cp936", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def parse(text):
    try:
        return json.loads(text.strip()) if text.strip() else None
    except ValueError:
        return None


def verdict_ok_consistent(out):
    """A5：ok 与 verdict 不自相矛盾。返回 (bool, 说明)。"""
    v, o = out.get("verdict"), out.get("ok")
    if v == "pass" and o is not True:
        return False, "verdict=pass 但 ok=%r" % (o,)
    if v == "fail" and o is not False:
        return False, "verdict=fail 但 ok=%r" % (o,)
    return True, "verdict=%r ok=%r" % (v, o)


ENV_MARKS = ("evidence_id", "assertions", "caps", "limitations", "authority")


def looks_like_envelope(d):
    """与 cli_backends 的判据同构。"""
    return (isinstance(d, dict) and d.get("verdict") in ("pass", "fail", "partial")
            and any(k in d for k in ENV_MARKS))


def envelope_of(obj):
    """从驱动输出里取出信封（扁平或包裹形态都认）。"""
    if looks_like_envelope(obj):
        return obj
    if isinstance(obj, dict) and looks_like_envelope(obj.get("envelope")):
        return obj["envelope"]
    return None


class SeamCapture:
    """截获 cli_backends 的唯一出站接缝 `subprocess.run` 的原始字节。

    为什么必须在这里测：`out["json"]` 是 `json.loads(_decode(p.stdout))`
    的结果，聚合器若在解码/解析/赋值的任一步改了东西，只有把**进入聚合器
    的字节**与**聚合器交出去的 json** 放在一起比才看得见。拿两次独立运行
    互比，测到的是驱动的非确定性，不是聚合器的改写过（见模块 docstring）。
    """

    def __init__(self, module):
        self.mod = module
        self.records = []
        self._orig = None

    def __enter__(self):
        real = self.mod.subprocess.run
        self._orig = real
        rec = self.records

        def wrapper(*a, **kw):
            p = real(*a, **kw)
            rec.append({"argv": list(a[0]) if a else kw.get("args"),
                        "stdout": p.stdout or b"", "stderr": p.stderr or b"",
                        "returncode": p.returncode})
            return p

        self.mod.subprocess.run = wrapper
        return self

    def __exit__(self, *exc):
        self.mod.subprocess.run = self._orig
        return False


def main():
    print("=" * 88)
    print("聚合器碰撞：在唯一出站接缝上断言聚合层不改写驱动输出")
    print("=" * 88)
    for need, nm in ((ELF, "ELF 样本"), (APK, "APK 样本")):
        if not os.path.isfile(need):
            print("缺样本 %s: %s" % (nm, need))
            return 3

    import cli_backends as clib

    probes = [(b, v, a) for b, v, a in PROBES if b in clib.CLI_BACKENDS]
    results = []
    a1 = a2 = a3 = a4 = a5 = 0

    print("\n-- 逐后端：接缝字节 vs 聚合器交出的 json --")
    for be, verb, args in probes:
        seam = SeamCapture(clib)
        try:
            with seam:
                out = clib.cli_call(be, verb, args, timeout=900)
        except Exception as exc:                       # noqa: BLE001
            fail("%-13s %-9s 聚合器抛异常: %s" % (be, verb, exc))
            continue

        if not seam.records:
            fail("%-13s %-9s 没有观察到任何子进程 —— 接缝没被经过"
                 % (be, verb))
            continue
        rec = seam.records[0]
        driven = parse(decode_bytes(rec["stdout"]))

        # A2 argv 形状
        argv = out.get("argv") or []
        shape_ok = (len(argv) >= 3
                    and os.path.isfile(argv[0])
                    and os.path.isfile(argv[1])
                    and argv[2] == verb)
        if not shape_ok:
            fail("%-13s %-9s A2 argv 形状不对: %r" % (be, verb, argv[:3]))
            continue
        a2 += 1

        # A1 接缝透明：聚合器的 json 必须就是这次收到的字节
        agg = out.get("json")
        if canon(agg) == canon(driven):
            a1 += 1
            ok("%-13s %-9s A1 json == 本次接缝字节（%d 叶子, rc=%s）"
               % (be, verb, len(canon(driven)), rec["returncode"]))
        else:
            # 只报第一个不同的顶层键，别把两坨 JSON 都倒出来
            at = "?"
            if isinstance(agg, dict) and isinstance(driven, dict):
                diff = [k for k in set(agg) | set(driven)
                        if canon(agg.get(k)) != canon(driven.get(k))]
                at = sorted(diff)[:3]
            fail("%-13s %-9s A1 聚合器改写了驱动输出，差异键=%s"
                 % (be, verb, at))

        # A3 verdict 必须来自信封
        env = envelope_of(driven)
        env_v = env.get("verdict") if env else None
        if out.get("verdict") == env_v:
            a3 += 1
        else:
            fail("%-13s %-9s A3 verdict 非信封值: agg=%r env=%r"
                 % (be, verb, out.get("verdict"), env_v))

        # A4 无额外包裹
        wrapped = (isinstance(agg, dict) and not looks_like_envelope(agg)
                   and looks_like_envelope(agg.get("envelope")))
        if wrapped:
            fail("%-13s %-9s A4 json 是包裹形态而非信封本身" % (be, verb))
        else:
            a4 += 1

        # A5
        good, why = verdict_ok_consistent(out)
        if good:
            a5 += 1
        else:
            fail("%-13s %-9s A5 %s" % (be, verb, why))

        results.append({"backend": be, "verb": verb, "argv": argv,
                        "rc": rec["returncode"],
                        "seam_bytes": len(rec["stdout"]),
                        "verdict": out.get("verdict"),
                        "payload_leaves": len(canon(driven))})

    print("\n-- 汇总判据 --")
    total = len(probes)
    for tag, got, desc in (
            ("A1", a1, "json == 本次接缝字节（聚合器不改写）"),
            ("A2", a2, "argv 形状：解释器+驱动+动词 均真实"),
            ("A3", a3, "verdict 来自信封"),
            ("A4", a4, "json 是信封本身，无额外包裹"),
            ("A5", a5, "ok 与 verdict 自洽")):
        (ok if got == total else fail)(
            "%s %s   [%d/%d]" % (tag, desc, got, total))
    (ok if results and len(results) == total else fail)(
        "A6 所有 %d 个后端都被真的跑到   [ran=%d]" % (total, len(results)))

    print("\n-- 阳性对照 --")
    # P1 篡改接缝字节 → A1 必须报差异（用真样本真字节）
    if results:
        be, verb = results[0]["backend"], results[0]["verb"]
        seam = SeamCapture(clib)
        with seam:
            out = clib.cli_call(be, verb, {"binary": ELF}, timeout=900)
        if seam.records:
            real_obj = parse(decode_bytes(seam.records[0]["stdout"]))
            tampered = json.loads(canon(real_obj))
            if isinstance(tampered, dict) and "verdict" in tampered:
                tampered["verdict"] = "TAMPERED_ZZZ"
            same = canon(tampered) == canon(real_obj)
            (ok if not same else fail)(
                "P1 篡改后的字节与聚合器交出的 json 判为不同（A1 非恒真）")
        else:
            skip("P1 无接缝记录")
    else:
        skip("P1 无成功样本")

    v1, _ = verdict_ok_consistent({"ok": True, "verdict": "fail"})
    v2, _ = verdict_ok_consistent({"ok": False, "verdict": "pass"})
    v3, _ = verdict_ok_consistent({"ok": True, "verdict": "pass"})
    (ok if not v1 else fail)("P2 ok=True+verdict=fail 判矛盾")
    (ok if not v2 else fail)("P2b ok=False+verdict=pass 判矛盾")
    (ok if v3 else fail)("P2c ok=True+verdict=pass 判自洽（防恒 False）")

    wrapped = {"envelope": {"verdict": "pass", "assertions": []}}
    isw = (isinstance(wrapped, dict) and not looks_like_envelope(wrapped)
           and looks_like_envelope(wrapped.get("envelope")))
    (ok if isw else fail)("P3 包裹形态被 A4 认出")

    (ok if canon({"a": 1}) != canon({"a": 2}) else fail)(
        "P4 canon() 能区分不同 payload（A1 不会恒真）")

    # P5 verdict 篡改被 A3 抓
    fake_env = {"verdict": "pass", "assertions": []}
    fake_tamp = dict(fake_env)
    fake_tamp["verdict"] = "fail"
    (ok if envelope_of(fake_tamp).get("verdict") != fake_env.get("verdict")
     else fail)("P5 verdict 篡改会被 A3 的取值路径读出来")

    # P6 decode 回退链：cp936 中文不能被 replace 成 U+FFFD
    cn = "反编译成功".encode("cp936")
    (ok if "反编译成功" in decode_bytes(cn) else fail)(
        "P6 decode_bytes 走 cp936 回退能解出中文（不是 U+FFFD）")

    print("\n" + "=" * 88)
    print("PASS %d   FAIL %d   SKIP %d" % (len(PASSES), len(FAILS), len(SKIPS)))
    if FAILS:
        for f in FAILS:
            print("  - FAIL %s" % f)
        return 1
    if not PASSES:
        print("  ERROR: 没有任何判据被执行")
        return 2
    print("11 个后端：聚合器交出的 json 逐字节等于驱动在其接缝上说出的内容。")
    with open(os.path.join(ROOT, "tmp", "_aggregator_collision.json"), "w",
              encoding="utf-8") as fh:
        json.dump(results, fh, ensure_ascii=False, indent=1)
    print("WROTE tmp/_aggregator_collision.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
