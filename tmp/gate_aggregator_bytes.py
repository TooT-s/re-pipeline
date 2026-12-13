"""gate: 聚合器在驱动输出非 JSON 时不得自己崩掉

## 缺陷（2026-12-08，已在 576 MB 的 GameAssembly.dll 上实际触发）

`ops/cli_backends.py` 里 `subprocess.run` 没传 text/encoding，所以
`p.stdout` 是 **bytes**。旧代码写：

    "stdout": (p.stdout or "") if parsed is None else None,

也就是「驱动输出不是 JSON」时，把 **raw bytes** 放进 out 字典。随后
`main()` 的 `json.dumps(res)` 抛

    TypeError: Object of type bytes is not JSON serializable

→ **整个 stdout 变成 Python traceback**，调用方拿到非法 JSON，
连已经算好的 verdict / argv / stderr_tail 一起丢掉。

为什么这是"失败形态看起来正常"那个家族里最坏的一种：
- 触发条件是 `parsed is None` —— **恰好是最需要看原文的那条路径**
  （驱动崩溃、输出被截断、输出里混了日志）。健康路径反而没事。
- 它发生在**聚合器自己身上**，不是某个后端。任何一个后端、任何一个
  新动词，只要 stdout 不是纯 JSON，就会连带毁掉整条返回。

实测证据：`tmp/gh_gam_funcs.json`（763 B）里就是那段 traceback，
导致 `tmp/gate_ghidra_hard.py:436` 在 `json.loads` 处中断，G9–G12 全没跑。

## 判据设计（§0.4：阴性结论必须有阳性对照）

- A1  阳性对照（**旧实现**）：注入 bytes 到同一条 json.dumps 路径，
      必须抛 TypeError —— 证明"这个缺陷是真的会炸"，而不是我臆想。
- A2  新实现：同一份非 JSON 输出，`cli_call` 返回的 `stdout` 必须是 str。
- A3  端到端：`cli_backends.py call` 在一个**真的输出非 JSON**的假驱动上，
      stdout 必须是可 `json.loads` 的合法 JSON（旧代码这里是 traceback）。
- A4  降级可见：非 JSON 内容不能被静默丢弃 —— `stdout` 里必须能查到
      驱动打印过的那个标记串。
- A5  `_json_default` 对 bytes/set/Path 都给可读字符串，且**不抛异常**。
- A6  回归：健康路径不受影响 —— 真驱动（cli-triage die）仍返回 verdict。
- A7  回归：`stdout is None` 的条件不变 —— 驱动给出合法 JSON 时不塞原文，
      免得把一个 3 MB 的 payload 复制两遍。

用法：
  D:/python.exe tmp/gate_aggregator_bytes.py
"""
import sys, os, json, subprocess, tempfile, shutil

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

ROOT = r"C:/Users/20484/Documents/Default Project"
PY = r"D:/python.exe"
CLI = os.path.join(ROOT, "ops", "cli_backends.py")

PASS, FAIL, SKIP = [], [], []


def check(name, cond, detail=""):
    if cond is None:
        SKIP.append((name, detail))
        print("  [SKIP] %-62s %s" % (name, detail))
        return
    (PASS if cond else FAIL).append((name, detail))
    print("  [%s] %-62s %s" % ("PASS" if cond else "FAIL", name, detail))


# ── A1 阳性对照：旧实现的写法必须真的会炸 ──────────────────────────────
# 这不是"模拟"，是把旧代码那一行原样搬过来跑一遍。它必须抛，否则
# 说明 D:/python.exe 的 json 行为和我的判断不一致，后面所有结论都不成立。
print("## A1 阳性对照：旧写法（raw bytes 入 out）必须抛 TypeError")
old_out = {"stdout": b"\x89PNG\r\n\x1a\n\x00\x00binary", "ok": False}
try:
    json.dumps(old_out, ensure_ascii=False)
    old_raised = False
    old_msg = "(没有抛 —— 阳性对照失败)"
except TypeError as exc:
    old_raised = True
    old_msg = str(exc)
check("A1 旧写法 json.dumps(raw bytes) 抛 TypeError", old_raised, old_msg)
check("A1b 异常文本是 'not JSON serializable'（与实测一致）",
      old_raised and "not JSON serializable" in old_msg, old_msg[:80])


# ── A5 _json_default 的形状 ────────────────────────────────────────────
print("\n## A5 _json_default：非 JSON 类型降级成可读字符串，不抛")
sys.path.insert(0, os.path.join(ROOT, "ops"))
import cli_backends as CB   # noqa: E402

has_default = hasattr(CB, "_json_default")
check("A5 _json_default 存在", has_default, "_json_default" if has_default else "缺失")

if has_default:
    d = CB._json_default
    cases = [
        (b"abc", "bytes"),
        (bytearray(b"x" * 37), "bytearray"),
        ({3, 1, 2}, "set"),
        (("a", "b"), "tuple"),
    ]
    for val, label in cases:
        try:
            got = d(val)
            ok = isinstance(got, (str, list))
        except Exception as exc:
            got, ok = "raised: %r" % exc, False
        check("A5 %-10s -> 可序列化" % label, ok, repr(got)[:70])
    # bytes 的降级必须带上长度，否则看不出丢了多大一块
    check("A5b bytes 降级含长度（可诊断）", "bytes" in str(d(b"\x00" * 37))
          and "37" in str(d(b"\x00" * 37)), str(d(b"\x00" * 37)))


# ── 造一个"输出非 JSON"的假驱动 ─────────────────────────────────────────
# 必须落在 ops/ 下：driver_path() 是 os.path.join(HERE, driver)，
# HERE 就是 ops/。第一版放在 tmp/ 导致子进程 "can't open file"，
# 于是 exit=2、stderr 是 python 的用法错误 —— 那三个 FAIL 是 gate 自己的
# 路径错误，不是被测代码的缺陷（§0.4：先确认判据本身成立）。
FAKE = os.path.join(ROOT, "ops", "_zz_fake_nonjson_driver.py")
with open(FAKE, "w", encoding="utf-8") as fh:
    fh.write(
        "# 假驱动：故意把非 JSON 写到 stdout，模拟崩溃/日志混入/截断\n"
        "import sys\n"
        "sys.stdout.buffer.write(b'\\x89PNG\\r\\n\\x1a\\n' + b'\\x00' * 32)\n"
        "sys.stdout.buffer.write(b'MARKER_NONJSON_7f3a\\n')\n"
        "sys.stdout.flush()\n"
        "sys.stderr.write('driver exploded\\n')\n"
        "sys.exit(9)\n")


# ── A2 单元层：cli_call 的 stdout 必须是 str ────────────────────────────
print("\n## A2 cli_call 在非 JSON 驱动上返回 str 而不是 bytes")
CB.CLI_BACKENDS["cli-zzfake"] = {
    "driver": "_zz_fake_nonjson_driver.py",
    "interpreter": PY,
    "timeout": 60,
    "note": "gate 专用假后端",
    "verbs": {"boom": {"needs_binary": False}},
}
try:
    res = CB.cli_call("cli-zzfake", "boom", {})
    so = res.get("stdout")
    check("A2 stdout 是 str（旧代码是 bytes）", isinstance(so, str),
          "type=%s len=%s" % (type(so).__name__, len(so) if so is not None else None))
    check("A2b ok=False（非 JSON 不能当成功）", res.get("ok") is False,
          "ok=%s exit=%s" % (res.get("ok"), res.get("exit")))
    check("A2c exit 透传（9）", res.get("exit") == 9, "exit=%s" % res.get("exit"))
    check("A2d stderr_tail 保留（driver exploded）",
          "driver exploded" in (res.get("stderr_tail") or ""),
          repr(res.get("stderr_tail"))[:70])
    check("A4 非 JSON 内容没被丢弃（MARKER 可查）",
          "MARKER_NONJSON_7f3a" in (so or ""), "在 stdout 里找到" if so and
          "MARKER_NONJSON_7f3a" in so else "丢失")
    # 决定性：整条结果必须能被 json.dumps 序列化
    try:
        blob = json.dumps(res, ensure_ascii=False, default=CB._json_default)
        ser_ok = True
    except Exception as exc:
        blob, ser_ok = "raised: %r" % exc, False
    check("A2e 整条结果可 json.dumps（旧代码在这里炸）", ser_ok,
          "序列化 %d 字符" % len(blob) if ser_ok else blob[:80])
except Exception as exc:
    check("A2 cli_call 本身不抛", False, "%s: %s" % (type(exc).__name__, exc))


# ── A3 端到端：子进程 stdout 必须是合法 JSON ────────────────────────────
print("\n## A3 端到端：cli_backends.py call 的 stdout 必须可 json.loads")
# 用 -- 之外的办法让聚合器认识假后端：临时 patch 到 CLI_BACKENDS 不行
# （那是另一个进程），所以这里改用**真实存在且会崩**的路径：
# cli-uc 吃 ELF，喂 PE 会让 elftools 抛异常、stdout 为空 → parsed is None。
# 这条路径旧代码下 stdout 是 "" 的 bytes 版，恰好为空也会崩（b"" -> TypeError）。
PE = os.path.join(ROOT, "corpus/packers/dataset-pe/NEG__7z.exe")
if not os.path.isfile(PE):
    check("A3 端到端（缺 PE 样本）", None, PE)
else:
    p = subprocess.run([PY, CLI, "call", "cli-uc", "list",
                        json.dumps({"binary": PE})],
                       capture_output=True, cwd=ROOT, timeout=300,
                       env=dict(os.environ, PYTHONUTF8="1",
                                PYTHONIOENCODING="utf-8"))
    raw = (p.stdout or b"").decode("utf-8", "backslashreplace").strip()
    try:
        doc = json.loads(raw)
        json_ok = True
    except Exception as exc:
        doc, json_ok = None, "JSONDecodeError: %s | 前120字符=%r" % (exc, raw[:120])
    check("A3 聚合器 stdout 是合法 JSON（旧代码是 traceback）", json_ok,
          "rc=%s %s" % (p.returncode, "" if json_ok else json_ok))
    if json_ok:
        check("A3b 该 JSON 里带 backend/tool 字段（结构没散）",
              doc.get("backend") == "cli-uc" and doc.get("tool") == "list",
              "backend=%s tool=%s ok=%s"
              % (doc.get("backend"), doc.get("tool"), doc.get("ok")))
        check("A3c stdout 字段是 str", isinstance(doc.get("stdout"), str),
              "type=%s" % type(doc.get("stdout")).__name__)


# ── A6/A7 回归：健康路径 ────────────────────────────────────────────────
print("\n## A6 回归：健康驱动仍给 verdict，且 stdout 保持 None")
p = subprocess.run([PY, CLI, "call", "cli-triage", "version", "{}"],
                   capture_output=True, cwd=ROOT, timeout=600,
                   env=dict(os.environ, PYTHONUTF8="1",
                            PYTHONIOENCODING="utf-8"))
raw = (p.stdout or b"").decode("utf-8", "backslashreplace").strip()
try:
    doc = json.loads(raw)
    ok = True
except Exception as exc:
    doc, ok = None, False
    print("    [debug] %s" % exc)
check("A6 健康驱动 stdout 仍是合法 JSON", ok, "rc=%s" % p.returncode)
if ok:
    check("A6b 健康路径 verdict 仍是 pass（判据没被改坏）",
          doc.get("verdict") == "pass", "verdict=%s" % doc.get("verdict"))
    check("A7 健康路径 stdout 为 None（不复制整份 payload）",
          doc.get("stdout") is None, "stdout=%r" % (doc.get("stdout"),))
    check("A7b stdout_bytes 仍记账（>0）", (doc.get("stdout_bytes") or 0) > 0,
          "stdout_bytes=%s" % doc.get("stdout_bytes"))


# ── 清理 ───────────────────────────────────────────────────────────────
try:
    os.remove(FAKE)
except OSError:
    pass

print("\n" + "=" * 92)
print("gate 汇总: PASS %d  FAIL %d  SKIP %d" % (len(PASS), len(FAIL), len(SKIP)))
if FAIL:
    print("\n失败项:")
    for n, d in FAIL:
        print("  - %s  %s" % (n, d))
    sys.exit(1)
if SKIP:
    print("\n跳过项:")
    for n, d in SKIP:
        print("  - %s  %s" % (n, d))
sys.exit(0)
