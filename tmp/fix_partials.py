# -*- coding: utf-8 -*-
"""修 4 个 partial 的判据设计：

1. bytes 的 find_text_between 返回 Optional[ea_t]（单值），find_binary_sequence
   返回 List[ea_t] 但只吃 bytes。旧代码对前者做 `list(...)` 迭代 → 报错。
2. dry-run 的写动词没有"回读一致"可言，应 assert_not_applicable 而不是 unknown。
3. script 只有 assert_note，没有真断言，一旦 payload 形状不对也不响。
"""
import io

p = r"ops/ida-lib.py"
s = io.open(p, encoding="utf-8", newline="").read()

# ── 1) _bytes 的搜索：分清单值/列表，且二进制只吃 bytes ────────────────
OLD = '''    # 搜索: --text 找文本, --name 找十六进制字节
    pat = args.get("text")
    if pat:
        try:
            hits = list(db.bytes.find_text_between(str(pat)))[:50]
            out["searches"].append({"pattern": pat, "kind": "text",
                                    "hits": [hex(h) for h in hits],
                                    "count": len(hits)})
        except Exception as exc:
            out["searches"].append({"pattern": pat, "kind": "text",
                                    "error": "%s" % (type(exc).__name__,)})
    hx = args.get("name")
    if hx:
        try:
            raw = bytes.fromhex(str(hx).replace(" ", ""))
            hits = list(db.bytes.find_binary_sequence(raw))[:50]
            out["searches"].append({"pattern": str(hx), "kind": "bytes",
                                    "hits": [hex(h) for h in hits],
                                    "count": len(hits)})
        except Exception as exc:
            out["searches"].append({"pattern": str(hx), "kind": "bytes",
                                    "error": "%s" % (type(exc).__name__,)})
    out["ok"] = bool(ea is not None or out["searches"])
    return out'''

NEW = '''    # 搜索: --text 找文本, --name 找十六进制字节
    #
    # 两条 API 的返回形状**不同**, 实测 2026-12-05:
    #   find_text_between(text, start_ea=None, end_ea=None,
    #                     flags=SearchFlags.DOWN) -> Optional[ea_t]   ← 单值!
    #   find_binary_sequence(pattern: bytes, start_ea=None, end_ea=None)
    #                                           -> List[ea_t]        ← 列表
    #   find_binary_sequence 只吃 **bytes**, 传 str 报
    #       InvalidParameterError: must be bytes
    # 旧实现对 find_text_between 的返回值做 `list(...)` —— 拿到 int 就 TypeError,
    # 被吞成 "error: TypeError", 于是 --text 永远 unknown。
    pat = args.get("text")
    if pat:
        rec = {"pattern": str(pat), "kind": "text"}
        try:
            hit = db.bytes.find_text_between(str(pat))
            # 单值语义: None = 没找到; int = 首个命中
            rec["hits"] = [hex(hit)] if hit else []
            rec["count"] = 1 if hit else 0
            rec["note"] = "find_text_between 只给首个命中"
            # 想要全部, 得在命中之后继续往下搜
            if hit:
                more, cur = [], hit
                for _ in range(49):
                    nxt = db.bytes.find_text_between(
                        str(pat), start_ea=cur + 1)
                    if not nxt:
                        break
                    more.append(hex(nxt))
                    cur = nxt
                rec["hits"] += more
                rec["count"] = len(rec["hits"])
                rec["note"] = "首个命中后向前续搜"
        except Exception as exc:
            rec["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:80])
        out["searches"].append(rec)
    hx = args.get("name")
    if hx:
        rec = {"pattern": str(hx), "kind": "bytes"}
        try:
            raw = bytes.fromhex(str(hx).replace(" ", ""))
            hits = list(db.bytes.find_binary_sequence(raw))[:50]
            rec["hits"] = [hex(h) for h in hits]
            rec["count"] = len(hits)
        except ValueError as exc:
            rec["error"] = "十六进制解析失败: %s" % str(exc)[:60]
        except Exception as exc:
            rec["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:80])
        out["searches"].append(rec)
    out["ok"] = bool(ea is not None or out["searches"])
    return out'''

assert OLD in s, "bytes search block not found"
s = s.replace(OLD, NEW, 1)

# ── 2) 写动词 dry-run 用 not_applicable，而不是 unknown ─────────────────
OLD_W = '''    elif mode in WRITE_VERBS:
        # 写动词的判据统一是 read_back_ok —— 「写下去了并读回来了」
        ev.assert_note("操作步骤",
                       "; ".join("%s=%s" % (s.get("via"),
                                            "ok" if s.get("ok") else s.get("error"))
                                 for s in (payload.get("steps") or [])))
        rb = payload.get("read_back_ok")
        if rb is None:
            ev.assert_unknown("写后回读", "该动词没有回读路径")
        else:
            ev.record("写后回读一致", bool(rb), True)
        if payload.get("note"):
            ev.assert_note("模式", payload["note"])'''

NEW_W = '''    elif mode in WRITE_VERBS:
        # 写动词的判据统一是 read_back_ok —— 「写下去了并读回来了」
        ev.assert_note("操作步骤",
                       "; ".join("%s=%s" % (s.get("via"),
                                            "ok" if s.get("ok") else s.get("error"))
                                 for s in (payload.get("steps") or [])))
        rb = payload.get("read_back_ok")
        # dry-run 是**设计上不写**，所以"回读一致"不是适用断言。
        # 旧实现把它记成 unknown → 整个信封 partial，看起来像"没验完"，
        # 其实是"本来就不该验"。用 not_applicable 才是正确语义。
        if payload.get("apply") is False and payload.get("note"):
            ev.assert_not_applicable("写后回读",
                                     "dry-run: %s" % payload.get("note"))
        elif rb is None:
            ev.assert_unknown("写后回读", "该动词没有回读路径")
        else:
            ev.record("写后回读一致", bool(rb), True)
        if payload.get("note"):
            ev.assert_note("模式", payload["note"])'''

assert OLD_W in s, "write verdict block not found"
s = s.replace(OLD_W, NEW_W, 1)

# ── 3) script 加真断言 ─────────────────────────────────────────────────
OLD_S = '''    elif mode == "script":
        ev.assert_note("脚本产出", "payload 已由脚本设置"
                       if not payload.get("note") else payload["note"])'''

NEW_S = '''    elif mode == "script":
        set_ok = not payload.get("note")
        ev.record("脚本设置了 payload", set_ok, True)
        ev.assert_nonempty(payload, "payload 非空")
        if not set_ok:
            ev.assert_unknown("脚本产出", payload["note"])
        else:
            # 记下脚本暴露了哪些顶层键 —— 消费方据此判断脚本是否真的跑了
            ev.assert_note("payload 键", sorted(payload.keys())[:10])'''

assert OLD_S in s, "script verdict block not found"
s = s.replace(OLD_S, NEW_S, 1)

io.open(p, "w", encoding="utf-8", newline="").write(s)
print("patched, bytes:", len(s))
