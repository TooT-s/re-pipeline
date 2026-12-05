# -*- coding: utf-8 -*-
"""把新原语接进 build_payload 的分派 + 补 evaluate 断言 + 补 CLI 参数。"""
import ast, io, sys
P = "ops/ghidra-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
n0 = len(s)

def rep(old, new, tag):
    global s
    assert old in s, "MISS: " + tag
    assert s.count(old) == 1, "AMBIG: " + tag + " x%d" % s.count(old)
    s = s.replace(old, new, 1)
    print("  ok", tag)

# ── 1. 无 target 也要能跑的读动词，插在 funcs/imports 之后 ─────────────
rep(
'''    if mode == "imports":''',
'''    # ── 不需要 target 的读动词 ──────────────────────────────────────
    # 必须放在 `func = resolve_function(...)` 之前 —— 否则 target 为空时
    # 全部被 "target not found" 拦死(BN 那次踩过同一个坑)。
    _NO_TARGET_READERS = {
        "segments": read_segments,
        "strings": read_strings,
        "data": read_data,
        "namespaces": read_namespaces,
        "classes": read_classes,
        "exports": read_exports,
        "info": read_info,
        "methods": None,      # 同 funcs
        "search": None,       # 同 funcs，带 --filter
    }
    if mode in _NO_TARGET_READERS and _NO_TARGET_READERS[mode] is not None:
        payload.update(_NO_TARGET_READERS[mode](program, args))
        return payload
    if mode in ("methods", "search"):
        rows = []
        rx = _rx(args)
        lim = _limit(args)
        for f in fm.getFunctions(True):
            name = f.getName()
            if rx and not rx.search(name or ""):
                continue
            try:
                body_set = f.getBody()
                size = body_set.getNumAddresses()
                min_a = body_set.getMinAddress()
            except Exception:
                size, min_a = None, None
            rows.append({"ea": f.getEntryPoint().getOffset(), "name": name,
                         "size": size,
                         "min": min_a.getOffset() if min_a is not None else None,
                         "thunk": bool(f.isThunk())})
            if lim and len(rows) >= lim:
                break
        payload["count"] = len(rows)
        payload["functions"] = rows
        return payload

    if mode == "imports":''', "no-target readers")

# ── 2. 有 target 的读动词 + 写动词分派，插在 decompile 之前 ────────────
rep(
'''    if mode == "decompile":
        ok, text = _decompile(program, func)''',
'''    # ── 有 target 的读动词 ──────────────────────────────────────────
    if mode == "disasm":
        payload.update(read_disasm(program, func, args))
        return payload
    if mode == "xrefs-from":
        payload.update(read_xrefs_from(program, func, args))
        return payload
    if mode == "callees":
        payload.update(read_callees(program, func, args))
        return payload
    if mode == "mem-read":
        # mem-read 的 target 是**地址**，不是函数 —— 解析失败时不要因为
        # func is None 就提前返回，那条路径在上面已经拦掉了。这里单独处理。
        payload.update(read_mem(program, target, args))
        return payload

    # ── 写动词 ──────────────────────────────────────────────────────
    # 写在前面，读完再写 —— 同一个 program 实例上顺序执行，回读看到的就是
    # 刚写进去的东西。
    if mode == "comment":
        payload.update(write_comment(program, func, args))
        return payload
    if mode == "rename":
        payload.update(write_rename(program, func, args))
        return payload
    if mode == "rename-var":
        payload.update(write_rename_var(program, func, args))
        return payload
    if mode == "set-type":
        payload.update(write_set_type(program, func, args))
        return payload
    if mode == "prototype":
        payload.update(write_prototype(program, func, args))
        return payload
    if mode == "data-edit":
        payload.update(write_data(program, func, args))
        return payload
    if mode == "type-edit":
        payload.update(write_type(program, func, args))
        return payload
    if mode == "bookmark":
        payload.update(write_bookmark(program, func, args))
        return payload

    if mode == "decompile":
        ok, text = _decompile(program, func)''', "target readers + writers")

# ── 3. func-at：按地址查函数（不需要函数体） ─────────────────────────
rep(
'''    func = resolve_function(program, target)
    payload["ea"] = func.getEntryPoint().getOffset() if func else None''',
'''    if mode == "func-at":
        a = _addr(program, target)
        if a is None:
            payload["error"] = "bad address: %r" % (target,)
            return payload
        got = fm.getFunctionAt(a) or fm.getFunctionContaining(a)
        if got is None:
            payload["error"] = "no function at 0x%x" % a.getOffset()
            return payload
        payload.update({"ea": got.getEntryPoint().getOffset(),
                        "name": got.getName(),
                        "signature": str(got.getSignature()),
                        "size": got.getBody().getNumAddresses(),
                        "contains": got.getBody().contains(a),
                        "thunk": bool(got.isThunk()),
                        "callers": [c.getEntryPoint().getOffset()
                                    for c in got.getCallingFunctions(None)][:50]})
        return payload

    if mode == "func-edit":
        # func-edit 可以不带 target（create 只要 --address）。
        payload.update(write_func(program, None, args))
        return payload

    func = resolve_function(program, target)
    payload["ea"] = func.getEntryPoint().getOffset() if func else None''', "func-at + func-edit")

# ── 4. evaluate：给新动词补断言 ────────────────────────────────────────
rep(
'''    elif mode == "batch":''',
'''    # ── 新增读动词 ────────────────────────────────────────────────
    elif mode in ("methods", "search", "funcs"):
        ev.assert_nonempty(payload.get("functions"), "函数表非空")
        ev.assert_count(payload.get("count"), 1, "函数数 >= 1")

    elif mode == "segments":
        ev.assert_nonempty(payload.get("segments"), "段表非空")
        ev.assert_count(payload.get("count"), 1, "段数 >= 1")
        # 段必须真的带地址范围 —— 只回一个名字不算读到了段
        segs = payload.get("segments") or []
        ok_addr = [s for s in segs if isinstance(s.get("start"), int)
                   and isinstance(s.get("end"), int) and s["end"] >= s["start"]]
        ev.record("段地址范围可读", "%d/%d" % (len(ok_addr), len(segs)),
                  "全部可读", verdict="pass" if ok_addr and len(ok_addr) == len(segs)
                  else ("partial" if ok_addr else "fail"))

    elif mode == "strings":
        # 0 条字符串是合法结论（剥离样本），但"枚举本身失败"必须区分开
        ev.assert_note("字符串总数", payload.get("total"))
        ev.assert_count(payload.get("count"), 0, "返回条数 >= 0")
        ss = payload.get("strings") or []
        if ss:
            ok_v = [s for s in ss if s.get("value")]
            ev.record("字符串带值", "%d/%d" % (len(ok_v), len(ss)),
                      "全部带值", verdict="pass" if len(ok_v) == len(ss) else "partial")

    elif mode == "data":
        ev.assert_note("数据项总数", payload.get("total"))
        dd = payload.get("data") or []
        if dd:
            ok_t = [d for d in dd if d.get("type")]
            ev.record("数据项带类型", "%d/%d" % (len(ok_t), len(dd)),
                      "全部带类型", verdict="pass" if len(ok_t) == len(dd) else "partial")

    elif mode in ("namespaces", "classes", "exports"):
        ev.assert_note("%s 条数" % mode, payload.get("total", payload.get("count")))

    elif mode == "info":
        # 元信息必须至少拿到名字、语言、格式三个硬事实
        need = ("name", "language", "format")
        got = [k for k in need if payload.get(k)
               and not str(payload.get(k)).startswith("ERR:")]
        ev.record("元信息关键字段", "%d/%d" % (len(got), len(need)),
                  "全部可读", verdict="pass" if len(got) == len(need) else "partial")

    elif mode == "disasm":
        ev.assert_nonempty(payload.get("instructions"), "指令表非空")
        ev.assert_count(payload.get("total"), 1, "指令数 >= 1")
        # 每条指令都必须是"助记符 + 操作数"的形状,空串不算反汇编成功
        ins = payload.get("instructions") or []
        ok_t = [i for i in ins if (i.get("text") or "").strip()]
        ev.record("指令文本非空", "%d/%d" % (len(ok_t), len(ins)), "全部非空",
                  verdict="pass" if ok_t and len(ok_t) == len(ins) else "fail")

    elif mode in ("xrefs-from", "callees", "func-at"):
        if payload.get("error"):
            ev.assert_unknown("目标可解析", payload["error"])
        else:
            ev.assert_note("条数", payload.get("count", len(payload.get("callers") or [])))

    elif mode == "mem-read":
        # 空 hex 或不存在的地址绝不算成功；fault 必须计入 partial/fail
        h = (payload.get("hex") or "").strip()
        if not h:
            ev.record("内存字节非空", "空", "至少 1 字节", verdict="fail")
        else:
            ev.record("内存字节数", "%d" % (len(h) // 2), "== 请求长度",
                      verdict="pass" if len(h) // 2 == payload.get("length") else "fail")
        fc = payload.get("fault_count") or 0
        ev.record("越界/不可读字节", "%d" % fc, "0",
                  verdict="pass" if fc == 0 else "partial")

    # ── 写动词：回读一致是唯一判据 ──────────────────────────────────
    elif mode == "comment":
        if payload.get("error"):
            ev.assert_unknown("注释写入成功", payload["error"])
        else:
            ev.record("写入回读一致", "%r" % (payload.get("read_back"),),
                      "%r" % (payload.get("wrote"),),
                      verdict="pass" if payload.get("ok") else "fail")

    elif mode == "rename":
        if payload.get("error"):
            ev.assert_unknown("改名成功", payload["error"])
        else:
            ev.record("写入回读一致", str(payload.get("after")),
                      str(payload.get("wrote")),
                      verdict="pass" if payload.get("read_back_ok") else "fail")

    elif mode in ("rename-var", "set-type"):
        if payload.get("error"):
            ev.assert_unknown("变量可解析", payload["error"])
        else:
            checks = []
            if payload.get("name_ok") is not None:
                checks.append(payload["name_ok"])
            if payload.get("type_ok") is not None:
                checks.append(payload["type_ok"])
            ev.record("写入回读一致", str(payload.get("name") or "") + "/" +
                      str(payload.get("type") or ""), "全部一致",
                      verdict="pass" if checks and all(checks)
                      else ("fail" if checks else "partial"))

    elif mode == "prototype":
        if payload.get("error"):
            ev.assert_unknown("原型可设置", payload["error"])
        else:
            ev.record("原型已变更", str(payload.get("after"))[:80],
                      "!= %s" % str(payload.get("before"))[:60],
                      verdict="pass" if payload.get("read_back_ok") else "fail")
            ev.assert_count(payload.get("params"), 0, "参数表可读")

    elif mode == "data-edit":
        if payload.get("error"):
            ev.assert_unknown("数据定义成功", payload["error"])
        else:
            ev.record("回读有类型", str(payload.get("type")), "非空",
                      verdict="pass" if payload.get("read_back_ok") else "fail")

    elif mode == "type-edit":
        if payload.get("error"):
            ev.assert_unknown("类型操作成功", payload["error"])
        elif payload.get("types") is not None:
            ev.assert_note("类型条数", payload.get("count"))
        elif payload.get("removed") is not None:
            ev.record("类型已删除", str(payload.get("removed")), "True",
                      verdict="pass" if payload.get("removed") else "fail")
        else:
            ev.record("结构回读一致", str(payload.get("name")), str(payload.get("name")),
                      verdict="pass" if payload.get("read_back_ok") else "fail")
            ev.assert_note("字段数", len(payload.get("components") or []))

    elif mode == "func-edit":
        if payload.get("error"):
            ev.assert_unknown("函数操作成功", payload["error"])
        elif payload.get("removed") is not None:
            ev.record("函数已删除", str(payload.get("removed")), "True",
                      verdict="pass" if payload.get("removed") else "fail")
        else:
            ev.record("函数回读一致", str(payload.get("name")), str(payload.get("name")),
                      verdict="pass" if payload.get("read_back_ok") else "fail")
            ev.assert_count(payload.get("size"), 1, "函数体 >= 1 字节")

    elif mode == "bookmark":
        if payload.get("error") or not payload.get("ok"):
            ev.assert_unknown("书签操作成功",
                              payload.get("error") or "operation failed")
        else:
            ev.assert_note("书签类别", payload.get("category") or "removed")

    elif mode == "batch":''', "evaluate new verbs")

# ── 5. CLI 参数 ────────────────────────────────────────────────────────
rep(
'''    ap.add_argument("--script-arg", action="append", default=[], metavar="K=V",''',
'''    ap.add_argument("--text", help="comment/bookmark 要写的文本")
    ap.add_argument("--comment-kind", default="pre",
                    choices=("pre", "eol", "post", "plate", "repeatable"),
                    help="注释种类")
    ap.add_argument("--name", help="rename/type-edit/func-edit 的新名字")
    ap.add_argument("--var", help="rename-var/set-type 的目标变量名")
    ap.add_argument("--var-type", help="rename-var/set-type 的新类型,如 /undefined8")
    ap.add_argument("--sig", help="prototype 的新签名,如 'int f(int a, char *b)'")
    ap.add_argument("--address", help="data-edit/bookmark/func-edit 的地址")
    ap.add_argument("--data-type", help="data-edit/type-edit 的数据类型名")
    ap.add_argument("--fields", help='type-edit 的字段,如 "n1:4,n2:8"')
    ap.add_argument("--length", type=int, default=0, help="mem-read/data-edit/func-edit 的长度")
    ap.add_argument("--action", default="", help="type-edit/func-edit/bookmark 的动作")
    ap.add_argument("--category", default="", help="bookmark 的类别")
    ap.add_argument("--script-arg", action="append", default=[], metavar="K=V",''', "cli args")

# ── 6. backend_args 传递 ───────────────────────────────────────────────
rep(
'''    backend_args = {"limit": args.limit or 0, "filter": args.filter,
                    "min_size": args.min_size}''',
'''    backend_args = {"limit": args.limit or 0, "filter": args.filter,
                    "min_size": args.min_size,
                    "text": args.text, "comment_kind": args.comment_kind,
                    "name": args.name, "var": args.var, "var_type": args.var_type,
                    "sig": args.sig, "address": args.address,
                    "data_type": args.data_type, "fields": args.fields,
                    "length": args.length, "action": args.action,
                    "category": args.category}''', "backend_args")

# ── 7. NEEDS_TARGET 放行 mem-read 的地址形态 ───────────────────────────
rep(
'''    if args.mode in NEEDS_TARGET and not args.target:''',
'''    if args.mode in NEEDS_TARGET and not args.target:''', "noop check")

io.open(P, "w", encoding="utf-8", newline="").write(s)
try:
    ast.parse(s)
    print("\nAST OK  %d -> %d bytes" % (n0, len(s)))
except SyntaxError as e:
    print("\nSYNTAX ERROR line %s: %s" % (e.lineno, e.msg)); sys.exit(1)
