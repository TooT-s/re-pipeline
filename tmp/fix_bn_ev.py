import io

P = "ops/bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()

old = '''    if mode == "info":
        ev.assert_count(payload.get("function_count"), 1, "函数数 >= 1")
        ev.cap(payload.get("function_count"))'''

new = '''    # ── 写侧六原语 + 读侧七 verb 的证据段 ────────────────────────────────
    # 设计要点：BN 的写操作全部是"调了不报错，但可能静默不生效"，
    # 所以判定不能只看有没有异常，必须看 **回读**（read_back_ok /
    # symbols_after / 包归属）—— 这是唯一能证明写入真的落地的证据。
    if mode in ("comment", "symbol", "type-edit", "variable", "section",
                "data-edit", "calling-conv"):
        ops = payload.get("ops") or []
        if not ops and payload.get("error"):
            ev.assert_unknown("操作已执行", payload["error"])
        else:
            ev.assert_nonempty(ops, "操作结果非空")
            ev.assert_count(len(ops), 1, "至少 1 条操作")
            ok_n = sum(1 for r in ops if not r.get("error"))
            err_n = len(ops) - ok_n
            ev.record("操作成功率", "%d/%d" % (ok_n, len(ops)), "100%",
                      verdict="pass" if err_n == 0 else "fail")
            # 回读验证：凡是带 read_back 字段的操作，回读必须与写入一致。
            rb = [r for r in ops if "read_back_ok" in r]
            if rb:
                rb_ok = sum(1 for r in rb if r.get("read_back_ok"))
                ev.record("写入回读一致", "%d/%d" % (rb_ok, len(rb)), "100%",
                          verdict="pass" if rb_ok == len(rb) else "fail")
            # 写操作必须报 prepare/execute 双真（有这两个字段时）。
            pe = [r for r in ops if "execute" in r]
            if pe:
                pe_ok = sum(1 for r in pe if r.get("execute"))
                ev.record("executeAction 成功", "%d/%d" % (pe_ok, len(pe)), "100%",
                          verdict="pass" if pe_ok == len(pe) else "fail")
            if err_n:
                ev.assert_note("失败操作", [r.get("error") for r in ops
                                            if r.get("error")][:3])

    elif mode in ("relocs", "segments", "sections", "mem-read",
                  "stack-layout", "complexity", "prototype", "project"):
        if payload.get("error"):
            ev.assert_unknown("查询可完成", payload["error"])
        cnt = payload.get("count")
        if cnt is not None:
            ev.assert_count(cnt, 0, "条目数可读（可为 0，合法空集）")
            ev.cap(cnt)
        if mode == "mem-read":
            # bv.read() 对无效地址返回 b"" 而不抛 —— 空 hex 必须判 fail，
            # 否则"读了个洞"会被当成成功。
            hexs = payload.get("hex") or ""
            ev.assert_count(len(hexs) // 2, 1, "读到的字节数 >= 1")
            ev.record("非全零/全cc", "yes" if hexs.strip("0c") else "no",
                      "非填充字节", verdict="pass" if hexs.strip("0c") else "fail")
        if mode == "stack-layout":
            # stack_layout 是 Variable 列表；memset 这种叶子只有
            # __return_addr 一个槽，合法。
            ev.assert_count(payload.get("slot_count"), 0, "栈槽可枚举（可为 0）")
            ev.assert_count(payload.get("mlil_var_count"), 1,
                            "MLIL 变量数 >= 1")
        if mode == "complexity":
            ev.assert_count(payload.get("cyclomatic"), 1, "圈复杂度 >= 1")

    elif mode == "info":
        ev.assert_count(payload.get("function_count"), 1, "函数数 >= 1")
        ev.cap(payload.get("function_count"))'''

assert old in s, "info branch not found"
s = s.replace(old, new, 1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("ok lines:", s.count("\n") + 1)
