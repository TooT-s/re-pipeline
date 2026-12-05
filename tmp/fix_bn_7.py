import io

P = "ops/bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()

# prototype / project 没有 evidence 分支 → 默认 partial。补上。
old = '''    elif mode in ("relocs", "segments", "sections", "mem-read",
                  "stack-layout", "complexity", "prototype", "project"):'''
new = '''    elif mode == "prototype":
        # bn_function_prototype_set。
        # 读侧（current_type/calling_convention/parameters）必须齐；
        # 写侧（给了 --filter 声明）必须回读一致 —— set_user_type 是
        # 典型的"调了不报错但可能没生效"。
        if payload.get("read_error"):
            ev.assert_unknown("当前原型可读", payload["read_error"])
        else:
            ev.assert_nonempty(payload.get("current_type"), "当前原型非空")
            ev.assert_nonempty(payload.get("calling_convention"), "调用约定非空")
            ev.assert_count(payload.get("parameter_count"), 0,
                            "参数个数可读（可为 0）")
        if payload.get("set_error"):
            ev.record("原型写入", payload["set_error"], "no exception",
                      verdict="fail")
        elif payload.get("requested_decl"):
            ev.record("原型回读一致",
                      "yes" if payload.get("read_back_ok") else "no",
                      "read_back_ok", verdict="pass" if payload.get("read_back_ok")
                      else "fail")

    elif mode == "project":
        # bn_open_item_save / bn_project_file_list / bn_project_file_open
        ops = payload.get("ops") or []
        if payload.get("error"):
            ev.assert_unknown("Project 操作", payload["error"])
        else:
            ev.assert_nonempty(ops, "操作结果非空")
            ok_n = sum(1 for r in ops if not r.get("error"))
            ev.record("操作成功率", "%d/%d" % (ok_n, len(ops)), "100%",
                      verdict="pass" if ok_n == len(ops) else "fail")
            saves = [r for r in ops if r.get("op") == "save"]
            if saves:
                ev.record("保存成功", str(saves[0].get("saved")), "True",
                          verdict="pass" if saves[0].get("saved") else "fail")

    elif mode in ("relocs", "segments", "sections", "mem-read",
                  "stack-layout", "complexity"):'''
assert old in s, "evidence elif not found"
s = s.replace(old, new, 1)

# complexity 单独分支已移出该列表，删掉列表中残留的 complexity 断言
old2 = '''        if mode == "complexity":
            # payload 里是 <level>_cyclomatic（mlil_cyclomatic / llil_cyclomatic），
            # 早期证据段读的是不存在的 `cyclomatic`，于是永远 unknown。
            cc = payload.get("mlil_cyclomatic")
            if cc is None:
                cc = payload.get("llil_cyclomatic")
            ev.assert_count(cc, 1, "圈复杂度 >= 1")
            if payload.get("mlil_nodes") is not None:
                ev.assert_count(payload.get("mlil_nodes"), 2, "MLIL 基本块 >= 2")'''
new2 = ''
if old2 in s:
    s = s.replace(old2, new2, 1)

# 把复杂度断言放进 complexity 专属分支
old3 = '''    elif mode in ("relocs", "segments", "sections", "mem-read",
                  "stack-layout", "complexity"):'''
new3 = '''    elif mode == "complexity":
        cc = payload.get("mlil_cyclomatic")
        if cc is None:
            cc = payload.get("llil_cyclomatic")
        if payload.get("error"):
            ev.assert_unknown("圈复杂度可算", payload["error"])
        else:
            ev.assert_count(cc, 1, "圈复杂度 >= 1")
            if payload.get("mlil_nodes") is not None:
                ev.assert_count(payload.get("mlil_nodes"), 2, "MLIL 基本块 >= 2")

    elif mode in ("relocs", "segments", "sections", "mem-read",
                  "stack-layout"):'''
assert old3 in s, "complexity group anchor not found"
s = s.replace(old3, new3, 1)

io.open(P, "w", encoding="utf-8", newline="").write(s)
print("ok lines:", s.count("\n") + 1)
