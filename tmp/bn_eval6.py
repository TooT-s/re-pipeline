# -*- coding: utf-8 -*-
"""给 6 个新动词补 evaluate 分支（否则恒 pass）。"""
import io, ast, sys
P = r"ops\bn-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"

NEW = r'''    # ══ 6 个新动词的判据（2026-12-04）══
    # 原则: 读者判"拿到的本体是否可用", 写者判"回读一致"。
    elif mode == "defuse":
        if payload.get("error"):
            ev.assert_unknown("定义-使用链可算", payload["error"])
        else:
            vc = payload.get("var_count") or 0
            ev.assert_count(vc, ">=1", "至少枚举到一个变量")
            rows = (payload.get("ssa_vars") if payload.get("ssa")
                    else payload.get("vars")) or []
            # 关键判据: 至少有一个变量能给出 def 或 use —— 全空说明 IL 取错了层
            with_def = 0
            with_use = 0
            for r in rows:
                if r.get("def") or r.get("def_count"):
                    with_def += 1
                if (r.get("use_count") or 0) > 0:
                    with_use += 1
            ev.assert_count(with_def, ">=1", "至少一条定义可定位")
            ev.record("有定义变量数", "%d/%d" % (with_def, len(rows)), ">=1",
                      mode="ge",
                      verdict="pass" if with_def >= 1 else "fail")
            ev.record("有使用变量数", "%d/%d" % (with_use, len(rows)), "可为零",
                      mode="note")

    elif mode == "refs-from":
        if payload.get("error"):
            ev.assert_unknown("反向引用可算", payload["error"])
        else:
            # 反向引用可以为 0（叶子函数不引用任何东西），但两个面都必须探到
            ev.assert_note("代码引用面可读",
                           "%s" % ("error" if payload.get("code_refs_error")
                                   else "ok"))
            if payload.get("code_refs_error"):
                ev.assert_unknown("代码反向引用", payload["code_refs_error"])
            else:
                ev.record("代码反向引用可枚举",
                          str(payload.get("code_ref_count")), ">=0",
                          mode="ge")
            if payload.get("data_refs_error"):
                ev.assert_unknown("数据反向引用", payload["data_refs_error"])
            else:
                ev.record("数据反向引用可枚举",
                          str(payload.get("data_ref_count")), ">=0",
                          mode="ge")

    elif mode == "tags":
        if payload.get("error"):
            ev.assert_unknown("标签系统可读写", payload["error"])
        else:
            op = (payload.get("tags") is not None)
            ev.record("标签表可读", str(op), "True",
                      verdict="pass" if op else "fail")
            if payload.get("added") is not None:
                ev.record("标签写入回读一致",
                          str(payload.get("read_back_ok")), "True",
                          verdict="pass" if payload.get("read_back_ok")
                          else "fail")

    elif mode == "metadata":
        if payload.get("error") and not payload.get("exists") is False:
            # query 不存在是正常结果，不算失败；其它 error 才算
            if payload.get("stored") is False:
                ev.assert_unknown("元数据可写", payload["error"])
            elif payload.get("removed") is None:
                ev.assert_unknown("元数据可读", payload["error"])
        else:
            ev.record("元数据接口可达", "True", "True", verdict="pass")
            if payload.get("read_back_ok") is not None:
                ev.record("元数据写入回读一致",
                          str(payload.get("read_back_ok")), "True",
                          verdict="pass" if payload.get("read_back_ok")
                          else "fail")
            if payload.get("removed") is not None:
                ev.record("删除后不再存在",
                          str(not payload.get("still_present")), "True",
                          verdict="pass" if not payload.get("still_present")
                          else "fail")

    elif mode == "cfg":
        if payload.get("error"):
            ev.assert_unknown("CFG 可构建", payload["error"])
        else:
            nc = payload.get("node_count") or 0
            ev.assert_count(nc, ">=1", "CFG 至少一个节点")
            ec = payload.get("edge_count")
            ev.record("边数可读", str(ec), ">=0", mode="ge")
            # 节点 >=2 时必须有边 —— 无边说明图类型取错
            if nc >= 2:
                ev.record("多节点图必有边", str(ec), ">=1", mode="ge",
                          verdict="pass" if (ec or 0) >= 1 else "fail")

    elif mode == "expr":
        if payload.get("error"):
            ev.assert_unknown("表达式可求值", payload["error"])
        else:
            v = payload.get("value")
            ev.record("表达式求值返回整数", str(isinstance(v, int)), "True",
                      verdict="pass" if isinstance(v, int) else "fail")
            ev.assert_note("求值结果", "%s (%s)" % (payload.get("hex"),
                                                   payload.get("symbol")))

'''
anchor = '''    elif mode == "complexity":
        cc = payload.get("mlil_cyclomatic")'''
a = anchor.replace("\n", nl)
if a not in s:
    print("!! MISS"); sys.exit(1)
s = s.replace(a, NEW.replace("\n", nl) + a, 1)
try:
    ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK evaluate branches added")
