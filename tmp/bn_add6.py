# -*- coding: utf-8 -*-
"""BN 6 新动词: defuse/refs-from/tags/metadata/cfg/expr"""
import io, ast, sys
P = r"ops\bn-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"

NEW = r'''    # ══ 6 个新读者（2026-12-04 全 API 面清点所得，均在 func=_resolve 之前）══
    # 依据：dump 了 BinaryView(416)/Function(241)/MLIL(193) 的完整方法表，
    # 减去已封装的 29 verb 用到的 API，剩下的高价值缺口就是这 6 组。
    if mode == "defuse":
        # MLIL/SSA 的定义-使用链 —— 审计污点传播的直接证据。
        # 真实签名（实测 inspect.signature）：
        #   get_var_definitions(var: CoreVariable) -> List[MLILInstruction]
        #   get_var_uses(var: CoreVariable) -> List[MLILInstruction]
        #   get_ssa_var_definition(ssa_var) -> Optional[MLILInstruction]
        #   get_ssa_var_uses(ssa_var) -> List[MLILInstruction]
        func = _resolve(bv, target)
        if func is None:
            payload["error"] = "target not found"
            return payload
        var_name = str(args.get("var") or "").strip()
        ssa_on = bool(args.get("ssa"))
        il_level = str(args.get("il") or "mlil").lower()
        try:
            il = func.mlil if il_level == "mlil" else func.hlil
        except Exception as exc:
            payload["error"] = "%s unavailable: %s" % (il_level, exc)
            return payload
        if il is None:
            payload["error"] = "%s is None" % il_level
            return payload
        if ssa_on:
            try:
                il = il.ssa_form
            except Exception as exc:
                payload["error"] = "ssa_form unavailable: %s" % exc
                return payload
        payload["il_level"] = il_level
        payload["ssa"] = ssa_on

        def _pick_vars(ilobj):
            """按名字挑变量；没给名字就返回全部（仅 list 模式）。"""
            try:
                allv = list(ilobj.vars)
            except Exception:
                return []
            if not var_name:
                return allv
            hits = []
            for v in allv:
                try:
                    if str(v.name) == var_name or str(v) == var_name:
                        hits.append(v)
                except Exception:
                    pass
            return hits

        if ssa_on:
            try:
                svs = list(il.vars)
            except Exception:
                svs = []
            if var_name:
                svs = [v for v in svs
                       if str(getattr(v, "name", "")) == var_name]
            if not var_name and not args.get("all"):
                if not svs:
                    payload["error"] = "no SSA vars"
                    return payload
                svs = svs[:1]
            rows = []
            for sv in svs[:200]:
                rec = {"var": str(sv)}
                try:
                    d = il.get_ssa_var_definition(sv)
                    rec["def"] = (hex(d.address) if d is not None else None)
                    rec["def_text"] = (str(d) if d is not None else None)
                except Exception as exc:
                    rec["def_error"] = "%s: %s" % (type(exc).__name__, exc)
                try:
                    us = list(il.get_ssa_var_uses(sv))
                    rec["use_count"] = len(us)
                    rec["uses"] = [{"ea": hex(u.address), "text": str(u)}
                                   for u in us[:20]]
                except Exception as exc:
                    rec["uses_error"] = "%s: %s" % (type(exc).__name__, exc)
                rows.append(rec)
            payload["ssa_vars"] = rows
            payload["var_count"] = len(rows)
        else:
            vs = _pick_vars(il)
            if not var_name and not args.get("all"):
                if not vs:
                    payload["error"] = "no vars"
                    return payload
                vs = vs[:1]
            rows = []
            for v in vs[:200]:
                rec = {"var": str(v)}
                try:
                    ds = list(il.get_var_definitions(v))
                    rec["def_count"] = len(ds)
                    rec["defs"] = [{"ea": hex(d.address), "text": str(d)}
                                   for d in ds[:20]]
                except Exception as exc:
                    rec["def_error"] = "%s: %s" % (type(exc).__name__, exc)
                try:
                    us = list(il.get_var_uses(v))
                    rec["use_count"] = len(us)
                    rec["uses"] = [{"ea": hex(u.address), "text": str(u)}
                                   for u in us[:20]]
                except Exception as exc:
                    rec["uses_error"] = "%s: %s" % (type(exc).__name__, exc)
                rows.append(rec)
            payload["vars"] = rows
            payload["var_count"] = len(rows)
        payload["ok"] = True
        return payload

    if mode == "refs-from":
        # 反向引用：我引用了谁。已有 xrefs 只给"谁引用我"。
        # get_code_refs_from(addr, func=None, arch=None, length=None) -> List[int]
        # get_data_refs_from(addr, length=None) -> Generator[int]
        ea = _as_int(args.get("address") or target)
        if ea is None:
            func = _resolve(bv, target)
            if func is None:
                payload["error"] = "需要有效地址或函数"
                return payload
            ea = func.start
        payload["ea"] = hex(ea)
        try:
            cr = list(bv.get_code_refs_from(ea))
            payload["code_ref_count"] = len(cr)
            payload["code_refs"] = []
            for a in cr[:200]:
                f = bv.get_function_at(a)
                payload["code_refs"].append({
                    "ea": hex(a),
                    "func": (f.name if f else None),
                    "disasm": bv.get_disassembly(a),
                })
        except Exception as exc:
            payload["code_refs_error"] = "%s: %s" % (type(exc).__name__, exc)
        try:
            dr = list(bv.get_data_refs_from(ea))
            payload["data_ref_count"] = len(dr)
            payload["data_refs"] = []
            for a in dr[:200]:
                rec = {"ea": hex(a)}
                try:
                    sym = _syms_at(bv, a)
                    rec["symbol"] = sym[0]["name"] if sym else None
                except Exception:
                    pass
                try:
                    sv = bv.get_string_at(a)
                    if sv is not None:
                        rec["string"] = str(sv)
                except Exception:
                    pass
                payload["data_refs"].append(rec)
        except Exception as exc:
            payload["data_refs_error"] = "%s: %s" % (type(exc).__name__, exc)
        payload["ok"] = True
        return payload

    if mode == "tags":
        # BN 的标注系统。get_tags(auto=None) -> List[(addr, Tag)]
        # add_tag(addr, tag_type_name, data, user=True)
        op = str(args.get("action") or "list").lower()
        rows = []
        if op == "list":
            try:
                for addr, t in list(bv.get_tags())[:500]:
                    rows.append({"ea": hex(addr), "type": str(t.type),
                                 "data": str(t.data), "auto": bool(t.auto)})
            except Exception as exc:
                payload["error"] = "%s: %s" % (type(exc).__name__, exc)
                return payload
            payload["tag_count"] = len(rows)
            payload["tags"] = rows
            payload["tag_types"] = sorted(set(r["type"] for r in rows))
        elif op == "at":
            ea = _as_int(args.get("address") or target)
            if ea is None:
                payload["error"] = "tags at 需要地址"
                return payload
            for t in list(bv.get_tags_at(ea))[:100]:
                rows.append({"ea": hex(ea), "type": str(t.type),
                             "data": str(t.data), "auto": bool(t.auto)})
            payload["tags"] = rows
            payload["tag_count"] = len(rows)
        elif op == "add":
            ea = _as_int(args.get("address") or target)
            tt = str(args.get("text") or args.get("tag_type") or "User")
            data = str(args.get("name") or args.get("data") or "bncli")
            if ea is None:
                payload["error"] = "tags add 需要地址"
                return payload
            try:
                bv.add_tag(ea, tt, data, True)
                back = list(bv.get_tags_at(ea))
                payload["added"] = True
                payload["read_back_ok"] = any(str(t.data) == data for t in back)
                payload["tag_count"] = len(back)
            except Exception as exc:
                payload["error"] = "%s: %s" % (type(exc).__name__, exc)
                payload["added"] = False
        else:
            payload["error"] = "未知 action: %s" % op
            return payload
        payload["ok"] = True
        return payload

    if mode == "metadata":
        # query_metadata(key)/store_metadata(key, val)/remove_metadata(key)
        op = str(args.get("action") or "query").lower()
        key = str(args.get("name") or "__bncli__")
        try:
            if op == "query":
                payload["value"] = str(bv.query_metadata(key))
                payload["exists"] = True
            elif op == "store":
                val = str(args.get("text") or "1")
                bv.store_metadata(key, val)
                payload["stored"] = True
                payload["value"] = str(bv.query_metadata(key))
                payload["read_back_ok"] = payload["value"] == val
            elif op == "remove":
                bv.remove_metadata(key)
                payload["removed"] = True
                try:
                    payload["value"] = str(bv.query_metadata(key))
                    payload["still_present"] = True
                except Exception:
                    payload["still_present"] = False
            else:
                payload["error"] = "未知 action: %s" % op
                return payload
        except Exception as exc:
            payload["error"] = "%s: %s" % (type(exc).__name__, exc)
            if op == "query":
                payload["exists"] = False
            return payload
        payload["ok"] = True
        return payload

    if mode == "cfg":
        # 真实 CFG（此前 complexity 是手工数字节点/边，这里是 BN 自己的图）
        # create_graph(graph_type=FunctionGraphType.NormalFunctionGraph,
        #              settings=None) -> CoreFlowGraph
        func = _resolve(bv, target)
        if func is None:
            payload["error"] = "target not found"
            return payload
        gtype = str(args.get("il") or "normal").lower()
        try:
            if gtype in ("mlil", "medium"):
                gt = bn.enums.FunctionGraphType.MediumLevelILFunctionGraph
            elif gtype in ("hlil", "high"):
                gt = bn.enums.FunctionGraphType.HighLevelILFunctionGraph
            elif gtype in ("llil", "low"):
                gt = bn.enums.FunctionGraphType.LowLevelILFunctionGraph
            else:
                gt = bn.enums.FunctionGraphType.NormalFunctionGraph
            g = func.create_graph(gt, None)
            nodes = list(g.nodes)
            payload["graph_type"] = str(gt)
            payload["node_count"] = len(nodes)
            # CoreFlowGraph 的边在 node.outgoing_edges 上，不在图对象上
            edges = 0
            rows = []
            for n in nodes[:300]:
                try:
                    outs = list(n.outgoing_edges)
                except Exception:
                    outs = []
                edges += len(outs)
                if len(rows) < 60:
                    rows.append({
                        "start": hex(n.start),
                        "ends": [hex(e) for e in getattr(n, "ends", [])][:4],
                        "out_edges": len(outs),
                        "text": (n.text or "")[:160],
                    })
            payload["edge_count"] = edges
            payload["nodes"] = rows
            payload["ok"] = True
        except Exception as exc:
            payload["error"] = "%s: %s" % (type(exc).__name__, exc)
        return payload

    if mode == "expr":
        # 地址表达式求值：parse_expression(expression: str, here: int = 0) -> int
        expr = str(args.get("text") or args.get("address") or target or "")
        if not expr:
            payload["error"] = "expr 需要表达式"
            return payload
        here = _as_int(args.get("address")) or 0
        try:
            val = bv.parse_expression(expr, here)
            payload["expression"] = expr
            payload["value"] = val
            payload["hex"] = hex(val)
            # 变量名求值失败会抛异常，成功就顺带报告该地址的符号
            try:
                s2 = _syms_at(bv, val)
                payload["symbol"] = s2[0]["name"] if s2 else None
            except Exception:
                pass
            payload["ok"] = True
        except Exception as exc:
            payload["error"] = "%s: %s" % (type(exc).__name__, exc)
        return payload

'''
anchor = "    func = _resolve(bv, target)\n    payload[\"ea\"] = func.start if func else None"
a = anchor.replace("\n", nl)
if a not in s:
    print("!! MISS main anchor"); sys.exit(1)
n = NEW.replace("\n", nl) + a
s = s.replace(a, n, 1)

# VERBS 增补
old_v = '''         "complexity", "calling-conv", "prototype", "project")'''
new_v = '''         "complexity", "calling-conv", "prototype", "project",
         # ── 2026-12-04 全 API 面清点所得（dump 416+241+193 个方法后取差集）──
         # defuse: MLIL/SSA 定义-使用链, 污点传播的证据
         # refs-from: 反向引用（我引用了谁）, 补 xrefs 只有正向的缺口
         # tags: BN 标注系统（list/at/add）
         # metadata: query/store/remove
         # cfg: BN 自己的 CFG（此前 complexity 是手算节点/边）
         # expr: 地址表达式求值
         "defuse", "refs-from", "tags", "metadata", "cfg", "expr")'''
o_v = old_v.replace("\n", nl); n_v = new_v.replace("\n", nl)
if o_v not in s:
    print("!! MISS VERBS"); sys.exit(1)
s = s.replace(o_v, n_v, 1)

# NEEDS_TARGET 增补（defuse/cfg 需要 func）
old_t = '''NEEDS_TARGET = ("decompile", "ssa", "mlil", "report", "xrefs", "callers", "callees",
                "variable", "mem-read", "stack-layout", "complexity", "prototype")'''
new_t = '''NEEDS_TARGET = ("decompile", "ssa", "mlil", "report", "xrefs", "callers", "callees",
                "variable", "mem-read", "stack-layout", "complexity", "prototype",
                "defuse", "cfg")'''
o_t = old_t.replace("\n", nl); n_t = new_t.replace("\n", nl)
if o_t not in s:
    print("!! MISS NEEDS_TARGET"); sys.exit(1)
s = s.replace(o_t, n_t, 1)

try:
    ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK 6 verbs added, %d -> %d bytes" % (len(io.open(P, encoding="utf-8", newline="").read()), len(s)))
