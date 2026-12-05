# -*- coding: utf-8 -*-
"""cfg 改用 basic_blocks 构图: create_graph 返回的 CoreFlowGraph 在
Python 侧 nodes 恒为空(实测最大函数 1620 BB 也是 0), 不可用。"""
import io, ast, sys
P = r"ops\bn-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"

OLD_START = '''        gtype = str(args.get("il") or "normal").lower()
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
        return payload'''

NEW = '''        gtype = str(args.get("il") or "normal").lower()
        payload["graph_type"] = gtype
        try:
            # 实测坑（2026-12-04）：Function.create_graph() 返回 CoreFlowGraph，
            # 但它的 .nodes 在 Python 侧**恒为空** —— 取 notepad 最大函数
            # ?NPInit@@（1620 个 basic block）实测 normal 与 mlil 两种图都是
            # nodes=0 / edges=0，且不抛异常。所以这条路走不通。
            # 基本块图是真的：func.basic_blocks 有实体，边在
            # BasicBlock.outgoing_edges / incoming_edges 上。
            bbs = list(func.basic_blocks)
            rows = []
            edges_out = 0
            edges_in = 0
            for b in bbs:
                try:
                    outs = list(b.outgoing_edges)
                except Exception:
                    outs = []
                try:
                    ins = list(b.incoming_edges)
                except Exception:
                    ins = []
                edges_out += len(outs)
                edges_in += len(ins)
                if len(rows) < 300:
                    rows.append({
                        "start": hex(b.start),
                        "end": hex(b.end),
                        "ins": len(ins),
                        "outs": len(outs),
                        "succ": [hex(e.target.start) for e in outs][:8],
                        "pred": [hex(e.source.start) for e in ins][:8],
                        "text": (b.disassembly_text
                                 if isinstance(getattr(b, "disassembly_text",
                                                       None), str) else "")[:200],
                    })
            payload["node_count"] = len(bbs)
            payload["edge_count"] = edges_out
            payload["edge_in_count"] = edges_in
            # 回边 = 目标地址 <= 源地址的后继
            back = 0
            for b in bbs:
                try:
                    for e in b.outgoing_edges:
                        if e.target.start <= b.start:
                            back += 1
                except Exception:
                    pass
            payload["back_edges"] = back
            payload["nodes"] = rows
            payload["ok"] = True
        except Exception as exc:
            payload["error"] = "%s: %s" % (type(exc).__name__, exc)
        return payload'''

o = OLD_START.replace("\n", nl); n = NEW.replace("\n", nl)
if o not in s:
    print("!! MISS cfg block"); sys.exit(1)
s = s.replace(o, n, 1)
try: ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK cfg rewritten to basic_blocks")
