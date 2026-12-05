# -*- coding: utf-8 -*-
"""refs-from 展示修正: _from 语义 = 起点是 addr, 返回**被引用**的地址。
被引用地址常在数据区(如 __tailcall thunk 的跳转槽), 对它反汇编毫无意义。"""
import io, ast, sys
P = r"ops\bn-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
old = '''            for a in cr[:200]:
                f = bv.get_function_at(a)
                payload["code_refs"].append({
                    "ea": hex(a),
                    "func": (f.name if f else None),
                    "disasm": bv.get_disassembly(a),
                })'''
new = '''            for a in cr[:200]:
                f = bv.get_function_at(a)
                rec = {"ea": hex(a), "func": (f.name if f else None)}
                # 实测(2026-12-04): get_code_refs_from 的语义是"从 addr 出发
                # 引用到了谁", 返回的是**被引用的目标地址**。对 __tailcall
                # thunk(如 notepad 的 memset)来说目标是 IAT/跳转槽, 位于数据区,
                # 对它调 get_disassembly 会把数据当指令, 得到 `test al, 0x9d`
                # 这种纯噪音。所以只在目标确实落在某个函数体内时才给反汇编,
                # 否则给该地址的 bytes + 符号, 并显式标 kind。
                if f is not None:
                    rec["kind"] = "code"
                    rec["disasm"] = bv.get_disassembly(a)
                else:
                    rec["kind"] = "data"
                    try:
                        rec["bytes"] = bv.read(a, 8).hex()
                    except Exception:
                        rec["bytes"] = None
                    try:
                        syms = _syms_at(bv, a)
                        rec["symbol"] = syms[0]["name"] if syms else None
                    except Exception:
                        rec["symbol"] = None
                payload["code_refs"].append(rec)'''
o = old.replace("\n", nl); n = new.replace("\n", nl)
if o not in s:
    print("!! MISS"); sys.exit(1)
s = s.replace(o, n, 1)
try: ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK refs-from display fixed")
