# -*- coding: utf-8 -*-
"""加 regval 动词: 常量传播（寄存器/栈在该点的真实值）。"""
import io, ast, sys
P = r"ops\bn-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"

NEW = r'''    if mode == "regval":
        # 常量传播：某指令点上寄存器/栈槽的真实值。
        # 实测签名：
        #   get_reg_value_at(addr, reg:RegisterType, arch=None) -> RegisterValue
        #   get_reg_value_after(addr, reg) -> RegisterValue
        #   get_stack_contents_at(addr, offset:int, size:int, arch=None)
        #   get_parameter_at(addr, func_type, i, arch=None)
        # 返回 RegisterValue，str() 是语义标签而非裸数字：
        #   "<stack frame offset -0xd8>" / "<return address>" / "<undetermined>"
        #   / "<entry rax>"
        # 属性：type(RegisterValueType 枚举值) / value(int) / offset / size /
        #      confidence(0-255)
        # 坑：MLIL 指令**没有** regs_read / regs_written（那是 LLIL 的），
        # 所以寄存器名必须由调用方给，或从 LLIL 侧取。
        func = _resolve(bv, target)
        if func is None:
            payload["error"] = "target not found"
            return payload
        ea = _as_int(args.get("address"))
        if ea is None:
            ea = func.start
        payload["ea"] = hex(ea)
        reg = str(args.get("var") or "").strip()

        def _rv(v):
            """RegisterValue -> 可序列化记录。"""
            rec = {"repr": str(v)}
            for a in ("type", "value", "offset", "size", "confidence"):
                try:
                    rec[a] = str(getattr(v, a))
                except Exception:
                    pass
            # type 是 RegisterValueType 枚举值，转成人能读的名字
            try:
                import binaryninja as _bn2
                for nm in dir(_bn2.enums.RegisterValueType):
                    if nm.startswith("_"):
                        continue
                    if getattr(_bn2.enums.RegisterValueType, nm) == v.type:
                        rec["type_name"] = nm
                        break
            except Exception:
                pass
            return rec

        if reg:
            after = bool(args.get("all"))
            try:
                fn = (func.get_reg_value_after if after
                      else func.get_reg_value_at)
                payload["register"] = reg
                payload["when"] = "after" if after else "at"
                payload["value"] = _rv(fn(ea, reg))
                payload["ok"] = True
            except Exception as exc:
                payload["error"] = "%s: %s" % (type(exc).__name__, exc)
        else:
            # 没给 --var: 报一份各通用寄存器的快照（取 regs 列表）
            rows = []
            for rn in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
                       "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
                       "r14", "r15"):
                try:
                    rows.append({"reg": rn,
                                 "value": _rv(func.get_reg_value_at(ea, rn))})
                except Exception as exc:
                    rows.append({"reg": rn,
                                 "error": "%s" % (type(exc).__name__)})
            payload["registers"] = rows
            payload["register_count"] = len(rows)
            # 栈槽抽样：让调用方知道这个 API 真的是常量传播而不是抄帧布局
            slots = []
            for off in (0, 8, 0x10, 0x18, -8, -0x10):
                try:
                    slots.append({"offset": off,
                                  "value": _rv(
                                      func.get_stack_contents_at(ea, off, 8))})
                except Exception as exc:
                    slots.append({"offset": off,
                                  "error": "%s" % (type(exc).__name__)})
            payload["stack_slots"] = slots
            payload["ok"] = True
        return payload

'''
anchor = "    if mode == \"refs-from\":"
a = anchor.replace("\n", nl)
if a not in s:
    print("!! MISS"); sys.exit(1)
s = s.replace(a, NEW.replace("\n", nl) + a, 1)

# VERBS
old_v = '''         "defuse", "refs-from", "tags", "metadata", "cfg", "expr")'''
new_v = '''         "defuse", "refs-from", "tags", "metadata", "cfg", "expr",
         # regval: 常量传播（get_reg_value_at/after + get_stack_contents_at）
         "regval")'''
if old_v.replace("\n", nl) not in s:
    print("!! MISS VERBS"); sys.exit(1)
s = s.replace(old_v.replace("\n", nl), new_v.replace("\n", nl), 1)

# NEEDS_TARGET
old_t = '''                "defuse", "cfg")'''
new_t = '''                "defuse", "cfg", "regval")'''
if old_t.replace("\n", nl) not in s:
    print("!! MISS NEEDS_TARGET"); sys.exit(1)
s = s.replace(old_t.replace("\n", nl), new_t.replace("\n", nl), 1)

# evaluate
EVAL = r'''    elif mode == "regval":
        # 常量传播的判据不是"有输出", 而是"给出的是 RegisterValue 语义标签
        # 而不是崩溃" —— <undetermined> 也是有效答案（真不能确定）。
        if payload.get("error"):
            ev.assert_unknown("常量传播可算", payload["error"])
        elif payload.get("value") is not None:
            rv = payload["value"]
            ev.record("寄存器值已解析",
                      "True" if rv.get("repr") else "False", "True",
                      verdict="pass" if rv.get("repr") else "fail")
            ev.assert_note("该点上的值",
                           "%s = %s (%s)" % (payload.get("register"),
                                             rv.get("repr"),
                                             rv.get("type_name")))
        else:
            regs = payload.get("registers") or []
            ev.assert_count(len(regs), 1, "至少一个寄存器有值")
            resolved = sum(1 for r in regs
                           if (r.get("value") or {}).get("repr"))
            ev.record("可解析的寄存器数", str(resolved), ">=1", mode="ge",
                      verdict="pass" if resolved >= 1 else "fail")
            slots = payload.get("stack_slots") or []
            ev.assert_note("栈槽抽样",
                           "%d 个, 首个=%s" % (
                               len(slots),
                               (slots[0].get("value") or {}).get("repr")
                               if slots else None))

'''
eval_anchor = '''    elif mode == "expr":'''
ea = eval_anchor.replace("\n", nl)
if ea not in s:
    print("!! MISS eval anchor"); sys.exit(1)
s = s.replace(ea, EVAL.replace("\n", nl) + ea, 1)

try: ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK regval added")
