import io

P = "ops/bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()

start = s.index('        try:\n            raw = func.stack_layout')
end = s.index('        try:\n            sa = func.stack_adjustment')
old = s[start:end]

new = '''        try:
            raw = func.stack_layout
            # 真实语义（实测 notepad.exe/memset）：`Function.stack_layout`
            # 是 **Variable 列表** —— 即栈上的局部变量，不是
            # offset -> type 的映射。元素 repr 形如
            #   <var void* const __return_addr>
            # 所以既不能 .items()（AttributeError: 'list' object has no
            # attribute 'items'），也不能把元素当 (offset, type) 二元组拆。
            layout = []
            elems = raw if isinstance(raw, (list, tuple)) else (
                list(raw.values()) if isinstance(raw, dict) else [])
            for el in elems:
                row = {"repr": repr(el)[:200], "cls": type(el).__name__}
                for attr in ("name", "type", "storage", "source_type"):
                    try:
                        row[attr] = str(getattr(el, attr))
                    except Exception:
                        pass
                layout.append(row)
            payload["stack_layout"] = layout
            payload["slot_count"] = len(layout)
            payload["stack_layout_kind"] = type(raw).__name__
        except Exception as exc:
            payload["error"] = "stack_layout: %s: %s" % (type(exc).__name__, exc)

        # 栈变量之外，把 MLIL 里真实参与运算的变量也列出来（含参数别名与
        # 寄存器视图），这才是"这个函数的栈/寄存器布局"的可用形态。
        try:
            mv = []
            for v in func.mlil.vars:
                row = {"name": None, "type": None, "storage": None}
                for attr in ("name", "type", "storage"):
                    try:
                        row[attr] = str(getattr(v, attr))
                    except Exception:
                        pass
                mv.append(row)
            payload["mlil_vars"] = mv[:200]
            payload["mlil_var_count"] = len(mv)
        except Exception as exc:
            payload["mlil_vars_error"] = "%s: %s" % (type(exc).__name__, exc)

        try:
            payload["params"] = [{"name": str(p.name), "type": str(p.type)}
                                 for p in func.parameter_vars]
        except Exception:
            pass

'''

s = s[:start] + new + s[end:]

io.open(P, "w", encoding="utf-8", newline="").write(s)
print("ok lines:", s.count("\n") + 1)
