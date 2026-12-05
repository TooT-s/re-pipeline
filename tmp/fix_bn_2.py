import io

P = "ops/bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()

# ── 1) NEEDS_TARGET：这 6 个写侧 verb 的地址在 items 里，不该在 CLI 层强制 ──
old = '''NEEDS_TARGET = ("decompile", "ssa", "mlil", "report", "xrefs", "callers", "callees",
                "comment", "symbol", "type-edit", "variable", "section", "data-edit",
                "mem-read", "stack-layout", "complexity", "calling-conv", "prototype")'''
new = '''# 只有"必须给一个函数/地址才能开工"的 verb 在这里。
# 写侧那 6 个（comment/symbol/type-edit/section/data-edit/calling-conv）的地址
# 在 --filter 的 JSON items 里逐条给，且都支持 op=list（完全不需要 target），
# 所以不能列进来 —— 列进来会让 `bn-batch.py section notepad.exe` 直接被
# CLI 拦下（实测 "section 需要 <name|0xaddr>"）。
NEEDS_TARGET = ("decompile", "ssa", "mlil", "report", "xrefs", "callers", "callees",
                "variable", "mem-read", "stack-layout", "complexity", "prototype")'''
assert old in s, "NEEDS_TARGET not found"
s = s.replace(old, new, 1)

# ── 2) stack-layout：OffsetWithConfidence 不可 JSON 序列化 ──
old2 = '''        try:
            layout = []
            for k, v in func.stack_layout.items():
                layout.append({"offset": k, "type": str(v)})
            payload["stack_layout"] = layout
            payload["slot_count"] = len(layout)
        except Exception as exc:
            payload["error"] = "stack_layout: %s: %s" % (type(exc).__name__, exc)'''
new2 = '''        try:
            layout = []
            for k, v in func.stack_layout.items():
                # 坑：key 是 OffsetWithConfidence，不是 int —— 直接塞进
                # json.dumps 会 TypeError: Object of type
                # OffsetWithConfidence is not JSON serializable。
                # 转成 int() 再存，原始 repr 另放 off_raw 备查。
                try:
                    off = int(k)
                except Exception:
                    off = None
                layout.append({"offset": off,
                               "offset_raw": str(k),
                               "type": str(v)})
            payload["stack_layout"] = layout
            payload["slot_count"] = len(layout)
        except Exception as exc:
            payload["error"] = "stack_layout: %s: %s" % (type(exc).__name__, exc)'''
assert old2 in s, "stack_layout not found"
s = s.replace(old2, new2, 1)

# ── 3) stack_adjustment 也可能是非 int ──
old3 = '''        try:
            payload["stack_adjustment"] = func.stack_adjustment
        except Exception:
            pass
        return payload'''
new3 = '''        try:
            sa = func.stack_adjustment
            payload["stack_adjustment"] = int(sa)
        except Exception:
            try:
                payload["stack_adjustment"] = str(func.stack_adjustment)
            except Exception:
                pass
        return payload'''
if old3 in s:
    s = s.replace(old3, new3, 1)

io.open(P, "w", encoding="utf-8", newline="").write(s)
print("ok lines:", s.count("\n") + 1)
