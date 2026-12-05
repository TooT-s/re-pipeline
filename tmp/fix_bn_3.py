import io

P = "ops/bn-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()

# func.stack_layout 在 memset 上是 list（不是 dict），与 bv.segments 同类。
# 统一用 _pairs，并且对 list 元素本身也要能取 offset。
old = '''        try:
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
new = '''        try:
            raw = func.stack_layout
            # 坑1: 形状不稳 —— memset 上是 list，别处可能是 dict，
            #      对它直接 .items() 会 AttributeError: 'list' object
            #      has no attribute 'items'。统一走 _pairs。
            # 坑2: key 是 OffsetWithConfidence 不是 int，
            #      json.dumps 会 TypeError: Object of type
            #      OffsetWithConfidence is not JSON serializable。
            layout = []
            if isinstance(raw, dict):
                pairs = list(raw.items())
            elif isinstance(raw, (list, tuple)):
                # list 元素本身就是 (offset, type) 二元组时按对拆；
                # 若是纯 offset 列表，就单列 offset。
                pairs = []
                for el in raw:
                    if isinstance(el, (list, tuple)) and len(el) == 2:
                        pairs.append((el[0], el[1]))
                    else:
                        pairs.append((el, None))
            else:
                pairs = []
            for k, v in pairs:
                try:
                    off = int(k)
                except Exception:
                    off = None
                layout.append({"offset": off,
                               "offset_raw": str(k),
                               "type": str(v)})
            payload["stack_layout"] = layout
            payload["slot_count"] = len(layout)
            payload["stack_layout_kind"] = type(raw).__name__
        except Exception as exc:
            payload["error"] = "stack_layout: %s: %s" % (type(exc).__name__, exc)'''
assert old in s, "stack_layout block not found"
s = s.replace(old, new, 1)

io.open(P, "w", encoding="utf-8", newline="").write(s)
print("ok lines:", s.count("\n") + 1)
