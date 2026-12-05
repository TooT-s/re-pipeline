# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\jebdriver\JebProbe.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
old = '''                            for e in evs:
                                try:
                                    tname = _ev_type_name(e)
                                    # getData() 才是载荷本体(DecryptedString 的明文、
                                    # DecryptedBytes 的字节、UnreflectedInvocation 的
                                    # 方法签名)。旧实现完全丢掉它, 只留 format() 的
                                    # 人读串 —— 那等于把反混淆情报降级成日志。
                                    data = None
                                    raw = None
                                    try:
                                        d = e.getData()
                                        if d is not None:
                                            raw = _cls(d)
                                            data = _ev_payload(d)
                                    except Exception:
                                        pass
                                    out.append({
                                        "type": tname,
                                        "text": _ascii_only(
                                            e.format(False, False))[:400],
                                        "address": _safe(e.getAddress()),
                                        "data": (None if data is None
                                                 else _ascii_only(data)[:400]),
                                        "data_class": raw,
                                    })
                                except Exception:
                                    pass
                                if limit and len(out) >= limit:
                                    break'''
new = '''                            for e in evs:
                                try:
                                    tname = _ev_type_name(e)
                                    addr = _safe(e.getAddress())
                                    data = None
                                    raw = None
                                    try:
                                        d = e.getData()
                                        if d is not None:
                                            raw = _cls(d)
                                            data = _ev_payload(d)
                                    except Exception:
                                        pass
                                    text = _ascii_only(
                                        e.format(False, False))[:400]
                                    # --filter 在这条路径上原本**完全没接** ——
                                    # `--filter DECRYPTED_BYTES` 会原样返回
                                    # DECRYPTED_STRING, 参数声明了却不生效。
                                    # 事件有四个可检索面(类型/宿主地址/明文/人读串),
                                    # 命中任一即保留。
                                    if rx is not None:
                                        hay = " ".join([
                                            tname or "", addr or "",
                                            text or "",
                                            _ascii_only(data or "")[:400],
                                        ])
                                        if not rx.search(hay):
                                            continue
                                    out.append({
                                        "type": tname,
                                        "text": text,
                                        "address": addr,
                                        "data": (None if data is None
                                                 else _ascii_only(data)[:400]),
                                        "data_class": raw,
                                    })
                                except Exception:
                                    pass
                                if limit and len(out) >= limit:
                                    break'''
o = old.replace("\n", nl); n = new.replace("\n", nl)
if o not in s:
    print("!! MISS"); sys.exit(1)
s = s.replace(o, n, 1)
try: ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK filter wired")
