# -*- coding: utf-8 -*-
import io, ast, sys

P = r"ops\jebdriver\JebProbe.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
def rep(old, new, tag):
    global s
    o = old.replace("\n", nl); n = new.replace("\n", nl)
    if o not in s:
        print("!! MISS", tag); return False
    s = s.replace(o, n, 1); print("OK", tag); return True

ok = True

# ①+② decompiler-events: DEX 能力边界 + 保留 getData() 载荷 + 分类型格式化
ok &= rep(
'''                    elif verb == "decompiler-events":
                        dec = _get_decompiler(cu)
                        if dec is None:
                            raise ValueError(u"没有可用的 decompiler")
                        p["decompiler_class"] = _cls(dec)
                        evs = dec.getGlobalDecompilationEvents() or []
                        out = []
                        for i in range(len(evs)):
                            try:
                                e = evs[i]
                                out.append({
                                    "type": _safe(e.getType().toString()),
                                    "text": _ascii_only(e.format(False, False))[:400],
                                    "address": _safe(e.getAddress()),
                                })
                            except Exception:
                                pass
                            if limit and len(out) >= limit:
                                break
                        p["count"] = len(out)
                        p["events"] = out
                        p["ok"] = True''',
'''                    elif verb == "decompiler-events":
                        dec = _get_decompiler(cu)
                        if dec is None:
                            raise ValueError(u"没有可用的 decompiler")
                        p["decompiler_class"] = _cls(dec)
                        # 能力边界: getGlobalDecompilationEvents 只在
                        # IDexDecompilerUnit (Android DEX) 上声明 —— 全 jar 6707
                        # 个 class 里只有 JebMcpServer / IDexDecompilerUnit /
                        # dexdec.OI 三处引用。对 PE/ELF 必须判 not-applicable,
                        # 而不是让 getattr 抛 AttributeError 把整个动词打成崩溃。
                        if not _has_attr(dec, "getGlobalDecompilationEvents"):
                            p["applicable"] = False
                            p["reason"] = (u"decompiler-events 仅对 DEX 反编译器"
                                           u"(IDexDecompilerUnit) 有效；当前是 %s"
                                           % _cls(dec))
                            p["count"] = 0
                            p["events"] = []
                            p["ok"] = True
                        else:
                            p["applicable"] = True
                            evs = dec.getGlobalDecompilationEvents() or []
                            out = []
                            for i in range(len(evs)):
                                try:
                                    e = evs[i]
                                    tname = _safe(e.getType().toString())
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
                                            if isinstance(d, str):
                                                data = d
                                            else:
                                                # byte[] -> hex, 其余走 toString
                                                try:
                                                    data = bytes(
                                                        (b & 0xFF) for b in d
                                                    ).hex()
                                                except Exception:
                                                    data = _safe(d)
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
                                    break
                            p["count"] = len(out)
                            p["events"] = out
                            p["ok"] = True''',
"decompiler-events: capability boundary + getData payload")

# ③ analysis: 同样加能力边界
ok &= rep(
'''                    elif verb == "analysis":
                        dec = _get_decompiler(cu)
                        if dec is None:
                            raise ValueError(u"没有可用的 decompiler")
                        dctx = DecompilationContext(''',
'''                    elif verb == "analysis":
                        dec = _get_decompiler(cu)
                        if dec is None:
                            raise ValueError(u"没有可用的 decompiler")
                        if not _has_attr(dec, "getGlobalDecompilationEvents"):
                            p["applicable"] = False
                            p["reason"] = (u"analysis 需要 DEX 反编译器"
                                           u"(IDexDecompilerUnit)；当前是 %s"
                                           % _cls(dec))
                            p["ok"] = True
                            limit = 0
                        dctx = DecompilationContext(''',
"analysis: capability boundary")

if ok:
    try:
        ast.parse(s)
    except SyntaxError as e:
        print("!! SYNTAX", e); sys.exit(1)
    io.open(P, "w", encoding="utf-8", newline="").write(s)
    print("written", P)
sys.exit(0 if ok else 1)
