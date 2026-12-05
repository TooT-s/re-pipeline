# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\bn-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
old = '''                        "text": (b.disassembly_text
                                 if isinstance(getattr(b, "disassembly_text",
                                                       None), str) else "")[:200],'''
new = '''                        # 实测(2026-12-04): BasicBlock.disassembly_text 是
                        # List[InstructionTextToken], 不是 str —— 旧的
                        # isinstance(...,str) 判断恒假, text 字段永远为空。
                        # 每个 token 有 .text, 拼起来才是可读反汇编。
                        "text": _bb_text(b)[:300],'''
o = old.replace("\n", nl); n = new.replace("\n", nl)
if o not in s:
    print("!! MISS text"); sys.exit(1)
s = s.replace(o, n, 1)

helper = '''def _bb_text(b):
    """BasicBlock 的反汇编文本。

    disassembly_text 是 List[InstructionTextToken]（实测类型），每个 token 有
    .text 与 .type。直接 str() 会得到 `[<InstructionTextToken: ...>, ...]`，
    所以按 token 拼。异常时退回 hex(start)。
    """
    try:
        toks = b.disassembly_text
    except Exception:
        return ""
    if isinstance(toks, str):
        return toks
    parts = []
    try:
        for t in list(toks)[:400]:
            parts.append(str(getattr(t, "text", "") or ""))
    except Exception:
        return ""
    return "".join(parts).strip()


'''
anchor = "def _hlil_ok(func):"
a = anchor.replace("\n", nl)
if a not in s:
    print("!! MISS helper anchor"); sys.exit(1)
s = s.replace(a, helper.replace("\n", nl) + a, 1)
try: ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK _bb_text")
