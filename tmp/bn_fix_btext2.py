# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\bn-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
old = '''    try:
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
    return "".join(parts).strip()'''
new = '''    try:
        lines = b.disassembly_text
    except Exception:
        return ""
    if isinstance(lines, str):
        return lines
    parts = []
    try:
        for ln in list(lines)[:400]:
            # 实测(2026-12-04)类型是 List[DisassemblyTextLine], 不是
            # List[InstructionTextToken]。每行的 str() 形如
            # "<DisassemblyTextLine 0x140013154: push    rbp {__saved_rbp}>",
            # 真正可读文本在 .tokens(List[InstructionTextToken].text 拼接)。
            toks = getattr(ln, "tokens", None)
            if toks:
                parts.append("".join(str(getattr(t, "text", "") or "")
                                     for t in toks))
            else:
                parts.append(str(ln))
    except Exception:
        return ""
    return "\\n".join(parts).strip()'''
o = old.replace("\n", nl); n = new.replace("\n", nl)
if o not in s:
    print("!! MISS"); sys.exit(1)
s = s.replace(o, n, 1)
try: ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
