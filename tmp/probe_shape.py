import sys, os, io, json, inspect
sys.path.insert(0, r"D:\Lib\site-packages")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
from ida_domain import microcode as mc

def shape(cls):
    """用 getattr_static 严格区分 property / method / field"""
    r = {"property": [], "method": [], "other": []}
    for n in dir(cls):
        if n.startswith("_"): continue
        try:
            st = inspect.getattr_static(cls, n)
        except Exception:
            continue
        if isinstance(st, property): r["property"].append(n)
        elif isinstance(st, (staticmethod, classmethod)) or inspect.isfunction(st): r["method"].append(n)
        else: r["other"].append(n)
    return r

out = {}
for name in ("MicroOperand","MicroBlock","MicroInstruction","MicroBlockArray","MicroLocalVars","MicroGraph"):
    out[name] = shape(getattr(mc, name))
out["Microcode_static"] = shape(mc.Microcode)
for n in ("generate","generate_for_range","from_decompilation","get_text"):
    if hasattr(mc.Microcode, n):
        try: out["sig_"+n] = str(inspect.signature(getattr(mc.Microcode, n)))
        except Exception as e: out["sig_"+n] = "?"
# MicroMaturity / MicroOpcode / MicroOperandType 值
out["Maturity"] = {e.name: int(e) for e in mc.MicroMaturity}
out["OperandType"] = {e.name: int(e) for e in mc.MicroOperandType}
out["Opcode_jumps"] = {e.name: int(e) for e in mc.MicroOpcode if e.name.startswith("m_j")}
io.open("tmp/mcshape.json","w",encoding="utf-8").write(json.dumps(out,indent=2,ensure_ascii=False))
print("Microcode sigs:", json.dumps({k:v for k,v in out.items() if k.startswith("sig_")}, indent=2))
print("Maturity:", out["Maturity"])
print("OperandType:", out["OperandType"])
print("Jumps:", json.dumps(out["Opcode_jumps"]))
for name in ("MicroOperand","MicroBlock","MicroInstruction","MicroBlockArray"):
    print("\n##", name)
    print("  property:", ", ".join(out[name]["property"]))
    print("  method  :", ", ".join(out[name]["method"]))
