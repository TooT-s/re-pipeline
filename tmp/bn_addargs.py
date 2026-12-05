# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\bn-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
old = '''    ap.add_argument("--script-arg", action="append", default=[], metavar="K=V")
    args = ap.parse_args(argv)'''
new = '''    ap.add_argument("--script-arg", action="append", default=[], metavar="K=V")
    # ── 6 个新动词的入参 ──
    # defuse 用 --var 指定变量名、--ssa 切 SSA 形、--il 选 MLIL/HLIL、--all 列全部
    # tags/metadata 用 --action 选动作、--name 给标签类型/元数据键
    # refs-from/tags/expr 用 --address 给地址（expr 的表达式走位置参数 target）
    ap.add_argument("--var", default="", help="defuse: 变量名")
    ap.add_argument("--ssa", action="store_true", help="defuse: 用 SSA 形")
    ap.add_argument("--il", default="mlil", help="defuse/cfg: mlil|hlil|normal")
    ap.add_argument("--all", action="store_true", help="defuse: 列出全部变量")
    ap.add_argument("--action", default="", help="tags/metadata: 动作")
    ap.add_argument("--name", default="", help="tags: 标签类型; metadata: 键名")
    ap.add_argument("--address", default="", help="refs-from/tags: 地址")
    ap.add_argument("--text", default="", help="metadata store: 值; expr: 表达式")
    args = ap.parse_args(argv)'''
o = old.replace("\n", nl); n = new.replace("\n", nl)
if o not in s:
    print("!! MISS"); sys.exit(1)
s = s.replace(o, n, 1)
try: ast.parse(s)
except SyntaxError as e:
    print("!! SYNTAX", e); sys.exit(1)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK args added")
