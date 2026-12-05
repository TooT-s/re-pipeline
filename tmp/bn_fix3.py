# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\bn-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
def rep(old, new, tag, cnt=1):
    global s
    o = old.replace("\n", nl); n = new.replace("\n", nl)
    if o not in s:
        print("!! MISS", tag); return False
    s = s.replace(o, n, cnt); print("OK", tag); return True

ok = True
# expr: target 就是表达式本身
ok &= rep(
'''        expr = str(args.get("text") or args.get("address") or target or "")''',
'''        # 位置参数 target 就是表达式本身（bn-batch 只有 binary/target 两个位置参数，
        # 没有单独的 expression 位），--text 可覆盖。
        expr = str(args.get("text") or target or "")''',
"expr source")

# metadata query 不存在是正常结果
ok &= rep(
'''            if op == "query":
                payload["value"] = str(bv.query_metadata(key))
                payload["exists"] = True''',
'''            if op == "query":
                # 实测: query_metadata 对不存在的 key 抛 KeyError（不是返回 None）。
                # 这是"不存在"的正常答复，不是失败 —— 归到 exists=False。
                try:
                    payload["value"] = str(bv.query_metadata(key))
                    payload["exists"] = True
                except KeyError:
                    payload["value"] = None
                    payload["exists"] = False''',
"metadata missing key")

if ok:
    try: ast.parse(s)
    except SyntaxError as e:
        print("!! SYNTAX", e); sys.exit(1)
    io.open(P, "w", encoding="utf-8", newline="").write(s)
    print("written")
sys.exit(0 if ok else 1)
