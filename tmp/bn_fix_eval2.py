# -*- coding: utf-8 -*-
import io, ast, sys
P = r"ops\bn-batch.py"
s = io.open(P, "r", encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in s else "\n"
def rep(old, new, tag):
    global s
    o = old.replace("\n", nl); n = new.replace("\n", nl)
    if o not in s:
        print("!! MISS", tag); return False
    s = s.replace(o, n, 1); print("OK", tag); return True

ok = True
# 1) defuse: ge 比较只能吃纯数字, "3/3" 无法转 float
ok &= rep('''            ev.record("有定义变量数", "%d/%d" % (with_def, len(rows)), ">=1",
                      mode="ge",
                      verdict="pass" if with_def >= 1 else "fail")
            ev.record("有使用变量数", "%d/%d" % (with_use, len(rows)), "可为零",
                      mode="note")''',
'''            # ge 比较的 actual 必须是**纯数字** —— _compare 用
            # re.match(r"[-+]?\\d+", ...) 取前导数字再 float(), 传 "3/3"
            # 会解析失败导致恒 fail（实测第一轮就是这么红的）。
            ev.record("有定义变量数", str(with_def), ">=1", mode="ge",
                      verdict="pass" if with_def >= 1 else "fail")
            ev.assert_note("定义/使用分布",
                           "def=%d use=%d of %d" % (with_def, with_use,
                                                    len(rows)))''',
"defuse ge actual")

# 2) tags: add/func-add 不返回 tags 列表, 应按 action 分流判据
ok &= rep('''    elif mode == "tags":
        if payload.get("error"):
            ev.assert_unknown("标签系统可读写", payload["error"])
        else:
            op = (payload.get("tags") is not None)
            ev.record("标签表可读", str(op), "True",
                      verdict="pass" if op else "fail")
            if payload.get("added") is not None:
                ev.record("标签写入回读一致",
                          str(payload.get("read_back_ok")), "True",
                          verdict="pass" if payload.get("read_back_ok")
                          else "fail")''',
'''    elif mode == "tags":
        # action 分流: list/at 给 tags 列表; add/func-add 给 added+read_back_ok;
        # func-list 给 func_tags。旧写法一律查 payload["tags"] 非空,
        # 于是 add 成功(added=True, read_back_ok=True)也被判 fail。
        act = (payload.get("namespace") == "function")
        if payload.get("error"):
            ev.assert_unknown("标签系统可读写", payload["error"])
        elif payload.get("added") is not None:
            ev.record("标签写入已提交", str(payload.get("added")), "True",
                      verdict="pass" if payload.get("added") else "fail")
            ev.record("标签回读一致", str(payload.get("read_back_ok")), "True",
                      verdict="pass" if payload.get("read_back_ok")
                      else "fail")
            ev.assert_note("命名空间",
                           ("function" if act else "data")
                           + " / type=" + str(payload.get("tag_type")))
        else:
            lst = payload.get("func_tags") if act else payload.get("tags")
            ev.record("标签表可读", str(lst is not None), "True",
                      verdict="pass" if lst is not None else "fail")
            ev.assert_count(payload.get("tag_count") or 0, 0,
                            "标签数可读(可为 0)")''',
"tags action split")

if ok:
    try: ast.parse(s)
    except SyntaxError as e:
        print("!! SYNTAX", e); sys.exit(1)
    io.open(P, "w", encoding="utf-8", newline="").write(s)
    print("written")
sys.exit(0 if ok else 1)
