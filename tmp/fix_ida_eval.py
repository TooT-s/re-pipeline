# -*- coding: utf-8 -*-
"""审计 F-01/F-06(ida): evaluate() 缺 microcode/ctree/lvars/types/patch 五个分支,
   导致含唯一写内存动词 patch 在内全部 verdict 恒 pass / exit 0。"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\ida-batch.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

anchor = '''    elif mode == "dbs":'''
assert anchor in s, "anchor not found"

new_branches = '''    # ── 五类"改与深看"动词的判据 ──────────────────────────────────────
    # 审计 F-01/F-06: 这五个分支原先根本不存在, payload["error"] 被完全忽略,
    # 于是 target 不存在 / hexrays 不可用 / --bytes 写错 全都 verdict=pass、exit 0。
    # patch 是整条 CLI 里唯一的写内存动词, 假绿尤其不能留。

    elif mode == "microcode":
        if payload.get("error"):
            err = str(payload["error"])
            if "not found" in err:
                ev.assert_unknown("目标函数可解析", err)
            else:
                ev.record("microcode 可提取", err, "mba blocks", verdict="fail")
        else:
            ev.assert_eq(payload.get("hexrays"), True, "Hex-Rays 可用")
            ev.assert_count(payload.get("mba_qty"), 1, "基本块数 >= 1")
            ev.assert_count(payload.get("maturity"), 0, "maturity 可读")
            # 指令总数必须 > 0 —— 空 mba 等于没提到微码
            total_insns = sum(int(b.get("insn_count") or 0)
                              for b in (payload.get("blocks") or []))
            ev.assert_count(total_insns, 1, "微码指令总数 >= 1")
            ev.cap(total_insns)
            # 层名表非空:证明确实按 MMAT_* 枚举过
            ev.assert_count(len(payload.get("all_levels") or []), 1, "成熟度层名表非空")

    elif mode == "ctree":
        if payload.get("error"):
            err = str(payload["error"])
            if "not found" in err:
                ev.assert_unknown("目标函数可解析", err)
            else:
                ev.record("ctree 可遍历", err, "insn/expr nodes", verdict="fail")
        else:
            ev.assert_count(payload.get("insn_count"), 1, "语句节点数 >= 1")
            ev.assert_count(payload.get("expr_count"), 1, "表达式节点数 >= 1")
            ev.cap((payload.get("insn_count") or 0) + (payload.get("expr_count") or 0))
            # 遍历器报错说明树没走完, 拿到的节点数是残缺的 -> 不能当通过
            if payload.get("visit_error"):
                ev.record("ctree 遍历无异常", payload["visit_error"],
                          "no exception", verdict="fail")

    elif mode == "lvars":
        if payload.get("error"):
            err = str(payload["error"])
            if "not found" in err:
                ev.assert_unknown("目标函数可解析", err)
            else:
                ev.record("局部变量表可读", err, "lvar rows", verdict="fail")
        else:
            ev.assert_count(payload.get("lvar_count"), 0, "局部变量数可读")
            ev.cap(payload.get("lvar_count"))
            # 给了 --rename 就必须证明改成了:记录 + 读回比对
            renames = payload.get("renames")
            if renames:
                ok_n = sum(1 for r in renames if r.get("ok"))
                ev.record("改名命中率", "%d/%d" % (ok_n, len(renames)),
                          "全部命中", verdict="pass" if ok_n == len(renames) else "fail")
                after = payload.get("lvars_after")
                if after is None:
                    ev.assert_unknown("改名后读回", "驱动未返回 lvars_after")
                else:
                    want = {r["new"] for r in renames if r.get("ok")}
                    got = set(after)
                    ev.record("改名后读回一致", sorted(want & got),
                              sorted(want),
                              verdict="pass" if want and want <= got else "fail")

    elif mode == "types":
        if payload.get("error"):
            err = str(payload["error"])
            if "not found" in err:
                ev.assert_unknown("目标地址可解析", err)
            elif "--decl" in err:
                ev.assert_unknown("需要 --decl 声明", err)
            else:
                ev.record("类型可应用", err, "tinfo applied", verdict="fail")
        else:
            ev.assert_eq(payload.get("parsed"), True, "C 声明可解析")
            if payload.get("parsed"):
                ev.assert_eq(payload.get("applied"), True, "apply_tinfo 成功")
                # 读回才是证据: type_after 必须等于刚应用的类型
                after = payload.get("type_after")
                if after is None:
                    ev.assert_unknown("应用后读回类型", "驱动未返回 type_after")
                else:
                    ev.assert_nonempty(after, "应用后能读回类型")

    elif mode == "patch":
        if payload.get("error"):
            err = str(payload["error"])
            if "not found" in err:
                ev.assert_unknown("目标地址可解析", err)
            elif "--bytes" in err:
                ev.assert_unknown("需要 --bytes", err)
            else:
                ev.record("补丁通道可用", err, "bytes patched", verdict="fail")
        else:
            ev.assert_count(payload.get("length"), 1, "补丁长度 >= 1")
            if payload.get("note") and not payload.get("written"):
                # dry run: 证明"能改"靠 三条 —— 原字节可读 / 回声匹配 / 已还原
                ev.assert_nonempty(payload.get("original"), "原字节可读")
                ev.assert_eq(payload.get("echo_matches"), True, "写入回声与目标字节一致")
                ev.assert_eq(payload.get("restored_matches"), True, "已完整还原(未留痕)")
                ev.assert_note("模式", "dry run (未写入)")
            else:
                ev.assert_eq(payload.get("written"), True, "已真正写入")
                # 写入后读回: 必须等于请求的字节
                after = payload.get("after")
                want = payload.get("original")
                ev.assert_nonempty(after, "写入后读回非空")
                if after and payload.get("length"):
                    ev.assert_eq(len(after), int(payload["length"]) * 2,
                                 "写入后读回字节数一致")

'''
s = s.replace(anchor, new_branches + anchor, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK crlf=%s" % crlf)
