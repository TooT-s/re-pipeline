# -*- coding: utf-8 -*-
import io, ast, sys

def patch(path, pairs):
    s = io.open(path, "r", encoding="utf-8", newline="").read()
    nl = "\r\n" if "\r\n" in s else "\n"
    for old, new in pairs:
        o = old.replace("\n", nl); n = new.replace("\n", nl)
        if o not in s:
            print("!! MISS %s :: %s" % (path, old.split("\n")[0][:60])); return False
        s = s.replace(o, n, 1)
    try: ast.parse(s)
    except SyntaxError as e:
        print("!! SYNTAX %s :: %s" % (path, e)); return False
    io.open(path, "w", encoding="utf-8", newline="").write(s)
    print("OK %s (%d edits)" % (path, len(pairs)))
    return True

# ---------- ① recli._compare: "ge" 容忍自由文本 ----------
ok = patch(r"ops\recli.py", [(
'''        if mode == "ge":
            # assert_count 把 expect 写成 ">=N"(给人看的形式), 而 float(">=1")
            # 抛 ValueError -> 恒 False。这个 bug 之前被 record() 的显式 verdict
            # 掩盖, 一旦加上"显式 pass 与比较矛盾即 fail"的守卫就会让所有
            # assert_count 都判 fail。这里剥掉前缀再比。
            e = str(expect).strip()
            if e.startswith(">="):
                e = e[2:].strip()
            elif e.startswith(">"):
                return float(observed) > float(e[1:].strip())
            return float(observed) >= float(e)''',
'''        if mode == "ge":
            # assert_count 把 expect 写成 ">=N"(给人看的形式), 而 float(">=1")
            # 抛 ValueError -> 恒 False。这个 bug 之前被 record() 的显式 verdict
            # 掩盖, 一旦加上"显式 pass 与比较矛盾即 fail"的守卫就会让所有
            # assert_count 都判 fail。这里剥掉前缀再比。
            #
            # 反驳审计 agent-23 追出第二层: 调用方还会写 ">=1 rules loaded"
            # 这类**带注释的自由文本**, 剥完前缀是 "1 rules loaded", float()
            # 仍然抛错被兜底成 False -> capa 解析出 812 条规则照样判 fail。
            # 所以这里改用正则只取前导数字, 后面的说明文字一律忽略。
            import re as _re
            e = str(expect).strip()
            op = ">="
            if e.startswith(">="):
                e = e[2:].strip()
            elif e.startswith(">"):
                op = ">"
                e = e[1:].strip()
            m = _re.match(r"[-+]?\\d+(?:\\.\\d+)?", e)
            if not m:
                return False
            bound = float(m.group(0))
            got = float(observed)
            return got > bound if op == ">" else got >= bound''')])

# ---------- ② cli_backends.selfcheck: 零证据不得报 consistent ----------
ok2 = patch(r"ops\cli_backends.py", [(
'''        # 双向都要一致: 注册表少声明(missing) 与 驱动多出未声明(extra) 都是漂移。
        # 旧实现漏了 extra_in_driver, 于是"驱动有 30 个动词但注册表只记 9 个"
        # 这样的严重不同步仍然报 consistent=True。
        entry["consistent"] = (not entry.get("missing_in_driver")
                               and not entry.get("extra_in_driver")
                               and not entry["flags_missing_in_driver"])''',
'''        # 双向都要一致: 注册表少声明(missing) 与 驱动多出未声明(extra) 都是漂移。
        # 旧实现漏了 extra_in_driver, 于是"驱动有 30 个动词但注册表只记 9 个"
        # 这样的严重不同步仍然报 consistent=True。
        #
        # 反驳审计 agent-23 追出第二层: 解析失败时 missing/extra 都被赋成 None,
        # 而 `not None` 为 True, 于是**零动词证据也报 consistent=True** —— 自证
        # 的假阳性原样保留。必须先要求 actual is not None 才谈一致。
        entry["consistent"] = (actual is not None
                               and not entry.get("missing_in_driver")
                               and not entry.get("extra_in_driver")
                               and not entry["flags_missing_in_driver"])''')])

# ---------- ③ triage-batch: 把注释从 expect 挪到 claim ----------
ok3 = patch(r"ops\triage-batch.py", [(
'''        ev.record("capa 给出了规则库版本", payload["rule_count"],
                  ">=1 rules loaded", mode="ge",
                  verdict="pass" if payload["rule_count"] >= 1 else "unknown")''',
'''        ev.record("capa 给出了规则库版本(rules loaded)", payload["rule_count"],
                  ">=1", mode="ge",
                  verdict="pass" if payload["rule_count"] >= 1 else "unknown")''')])

sys.exit(0 if (ok and ok2 and ok3) else 1)
