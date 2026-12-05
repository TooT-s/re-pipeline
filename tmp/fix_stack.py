# -*- coding: utf-8 -*-
"""stack_mcp 审计 F-01/F-02 修复。
   F-01: _looks_failed 对"所有后端都失败"的复合结果返回 False
         ({"jeb":{"ok":false}} -> 顶层没 ok 键, 也没 error 键)。
   F-02: _connect 里 initialize() 抛异常时 cm/session 已创建但 __aexit__ 不跑
         -> 每尝试泄漏一个孤儿进程。
"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\stack_mcp.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

# ── F-01 ──
old = '''    if not isinstance(doc, dict):
        return False
    if doc.get("ok") is False:
        return True
    return "error" in doc and "ok" not in doc'''
new = '''    if not isinstance(doc, dict):
        return False
    if doc.get("ok") is False:
        return True
    if doc.get("ok") is True:
        return False
    # 顶层既没有 ok 也没有 error —— 可能是按后端分组的复合结果
    # ({"jeb": {"ok": false}, "ida": {"ok": false}})。
    # 审计 F-01: 旧实现直接 `return "error" in doc and "ok" not in doc`,
    # 这种复合体顶层两个键都没有 -> False, 于是"每个后端都失败"被标成成功。
    # 判据: 值是 dict 且带 ok 键的条目里, 必须**至少有一个**成功;
    # 全部为 false 才算失败。非 dict 的值(耗时/说明字符串)忽略。
    sub = [v for v in doc.values() if isinstance(v, dict) and "ok" in v]
    if sub:
        return all(v.get("ok") is False for v in sub)
    return "error" in doc'''
assert old in s
s = s.replace(old, new, 1)

# ── F-02: _connect 失败时清理已建的 cm/session ──
old2 = '''        streams = await cm.__aenter__()
        read, write = streams[0], streams[1]'''
new2 = '''        # 审计 F-02: __aenter__ 成功之后、return 之前任何一步抛异常,
        # 旧实现会让 cm/session 既没进 __aexit__ 也没被 close -> 每次重试
        # 泄漏一个孤儿进程(stdio 形态下就是子进程永不退出)。
        # 这里自己兜住: 失败时把已建立的部分按相反顺序拆掉再抛。
        cm_entered = False
        session = None
        try:
            streams = await cm.__aenter__()
            cm_entered = True
            read, write = streams[0], streams[1]'''
assert old2 in s
s = s.replace(old2, new2, 1)

old3 = '''        await session.__aenter__()
        await session.initialize()
        log(f"{self.name}: session ready")
        return session, cm'''
new3 = '''            await session.__aenter__()
            await session.initialize()
        except BaseException:
            try:
                if session is not None:
                    await session.__aexit__(None, None, None)
            except Exception:                        # noqa: BLE001
                pass
            try:
                if cm_entered:
                    await cm.__aexit__(None, None, None)
            except Exception:                        # noqa: BLE001
                pass
            raise
        log(f"{self.name}: session ready")
        return session, cm'''
assert old3 in s
s = s.replace(old3, new3, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK crlf=%s" % crlf)
