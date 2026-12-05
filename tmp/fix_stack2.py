# -*- coding: utf-8 -*-
"""替换 _connect 的 whole 后半段, 结构安全地加 try/except 清理。"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\stack_mcp.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

# 撤销上一轮可能已经改坏的部分: 先恢复原样
broken = '''        streams = await cm.__aenter__()
        cm_entered = True
        read, write = streams[0], streams[1]'''
if broken in s:
    s = s.replace(broken, '''        streams = await cm.__aenter__()
        read, write = streams[0], streams[1]''', 1)
broken2 = '''        # 审计 F-02: __aenter__ 成功之后、return 之前任何一步抛异常,
        # 旧实现会让 cm/session 既没进 __aexit__ 也没被 close -> 每次重试
        # 泄漏一个孤儿进程(stdio 形态下就是子进程永不退出)。
        # 这里自己兜住: 失败时把已建立的部分按相反顺序拆掉再抛。
        cm_entered = False
        session = None
        try:
'''
if broken2 in s:
    s = s.replace(broken2, '', 1)

old = '''        streams = await cm.__aenter__()
        read, write = streams[0], streams[1]
        # read_timeout_seconds 必须在**SDK 侧**兜住, 光靠下面 _submit 的 fut.result
        # 超时只是不再等待, 那个 worker 线程会永久卡在读上 —— 队列里下一个
        # 请求就拿不到执行机会(审计 F-10)。留 10s 余量给上层友好报错。
        session = ClientSession(
            read, write,
            read_timeout_seconds=datetime.timedelta(seconds=max(5, self.spec["timeout"] - 10)))
        await session.__aenter__()
        await session.initialize()
        log(f"{self.name}: session ready")
        return session, cm'''
new = '''        # 审计 F-02: __aenter__ 成功之后、return 之前任何一步抛异常,
        # 旧实现会让 cm/session 既没进 __aexit__ 也没被 close -> 每次重试
        # 泄漏一个孤儿进程(stdio 形态下就是子进程永不退出)。
        # 自己兜住: 失败时把已建立的部分按相反顺序拆掉再原样抛。
        streams = await cm.__aenter__()
        entered_cm = True
        session = None
        try:
            read, write = streams[0], streams[1]
            # read_timeout_seconds 必须在**SDK 侧**兜住, 光靠下面 _submit 的 fut.result
            # 超时只是不再等待, 那个 worker 线程会永久卡在读上 —— 队列里下一个
            # 请求就拿不到执行机会(审计 F-10)。留 10s 余量给上层友好报错。
            session = ClientSession(
                read, write,
                read_timeout_seconds=datetime.timedelta(
                    seconds=max(5, self.spec["timeout"] - 10)))
            await session.__aenter__()
            await session.initialize()
        except BaseException:
            try:
                if session is not None:
                    await session.__aexit__(None, None, None)
            except Exception:                        # noqa: BLE001
                pass
            try:
                if entered_cm:
                    await cm.__aexit__(None, None, None)
            except Exception:                        # noqa: BLE001
                pass
            raise
        log(f"{self.name}: session ready")
        return session, cm'''
assert old in s, "connect body not found"
s = s.replace(old, new, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
