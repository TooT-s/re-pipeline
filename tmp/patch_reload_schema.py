# -*- coding: utf-8 -*-
"""更新 stack_reload 的 schema 与描述，使其反映 exec/exit 双模式的真实边界。"""
import io
import sys

PATH = r"C:\Users\20484\Documents\Default Project\ops\stack_mcp.py"

OLD_DESC = '''        description=(
            "热加载 stack_mcp 自身（L3 层）。改完 ops/stack_mcp.py 后调用它即可生效，"
            "不必重启 DSH。实现是**先回包、再 os.execv 自替换**，所以本次调用不会丢；"
            "exec 后 stdio 会话由客户端保活，无需重新 initialize（实测 pid 变化、"
            "后续调用正常应答）。"
        ),'''

NEW_DESC = '''        description=(
            "热加载 stack_mcp 自身（L3 层，即注册表/驱动之外的那一层）。"
            "改完 ops/stack_mcp.py 后调用它即可生效。先回包再动作，所以**本次调用"
            "不会丢**。Windows 上 os.execv 会让宿主管道失效（新镜像起来了但父进程"
            "再写 stdin 报 EINVAL），故 auto 在 Windows 选 exit：干净退出、由宿主"
            "下次调用时重生；代价是要重新 initialize。POSIX 上 auto 选 exec，"
            "会话保留。"
        ),'''

OLD_PROPS = '''            "properties": {
                "dry_run": {
                    "type": "boolean",
                    "description": "只报告将做什么，不真重载（默认 false）",
                },
            },'''

NEW_PROPS = '''            "properties": {
                "dry_run": {
                    "type": "boolean",
                    "description": "只报告将做什么，不真重载（默认 false）",
                },
                "mode": {
                    "type": "string",
                    "enum": ["auto", "exec", "exit"],
                    "description": (
                        "auto 在 Windows 选 exit、其它平台选 exec。"
                        "exec 原地替换（POSIX 会话保留；Windows 会弄断管道）；"
                        "exit 干净退出由宿主重生。"
                    ),
                },
                "force": {
                    "type": "boolean",
                    "description": "有常驻 stdio 会话时仍强制重载（它们会被丢弃）",
                },
            },'''


def main():
    s = io.open(PATH, encoding="utf-8", newline="").read().replace("\r\n", "\n")
    n = 0
    if OLD_DESC in s:
        s = s.replace(OLD_DESC, NEW_DESC)
        n += 1
        print("desc updated")
    else:
        print("WARN desc block not matched")
    if OLD_PROPS in s:
        s = s.replace(OLD_PROPS, NEW_PROPS)
        n += 1
        print("props updated")
    else:
        print("WARN props block not matched")
    io.open(PATH, "w", encoding="utf-8", newline="").write(s)
    print("done, %d block(s)" % n)
    return 0 if n == 2 else 1


if __name__ == "__main__":
    sys.exit(main())
