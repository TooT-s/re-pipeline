# -*- coding: utf-8 -*-
"""纠正上一轮的两处**过度断言**（这是我自己的 bug，不是 API 的）：

1. 我先前写「md.getNodeAt() 恒 null」—— 错了。
   实测 RecognitionOptions 的 pos=430: metadata_nodeAt_usable=True；
   而 pos=59/126 处为 null。真相是:
     两者都只在该偏移**正好落在某个节点的定义起点**时返回, 否则 null。
   closest/enclosing 负责向上走。四个 API 是**互补**关系, 不是谁坏谁好。

2. 判据要求 `at` 非空 —— 太严, 等于把"位置挑得不好"判成驱动失败。
   正确判据: at/closest/enclosing 至少一个非空（probe 才算真跑通）。
"""
import io

# ---- 1) 修 JadxProbe.java 的注释 ----
p = r"ops/jadxdriver/JadxProbe.java"
s = io.open(p, encoding="utf-8", newline="").read()
s = s.replace("\r\n", "\n")

OLD = '''     * 三个 API 的语义差别（2026-12-05 实测）：
     *   jadx.getJavaNodeAtPosition(ci, pos) —— **可靠**，返回该偏移处的定义节点
     *   jadx.getClosestJavaNode(ci, pos)    —— 向上找最近的，可以是 null
     *   jadx.getEnclosingNode(ci, pos)      —— 外层容器，可以是 null
     *   md.getNodeAt(pos)                   —— **恒 null，不要用**（不等价！）
     *   cls.getSourceLine(pos)              —— 需要调试行号表；被 strip 的 APK 恒 null
     *   md.getLineMapping()                 —— 同上，size 常为 0'''

NEW = '''     * 四个 API 的语义差别（2026-12-05 实测，**互补而非互斥**）：
     *   jadx.getJavaNodeAtPosition(ci, pos) —— 该偏移正好是定义起点时返回，否则 null
     *   md.getNodeAt(pos)                   —— 同样只在定义起点返回，否则 null
     *                                          （**先前我误判为"恒 null"，实测
     *                                           RecognitionOptions pos=430 返回 True**）
     *   jadx.getClosestJavaNode(ci, pos)    —— 向上找最近的节点，能兜住"非定义位置"
     *   jadx.getEnclosingNode(ci, pos)      —— 外层容器（类/方法），最宽松
     * 所以判据必须是「三者至少一个非空」，单看 `at` 会把"位置挑得不好"判成驱动坏。
     *   cls.getSourceLine(pos)              —— 需要调试行号表；被 strip 的 APK 恒 null
     *   md.getLineMapping()                 —— 同上，size 常为 0'''
assert OLD in s, "probe comment not found"
s = s.replace(OLD, NEW, 1)
io.open(p, "w", encoding="utf-8", newline="").write(s)
print("JadxProbe comment fixed")

# ---- 2) 修 jadx-batch.py 的判据 ----
p2 = r"ops/jadx-batch.py"
t = io.open(p2, encoding="utf-8", newline="").read()
t = t.replace("\r\n", "\n")

OLD2 = '''            ev.assert_count(payload.get("code_chars"), 1, "类代码已加载")
            ev.assert_nonempty(payload.get("context"), "偏移处有上下文")
            # **核心判据**: getJavaNodeAtPosition 必须给出节点。
            # 这条正是用来证伪 md.getNodeAt() 恒 null 的那个 bug。
            ev.assert_nonempty(payload.get("at"), "getJavaNodeAtPosition 返回节点")
            ev.assert_note("metadata_nodeAt 可用", payload.get("metadata_nodeAt_usable"))
            ev.assert_note("source_line", payload.get("source_line"))'''

NEW2 = '''            ev.assert_count(payload.get("code_chars"), 1, "类代码已加载")
            ev.assert_nonempty(payload.get("context"), "偏移处有上下文")
            # **核心判据**: at / closest / enclosing 三者**至少一个**非空。
            # 四者都只在该偏移正好落在节点定义处时才给值, 否则 null;
            # 单看 `at` 会把"位置挑得不好"误判成驱动失败（我先前就是这么错的）。
            node = payload.get("at") or payload.get("closest") or payload.get("enclosing")
            ev.assert_nonempty(node, "偏移能反查到某个节点")
            ev.assert_note("at", payload.get("at"))
            ev.assert_note("closest", payload.get("closest"))
            ev.assert_note("metadata_nodeAt 可用", payload.get("metadata_nodeAt_usable"))
            ev.assert_note("source_line", payload.get("source_line"))'''

assert OLD2 in t, "verdict not found"
t = t.replace(OLD2, NEW2, 1)
io.open(p2, "w", encoding="utf-8", newline="").write(t)
print("jadx-batch verdict fixed")
