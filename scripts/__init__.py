"""流水线从业者脚本包。

为什么这个文件必须存在（不是形式主义）：

  mutmut（层 5 变异测试）通过 `sys.settrace` 记录「哪些源码行被测试执行到了」，
  记录的键是**模块的导入路径**。它按文件路径推断出期望的键是
  `scripts.lang_check.x_main` 这一族；而测试若能以裸模块名 `lang_check` 导入
  （靠 `sys.path.insert(0, 'scripts')`），记录的键就变成
  `lang_check.x_main`——两者永不匹配，mutmut 直接停机：

      Stopping early, because tests recorded trampoline hits but none match any
      mutant key. It looks like tests import the source under a different module
      path than mutmut sees from the file path.

  2026-12-23 实测原文即上面这段。有了本文件，测试可以写
  `from scripts import lang_check`，键变成 `scripts.lang_check.*`，两侧对齐。

**不影响直接执行**：`python scripts/lang_check.py` 这类用法仍走 `__main__`，
包语义只在被 import 时生效，所以 hook 与 pre-commit 的调用方式一个字都不用改。
"""
