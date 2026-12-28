"""阴性对照：故意失败的测试，用来证明 required checks 真的拦住合并。

用途（一次性）：分支 `ci/protect-negative` 的 PR 必须因为 `构建 + pytest` 红而被
GitHub 拒绝合并。测完即关闭该 PR 并删除分支，本文件不进 master。

不要"修好"这个测试来让闸门变绿 —— 它红了才有意义。
"""


def test_deliberate_failure_blocks_merge() -> None:
    assert False, "阴性对照：这条断言故意失败，用来验证分支保护的 required checks"
