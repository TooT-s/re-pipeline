# 阳性对照：这段代码就是 triage-batch 修前的形态
def bug(run):
    tail = (run.stderr or "")[-800:]
    if "properly formatted capa rules" in tail:
        return "rule_set"
    base = (run.stderr or "")[-800:]
    if base.find("does not exist or cannot be accessed") >= 0:
        return "rule_set"
    return "sample"

def ok(run):
    full = run.stderr or ""
    tail = full[-800:]              # 只作展示
    if "properly formatted capa rules" in full:
        return "rule_set"
    return "sample"
