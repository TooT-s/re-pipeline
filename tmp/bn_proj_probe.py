import binaryninja as b

out = {}
out["Project_methods"] = [m for m in dir(b.Project) if not m.startswith("_")]

# 有没有"列出所有项目"的入口
for cand in ("get_all_projects", "list_projects", "get_projects", "open_project"):
    out["Project_has_" + cand] = hasattr(b.Project, cand)

# 模块级有没有 Project 相关函数
out["module_Project_fns"] = [n for n in dir(b) if "roject" in n]

# 尝试真正列项目：BN 的项目发现靠 recent files / settings
try:
    from binaryninja import Settings
    st = Settings()
    keys = [k for k in st.keys() if "project" in k.lower()]
    out["settings_project_keys"] = keys[:20]
    for k in keys[:6]:
        try:
            out["set_" + k] = str(st.get_string(k) or st.get_string_list(k))[:200]
        except Exception as e:
            out["set_" + k] = "ERR " + type(e).__name__
except Exception as e:
    out["settings_err"] = "%s: %s" % (type(e).__name__, e)

# 复杂度真实字段名
fn = None
for f in bv.functions:
    if f.name == "memset":
        fn = f
        break
if fn:
    out["fn_attrs_compl"] = [a for a in dir(fn) if "compl" in a.lower()]
    try:
        out["mlil_basic_blocks"] = len(list(fn.mlil.basic_blocks))
    except Exception as e:
        out["mlil_basic_blocks"] = "ERR " + type(e).__name__

payload = out
