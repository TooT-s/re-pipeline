import sys, os, json, time, importlib.util
spec = importlib.util.spec_from_file_location("jebb", r"C:/Users/20484/Documents/Default Project/ops/jeb-batch.py")
jb = importlib.util.module_from_spec(spec); spec.loader.exec_module(jb)
jeb_dir = jb.find_jeb_dir(); java = jb.find_java(jeb_dir)
workdir = jb._ascii_workdir()
script = jb._stage_script(workdir, r"C:/Users/20484/Documents/Default Project/ops/jebdriver/JebActionProbe.py", "JebActionProbe.py")
extra = {"JEB_VERB":"probe", "JEB_BINARY": r"C:/Users/20484/Documents/Default Project/17sui/clean.apk",
         "JEB_TARGET":"", "JEB_FILTER":"", "JEB_LIMIT":"0", "JEB_MINLEN":"4"}
run, out_path = jb._call_jeb(jeb_dir, java, script, r"C:/Users/20484/Documents/Default Project/17sui/clean.apk", 300, extra)
print("exit=", run.exit_code, "out=", out_path, "exists=", os.path.isfile(out_path))
raw = open(out_path, encoding="utf-8", errors="replace").read() if os.path.isfile(out_path) else ""
if not raw:
    print("STDOUT tail:\n", (run.stdout or "")[-2000:])
    print("STDERR tail:\n", (run.stderr or "")[-3000:])
else:
    try:
        d = json.loads(raw)
        for x in d: print(("OK  " if x["ok"] else "ERR "), x["cap"].ljust(26), str(x["detail"])[:200])
    except Exception as e:
        print("parse fail", e); print(raw[:3000])
