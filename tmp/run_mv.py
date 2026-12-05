import os, json, importlib.util
spec = importlib.util.spec_from_file_location("jebb", r"C:/Users/20484/Documents/Default Project/ops/jeb-batch.py")
jb = importlib.util.module_from_spec(spec); spec.loader.exec_module(jb)
jeb_dir = jb.find_jeb_dir(); java = jb.find_java(jeb_dir); workdir = jb._ascii_workdir()
BIN = r"C:/Users/20484/Documents/Default Project/17sui/clean.apk"
script = jb._stage_script(workdir, r"C:/Users/20484/Documents/Default Project/ops/jebdriver/JebMoveProbe.py", "JebMoveProbe.py")
run, out_path = jb._call_jeb(jeb_dir, java, script, BIN, 900,
    {"JEB_VERB":"probe","JEB_BINARY":BIN,"JEB_TARGET":"","JEB_FILTER":"","JEB_LIMIT":"0","JEB_MINLEN":"4"})
raw = open(out_path, encoding="utf-8", errors="replace").read() if os.path.isfile(out_path) else ""
print(raw if raw else ("ERR:" + (run.stderr or "")[-1500:]))
