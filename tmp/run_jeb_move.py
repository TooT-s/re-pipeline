import os, json, traceback, importlib.util
spec = importlib.util.spec_from_file_location("jebb", r"C:/Users/20484/Documents/Default Project/ops/jeb-batch.py")
jb = importlib.util.module_from_spec(spec); spec.loader.exec_module(jb)
jeb_dir = jb.find_jeb_dir(); java = jb.find_java(jeb_dir); workdir = jb._ascii_workdir()
BIN = r"C:/Users/20484/Documents/Default Project/17sui/clean.apk"
script = jb._stage_script(workdir, jb.PROBE_SCRIPT, "JebProbe.py")
TGT = 'La/x;->a:Ljava/lang/String;'
env = {"JEB_VERB":"move-to-package","JEB_BINARY":BIN,"JEB_TARGET":TGT,
       "JEB_FILTER":"__mvtest__","JEB_LIMIT":"0","JEB_MINLEN":"4"}
run, out_path = jb._call_jeb(jeb_dir, java, script, BIN, 900, env)
print("exit=", run.exit_code, "exists=", os.path.isfile(out_path))
raw = open(out_path, encoding="utf-8", errors="replace").read() if os.path.isfile(out_path) else ""
print(raw[:1500] if raw else ("STDERR:" + (run.stderr or "")[-2500:]))
