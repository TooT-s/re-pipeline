import zipfile, re, io
JAR = r"jeb\bin\app\jeb.jar"
with zipfile.ZipFile(JAR) as z:
    names = [n[:-6].replace("/", ".") for n in z.namelist() if n.endswith(".class")]
for pat in (r"INativeCodeUnit", r"^.INTERMEDIATECODE|^\.INative",
            r"asm\.INative", r"IEGlobalContext|INativeDecompilerContext",
            r"\.IRoutineContext", r"NativeCodeUnit"):
    hits = sorted(n for n in names if re.search(pat, n))
    print("--- %s (%d)" % (pat, len(hits)))
    for h in hits[:20]: print("   ", h)
