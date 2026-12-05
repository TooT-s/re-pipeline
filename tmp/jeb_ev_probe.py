# -*- coding: utf-8 -*-
"""探测 decompiler-events 的正确入口：谁有 getGlobalDecompilationEvents。"""
import subprocess, os, io
JAR = r"C:\Users\20484\Documents\Default Project\jeb\bin\app\jeb.jar"
JAVAC = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\javac.exe"
JAVA = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\java.exe"
SRC = r"C:\Users\20484\Documents\Default Project\tmp\jebsrc"
CLS = r"C:\Users\20484\Documents\Default Project\tmp\jebcls"

src = r'''
import java.lang.reflect.*;
import java.util.*;

public class EvProbe {
    static void dump(Class<?> c, String tag) {
        if (c == null) { System.out.println(tag + ": null"); return; }
        System.out.println("== " + tag + " = " + c.getName());
        for (Method m : c.getMethods()) {
            String n = m.getName();
            if (n.contains("Decompil") || n.contains("Event") || n.contains("decompil"))
                System.out.println("   " + m);
        }
    }
    public static void main(String[] a) throws Exception {
        // 1) IDecompiler 家族
        for (String cn : new String[]{
            "com.pnfsoftware.jeb.core.units.code.IDecompiler",
            "com.pnfsoftware.jeb.core.units.code.IDecompilerUnit",
            "com.pnfsoftware.jeb.core.units.code.ICodeUnit",
            "com.pnfsoftware.jeb.core.units.code.asm.decompiler.INativeDecompilerUnit",
            "com.pnfsoftware.jeb.core.units.code.asm.decompiler.INativeDecompiler",
            "com.pnfsoftware.jeb.core.units.code.asm.INativeCodeUnit",
            "com.pnfsoftware.jeb.core.units.code.java.IJavaCodeUnit"}) {
            try { dump(Class.forName(cn), cn.substring(cn.lastIndexOf('.')+1)); }
            catch (Throwable t) { System.out.println("== " + cn + " -> " + t); }
        }
        // 2) 谁声明了 getGlobalDecompilationEvents
        System.out.println("---- search whole jar for getGlobalDecompilationEvents ----");
    }
}
'''
p = os.path.join(SRC, "EvProbe.java")
io.open(p, "w", encoding="utf-8").write(src)
c1 = subprocess.run([JAVAC, "-encoding","UTF-8","-d",CLS,p], capture_output=True, timeout=180)
print("javac", c1.returncode, c1.stderr.decode("utf-8","replace")[:800])
if c1.returncode == 0:
    r = subprocess.run([JAVA,"-cp",JAR+";"+CLS,"-Djava.awt.headless=true","EvProbe"], capture_output=True, timeout=240)
    out = r.stdout.decode("utf-8","replace")
    io.open(r"C:\Users\20484\Documents\Default Project\tmp\jeb_ev_probe.txt","w",encoding="utf-8").write(out)
    print(out[:6000])
