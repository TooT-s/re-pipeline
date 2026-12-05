# -*- coding: utf-8 -*-
import subprocess, os, io, glob
JEB = r"C:\Users\20484\Documents\Default Project\jeb"
JAR = JEB + r"\bin\app\jeb.jar"
JAVA = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\java.exe"
JAVAC = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\javac.exe"
SRCDIR = r"C:\Users\20484\Documents\Default Project\tmp\jebsrc"
CLS = r"C:\Users\20484\Documents\Default Project\tmp\jebcls"
os.makedirs(SRCDIR, exist_ok=True); os.makedirs(CLS, exist_ok=True)

src = r'''
import java.lang.reflect.*;
import java.util.*;

public class DumpSpec {
    public static void main(String[] a) throws Exception {
        Class<?> c = Class.forName("com.pnfsoftware.jeb.client.mcp.JebMcpServer");
        System.out.println("METHODS:");
        for (Method m : c.getDeclaredMethods()) System.out.println("  " + m);
        System.out.println("FIELDS:");
        for (Field f : c.getDeclaredFields()) System.out.println("  " + f);
        Class<?> te = Class.forName("com.pnfsoftware.jeb.client.mcp.JebMcpServer$Tool");
        Object[] vs = te.getEnumConstants();
        System.out.println("TOOL enum: " + (vs == null ? "null" : String.valueOf(vs.length)));
    }
}
'''
p = os.path.join(SRCDIR, "DumpSpec.java")
io.open(p, "w", encoding="utf-8").write(src)

c1 = subprocess.run([JAVAC, "-encoding", "UTF-8", "-d", CLS, p], capture_output=True, timeout=180)
print("javac rc=", c1.returncode, c1.stderr.decode("utf-8","replace")[:2000])
if c1.returncode == 0:
    r = subprocess.run([JAVA, "-cp", JAR + ";" + CLS, "-Djava.awt.headless=true", "DumpSpec"],
                       capture_output=True, timeout=240)
    out = r.stdout.decode("utf-8", "replace")
    err = r.stderr.decode("utf-8", "replace")[:3000]
    io.open(r"C:\Users\20484\Documents\Default Project\tmp\jeb_toolspec.txt", "w", encoding="utf-8").write(out + "\n[ERR]\n" + err)
    print(out[:5000])
    print("[ERR]", err[:1500])
