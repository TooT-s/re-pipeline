# -*- coding: utf-8 -*-
"""直接构造 JebMcpServer 并调 dumpToolSpecs 拿官方完整 toolspec。"""
import subprocess, os, io
JAR = r"C:\Users\20484\Documents\Default Project\jeb\bin\app\jeb.jar"
JAVA = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\java.exe"
JAVAC = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\javac.exe"
SRCDIR = r"C:\Users\20484\Documents\Default Project\tmp\jebsrc"
CLS = r"C:\Users\20484\Documents\Default Project\tmp\jebcls"

src = r'''
import java.lang.reflect.*;
import java.util.*;

public class DumpSpec2 {
    public static void main(String[] a) throws Exception {
        Class<?> c = Class.forName("com.pnfsoftware.jeb.client.mcp.JebMcpServer");
        System.out.println("=== CONSTRUCTORS ===");
        for (Constructor<?> k : c.getDeclaredConstructors()) System.out.println("  " + k);
        System.out.println("=== STATIC dumpToolSpecs? ===");
        for (Method m : c.getDeclaredMethods()) {
            if (m.getName().toLowerCase().contains("dump")) System.out.println("  " + m + " static=" + Modifier.isStatic(m.getModifiers()));
        }
        // 尝试无参构造
        try {
            Constructor<?> k = c.getDeclaredConstructor();
            k.setAccessible(true);
            Object o = k.newInstance();
            System.out.println("constructed OK: " + o);
            Method dm = c.getDeclaredMethod("dumpToolSpecs", List.class, boolean.class);
            dm.setAccessible(true);
            List<String> lines = new ArrayList<>();
            dm.invoke(o, lines, true);
            System.out.println("=== TOOLSPEC DUMP (" + lines.size() + " lines) ===");
            for (String s : lines) System.out.println(s);
        } catch (Throwable t) {
            System.out.println("CTOR FAIL: " + t);
            Throwable cc = t.getCause(); while (cc != null) { System.out.println("  cause: " + cc); cc = cc.getCause(); }
        }
    }
}
'''
p = os.path.join(SRCDIR, "DumpSpec2.java")
io.open(p, "w", encoding="utf-8").write(src)
c1 = subprocess.run([JAVAC, "-encoding","UTF-8","-d",CLS,p], capture_output=True, timeout=180)
print("javac rc=", c1.returncode, c1.stderr.decode("utf-8","replace")[:1500])
if c1.returncode == 0:
    r = subprocess.run([JAVA,"-cp",JAR+";"+CLS,"-Djava.awt.headless=true","DumpSpec2"], capture_output=True, timeout=300)
    out = r.stdout.decode("utf-8","replace"); err = r.stderr.decode("utf-8","replace")[:4000]
    io.open(r"C:\Users\20484\Documents\Default Project\tmp\jeb_toolspec2.txt","w",encoding="utf-8").write(out+"\n[ERR]\n"+err)
    print(out[:8000]); print("[ERR]",err[:2000])
