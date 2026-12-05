# -*- coding: utf-8 -*-
"""先 decompileAllClasses 再取 events，验证 DexDecompilerEvent 真会被填充。"""
import subprocess, os, io
JAR = r"C:\Users\20484\Documents\Default Project\jeb\bin\app\jeb.jar"
JAVA = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\java.exe"
JAVAC = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\javac.exe"
SRC = r"C:\Users\20484\Documents\Default Project\tmp\jebsrc"
CLS = r"C:\Users\20484\Documents\Default Project\tmp\jebcls"

src = r'''
import java.lang.reflect.*;
import java.util.*;

public class EvProbe2 {
    public static void main(String[] a) throws Exception {
        Class<?> c = Class.forName("com.pnfsoftware.jeb.core.units.code.android.IDexDecompilerUnit");
        System.out.println("== IDexDecompilerUnit ==");
        for (Method m : c.getMethods()) {
            String n = m.getName();
            if (n.toLowerCase().contains("event") || n.toLowerCase().contains("decompil"))
                System.out.println("   " + m);
        }
        Class<?> ev = Class.forName("com.pnfsoftware.jeb.core.units.code.android.DexDecompilerEvent");
        System.out.println("== DexDecompilerEvent ==");
        for (Method m : ev.getMethods()) System.out.println("   " + m);
        Class<?> ty = Class.forName("com.pnfsoftware.jeb.core.units.code.android.DexDecompilerEvent$Type");
        System.out.println("== Event$Type enum ==");
        for (Object o : ty.getEnumConstants()) System.out.println("   " + o);
        // DecryptedString 之类子类的字段
        for (String sub : new String[]{"DecryptedString","DecryptedBytes","BuiltString","UnreflectedInvocation"}) {
            try {
                Class<?> sc = Class.forName("com.pnfsoftware.jeb.core.units.code.android.DexDecompilerEvent$" + sub);
                System.out.println("== " + sub + " ==");
                for (Method m : sc.getDeclaredMethods()) System.out.println("   " + m);
            } catch (Throwable t) { System.out.println("== " + sub + " -> " + t); }
        }
    }
}
'''
p = os.path.join(SRC, "EvProbe2.java")
io.open(p, "w", encoding="utf-8").write(src)
c1 = subprocess.run([JAVAC, "-encoding","UTF-8","-d",CLS,p], capture_output=True, timeout=180)
print("javac", c1.returncode, c1.stderr.decode("utf-8","replace")[:600])
if c1.returncode == 0:
    r = subprocess.run([JAVA,"-cp",JAR+";"+CLS,"-Djava.awt.headless=true","EvProbe2"], capture_output=True, timeout=240)
    out = r.stdout.decode("utf-8","replace")
    io.open(r"C:\Users\20484\Documents\Default Project\tmp\jeb_ev_api.txt","w",encoding="utf-8").write(out)
    print(out[:5500])
