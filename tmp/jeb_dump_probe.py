# -*- coding: utf-8 -*-
"""JEB: 把 JebMcpServer 的完整 ToolSpec 脱机 dump 出来。
绕开 GUI —— 直接用 java -cp jeb.jar 反射构造 JebMcpServer 并调 dumpToolSpecs，
若构造失败则退化为读 createTool_* 的字符串常量（description 也在常量池里）。
"""
import subprocess, os, sys, io, json

JEB = r"C:\Users\20484\Documents\Default Project\jeb"
JAR = JEB + r"\bin\app\jeb.jar"
JAVA = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\java.exe"
OUT = r"C:\Users\20484\Documents\Default Project\tmp\jeb_toolspec.txt"

src = r'''
import java.lang.reflect.*;
import java.util.*;

public class DumpSpec {
    public static void main(String[] a) throws Exception {
        Class<?> c = Class.forName("com.pnfsoftware.jeb.client.mcp.JebMcpServer");
        // 1) 静态方法 dumpToolSpecs?
        for (Method m : c.getDeclaredMethods()) {
            System.out.println("METHOD " + m);
        }
        System.out.println("---- FIELDS ----");
        for (Field f : c.getDeclaredFields()) System.out.println("FIELD " + f);
        System.out.println("---- Tool enum ----");
        Class<?> te = Class.forName("com.pnfsoftware.jeb.client.mcp.JebMcpServer$Tool");
        Object[] vs = te.getEnumConstants();
        System.out.println("enum count=" + (vs==null?-1:vs.length));
        if (vs != null) for (Object o : vs) System.out.println("TOOL " + o);
    }
}
'''
os.makedirs(r"C:\Users\20484\Documents\Default Project\tmp\jebsrc", exist_ok=True)
p = r"C:\Users\20484\Documents\Default Project\tmp\jebsrc\DumpSpec.java"
io.open(p, "w", encoding="utf-8").write(src)

r = subprocess.run([JAVA, "-cp", JAR + ";" + r"C:\Users\20484\Documents\Default Project\tmp\jebsrc",
                    "-Djava.awt.headless=true", "DumpSpec"],
                   capture_output=True, timeout=180)
out = r.stdout.decode("utf-8", "replace") + "\n[STDERR]\n" + r.stderr.decode("utf-8", "replace")[:3000]
io.open(OUT, "w", encoding="utf-8").write(out)
print(out[:6000])
