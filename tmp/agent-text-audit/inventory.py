#!/usr/bin/env python3
"""inventory.py — enumerate every agent-facing unstructured text source and its cost.

Sources (DSH skill-filesystem roots + project instruction files):
  * <project>/AGENTS.md (system-reminder injection on every turn)
  * catalog skills: ~/.dsh/skills, ~/.agents/skills, <project>/.agents/skills, <project>/.dsh/skills,
    @deepseek-ai/dsh-agent-preset/skills (customSkillDirs), bundled dir
Each skill costs (a) its description in the always-on <available_skills> block and
(b) its full SKILL.md body only when the `skill` tool loads it.

Usage: inventory.py [--sessions DIR ...]  -> INVENTORY.json + INVENTORY.md next to this file.
"""
import argparse, json, os, re, sys, glob

HOME = os.path.expanduser("~")
PROJECT = r"C:\Users\20484\Documents\Default Project"
OUT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOTS = [
    ("user-dsh", os.path.join(HOME, ".dsh", "skills")),
    ("user-agents", os.path.join(HOME, ".agents", "skills")),
    ("project-dsh", os.path.join(PROJECT, ".dsh", "skills")),
    ("project-agents", os.path.join(PROJECT, ".agents", "skills")),
    ("custom", os.path.join(HOME, ".dsh", "profiles", "node_modules", "@deepseek-ai", "dsh-agent-preset", "skills")),
]
if not os.path.isdir(ROOTS[-1][1]):  # hoisted layout
    ROOTS[-1] = ("custom", os.path.join(HOME, ".dsh", "profiles", "node_modules", "@deepseek-ai", "dsh-agent-preset", "skills"))

def tok(s):
    """Token estimate calibrated on the measured PONG baseline (AGENTS.md + 288-entry catalog = 29,087 input tokens):
    CJK 1.5 chars/token, Latin 6 chars/token (fits the measured total within 1%)."""
    cjk = sum(1 for ch in s if '\u4e00' <= ch <= '\u9fff' or '\u3000' <= ch <= '\u303f' or '\uff00' <= ch <= '\uffef')
    return int(cjk / 1.5 + (len(s) - cjk) / 6)

def dir_bytes(d):
    tot = 0
    for r, _, fs in os.walk(d):
        for f in fs:
            try: tot += os.path.getsize(os.path.join(r, f))
            except OSError: pass
    return tot

def fm(path):
    m = re.search(r"^---\s*\n(.*?)\n---\s*\n?(.*)$", open(path, encoding="utf-8", errors="replace").read(), re.S)
    if not m: return "", ""
    name = re.search(r"^name:\s*(.+)$", m.group(1), re.M)
    desc = ""
    dm = re.search(r"^description:\s*(.*?)(?=^\w+:|\Z)", m.group(1), re.M | re.S)
    if dm: desc = " ".join(dm.group(1).split())
    return (name.group(1).strip().strip('"\'') if name else os.path.basename(os.path.dirname(path))), desc

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--sessions", nargs="*", default=[]); a = ap.parse_args()
    inv = {"agents_md": [], "skills": []}
    # AGENTS.md files that DSH injects (root only; nested ones are read by tools, not injected)
    root_agents = os.path.join(PROJECT, "AGENTS.md")
    for p in [root_agents]:
        if os.path.exists(p):
            t = open(p, encoding="utf-8", errors="replace").read()
            heads = re.findall(r"^(#{1,3} .+)$", t, re.M)
            inv["agents_md"].append({"path": p, "bytes": os.path.getsize(p), "chars": len(t), "tokens_est": tok(t),
                                     "lines": t.count("\n") + 1, "sections": heads})
    seen = {}
    for src, root in ROOTS:
        if not os.path.isdir(root): continue
        for d in sorted(glob.glob(os.path.join(root, "*"))):
            p = os.path.join(d, "SKILL.md")
            if os.path.isdir(d) and os.path.exists(p):
                name, desc = fm(p)
                if name in seen: seen[name]["also"].append(p); continue
                body = open(p, encoding="utf-8", errors="replace").read()
                seen[name] = {"name": name, "source": src, "path": p, "bytes": os.path.getsize(p), "tokens_est": tok(body),
                              "desc_chars": len(desc), "desc_tokens_est": tok(desc), "support_bytes": dir_bytes(d) - os.path.getsize(p),
                              "also": [], "description": desc[:160]}
            elif os.path.isfile(d) and d.endswith(".md"):  # flat <root>/name.md form
                name = os.path.basename(d)[:-3]
                if name in seen: continue
                body = open(d, encoding="utf-8", errors="replace").read()
                _, desc = fm(d)
                seen[name] = {"name": name, "source": src, "path": d, "bytes": os.path.getsize(d), "tokens_est": tok(body),
                              "desc_chars": len(desc), "desc_tokens_est": tok(desc), "support_bytes": 0, "also": [], "description": desc[:160]}
    inv["skills"] = sorted(seen.values(), key=lambda s: -s["tokens_est"])
    # which catalog entries are actually in the session's <available_skills> and which got loaded / read
    loaded, read, catalog = {}, {}, {}
    for sd in a.sessions:
        sl = os.path.join(sd, "session_audit.json")
        if not os.path.exists(sl): continue
        j = json.load(open(sl, encoding="utf-8"))
        for s in j.get("skills", []): loaded[s] = loaded.get(s, 0) + 1
        for r in j.get("reads", []): read[r] = read.get(r, 0) + 1
        it = j.get("instr_text", {})
        for k, v in it.items():
            if "skill" in k:
                for n in re.findall(r"^- `([^`]+)`:", v, re.M): catalog[n] = catalog.get(n, 0) + 1
    cat_json = os.path.join(OUT_DIR, "_catalog_A.json")
    if os.path.exists(cat_json):  # condition-A catalog (288 entries) captured from a live session
        for e in json.load(open(cat_json, encoding="utf-8")):
            catalog[e["name"]] = catalog.get(e["name"], 0) + 1
            for s in inv["skills"]:
                if s["name"] == e["name"]: s["catalog_desc_tokens_est"] = tok(e.get("description", ""))
    for s in inv["skills"]:
        s["loaded_in_sessions"] = loaded.get(s["name"], 0)
        s["in_catalog"] = s["name"] in catalog
        if s["in_catalog"] and "catalog_desc_tokens_est" not in s: s["catalog_desc_tokens_est"] = s["desc_tokens_est"]
    inv["catalog_entries"] = len(catalog)
    inv["catalog_names_without_path"] = sorted(n for n in catalog if n not in {s["name"] for s in inv["skills"]})
    inv["read_counts"] = read
    json.dump(inv, open(os.path.join(OUT_DIR, "INVENTORY.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    # markdown
    L = ["# Agent-facing text inventory", ""]
    for ag in inv["agents_md"]:
        L += [f"## {ag['path']}", f"- bytes {ag['bytes']}, chars {ag['chars']}, lines {ag['lines']}, tokens≈{ag['tokens_est']} (injected every turn)", "- sections: " + "; ".join(ag["sections"]), ""]
    cat = [s for s in inv["skills"] if s["in_catalog"] or not a.sessions]
    L += [f"## Skills ({len(inv['skills'])} on disk; {sum(1 for s in inv['skills'] if s['in_catalog'])} in catalog)", "",
          "| skill | source | SKILL.md bytes | body tok≈ | desc tok≈ | loaded (sessions) | path |", "|---|---|---|---|---|---|---|"]
    for s in inv["skills"]:
        L.append(f"| {s['name']} | {s['source']} | {s['bytes']} | {s['tokens_est']} | {s['desc_tokens_est']} | {s['loaded_in_sessions']} | {s['path']} |")
    L += ["", f"- catalog description cost (always-on, per turn): ≈{sum(s['desc_tokens_est'] for s in inv['skills'] if s['in_catalog'])} tokens over {sum(1 for s in inv['skills'] if s['in_catalog'])} entries",
          f"- body cost only when `skill` loads it: total ≈{sum(s['tokens_est'] for s in inv['skills'] if s['in_catalog'])} tokens on disk"]
    open(os.path.join(OUT_DIR, "INVENTORY.md"), "w", encoding="utf-8", newline="\n").write("\n".join(L) + "\n")
    print("\n".join(L[:12]))

if __name__ == "__main__":
    main()
