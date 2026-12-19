"""Read a DSH session log (session.v4.jsonl.zstd; a sequence of zstd frames) and print a compact audit.
usage: python session_log.py <session.v4.jsonl.zstd> [--json out.json] [--full]
Output: event type counts, injected instruction sizes (AGENTS.md), skill-catalog size + names,
every tool call (name + args), skill loads, file reads, shell commands, usage/credits, final text.
"""
import sys, json, re, io, collections
import zstandard

def load(path):
    with zstandard.ZstdDecompressor().stream_reader(open(path, "rb"), read_across_frames=True) as r:
        data = r.read()
    for line in data.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if line:
            try:
                yield json.loads(line)
            except Exception:
                yield {"type": "<unparsable>", "raw": line[:200]}

def texts_of(content):
    out = []
    if isinstance(content, list):
        for c in content:
            if isinstance(c, dict) and isinstance(c.get("text"), str):
                out.append(c["text"])
    elif isinstance(content, str):
        out.append(content)
    return out

def main():
    path = sys.argv[1]
    out_json = sys.argv[sys.argv.index("--json") + 1] if "--json" in sys.argv else None
    full = "--full" in sys.argv
    types = collections.Counter()
    calls, results, texts, reads, skills, shells, searches = [], [], [], [], [], [], []
    usage = collections.Counter(); credits = 0.0; steps = 0
    instr = {}       # source kind -> (chars, entries)
    instr_text = {}
    last_final = None
    title = None
    for ev in load(path):
        t = ev.get("type"); types[t] += 1
        d = ev.get("data") or {}
        if t == "user/message":
            src = (d.get("source") or {}).get("kind")
            if src:
                txt = "\n".join(texts_of((d.get("message") or d).get("content")) or texts_of(d.get("content")))
                entries = (d.get("source") or {}).get("entries")
                instr[src] = (len(txt), len(entries) if entries else None)
                if src in ("agent-instructions", "skill-catalog"):
                    instr_text[src] = txt
        elif t == "tool/call":
            name = d.get("name"); args = d.get("arguments")
            try:
                a = json.loads(args) if isinstance(args, str) else (args or {})
            except Exception:
                a = {"_raw": args}
            calls.append({"seq": ev["seq"], "turn": d.get("turn"), "step": d.get("step"), "name": name, "args": a, "callId": d.get("callId")})
            if name == "skill":
                skills.append(a.get("name"))
            elif name in ("read", "ops_inspect_local_file"):
                reads.append(a.get("file_path") or a.get("path"))
            elif name in ("ops_grep", "ops_glob", "grep", "glob"):
                searches.append({"tool": name, "path": a.get("path"), "pattern": a.get("pattern")})
            elif name in ("pwsh", "bash", "ops_bash"):
                shells.append(a.get("command"))
        elif t == "tool/result":
            m = d.get("message") or {}
            results.append({"callId": m.get("toolCallId"), "isError": m.get("isError"), "text": "\n".join(texts_of(m.get("content")))})
        elif t == "assistant/message":
            steps += 1
            u = d.get("usage") or {}
            for k, v in u.items():
                if isinstance(v, (int, float)): usage[k] += v
            for c in (d.get("message") or {}).get("content") or []:
                if c.get("type") == "text" and c.get("text"): texts.append(c["text"])
        elif t == "session/title":
            title = d.get("title")
        elif t == "turn/end":
            last_final = d
    print(f"title={title!r}")
    print(f"events={sum(types.values())} types={dict(types)}")
    print(f"injected: " + "; ".join(f"{k}={v[0]} chars/{v[1]} entries" for k, v in instr.items()))
    print(f"steps={steps} tool_calls={len(calls)} skills_loaded={skills}")
    print(f"usage={dict(usage)} credits={credits}")
    print(f"final={json.dumps(last_final, ensure_ascii=False)}")
    print(f"reads({len(set(map(str, reads)))}): " + "; ".join(sorted(set(map(str, reads)))[:60]))
    print("shell commands:")
    for c in shells:
        print("  $ " + str(c).replace("\n", "⏎")[:300])
    if full:
        for c in calls:
            print(f"  #{c['seq']} t{c['turn']}s{c['step']} {c['name']}: {json.dumps(c['args'], ensure_ascii=False)[:400]}")
    if out_json:
        json.dump({"title": title, "types": dict(types), "instr": instr, "instr_text": instr_text, "calls": calls, "results": results,
                   "texts": texts, "skills": skills, "reads": reads, "shells": shells, "searches": searches, "usage": dict(usage), "steps": steps},
                  open(out_json, "w", encoding="utf-8"), ensure_ascii=False, indent=1)

if __name__ == "__main__":
    main()
