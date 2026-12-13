// Discover the exact JSON-RPC surface of codex.exe app-server, so the desktop verification
// uses real method names instead of guessed ones.
//
// Two mistakes already made worth not repeating: `turn/create` does not exist (the method is in
// the thread/* family), and `model/list` is PAGINATED (`{data, nextCursor}`), so reading only the
// first page undercounts the catalog (16 of 19) and looks like missing models when nothing is
// missing. This asks the server itself for the truth.
import { spawn } from "node:child_process";
import { findCodexExe, codexHome } from "./codex-locate.mjs";

// No hardcoded version path: the desktop app updates and takes its directory with it.
const EXE = findCodexExe();
if (!EXE) {
  console.log("SKIP: codex.exe not found (set CODEX_EXE to override)");
  process.exit(0);
}
const child = spawn(EXE, ["app-server"], {
  env: { ...process.env, CODEX_HOME: codexHome() },
  stdio: ["pipe", "pipe", "pipe"],
});
let buf = "";
child.stdout.on("data", (c) => (buf += String(c)));
child.stderr.on("data", () => {});
const send = (o) => child.stdin.write(JSON.stringify(o) + "\n");
const waitFor = (id, ms = 60000) =>
  new Promise((res, rej) => {
    const t0 = Date.now();
    let cur = 0;
    const tick = () => {
      for (;;) {
        const nl = buf.indexOf("\n", cur);
        if (nl < 0) break;
        const line = buf.slice(cur, nl);
        cur = nl + 1;
        let m;
        try { m = JSON.parse(line); } catch { continue; }
        if (m.id === id) return res(m);
      }
      if (Date.now() - t0 > ms) return rej(new Error(`timeout id=${id}`));
      setTimeout(tick, 80);
    };
    tick();
  });

await new Promise((r) => setTimeout(r, 2000));
send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "schema", version: "1" } } });
await waitFor(1);
send({ jsonrpc: "2.0", method: "initialized", params: {} });

// Ask for an impossible method: the rejection enumerates every valid one.
send({ jsonrpc: "2.0", id: 2, method: "__enumerate__", params: {} });
const r = await waitFor(2);
const msg = r.error?.message ?? JSON.stringify(r);
const m = msg.match(/expected one of (.+?)(?:;|$)/s);
const methods = m ? m[1].split(/,\s*/).map((s) => s.replace(/`/g, "").trim()).filter(Boolean) : [];
console.log(`methods (${methods.length}):`);
for (const x of methods) console.log("  ", x);

const sampleish = methods.filter((x) => /sample|turn|message|prompt/i.test(x));
console.log("\nturn-ish methods:", sampleish.join(", "));
child.kill();
