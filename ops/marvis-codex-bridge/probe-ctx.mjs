// Probe: what context window does the desktop app-server report per model?
import { spawn } from "node:child_process";
import { findCodexExe, codexHome } from "./codex-locate.mjs";
const EXE = findCodexExe(), CODEX_HOME = codexHome();
console.log("[probe] exe:", EXE);
const child = spawn(EXE, ["app-server"], { env: { ...process.env, CODEX_HOME }, stdio: ["pipe","pipe","pipe"] });
const frames = []; let pending = "";
child.stdout.on("data", c => { pending += String(c); let nl;
  while ((nl = pending.indexOf("\n")) >= 0) { const l = pending.slice(0,nl); pending = pending.slice(nl+1);
    if (l.trim()) { try { frames.push(JSON.parse(l)); } catch {} } } });
child.stderr.on("data", c => process.stderr.write("[stderr] " + c));
const send = (o) => child.stdin.write(JSON.stringify(o) + "\n");
const waitId = (id, ms=60000) => new Promise((res,rej)=>{const t0=Date.now();const tick=()=>{
  const hit=frames.find(f=>f.id===id); if(hit) return res(hit);
  if(Date.now()-t0>ms) return rej(new Error("timeout id="+id)); setTimeout(tick,80);};tick();});
send({jsonrpc:"2.0",id:1,method:"initialize",params:{clientInfo:{name:"probe",version:"0"}}});
await waitId(1);
send({jsonrpc:"2.0",id:2,method:"model/list",params:{}});
const r = await waitId(2);
const data = r.result?.data ?? [];
console.log(`[probe] model/list -> ${data.length} models`);
for (const m of data) {
  const keys = Object.keys(m).join(",");
  console.log(`  ${m.id ?? m.slug ?? m.model}  ctxKeys=${keys}`);
}
// dump the two we care about in full
for (const id of ["deepseek-v4-pro-external","main-auto"]) {
  const m = data.find(x => (x.id ?? x.slug ?? x.model) === id);
  if (m) console.log(`\nFULL ${id}:\n` + JSON.stringify(m,null,1));
}
child.kill();
