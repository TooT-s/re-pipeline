// Desktop-path end-to-end test: the REAL ChatGPT-desktop codex.exe, the REAL ~/.codex, a REAL turn.
//
// This is the test that matters for the migration, because the desktop app is not a CLI: it runs
// `codex.exe app-server` itself and starts every thread from the GLOBAL config.toml, so a Codex
// *profile* (`-p marvis`) can never reach it. If this passes, the app's own binary is serving
// Marvis models without any flag being passed.
//
// Protocol facts, all observed rather than assumed (they cost real time to find):
//   * 192 JSON-RPC methods exist. Enumerate them by sending an impossible method and reading the
//     rejection — `probe-appserver-schema.mjs` does exactly that.
//   * the turn method is `turn/start`. `turn/create` does not exist.
//   * `turn/start` RETURNS BEFORE THE ANSWER EXISTS: its result carries
//     `{turn:{items:[], itemsView:"notLoaded", status:"inProgress"}}`. The text arrives as
//     `item/agentMessage/delta` NOTIFICATIONS on stdout, terminated by `turn/completed`. Reading
//     the RPC result for the text yields an empty string and looks like the model said nothing.
//   * `model/list` returns `{data, nextCursor}`, but `nextCursor` is `null` here: 16 is the whole
//     visible list. The catalog holds 19; the other 3 (`gpt-daybreak-blue-latest`,
//     `gpt-daybreak-red-latest`, `codex-auto-review`) carry `visibility:"hide"` in the catalog, so
//     their absence is Codex's own filtering, not a broken install.
//   * stdout is newline-delimited JSON, and a missing `data` handler looks exactly like a server
//     that never answers (the wait just times out).
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { findCodexExe, codexHome } from "./codex-locate.mjs";

// codex.exe moves on every desktop auto-update; codex-locate.mjs asks Windows instead of guessing.
const EXE = findCodexExe();
const CODEX_HOME = codexHome();
const MODEL = process.env.MARVIS_MODEL ?? "deepseek-v4-pro-external";
const EXPECTED_MARVIS = ["main-auto", "deepseek-v4-pro-external", "hy3", "hy3-preview-agent", "HY-Vision-2.0-instruct", "hunyuan-turbos-vision", "venus-vision-llm"];

let failures = 0;
const check = (ok, label, detail = "") => {
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${label}${detail ? `  — ${detail}` : ""}`);
  if (!ok) failures++;
};

if (!EXE || !existsSync(EXE)) {
  console.log(`SKIP: codex.exe not found (CODEX_EXE unset, no OpenAI.Codex under WindowsApps, not on PATH)`);
  process.exit(0);
}
console.log(`[test-desktop] using ${EXE}`);

const child = spawn(EXE, ["app-server"], { env: { ...process.env, CODEX_HOME }, stdio: ["pipe", "pipe", "pipe"] });
const frames = [];
const errs = [];
let pending = "";
child.stdout.on("data", (c) => {
  pending += String(c);
  let nl;
  while ((nl = pending.indexOf("\n")) >= 0) {
    const line = pending.slice(0, nl);
    pending = pending.slice(nl + 1);
    if (line.trim()) {
      try { frames.push(JSON.parse(line)); } catch { /* not JSON */ }
    }
  }
});
child.stderr.on("data", (c) => errs.push(String(c)));

const send = (o) => child.stdin.write(JSON.stringify(o) + "\n");
const waitId = (id, ms = 180000) =>
  new Promise((res, rej) => {
    const t0 = Date.now();
    const tick = () => {
      const hit = frames.find((f) => f.id === id);
      if (hit) return res(hit);
      if (Date.now() - t0 > ms) return rej(new Error(`timeout waiting for id=${id}`));
      setTimeout(tick, 80);
    };
    tick();
  });
let seq = 0;
const rpc = async (method, params, ms) => {
  const id = ++seq;
  send({ jsonrpc: "2.0", id, method, params });
  return waitId(id, ms);
};

// Wait until a notification matching `pred` shows up; resolves with it.
// (Kept for ad-hoc probing; the turn loop below consumes frames with a cursor instead.)
const waitNotice = (pred, ms = 180000) =>
  new Promise((res, rej) => {
    const t0 = Date.now();
    const tick = () => {
      const hit = [...frames].reverse().find((f) => f.method && pred(f));
      if (hit) return res(hit);
      if (Date.now() - t0 > ms) return rej(new Error("timeout waiting for notification"));
      setTimeout(tick, 80);
    };
    tick();
  });

try {
  await new Promise((r) => setTimeout(r, 2000));
  const init = await rpc("initialize", { clientInfo: { name: "marvis-desktop-test", version: "1" } });
  check(!init.error, "initialize", init.result?.userAgent?.split(" (")[0]);
  send({ jsonrpc: "2.0", method: "initialized", params: {} });

  console.log("\n[1] the desktop binary lists Marvis models from the global config");
  const modelsRes = await rpc("model/list", {});
  const models = modelsRes.result?.data ?? [];
  check(modelsRes.result?.nextCursor === null, "model/list is a single page", `nextCursor=${JSON.stringify(modelsRes.result?.nextCursor)}`);
  const slugs = models.map((m) => m.slug ?? m.model ?? m.id);
  check(models.length >= 16, `visible models (${models.length})`);
  for (const want of EXPECTED_MARVIS) check(slugs.includes(want), `model listed: ${want}`);

  console.log("\n[2] a thread started with no -p flag still uses the marvis provider");
  const th = await rpc("thread/start", { model: MODEL });
  const threadId = th.result?.thread?.id ?? th.result?.threadId;
  check(!!threadId, "thread/start returned a thread id", String(threadId ?? "").slice(0, 20));
  check(th.result?.modelProvider === "marvis", "provider is marvis (not openai)", String(th.result?.modelProvider));

  console.log("\n[3] a real turn answers through the bridge");
  const marker = "DESKTOP-TURN-OK";
  const turnMarker = `Reply with exactly ${marker} and nothing else.`;
  const t0 = Date.now();
  const startRes = await rpc("turn/start", { threadId, input: [{ type: "text", text: turnMarker }] });
  if (startRes.error) {
    check(false, "turn/start accepted", startRes.error.message?.slice(0, 200));
  } else {
    check(true, "turn/start accepted");
    // The answer is not in that result — it streams as notifications. Consume each frame ONCE
    // (a re-scan of the whole array on every poll duplicates the text) and key the completion on
    // `params.turn.id`: `turn/completed` carries `{threadId, turn:{id,…}}` and has NO `turnId`
    // field at the top level, so filtering on `params.turnId` never matches and the wait spins
    // until its timeout even though the turn finished in seconds.
    const turnId = startRes.result?.turn?.id;
    let text = "";
    let completed = null;
    let cursor = 0;
    const t2 = Date.now();
    while (Date.now() - t2 < 150000) {
      for (; cursor < frames.length; cursor++) {
        const f = frames[cursor];
        if (f.method === "item/agentMessage/delta" && f.params?.turnId === turnId) text += f.params?.delta ?? "";
        if (f.method === "turn/completed" && f.params?.turn?.id === turnId) { completed = f; break; }
      }
      if (completed) break;
      await new Promise((r) => setTimeout(r, 150));
    }
    check(/DESKTOP-TURN-OK/.test(text), "answer streamed from the Marvis model", JSON.stringify(text.slice(0, 60)));
    check(!!completed, "turn reached a completed state", completed ? `status=${completed.params?.turn?.status}` : "no turn/completed");
    console.log(`  (turn took ${Date.now() - t0}ms)`);

    const bridgeErr = errs.join("").match(/ERROR [^\n]*(?:bridge|marvis|8865)[^\n]*/i);
    check(!bridgeErr, "no bridge-related error on stderr", bridgeErr?.[0]?.slice(0, 140) ?? "");
  }
} catch (e) {
  check(false, "harness", e.message);
  console.log("stderr tail:", errs.join("").slice(-400));
} finally {
  child.kill();
}

console.log(failures === 0 ? "\nRESULT: desktop path works" : `\nRESULT: ${failures} check(s) FAILED`);
process.exit(failures === 0 ? 0 : 1);
