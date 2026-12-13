// Run the Codex CLI with `-p marvis`, after making sure the bridge is up.
//
// `codex` is often NOT on PATH: the desktop app ships it as
//   %LOCALAPPDATA%\OpenAI\Codex\bin\<build-hash>\codex.exe
// and never links it. So resolve the binary ourselves, preferring (in order) an explicit
// CODEX_BIN, a `codex` on PATH, then the newest build-hash directory from the installer.
//
// Usage: node run-codex.mjs [any codex argument ...]
//    or: node run-codex.mjs --marvis-model hy3 -m hy3 <args>   (loop guard is not needed)
import { spawn, spawnSync } from "node:child_process";
import { existsSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { homedir } from "node:os";

const HERE = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);

function fromPath() {
  const r = spawnSync(process.platform === "win32" ? "where" : "which", ["codex"], { encoding: "utf8" });
  if (r.status === 0) {
    const first = (r.stdout || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean)[0];
    if (first && existsSync(first)) return first;
  }
  return null;
}

function fromInstaller() {
  const roots = [
    join(process.env.LOCALAPPDATA || "", "OpenAI", "Codex", "bin"),
    join(process.env.LOCALAPPDATA || "", "Programs", "OpenAI", "Codex", "bin"),
    join(homedir(), "AppData", "Local", "OpenAI", "Codex", "bin"),
  ];
  const cands = [];
  for (const root of roots) {
    if (!root || !existsSync(root)) continue;
    for (const dir of readdirSync(root)) {
      const exe = join(root, dir, "codex.exe");
      if (existsSync(exe)) cands.push({ exe, mtime: statSync(exe).mtimeMs });
    }
  }
  cands.sort((a, b) => b.mtime - a.mtime);
  return cands.length ? cands[0].exe : null;
}

const codex = process.env.CODEX_BIN || fromPath() || fromInstaller();
if (!codex) {
  console.error("[marvis] could not find the codex executable.");
  console.error("         set CODEX_BIN=<path to codex.exe>, or install the Codex desktop app.");
  process.exit(127);
}

// Ensure the bridge before Codex dials it: Codex retries a dead provider only a few times,
// and a first-run cold start is slower than that window.
const ensure = spawnSync(process.execPath, [join(HERE, "ensure-bridge.mjs")], { stdio: "inherit" });
if (ensure.status !== 0) process.exit(ensure.status ?? 1);

const child = spawn(codex, ["-p", "marvis", ...args], { stdio: "inherit", windowsHide: false });
child.on("exit", (code, signal) => process.exit(signal ? 1 : code ?? 0));
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => child.kill(sig));
