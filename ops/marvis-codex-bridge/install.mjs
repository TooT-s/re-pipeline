// Install the Marvis bridge into a Codex home.
//
// What lands where (all under %CODEX_HOME%, default ~/.codex):
//
//   marvis-bridge/            the runtime (gateway + translator + vendored cloud modules)
//   model-catalog.json        Codex's own catalog + the 7 Marvis models (merged)
//   marvis.config.toml        a SELF-CONTAINED profile: provider table + catalog + sandbox
//
// The profile file is the whole point: Codex >=0.167 reads `-p <name>` from
// <CODEX_HOME>/<name>.config.toml, and that file may declare its own
// [model_providers.*] table. So nothing in the user's existing config.toml has to change —
// no default-model hijack, no provider plumbing. `codex -p marvis` opts in.
//
// Run:  node install.mjs [--codex-home <dir>] [--dry-run]
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { homedir } from "node:os";

const HERE = dirname(fileURLToPath(import.meta.url));
const MARVIS_MODELS = (await import(pathToFileURL(join(HERE, "marvis.mjs")).href)).CLOUD_MODELS;
const CLOUD_MODEL_IDS = MARVIS_MODELS.map((m) => m.id);
const argOf = (flag, dflt) => {
  const i = process.argv.indexOf(flag);
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : dflt;
};
const DRY = process.argv.includes("--dry-run");
const CODEX_HOME = resolve(argOf("--codex-home", process.env.CODEX_HOME || join(homedir(), ".codex")));
const RUNTIME = join(CODEX_HOME, "marvis-bridge");
const PORT = argOf("--port", "8865");

const say = (s) => console.log(`${DRY ? "[dry] " : ""}${s}`);
const put = (from, to) => {
  say(`copy ${to}`);
  if (DRY) return;
  mkdirSync(dirname(to), { recursive: true });
  copyFileSync(from, to);
};

// 0. uninstall ----------------------------------------------------------------------------
// Reverse exactly what this script created, and nothing else. config.toml was never touched,
// so there is nothing to restore there; the catalog backup is only removed on request.
if (process.argv.includes("--uninstall")) {
  const targets = [
    join(CODEX_HOME, "codex-marvis.cmd"),
    join(CODEX_HOME, "marvis-bridge-start.cmd"),
    join(CODEX_HOME, "marvis.config.toml"),
    join(CODEX_HOME, "model-catalog.json"),
    join(CODEX_HOME, "marvis-bridge"),
  ];
  const startupVbs = join(process.env.APPDATA || join(homedir(), "AppData", "Roaming"),
    "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "marvis-bridge.vbs");
  // Only claim the autostart entry if it actually points at THIS install. Uninstalling a
  // scratch --codex-home must not silently disable the real one's login autostart.
  let ownsStartup = false;
  if (existsSync(startupVbs)) {
    try {
      const body = readFileSync(startupVbs, "utf8");
      ownsStartup = body.includes(RUNTIME.replace(/\//g, "\\")) || body.includes(RUNTIME);
    } catch { ownsStartup = false; }
  }
  if (ownsStartup) targets.push(startupVbs);
  else if (existsSync(startupVbs)) say(`kept ${startupVbs} (it points at a different install)`);

  for (const t of targets) {
    if (!existsSync(t)) continue;
    say(`remove ${t}`);
    if (DRY) continue;
    rmSync(t, { recursive: true, force: true });
  }

  const bak = join(CODEX_HOME, "model-catalog.json.precatalog-marvis.bak");
  if (existsSync(bak)) {
    // Only restored when the user asks: a catalog they curated after installing would
    // otherwise be silently reverted to a snapshot from before the install.
    if (process.argv.includes("--restore-catalog")) {
      say(`restore ${bak} -> model-catalog.json`);
      if (!DRY) copyFileSync(bak, join(CODEX_HOME, "model-catalog.json"));
    } else {
      say(`kept ${bak} (pass --restore-catalog to put it back as model-catalog.json)`);
    }
  }
  say("");
  say(`uninstalled from ${CODEX_HOME}`);
  say("  config.toml was never modified, so nothing there needs undoing");
  say(`  the bridge may still be running: kill the node process serving gateway.mjs on port ${PORT}`);
  process.exit(0);
}

// 1. runtime ------------------------------------------------------------------------------
if (!existsSync(join(HERE, "gateway.mjs"))) throw new Error(`gateway.mjs missing next to ${HERE}`);
for (const f of ["gateway.mjs", "marvis.mjs", "translate.mjs", "gen-catalog.mjs", "package.json", "README.md", "desktop-config.mjs", "codex-locate.mjs"]) {
  put(join(HERE, f), join(RUNTIME, f));
}
put(join(HERE, "ensure-bridge.mjs"), join(RUNTIME, "ensure-bridge.mjs"));
put(join(HERE, "run-codex.mjs"), join(RUNTIME, "run-codex.mjs"));
put(join(HERE, "verify.mjs"), join(RUNTIME, "verify.mjs"));
put(join(HERE, "install-desktop.mjs"), join(RUNTIME, "install-desktop.mjs"));
put(join(HERE, "register-cc-switch.mjs"), join(RUNTIME, "register-cc-switch.mjs"));
put(join(HERE, "test-passthrough.mjs"), join(RUNTIME, "test-passthrough.mjs"));
put(join(HERE, "test-desktop.mjs"), join(RUNTIME, "test-desktop.mjs"));
put(join(HERE, "probe-appserver-schema.mjs"), join(RUNTIME, "probe-appserver-schema.mjs"));
for (const f of ["errors.js", "cloud-credentials.js", "cloud-beacon.js", "cloud-client.js", "cloud-models.js"]) {
  put(join(HERE, "vendor", f), join(RUNTIME, "vendor", f));
}
// gen-catalog merges a `codex debug models` dump; keep the snapshot so a re-run is offline.
put(join(HERE, "original-catalog.json"), join(RUNTIME, "original-catalog.json"));

// upstream.json makes the bridge a UNIFIED gateway: models it does not own are passed
// through to that host instead of 404ing. It holds a live bearer token and is gitignored, so
// it is copied only when it exists — a Marvis-only install legitimately has no such file.
if (existsSync(join(HERE, "upstream.json"))) {
  put(join(HERE, "upstream.json"), join(RUNTIME, "upstream.json"));
} else {
  say("no upstream.json — bridge will serve Marvis models only");
}

// 2. catalog ------------------------------------------------------------------------------
const catalogSrc = join(HERE, "model-catalog.json");
if (!existsSync(catalogSrc)) throw new Error("model-catalog.json missing — run `node gen-catalog.mjs` first");
const catalogDst = join(CODEX_HOME, "model-catalog.json");
// Back up only a catalog that predates this install. A catalog we generated already contains
// the Marvis slugs, and copying that as the ".bak" would make --restore-catalog a no-op that
// looks like a restore (measured: the first run's .bak was byte-identical to the merged file).
const MARVIS_SLUGS = new Set(CLOUD_MODEL_IDS);
const looksGenerated = (p) => {
  try {
    const j = JSON.parse(readFileSync(p, "utf8"));
    return Array.isArray(j.models) && j.models.some((m) => MARVIS_SLUGS.has(m.slug));
  } catch { return false; }
};
if (existsSync(catalogDst)) {
  const bak = `${catalogDst}.precatalog-marvis.bak`;
  if (!existsSync(bak)) {
    if (looksGenerated(catalogDst)) {
      say(`no backup: ${catalogDst} is already a generated Marvis catalog`);
    } else {
      say(`backup ${bak}`);
      if (!DRY) copyFileSync(catalogDst, bak);
    }
  }
}
put(catalogSrc, catalogDst);
const n = JSON.parse(readFileSync(catalogSrc, "utf8")).models.length;

// 3. profile ------------------------------------------------------------------------------
// Backticks are avoided inside this template literal: it is a JS template, and a stray
// backtick in a TOML comment would end the literal.
const profile = `# Marvis-hosted models for Codex — generated by ops/marvis-codex-bridge/install.mjs
#
# Self-contained on purpose: this file declares its own provider table, so the main
# config.toml needs no edit at all. Opt in per invocation:
#
#     codex -p marvis                      # interactive, default Marvis model
#     codex -p marvis -m hy3               # any of the 7 Marvis models
#     codex exec -p marvis "do the thing"
#
# Do not copy these keys into the main config.toml: [model_providers.*] and
# model_catalog_json are process-wide, so putting them there would change what
# plain "codex" does for every existing session.

model_provider = "marvis"
model = "deepseek-v4-pro-external"
model_reasoning_effort = "medium"
model_catalog_json = "${catalogDst.replace(/\\/g, "/")}"

# Codex's own sandbox is what gates the tools; the bridge is transport only.
sandbox_mode = "danger-full-access"
approval_policy = "never"

[model_providers.marvis]
name = "Marvis (local bridge)"
base_url = "http://127.0.0.1:${PORT}/v1"
# 0.167 refuses wire_api="chat" outright, so the bridge impersonates the Responses API.
wire_api = "responses"
requires_openai_auth = false
experimental_bearer_token = "sk-marvis-bridge"
request_max_retries = 1
stream_max_retries = 0
stream_idle_timeout_ms = 240000
`;
const profileDst = join(CODEX_HOME, "marvis.config.toml");
say(`write ${profileDst}`);
if (!DRY) writeFileSync(profileDst, profile);

// 4. launchers ----------------------------------------------------------------------------
// Thin .cmd shims only: all logic lives in run-codex.mjs / ensure-bridge.mjs, because nested
// quoting inside `start cmd /c "..."` mangles a path that contains spaces.
const winRuntime = RUNTIME.replace(/\//g, "\\");
// The port must be pinned here, not left to each launcher's default: install.mjs --port 9000
// writes 9000 into marvis.config.toml, and a launcher that then started the bridge on 8865
// would leave Codex dialing a dead port (which hangs as `Reconnecting... waiting for network`).
const cmd = `@echo off
rem Run Codex against the Marvis bridge. Any codex argument is passed straight through:
rem     codex-marvis.cmd                              interactive, default Marvis model
rem     codex-marvis.cmd -m hy3                       pick another Marvis model
rem     codex-marvis.cmd exec "fix the failing tests"
rem Generated by ops/marvis-codex-bridge/install.mjs
set MARVIS_BRIDGE_PORT=${PORT}
node "${winRuntime}\\run-codex.mjs" %*
`;
const startCmd = `@echo off
rem Start (or confirm) the Marvis bridge and exit. Generated by install.mjs
set MARVIS_BRIDGE_PORT=${PORT}
node "${winRuntime}\\ensure-bridge.mjs"
`;
for (const [name, body] of [["codex-marvis.cmd", cmd], ["marvis-bridge-start.cmd", startCmd]]) {
  say(`write ${join(CODEX_HOME, name)}`);
  if (!DRY) writeFileSync(join(CODEX_HOME, name), body);
}

say("");
say(`installed to ${CODEX_HOME}`);
say(`  ${n} models in ${catalogDst}`);
say(`  run:  "${join(CODEX_HOME, "codex-marvis.cmd")}"        (or: codex -p marvis, once the bridge runs)`);
say(`  bridge: node "${join(RUNTIME, "gateway.mjs")}"`);

// 5. optional autostart ----------------------------------------------------------------
// Off by default: a bridge that starts itself on login is a policy choice, not an install
// side effect. `--autostart` drops a hidden .vbs in the Startup folder (the same trick this
// workspace uses for the XERJ watchdog: wscript with Run(...,0,...) so no console flashes).
if (process.argv.includes("--autostart")) {
  const startup = join(process.env.APPDATA || join(homedir(), "AppData", "Roaming"),
    "Microsoft", "Windows", "Start Menu", "Programs", "Startup");
  const vbs = join(startup, "marvis-bridge.vbs");
  const body = `' Start the Marvis bridge at login, invisible (no console window).
' Generated by ops/marvis-codex-bridge/install.mjs --autostart
Set sh = CreateObject("WScript.Shell")
sh.CurrentDirectory = "${RUNTIME.replace(/\//g, "\\")}"
sh.Run "node ""${join(RUNTIME, "ensure-bridge.mjs").replace(/\//g, "\\")}"" --quiet --port ${PORT}", 0, False
`;
  say(`write ${vbs}`);
  if (!DRY) {
    mkdirSync(startup, { recursive: true });
    writeFileSync(vbs, body);
  }
  say("  autostart: bridge will start at next login");
}
