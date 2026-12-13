// Point the ChatGPT desktop app at the Marvis bridge.
//
// Why this is needed at all: the desktop app (ChatGPT.exe / OpenAI.Codex MSIX) does not run
// `codex -p <profile>`. It spawns `codex.exe app-server` with CODEX_HOME=~/.codex and starts
// every thread from the GLOBAL config.toml. So the profile-based install (marvis.config.toml +
// `codex -p marvis`) is invisible to it — the desktop app never sees the Marvis models no
// matter what the profile says.
//
// `model_provider` is a global key, and a catalog entry cannot name its own provider (verified:
// a catalog model entry has no provider field; only `thread/start` accepts a per-thread
// `modelProvider` override, which the desktop UI never sends). So the ONLY way the desktop app
// can reach Marvis models is to make the global provider the bridge — and the bridge then has
// to keep serving the models that used to go straight upstream. That is what its passthrough
// does (see MARVIS_UPSTREAM_BASE_URL / upstream.json in gateway.mjs).
//
// The edit is surgical and reversible: only the provider/model/catalog keys at the top of
// config.toml and the [model_providers.marvis] table are touched. MCP servers, notify hooks,
// log_dir and every other table are preserved byte for byte, and a timestamped backup is
// written before the first write.
//
// Run:  node install-desktop.mjs --dry-run     # show the new [head] and diff summary
//       node install-desktop.mjs              # backup + apply
//       node install-desktop.mjs --revert      # restore the most recent backup
import { copyFileSync, existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { homedir } from "node:os";

const HERE = dirname(fileURLToPath(import.meta.url));
const { CLOUD_MODELS } = await import(pathToFileURL(join(HERE, "marvis.mjs")).href);
const { buildDesktopConfig } = await import(pathToFileURL(join(HERE, "desktop-config.mjs")).href);
const CLOUD_IDS = new Set(CLOUD_MODELS.map((m) => m.id));
const argOf = (flag, dflt) => {
  const i = process.argv.indexOf(flag);
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : dflt;
};
const DRY = process.argv.includes("--dry-run");
const REVERT = process.argv.includes("--revert");
const CODEX_HOME = resolve(argOf("--codex-home", process.env.CODEX_HOME || join(homedir(), ".codex")));
const CONFIG = join(CODEX_HOME, "config.toml");
const PORT = argOf("--port", "8865");
const say = (s) => console.log(`${DRY ? "[dry] " : ""}${s}`);

if (!existsSync(CONFIG)) throw new Error(`${CONFIG} not found`);

// ---- revert -----------------------------------------------------------------------------
if (REVERT) {
  const baks = readdirSync(CODEX_HOME)
    .filter((f) => /^config\.toml\.bak-.*-pre-marvis-desktop$/.test(f))
    .sort();
  if (!baks.length) throw new Error(`no config.toml.bak-*-pre-marvis-desktop found in ${CODEX_HOME}`);
  const newest = join(CODEX_HOME, baks[baks.length - 1]);
  say(`restore ${newest} -> ${CONFIG}`);
  if (!DRY) copyFileSync(newest, CONFIG);
  say("done — the desktop app is back on the provider it had before");
  say("note: if cc-switch is managing this file, switch the provider there instead");
  process.exit(0);
}

// ---- read + build -----------------------------------------------------------------------
const original = readFileSync(CONFIG, "utf8");
const catalogPath = join(CODEX_HOME, "model-catalog.json");
if (!existsSync(catalogPath)) {
  throw new Error(`${catalogPath} missing — run install.mjs first (it writes the merged catalog)`);
}
const { text: next, defaultModel, keptTables, droppedTables, droppedContextKeys } =
  buildDesktopConfig(original, { catalogPath, port: PORT, marvisModelIds: CLOUD_IDS });

// ---- report -----------------------------------------------------------------------------
const curModel = (original.match(/^\s*model\s*=\s*"([^"]+)"/m) || [])[1] || "";
say(`config:  ${CONFIG}`);
say(`catalog: ${catalogPath.replace(/\\/g, "/")}`);
say(`default model: ${defaultModel}${CLOUD_IDS.has(curModel) ? " (kept from current config)" : ""}`);
say("");
say("--- new head (before the first [table]) ---");
for (const l of next.split(/\r?\n/).slice(0, 4)) say(`  ${l}`);
say("");
say(`preserved tables: ${keptTables}`);
say(`replaced tables:  ${droppedTables.length ? droppedTables.join(", ") : "none"}`);
say(`dropped context overrides: ${droppedContextKeys.length ? droppedContextKeys.join(", ") + " (each model now uses its catalog window)" : "none"}`);
say(`size: ${original.length} -> ${next.length} bytes`);

if (DRY) {
  say("");
  say("dry run: nothing written. Re-run without --dry-run to apply.");
  process.exit(0);
}

// ---- apply ------------------------------------------------------------------------------
const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
const bak = `${CONFIG}.bak-${stamp}-pre-marvis-desktop`;
copyFileSync(CONFIG, bak);
writeFileSync(CONFIG, next);
say("");
say(`backup: ${bak}`);
say(`wrote:  ${CONFIG}`);
say("");
say("Next:");
say(`  1. make sure the bridge is up:   curl http://127.0.0.1:${PORT}/health`);
say(`  2. restart the ChatGPT desktop app so it re-reads config.toml`);
say(`  3. undo everything with:         node install-desktop.mjs --revert`);
