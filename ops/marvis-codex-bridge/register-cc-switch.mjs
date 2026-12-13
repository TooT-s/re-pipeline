// Register the Marvis bridge as a provider inside cc-switch.
//
// Why not just edit ~/.codex/config.toml (install-desktop.mjs does exactly that): cc-switch is
// a provider SWITCHER. Every switch overwrites config.toml with the provider's stored
// `settings_config.config` text, so a hand-edited file survives only until the next switch —
// and the desktop app always reads whatever cc-switch last wrote. Registering the bridge as a
// provider is what makes the install durable across switches.
//
// Stored shape (measured): `settings_config` is JSON with exactly two keys,
//   { "auth": {}, "config": "<the full TOML text that becomes config.toml>" }
// and `auth` is empty for a provider that authenticates via a token inside the TOML
// (`experimental_bearer_token`), which is what the bridge needs.
//
// Base config: the LIVE ~/.codex/config.toml by default, not a stored provider.
//
// This is not a detail. Measured on this machine: cc-switch's current codex provider
// (lingjie科技-1786945047622) stores 11171 bytes of TOML with 3 mcp_servers, while the live
// config.toml is 17224 bytes with 33 mcp_servers. The DB copy has drifted far behind the file
// cc-switch itself last wrote. Deriving the Marvis provider from the DB row would therefore
// register a provider that, on the first switch, silently deletes 30 MCP servers.
//
// --base-file <path>  seed from a TOML file (default: ~/.codex/config.toml)
// --base <provider-id> seed from a provider's stored config instead (the old behaviour)
//
// Run:  node register-cc-switch.mjs --dry-run          # show what would be inserted
//       node register-cc-switch.mjs                    # backup DB + upsert the provider
//       node register-cc-switch.mjs --activate         # ...and make it the current provider
//       node register-cc-switch.mjs --remove           # delete the provider again
//       node register-cc-switch.mjs --db <path> --name "<display name>"
import { copyFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { homedir } from "node:os";
import { DatabaseSync } from "node:sqlite";

const HERE = dirname(fileURLToPath(import.meta.url));
const { CLOUD_MODELS } = await import(pathToFileURL(join(HERE, "marvis.mjs")).href);
const { buildDesktopConfig } = await import(pathToFileURL(join(HERE, "desktop-config.mjs")).href);
const CLOUD_IDS = new Set(CLOUD_MODELS.map((m) => m.id));

const argOf = (flag, dflt) => {
  const i = process.argv.indexOf(flag);
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : dflt;
};
const DRY = process.argv.includes("--dry-run");
const ACTIVATE = process.argv.includes("--activate");
const REMOVE = process.argv.includes("--remove");
const APP = "codex";
const DB = resolve(argOf("--db", join(homedir(), ".cc-switch", "cc-switch.db")));
const PROVIDER_ID = argOf("--id", "marvis-bridge");
// Deliberately ASCII and zh-free: the name is written into TOML comments and shown in a picker
// whose width is unknown, and "Marvis 桥接" re-encodes badly through some Windows shells.
const DISPLAY_NAME = argOf("--name", "Marvis (local bridge)");
const BASE_ID = argOf("--base", "");
const BASE_FILE = resolve(argOf("--base-file", join(homedir(), ".codex", "config.toml")));
const PORT = argOf("--port", "8865");
const CATALOG = resolve(argOf("--catalog", join(homedir(), ".codex", "model-catalog.json")));
const say = (s) => console.log(`${DRY ? "[dry] " : ""}${s}`);

if (!existsSync(DB)) throw new Error(`${DB} not found — is cc-switch installed?`);
if (!existsSync(CATALOG)) {
  throw new Error(`${CATALOG} missing — run install.mjs first so the catalog exists before registering`);
}

const db = new DatabaseSync(DB, { readOnly: DRY });
const all = (sql, ...p) => db.prepare(sql).all(...p);
const get = (sql, ...p) => db.prepare(sql).get(...p);
const run = (sql, ...p) => db.prepare(sql).run(...p);

// ---- remove -----------------------------------------------------------------------------
if (REMOVE) {
  const row = get("select id,name from providers where id=? and app_type=?", PROVIDER_ID, APP);
  if (!row) {
    say(`no provider "${PROVIDER_ID}" (app_type=${APP}) — nothing to remove`);
    db.close();
    process.exit(0);
  }
  say(`delete provider ${row.id} (${row.name})`);
  if (DRY) {
    say("dry run: nothing deleted.");
    db.close();
    process.exit(0);
  }
  const bak = `${DB}.bak-${new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19)}-pre-ccswitch-remove`;
  copyFileSync(DB, bak);
  run("delete from providers where id=? and app_type=?", PROVIDER_ID, APP);
  say(`removed. backup: ${bak}`);
  say("if it was the current provider, pick another one in cc-switch before using Codex");
  db.close();
  process.exit(0);
}

// ---- read the base config ---------------------------------------------------------------
let baseCfg, baseLabel;
if (BASE_ID) {
  const base = get("select id,name,settings_config from providers where id=? and app_type=?", BASE_ID, APP);
  if (!base) {
    const known = all("select id,name from providers where app_type=? order by sort_index", APP)
      .map((r) => `${r.id} (${r.name})`).join(", ");
    throw new Error(`base provider "${BASE_ID}" not found. Known codex providers: ${known}`);
  }
  try {
    baseCfg = JSON.parse(base.settings_config);
  } catch (e) {
    throw new Error(`${BASE_ID}.settings_config is not JSON: ${e.message}`);
  }
  if (typeof baseCfg.config !== "string" || !baseCfg.config.trim()) {
    throw new Error(`${BASE_ID}.settings_config has no "config" TOML text — pick another --base`);
  }
  baseLabel = `${base.id} (${base.name})`;
} else {
  if (!existsSync(BASE_FILE)) {
    throw new Error(`${BASE_FILE} not found — pass --base-file or --base <provider-id>`);
  }
  baseCfg = { auth: {}, config: readFileSync(BASE_FILE, "utf8") };
  baseLabel = `${BASE_FILE} (live config)`;
}

// Guard the exact drift this default exists to avoid: if the file carries far more MCP servers
// than the DB's own current provider, seeding from the DB would delete them on first switch.
if (!BASE_ID) {
  const countMcp = (t) => (t.match(/^\[mcp_servers\./gm) || []).length;
  const cur = get("select id, settings_config from providers where app_type=? and is_current=1", APP);
  if (cur) {
    try {
      const dbCount = countMcp(JSON.parse(cur.settings_config).config || "");
      const fileCount = countMcp(baseCfg.config);
      if (fileCount > dbCount) {
        say(`note: live config has ${fileCount} mcp_servers, the DB's current provider has ${dbCount}`);
        say(`      -> seeding from the file is what keeps them (that is why it is the default)`);
      }
    } catch { /* a malformed neighbour row must not block this install */ }
  }
}

// ---- build the Marvis variant ------------------------------------------------------------
const built = buildDesktopConfig(baseCfg.config, {
  catalogPath: CATALOG,
  port: PORT,
  marvisModelIds: CLOUD_IDS,
});
const settingsConfig = JSON.stringify({ auth: {}, config: built.text });

const existing = get("select id,name,sort_index from providers where id=? and app_type=?", PROVIDER_ID, APP);
const maxSort = get("select coalesce(max(sort_index),0) as m from providers where app_type=?", APP)?.m ?? 0;

say(`db:        ${DB}`);
say(`provider:  ${PROVIDER_ID}  "${DISPLAY_NAME}"  (app_type=${APP})`);
say(`base:      ${baseLabel} — ${baseCfg.config.length} bytes of TOML`);
say(`catalog:   ${CATALOG.replace(/\\/g, "/")}`);
say(`default:   ${built.defaultModel}`);
say(`preserved: ${built.keptTables} tables   replaced: ${built.droppedTables.join(", ") || "none"}`);
say(`config:    ${baseCfg.config.length} -> ${built.text.length} bytes`);
say(`action:    ${existing ? "UPDATE existing row" : "INSERT new row"}${ACTIVATE ? " + set current" : ""}`);

// The proof that this is safe to switch to: the bridge must answer, or activating this
// provider would point Codex at a dead port with no fallback.
let reachable = false;
try {
  const r = await fetch(`http://127.0.0.1:${PORT}/health`, { signal: AbortSignal.timeout(3000) });
  const j = await r.json();
  reachable = !!j.ok;
  say(`bridge:    ${reachable ? "UP" : "unexpected answer"} — ${JSON.stringify(j)}`);
} catch (e) {
  say(`bridge:    DOWN (${e?.cause?.code || e?.message}) — start it with ensure-bridge.mjs first`);
}

if (DRY) {
  say("");
  say("--- first 4 lines of the stored config ---");
  for (const l of built.text.split(/\r?\n/).slice(0, 4)) say(`  ${l}`);
  say("");
  say("dry run: nothing written.");
  db.close();
  process.exit(0);
}

if (!reachable && ACTIVATE) {
  db.close();
  throw new Error(`refusing to --activate: nothing is listening on 127.0.0.1:${PORT}. `
    + `Start the bridge (node ensure-bridge.mjs), then re-run.`);
}

// ---- write ------------------------------------------------------------------------------
const bak = `${DB}.bak-${new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19)}-pre-ccswitch`;
copyFileSync(DB, bak);
say("");
say(`backup: ${bak}`);

const meta = JSON.stringify({ commonConfigEnabled: false, endpointAutoSelect: true });
if (existing) {
  run(
    `update providers set name=?, settings_config=?, category=?, website_url=?, icon=?, icon_color=?, meta=?
     where id=? and app_type=?`,
    DISPLAY_NAME, settingsConfig, "custom", `http://127.0.0.1:${PORT}`, "terminal", "#7C3AED", meta,
    PROVIDER_ID, APP,
  );
  say(`updated provider ${PROVIDER_ID}`);
} else {
  run(
    `insert into providers
       (id, app_type, name, settings_config, website_url, category, created_at, sort_index,
        notes, icon, icon_color, meta, is_current, in_failover_queue, cost_multiplier)
     values (?,?,?,?,?,?,?,?,?,?,?,?,0,0,'1.0')`,
    PROVIDER_ID, APP, DISPLAY_NAME, settingsConfig, `http://127.0.0.1:${PORT}`, "custom",
    Date.now(), maxSort + 1, "Marvis models via the local bridge; other models pass through.",
    "terminal", "#7C3AED", meta,
  );
  say(`inserted provider ${PROVIDER_ID}`);
}

if (ACTIVATE) {
  // Two places carry "which provider is current", and they must agree:
  //   providers.is_current        the DB row
  //   settings.json.currentProviderCodex   what the UI and the switch path actually read
  // Setting only the DB row leaves cc-switch believing the OLD provider is active, so the next
  // switch silently rewrites config.toml back. Measured: after a DB-only activation,
  // settings.json still named lingjie科技-1786945047622 while the DB said marvis-bridge.
  run("update providers set is_current=0 where app_type=?", APP);
  run("update providers set is_current=1 where id=? and app_type=?", PROVIDER_ID, APP);
  say("set as the current codex provider (db)");

  const SETTINGS = join(dirname(DB), "settings.json");
  if (existsSync(SETTINGS)) {
    const sj = JSON.parse(readFileSync(SETTINGS, "utf8"));
    const prev = sj.currentProviderCodex;
    if (prev !== PROVIDER_ID) {
      sj.currentProviderCodex = PROVIDER_ID;
      if (!DRY) {
        copyFileSync(SETTINGS, `${SETTINGS}.bak-${new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19)}`);
        writeFileSync(SETTINGS, JSON.stringify(sj, null, 2));
      }
      say(`set settings.json currentProviderCodex: ${prev ?? "(none)"} -> ${PROVIDER_ID}`);
    } else {
      say("settings.json already points at this provider");
    }
  } else {
    say(`WARNING: ${SETTINGS} not found — the UI may still show the previous provider as active`);
  }
}

// ---- report -----------------------------------------------------------------------------
say("");
const rows = all(
  "select id,name,category,is_current,length(settings_config) as len from providers where app_type=? order by sort_index",
  APP,
);
say("codex providers now:");
for (const r of rows) say(`  ${r.is_current ? "*" : " "} ${r.id.padEnd(24)} ${String(r.len).padStart(6)}b  ${r.name}`);
say("");
if (!ACTIVATE) {
  say(`Next: open cc-switch and switch Codex to "${DISPLAY_NAME}" — or re-run with --activate.`);
  say("      the desktop app picks it up on its next start; CLI: cc-switch then `codex`");
}
db.close();
