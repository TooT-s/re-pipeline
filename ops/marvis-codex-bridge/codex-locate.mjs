// Locate the ChatGPT-desktop codex.exe — by asking Windows, never by hardcoding a version path.
//
// Why this module exists: the first version of these scripts embedded
//
//     C:\Program Files\WindowsApps\OpenAI.Codex_26.1123.13983.0_x64__2p2nqsd0c76g0\app\resources\codex.exe
//
// On 2026-12-07 the desktop app auto-updated to 26.1201.5006.0, that directory disappeared, and
// both the verification script and the schema probe started reporting "SKIP / not found" — which
// reads exactly like a broken install when nothing is broken. The version tuple changes on every
// update, so ANY literal path here has a shelf life of weeks.
//
// Resolution order, most authoritative first:
//   1. CODEX_EXE                       — explicit override, also how CI pins a build
//   2. Get-AppxPackage InstallLocation — the deployment API's own answer
//   3. newest OpenAI.Codex_* under WindowsApps — direct listing, when the ACL allows it
//   4. codex.exe on PATH               — npm/global installs
//
// Step 2 is not redundant with step 3: `C:\Program Files\WindowsApps` is ACL-locked for ordinary
// users, so a plain readdir throws and every appx would look absent. Measured on this machine —
// the direct listing returned nothing while the package was installed and working.
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";

const WIN = process.platform === "win32";

export function codexHome() {
  return process.env.CODEX_HOME ?? (WIN ? "C:\\Users\\20484\\.codex" : `${process.env.HOME}/.codex`);
}

/** exe path inside an appx InstallLocation */
const inside = (loc) => `${loc}\\app\\resources\\codex.exe`;

function fromAppx() {
  if (!WIN) return null;
  try {
    const r = spawnSync(
      "powershell",
      ["-NoProfile", "-NonInteractive", "-Command",
        "Get-AppxPackage -Name 'OpenAI.Codex' | Select-Object -First 1 -ExpandProperty InstallLocation"],
      { encoding: "utf8", timeout: 20000, windowsHide: true },
    );
    const loc = (r.stdout ?? "").trim();
    return loc && existsSync(inside(loc)) ? inside(loc) : null;
  } catch {
    return null;
  }
}

function fromWindowsApps() {
  if (!WIN) return null;
  const root = "C:\\Program Files\\WindowsApps";
  try {
    const dirs = readdirSync(root)
      .filter((n) => /^OpenAI\.Codex_/i.test(n))
      // Version-sort descending: the numeric tuple in the folder name IS the app version, so the
      // newest install wins even when an old one lingers after an interrupted update.
      .sort((a, b) => {
        const num = (s) => (s.match(/\d+/g) ?? []).map(Number);
        const x = num(a);
        const y = num(b);
        for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
          const d = (y[i] ?? 0) - (x[i] ?? 0);
          if (d) return d;
        }
        return 0;
      });
    for (const d of dirs) {
      const p = inside(`${root}\\${d}`);
      if (existsSync(p)) return p;
    }
  } catch {
    /* ACL-locked; fromAppx is the path that works there */
  }
  return null;
}

function fromPath() {
  const sep = WIN ? ";" : ":";
  const exts = WIN ? [".exe", ".cmd", ""] : [""];
  for (const dir of (process.env.PATH ?? "").split(sep)) {
    if (!dir) continue;
    for (const ext of exts) {
      const p = WIN ? `${dir}\\codex${ext}` : `${dir}/codex${ext}`;
      try {
        if (existsSync(p)) return p;
      } catch {
        /* keep looking */
      }
    }
  }
  return null;
}

/** Resolve codex.exe, or null when no install is reachable. */
export function findCodexExe() {
  if (process.env.CODEX_EXE) return process.env.CODEX_EXE;
  return fromAppx() ?? fromWindowsApps() ?? fromPath();
}
