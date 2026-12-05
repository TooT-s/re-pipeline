# Shell interop bench — pwsh vs Git Bash on this workstation

Measured 2026-11-20. Harness: `reports/shell-interop-bench.ps1` (re-runnable, `-Quick`
skips the 24k-file scan). Raw log: `reports/shell-bench.txt`.

- OS: Windows NT 10.0.26200.0
- PowerShell: 7.6.6 (`pwsh.exe`)
- Bash: Git Bash 5.3.15(2)-release, `D:\Git\usr\bin\bash.exe`
- cwd/tree: this workspace (≈24 380 `*.md` matches, node_modules included)

## Method

- **Spawn latency**: 2 warmups + n=20, `Stopwatch` around `& <child> …`, reported as
  min/median/p95. Timed from inside pwsh, so a few ms of `&` dispatch overhead applies
  equally to every variant.
- **Whole-tree task**: n=5, `find . -name "*.md" -type f | wc -l` vs
  `(Get-ChildItem -Recurse -File -Filter *.md).Count`.
- **Interop probes**: native `node` as the argv receiver, native `python` for path and
  encoding behaviour, `cmd.exe` for echo encoding. Each probe varies one factor.
- **Negative controls**: `MSYS2_ARG_CONV_EXCL='*'`, `MSYS_NO_PATHCONV=1`,
  `PYTHONIOENCODING=utf-8` — every claimed rewrite/encoding effect was re-run with its
  control, and the control had to change the outcome.

## 1. Spawn latency

| entry | min | median | p95 |
|---|---|---|---|
| `pwsh -NoProfile -NonInteractive -Command 'exit 0'` | 158.8 | **162.2** | 167.8 |
| `bash -lc 'exit 0'` (login shell) | 229.1 | **238.9** | 247.4 |
| `bash --noprofile --norc -c 'exit 0'` | 19.3 | **20.6** | 21.5 |
| `bash -c 'export PATH=/usr/bin:/bin:$PATH; exit 0'` | 19.4 | **20.0** | 21.0 |

`pwsh` with its real profile (med 181.7 ms, n=10) is only ~20 ms worse than `-NoProfile`;
the profile files are empty (`Microsoft.PowerShell_profile.ps1` = 0 bytes).

Repeat run of the same harness (`-Quick`): 161.9 / 242.9 / 20.6 / 20.4 ms — medians stable
to ~4 ms across runs.

**A login bash is 77 ms slower than pwsh.** The 20 ms number belongs to bash *without*
profiles — see §5 for what that costs.

## 2. Same task over the real tree

| shell | command | count | median time |
|---|---|---|---|
| bash (login) | `find . -name "*.md" -type f \| wc -l` | 24 369 | 16 208 ms |
| pwsh | `(Get-ChildItem -Recurse -File -Filter *.md).Count` | 24 380 | 11 184 ms |

The counts differ because the predicates do:

| predicate | count |
|---|---|
| `find . -name "*.md" -type f` (case-sensitive, regular files only) | 24 369 |
| `find . -iname "*.md" -type f` | 24 370 |
| `find . -iname "*.md"` (includes dirs/symlinks) | 24 383 |
| `Get-ChildItem -Recurse -File -Filter *.md` (case-insensitive) | 24 380 |

So on this tree pwsh is also ~30 % faster for a big walk; "bash is faster" holds only for
process startup without profiles.

## 3. MSYS argv rewrite (receiver: native `node`, prints `argv.slice(1)`)

| arg handed to `node` | default | `MSYS2_ARG_CONV_EXCL='*'` | `MSYS_NO_PATHCONV=1` |
|---|---|---|---|
| `/etc/passwd` | `D:/Git/etc/passwd` | `/etc/passwd` | `/etc/passwd` |
| `/c/Windows/win.ini` | `C:/Windows/win.ini` | `/c/Windows/win.ini` | `/c/Windows/win.ini` |
| `/tmp/x` | `C:/Users/20484/AppData/Local/Temp/x` | `/tmp/x` | `/tmp/x` |
| `//server/share` | `//server/share` | `//server/share` | `//server/share` |
| `--path=/a/b` | `--path=A:/b` → node rejects the flag | `--path=/a/b` | `--path=/a/b` |
| `C:/Windows/win.ini` | unchanged | unchanged | unchanged |
| `-x` | passed as an option (no rewrite) | same | same |

Two independent controls (`MSYS2_ARG_CONV_EXCL='*'` and the older `MSYS_NO_PATHCONV=1`)
both restore the literal argument, so the rewrite is MSYS path conversion, not a node quirk.

Unquoted backslashes are a separate bash-level trap:
`node … C:\Windows\win.ini` arrives as `C:Windowswin.ini`.

## 4. Paths inside program text are not converted

| probe | result |
|---|---|
| `python probe.py` printing `os.path.exists("/c/Windows/win.ini")` | `False` |
| same file, `os.path.exists(r"C:\Windows\win.ini")` | `True` |
| `python argv.py /c/Windows/win.ini` → `sys.argv[1]` | `C:/Windows/win.ini` |

Only argv crosses the MSYS translation layer. A POSIX path embedded in `-c` source, a
config value, or a heredoc stays POSIX and will not open on a native Windows tool.

## 5. `PATH` and coreutils visibility

| tool | `bash -lc` | `bash --noprofile --norc` | `bash -c` + `export PATH=/usr/bin:/bin:$PATH` |
|---|---|---|---|
| `tail` | `/usr/bin/tail` | MISSING | `/usr/bin/tail` |
| `grep` | `/usr/bin/grep` | MISSING | `/usr/bin/grep` |
| `sed` | `/usr/bin/sed` | MISSING | `/usr/bin/sed` |
| `awk` | `/usr/bin/awk` | MISSING | `/usr/bin/awk` |
| `find` | `/usr/bin/find` | **`C:\WINDOWS\system32\find.exe`** | `/usr/bin/find` |
| `sort` | `/usr/bin/sort` | **`C:\WINDOWS\system32\sort.exe`** | `/usr/bin/sort` |
| `jq` | `/d/jq/jq` | MISSING | MISSING |

The `find`/`sort` rows are the dangerous ones: without profiles those names resolve to
Windows' own text utilities, which share nothing with the GNU tools except the name.

`jq` is **not** on the Windows `PATH` (`Get-Command jq` finds nothing in pwsh) — it reaches
bash only through the login profile, which adds `D:\jq`. So an explicit-`PATH` bash gets
coreutils but not `jq`; a login bash gets both, at 239 ms.

## 6. Exit codes

| case | result |
|---|---|
| `bash -c 'exit 7'` | 7 |
| `pwsh -Command 'exit 7'` | 7 |
| `bash -c 'nosuchcmd'` | 127 |
| `pwsh -Command 'nosuchcmd'` | **1** |

Both propagate an explicit exit code; only bash distinguishes "command not found" (127).

## 7. Non-ASCII round trip (exact string + SHA-256 of UTF-8 bytes)

| path | exact | note |
|---|---|---|
| bash → `cmd /c echo 中文测试` | ✅ | identical hash to the pwsh case |
| pwsh → `cmd /c echo 中文测试` | ✅ | |
| bash → `python -c "print('中文测试')"` | ❌ | code points become `FFFD FFFD FFFD 0132 …` |
| bash → same, `PYTHONIOENCODING=utf-8` | ✅ | |
| pwsh → same python, no env | ❌ | **identical mojibake hash** |

The Python case is Python's pipe encoding, not a bash defect — it fails the same way under
pwsh, and the same env var fixes both.

## 8. Policy surface (static)

`v3/out/plugin/index.js:129` — `const SHELL_TOOLS = new Set(['bash', 'pwsh'])`;
`:132` `WRITE_TOOLS = write/edit/apply_patch`; `:138` `ESCAPE_TOOLS =
subagent/subagent_fork/audit_spawn/audit_fix`. Shell identity buys no change in approval or
sandbox behaviour; both names are gated the same way.

## Corrections to earlier informal numbers

- "bash `-lc` ≈ 20 ms" was wrong: that measurement had `--noprofile --norc` in front of
  `-lc`, i.e. the login flag with profiles disabled. A real login shell is 239 ms —
  **slower** than pwsh.
- The bash→python mojibake was first read as "a bash pipe problem". The negative control
  (same mojibake under pwsh, fixed by `PYTHONIOENCODING`) shows it is Python's stdout
  encoding.

## Threats to validity

- One machine, one session, warm filesystem cache. §1 medians are stable to a few ms; §2
  numbers are dominated by a 24k-file tree that includes `node_modules` and will move on
  other trees.
- `n=5` for the whole-tree task is enough to see a 30 % gap, not enough for a tight
  interval. The p95 on bash (22 873 ms) shows cache/AV noise.
- Encoding probes cover `python` and `cmd` only; JVM (`-Dfile.encoding`) and other runtimes
  may differ.

## Conclusion

Keep `pwsh` as the first-class shell; call `bash -c` with an explicit `PATH` for POSIX
pipelines (20 ms), and reserve `bash -lc` for when login-provided `PATH` entries (`jq`) are
genuinely needed. Never cross the boundary with `/xxx` arguments or POSIX paths inside
program text. These rules are distilled into `AGENTS.md` §5.
