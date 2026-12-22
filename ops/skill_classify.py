#!/usr/bin/env python
"""Classify installed skills into seal / rewrite / keep, with stated evidence.

The user asked for three outcomes: seal the unimportant, rewrite the light and
important ones. "Important" cannot be measured directly here -- there is no
usage telemetry (checked: dsh-market/telemetry.json holds only a session id,
and no session archive records loaded skills). So importance is approximated
by two things that ARE observable:

  domain fit     does the skill address this workspace (reverse engineering,
                 DSH itself, the ops/ toolchain) or else general software
                 work, as opposed to an unrelated field?

  loadability    can a model reading the catalogue actually know when to use
                 it? Three sub-signals: does a trigger phrase exist at all,
                 where does it sit relative to the 500-char cap, and how long
                 is the description?

The second one is what makes "rewrite" well-defined: a skill whose trigger is
past the cap is NOT unusable, it is mis-ordered -- moving the trigger sentence
to the front fixes it without changing meaning. A skill with no trigger phrase
anywhere cannot be fixed by reordering, which is why it is called out
separately instead of being quietly rewritten.

This script only prints and writes a report. It never edits a SKILL.md.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CAP = 500

# Domains this workspace actually works in. A skill outside these is a
# candidate for sealing, but the report says WHY so a human can disagree.
#
# Security research is CORE here, not adjacent: this is a reverse-engineering
# workspace with 150+ security skills installed, and AGENTS.md treats vuln
# work as first-class. An earlier version listed it under ADJACENT and sealed
# hunt-xxe, hunt-ssti and evidence-hygiene -- which would have removed the
# skills closest to the actual job.
CORE = [
    'reverse', 'binary', 'ghidra', 'ida', 'jeb', 'jadx', 'kuna', 'zword',
    'frida', 'x64dbg', 'unicorn', 'decompil', 'disasm', 'malware', 'apk',
    'dex', 'smali', 'elf', 'pe ', 'packer', 'obfusc', 'android', 'arm',
    'dsh', 'workspace', 'ops/', 'corpus', 'gate', 'probe', 'mcp', 'xerj',
    'bili', 'ctx_', 'skill', 'agent',
    # security research, first-class in this workspace
    'hunt', 'offensive', 'osint', 'recon', 'exploit', 'pentest', 'bug bounty',
    'bug-bounty', 'vuln', 'cve', 'attack', 'xss', 'sqli', 'ssrf', 'xxe',
    'ssti', 'csrf', 'jwt', 'oauth', 'saml', 'idor', 'lfi', 'rce', 'payload',
    'red team', 'redteam', 'evidence', 'burp', 'fuzzing', 'brute force',
    'clickjacking', 'open redirect', 'file upload', 'race condition',
]
ADJACENT = [
    'security', 'hunt-', 'offensive', 'osint', 'recon', 'exploit', 'pentest',
    'bug-bounty', 'vuln', 'cve', 'audit', 'review', 'debug', 'test',
    'windows', 'linux', 'python', 'rust', 'node', 'cli', 'git', 'ci',
]
FOREIGN = [
    'cad', 'pcb', 'fea', 'print3d', 'robot', 'implicit', 'ezdxf', 'sendcutsend',
    'render', 'office', 'ppt', 'xlsx', 'docx', 'pdf', 'imagegen', 'image-',
    'nano-banana', 'meituan', 'wps', 'marvis', 'tencent', 'okta', 'm365',
    'novnc', '知识库',
]

# Substring matching produced absurd results on the first run: `fea` matched
# "Freemarker", `image-` matched inside other words, so hunt-ssti was ruled
# "outside this workspace" and test-driven-development was too. Tokenise and
# match whole words, and keep the FOREIGN list to terms that cannot appear
# inside an unrelated word.
FOREIGN_WORDS = {
    'cad', 'pcb', 'fea', 'print3d', 'robot', 'ezdxf', 'sendcutsend', 'office',
    'ppt', 'pptx', 'xlsx', 'docx', 'pdf', 'imagegen', 'meituan', 'wps',
    'marvis', 'tencent', 'okta', 'm365', 'novnc', 'kicad', 'slice', 'slicer',
}
FOREIGN_PHRASES = [
    'nano-banana', 'implicit cad', 'engineering drawing', '3d print',
    'bambu', 'orca slicer', 'knowledge base', 'shopify',
]

TRIG = re.compile(
    r'(?:use when|when the|use this|use for|trigger|触发|当用户|适用于|用于|'
    r'when asked|when you|if the user)', re.I)

_TOK = re.compile(r'[a-z0-9]+')


def _tokens(text):
    return set(_TOK.findall(text.lower()))


def domain_of(name, desc):
    """Whole-token matching, so `fea` cannot fire on 'Freemarker'."""
    text = (name + ' ' + desc).lower()
    toks = _tokens(text)
    f = len(toks & FOREIGN_WORDS)
    f += sum(1 for p in FOREIGN_PHRASES if p in text)
    c = sum(1 for k in CORE if k in text)
    a = sum(1 for k in ADJACENT if k in text)
    if f and f >= c:
        return 'foreign', f'foreign={f} core={c} adjacent={a}'
    if c:
        return 'core', f'core={c} foreign={f}'
    if a:
        return 'adjacent', f'adjacent={a} core={c}'
    return 'unclear', f'all zero'


def loadability(desc):
    """Return (bucket, evidence)."""
    n = len(desc)
    m = TRIG.search(desc)
    if not m:
        return 'no-trigger', f'desc={n} no trigger phrase anywhere'
    pos = m.start()
    if pos >= CAP:
        return 'trigger-hidden', f'desc={n} trigger at {pos} (past {CAP})'
    if n > CAP:
        return 'too-long', f'desc={n} trigger at {pos} (visible), over cap'
    return 'ok', f'desc={n} trigger at {pos}'


def decide(domain, load):
    """Map (domain, loadability) to an action, with the rule named.

    Sealing removes a skill from the catalogue, so it is reserved for cases
    where two signals agree: the domain is outside this workspace AND the
    description gives no way to know when to load it. An adjacent skill is
    never sealed on domain alone -- `handoff`, `incremental-refactor` (part of
    audit-loop) and `windows-scheduled-task-acl-guard` all read as adjacent
    but are used here, and an earlier rule sealed them.
    """
    if domain == 'foreign':
        # outside the workspace: seal only if it is also unloadable
        if load == 'ok':
            return 'REVIEW', 'foreign domain but loadable: seal only if you agree'
        return 'SEAL', 'domain: outside this workspace, and unloadable'
    if load == 'ok':
        return 'KEEP', 'loadable and in scope'
    if load == 'trigger-hidden':
        return 'REWRITE', 'reorder: move trigger above the cut'
    if load == 'too-long':
        return 'REWRITE', 'trim: trigger visible, length over cap'
    if load == 'no-trigger':
        if domain in ('core', 'adjacent'):
            return 'REWRITE', 'add-trigger: in-scope skill with no trigger phrase'
        return 'REVIEW', 'no-trigger, unclear domain: needs a human call'
    return 'REVIEW', 'unclassified'


def main():
    inv = os.path.join(ROOT, '.tmp', 'skill_inventory.json')
    rows = json.load(open(inv, encoding='utf-8'))

    out = []
    counts = {}
    for r in rows:
        # After a SEAL the inventory still names the old location; skip rows
        # whose SKILL.md has moved to skills-disabled/ instead of crashing.
        if not os.path.isfile(r['path']):
            counts['MOVED'] = counts.get('MOVED', 0) + 1
            continue
        txt = open(r['path'], encoding='utf-8', errors='replace').read()
        m = re.search(r'^---\s*\n(.*?)\n---', txt, re.S)
        fm = m.group(1) if m else ''
        dm = re.search(r'description:\s*(.+)', fm)
        desc = dm.group(1).strip().strip('"\'') if dm else ''
        domain, dev = domain_of(r['name'], desc)
        load, lev = loadability(desc)
        action, rule = decide(domain, load)
        r.update(domain=domain, domain_ev=dev, load=load, load_ev=lev,
                 action=action, rule=rule, desc=desc)
        counts[action] = counts.get(action, 0) + 1

    # ---- console summary -------------------------------------------------
    print(f'{len(rows)} skills classified')
    for k in ('KEEP', 'REWRITE', 'SEAL', 'REVIEW'):
        if k in counts:
            print(f'  {k:<8} {counts[k]}')
    print()
    print('by (domain, loadability):')
    pairs = {}
    for r in rows:
        key = (r['domain'], r['load'])
        pairs[key] = pairs.get(key, 0) + 1
    for (d, l), n in sorted(pairs.items(), key=lambda x: -x[1]):
        print(f'  {d:<10} {l:<15} {n}')

    # ---- report ----------------------------------------------------------
    # Persist the verdicts next to the inventory so the apply step reads the
    # same decision the report shows, instead of recomputing and drifting.
    json.dump(rows, open(inv, 'w', encoding='utf-8'),
              ensure_ascii=False, indent=1)

    out.append('# Skill classification — seal / rewrite / keep')
    out.append('')
    out.append(f'{len(rows)} skills. Every row states the evidence it was '
               f'decided on, so a disagreement is checkable rather than '
               f'a matter of taste.')
    out.append('')
    out.append('Importance is approximate: this machine records no skill '
               'usage telemetry (checked `~/.dsh/dsh-market/telemetry.json` — '
               'it holds a session id only), so domain fit stands in for it. '
               'Reordering a trigger is safe; sealing is reversible by moving '
               'the directory back.')
    out.append('')
    out.append('| action | count | rule |')
    out.append('|---|---:|---|')
    for k in ('SEAL', 'REWRITE', 'KEEP', 'REVIEW'):
        if k in counts:
            rules = sorted({r['rule'].split(':')[0] for r in rows
                            if r['action'] == k})
            out.append(f'| **{k}** | {counts[k]} | {", ".join(rules)} |')
    out.append('')

    for action, title in (('SEAL', 'SEAL candidates'),
                          ('REWRITE', 'REWRITE'),
                          ('KEEP', 'KEEP'),
                          ('REVIEW', 'REVIEW')):
        sel = [r for r in rows if r['action'] == action]
        if not sel:
            continue
        out.append(f'## {title} ({len(sel)})')
        out.append('')
        out.append('| skill | domain | loadability | evidence | rule |')
        out.append('|---|---|---|---|---|')
        for r in sorted(sel, key=lambda x: x['name']):
            out.append(f"| `{r['name']}` | {r['domain']} | {r['load']} | "
                       f"{r['load_ev']} | {r['rule']} |")
        out.append('')

    dst = os.path.join(ROOT, 'reports', 'skill-classification.md')
    open(dst, 'w', encoding='utf-8').write('\n'.join(out) + '\n')
    print(f'\nwrote {dst}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
