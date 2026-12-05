"""Generate a headless verification overlay from the live desktop patch.

Reads the `mosi` provider block out of ~/.dsh/profiles/desktop/cordis.patch.yml
and re-emits it as a `--patch` overlay so a headless dsh run exercises the exact
same profile body the desktop app will boot.
"""

import re

import yaml

SRC = r"C:\Users\20484\.dsh\profiles\desktop\cordis.patch.yml"
OUT = r"C:\Users\20484\Documents\Default Project\ops\mosi-verify.patch.yml"


def no_unknown(loader, suffix, node):
    """Keep unknown tags (the loader's `!!js` expressions) instead of failing."""
    if isinstance(node, yaml.ScalarNode):
        return ("!!" + suffix, loader.construct_scalar(node))
    if isinstance(node, yaml.SequenceNode):
        return ("!!" + suffix, loader.construct_sequence(node, deep=True))
    return ("!!" + suffix, loader.construct_mapping(node, deep=True))


class Loader(yaml.SafeLoader):
    pass


Loader.add_multi_constructor("!", no_unknown)

with open(SRC, encoding="utf-8") as handle:
    doc = yaml.load(handle, Loader=Loader)

mosi = next(e for e in doc if e.get("id") == "llm-pi-ai")["config"]["providers"]["mosi"]

overlay = [
    {"id": "llm-pi-ai", "config": {"providers": {"mosi": mosi}}},
    {
        "id": "agent-default-model",
        "config": {"provider": "mosi", "model": "nex-n2.6", "reasoningEffort": "high"},
    },
]

text = yaml.safe_dump(
    overlay,
    allow_unicode=True,
    sort_keys=False,
    default_flow_style=False,
    width=100,
)
# Quote the `off` level key: a YAML 1.1 reader would otherwise parse it as False.
text = re.sub(r"(?m)^(\s*)off:", r"\1'off':", text)

header = (
    "# Verification overlay generated from the mosi block in\n"
    "# ~/.dsh/profiles/desktop/cordis.patch.yml -- proves that exact profile body\n"
    "# passes the llm-pi-ai config schema and serves a real request.\n"
)
with open(OUT, "w", encoding="utf-8", newline="\n") as handle:
    handle.write(header + text)

print(text)
