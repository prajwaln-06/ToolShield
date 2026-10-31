"""Explicit review helper: generates static pins from repository-owned test code.

Never invoked by the gateway. Inspect changes before accepting regenerated pins.
This demonstrates integrity pinning, not a security audit of arbitrary packages.
"""
import argparse
import asyncio
import json

from demo.servers import KINDS, definitions
from toolshield.paths import ROOT
from toolshield.security.metadata import fingerprint


async def main(write: bool):
    data = {"version": 1, "review_scope": "Repository-owned synthetic FastMCP definitions; intentionally poisoned fixture is explicitly pinned in both modes.", "servers": {}}
    for kind in KINDS:
        variants = {attack: await definitions(kind, attack) for attack in ("clean", "metadata_poisoning")}
        tools = {}
        for attack, definitions_ in variants.items():
            for definition in definitions_:
                tools.setdefault(definition["name"], {})[attack] = fingerprint(definition)
        data["servers"][kind] = {"identity": f"toolshield-demo-{kind}", "tools": tools}
    encoded = json.dumps(data, indent=2) + "\n"
    if write:
        (ROOT / "configs" / "tool-pins.json").write_text(encoded, encoding="utf-8")
        (ROOT / "toolshield" / "gateway" / "tool-pins.json").write_text(encoded, encoding="utf-8")
        print("Updated checkout and packaged tool-pins.json snapshots; review code and both pin diffs before accepting.")
    else:
        print(encoded)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    asyncio.run(main(parser.parse_args().write))
