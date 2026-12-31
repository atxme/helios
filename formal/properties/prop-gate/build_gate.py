#!/usr/bin/env python3
"""Consolidate the property registries into PROP-GATE.md (``--write``), or check it."""

import collections
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "../../.."))
NAMES = ["enr", "ide", "fra", "cle", "etat", "vie", "obs"]
CATALOGUE = "docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md"
REPORT = os.path.join(HERE, "PROP-GATE.md")


def load():
    registries = {}
    for name in NAMES:
        path = os.path.join(HERE, "..", f"prop-{name}", f"prop-{name}.yaml")
        with open(path, encoding="utf-8") as source:
            registries[name] = yaml.safe_load(source)
    return registries


def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + " --- |" * len(header)]
    return "\n".join(lines + ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows])


def consolidate(registries):
    errors = []
    cards = [card for doc in registries.values() for card in doc["properties"]]
    seen = collections.Counter(card["id"] for card in cards)
    errors += [f"duplicate identifier {pid}" for pid, count in seen.items() if count > 1]
    with open(os.path.join(ROOT, CATALOGUE), encoding="utf-8") as source:
        wanted = re.findall(r"^\| ((?:ENR|IDE|FIL|AUT|FRA|CLE|ETAT|VIE|OBS)-0\d) \|", source.read(), re.M)
    stated = {card["obligation"]["id"] for card in cards if card["kind"] == "elementary"}
    errors += [f"no elementary property for {item}" for item in wanted if item not in stated]
    verdicts = {card["current_result"]["verdict"] for card in cards}
    if verdicts != {"ouverte"}:
        errors.append(f"a verdict is claimed before any model: {sorted(verdicts)}")

    blocks = collections.defaultdict(list)
    for card in cards:
        for carrier in card["carriers"]:
            blocks[carrier].append(card["id"])
    totals = [
        (
            f"[PROP-{name.upper()}](../prop-{name}/prop-{name}.yaml)",
            len(doc["properties"]),
            sum(c["kind"] == "elementary" for c in doc["properties"]),
            sum(c["kind"] == "reachability" for c in doc["properties"]),
            len({c["obligation"]["id"] for c in doc["properties"]}),
            len(doc["limits"]),
        )
        for name, doc in registries.items()
    ]
    order = sorted(blocks, key=lambda b: (b.split("-")[0], b))
    generated = {
        "registres": table(["Registre", "Fiches", "Élémentaires", "Atteignabilité", "Obligations", "Limites"], totals)
        + f"\n\n{len(cards)} fiches, {len(wanted)} obligations du catalogue, toutes `ouverte`.",
        "blocs": table(
            ["Bloc porteur", "Fiches", "Obligations"],
            [(b, len(blocks[b]), ", ".join(sorted({i.rsplit('-', 1)[0] for i in blocks[b]}))) for b in order],
        ),
    }
    return generated, errors


def main(argv):
    generated, errors = consolidate(load())
    with open(REPORT, encoding="utf-8") as source:
        current = source.read()
    text = current
    for key, body in generated.items():
        pattern = re.compile(f"(<!-- BEGIN:{key} -->\n).*?(<!-- END:{key} -->)", re.S)
        if not pattern.search(text):
            errors.append(f"block {key} is missing")
        text = pattern.sub(lambda m: m.group(1) + body + "\n" + m.group(2), text)
    if "--write" in argv:
        with open(REPORT, "w", encoding="utf-8") as out:
            out.write(text)
    elif text != current:
        errors.append("PROP-GATE.md differs from the registries")
    for error in errors:
        print("ERROR", error)
    print(f"registries={len(NAMES)} errors: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
