"""Checks of the B16 registries (PROP-ETAT, PROP-ENR): the B14 card rules, that
every quoted clause is in the document and every written event exists, that the
obligations are carried or declared pending, and that the tables of the Markdown
document are the ones of the registry. `--write` rewrites those tables; the
invalid cases beside the registry are replayed on every run."""
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
for part in ("prop-schema", "prop-fra"):
    sys.path.insert(0, os.path.join(HERE, "..", part))
sys.dont_write_bytecode = True
import check_prop_schema as schema  # noqa: E402
from check_props import patch  # noqa: E402


def flat(text):
    return " ".join(text.replace("’", "'").split())


def cell(text):
    return " ".join(str(text).split()).replace("|", "\\|")


def blocks(doc):
    """The generated tables, by marker name."""
    cards = doc["properties"]
    coverage = ["| Obligation | Objectif | Fiches |", "| --- | --- | --- |"]
    listed = []
    for obligation in doc["obligations"]:
        own = [card for card in cards if card["obligation"]["id"] == obligation]
        objective = own[0]["obligation"]["objective"] if own else ""
        coverage.append(f"| {obligation} | {cell(objective)} | {', '.join(c['id'] for c in own)} |")
        listed += [f"### {obligation}", ""]
        listed += ["| Fiche | Nature | Résumé | Énoncé |", "| --- | --- | --- | --- |"]
        listed += [
            f"| {c['id']} | {c['kind']} | {cell(c['summary'])} | {cell(c['formal']['statement'])} |"
            for c in own
        ]
        listed.append("")
    tables = {
        "couverture": "\n".join(coverage),
        "proprietes": "\n".join(listed).rstrip(),
        "limites": "\n".join(f"- {' '.join(limit.split())}" for limit in doc["limits"]),
    }
    disclosed = [card for card in cards if "compromise" in card]
    if disclosed:
        rows = ["| Fiche | Revendiqué sous | Non revendiqué sous |", "| --- | --- | --- |"]
        rows += [
            f"| {c['id']} | {', '.join(c['compromise'].get('claimed') or [])} | {', '.join(c['compromise'].get('not_claimed') or [])} |"
            for c in disclosed
        ]
        tables["divulgations"] = "\n".join(rows)
    return tables


def profiles():
    """The identifiers of adversary.yaml a card may claim or leave out."""
    path = os.path.join(ROOT, "formal/specification/reference/spec-adversary/adversary.yaml")
    with open(path, encoding="utf-8") as source:
        return set(re.findall(r"\bid: (ADV-[A-Z0-9-]+)", source.read()))


def render(doc, text):
    """`text` with its generated blocks rewritten, and the missing markers."""
    missing = []
    for name, body in blocks(doc).items():
        begin, end = f"<!-- BEGIN:{name} -->", f"<!-- END:{name} -->"
        if text.count(begin) != 1 or text.count(end) != 1:
            missing.append(name)
            continue
        head, rest = text.split(begin)
        text = f"{head}{begin}\n{body}\n{end}{rest.split(end)[1]}"
    return text, missing


def check(doc, markdown, ref, numbers):
    """The errors of a registry and of its document, as (rule, message)."""
    errors = list(schema.validate_property_registry(doc, ref))
    family = doc["task"].split("-")[1]
    for card in doc.get("properties", []):
        pid, spec = card["id"], card["normative_spec"]
        with open(os.path.join(ROOT, spec["document"]), encoding="utf-8") as source:
            if flat(spec["clause"]) not in flat(source.read()):
                errors.append(("E-02", f"{pid}: clause not found in {spec['document']}"))
        compromise = card.get("compromise") or {}
        claimed, left = set(compromise.get("claimed") or []), set(compromise.get("not_claimed") or [])
        secrecy = card["kind"] == "elementary" and "Secret" in card["obligation"]["natures"]
        if doc["task"] == "PROP-CLE" and secrecy and not (claimed and left):
            errors.append(("E-09", f"{pid}: a secrecy card states its disclosure profiles"))
        if (claimed | left) - profiles() or claimed & left:
            errors.append(("E-09", f"{pid}: unknown or doubly listed disclosure profile"))
        declared = {hypothesis["id"] for hypothesis in card.get("hypotheses", [])}
        for name in sorted(set(re.findall(r"HYP-\d+", card["formal"]["statement"])) - declared):
            errors.append(("E-08", f"{pid}: the statement relies on {name}, absent from hypotheses"))
        written = set(re.findall(r"\b((?:[A-Z][a-z]+){2,})\b", card["formal"]["statement"]))
        for event in sorted(written):
            if event not in ref["events"]:
                errors.append(("E-03", f"{pid}: the statement names an unknown event {event}"))
            elif event not in card["formal"]["events"]:
                errors.append(("E-04", f"{pid}: the statement names {event}, absent from formal.events"))
    carried = {card["obligation"]["id"] for card in doc.get("properties", [])}
    wanted = {f"{family}-0{n}" for n in range(1, numbers + 1)}
    pending = set(doc["pending"])
    if carried != set(doc["obligations"]) or carried | pending != wanted or carried & pending:
        errors.append(("E-05", f"obligations: carried and pending must split {family}-01 to {family}-0{numbers}"))
    rendered, missing = render(doc, markdown)
    if missing:
        errors.append(("E-06", f"missing markers: {', '.join(missing)}"))
    elif rendered != markdown:
        errors.append(("E-06", "the document differs from the registry; run with --write"))
    return errors


def replay(folder, doc, markdown, ref, numbers):
    """Each invalid case must be refused by its rule."""
    with open(os.path.join(folder, "invalid-cases.yaml"), encoding="utf-8") as source:
        cases = yaml.safe_load(source)["cases"]
    wanted = {"C-02", "E-02", "E-03", "E-04", "E-05", "E-06", "E-08"}
    if any("compromise" in card for card in doc["properties"]):
        wanted.add("E-09")
    failures = [
        ("E-07", f"no invalid case for {rule}")
        for rule in sorted(wanted - {case["expect"] for case in cases})
    ]
    for case in cases:
        broken_doc, broken_markdown = doc, markdown
        if "md_replace" in case:
            old, new = case["md_replace"]
            if old not in markdown:
                failures.append(("E-07", f"{case['id']}: the text to replace is absent"))
                continue
            broken_markdown = markdown.replace(old, new, 1)
        else:
            broken_doc = patch(doc, case["patch"])
        found = check(broken_doc, broken_markdown, ref, numbers)
        if not any(rule == case["expect"] and case["message"] in message for rule, message in found):
            failures.append(("E-07", f"{case['id']}: not refused by {case['expect']}"))
    return failures, len(cases)


def run(folder, name, numbers, argv):
    with open(os.path.join(folder, f"{name.lower()}.yaml"), encoding="utf-8") as source:
        doc = yaml.safe_load(source)
    path = os.path.join(folder, f"{name}.md")
    with open(path, encoding="utf-8") as source:
        markdown = source.read()
    if "--write" in argv:
        markdown = render(doc, markdown)[0]
        with open(path, "w", encoding="utf-8") as target:
            target.write(markdown)
    ref = schema.load_reference()
    errors = check(doc, markdown, ref, numbers)
    failures, cases = replay(folder, doc, markdown, ref, numbers) if not errors else ([], 0)
    errors += failures
    for rule, message in errors:
        print("ERROR", rule, message)
    print(
        f"properties={len(doc['properties'])} pending={len(doc['pending'])} "
        f"invalid_cases={cases} errors: {len(errors)}"
    )
    return 1 if errors else 0
