#!/usr/bin/env python3
"""Checks the PROP-ETAT registry: the B14 card rules, that every quoted clause
is in the document and every listed or written event exists, and that the
obligations are either carried or declared pending."""
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "prop-schema"))
sys.dont_write_bytecode = True
import check_prop_schema as schema  # noqa: E402


def flat(text):
    return " ".join(text.replace("’", "'").split())


def main():
    doc = yaml.safe_load(open(os.path.join(HERE, "prop-etat.yaml"), encoding="utf-8"))
    ref = schema.load_reference()
    errors = [f"{rule} {message}" for rule, message in schema.validate_property_registry(doc, ref)]
    for card in doc["properties"]:
        pid, spec = card["id"], card["normative_spec"]
        text = flat(open(os.path.join(ROOT, spec["document"]), encoding="utf-8").read())
        if flat(spec["clause"]) not in text:
            errors.append(f"{pid}: clause not found in {spec['document']}")
        written = set(re.findall(r"\b((?:[A-Z][a-z]+){2,})\b", card["formal"]["statement"]))
        for event in sorted(written):
            if event not in ref["events"]:
                errors.append(f"{pid}: the statement names an unknown event {event}")
            elif event not in card["formal"]["events"]:
                errors.append(f"{pid}: the statement names {event}, absent from formal.events")
    carried = {card["obligation"]["id"] for card in doc["properties"]}
    wanted = {f"ETAT-0{n}" for n in range(1, 10)}
    if carried != set(doc["obligations"]) or carried | set(doc["pending"]) != wanted or carried & set(doc["pending"]):
        errors.append("obligations: carried and pending must split ETAT-01 to ETAT-09")
    for error in errors:
        print("ERROR", error)
    print(f"properties={len(doc['properties'])} pending={len(doc['pending'])} errors: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
