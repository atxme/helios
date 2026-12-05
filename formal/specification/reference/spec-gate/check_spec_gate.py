#!/usr/bin/env python3
"""SPEC-GATE: check spec-gate.yaml against the accepted reference registers.

Recomputes every count from the registers and checks that each portion is
covered, that its review file exists and carries the stated verdict, and
that a blocking level comes with a stated scope. It checks counts and
references only, never the soundness of the status given to a portion.
"""
import collections
import pathlib
import sys

import yaml

HERE = pathlib.Path(__file__).resolve().parent
REF = HERE.parent
LEVELS = {"aucune", "non-bloquante", "bloquante"}
PORTIONS = ["spec-events", "spec-state", "spec-adversary", "spec-hypotheses", "spec-interfaces", "spec-semantics"]


def load(rel):
    return yaml.safe_load((REF / rel).read_text(encoding="utf-8"))


def expected_counts():
    ev = load("spec-events/events.yaml")
    st = load("spec-state/state.yaml")
    adv = load("spec-adversary/adversary.yaml")
    hyp = load("spec-hypotheses/hypotheses.yaml")
    ifc = load("spec-interfaces/interfaces.yaml")
    sem = load("spec-semantics/semantics.yaml")
    status = collections.Counter(e["status"] for e in ev["events"])
    just = collections.Counter(c["justification"] for c in ifc["clauses"])
    tool_ids = [t if isinstance(t, str) else t["id"] for t in sem["tools"]]
    cells = sum(1 for row in sem["events_table"] for t in tool_ids if row.get(t))
    return {
        "spec-events": {
            "events": len(ev["events"]),
            "defined_by_text": status["défini par le texte"],
            "gate_reading": status["lecture de travail (gate)"],
            "open": status["ouvert"],
            "linearization_points": len(ev["linearization_points"]),
        },
        "spec-state": {
            "variables": len(st["variables"]),
            "transitions": len(st["transitions"]),
            "transitions_with_linearization_group": sum(1 for t in st["transitions"] if t.get("linearization_group")),
            "initial_states": len(st["initial_states"]),
            "candidate_invariants": len(st["candidate_invariants"]),
        },
        "spec-adversary": {
            "capabilities": len(adv["capabilities"]),
            "profiles": len(adv["profiles"]),
            "core_profiles": len(adv["core_profiles"]["names"]),
        },
        "spec-hypotheses": {
            "hypotheses": len(hyp["hypotheses"]),
            "candidates": len(hyp["candidates"]),
            "residual_fiches": len(hyp["h_etat03"]),
            "refused_for_circularity": hyp["summary_counts"]["circularity"]["circulaire_refusee"],
        },
        "spec-interfaces": {
            "contracts": len(ifc["contracts"]),
            "clauses": len(ifc["clauses"]),
            "written_in_text": just["écrite dans le texte"],
            "relayed_from_audit": just["relayée d'un audit"],
            "unjustified": just["non justifiée"],
            "target_measure_required": just["mesure sur cible requise"],
            "code_reading": just["lecture du code"],
            "third_party_source": just["source tierce à lire"],
        },
        "spec-semantics": {
            "events": len(sem["events_table"]),
            "tools": len(sem["tools"]),
            "cells": cells,
        },
    }


def main():
    errors = []
    gate = yaml.safe_load((HERE / "spec-gate.yaml").read_text(encoding="utf-8"))
    expected = expected_counts()
    seen = [p["id"] for p in gate["portions"]]
    if seen != PORTIONS:
        errors.append(f"portions: expected {PORTIONS} got {seen}")
    for p in gate["portions"]:
        pid = p["id"]
        if p["level"] not in LEVELS:
            errors.append(f"{pid}: unknown level {p['level']}")
        if p["level"] == "bloquante" and not p.get("blocking_scope", "").strip():
            errors.append(f"{pid}: blocking level without blocking_scope")
        if p["level"] != "bloquante" and p.get("blocking_scope"):
            errors.append(f"{pid}: blocking_scope on a non-blocking portion")
        if not p["reserves"]:
            errors.append(f"{pid}: no reserve listed")
        if pid in expected and p["counts"] != expected[pid]:
            errors.append(f"{pid}: counts {p['counts']} differ from registers {expected[pid]}")
        for name in [r.strip() for r in p["review"].split(",")]:
            path = REF / name
            if not path.exists():
                errors.append(f"{pid}: review file {name} missing")
                continue
            head = path.read_text(encoding="utf-8").split("---")[1]
            if f"verdict: {p['review_verdict']}" not in head:
                errors.append(f"{pid}: {name} does not carry verdict '{p['review_verdict']}'")
    ids = [r["id"] for r in gate["rules"]]
    if len(ids) != len(set(ids)):
        errors.append("rules: duplicate ids")
    root = REF.parent.parent.parent
    for item in gate["integrated"]:
        if not (root / item["file"]).exists():
            errors.append(f"integrated: {item['file']} missing")
    md = (HERE / "SPEC-GATE.md").read_text(encoding="utf-8")
    for p in gate["portions"]:
        row = f"| `{p['task']}` | {p['review_verdict']} | {p['level']} |"
        if row not in md:
            errors.append(f"SPEC-GATE.md: missing or stale row for {p['task']}")
    levels = collections.Counter(p["level"] for p in gate["portions"])
    print(f"portions: {len(gate['portions'])} {dict(sorted(levels.items()))}")
    print(f"rules: {len(gate['rules'])}; integrated proposals: {len(gate['integrated'])}")
    for e in errors:
        print("ERROR", e)
    print(f"errors: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
