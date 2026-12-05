#!/usr/bin/env python3
"""SPEC-GATE: check spec-gate.yaml against the accepted reference registers.

Recomputes every count from the registers and checks that each portion is
covered, that its review file exists and carries the stated verdict, and
that a blocking level comes with a stated scope, that the tables of
SPEC-GATE.md match the register and that the six portion checks still pass.
It never checks the soundness of the status given to a portion, nor the
prose of SPEC-GATE.md outside the generated rows.
"""
import collections
import pathlib
import subprocess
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
            "guarantees": sum(1 for x in ifc["clauses"] if x["kind"] == "guarantee"),
            "guarantees_written_in_text": sum(
                1 for x in ifc["clauses"] if x["kind"] == "guarantee" and x["justification"] == "écrite dans le texte"
            ),
            "refused_clauses": sum(len(k.get("refused_clauses") or []) for k in ifc["contracts"]),
        },
        "spec-semantics": {
            "events": len(sem["events_table"]),
            "tools": len(sem["tools"]),
            "cells": cells,
        },
    }


def table_rows(gate):
    """Markdown rows that SPEC-GATE.md must carry verbatim."""
    rows = []
    for p in gate["portions"]:
        parts = "; ".join(x["part"] for x in p.get("blocking_parts") or []) or "aucune"
        rows.append(f"| `{p['task']}` | {p['review_verdict']} | {p['level']} | {parts} |")
        for r in p["reserves"]:
            rows.append(f"- {r}")
    for r in gate["rules"]:
        rows.append(f"| {r['id']} | {r['text']} |")
    for case in gate["verdict_rule"]["cases"]:
        rows.append(f"- {case}")
    return rows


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
            errors.append(f"{pid}: blocking_scope on a non-blocking portion (use blocking_parts)")
        if p["level"] == "aucune" and (p.get("blocking_parts") or p["reserves"]):
            errors.append(f"{pid}: level aucune with reserves or blocking parts")
        for part in p.get("blocking_parts") or []:
            if not all(str(part.get(k, "")).strip() for k in ("part", "reason", "lifted_by")):
                errors.append(f"{pid}: incomplete blocking part")
        if p["level"] != "aucune" and not p["reserves"]:
            errors.append(f"{pid}: no reserve listed")
        if pid in expected and p["counts"] != expected[pid]:
            errors.append(f"{pid}: counts {p['counts']} differ from registers {expected[pid]}")
        for name in [r.strip() for r in p["review"].split(",")]:
            path = REF / name
            if not path.exists():
                errors.append(f"{pid}: review file {name} missing")
                continue
            head = yaml.safe_load(path.read_text(encoding="utf-8").split("---")[1])
            if head.get("verdict") != p["review_verdict"]:
                errors.append(f"{pid}: {name} does not carry verdict '{p['review_verdict']}'")
    ids = [r["id"] for r in gate["rules"]]
    if len(ids) != len(set(ids)):
        errors.append("rules: duplicate ids")
    root = REF.parent.parent.parent
    for item in gate["integrated"]:
        if not (root / item["file"]).exists():
            errors.append(f"integrated: {item['file']} missing")
        text = (root / item["file"]).read_text(encoding="utf-8")
        if "## Statut après `SPEC-GATE` (B14)" not in text:
            errors.append(f"integrated: {item['file']} lacks its status section")
    if gate["baseline_revision"] != load("spec-events/events.yaml")["baseline_revision"]:
        errors.append("baseline_revision differs from the reference registers")
    md = (HERE / "SPEC-GATE.md").read_text(encoding="utf-8")
    for row in table_rows(gate):
        if row not in md:
            errors.append(f"SPEC-GATE.md: missing or stale row {row[:70]}")
    # The portion checks must still pass: an integration edit can shift cited lines.
    for pid in PORTIONS:
        script = next((REF / pid).glob("check_*.py"))
        run = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, cwd=root)
        if run.returncode != 0:
            errors.append(f"{pid}: {script.name} fails")
    levels = collections.Counter(p["level"] for p in gate["portions"])
    print(f"portions: {len(gate['portions'])} {dict(sorted(levels.items()))}")
    print(f"rules: {len(gate['rules'])}; integrated proposals: {len(gate['integrated'])}")
    for e in errors:
        print("ERROR", e)
    print(f"errors: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
