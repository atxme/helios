#!/usr/bin/env python3
"""AUD-GATE: check gate.yaml against the accepted audit registers.

Verifies that every non-apparent contradiction, every blocking ambiguity,
every proposed question and every implicit requirement carries exactly one
decision, that the options, readings, lots and questions cited exist, and
that the blocks and the tables of AUD-GATE.md match the registers. It checks
references and completeness only, never the soundness of a decision.
"""
import pathlib
import re
import sys

import yaml

HERE = pathlib.Path(__file__).resolve().parent
AUDIT = HERE.parent
FORMAL = AUDIT.parent.parent
MODES = {"retenue", "variantes", "sans-effet"}
DISPOSITIONS = {"ifc", "hypothese", "propriete", "limite", "variante", "question"}


def load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def table_rows(gate, ct):
    """Markdown rows of the decision tables, as AUD-GATE.md must carry them."""
    rows = []
    for d in gate["contradictions"]:
        qs = ", ".join(f"`{q}`" for q in d["keeps_open"]) or "aucune"
        rows.append(
            f"| `{d['id']}` | {ct[d['id']]['status']} | {d['mode']} | {', '.join(d['choice'])} | {d['first']} | {qs} |"
        )
    for d in gate["blocking_ambiguities"]:
        rows.append(
            f"| `{d['id']}` | {', '.join(d['permissive'])} | {d['target']} | {d['implementation'] or 'n/a'} "
            f"| {', '.join(d['variants'])} | `{d['question']}` |"
        )
    for d in gate["gate_ambiguities"]:
        rows.append(f"| `{d['id']}` | {d['retained']} | {', '.join(d['set_aside'])} | `{d['question']}` |")
    for d in gate["implicit"]:
        to = ", ".join(f"`{x}`" for x in d["to"])
        rows.append(f"| `{d['id']}` | {d['disposition']} | {to} | {d['note']} |")
    for b in gate["blocks"]:
        cells = [", ".join(f"`{x}`" for x in b[k]) or "aucune" for k in ("reserve_bloquante", "reserve", "sans_reserve")]
        rows.append(f"| `{b['id']}` | {cells[0]} | {cells[1]} | {cells[2]} |")
    return rows


def main():
    errors = []

    def err(msg):
        errors.append(msg)

    gate = load(HERE / "gate.yaml")
    ct = {e["id"]: e for e in load(AUDIT / "aud-04/conflicts.yaml")["conflicts"]}
    amb_doc = load(AUDIT / "aud-05/ambiguities.yaml")
    amb = {e["id"]: e for e in amb_doc["ambiguities"]}
    imp_doc = load(AUDIT / "aud-06/implicit.yaml")
    imp = {e["id"] for e in imp_doc["entries"]}
    dismissed = {e["id"] for e in imp_doc["dismissed"]}
    balance = load(AUDIT / "aud-09/balance.yaml")
    tasks = {t["id"] for t in load(FORMAL / "TASK-REGISTRY.yaml")["tasks"]}
    known_q = {q["id"] for q in amb_doc["questions"]}
    new_q = {q["id"] for q in gate["questions"]["new"]}
    all_q = known_q | new_q

    # Contradictions: every réelle or incertaine entry decided once.
    expected = {i for i, e in ct.items() if e["status"] != "apparente"}
    seen = [d["id"] for d in gate["contradictions"]]
    if sorted(seen) != sorted(expected):
        err(f"contradictions: missing {sorted(expected - set(seen))} extra {sorted(set(seen) - expected)}")
    if len(seen) != len(set(seen)):
        err("contradictions: duplicate ids")
    for d in gate["contradictions"]:
        if d["id"] not in ct:
            continue
        opts = {o["id"] for o in ct[d["id"]]["options"]}
        if d["mode"] not in MODES:
            err(f"{d['id']}: unknown mode {d['mode']}")
        if not d["choice"] or not set(d["choice"]) <= opts:
            err(f"{d['id']}: choice {d['choice']} not in options {sorted(opts)}")
        if d["first"] not in d["choice"]:
            err(f"{d['id']}: first {d['first']} not in choice")
        if d["mode"] == "retenue" and len(d["choice"]) != 1:
            err(f"{d['id']}: mode retenue needs exactly one option")
        if d["mode"] == "sans-effet" and d["lots"]:
            err(f"{d['id']}: sans-effet must not name lots")
        if d["mode"] != "sans-effet" and not d["lots"]:
            err(f"{d['id']}: no lot named")
        registry_lots = set()
        for o in ct[d["id"]]["options"]:
            if o["id"] in d["choice"]:
                registry_lots.update((o.get("consequences") or {}).get("lots") or [])
        registry_lots.discard("AUD-GATE")
        if d["mode"] != "sans-effet" and not registry_lots <= set(d["lots"]):
            err(f"{d['id']}: register lots dropped {sorted(registry_lots - set(d['lots']))}")
        for lot in d["lots"]:
            if lot not in tasks:
                err(f"{d['id']}: unknown lot {lot}")
        for q in d["keeps_open"]:
            if q not in all_q:
                err(f"{d['id']}: unknown question {q}")
        if not d["rationale"].strip():
            err(f"{d['id']}: empty rationale")

    # Blocking ambiguities: every one decided, readings exist and are all placed.
    blocking = {i for i, e in amb.items() if e["severity"] == "bloquante"}
    seen = [d["id"] for d in gate["blocking_ambiguities"]]
    if sorted(seen) != sorted(blocking):
        err(f"blocking ambiguities: expected {sorted(blocking)} got {sorted(seen)}")
    for d in gate["blocking_ambiguities"]:
        if d["id"] not in amb:
            continue
        readings = {r["id"] for r in amb[d["id"]]["readings"]}
        placed = set(d["permissive"]) | {d["target"]} | set(d["variants"])
        if d["implementation"]:
            placed.add(d["implementation"])
        if not placed <= readings:
            err(f"{d['id']}: unknown readings {sorted(placed - readings)}")
        if placed != readings:
            err(f"{d['id']}: readings not placed {sorted(readings - placed)}")
        if d["question"] != amb[d["id"]]["question"]:
            err(f"{d['id']}: question {d['question']} differs from register {amb[d['id']]['question']}")

    # Ambiguities that AUD-05 addresses to the gate: each decided, every reading placed.
    addressed = {i for i, e in amb.items() if "AUD-GATE" in (e["lots"] or []) and e["severity"] != "bloquante"}
    seen = [d["id"] for d in gate["gate_ambiguities"]]
    if sorted(seen) != sorted(addressed):
        err(f"gate ambiguities: expected {sorted(addressed)} got {sorted(seen)}")
    for d in gate["gate_ambiguities"]:
        if d["id"] not in amb:
            continue
        readings = {r["id"] for r in amb[d["id"]]["readings"]}
        if {d["retained"]} | set(d["set_aside"]) != readings or d["retained"] in d["set_aside"]:
            err(f"{d['id']}: retained and set_aside do not partition {sorted(readings)}")
        if d["question"] != amb[d["id"]]["question"]:
            err(f"{d['id']}: question differs from register")

    # Questions: all proposed ones opened; Q-13 partition exact.
    proposed = {q["id"] for q in amb_doc["questions"] if q["status"] == "proposée"}
    opened = set(gate["questions"]["opened"])
    if opened != proposed | new_q:
        err(f"questions: opened {sorted(opened)} differs from proposed+new {sorted(proposed | new_q)}")
    q13 = next(q for q in amb_doc["questions"] if q["id"] == "Q-13")["ambiguities"]
    parts = [a for part in gate["questions"]["q13_parts"].values() for a in part]
    if sorted(parts) != sorted(q13):
        err("questions: q13_parts is not a partition of the Q-13 ambiguities")
    for q in gate["questions"]["new"]:
        for ref in q["concerns"]:
            if ref not in tasks and not re.fullmatch(r"[A-Z]{3,4}-\d{2}", ref):
                err(f"{q['id']}: unknown concern {ref}")

    # Implicit requirements: one disposition each, known lots.
    seen = [d["id"] for d in gate["implicit"]]
    if sorted(seen) != sorted(imp):
        err(f"implicit: missing {sorted(imp - set(seen))} extra {sorted(set(seen) - imp)}")
    for d in gate["implicit"]:
        if d["disposition"] not in DISPOSITIONS:
            err(f"{d['id']}: unknown disposition {d['disposition']}")
        for lot in d["to"]:
            if lot not in tasks:
                err(f"{d['id']}: unknown lot {lot}")

    # Referral residue and Rust divergences.
    renvois = {r["id"] for r in amb_doc["renvois"]}
    if {r["id"] for r in gate["referral_residue"]} != {"REN-26", "REN-27"}:
        err("referral residue must cover REN-26 and REN-27")
    for r in gate["referral_residue"]:
        if r["id"] not in renvois:
            err(f"referral {r['id']} not in AUD-05 renvois")
        if r["aud06_trace"] not in dismissed:
            err(f"referral {r['id']}: {r['aud06_trace']} not in AUD-06 dismissed")
        for lot in r["to"]:
            if lot not in tasks:
                err(f"referral {r['id']}: unknown lot {lot}")
    d_text = (AUDIT / "aud-08/AUD-08-gateway.md").read_text(encoding="utf-8")
    d_text += (AUDIT / "aud-08/AUD-08-orion.md").read_text(encoding="utf-8")
    for r in gate["rust_divergences"]:
        for i in r["ids"]:
            if f"**{i} " not in d_text:
                err(f"rust divergence {i} has no entry in AUD-08")
        for lot in r["carried_by"]:
            if lot not in tasks:
                err(f"rust divergence {r['ids']}: unknown lot {lot}")

    # Blocks: the obligations named per reserve level are exactly those of the balance.
    key = {"bloquante": "reserve_bloquante", "non-bloquante": "reserve", "aucune": "sans_reserve"}
    expected_blocks = {}
    for o in balance["obligations"]:
        fam = o["id"].split("-")[0]
        expected_blocks.setdefault(fam, {k: [] for k in key.values()})
        expected_blocks[fam][key[o["referentiel_reserve"]]].append(o["id"])
    seen_blocks = {b["id"]: {k: sorted(b[k]) for k in key.values()} for b in gate["blocks"]}
    if seen_blocks != {f: {k: sorted(v) for k, v in d.items()} for f, d in expected_blocks.items()}:
        err("blocks: obligations per reserve level differ from balance.yaml")

    # AUD-GATE.md: the generated tables must match gate.yaml row by row.
    md = (HERE / "AUD-GATE.md").read_text(encoding="utf-8")
    for row in table_rows(gate, ct):
        if row not in md:
            err(f"AUD-GATE.md: missing or stale row {row[:60]}")

    modes = {}
    for d in gate["contradictions"]:
        modes[d["mode"]] = modes.get(d["mode"], 0) + 1
    disp = {}
    for d in gate["implicit"]:
        disp[d["disposition"]] = disp.get(d["disposition"], 0) + 1
    print(f"contradictions decided: {len(gate['contradictions'])} {dict(sorted(modes.items()))}")
    print(f"blocking ambiguities decided: {len(gate['blocking_ambiguities'])}; addressed to the gate: {len(gate['gate_ambiguities'])}")
    print(f"questions opened: {len(opened)}")
    print(f"implicit dispositions: {len(gate['implicit'])} {dict(sorted(disp.items()))}")
    print(f"rust divergence groups: {len(gate['rust_divergences'])}; blocks: {len(gate['blocks'])}")
    for e in errors:
        print("ERROR", e)
    print(f"errors: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
