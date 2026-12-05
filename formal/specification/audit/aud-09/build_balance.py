#!/usr/bin/env python3
"""AUD-09: build the per-obligation audit balance from the accepted registers.

Reads coverage.yaml (AUD-03), conflicts.yaml (AUD-04), ambiguities.yaml
(AUD-05) and implicit.yaml (AUD-06) and writes balance.yaml next to this
script. With --check, fails if the committed file differs from a rebuild.
Counts are counts of register entries, never proof coverage.
"""
import pathlib
import sys

import yaml

HERE = pathlib.Path(__file__).resolve().parent
AUDIT = HERE.parent
OUT = HERE / "balance.yaml"


def load(rel):
    return yaml.safe_load((AUDIT / rel).read_text(encoding="utf-8"))


def build():
    cov = load("aud-03/coverage.yaml")
    ct = load("aud-04/conflicts.yaml")
    amb = load("aud-05/ambiguities.yaml")
    imp = load("aud-06/implicit.yaml")

    rows = {}
    for o in cov["obligations"]:
        rows[o["id"]] = {
            "id": o["id"],
            "natures": o["natures"],
            "aud03_verdict": o["verdict"],
            "contradictions": {"réelle": [], "incertaine": []},
            "ambiguities": {"bloquante": [], "structurante": [], "locale": [], "rédactionnelle": []},
            "implicit": {"nécessaire": [], "plausible": [], "à confirmer": []},
            "questions": [],
        }

    unknown = set()
    for e in ct["conflicts"]:
        if e["status"] == "apparente":
            continue
        obls, qs = set(), set()
        for opt in e["options"]:
            cons = opt.get("consequences") or {}
            obls.update(cons.get("obligations") or [])
            qs.update(cons.get("questions") or [])
        for ob in sorted(obls):
            if ob not in rows:
                unknown.add(ob)
                continue
            rows[ob]["contradictions"][e["status"]].append(e["id"])
            rows[ob]["questions"].extend(sorted(qs))
    for e in amb["ambiguities"]:
        for ob in e["obligations"] or []:
            if ob not in rows:
                unknown.add(ob)
                continue
            rows[ob]["ambiguities"][e["severity"]].append(e["id"])
            if e["question"]:
                rows[ob]["questions"].append(e["question"])
    for e in imp["entries"]:
        for dep in e["depends_on"]:
            if dep.get("kind") != "obligation":
                continue
            if dep["ref"] not in rows:
                unknown.add(dep["ref"])
                continue
            rows[dep["ref"]]["implicit"][e["status"]].append(e["id"])

    for r in rows.values():
        r["questions"] = sorted(set(r["questions"]), key=lambda q: int(q.split("-")[1]))
        opened = bool(r["ambiguities"]["bloquante"])
        conditional = (
            r["aud03_verdict"] != "fidèle"
            or r["contradictions"]["réelle"]
            or r["contradictions"]["incertaine"]
            or r["ambiguities"]["structurante"]
            or r["implicit"]["nécessaire"]
            or r["implicit"]["à confirmer"]
        )
        r["referentiel_reserve"] = "bloquante" if opened else ("non-bloquante" if conditional else "aucune")

    counts = {}
    for r in rows.values():
        counts[r["referentiel_reserve"]] = counts.get(r["referentiel_reserve"], 0) + 1
    return {
        "task": "AUD-09",
        "batch": "B10",
        "note": (
            "Généré par build_balance.py à partir des registres acceptés. referentiel_reserve qualifie le "
            "référentiel audité de l'obligation (énoncé et sources), pas l'obligation : ce n'est pas un verdict. "
            "Une contradiction est rattachée par l'union des conséquences de toutes ses options, retenues ou "
            "non par AUD-GATE ; le classement n'est pas recalculé après arbitrage."
        ),
        "rule": {
            "bloquante": "au moins une ambiguïté bloquante touche l'obligation",
            "non-bloquante": (
                "sinon : verdict AUD-03 autre que fidèle, contradiction réelle ou incertaine, ambiguïté "
                "structurante, ou exigence implicite nécessaire ou à confirmer"
            ),
            "aucune": "sinon",
        },
        "counts": dict(sorted(counts.items())),
        "unknown_obligation_refs": sorted(unknown),
        "obligations": [rows[k] for k in sorted(rows)],
    }


def main():
    text = yaml.safe_dump(build(), allow_unicode=True, sort_keys=False, width=110)
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print("balance.yaml is stale: rerun build_balance.py")
            return 1
        print("balance.yaml up to date")
        return 0
    OUT.write_text(text, encoding="utf-8")
    data = yaml.safe_load(text)
    print(f"obligations={len(data['obligations'])} counts={data['counts']} unknown={data['unknown_obligation_refs']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
