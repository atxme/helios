"""Checks the corrections register (DEC-19, METHODE.md).

    python3 -I formal/governance/corrections/check_corrections.py
    python3 -I formal/governance/corrections/check_corrections.py --impacts D-42 [D-xx ...]

Exit code 0 when no error is found, 1 otherwise. Needs python3 and PyYAML only.
--impacts prints the campaign entries that cite the given discrepancies, for
CORRECTIONS.md section 4 and the `reexamen` field.
"""
import os
import re
import subprocess
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
REGISTER = os.path.join(HERE, "fixes.yaml")
CORRECTIONS = os.path.join(REPO, "formal", "governance", "CORRECTIONS.md")
AUD08 = [os.path.join(REPO, "formal", "specification", "audit", "aud-08", f)
         for f in ("AUD-08-gateway.md", "AUD-08-orion.md")]
CITING = {
    "gate.yaml": "formal/specification/audit/aud-gate/gate.yaml",
    "events.yaml": "formal/specification/reference/spec-events/events.yaml",
    "state.yaml": "formal/specification/reference/spec-state/state.yaml",
    "interfaces.yaml": "formal/specification/reference/spec-interfaces/interfaces.yaml",
    "hypotheses.yaml": "formal/specification/reference/spec-hypotheses/hypotheses.yaml",
    "adversary.yaml": "formal/specification/reference/spec-adversary/adversary.yaml",
    "semantics.yaml": "formal/specification/reference/spec-semantics/semantics.yaml",
}

STATUSES = {"a_classer", "classe", "escalade", "corrige", "fusionne", "clos"}
DISPOSITIONS = {"code", "contrat", "code+contrat", "escalade", "sans_objet", "pas_un_ecart", "retire"}
DECIDERS = {"responsable", "Fable", "hote"}  # hote: host session, DEC-20
ORDER = ["a_classer", "classe", "corrige", "fusionne"]

errors = []


def err(msg):
    errors.append(msg)


def commit_exists(sha):
    r = subprocess.run(["git", "cat-file", "-e", f"{sha}^{{commit}}"], cwd=REPO, capture_output=True)
    return r.returncode == 0


def impacts(ids):
    found = {}
    for name, path in CITING.items():
        full = os.path.join(REPO, path)
        if not os.path.exists(full):
            continue
        data = yaml.safe_load(open(full, encoding="utf-8"))

        def walk(node):
            if isinstance(node, dict):
                ident = node.get("id")
                if ident is None and isinstance(node.get("ids"), list):
                    ident = "rust_divergences[" + ",".join(node["ids"]) + "]"
                if ident is not None:
                    text = yaml.safe_dump(node, allow_unicode=True)
                    for d in ids:
                        if re.search(rf"\b{re.escape(d)}\b", text):
                            found.setdefault(d, {}).setdefault(name, []).append(str(ident))
                    return
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)

        walk(data)
    return found


def main(argv):
    if len(argv) > 1 and argv[1] == "--impacts":
        res = impacts(argv[2:])
        for d in argv[2:]:
            print(f"### {d}")
            for name in CITING:
                lst = sorted(set(res.get(d, {}).get(name, [])))
                if lst:
                    print(f"- `{name}` ({len(lst)}) : " + ", ".join(f"`{e}`" for e in lst))
        return 0

    reg = yaml.safe_load(open(REGISTER, encoding="utf-8"))
    fixes = reg.get("fixes") or []
    ids = [f.get("id") for f in fixes]
    for dup in sorted({i for i in ids if ids.count(i) > 1}):
        err(f"duplicate fiche {dup}")

    audited = set()
    for path in AUD08:
        audited |= set(re.findall(r"^- \*\*(D-\d\d)\b", open(path, encoding="utf-8").read(), re.M))
    for d in sorted(audited - set(ids)):
        err(f"{d}: AUD-08 discrepancy without a fiche")

    corrections = open(CORRECTIONS, encoding="utf-8").read()
    by_status = {}
    for f in fixes:
        i, st, disp = f.get("id"), f.get("status"), f.get("disposition")
        by_status[st] = by_status.get(st, 0) + 1
        if st not in STATUSES:
            err(f"{i}: invalid status {st!r}")
            continue
        if disp is not None and disp not in DISPOSITIONS:
            err(f"{i}: invalid disposition {disp!r}")
        if f.get("decided_by") is not None and f["decided_by"] not in DECIDERS:
            err(f"{i}: invalid decided_by {f['decided_by']!r}")
        for sha in f.get("commits") or []:
            if not commit_exists(sha):
                err(f"{i}: commit {sha} not found")
        if f.get("merged_in") and not commit_exists(f["merged_in"]):
            err(f"{i}: merged_in {f['merged_in']} not found")
        if st == "a_classer":
            continue
        for field in ("disposition", "decided_by", "rationale"):
            if not f.get(field):
                err(f"{i}: status {st} requires {field}")
        if "weakens_guarantee" not in f or f["weakens_guarantee"] is None:
            err(f"{i}: status {st} requires weakens_guarantee true or false")
        if f.get("decided_by") in {"Fable", "hote"} and not f.get("classification_review"):
            err(f"{i}: a classification by {f['decided_by']} requires classification_review")
        if f.get("weakens_guarantee") and disp != "escalade" and f.get("decided_by") != "responsable":
            err(f"{i}: a correction that weakens a guarantee needs disposition escalade or decided_by responsable")
        if (st == "escalade") != (disp == "escalade") and f.get("decided_by") != "responsable":
            err(f"{i}: status escalade and disposition escalade go together")
        if disp in {"code", "contrat", "code+contrat"} and st in {"corrige", "fusionne"}:
            for field in ("branch", "commits", "tests"):
                if not f.get(field):
                    err(f"{i}: status {st} requires {field}")
        if st == "fusionne":
            for field in ("version", "merged_in", "reexamen"):
                if not f.get(field):
                    err(f"{i}: status fusionne requires {field}")
            if not re.search(rf"\b{re.escape(i)}\b", corrections):
                err(f"{i}: merged but absent from CORRECTIONS.md")
        if st == "clos" and disp not in {"sans_objet", "pas_un_ecart", "retire"}:
            err(f"{i}: status clos is for sans_objet, pas_un_ecart or retire")

    summary = " ".join(f"{k}={by_status.get(k, 0)}" for k in sorted(STATUSES))
    print(f"fiches={len(fixes)} audited={len(audited)} {summary} errors={len(errors)}")
    for e in errors:
        print("ERROR", e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
