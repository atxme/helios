#!/usr/bin/env python3
"""IND-01: replay the import on fixtures and check the committed tracking files.

Run from anywhere inside the repository:
    python3 -I formal/results/ind-01/check_ind01.py

A temporary Git repository is built outside the working tree (fixtures/scenarios.yaml, fixtures/*.fixture);
the import is replayed on it: ready, reviewed, stale by input (git blob, sha256, absent file), stale by tool
version, import whose producer is stale (one level, no propagation), invalid result (the import fails and writes
nothing), readable and unreadable legacy headers, review reports, determinism. Then the committed tracking.yaml
and SUIVI.md are compared with a regeneration on the current repository. Environment: IND01_ROOT overrides the
repository root (used by the mutation harness, which runs a copy of the script outside the repository).
Final line "errors: N"; exit code 1 when N > 0. Dependencies: Python 3, PyYAML, git.
"""
import contextlib
import copy
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
errors = []
PERSONAL = "/ho" + "me/"  # a personal path must not appear in generated files


def err(msg):
    errors.append(msg)
    print("ERROR", msg)


def check(cond, msg):
    if not cond:
        err(msg)


def find_root():
    root = os.environ.get("IND01_ROOT")
    if root:
        return os.path.abspath(root)
    d = HERE
    while d != os.path.dirname(d):
        if os.path.exists(os.path.join(d, ".git")):
            return d
        d = os.path.dirname(d)
    raise RuntimeError("repository root not found")


ROOT = find_root()
spec = importlib.util.spec_from_file_location("import_results_under_test", os.path.join(HERE, "import_results.py"))
IR = importlib.util.module_from_spec(spec)
spec.loader.exec_module(IR)
EXAMPLES = os.path.join(ROOT, "formal/properties/prop-schema/examples")
COPIED = [
    "docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md",
    "formal/specification/reference/spec-hypotheses/hypotheses.yaml",
    "formal/specification/reference/spec-interfaces/interfaces.yaml",
    "formal/specification/reference/spec-events/events.yaml",
    "formal/TASK-REGISTRY.yaml",
    "formal/properties/prop-schema/schema.yaml",
    "formal/properties/prop-schema/mutation-lot.yaml",
    "formal/properties/prop-schema/check_prop_schema.py",
    "formal/governance/tools-pin/TOOLS-PIN.md",
]
GIT_ENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")


def git(root, *args):
    run = subprocess.run(["git", "-C", root, *args], capture_output=True, env=GIT_ENV)
    if run.returncode != 0:
        raise RuntimeError(f"git {args}: {run.stderr.decode()}")
    return run.stdout.decode().strip()


def write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w", encoding="utf-8", newline="\n").write(text)


def apply_patch(doc, patch):
    for op in patch or []:
        parts = [int(p) if p.isdigit() else p for p in op["set"].split(".")]
        cur = doc
        for p in parts[:-1]:
            cur = cur[p]
        cur[parts[-1]] = copy.deepcopy(op["value"])
    return doc


def subst(obj, base):
    if isinstance(obj, dict):
        return {k: subst(v, base) for k, v in obj.items()}
    if isinstance(obj, list):
        return [subst(v, base) for v in obj]
    return base if obj == "$BASE" else obj


def build_repo(tmp, sc):
    root = os.path.join(tmp, "repo")
    os.makedirs(root)
    git(root, "init", "-q")
    for rel in COPIED:
        os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
        shutil.copy(os.path.join(ROOT, rel), os.path.join(root, rel))
    for rel, text in sc["files"].items():
        write(root, rel, text)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    base = git(root, "rev-parse", "HEAD")
    for rel, text in sc["untracked"].items():
        write(root, rel, text)
    for item in sc["results"]:
        doc = yaml.safe_load(open(os.path.join(EXAMPLES, item["base"]), encoding="utf-8"))
        doc["example"] = False
        doc["result_id"] = item["id"]
        doc["tool"] = {"name": "tamarin-prover", "version": item.get("tool_version", "1.12.0")}
        doc["inputs"] = []
        for i in item["inputs"]:
            p = i["path"]
            if i.get("fp") == "sha256":
                fp = IR.file_sha256(os.path.join(root, p))
            elif i.get("fp"):
                fp = i["fp"]
            else:
                fp = git(root, "rev-parse", "HEAD:" + p)
            doc["inputs"].append({"path": p, "git_blob_or_sha256": fp})
        apply_patch(doc, subst(item.get("patch"), base))
        write(root, f"formal/results/fixt/result-{item['id']}.yaml", yaml.safe_dump(doc, sort_keys=False, allow_unicode=True))
    for rel, text in sc["changes_after"].items():
        write(root, rel, text)
    git(root, "add", "-A", "formal/fixture-inputs/a.txt")
    git(root, "commit", "-q", "-m", "change an input")
    for name, meta in sc["legacy"].items():
        write(root, meta["as"], open(os.path.join(HERE, "fixtures", name), encoding="utf-8").read())
    return root


def run_import(root):
    with contextlib.redirect_stdout(io.StringIO()):
        return IR.import_all(root)


def run_main(root, *args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = IR.main(["--root", root, *args])
    return rc, buf.getvalue()


def check_scenarios(sc, root, tracking, errs):
    check(not errs, f"fixture import reported errors: {errs}")
    got = {r["result_id"]: r for r in tracking["results"]}
    check(len(got) == len(sc["results"]), f"expected {len(sc['results'])} imported results, got {len(got)}")
    for item in sc["results"]:
        r = got.get(item["id"])
        if r is None:
            err(f"{item['id']}: not imported")
            continue
        exp = item["expect"]
        check(r["state"] == exp["state"], f"{item['id']}: state {r['state']!r}, expected {exp['state']!r} ({r['state_reasons']})")
        if "instruite" in exp:
            check(r["instruite_et_revue"] is exp["instruite"], f"{item['id']}: instruite_et_revue {r['instruite_et_revue']}")
        if "stale_inputs" in exp:
            check(r["stale"]["inputs"] == exp["stale_inputs"], f"{item['id']}: stale inputs {r['stale']['inputs']}")
        else:
            check(r["stale"]["inputs"] == [], f"{item['id']}: unexpected stale inputs {r['stale']['inputs']}")
        if "stale_tools" in exp:
            check([t["name"] for t in r["stale"]["tools"]] == exp["stale_tools"], f"{item['id']}: stale tools {r['stale']['tools']}")
            check(all(t["pinned"] == "1.12.0" and t["recorded"] == "1.11.0" for t in r["stale"]["tools"]), f"{item['id']}: tool versions")
        else:
            check(r["stale"]["tools"] == [], f"{item['id']}: unexpected stale tools")
        check(r["stale"]["producers"] == exp.get("stale_producers", []), f"{item['id']}: stale producers {r['stale']['producers']}")
        check(any(a["result_id"] == item["id"] for a in tracking["anomalies"]) == bool(exp.get("anomaly")),
              f"{item['id']}: anomaly flag differs from the expectation")
        check(r["verdict"] in IR.load_schema_module(root).VERDICTS, f"{item['id']}: verdict")
        check(r["state"] in ("prêt", "revu", "périmé") and r["state"] != r["verdict"], f"{item['id']}: state confused with verdict (DEC-15)")
    c = tracking["counts"]
    for s in ("prêt", "revu", "périmé"):
        want = sum(1 for i in sc["results"] if i["expect"]["state"] == s)
        check(c["states"][s] == want, f"counts.states[{s}] = {c['states'][s]}, expected {want}")
    check(len(tracking["obligations"]) == 51, "tracking holds 51 obligations of the catalogue")
    check(tracking["obligations"]["FRA-02"]["results"] != [] and tracking["obligations"]["FRA-02"]["instruite_et_revue"] == 2,
          "FRA-02 aggregates the results that cite FRA-02-P01 and the instruites (R-REVIEWED, R-REVIEWED-OPEN)")
    check(tracking["obligations"]["ETAT-03"]["results"] != [], "ETAT-03 aggregates the importing results")
    check(any(i["clause"] == "IFC-04.c3" for i in tracking["open_imports"]), "open imports list IFC-04.c3")
    check(tracking["residual_hypotheses"] != [], "residual hypotheses are listed")


def check_legacy(sc, tracking):
    ok = {x["path"] for x in tracking["legacy"]["importable"]}
    ko = {x["path"]: x for x in tracking["legacy"]["not_importable"]}
    for meta in sc["legacy"].values():
        p, cls = meta["as"], meta["classification"]
        if cls == "importable":
            check(p in ok, f"{p}: legacy header should be imported")
        elif cls == "ignoré":
            check(p not in ok and p not in ko, f"{p}: a file without header must be ignored")
        else:
            check(p in ko and ko[p]["kind"] == cls, f"{p}: expected classification {cls!r}, got {ko.get(p, {}).get('kind')!r}")
            if p in ko:
                check(ko[p]["motif"].strip() != "", f"{p}: motif missing")


def check_invalid(root):
    rc0, _ = run_main(root)
    check(rc0 == 0, f"main on a valid tree returned {rc0}")
    before = {n: open(os.path.join(root, IR.OUT_REL, n), encoding="utf-8").read() for n in (IR.TRACKING, IR.SUIVI)}
    cases = {
        "result-BAD-VERDICT.yaml": lambda d: d.update(verdict="peut-être"),
        "result-EXAMPLE.yaml": lambda d: d.update(example=True),
        "result-NOKEY.yaml": lambda d: d.pop("scope"),
    }
    for fn, mut in cases.items():
        doc = yaml.safe_load(open(os.path.join(EXAMPLES, "result-open.yaml"), encoding="utf-8"))
        doc["example"], doc["result_id"] = False, "R-BAD"
        mut(doc)
        p = f"formal/results/fixt/{fn}"
        write(root, p, yaml.safe_dump(doc, sort_keys=False, allow_unicode=True))
        rc, out = run_main(root)
        check(rc == 1 and "ERROR" in out, f"{fn}: an invalid PROP-SCHEMA result must fail the import (rc {rc})")
        for n, text in before.items():
            check(open(os.path.join(root, IR.OUT_REL, n), encoding="utf-8").read() == text, f"{fn}: files must not be rewritten on failure")
        os.remove(os.path.join(root, p))
    write(root, "formal/results/fixt/result-BROKEN.yaml", "a: [unclosed\n")
    rc, out = run_main(root)
    check(rc == 1, "an unreadable result file must fail the import")
    os.remove(os.path.join(root, "formal/results/fixt/result-BROKEN.yaml"))
    doc = yaml.safe_load(open(os.path.join(EXAMPLES, "result-open.yaml"), encoding="utf-8"))
    doc["example"] = False
    doc["result_id"] = "R-READY"
    write(root, "formal/results/fixt/result-DUP.yaml", yaml.safe_dump(doc, sort_keys=False, allow_unicode=True))
    rc, out = run_main(root)
    check(rc == 1 and "already used" in out, "a duplicated result_id must fail the import")
    os.remove(os.path.join(root, "formal/results/fixt/result-DUP.yaml"))
    rc, _ = run_main(root)
    check(rc == 0, "the import succeeds again once the invalid files are removed")
    rc, _ = run_main(root, "--check")
    check(rc == 0, "--check passes right after a regeneration")
    write(root, IR.OUT_REL + "/" + IR.SUIVI, "altered\n")
    rc, _ = run_main(root, "--check")
    check(rc == 1, "--check must fail when a generated file differs")


def check_render(tracking):
    text = IR.render_suivi(tracking)
    for needle in ("R-READY", "R-STALE-INPUT", "R-REVIEWED", "FRA-02", "non importable", "Garanties importées ouvertes", "IFC-04.c3"):
        check(needle in text, f"SUIVI.md of the fixtures lacks {needle!r}")
    check("Aucun résultat au format" not in text, "SUIVI.md of the fixtures must not say that no result exists")
    check(PERSONAL not in text, "SUIVI.md contains a personal path")


def check_real():
    tracking, errs = IR.import_all(ROOT)
    check(not errs, f"the current repository does not import cleanly: {errs[:3]}")
    out = IR.outputs(tracking)
    out2 = IR.outputs(IR.import_all(ROOT)[0])
    check(out == out2, "two imports of the current repository differ")
    for name, text in out.items():
        path = os.path.join(ROOT, IR.OUT_REL, name)
        check(os.path.exists(path) and open(path, encoding="utf-8").read() == text,
              f"committed {IR.OUT_REL}/{name} differs from a regeneration (run import_results.py)")
        check(PERSONAL not in text, f"{name} contains a personal path")
    c = tracking["counts"]
    check(c["obligations"] == 51, f"expected 51 obligations, got {c['obligations']}")
    if c["results"] == 0:
        check("Aucun résultat au format" in out[IR.SUIVI], "SUIVI.md must state that no result is recorded")
        check(c["instruite_et_revue"] == 0 and c["obligations_with_result"] == 0, "an empty registry covers nothing")
    check(c["legacy_importable"] + c["legacy_not_importable"] > 0, "no legacy header found")
    return tracking


def main():
    sc = yaml.safe_load(open(os.path.join(HERE, "fixtures", "scenarios.yaml"), encoding="utf-8"))
    dumps = []
    for k in range(2):
        tmp = tempfile.mkdtemp(prefix="ind01-")
        try:
            root = build_repo(tmp, sc)
            tracking, errs = run_import(root)
            dumps.append(IR.outputs(tracking))
            if k == 0:
                check_scenarios(sc, root, tracking, errs)
                check_legacy(sc, tracking)
                check_render(tracking)
                tracking2, _ = run_import(root)
                check(IR.outputs(tracking2) == dumps[0], "two imports of the same fixture tree differ")
                check_invalid(root)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    check(dumps[0] == dumps[1], "two fresh fixture repositories give different bytes (the output depends on more than the tree)")
    t = check_real()
    print(f"fixture results={len(sc['results'])} legacy cases={len(sc['legacy'])} ; repository results={t['counts']['results']} "
          f"legacy={t['counts']['legacy_importable']}+{t['counts']['legacy_not_importable']}")
    print(f"errors: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
