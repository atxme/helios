#!/usr/bin/env python3
"""IND-01: mutation harness for import_results.py (replay on a copy outside the repository).

    python3 -I formal/results/ind-01/mutation_harness.py [--list]

Each mutation replaces one exact text of a copy of import_results.py; check_ind01.py (copied beside it, root fixed
by IND01_ROOT) must then fail. A survivor (check passes) or a mutation whose text is not found is an error.
Final line "errors: N". Dependencies: Python 3, PyYAML, git.
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

MUTATIONS = [
    ("M01 changed git blob never stale", "cur[p] = ABSENT if b is None else (rec if len(rec) >= 7 and b.startswith(rec) else b)",
     "cur[p] = ABSENT if b is None else rec"),
    ("M02 missing sha256 file never stale", "cur[p] = file_sha256(f) if os.path.isfile(f) else ABSENT", "cur[p] = file_sha256(f) if os.path.isfile(f) else rec"),
    ("M03 sha256 fingerprints ignored", "if SHA256.match(rec):", "if False:"),
    ("M04 tool version never stale", "if recorded != pinned:", "if False:"),
    ("M05 pinned tools skipped", "if pinned is None:\n            continue", "if True:\n            continue"),
    ("M06 every producer counts as stale", 'prod["_direct_stale"] and prod["result_id"] != r["result_id"]', "True"),
    ("M07 transitive propagation", 'if prod is not None and prod["_direct_stale"]', 'if prod is not None and (prod["_direct_stale"] or prod["stale"]["producers"])'),
    ("M08 revu without verified review", 'elif r["declared_status"] == "revu" and r["_review_ok"]:', 'elif r["declared_status"] == "revu":'),
    ("M09 review document not required", 'elif info["ref_blob"] is None:', "elif False:"),
    ("M10 refused review counts", 'accepted = bool(rv and isinstance(rv.get("verdict"), str) and rv["verdict"].startswith("accepté"))', "accepted = True"),
    ("M11 open P0/P1 ignored for coverage", 'not r["objections"]["open_p0_p1"] and investigated', "investigated"),
    ("M12 coverage ignores the state", 'r["state"] == "revu" and accepted and', "accepted and"),
    ("M13 review reports not classified", "if is_review:", "if False:"),
    ("M14 unreadable header mislabelled", '"kind": "en-tête illisible"', '"kind": "revue"'),
    ("M15 examples accepted as results", "allow_example=False", "allow_example=True"),
    ("M16 invalid file does not fail", "    if errors:\n        print(f\"import failed", "    if False:\n        print(f\"import failed"),
    ("M17 examples directory not excluded", 'EXCLUDED_DIRS = {"examples", "fixtures", "invalid", "__pycache__"}', 'EXCLUDED_DIRS = {"fixtures", "invalid", "__pycache__"}'),
    ("M18 stale reasons do not make the state stale", 'if reasons:\n            r["state"] = "périmé"', 'if reasons:\n            r["state"] = "prêt"'),
    ("M19 duplicate result_id accepted", 'if doc["result_id"] in seen:', "if False:"),
    ("M20 --check never fails", "if cur != text:", "if False:"),
    ("M21 obligations not aggregated", "mine = [r for r in records if ob in r[\"obligations\"]]", "mine = []"),
    ("M22 empty registry statement dropped", 'if n["results"] == 0:', "if False:"),
    ("M23 personal path in output", '"generator": OUT_REL + "/import_results.py"', '"generator": os.path.expanduser("~") + "/" + OUT_REL + "/import_results.py"'),
    ("M25 declared review verdict not compared to the review header", 'if header != rv.get("verdict"):', "if False:"),
    ("M26 result modified after the review stays revu", "return info, True, d_then != d_now", "return info, True, False"),
    ("M27 status block included in the content digest", 'doc = {k: v for k, v in doc.items() if k != "status"}', 'doc = {k: v for k, v in doc.items() if True}'),
    ("M28 header reviewed_commit not compared", "elif header_commit and not (", "elif False and not ("),
    ("M29 reviewer distinct from the producer not required", 'or rb == doc.get("producer") or rv.get("reviewer") != rb:', 'or rv.get("reviewer") != rb:'),
    ("M30 reviewer must equal reviewed_by dropped", 'or rb == doc.get("producer") or rv.get("reviewer") != rb:', 'or rb == doc.get("producer"):'),
    ("M31 review vocabulary not checked", 'elif rv.get("verdict") not in mod.SCHEMA["review_verdicts"]:', "elif False:"),
    ("M32 review staleness not a direct cause", "bool(stale_in or stale_tl or stale_rev or", "bool(stale_in or stale_tl or"),
    ("M33 invalid property registry does not fail", "found = mod.validate_property_registry(doc, ref)\n        if found:", "found = mod.validate_property_registry(doc, ref)\n        if False:"),
    ("M34 default revision changed", 'default="HEAD"', 'default="HEAD^"'),
    ("M35 producer identified by task disabled", "prod = cand[0] if len(cand) == 1 else None", "prod = None"),
    ("M36 short fingerprint never a prefix", "len(rec) >= 7 and b.startswith(rec)", "False"),
    ("M37 declared staleness not direct for producers", 'or declared == "périmé")', "or False)"),
    ("M38 discharged hypotheses stay residual", 'if h["conditions_result"] is True and not h["discharged"]', 'if h["conditions_result"] is True'),
    ("M39 unexamined Rust listed", 'if c["rust_status"] != "non_examinée"]', "if True]"),
    ("M40 unknown result of a card not flagged", 'if c["verdict"] not in (None, "ouverte") and c["result_ref"] not in ids:', "if False:"),
    ("M24 timestamp in output", '"kind": "results_tracking", "schema_version": 1,', '"kind": "results_tracking", "schema_version": 1, "pid": os.getpid(),'),
]


def run(tmp, text):
    work = os.path.join(tmp, "w")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    shutil.copytree(os.path.join(HERE, "fixtures"), os.path.join(work, "fixtures"))
    shutil.copy(os.path.join(HERE, "check_ind01.py"), work)
    open(os.path.join(work, "import_results.py"), "w", encoding="utf-8").write(text)
    root = os.environ.get("IND01_ROOT") or subprocess.run(["git", "-C", HERE, "rev-parse", "--show-toplevel"], capture_output=True, text=True).stdout.strip()
    env = dict(os.environ, IND01_ROOT=root)
    r = subprocess.run([sys.executable, "-I", os.path.join(work, "check_ind01.py")], capture_output=True, text=True, env=env)
    return r.returncode, r.stdout


def main():
    src = open(os.path.join(HERE, "import_results.py"), encoding="utf-8").read()
    errors = 0
    if "--list" in sys.argv:
        for name, _, _ in MUTATIONS:
            print(name)
        return 0
    with tempfile.TemporaryDirectory(prefix="ind01-mut-") as tmp:
        rc, out = run(tmp, src)
        if rc != 0:
            print("ERROR the unmutated copy fails:\n" + out)
            return 1
        for name, old, new in MUTATIONS:
            if src.count(old) != 1:
                print(f"ERROR {name}: text found {src.count(old)} times (expected 1)")
                errors += 1
                continue
            rc, out = run(tmp, src.replace(old, new))
            if rc == 0:
                print(f"SURVIVOR {name}")
                errors += 1
            else:
                first = next((l for l in out.splitlines() if l.startswith("ERROR")), "crash")
                print(f"detected {name} :: {first[:110]}")
    print(f"mutations: {len(MUTATIONS)}")
    print(f"errors: {errors}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
