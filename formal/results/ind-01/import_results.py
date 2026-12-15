#!/usr/bin/env python3
"""IND-01: import and track results in the PROP-SCHEMA format.

Run from anywhere inside the repository (or give --root):
    python3 -I formal/results/ind-01/import_results.py            # regenerate tracking.yaml and SUIVI.md
    python3 -I formal/results/ind-01/import_results.py --check    # fail when the committed files differ

Discovery (paths relative to the repository root, directories examples/, fixtures/, invalid/ skipped):
    results             formal/{properties,models,implementation,validation,results}/**/result-*.yaml
    property registries formal/properties/**/property-*.yaml
    legacy headers      formal/**/*.md with a YAML front matter that carries a `task` key (B02-B13, RESULT-HEADER.md)

Validation reuses formal/properties/prop-schema/check_prop_schema.py (no rule is copied here). A discovered result or
registry that is invalid makes the import fail (exit 1, nothing written). A legacy header that cannot be imported is
classified "hérité, non importable : <motif>" and listed; it never fails the import.

Operational states (DEC-15, distinct from the verdict): prêt, revu, périmé. Staleness is detected directly only:
an input whose recorded fingerprint differs from the revision (git rev-parse REV:path, or sha256 outside Git), a tool
version different from TOOLS-PIN, or an import whose producer result is itself directly stale (one level; the
transitive propagation belongs to IND-02). The output is deterministic: same tree, same bytes.
Dependencies: Python 3, PyYAML.
"""
import argparse
import hashlib
import importlib.util
import os
import re
import subprocess
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_REL = "formal/results/ind-01"
TRACKING = "tracking.yaml"
SUIVI = "SUIVI.md"
EXCLUDED_DIRS = {"examples", "fixtures", "invalid", "__pycache__"}
RESULT_ROOTS = ("properties", "models", "implementation", "validation", "results")
ABSENT = "absente"
VERSION = re.compile(r"\d+(?:\.\d+)+")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
HEADER = re.compile(r"---\n(.*?)\n---\n", re.S)
STATES = ("prêt", "revu", "périmé")
TOOLS_PIN_REL = "formal/governance/tools-pin/TOOLS-PIN.md"
PROP_SCHEMA_REL = "formal/properties/prop-schema/check_prop_schema.py"


# ---------------------------------------------------------------- environment

def find_root(explicit=None):
    root = explicit or os.environ.get("IND01_ROOT")
    if root:
        return os.path.abspath(root)
    d = HERE
    while d != os.path.dirname(d):
        if os.path.exists(os.path.join(d, ".git")):
            return d
        d = os.path.dirname(d)
    raise RuntimeError("repository root not found (use --root)")


def load_schema_module(root):
    """Import check_prop_schema.py of the repository under `root` (its root is fixed by PROP_SCHEMA_ROOT)."""
    os.environ["PROP_SCHEMA_ROOT"] = root
    path = os.path.join(root, PROP_SCHEMA_REL)
    spec = importlib.util.spec_from_file_location("check_prop_schema_" + hashlib.sha1(root.encode()).hexdigest()[:8], path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def git(root, *args):
    run = subprocess.run(["git", "-C", root, *args], capture_output=True, check=False)
    if run.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {run.stderr.decode('utf-8', 'replace').strip()}")
    return run.stdout


def tree_blobs(root, rev):
    """{path: git blob} of every file at `rev` (git ls-tree -r)."""
    blobs = {}
    for ent in git(root, "ls-tree", "-r", "-z", rev).split(b"\0"):
        if ent:
            meta, path = ent.split(b"\t", 1)
            blobs[path.decode("utf-8", "replace")] = meta.split()[2].decode()
    return blobs


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        h.update(fh.read())
    return h.hexdigest()


# ---------------------------------------------------------------- discovery

def _walk(root, top):
    base = os.path.join(root, top)
    for dp, dns, fns in os.walk(base):
        dns[:] = sorted(d for d in dns if d not in EXCLUDED_DIRS and not d.startswith("."))
        for fn in sorted(fns):
            yield os.path.relpath(os.path.join(dp, fn), root).replace(os.sep, "/")


def discover(root):
    results, registries, markdown = [], [], []
    for p in _walk(root, "formal"):
        parts = p.split("/")
        base = parts[-1]
        if p.endswith(".yaml") and base.startswith("result-") and len(parts) > 2 and parts[1] in RESULT_ROOTS:
            results.append(p)
        elif p.endswith(".yaml") and base.startswith("property-") and len(parts) > 2 and parts[1] == "properties":
            registries.append(p)
        elif p.endswith(".md"):
            markdown.append(p)
    return sorted(results), sorted(registries), sorted(markdown)


# ---------------------------------------------------------------- TOOLS-PIN

def load_pins(root):
    """{tool alias: version token} read from the version table (§1.2) of TOOLS-PIN.md; ambiguous aliases dropped."""
    path = os.path.join(root, TOOLS_PIN_REL)
    lines = open(path, encoding="utf-8").read().split("\n")
    start = next((i for i, l in enumerate(lines) if l.startswith("### 1.2")), None)
    if start is None:
        raise RuntimeError("TOOLS-PIN.md: version table (### 1.2) not found")
    rows = []
    for l in lines[start + 1:]:
        if l.startswith("### ") or l.startswith("## "):
            break
        if l.startswith("|"):
            cells = [c.strip() for c in l.strip().strip("|").split("|")]
            if len(cells) >= 2 and not cells[0].lower().startswith("toolchain"):
                m = VERSION.search(cells[1])
                if m:
                    rows.append((cells[0].replace("`", "").lower(), m.group(0)))
    if not rows:
        raise RuntimeError("TOOLS-PIN.md: no tool version read from the table")
    pins, ambiguous = {}, set()
    for full, ver in rows:
        for key in {full, re.split(r"[\s(/+]", full)[0]}:
            if key in pins and pins[key] != ver:
                ambiguous.add(key)
            pins[key] = ver
    for k in ambiguous:
        del pins[k]
    return dict(sorted(pins.items()))


def pin_for(pins, name):
    n = str(name).lower().strip()
    for key in (n, re.split(r"[\s(/+]", n)[0]):
        if key in pins:
            return pins[key]
    return None


def stale_tools(doc, pins):
    out = []
    tools = doc.get("tool")
    for t in tools if isinstance(tools, list) else [tools]:
        if not isinstance(t, dict):
            continue
        pinned = pin_for(pins, t.get("name"))
        if pinned is None:
            continue
        m = VERSION.search(str(t.get("version")))
        recorded = m.group(0) if m else str(t.get("version"))
        if recorded != pinned:
            out.append({"name": str(t.get("name")), "recorded": recorded, "pinned": pinned})
    return sorted(out, key=lambda x: (x["name"], x["recorded"]))


# ---------------------------------------------------------------- fingerprints and states

def current_fingerprints(root, blobs, inputs):
    """{path: current fingerprint} in the form of the recorded one (git blob or sha256), `absente` when missing."""
    cur = {}
    for i in inputs:
        p, rec = i.get("path"), str(i.get("git_blob_or_sha256")).lower()
        if not isinstance(p, str):
            continue
        if SHA256.match(rec):
            f = os.path.join(root, p)
            cur[p] = file_sha256(f) if os.path.isfile(f) else ABSENT
        else:
            b = blobs.get(p)
            cur[p] = ABSENT if b is None else (rec if len(rec) >= 7 and b.startswith(rec) else b)
    return cur


def git_text(root, spec):
    """Content of `spec` (REV:path or a blob) as text, None when Git does not know it."""
    run = subprocess.run(["git", "-C", root, "cat-file", "blob" if re.match(r"^[0-9a-f]{40}$", spec) else "-p", spec],
                         capture_output=True, check=False)
    return run.stdout.decode("utf-8", "replace") if run.returncode == 0 else None


def result_content_digest(text):
    """sha256 of a result document without its `status` block (the review is recorded in `status`, so the
    file itself cannot be fingerprinted by a value stored in that file)."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    if not isinstance(doc, dict):
        return None
    doc = {k: v for k, v in doc.items() if k != "status"}
    return hashlib.sha256(yaml.safe_dump(doc, sort_keys=True, allow_unicode=True).encode("utf-8")).hexdigest()


def review_header_verdict(text):
    """(verdict, reviewed_commit) of the YAML header of a review document, normalised, or (None, None)."""
    m = HEADER.match(text or "")
    try:
        h = yaml.safe_load(m[1]) if m else None
    except yaml.YAMLError:
        h = None
    if not isinstance(h, dict) or not isinstance(h.get("verdict"), str):
        return None, None
    return re.sub(r"\s*\(.*\)\s*$", "", h["verdict"]).strip(), (str(h["reviewed_commit"]).split()[0] if h.get("reviewed_commit") else None)


def review_evidence(root, mod, doc, path, blobs, rev):
    """(info, ok, stale): the review recorded in status.review, checked against the revision.

    Checked: reviewer distinct from the producer, verdict in the vocabulary, review document present in the revision
    with a YAML header whose verdict equals the declared one (and whose reviewed_commit, if any, agrees), reviewed
    commit known to Git, and the result without its `status` block identical at reviewed_commit and at the revision
    (`stale` otherwise). NOT checked: the content of the review, the independence of the reviewer.
    """
    st = doc.get("status") if isinstance(doc.get("status"), dict) else {}
    rv = st.get("review") if isinstance(st.get("review"), dict) else None
    info = {"reviewed_by": st.get("reviewed_by"), "ref": None, "verdict": None, "reviewed_commit": None, "ref_blob": None,
            "header_verdict": None, "problem": None}
    if rv is None:
        info["problem"] = "aucune revue consignée (status.review absent)"
        return info, False, False
    info["ref"], info["verdict"], info["reviewed_commit"] = rv.get("ref"), rv.get("verdict"), rv.get("reviewed_commit")
    info["ref_blob"] = blobs.get(rv.get("ref")) if isinstance(rv.get("ref"), str) else None
    rb = st.get("reviewed_by")
    if not isinstance(rb, str) or not rb.strip() or rb == doc.get("producer") or rv.get("reviewer") != rb:
        info["problem"] = "relecteur absent, identique au producteur ou différent de reviewed_by"
    elif rv.get("verdict") not in mod.SCHEMA["review_verdicts"]:
        info["problem"] = "verdict de revue hors vocabulaire"
    elif info["ref_blob"] is None:
        info["problem"] = "document de revue absent de la révision"
    else:
        header, header_commit = review_header_verdict(git_text(root, info["ref_blob"]))
        info["header_verdict"] = header
        rc = str(rv.get("reviewed_commit") or "")
        if header != rv.get("verdict"):
            info["problem"] = "le verdict déclaré diffère de l'en-tête du document de revue"
        elif header_commit and not (len(header_commit) >= 7 and rc.startswith(header_commit) or header_commit.startswith(rc) and len(rc) >= 7):
            info["problem"] = "le commit relu déclaré diffère de celui de l'en-tête du document de revue"
    if info["problem"]:
        return info, False, False
    run = subprocess.run(["git", "-C", root, "rev-parse", "--verify", "-q", rc + "^{commit}"], capture_output=True, check=False)
    if run.returncode != 0:
        info["problem"] = "commit relu inconnu de Git"
        return info, False, False
    then = git_text(root, run.stdout.decode().strip() + ":" + path)
    now = git_text(root, rev + ":" + path)
    d_then = result_content_digest(then) if then is not None else None
    d_now = result_content_digest(now) if now is not None else None
    if d_then is None or d_now is None:
        info["problem"] = "résultat absent de la révision relue ou de la révision courante : revue non liée au contenu"
        return info, False, False
    return info, True, d_then != d_now


def _blank(x):
    return x is None or not str(x).strip()


def result_record(root, blobs, pins, mod, doc, path, rev):
    d = doc
    inputs = [i for i in (d.get("inputs") or []) if isinstance(i, dict)]
    cur = current_fingerprints(root, blobs, inputs)
    stale_in = sorted(set(mod.stale_inputs(d, cur)))
    stale_tl = stale_tools(d, pins)
    declared = (d.get("status") or {}).get("operational")
    rev_info, rev_ok, stale_rev = review_evidence(root, mod, d, path, blobs, rev) if (declared == "revu" or "review" in (d.get("status") or {})) else (None, False, False)
    stale_rev = bool(stale_rev and declared == "revu")
    objs = [o for o in (d.get("objections") or []) if isinstance(o, dict)]
    open_pp = sorted(str(o.get("id")) for o in objs if o.get("status") == "open" and o.get("severity") in ("P0", "P1"))
    open_other = sum(1 for o in objs if o.get("status") == "open" and o.get("severity") not in ("P0", "P1"))
    scope = d.get("scope") if isinstance(d.get("scope"), dict) else {}
    op = d.get("open") if isinstance(d.get("open"), dict) else {}
    ce = (d.get("validity") or {}).get("counterexample") if isinstance(d.get("validity"), dict) else None
    hyps = [h for h in (d.get("hypotheses") or []) if isinstance(h, dict)]
    pids = [p for p in (d.get("property_ids") or []) if isinstance(p, str)]
    rec = {
        "result_id": d["result_id"], "path": path, "task": d.get("task"), "batch": d.get("batch"),
        "verdict": d["verdict"], "scope_kind": scope.get("kind"), "interruption_cause": scope.get("interruption_cause"),
        "producer": d.get("producer"), "reviewer": d.get("reviewer"),
        "property_ids": pids, "obligations": sorted({p[:-4] for p in pids if re.match(r"^[A-Z]+-\d\d-[PE]\d\d$", p)}),
        "natures": [n for n in (d.get("natures") or [])], "modes": [m for m in (d.get("modes") or [])],
        "declared_status": declared, "state": None, "state_reasons": [],
        "stale": {"inputs": stale_in, "tools": stale_tl, "producers": [], "review": stale_rev},
        "review": rev_info,
        "objections": {"open_p0_p1": open_pp, "open_other": open_other,
                       "resolved": sum(1 for o in objs if o.get("status") == "resolved")},
        "open": {"tried": op.get("tried"), "reason": op.get("reason"), "resume": op.get("resume")} if d["verdict"] == "ouverte" else None,
        "hypotheses": [{"id": h.get("id"), "state": h.get("state"), "conditions_result": h.get("conditions_result"),
                        "discharged": h.get("discharged_by") is not None} for h in hyps],
        "residual_assumptions": [c for c in (d.get("residual_assumptions") or [])],
        "imports": [{"import_id": i.get("import_id"), "clause": i.get("clause"), "verdict": i.get("verdict"),
                     "producer": i.get("producer"), "producer_revision": i.get("producer_revision")}
                    for i in (d.get("imports") or []) if isinstance(i, dict)],
        "counterexample": ({"trace_ref": ce.get("trace_ref"), "events": ce.get("events"), "clauses": ce.get("clauses"),
                            "qualification": ce.get("qualification")} if d["verdict"] == "contredite dans le modèle" and isinstance(ce, dict) else None),
        "flags": [f for f in (d.get("flags") or [])],
    }
    rec["_direct_stale"] = bool(stale_in or stale_tl or stale_rev or declared == "périmé")
    rec["_review_ok"] = rev_ok
    return rec


def settle_states(records):
    """Fix the operational state of every record; producers are looked at one level only (IND-02 propagates)."""
    by_id = {r["result_id"]: r for r in records}
    by_task = {}
    for r in records:
        by_task.setdefault(r["task"], []).append(r)
    anomalies = []
    for r in records:
        for imp in r["imports"]:
            prod = by_id.get(imp["producer"])
            if prod is None and isinstance(imp["producer"], str):
                cand = by_task.get(imp["producer"], [])
                prod = cand[0] if len(cand) == 1 else None
            if prod is not None and prod["_direct_stale"] and prod["result_id"] != r["result_id"]:
                r["stale"]["producers"].append(prod["result_id"])
        r["stale"]["producers"] = sorted(set(r["stale"]["producers"]))
    for r in records:
        st = r["stale"]
        reasons = [f"entrée modifiée : {p}" for p in st["inputs"]]
        reasons += [f"version d'outil {t['name']} : {t['recorded']} au lieu de {t['pinned']} (TOOLS-PIN)" for t in st["tools"]]
        reasons += [f"producteur périmé : {p}" for p in st["producers"]]
        if st["review"]:
            reasons.append("résultat modifié depuis le commit relu (reviewed_commit) : la revue ne le couvre plus")
        if r["declared_status"] == "périmé":
            reasons.append("péremption déclarée par le résultat")
        if reasons:
            r["state"] = "périmé"
        elif r["declared_status"] == "revu" and r["_review_ok"]:
            r["state"] = "revu"
        else:
            r["state"] = "prêt"
            if r["declared_status"] == "revu":
                reasons.append(f"revu déclaré sans revue vérifiée : {r['review']['problem']}")
                anomalies.append({"result_id": r["result_id"], "anomaly": "revu déclaré sans revue vérifiée",
                                  "detail": r["review"]["problem"]})
        r["state_reasons"] = reasons
        rv = r["review"]
        accepted = bool(rv and isinstance(rv.get("verdict"), str) and rv["verdict"].startswith("accepté"))
        o = r["open"] or {}
        investigated = r["verdict"] != "ouverte" or (not _blank(o.get("tried")) and not _blank(o.get("reason")))
        r["instruite_et_revue"] = bool(r["state"] == "revu" and accepted and not r["objections"]["open_p0_p1"] and investigated)
    for r in records:
        del r["_direct_stale"], r["_review_ok"]
    return anomalies


# ---------------------------------------------------------------- legacy headers

def classify_legacy(mod, path, text):
    """None (no front matter or no task: not a deliverable) or a dict with `importable` and the header summary or motif."""
    m = HEADER.match(text)
    if not m:
        return None
    try:
        h = yaml.safe_load(m[1])
    except yaml.YAMLError as exc:
        line = str(getattr(exc, "problem_mark", "") or "").replace("\n", " ")
        return {"path": path, "importable": False, "kind": "en-tête illisible",
                "motif": "en-tête YAML illisible (" + str(getattr(exc, "problem", "erreur YAML")) + (", " + line if line else "") + ")"}
    if not isinstance(h, dict) or "task" not in h:
        return None
    is_review = os.path.basename(path).startswith("REVIEW-")
    missing = [k for k in mod.SCHEMA["legacy_header_keys"] if k not in h]
    if missing:
        if is_review:
            return {"path": path, "importable": False, "kind": "revue",
                    "motif": "revue à vocabulaire de verdict d'acceptation, hors format de résultat (verdict : "
                             + str(h.get("verdict")) + ")"}
        return {"path": path, "importable": False, "kind": "en-tête incomplet",
                "motif": "clés de l'en-tête provisoire manquantes : " + ", ".join(missing)}
    problems = mod.validate_legacy_header(h)
    if problems:
        return {"path": path, "importable": False, "kind": "en-tête non conforme",
                "motif": "; ".join(f"{r} {msg}" for r, msg in problems)}
    t = h.get("tool")
    tools = t if isinstance(t, list) else [t]
    return {"path": path, "importable": True, "task": h["task"], "batch": h["batch"], "verdict": h["verdict"],
            "reviewer": h["reviewer"],
            "tools": [{"name": str(x.get("name")), "version": str(x.get("version"))} for x in tools if isinstance(x, dict)]}


# ---------------------------------------------------------------- import

def import_all(root, rev="HEAD"):
    """Return (tracking dict, errors). Errors are invalid PROP-SCHEMA files; legacy cases never raise errors."""
    mod = load_schema_module(root)
    ref = mod.load_reference(root)
    blobs = tree_blobs(root, rev)
    pins = load_pins(root)
    res_paths, reg_paths, md_paths = discover(root)
    errors, records, cards, anomalies = [], [], [], []
    seen = {}
    for p in res_paths:
        try:
            doc = yaml.safe_load(open(os.path.join(root, p), encoding="utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            errors.append(f"{p}: YAML unreadable ({exc})")
            continue
        found = mod.validate_result(doc, ref, allow_example=False)
        if found:
            errors.extend(f"{p}: {r} {m}" for r, m in found)
            continue
        if doc["result_id"] in seen:
            errors.append(f"{p}: result_id {doc['result_id']} already used by {seen[doc['result_id']]}")
            continue
        seen[doc["result_id"]] = p
        records.append(result_record(root, blobs, pins, mod, doc, p, rev))
    for p in reg_paths:
        try:
            doc = yaml.safe_load(open(os.path.join(root, p), encoding="utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            errors.append(f"{p}: YAML unreadable ({exc})")
            continue
        found = mod.validate_property_registry(doc, ref)
        if found:
            errors.extend(f"{p}: {r} {m}" for r, m in found)
            continue
        for c in doc["properties"]:
            cr = c.get("current_result") or {}
            rs = c.get("rust") or {}
            cards.append({"id": c["id"], "registry": p, "kind": c["kind"], "obligation": c["id"][:-4],
                          "modes": list(c.get("modes") or []), "verdict": cr.get("verdict"), "result_ref": cr.get("result_ref"),
                          "rust_status": rs.get("status"), "rust_revision": rs.get("revision")})
    records.sort(key=lambda r: r["result_id"])
    cards.sort(key=lambda c: c["id"])
    anomalies += settle_states(records)
    ids = {r["result_id"] for r in records}
    for c in cards:
        if c["verdict"] not in (None, "ouverte") and c["result_ref"] not in ids:
            anomalies.append({"result_id": c["result_ref"], "anomaly": "résultat cité par la fiche inconnu", "detail": c["id"]})
    legacy_ok, legacy_ko = [], []
    for p in md_paths:
        c = classify_legacy(mod, p, open(os.path.join(root, p), encoding="utf-8").read())
        if c is None:
            continue
        (legacy_ok if c["importable"] else legacy_ko).append(c)
    tracking = build_tracking(ref, pins, records, cards, legacy_ok, legacy_ko, sorted(anomalies, key=lambda a: (str(a["result_id"]), a["anomaly"])))
    return tracking, errors


def build_tracking(ref, pins, records, cards, legacy_ok, legacy_ko, anomalies):
    per_ob = {}
    for ob, natures in ref["obligations"].items():
        mine = [r for r in records if ob in r["obligations"]]
        props = sorted(c["id"] for c in cards if c["obligation"] == ob)
        covered = {p for r in mine if r["instruite_et_revue"] for p in r["property_ids"]}
        per_ob[ob] = {
            "natures": natures, "properties": props, "results": [r["result_id"] for r in mine],
            "verdicts": {v: sum(1 for r in mine if r["verdict"] == v) for v in ("établie sous hypothèses", "contredite dans le modèle", "ouverte")},
            "states": {s: sum(1 for r in mine if r["state"] == s) for s in STATES},
            "instruite_et_revue": sum(1 for r in mine if r["instruite_et_revue"]),
            "all_properties_reviewed": (set(props) <= covered) if props else None,
        }
    for c in cards:
        c["results"] = sorted(r["result_id"] for r in records if c["id"] in r["property_ids"])
    hyps = sorted(({"result_id": r["result_id"], "id": h["id"], "state": h["state"]} for r in records for h in r["hypotheses"]
                   if h["conditions_result"] is True and not h["discharged"]), key=lambda h: (h["result_id"], str(h["id"])))
    cex = [{"result_id": r["result_id"], **r["counterexample"]} for r in records if r["counterexample"]]
    imports_open = [{"result_id": r["result_id"], "import_id": i["import_id"], "clause": i["clause"], "producer": i["producer"]}
                    for r in records for i in r["imports"] if i["verdict"] == "ouverte"]
    rust = [{"id": c["id"], "status": c["rust_status"], "revision": c["rust_revision"]} for c in cards if c["rust_status"] != "non_examinée"]
    counts = {
        "results": len(records),
        "states": {s: sum(1 for r in records if r["state"] == s) for s in STATES},
        "verdicts": {v: sum(1 for r in records if r["verdict"] == v) for v in ("établie sous hypothèses", "contredite dans le modèle", "ouverte")},
        "instruite_et_revue": sum(1 for r in records if r["instruite_et_revue"]),
        "property_cards": len(cards), "obligations": len(per_ob),
        "obligations_with_result": sum(1 for o in per_ob.values() if o["results"]),
        "legacy_importable": len(legacy_ok), "legacy_not_importable": len(legacy_ko),
    }
    return {
        "kind": "results_tracking", "schema_version": 1, "generator": OUT_REL + "/import_results.py",
        "sources": {"revision": "HEAD", "prop_schema": PROP_SCHEMA_REL, "tools_pin": TOOLS_PIN_REL,
                    "catalogue": "docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md"},
        "tools_pin": pins, "counts": counts, "obligations": per_ob, "properties": cards, "results": records,
        "residual_hypotheses": hyps, "counterexamples": cex, "open_imports": imports_open, "rust": rust,
        "legacy": {"importable": legacy_ok, "not_importable": legacy_ko}, "anomalies": anomalies,
    }


def dump_tracking(tracking):
    head = "# Généré par formal/results/ind-01/import_results.py : ne pas modifier à la main.\n"
    return head + yaml.safe_dump(tracking, sort_keys=False, allow_unicode=True, width=120, default_flow_style=False)


# ---------------------------------------------------------------- report

def _c(x):
    return str(x).replace("|", "\\|").replace("\n", " ")


def _table(head, rows):
    out = ["| " + " | ".join(head) + " |", "| " + " | ".join("---" for _ in head) + " |"]
    out += ["| " + " | ".join(_c(c) for c in r) + " |" for r in rows]
    return out


def render_suivi(t):
    n = t["counts"]
    L = ["# Suivi des résultats (généré)", "",
         "Généré par `formal/results/ind-01/import_results.py` depuis `tracking.yaml` : ne pas modifier à la main. "
         "États `prêt`, `revu`, `périmé` définis dans [IND-01.md](IND-01.md) ; propagation de la péremption au-delà d'un niveau : `IND-02`.", ""]
    L += ["## Lecture", ""]
    if n["results"] == 0:
        L += ["**Aucun résultat au format `PROP-SCHEMA` n'est enregistré.** `SPEC-GATE` SG-5 : aucun résultat n'est noté tant que "
              "`PROP-SCHEMA` n'est pas accepté. Aucune obligation n'est donc instruite, et aucun verdict n'est rapporté ci-dessous.", ""]
    else:
        L += [f"{n['results']} résultat(s) importé(s) ; {n['instruite_et_revue']} instruit(s) et revu(s). Un verdict ouvert n'est compté que "
              "s'il porte une investigation et un motif, et si le résultat est revu (`MASTER-PLAN.md`, phase 11).", ""]
    L += ["Le comptage `DEC-09` (obligation portée par un lot) est un contrôle de registre, pas une couverture : il n'apparaît pas ici "
          "comme telle. Les livrables hérités de B02 à B13 ne sont pas des résultats notés.", ""]
    L += ["## Synthèse", ""]
    L += _table(["Mesure", "Valeur"], [
        ["Résultats importés", n["results"]],
        ["États prêt / revu / périmé", " / ".join(str(n["states"][s]) for s in STATES)],
        ["Verdicts établie / contredite / ouverte", " / ".join(str(v) for v in n["verdicts"].values())],
        ["Résultats instruits et revus", n["instruite_et_revue"]],
        ["Obligations du catalogue", n["obligations"]],
        ["Obligations avec au moins un résultat", n["obligations_with_result"]],
        ["Fiches de propriété importées", n["property_cards"]],
        ["Livrables hérités importés / non importables", f"{n['legacy_importable']} / {n['legacy_not_importable']}"]])
    L += ["", "## Obligations du catalogue", ""]
    rows = []
    for ob, o in t["obligations"].items():
        verd = "; ".join(f"{k} : {v}" for k, v in o["verdicts"].items() if v) or "aucun résultat noté"
        st = "; ".join(f"{k} : {v}" for k, v in o["states"].items() if v) or "n/a"
        cov = {None: "propriétés non enregistrées", True: "oui", False: "non"}[o["all_properties_reviewed"]]
        rows.append([ob, ", ".join(o["natures"]), ", ".join(o["properties"]) or "aucune fiche",
                     ", ".join(o["results"]) or "aucun", verd, st, o["instruite_et_revue"], cov])
    L += _table(["Obligation", "Natures", "Propriétés élémentaires", "Résultats", "Verdicts", "États", "Instruits et revus",
                 "Toutes les propriétés revues"], rows)
    L += ["", "## Résultats", ""]
    if t["results"]:
        L += _table(["Résultat", "Tâche", "Verdict", "Portée", "État", "Revue", "Objections P0/P1 ouvertes", "Instruit et revu"],
                    [[r["result_id"], r["task"], r["verdict"], r["scope_kind"], r["state"],
                      (r["review"]["ref"] + " : " + str(r["review"]["verdict"])) if r["review"] and r["review"]["ref"] else "aucune",
                      ", ".join(r["objections"]["open_p0_p1"]) or "aucune", "oui" if r["instruite_et_revue"] else "non"]
                     for r in t["results"]])
    else:
        L += ["Aucun."]
    L += ["", "## Résultats périmés", ""]
    stale = [r for r in t["results"] if r["state"] == "périmé"]
    L += ([f"- `{r['result_id']}` : " + " ; ".join(r["state_reasons"]) for r in stale] or ["Aucun."])
    L += ["", "## Hypothèses résiduelles", ""]
    L += ([f"- `{h['id']}` ({h['result_id']}) : {h['state']}" for h in t["residual_hypotheses"]] or ["Aucune."])
    L += ["", "## Contre-exemples", ""]
    L += ([f"- `{c['result_id']}` : trace `{c['trace_ref']}`, qualification : {c['qualification']}" for c in t["counterexamples"]] or ["Aucun."])
    L += ["", "## Garanties importées ouvertes", ""]
    L += ([f"- `{i['clause']}` importée par `{i['result_id']}` ({i['import_id']}), producteur {i['producer']}" for i in t["open_imports"]] or ["Aucune."])
    L += ["", "## Correspondance Rust", ""]
    L += ([f"- `{r['id']}` : {r['status']}" + (f", révision {r['revision']}" if r["revision"] else "") for r in t["rust"]]
          or ["Aucune correspondance Rust examinée ou proposée dans les fiches importées."])
    L += ["", "## Livrables hérités", ""]
    L += [f"{n['legacy_importable']} en-têtes hérités importés (B02 à B13, `RESULT-HEADER.md`), non modifiés, listés dans `tracking.yaml`. "
          f"{n['legacy_not_importable']} non importables :", ""]
    L += ([f"- `{x['path']}` : hérité, non importable : {x['motif']}" for x in t["legacy"]["not_importable"]] or ["Aucun."])
    L += ["", "## Anomalies", ""]
    L += ([f"- `{a['result_id']}` : {a['anomaly']} ({a['detail']})" for a in t["anomalies"]] or ["Aucune."])
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- driver

def outputs(tracking):
    return {TRACKING: dump_tracking(tracking), SUIVI: render_suivi(tracking)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", help="repository root (default: the repository holding this script)")
    ap.add_argument("--rev", default="HEAD", help="revision the input fingerprints are compared with")
    ap.add_argument("--check", action="store_true", help="compare with the committed files instead of writing")
    a = ap.parse_args(argv)
    root = find_root(a.root)
    try:
        tracking, errors = import_all(root, a.rev)
    except (RuntimeError, UnicodeError) as exc:
        print(f"ERROR {exc}")
        return 2
    for e in errors:
        print("ERROR", e)
    if errors:
        print(f"import failed: {len(errors)} finding(s) in PROP-SCHEMA files; nothing written")
        return 1
    out = outputs(tracking)
    outdir = os.path.join(root, OUT_REL)
    bad = 0
    for name, text in out.items():
        path = os.path.join(outdir, name)
        if a.check:
            cur = open(path, encoding="utf-8").read() if os.path.exists(path) else None
            if cur != text:
                print(f"ERROR {OUT_REL}/{name} differs from a regeneration")
                bad += 1
        else:
            os.makedirs(outdir, exist_ok=True)
            open(path, "w", encoding="utf-8", newline="\n").write(text)
    c = tracking["counts"]
    print(f"results={c['results']} states={c['states']} legacy={c['legacy_importable']}+{c['legacy_not_importable']} "
          f"anomalies={len(tracking['anomalies'])}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
