#!/usr/bin/env python3
"""Validate the PROP-SCHEMA format: schema.yaml, mutation-lot.yaml, examples and invalid cases.

Run from anywhere inside the repository:
    python3 -I formal/properties/prop-schema/check_prop_schema.py

Reusable API (IND-01 imports it; importing runs nothing):
    load_reference(root=None)                  reference registers (obligations, hypotheses, clauses, ...)
    validate_result(result, ref=None, allow_example=True)    -> list of (rule, message)
    validate_property_registry(doc, ref=None)  -> list of (rule, message)
    validate_property_card(card, ref=None, siblings=None)    -> list of (rule, message)
    validate_legacy_header(header)             -> list of (rule, message)
    stale_inputs(result, current)              -> inputs whose fingerprint changed (no propagation, IND-02)
    tool_symbol(property_id, tool)             -> tool-specific symbol (DEC-02)

The script checks that the schema is coherent, that every valid example passes, that every invalid
case is rejected by the rule it names, that each machine rule is exercised by an invalid case, that
the mutation -> lot table matches TASK-REGISTRY.yaml, and that legacy B02-B13 headers stay valid.
It never judges the prose of a circularity argument beyond the content checks of rule N-03
(review limit L-01). Final line "errors: N"; exit code 1 when N > 0.
Dependencies: Python 3, PyYAML.
"""
import copy
import glob
import os
import re
import subprocess
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
SELF = os.path.join(HERE, "check_prop_schema.py")


def _root():
    d = HERE
    while d != os.path.dirname(d):
        if os.path.exists(os.path.join(d, ".git")):
            return d
        d = os.path.dirname(d)
    raise RuntimeError("repository root not found")


ROOT = os.environ.get("PROP_SCHEMA_ROOT") or _root()
SCHEMA = yaml.safe_load(open(os.path.join(HERE, "schema.yaml"), encoding="utf-8"))
SHA = re.compile(SCHEMA["sha_pattern"])
PROP_ID = re.compile(SCHEMA["id_pattern"])
VERDICTS = SCHEMA["verdicts"]
ESTABLISHED, CONTRADICTED, OPEN = VERDICTS[:3]  # main() checks that schema.yaml holds exactly these three
COORDINATORS = {"coordinateur", "coordinator", "fable", "coordinateur scientifique"}


def _add(f, rule, msg):
    f.append((rule, msg))


def _d(x):
    return x if isinstance(x, dict) else {}


def _l(x):
    return x if isinstance(x, list) else []


def _blank(x):
    """True for a missing, empty or placeholder value."""
    if x is None:
        return True
    if isinstance(x, (list, dict)):
        return len(x) == 0
    return str(x).strip().lower() in SCHEMA["placeholder_texts"]


def tool_symbol(pid, tool):
    tpl = SCHEMA["tool_symbols"][tool]
    us = pid.replace("-", "_")
    return tpl.format(id=pid, us=us, us_lower=us.lower())


# ---------------------------------------------------------------- reference registers

def load_reference(root=None):
    """Load identifiers and attributes from the campaign registers (read-only)."""
    root = root or ROOT
    ref_dir = os.path.join(root, "formal/specification/reference")

    def y(rel):
        return yaml.safe_load(open(os.path.join(ref_dir, rel), encoding="utf-8"))

    cat = open(os.path.join(root, SCHEMA["sources"]["catalogue"]), encoding="utf-8").read().split("\n")
    start = next(i for i, l in enumerate(cat) if l.startswith("## Obligations"))
    stop = next(i for i, l in enumerate(cat) if l.startswith("## Traçabilité"))
    obligations = {}
    for line in cat[start:stop]:
        m = re.match(r"^\| ([A-Z]+-\d\d) \|.*\| ([^|]+) \|$", line)
        if m:
            obligations[m[1]] = [n.strip() for n in m[2].split(",")]
    men = set(re.findall(r"^\| (MEN-\d\d) \|", "\n".join(cat), re.M))
    hyp = y("spec-hypotheses/hypotheses.yaml")
    hyp_ids = {h["id"] for h in hyp["hypotheses"]}
    hyp_ids |= {c["id"] for c in hyp["candidates"]}
    hyp_ids |= {h["id"] for h in hyp["h_etat03"]}
    # justification state of each entry, as recorded in the register (never as declared by a result)
    hyp_state = {h["id"]: h["justification"]["state"] for h in hyp["hypotheses"]}
    hyp_state.update({c["id"]: c["proposed_state"] for c in hyp["candidates"]})
    hyp_state.update({h["id"]: "non déchargée" for h in hyp["h_etat03"] if not h["discharged"]})
    ifc = y("spec-interfaces/interfaces.yaml")
    clauses = {c["id"]: c for c in ifc["clauses"]}
    refused = {r["id"] for c in ifc["contracts"] for r in c.get("refused_clauses") or []}
    variants = {c["id"]: [v["id"] for v in c.get("variants") or []] for c in ifc["contracts"]}
    events = {e["id"] for e in y("spec-events/events.yaml")["events"]}
    tasks = {t["id"]: t for t in yaml.safe_load(open(os.path.join(root, "formal/TASK-REGISTRY.yaml"), encoding="utf-8"))["tasks"]}
    hyp_deps = {h["id"]: h.get("depends_on_hyp") or [] for k in ("hypotheses", "candidates", "h_etat03") for h in hyp[k]}
    return {"obligations": obligations, "men": men, "hyp": hyp_ids, "hyp_state": hyp_state, "hyp_deps": hyp_deps, "clauses": clauses, "refused": refused,
            "variants": variants, "events": events, "tasks": tasks}


_REF = None


def _ref(ref):
    global _REF
    if ref is not None:
        return ref
    if _REF is None:
        _REF = load_reference()
    return _REF


def _mutation_ids():
    doc = yaml.safe_load(open(os.path.join(HERE, "mutation-lot.yaml"), encoding="utf-8"))
    return {m["id"] for m in doc["mutations"]}


# ---------------------------------------------------------------- legacy header

def validate_legacy_header(h):
    """RESULT-HEADER.md block: eleven keys, three verdicts, nothing else required (H-01)."""
    f = []
    if not isinstance(h, dict):
        return [("H-01", "header is not a mapping")]
    for k in SCHEMA["legacy_header_keys"]:
        if k not in h or h[k] is None:
            _add(f, "H-01", f"legacy header: missing key {k}")
    if h.get("verdict") not in VERDICTS:
        _add(f, "H-01", f"legacy header: verdict {h.get('verdict')!r} is not one of the three values")
    return f


def stale_inputs(result, current):
    """Paths of `inputs` whose recorded fingerprint differs from current {path: fingerprint}.

    Detection only: the automatic propagation to dependent results belongs to IND-02 (rule L-03).
    """
    out = []
    for i in _l(_d(result).get("inputs")):
        i = _d(i)
        p = i.get("path")
        if p in current and current[p] != i.get("git_blob_or_sha256"):
            out.append(p)
    return out


# ---------------------------------------------------------------- results

def _contradicts_register(hid, state, ref):
    """More favourable than the register, or, at the weakest rank, not the register's own label."""
    rank = SCHEMA["hypothesis_state_rank"]
    registered = ref["hyp_state"].get(hid)
    if state not in rank or registered is None:
        return False
    return rank[state] > rank[registered] or (rank[state] == rank[registered] == 0 and state != registered)


def _repo_file(path):
    """True for a file tracked by Git, named by a path relative to the repository root, without '..' nor '.git'."""
    if not isinstance(path, str) or os.path.isabs(path) or ".." in path.replace("\\", "/").split("/") \
            or os.path.normpath(path).split(os.sep)[0] == ".git" or not os.path.isfile(os.path.join(ROOT, path)):
        return False
    run = subprocess.run(["git", "-C", ROOT, "--literal-pathspecs", "ls-files", "--error-unmatch", "--", path],
                         capture_output=True, check=False)
    return run.returncode == 0


def _closure(ids, ref):
    """ids followed by every hypothesis they rest on (depends_on_hyp of the register), each once."""
    out = list(dict.fromkeys(ids))
    for h in out:  # out grows while it is walked
        out.extend(d for d in ref["hyp_deps"].get(h, []) if d not in out)
    return out


def _awaits_measurement(imp, ref):
    """True when the register says the imported clause, or a hypothesis it rests on, still needs a target measurement."""
    c = ref["clauses"].get(imp.get("clause"))
    hyps = _closure(_l(c["hypotheses"] if c else []) + _l(imp.get("transitive_hypotheses")), ref)
    return (c is not None and c["justification"] == "mesure sur cible requise") or \
        any(ref["hyp_state"].get(h) == "mesure sur cible requise" for h in hyps)


def _forced_open(imp, ref):
    """True when the card can only be imported 'ouverte' (rule I-07)."""
    c = ref["clauses"].get(imp.get("clause"))
    return (c is not None and c["justification"] in SCHEMA["forced_open_justifications"]) or \
        any(_d(s).get("state") == "mesure sur cible requise" for s in _l(imp.get("hypotheses_status"))) or \
        _awaits_measurement(imp, ref) or imp.get("producer") in ("aucun", None)


def _check_import(f, res, imp, ref):
    iid = _d(imp).get("import_id", "?")
    imp = _d(imp)
    for k in SCHEMA["import_card_fields"]:
        if k not in imp or imp[k] is None:
            _add(f, "I-01", f"import {iid}: missing field {k}")
    clause = imp.get("clause")
    c = ref["clauses"].get(clause)
    if clause in ref["refused"]:
        _add(f, "I-03", f"import {iid}: clause {clause} is refused for circularity (SPEC-INTERFACES §8)")
    elif c is None:
        _add(f, "I-02", f"import {iid}: unknown clause {clause!r}")
    contract = clause.split(".")[0] if isinstance(clause, str) else None
    variant = imp.get("contract_variant")
    if contract in SCHEMA["contracts_requiring_variant"]:
        if _blank(variant):
            _add(f, "I-04", f"import {iid}: contract {contract} requires a named variant")
        elif variant not in ref["variants"].get(contract, []):
            _add(f, "I-04", f"import {iid}: variant {variant!r} is not a variant of {contract}")
        elif c and c["variant"] != "all" and not variant.endswith("-" + c["variant"]):
            _add(f, "I-04", f"import {iid}: clause {clause} is of variant {c['variant']}, not {variant}")
    verdict = imp.get("verdict")
    if verdict not in VERDICTS:
        _add(f, "V-01", f"import {iid}: verdict {verdict!r} is not one of the three values")
    status = {}
    for s in _l(imp.get("hypotheses_status")):
        s = _d(s)
        status[s.get("id")] = s.get("state")
        if s.get("state") not in SCHEMA["hypothesis_states"]:
            _add(f, "I-06", f"import {iid}: hypothesis state {s.get('state')!r} unknown")
        if _contradicts_register(s.get("id"), s.get("state"), ref):
            _add(f, "I-09", f"import {iid}: hypothesis {s.get('id')} declared {s.get('state')!r} against the register "
                 f"({ref['hyp_state'][s.get('id')]!r})")
    declared = _l(c["hypotheses"] if c else [])
    for h in _closure(declared + _l(imp.get("transitive_hypotheses")), ref):
        if h not in _l(imp.get("transitive_hypotheses")):
            why = f"declared by clause {clause} in interfaces.yaml" if h in declared else "required by depends_on_hyp"
            _add(f, "I-05", f"import {iid}: transitive_hypotheses omits {h}, {why}")
    for h in _l(imp.get("transitive_hypotheses")):
        if h not in status:
            _add(f, "I-06", f"import {iid}: transitive hypothesis {h} has no state in hypotheses_status")
    if _forced_open(imp, ref) and verdict != OPEN:
        _add(f, "I-07", f"import {iid}: clause {clause} (unjustified, relayed, to be measured or without producer) must be imported 'ouverte'")
    if c is not None and c["justification"] == "lecture du code" and clause not in _l(res.get("residual_assumptions")):
        _add(f, "I-13", f"import {iid}: clause {clause} (lecture du code) must be listed in residual_assumptions")
    rev = imp.get("producer_revision")
    if imp.get("producer") == "aucun":
        if verdict != OPEN:
            _add(f, "I-12", f"import {iid}: producer 'aucun' is only importable as 'ouverte'")
    elif not (isinstance(rev, str) and SHA.match(rev)):
        _add(f, "I-12", f"import {iid}: producer_revision {rev!r} is not a repository SHA")
    if imp.get("importing_result") != res.get("result_id"):
        _add(f, "I-10", f"import {iid}: importing_result {imp.get('importing_result')!r} is not {res.get('result_id')!r}")
    if isinstance(variant, str) and variant.rsplit("-", 1)[-1] in SCHEMA["variants_needing_permissive_counterpart"]:
        pc = imp.get("permissive_counterpart")
        if _blank(pc):
            _add(f, "I-11", f"import {iid}: variant {variant} needs a non-empty permissive_counterpart")
        else:
            for p in _l(pc):
                pcl = ref["clauses"].get(p)
                if pcl is None or pcl["variant"] not in ("permissive", "all"):
                    _add(f, "I-11", f"import {iid}: permissive_counterpart {p!r} is not a permissive clause")
    return status


def _check_review(f, st, producer):
    """status.review: the recorded review of a 'revu' result (S-03). The content of the review is not read here."""
    op, rv = st.get("operational"), st.get("review")
    if op == "prêt" and rv is not None:
        _add(f, "S-03", "a 'prêt' result carries no review")
    if op == "revu" and not isinstance(rv, dict):
        _add(f, "S-03", "status 'revu' needs status.review {ref, verdict, reviewer, reviewed_commit}")
    if not isinstance(rv, dict):
        return
    for k in SCHEMA["review_required_keys"]:
        if _blank(rv.get(k)):
            _add(f, "S-03", f"status.review.{k} is required")
    ref = rv.get("ref")
    if isinstance(ref, str) and ref.strip():
        if os.path.isabs(ref) or ".." in ref.replace("\\", "/").split("/"):
            _add(f, "S-03", "status.review.ref must be a path relative to the repository root, without '..'")
        elif not os.path.isfile(os.path.join(ROOT, ref)):
            _add(f, "S-03", f"status.review.ref {ref!r} is not an existing file")
    if not _blank(rv.get("verdict")) and rv.get("verdict") not in SCHEMA["review_verdicts"]:
        _add(f, "S-03", f"status.review.verdict {rv.get('verdict')!r} is not one of {SCHEMA['review_verdicts']}")
    who = rv.get("reviewer")
    if not _blank(who) and (who == producer or (op == "revu" and who != st.get("reviewed_by"))):
        _add(f, "S-03", "status.review.reviewer must be distinct from the producer and equal to status.reviewed_by")
    rc = rv.get("reviewed_commit")
    if not _blank(rc) and not (isinstance(rc, str) and SHA.match(rc)):
        _add(f, "S-03", "status.review.reviewed_commit is not a repository SHA")


def validate_result(res, ref=None, allow_example=True):
    """Validate one result document; return a list of (rule, message)."""
    f = []
    try:
        _validate_result(f, res, _ref(ref), allow_example)
    except Exception as exc:  # a malformed document must be reported, never crash (B12 N-4)
        _add(f, "H-02", f"document could not be checked: {type(exc).__name__}: {exc}")
    return f


def _validate_result(f, res, ref, allow_example):
    if not isinstance(res, dict):
        _add(f, "H-02", "result is not a mapping")
        return
    for k in SCHEMA["result_required_keys"]:
        if k not in res:
            _add(f, "H-02", f"missing key {k}")
    if res.get("schema_version") != SCHEMA["schema_version"] or res.get("kind") != "result":
        _add(f, "H-02", "schema_version must be 1 and kind 'result'")
    if not isinstance(res.get("example"), bool):
        _add(f, "H-04", "example must be true or false")
    elif res["example"] and not allow_example:
        _add(f, "H-04", "an example is not importable as a real result")
    rid = res.get("result_id")
    verdict = res.get("verdict")
    producer = res.get("producer")
    if verdict not in VERDICTS:
        _add(f, "V-01", f"verdict {verdict!r} is not one of the three values")
    # header payload
    if not _l(res.get("inputs")):
        _add(f, "H-03", "inputs is empty")
    for i in _l(res.get("inputs")):
        if _blank(_d(i).get("path")) or _blank(_d(i).get("git_blob_or_sha256")):
            _add(f, "H-03", f"input without path or fingerprint: {i!r}")
    for a in _l(res.get("artifacts")):
        if _blank(_d(a).get("path")) or _blank(_d(a).get("sha256")):
            _add(f, "H-03", f"artifact without path or sha256: {a!r}")
    if not isinstance(res.get("repo_sha"), str) or not SHA.match(res["repo_sha"]):
        _add(f, "H-03", "repo_sha is not a repository SHA")
    for k in ("task", "batch", "command", "limits", "reviewer", "producer"):
        if _blank(res.get(k)):
            _add(f, "H-02", f"key {k} is empty")
    # scope
    sc = _d(res.get("scope"))
    if sc.get("kind") not in SCHEMA["scope_kinds"]:
        _add(f, "V-04", f"scope.kind {sc.get('kind')!r} is not one of {SCHEMA['scope_kinds']}")
    if _blank(res.get("bounds")) or _blank(sc.get("bounds_detail")):
        _add(f, "V-04", "bounds and scope.bounds_detail are required")
    if _blank(sc.get("excluded_states")):
        _add(f, "V-04", "scope.excluded_states is required (state what is excluded)")
    if _blank(sc.get("interruption_cause")):
        _add(f, "V-04", "scope.interruption_cause is required ('aucune' when not interrupted)")
    # modes and backend
    modes = _l(res.get("modes"))
    if not modes or any(m not in SCHEMA["modes"] for m in modes):
        _add(f, "M-04", f"modes {res.get('modes')!r} outside {SCHEMA['modes']}")
    if res.get("backend") not in SCHEMA["backends"]:
        _add(f, "M-04", f"backend {res.get('backend')!r} outside {SCHEMA['backends']}")
    # operational status, distinct from the verdict
    st = _d(res.get("status"))
    if st.get("operational") not in SCHEMA["operational_statuses"]:
        _add(f, "S-01", f"status.operational {st.get('operational')!r} must be one of {SCHEMA['operational_statuses']}")
    elif st["operational"] == "revu":
        if _blank(st.get("reviewed_by")) or st.get("reviewed_by") == producer:
            _add(f, "S-02", "status 'revu' needs reviewed_by distinct from the producer")
    elif st["operational"] == "périmé":
        if _blank(st.get("stale_reason")) or _blank(st.get("stale_inputs")):
            _add(f, "S-02", "status 'périmé' needs stale_reason and stale_inputs")
    _check_review(f, st, producer)
    # label
    task = res.get("task") if isinstance(res.get("task"), str) else ""
    if task.startswith("EXP-") and res.get("target_real") is not True:
        if res.get("label") != "protocole" or verdict == ESTABLISHED:
            _add(f, "P-01", "an EXP deliverable without a real target is labelled 'protocole' and is never 'établie'")
    if res.get("label") == "protocole" and verdict == ESTABLISHED:
        _add(f, "P-01", "a 'protocole' deliverable cannot carry an established verdict")
    # hypotheses
    hyps = {}
    for h in _l(res.get("hypotheses")):
        h = _d(h)
        if h.get("id") in hyps:
            _add(f, "V-03", f"hypothesis {h.get('id')}: id is not unique")
        hyps[h.get("id")] = h
        if h.get("id") not in ref["hyp"] and h.get("id") not in SCHEMA["nv_ids"]:
            _add(f, "V-03", f"unknown hypothesis {h.get('id')!r}")
        if h.get("state") not in SCHEMA["hypothesis_states"] or not isinstance(h.get("conditions_result"), bool):
            _add(f, "V-03", f"hypothesis {h.get('id')}: state and conditions_result are required")
        db = h.get("discharged_by")
        measured = False
        if db is not None:
            db = _d(db)
            if db.get("kind") != "measurement" or db.get("target_real") is not True or res.get("target_real") is not True \
                    or not _repo_file(db.get("target_trace")):
                _add(f, "I-09", f"hypothesis {h.get('id')} discharged other than by a measurement on a real target "
                     "(target_real on the result and on the discharge, trace tracked in the repository)")
            elif ref["hyp_state"].get(h.get("id")) in ("mesure sur cible requise", "non déchargée"):
                _add(f, "I-09", f"hypothesis {h.get('id')} declared discharged while the register holds it "
                     f"{ref['hyp_state'][h.get('id')]!r}")
            else:
                measured = True
        if not measured and _contradicts_register(h.get("id"), h.get("state"), ref):
            _add(f, "I-09", f"hypothesis {h.get('id')}: declared {h.get('state')!r} against the register "
                 f"({ref['hyp_state'][h.get('id')]!r})")
    if verdict == ESTABLISHED and not hyps and _blank(res.get("hypotheses_none")):
        _add(f, "V-03", "an established result names its hypotheses (or justifies hypotheses_none)")
    # imports
    imports = {}
    inherited = set()
    import_states = {}
    for imp in _l(res.get("imports")):
        status = _check_import(f, res, imp, ref)
        iid = _d(imp).get("import_id")
        if iid in imports:
            _add(f, "I-01", f"import {iid}: import_id is not unique")
        imports[iid] = _d(imp)
        for hid, state in status.items():
            import_states.setdefault(hid, []).append(state)
        for h in _l(_d(imp).get("transitive_hypotheses")):
            inherited.add(h)
            if h not in hyps:
                _add(f, "I-05", f"import {iid}: hypothesis {h} is not inherited by the result")
        if _d(imp).get("removal_check") == "non rejouée":
            if f"import_unmutated:{_d(imp).get('clause')}" not in _l(res.get("flags")):
                _add(f, "N-05", f"import {iid}: removal not replayed but not flagged in flags")
        elif _blank(_d(imp).get("removal_check")):
            _add(f, "N-05", f"import {iid}: removal_check is empty")
    cited = {iid for c in _l(res.get("components")) for iid in _l(_d(c).get("depends_on_imports"))}
    for iid in imports:
        if iid not in cited:
            _add(f, "I-08", f"import {iid} is cited by no component (depends_on_imports)")
    rank = SCHEMA["hypothesis_state_rank"]
    for hid, h in hyps.items():
        if hid in import_states and h.get("state") in rank:
            floor = min(rank.get(st, 0) for st in import_states[hid])
            if rank[h["state"]] > floor:
                _add(f, "I-09", f"hypothesis {hid}: state {h['state']!r} is more favourable than the imported state (no cross discharge)")
    # components
    comps = _l(res.get("components"))
    if not comps:
        _add(f, "V-05", "components is empty")
    cids = set()
    for c in comps:
        c = _d(c)
        cids.add(c.get("id"))
        cv = c.get("verdict")
        if cv not in VERDICTS:
            _add(f, "V-01", f"component {c.get('id')}: verdict {cv!r} is not one of the three values")
        if c.get("nature") not in SCHEMA["natures"]:
            _add(f, "V-05", f"component {c.get('id')}: nature {c.get('nature')!r} unknown")
        for iid in _l(c.get("depends_on_imports")):
            if iid not in imports:
                _add(f, "I-08", f"component {c.get('id')}: unknown import {iid}")
            elif imports[iid].get("verdict") != ESTABLISHED and cv == ESTABLISHED:
                _add(f, "I-08", f"component {c.get('id')} is established but depends on {iid}, not established")
            for h in _l(imports.get(iid, {}).get("transitive_hypotheses")):
                if h not in _l(c.get("hypotheses")):
                    _add(f, "I-05", f"component {c.get('id')} does not inherit {h} from {iid}")
        if c.get("nature") == "Cible" and cv == ESTABLISHED:
            tt = _d(c.get("target_trace"))
            if tt.get("executed_on_real_target") is not True or _blank(tt.get("ref")):
                _add(f, "T-01", f"component {c.get('id')} (Cible) is established without a trace on a real target")
    if "Cible" in _l(res.get("natures")) and not any(_d(c).get("nature") == "Cible" for c in comps):
        _add(f, "T-01", "nature Cible declared but no Cible component")
    cvs = [_d(c).get("verdict") for c in comps]
    if verdict == ESTABLISHED:
        for iid, imp in imports.items():  # SPEC-INTERFACES §7: the importing result is open, whatever its components list
            if _forced_open(imp, ref):
                _add(f, "I-07", f"established verdict: import {iid} can only be imported 'ouverte'")
    if verdict == ESTABLISHED and any(v != ESTABLISHED for v in cvs):
        _add(f, "V-05", "established verdict with a component not established")
    if verdict == CONTRADICTED and CONTRADICTED not in cvs:
        _add(f, "V-05", "contradicted verdict without a contradicted component")
    # objections
    for o in _l(res.get("objections")):
        o = _d(o)
        if o.get("severity") not in SCHEMA["objection_severities"] or o.get("status") not in ("open", "resolved"):
            _add(f, "O-01", f"objection {o.get('id')}: severity or status invalid")
            continue
        if o["status"] == "open" and o["severity"] in SCHEMA["blocking_severities"]:
            scope = o.get("scope")
            valid = scope == "result" or (isinstance(scope, list) and scope and all(x in cids for x in scope))
            if not valid:
                _add(f, "O-01", f"objection {o.get('id')}: scope must be 'result' or a non-empty list of existing components")
                continue
            targets = comps if scope == "result" else [c for c in comps if _d(c).get("id") in _l(scope)]
            if scope == "result" and verdict == ESTABLISHED:
                _add(f, "O-01", f"objection {o.get('id')} ({o['severity']}) open: no 'établie' on its scope")
            for c in targets:
                if _d(c).get("verdict") == ESTABLISHED:
                    _add(f, "O-01", f"objection {o.get('id')} ({o['severity']}) open on component {_d(c).get('id')}")
        if o["status"] == "resolved":
            rb = _d(o.get("resolved_by"))
            who = str(rb.get("who", "")).strip()
            ok = rb.get("role") in SCHEMA["objection_resolver_roles"] and who and who.lower() not in COORDINATORS
            if ok and rb["role"] == "author":
                ok = who == o.get("author")
            if ok and rb["role"] == "second_reviewer":
                ok = who != o.get("author") and who != producer
            if not ok:
                _add(f, "O-02", f"objection {o.get('id')}: resolved by {rb!r}; only the author or an independent second reviewer may resolve it")
    # modes and mode-specific rules
    if "static_psk" in modes:
        sp = _d(res.get("static_psk"))
        if not all(n in _l(sp.get("preconditions")) for n in SCHEMA["nv_ids"]) or sp.get("population_may_be_empty") is not True:
            _add(f, "M-01", "static_psk result must cite NV-01 and NV-02 and state that the population may be empty")
    if "Vivacité" in _l(res.get("natures")) and _blank(res.get("fairness")):
        _add(f, "M-02", "a Vivacité result names its fairness hypotheses")
    if any(str(_d(i).get("contract_variant", "")).endswith("-implementation") for i in imports.values()):
        if not any(isinstance(d, str) and re.match(r"^D-\d+$", d) for d in _l(res.get("deviations"))):
            _add(f, "M-03", "a result under an implementation variant cites the D-xx deviations")
    # open verdict
    if verdict == OPEN:
        op = _d(res.get("open"))
        for k in ("tried", "reason", "resume"):
            if _blank(op.get(k)):
                _add(f, "V-02", f"open verdict: '{k}' is required")
    # validity block
    val = _d(res.get("validity"))
    if verdict == CONTRADICTED:
        ce = _d(val.get("counterexample"))
        if ce.get("found") is not True or any(_blank(ce.get(k)) for k in ("trace_ref", "events", "clauses")) \
                or "hypotheses" not in ce or ce.get("qualification") not in SCHEMA["counterexample_qualifications"]:
            _add(f, "V-06", "contradicted verdict: attach trace_ref, events, hypotheses, clauses and a qualification")
    if verdict == ESTABLISHED:
        _check_established(f, res, val, modes, imports, producer)


def _check_established(f, res, val, modes, imports, producer):
    if _d(val.get("counterexample")).get("found") is not False:
        _add(f, "V-07", "established verdict: validity.counterexample.found must be false")
    nv = _l(val.get("nonvacuity"))
    for m in modes:
        ok = False
        for e in nv:
            e = _d(e)
            if e.get("mode") == m:
                reached = e.get("reached") is True and not _blank(e.get("witness")) \
                    and re.match(r"^[A-Z]+-\d\d-E\d\d$", str(e.get("reachability_id", ""))) \
                    and str(e.get("reachability_id"))[:-4] in {str(x)[:-4] for x in _l(res.get("property_ids"))}
                na = e.get("not_applicable") is True and not _blank(e.get("justification"))
                ok = ok or bool(reached) or na
        if not ok:
            _add(f, "N-01", f"established verdict: no non-vacuity record reaching the antecedent in mode {m}")
    sens = _l(val.get("sensitivity"))
    detected = False
    muts = _mutation_ids()
    if not sens:
        _add(f, "N-02", "established verdict: no sensitivity (mutation) record")
    for s in sens:
        s = _d(s)
        if s.get("expected_before_run") is not True or _blank(s.get("expected")) or _blank(s.get("observed")) \
                or not isinstance(s.get("detected"), bool) or _blank(s.get("model_copy")):
            _add(f, "N-02", f"sensitivity record {s.get('mutation')!r} incomplete (expected_before_run, expected, observed, detected, model_copy)")
        if s.get("mutation") not in muts and _blank(s.get("custom_description")):
            _add(f, "N-02", f"sensitivity record {s.get('mutation')!r}: not a table mutation and no custom_description")
        if s.get("detected") is True:
            detected = True
        elif s.get("detected") is False and (_blank(s.get("explanation")) or s.get("explanation_reviewed") is not True):
            _add(f, "N-02", f"sensitivity record {s.get('mutation')!r} not detected: explanation reviewed by a third party required")
    if sens and not detected and not all(_d(s).get("detected") is False and not _blank(_d(s).get("explanation")) for s in sens):
        _add(f, "N-02", "no mutation detected and no explanation")
    circ = _l(val.get("circularity"))
    seen = set()
    subjects = set()
    if not circ:
        _add(f, "N-03", "established verdict: no circularity argument")
    for c in circ:
        c = _d(c)
        subj = str(c.get("subject", "")).strip()
        arg = str(c.get("argument", "")).strip()
        subjects.add(subj)
        bad = (not subj or c.get("kind") not in SCHEMA["circularity_kinds"]
               or _blank(arg) or len(arg) < SCHEMA["circularity_min_chars"]
               or subj.lower() not in arg.lower() or arg.lower() in seen
               or _blank(c.get("replayed_by")) or c.get("replayed_by") == producer)
        seen.add(arg.lower())
        if bad:
            _add(f, "N-03", f"circularity argument for {subj!r} empty, too short, not naming its subject, repeated, or not replayed by a third party")
    for i in imports.values():
        if i.get("clause") not in subjects:
            _add(f, "N-03", f"no circularity argument for imported clause {i.get('clause')}")
    rep = _d(val.get("reproduction"))
    rv = res.get("reviewer")
    if _blank(rv) or rv == SCHEMA["reviewer_placeholder"] or rv == producer \
            or _blank(rep.get("by")) or rep.get("by") == producer or _blank(rep.get("hypotheses_reviewed_by")) \
            or rep.get("hypotheses_reviewed_by") == producer:
        _add(f, "N-04", "established verdict: designated reviewer and reproduction distinct from the producer")


# ---------------------------------------------------------------- property cards

def validate_property_card(card, ref=None, siblings=None):
    f = []
    try:
        _validate_card(f, card, _ref(ref), siblings or {})
    except Exception as exc:
        _add(f, "C-02", f"card could not be checked: {type(exc).__name__}: {exc}")
    return f


def _validate_card(f, card, ref, siblings):
    if not isinstance(card, dict):
        _add(f, "C-02", "card is not a mapping")
        return
    pid = card.get("id")
    for k in SCHEMA["property_required_keys"]:
        if k not in card:
            _add(f, "C-02", f"{pid}: missing field {k}")
    if not isinstance(pid, str) or not PROP_ID.match(pid):
        _add(f, "C-01", f"identifier {pid!r} does not follow <obligation>-Pnn / -Enn")
        return
    oid, letter = pid[:-4], pid[-3]
    if oid not in ref["obligations"]:
        _add(f, "C-01", f"{pid}: obligation {oid} is not in the catalogue")
    if card.get("kind") != {"P": "elementary", "E": "reachability"}[letter]:
        _add(f, "C-01", f"{pid}: kind {card.get('kind')!r} does not match the identifier letter")
    ob = _d(card.get("obligation"))
    if ob.get("id") != oid:
        _add(f, "C-07", f"{pid}: obligation.id {ob.get('id')!r} is not {oid}")
    cat_natures = ref["obligations"].get(oid, [])
    if letter == "E":  # a reachability witnesses the antecedent of its obligation's properties
        cat_natures = cat_natures + ["Atteignabilité"]
    nat = _l(ob.get("natures"))
    if not nat or any(n not in cat_natures for n in nat):
        _add(f, "C-07", f"{pid}: natures {nat} must be a non-empty subset of the catalogue natures {cat_natures}")
    ns = _d(card.get("normative_spec"))
    if any(_blank(ns.get(k)) for k in ("document", "section", "clause")):
        _add(f, "C-02", f"{pid}: normative_spec needs document, section and clause")
    thr = _l(card.get("threats"))
    if not thr or any(t not in ref["men"] for t in thr):
        _add(f, "C-07", f"{pid}: threats must be existing MEN identifiers")
    for h in _l(card.get("hypotheses")):
        h = _d(h)
        if h.get("id") not in ref["hyp"] or not isinstance(h.get("conditions_result"), bool):
            _add(f, "C-07", f"{pid}: hypothesis {h.get('id')!r} unknown or without conditions_result")
    fm = _d(card.get("formal"))
    for k in SCHEMA["formal_required_keys"]:
        if _blank(fm.get(k)) and not (k == "nominal_trace" and letter == "E"):
            _add(f, "C-02", f"{pid}: formal.{k} is required")
    for e in _l(fm.get("events")):
        if e not in ref["events"]:
            _add(f, "C-07", f"{pid}: unknown event {e}")
    modes = _l(card.get("modes"))
    if not modes or any(m not in SCHEMA["modes"] for m in modes):
        _add(f, "M-04", f"{pid}: modes outside {SCHEMA['modes']}")
    if "static_psk" in modes:
        sp = _d(card.get("static_psk"))
        if not all(n in _l(sp.get("preconditions")) for n in SCHEMA["nv_ids"]) or sp.get("population_may_be_empty") is not True:
            _add(f, "C-05", f"{pid}: static_psk needs NV-01, NV-02 and population_may_be_empty")
    if letter == "P" and fm.get("form") == "implication":
        reach = _l(card.get("reachability"))
        if not reach:
            _add(f, "C-03", f"{pid}: an implication needs a reachability property -Enn")
        for r in reach:
            s = siblings.get(r)
            if not (isinstance(r, str) and r.startswith(oid + "-E")) or (s is not None and s.get("kind") != "reachability"):
                _add(f, "C-03", f"{pid}: reachability {r!r} must be an -Enn of the same obligation")
            elif s is None:
                _add(f, "C-03", f"{pid}: reachability {r} is not in the registry")
    if letter == "E" and fm.get("form") != "exists-trace":
        _add(f, "C-03", f"{pid}: a reachability has form 'exists-trace'")
    ts = _d(card.get("tool_symbols"))
    for tool, sym in ts.items():
        if tool not in SCHEMA["tool_symbols"] or sym != tool_symbol(pid, tool):
            _add(f, "C-04", f"{pid}: tool symbol {tool}={sym!r} differs from the table ({tool_symbol(pid, tool) if tool in SCHEMA['tool_symbols'] else 'unknown tool'})")
    for name in _l(card.get("legacy_symbols")):
        if SCHEMA["legacy_symbols"].get(name) != pid:
            _add(f, "C-04", f"{pid}: legacy symbol {name} is not mapped to this identifier")
    rs = _d(card.get("rust"))
    if rs.get("status") not in SCHEMA["rust_statuses"]:
        _add(f, "C-06", f"{pid}: rust.status {rs.get('status')!r} unknown")
    elif rs["status"] == "examinée" and not (isinstance(rs.get("revision"), str) and SHA.match(rs["revision"])):
        _add(f, "C-06", f"{pid}: an examined Rust correspondence carries its own revision")
    cr = _d(card.get("current_result"))
    if cr.get("verdict") not in VERDICTS:
        _add(f, "C-09", f"{pid}: current_result.verdict {cr.get('verdict')!r} is not one of the three values")
    elif cr["verdict"] != OPEN and _blank(cr.get("result_ref")):
        _add(f, "C-09", f"{pid}: a non-open verdict refers to a result")
    elif cr["verdict"] == OPEN and _blank(cr.get("reason")):
        _add(f, "C-09", f"{pid}: an open verdict states its reason")


def validate_property_registry(doc, ref=None):
    f = []
    ref = _ref(ref)
    if not isinstance(doc, dict) or doc.get("kind") != "property_registry" or doc.get("schema_version") != 1:
        return [("C-02", "registry needs schema_version 1 and kind property_registry")]
    cards = _l(doc.get("properties"))
    ids = [_d(c).get("id") for c in cards]
    for dup in sorted({i for i in ids if ids.count(i) > 1}, key=str):
        _add(f, "C-08", f"duplicate property identifier {dup}")
    siblings = {_d(c).get("id"): _d(c) for c in cards}
    for c in cards:
        f.extend(validate_property_card(c, ref, siblings))
    return f


# ---------------------------------------------------------------- driver

def _load(path):
    return yaml.safe_load(open(path, encoding="utf-8"))


def _apply(doc, patch):
    doc = copy.deepcopy(doc)
    for op in patch or []:
        key = op.get("set", op.get("del"))
        parts = [int(p) if p.isdigit() else p for p in str(key).split(".")]
        cur = doc
        for p in parts[:-1]:
            cur = cur[p]
        if "set" in op:
            cur[parts[-1]] = copy.deepcopy(op["value"])
        else:
            del cur[parts[-1]]
    return doc


def _validate_kind(kind, doc, ref, allow_example=True):
    if kind == "result":
        return validate_result(doc, ref, allow_example)
    if kind == "registry":
        return validate_property_registry(doc, ref)
    if kind == "legacy":
        return validate_legacy_header(doc)
    return [("H-02", f"unknown validator {kind}")]


def _kind_of(path):
    b = os.path.basename(path)
    return "legacy" if b.startswith("legacy-") else "registry" if b.startswith("property-") else "result"


def main():
    errors = []

    def err(msg):
        errors.append(msg)
        print("ERROR", msg)

    ref = load_reference()
    # schema coherence
    if SCHEMA["verdicts"] != ["établie sous hypothèses", "contredite dans le modèle", "ouverte"]:
        err("schema.yaml: verdicts differ from the three values of ACCEPTANCE-CRITERIA.md")
    rules = {r["id"]: r for r in SCHEMA["rules"]}
    if len(rules) != len(SCHEMA["rules"]):
        err("schema.yaml: duplicate rule id")
    src = open(SELF, encoding="utf-8").read()
    emitted = set(re.findall(r'["\']([A-Z]-\d\d)["\']', src))
    for r in sorted(emitted - set(rules)):
        err(f"rule {r} is emitted by the script but not declared in schema.yaml")
    for r in sorted(set(rules) - emitted):
        if rules[r]["machine"]:
            err(f"rule {r} is declared machine-checkable but the script never emits it")
    if len(SCHEMA["result_required_keys"]) != len(set(SCHEMA["result_required_keys"])):
        err("schema.yaml: result_required_keys has duplicates")
    for k in SCHEMA["legacy_header_keys"]:
        if k not in SCHEMA["result_required_keys"]:
            err(f"schema.yaml: legacy header key {k} dropped by the result format (header must be extended, not broken)")
    # DEC-09 families: schema.yaml and validate_registry.py must agree
    import importlib.util
    vp = os.path.join(ROOT, "formal/governance/tools-pin/validate_registry.py")
    spec = importlib.util.spec_from_file_location("validate_registry", vp)
    vr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vr)
    want = {k: set(v) for k, v in SCHEMA["dec09_nature_families"].items()}
    if want != vr.NATURE_FAMILIES:
        err("schema.yaml dec09_nature_families differs from NATURE_FAMILIES of validate_registry.py")
    if set(SCHEMA["natures"]) != set(want):
        err("schema.yaml natures differ from the dec09_nature_families keys")
    # tool symbol table (DEC-02) against the SPEC-SEMANTICS example
    for tool, want in (("registre", "ETAT-03-P01"), ("tamarin", "ETAT_03_P01"), ("tla", "ETAT_03_P01"),
                       ("timed", "ETAT_03_P01"), ("rust", "etat_03_p01"), ("target", "ETAT-03-P01")):
        if tool_symbol("ETAT-03-P01", tool) != want:
            err(f"tool symbol table: {tool} gives {tool_symbol('ETAT-03-P01', tool)}, expected {want}")
    # mutation -> lot table
    mt = _load(os.path.join(HERE, "mutation-lot.yaml"))
    wanted = ["consommation du challenge", "liaison à la gateway", "divulgation du PSK", "sans handshake correspondant",
              "rollback après la signature", "persistance préalable du plancher", "propriétaire obsolète"]
    labels = [m["label"] for m in mt["mutations"]]
    for w in wanted:
        if not any(w.lower() in l.lower() for l in labels):
            err(f"mutation-lot.yaml: reference mutation '{w}' missing")
    if len({m["id"] for m in mt["mutations"]}) != len(mt["mutations"]):
        err("mutation-lot.yaml: duplicate mutation id")
    for m in mt["mutations"]:
        lots = [l["id"] for l in m["lots"]]
        if m["carrier"] not in lots:
            err(f"{m['id']}: carrier {m['carrier']} not in its lots")
        if _blank(m.get("expected_negative")):
            err(f"{m['id']}: expected negative result missing")
        for l in lots:
            t = ref["tasks"].get(l)
            if t is None:
                err(f"{m['id']}: unknown lot {l}")
            elif t.get("obligations") and not set(t["obligations"]) & set(m["obligations"]):
                err(f"{m['id']}: lot {l} carries none of {m['obligations']}")
            if l.startswith("RUST-"):
                err(f"{m['id']}: mutations apply to verification models, not to Rust ({l})")
        for o in m["obligations"]:
            if o not in ref["obligations"]:
                err(f"{m['id']}: unknown obligation {o}")
    if mt.get("status") != "proposé":
        err("mutation-lot.yaml: attachments are deductions, status must be 'proposé'")
    # valid examples
    ex = {}
    for p in sorted(glob.glob(os.path.join(HERE, "examples", "*.yaml"))):
        doc = _load(p)
        ex[os.path.basename(p)] = doc
        for rule, msg in _validate_kind(_kind_of(p), doc, ref):
            err(f"example {os.path.basename(p)}: {rule} {msg}")
    seen_verdicts = {d.get("verdict") for d in ex.values() if isinstance(d, dict) and d.get("kind") == "result"}
    for v in VERDICTS:
        if v not in seen_verdicts:
            err(f"no valid example exercises the verdict {v!r}")
    # invalid cases
    cases = _load(os.path.join(HERE, "examples", "invalid", "invalid-cases.yaml"))["cases"]
    case_ids = {c["id"]: c for c in cases}
    if len(case_ids) != len(cases):
        err("invalid-cases.yaml: duplicate case id")
    for c in cases:
        base = ex.get(c["base"])
        if base is None:
            err(f"{c['id']}: unknown base example {c['base']}")
            continue
        kind = c.get("validator") or _kind_of(c["base"])
        try:
            doc = _apply(base, c.get("patch"))
        except (KeyError, IndexError, TypeError) as exc:
            err(f"{c['id']}: patch does not apply ({exc!r})")
            continue
        got = {r for r, _ in _validate_kind(kind, doc, ref, c.get("allow_example", True))}
        if c["expect"] not in got:
            err(f"{c['id']}: invalid example accepted or wrong rule (expected {c['expect']}, got {sorted(got)})")
    for r in SCHEMA["rules"]:
        if not r["machine"]:
            continue
        cid = r.get("covered_by")
        if cid not in case_ids or case_ids[cid]["expect"] != r["id"]:
            err(f"rule {r['id']}: covered_by {cid} does not name an invalid case that expects it")
    # legacy headers stay valid (migration rule MIG-1)
    total = ok = skipped = unparsable = 0
    for p in glob.glob(os.path.join(ROOT, "formal/**/*.md"), recursive=True):
        m = re.match(r"---\n(.*?)\n---\n", open(p, encoding="utf-8").read(), re.S)
        if not m:
            continue
        try:
            h = yaml.safe_load(m[1])
        except yaml.YAMLError:
            unparsable += 1
            continue
        if not isinstance(h, dict) or "task" not in h:
            continue
        if not all(k in h for k in SCHEMA["legacy_header_keys"]):
            skipped += 1  # review reports: other object, not a deliverable header
            continue
        total += 1
        for rule, msg in validate_legacy_header(h):
            err(f"{os.path.relpath(p, ROOT)}: {rule} {msg}")
        ok += 1
    print(f"legacy headers: {ok}/{total} valid under the extended format ; {skipped} review reports out of scope ; "
          f"{unparsable} headers not parsable as YAML (not modified here)")
    print(f"rules={len(rules)} cases={len(cases)} examples={len(ex)} mutations={len(mt['mutations'])}")
    print(f"errors: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
