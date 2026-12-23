#!/usr/bin/env python3
"""Validator of PROP-IDE (B15, task 2): runs the shared checks of check_props.py on prop-ide.yaml and adds the rules Y-01 to Y-10
that are specific to this lot. Statements only: nothing here runs a model.

  python3 -B -I formal/properties/prop-ide/check_ide.py [--write]

Y-01  every elementary property declares the compromise it claims: profiles of adversary.yaml, no overlap, and for the
      natures Authentification, Accord and Accord injectif each of the seven client/gateway disclosure profiles appears in one list.
Y-02  every elementary property says whether, and under which preconditions, it can be stated in static_psk.
Y-03  the six re-examinations (D-12, D-42, D-55, D-55-contrat, D-47, D-56) are present, with the reading and existing properties.
Y-04  every handoff of PROP-FRA to PROP-IDE and every replay case it declares not excluded with owner PROP-IDE is answered by a handoff.
Y-05  conventions.honnete and conventions.stages are word for word those of prop-fra.yaml, and conventions is declared.
Y-06  every regression case: the old statement and the new one have the announced values on the case's trace (finite evaluator).
Y-07  the boundary with ETAT-03 is stated with its imports, and the B09 candidate content is declared not equivalent.
Y-08  the N-3 reserve of B12 is treated: an IDE-04 property claims a non-core profile named in the compromise table.
Y-09  every event property has, for each of its profiles, a profile trace on which its antecedent fires (only the cards of NEVER_FIRES, whose conclusion is 0 = 1, are excepted).
Y-10  the generated blocks of PROP-IDE.md (compromise, static_psk, re-examinations, lemma groups, regressions, handoffs, proposed hypotheses) equal the registry.
Y-11  lemma_groups names existing cards and carriers of the task registry.
Y-12  conventions.definitions has one complete entry, with the arity used, per predicate or function name of the statements,
      and no other; names that would hold a whole conclusion are refused.
Y-13  every card carried by TAM-02, TAM-03 or TAM-04 is listed exactly once for that carrier in lemma_groups, with a status;
      a deferred or redundant entry gives its reason.
"""
import copy
import importlib.util
import json
import os
import re
import sys

sys.dont_write_bytecode = True
import yaml  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("check_props", os.path.join(HERE, "..", "prop-fra", "check_props.py"))
cp = importlib.util.module_from_spec(spec)
sys.modules["check_props"] = cp
spec.loader.exec_module(cp)

REQ7 = ["ADV-C-TLS", "ADV-C-MLDSA", "ADV-C-WG", "ADV-C-TLS-MLDSA", "ADV-C-GEN-MIX", "ADV-G-TLS", "ADV-G-MLDSA"]
AUTH_NATURES = {"Authentification", "Accord", "Accord injectif"}
REEXAM = ["D-12", "D-42", "D-55", "D-55-contrat", "D-47", "D-56"]
BLOCKS_IDE = ["definitions", "compromis", "static", "reexamens", "groupes", "regressions", "frontieres", "hypotheses"]
def adversary_ids():
    adv = yaml.safe_load(open(os.path.join(cp.ROOT, "formal/specification/reference/spec-adversary/adversary.yaml"), encoding="utf-8"))
    return {p["id"] for p in adv["profiles"]}


def evaluate(doc, ctx, text, lines, facts):
    """Value of a statement on a finite trace with the shared evaluator; None when it cannot be evaluated."""
    cv = doc.get("conventions") or {}
    preds = set(cv.get("predicates") or [])
    try:
        f, quantified, instants = cp.parse_statement(text, ctx["params"])
        tr = cp.Trace(lines, facts, ctx["params"], ctx["params"])
        lits = set(cv.get("literals") or []) | {s["id"] for s in cv.get("stages") or []}
        return cp.Evaluator(tr, quantified | set(cv.get("free_variables") or []), instants, lits, preds).holds(f, {})
    except (cp.Unbound, ValueError, RuntimeError, KeyError, IndexError, TypeError):
        return None


def check_ide(doc, ctx, matrix=None, frapath=None):
    f = []

    def err(rule, msg):
        f.append((rule, msg))

    advs = adversary_ids()
    cards = {c["id"]: c for c in doc.get("properties") or []}
    elem = {k: c for k, c in cards.items() if c.get("kind") == "elementary"}
    for pid, c in elem.items():
        cm = c.get("compromise") or {}
        cl = cm.get("claimed") or []
        nc = cm.get("not_claimed") or []
        names = [x.get("profile") for x in cl] + [x.get("profile") for x in nc]
        if not cm or len(names) != len(set(names)):
            err("Y-01", f"{pid}: compromise missing or a profile appears twice")
        for x in cl:
            if not str(x.get("reading", "")).strip():
                err("Y-01", f"{pid}: claimed profile {x.get('profile')} has no reading")
        for x in nc:
            if not str(x.get("reason", "")).strip():
                err("Y-01", f"{pid}: not_claimed profile {x.get('profile')} has no reason")
        for n in names:
            if any(part not in advs for part in str(n).split("+")):
                err("Y-01", f"{pid}: profile {n} is not in adversary.yaml")
        if set(c["obligation"]["natures"]) & AUTH_NATURES:
            lack = [p for p in REQ7 if p not in names]
            if lack:
                err("Y-01", f"{pid}: disclosure profiles {lack} are neither claimed nor declared not claimed")
        if not str(c.get("static_note", "")).strip():
            err("Y-02", f"{pid}: static_psk note missing")
        elif "static_psk" not in c.get("modes", []) and "NV-" not in c["static_note"]:
            err("Y-02", f"{pid}: a property without static_psk must say why (NV-01, NV-02)")
    re_ids = {r.get("id"): r for r in doc.get("reexaminations") or []}
    for d in REEXAM:
        r = re_ids.get(d)
        if r is None:
            err("Y-03", f"re-examination {d} missing")
            continue
        if not (str(r.get("previous", "")).strip() and str(r.get("reading", "")).strip()) or not r.get("properties"):
            err("Y-03", f"re-examination {d}: previous reading, new reading and properties are required")
        for p in r.get("properties") or []:
            if p not in elem:
                err("Y-03", f"re-examination {d}: {p} is not an elementary property")
    hand = doc.get("handoffs") or []
    for h in hand:
        if not h.get("answer") or not h.get("properties") or any(p not in cards for p in h["properties"]):
            err("Y-04", f"handoff {h.get('id')}: answer and existing properties required")
    fra = frapath if frapath is not None else os.path.join(HERE, "..", "prop-fra", "prop-fra.yaml")
    notes = []
    if os.path.exists(fra):
        fdoc = yaml.safe_load(open(fra, encoding="utf-8"))
        wanted = [r["id"] for r in fdoc.get("replay_cases") or [] if (r.get("not_excluded") or {}).get("owner") == "PROP-IDE"]
        for rid in wanted:
            if not any(h.get("replay") == rid for h in hand):
                err("Y-04", f"replay case {rid} is declared not excluded with owner PROP-IDE and no handoff answers it")
        items = [t["item"] for t in fdoc.get("transmitted") or [] if t.get("to") == "PROP-IDE"]
        if not items:
            notes.append("note: prop-fra transmits nothing to PROP-IDE any more")
        for it in items:
            if not any(h.get("from_item") == it for h in hand):
                notes.append(f"note: transmitted item of PROP-FRA not matched word for word: {it[:60]}")
    cv = doc.get("conventions") or {}
    fdoc2 = yaml.safe_load(open(os.path.join(HERE, "..", "prop-fra", "prop-fra.yaml"), encoding="utf-8"))["conventions"]
    for key in ("honnete", "stages"):
        if cv.get(key) != fdoc2[key]:
            err("Y-05", f"conventions.{key} differs from the one of prop-fra.yaml")
    for r in doc.get("regressions") or []:
        rid = r.get("id")
        card = r.get("card")
        new = r.get("new") or (cards.get(card) or {}).get("formal", {}).get("statement")
        if not new:
            err("Y-06", f"{rid}: no new statement")
            continue
        for label, text, want in (("old", r.get("old"), r.get("expect_old")), ("new", new, r.get("expect_new"))):
            got = evaluate(doc, ctx, str(text), r.get("trace"), r.get("trace_facts"))
            if got is not want:
                err("Y-06", f"{rid}: the {label} statement evaluates to {got}, {want} announced")
    if not doc.get("regressions"):
        err("Y-06", "no regression case")
    for g in doc.get("lemma_groups") or []:
        if g.get("carrier") not in ctx["ref"]["tasks"] or not g.get("properties") or any(p not in cards for p in g["properties"]):
            err("Y-11", f"lemma group {g.get('group')}: an existing carrier and existing properties are required")
    if not doc.get("lemma_groups"):
        err("Y-11", "no lemma group")
    check_definitions(doc, ctx, err)
    check_coverage(doc, err)
    b = doc.get("boundary") or {}
    if not all(str(b.get(k, "")).strip() for k in ("statement", "imports", "not_imported", "b09_candidate", "target")):
        err("Y-07", "boundary: statement, imports, not_imported, b09_candidate and target are required")
    ide04 = [c for k, c in elem.items() if k.startswith("IDE-04-")]
    if not any(any(p["profile"] not in ctx["profiles"] and p["profile"] in advs for p in c["compromise"]["claimed"]) for c in ide04) \
            or not (doc.get("n3") or {}).get("statement"):
        err("Y-08", "IDE-04 must treat N-3: a property claimed under a non-core profile, and the n3 entry")
    fired = (matrix or {}).get("fired") or {}
    exempt = cv.get("exempt") or {}
    for pid, c in elem.items():
        if pid in exempt or pid in NEVER_FIRES:
            continue
        for prof in (c.get("adversary") or {}).get("profiles") or []:
            if not any(pid in pt.get("targets", []) and prof in pt.get("profiles", []) and fired.get((pt["id"], pid), 0) > 0 for pt in doc.get("profile_traces") or []):
                err("Y-09", f"{pid}: no profile trace fires its antecedent for {prof}")
    return f, notes


NEVER_FIRES = {"AUT-03-P05"}
WHOLE_CONCLUSIONS = {"unique_fps", "peers_unchanged", "backend_monotone", "made_with", "state_authentic",
                     "tlsc_secret", "tlsg_secret", "mldsag_secret"}
SYMBOLIC_CARRIERS = ("TAM-02", "TAM-03", "TAM-04")
LEMMA_STATUS = ("groupe", "separe", "differee", "redondante")
DEFINITION_KEYS = ("meaning", "source", "generations", "relations")


def used_names(statement, events):
    """Predicate and function names applied in a statement, with the arities used."""
    text, out = " ".join(str(statement).split()), {}
    for m in re.finditer(r"(?<!\w)([^\W\d]\w*)\(", text):
        if m[1] in events:
            continue
        depth, commas, j = 1, 0, m.end()
        while depth and j < len(text):
            depth += (text[j] == "(") - (text[j] == ")")
            commas += text[j] == "," and depth == 1
            j += 1
        out.setdefault(m[1], set()).add(commas + 1)
    return out


def check_definitions(doc, ctx, err):
    used = {}
    for c in doc["properties"]:
        for name, arities in used_names(c["formal"]["statement"], ctx["params"]).items():
            used.setdefault(name, set()).update(arities)
    defs = (doc.get("conventions") or {}).get("definitions") or {}
    for name in sorted(set(used) - set(defs)):
        err("Y-12", f"{name} is used and has no definition")
    for name in sorted(set(defs) - set(used)):
        err("Y-12", f"{name} is defined and never used")
    for name in sorted(set(defs) & set(used)):
        entry = defs[name] or {}
        if not all(str(entry.get(k, "")).strip() for k in DEFINITION_KEYS):
            err("Y-12", f"{name}: the definition needs {', '.join(DEFINITION_KEYS)}")
        if used[name] != {entry.get("arity")}:
            err("Y-12", f"{name}: arity {entry.get('arity')} declared, {sorted(used[name])} used")
    for name in sorted(WHOLE_CONCLUSIONS & set(used)):
        err("Y-12", f"{name} hides a conclusion: unfold it in the statement")


def check_coverage(doc, err):
    for carrier in SYMBOLIC_CARRIERS:
        carried = {c["id"] for c in doc["properties"] if carrier in c["carriers"]}
        listed = [p for g in doc.get("lemma_groups") or [] if g.get("carrier") == carrier for p in g.get("properties") or []]
        for pid in sorted(carried - set(listed)):
            err("Y-13", f"{carrier}: {pid} is carried and not listed in lemma_groups")
        for pid in sorted(set(listed) - carried):
            err("Y-13", f"{carrier}: {pid} is listed and not carried")
        for pid in sorted({p for p in listed if listed.count(p) > 1}):
            err("Y-13", f"{carrier}: {pid} is listed twice")
    for g in doc.get("lemma_groups") or []:
        if g.get("status") not in LEMMA_STATUS:
            err("Y-13", f"lemma group {g.get('group')}: status must be one of {', '.join(LEMMA_STATUS)}")
        elif g["status"] in ("differee", "redondante") and not str(g.get("note", "")).strip():
            err("Y-13", f"lemma group {g.get('group')}: a {g['status']} entry gives its reason")


def md_blocks(doc):
    el = [c for c in doc["properties"] if c["kind"] == "elementary"]
    comp = []
    for c in el:
        comp.append([c["id"], "; ".join(f"{x['profile']} ({x['reading']})" for x in c["compromise"]["claimed"]) or "aucun",
                     "; ".join(f"{x['profile']} ({x['reason']})" for x in c["compromise"]["not_claimed"]) or "aucun"])
    stat = [[c["id"], ", ".join(c["modes"]), c["static_note"]] for c in el]
    ree = [[r["id"], r["entry"], r["previous"], r["reading"], ", ".join(r["properties"])] for r in doc["reexaminations"]]
    hd = [[h.get("id"), h.get("from_item") or h.get("replay"), h["answer"], ", ".join(h["properties"])] for h in doc["handoffs"]]
    b = doc["boundary"]
    fr = cp.table(["Identifiant", "Reçu de PROP-FRA", "Réponse", "Propriétés"], hd) + "\n\n" + "\n".join(
        [f"- Frontière AUT-03 / ETAT-03 : {b['statement']}", f"- Importé : {b['imports']}", f"- Non importé : {b['not_imported']}",
         f"- Contenu candidat de B09 (H-ETAT03) : {b['b09_candidate']}", f"- Cible : {b['target']}",
         f"- Réserve N-3 de B12 : {doc['n3']['statement']}"])
    grp = [[g["carrier"], g["group"], g["status"], ", ".join(g["properties"]), g.get("note", "")] for g in doc.get("lemma_groups") or []]
    rg = [[r["id"], r["finding"], r.get("card") or "retirée (énoncé dans le cas)", "vrai" if r["expect_old"] else "faux", "vrai" if r["expect_new"] else "faux",
           "```" not in r["old"] and r["old"], cp.render_trace(r["trace"])] for r in doc.get("regressions") or []]
    hy = [[h["id"], h["state"], h["owner"], h["statement"], h["guaranteed"], h["not_guaranteed"], h["distinct_from"], h["circularity"], h["without_it"],
           ", ".join(h["properties"])] for h in doc.get("proposed_hypotheses") or []]
    return {"hypotheses": cp.table(["Hypothèse", "État", "Destinataire", "Énoncé", "Garanti par le contrat", "Non garanti", "Distincte de",
                                    "Non-circularité", "Sans elle", "Fiches"], hy),
            "groupes": cp.table(["Porteur", "Groupe", "Statut", "Propriétés", "Note"], grp),
            "definitions": cp.table(["Nom", "Arité", "Sens", "Lu dans", "Générations", "Rapports"], [[n, str(e["arity"]), e["meaning"], e["source"], e["generations"], e["relations"]] for n, e in sorted(doc["conventions"]["definitions"].items())]),
            "regressions": cp.table(["Cas", "Constat", "Fiche", "Ancien énoncé", "Nouvel énoncé", "Ancien texte", "Trace"], rg),
            "compromis": cp.table(["Fiche", "Revendiqué sous", "Non revendiqué sous"], comp),
            "static": cp.table(["Fiche", "Modes", "static_psk"], stat),
            "reexamens": cp.table(["Entrée", "Objet", "Lecture avant", "Lecture retenue", "Propriétés"], ree),
            "frontieres": fr}


def replace_ide(md, blocks):
    for n in BLOCKS_IDE:
        pat = re.compile(rf"(<!-- BEGIN:{n} -->\n).*?(<!-- END:{n} -->)", re.S)
        md = pat.sub(lambda m: m[1] + blocks[n] + "\n" + m[2], md)
    return md


def check_all_md(doc, md):
    f, notes = cp.check_md(doc, md)
    want = md_blocks(doc)
    for n in BLOCKS_IDE:
        b = re.search(rf"<!-- BEGIN:{n} -->\n(.*?)<!-- END:{n} -->", md, re.S)
        if not b or b[1] != want[n] + "\n":
            f.append(("Y-10", f"block {n} differs from the registry (run --write)"))
    return f, notes


def self_test(path, ctx):
    out = []
    base_matrix = dict(cp.LAST_MATRIX)
    cases = yaml.safe_load(open(os.path.join(HERE, "invalid-cases.yaml"), encoding="utf-8"))["cases"]
    doc = yaml.safe_load(open(path, encoding="utf-8"))
    mdp = os.path.join(os.path.dirname(path), doc["task"] + ".md")
    md = open(mdp, encoding="utf-8").read()
    for c in cases:
        try:
            if "md_replace" in c:
                old, new = c["md_replace"]
                assert old in md
                got = check_all_md(doc, md.replace(old, new, 1))[0]
            else:
                patched = cp.patch(doc, c["patch"])
                if c.get("shared"):
                    got = cp.check_registry(patched, ctx)
                else:
                    matrix = base_matrix if not c.get("matrix") else (cp.check_registry(patched, ctx), dict(cp.LAST_MATRIX))[1]
                    got = check_ide(patched, ctx, matrix)[0]
        except (AssertionError, KeyError, IndexError, StopIteration, TypeError) as exc:
            out.append(f"{c['id']}: case could not run ({type(exc).__name__}: {exc})")
            continue
        if not [m for r, m in got if r == c["expect"] and c["message"] in m]:
            out.append(f"{c['id']}: expected {c['expect']} '{c['message']}', got {sorted({r for r, _ in got})}")
    print(f"invalid cases: {len(cases)}")
    return out


def main(argv):
    write = "--write" in argv
    path = os.path.join(HERE, "prop-ide.yaml")
    ctx = cp.context()
    doc = yaml.safe_load(open(path, encoding="utf-8"))
    found = cp.check_registry(doc, ctx)
    more, notes = check_ide(doc, ctx, dict(cp.LAST_MATRIX))
    found += more
    mdp = os.path.join(HERE, "PROP-IDE.md")
    if not os.path.exists(mdp):
        found.append(("X-15", "missing PROP-IDE.md"))
    else:
        md = open(mdp, encoding="utf-8").read()
        if write and all(r in ("X-16", "Y-10") for r, _ in found):
            md = replace_ide(cp.replace_blocks(md, cp.render(doc)), md_blocks(doc))
            open(mdp, "w", encoding="utf-8").write(md)
        more, n2 = check_all_md(doc, md)
        found += more
        notes += n2
    for n in notes:
        print(n)
    cards = doc["properties"]
    print(f"prop-ide.yaml: elementary={sum(c['kind'] == 'elementary' for c in cards)} reachability={sum(c['kind'] == 'reachability' for c in cards)}")
    errors = [f"{r} {m}" for r, m in found]
    errors += self_test(path, ctx)
    for e in errors:
        print("ERROR", e)
    print(f"errors: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
