#!/usr/bin/env python3
"""Validator of PROP-OBS (B17, task 2): runs the shared checks of check_props.py on prop-obs.yaml and adds the rules O-01 to O-16
that are specific to this lot. Statements only: nothing here runs a model, a measurement or a Rust test.

  python3 -B -I formal/properties/prop-obs/check_obs.py [--write]

O-01  conventions.honnete and conventions.stages are word for word those of prop-fra.yaml.
O-02  every elementary card of OBS-01 and OBS-02 names its observer, one of the declared observers, whose profiles it declares;
      an Équivalence card says what is compared, excludes time, uses no clock and pairs two runs with a declared twin predicate.
O-03  every elementary card has a level: modele, code or mesure, consistent with its natures and carriers. Cible stands alone, is
      carried by EXP only and gives its measurement: task, quantity, threshold and the state "ouverte sans mesure".
O-04  every bound has a literal quote of its document holding the value, converted when it is written in Kio, and is held by
      cards whose statement contains the value; a bound without a measuring card says why; the card and bound lists agree.
O-05  the counters of the statements (held_global, held_source, rank_source, rank_identity) are recomputed from the events of each
      trace; a trace fact that differs, lacks or adds a value is an error. An attempt is counted where the contract counts it: at the
      validated address for a source, at the certificate resolved to a peer for an identity, before any refusal.
O-06  every item transmitted to PROP-OBS by prop-fra.yaml and prop-ide.yaml is answered: taken with properties, or refused with a reason.
O-07  every finding quotes the contract word for word, points to a code line at its revision and names an existing property
      and one of its counter-traces; it has a severity of the closed list and says who takes it next.
O-08  every elementary card of OBS-05 says which hosts are read and claims profiles of adversary.yaml, with a reason: a core profile only
      if the card declares it, a profile outside the core exactly when a host is read, ADV-HOST-CLI as soon as the client is read.
O-09  every elementary card with events has a counter-trace: the antecedent fires and the statement is false.
O-10  conventions.definitions has one entry per predicate or function of the evaluated statements, with the arity used, and no other;
      a symmetric predicate is given symmetric tuples in every trace.
O-11  the clause of every elementary card is marked 'paraphrase : ' or found word for word, function cards included.
O-12  the generated blocks of PROP-OBS.md proper to this lot equal the registry.
O-13  every conforming trace makes the antecedent of each of its target cards fire and leaves the statement true; every card that
      uses a window counter is the target of one.
O-14  an event_additions entry that prop-fra.yaml or prop-ide.yaml also declares is the same: one signature per event.
O-15  for each mode of an elementary card, the reachabilities it names that declare this mode contain together its antecedent events;
      a reachability that declares static_psk has no ReleaseApplied, since only an ml_kem slot can be released (§7.5).
O-16  no identifier is declared twice; the revision and its cards name each other, and every revision, finding, bound or trace identifier cited in the registry exists.
"""
import copy
import functools
import importlib.util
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

BLOCKS_OBS = ["definitions", "observateurs", "niveaux", "bornes", "contretraces", "conformes", "constats", "receptions"]
COUNTERS = ("held_global", "held_source", "rank_source", "rank_identity")
MODEL_NATURES = {"Équivalence", "État", "Temps"}
CODE_NATURES = {"Fonctions", "Audit"}
SEVERITIES = ("critique", "haute", "moyenne", "faible")
WINDOWED = {"rank_source", "rank_identity"}
CLIENT_HOST = "ADV-HOST-CLI"
CITED = re.compile(r"(?<![\w-])(?:(?:R|F|B|RX)-\d\d|(?:PT|CT|CF)-OBS-\d\d)\b")
CITABLE = ("revisions", "findings", "bounds", "received", "profile_traces", "counter_traces", "conforming_traces")
OPEN_MEASURE = "ouverte sans mesure"
SENDERS = ("prop-fra", "prop-ide")
BUILT_IN = {"honnete", "τ", "wall"}


@functools.lru_cache(maxsize=None)
def load(path):
    """A reference file of the repository, read once and never modified."""
    with open(os.path.join(cp.ROOT, path), encoding="utf-8") as fh:
        return yaml.load(fh, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))


# ---------------------------------------------------------------- traces

def expand(lines):
    """A trace line is a string, or {repeat: n, lines: [...]} whose '#' is replaced by 1..n (traces that exceed a bound)."""
    out = []
    for x in lines or []:
        if isinstance(x, dict):
            out += [y.replace("#", str(k)) for k in range(1, x["repeat"] + 1) for y in x["lines"]]
        else:
            out.append(x)
    return out


def ranks(marks, window):
    """marks: [(key, connection, tau)] in trace order. A window opens at the first counted event of its key and lasts `window` seconds;
    the next event outside it opens another one. Rank of each connection in its window."""
    opened, out = {}, {}
    for key, conn, tau in marks:
        start, n = opened.get(key, (None, 0))
        if start is None or tau - start >= window:
            start, n = tau, 0
        opened[key] = (start, n + 1)
        out[conn] = n + 1
    return out


def counters(trace, windows):
    """Values of the counters, from the events only: permits held, and attempts counted in fixed windows."""
    source, held, attempts, resolved = {}, [], [], []
    out = {name: {} for name in COUNTERS}
    for e in trace.ev:
        a = e["args"]
        if e["name"] == "QuicAddressValidated":
            source[a[1]] = a[0]
            attempts.append((a[0], a[1], e["tau"]))
        elif e["name"] == "NegotiationPermitAcquired":
            held.append(a[0])
            out["held_global"][a[0]] = len(held)
            out["held_source"][a[0]] = sum(source.get(x) == source.get(a[0]) for x in held)
        elif e["name"] == "NegotiationPermitReleased" and a[0] in held:
            held.remove(a[0])
        elif e["name"] == "TlsFingerprintResolved" and a[2] != "none":
            resolved.append((a[2], a[0], e["tau"]))
    for name, marks in (("rank_source", attempts), ("rank_identity", resolved)):
        for w in windows:
            out[name].update({f"{c}|{w}": n for c, n in ranks(marks, w).items()})
    return {k: v for k, v in out.items() if v}


def make_trace(ctx, lines, facts):
    return cp.Trace(expand(lines), facts, ctx["params"], ctx["params"])


def all_traces(doc):
    for c in doc.get("properties") or []:
        if c.get("kind") == "reachability":
            yield c["id"], c["formal"].get("trace"), c["formal"].get("trace_facts") or {}
    for key in ("profile_traces", "counter_traces", "conforming_traces"):
        for t in doc.get(key) or []:
            yield t.get("id"), t.get("trace"), t.get("trace_facts") or {}


def evaluate(doc, ctx, card, lines, facts):
    """(value, number of firings) of a card's statement on a trace, with the shared evaluator."""
    cv = doc["conventions"]
    f, quantified, instants = cp.parse_statement(cp.eval_text(card), ctx["params"])
    literals = set(cv.get("literals") or []) | {s["id"] for s in cv["stages"]}
    ev = cp.Evaluator(make_trace(ctx, lines, facts), quantified | set(cv.get("free_variables") or []), instants, literals, set(cv.get("predicates") or []))
    return ev.holds(f, {}), ev.fired


def used_names(node, out):
    """Predicates and functions applied in a parsed statement, with their arities."""
    if isinstance(node, (tuple, list)):
        if node and node[0] == "fn":
            out.setdefault(node[1], set()).add(len(node[2]))
        for x in node:
            used_names(x, out)
    return out


# ---------------------------------------------------------------- rules

def check_obs(doc, ctx, senders=None):
    f, notes = [], []

    def err(rule, msg):
        f.append((rule, msg))

    cards = {c["id"]: c for c in doc["properties"]}
    elem = {k: c for k, c in cards.items() if c["kind"] == "elementary"}
    cv = doc["conventions"]
    fra = load("formal/properties/prop-fra/prop-fra.yaml")["conventions"]
    for key in ("honnete", "stages"):
        if cv.get(key) != fra[key]:
            err("O-01", f"conventions.{key} differs from the one of prop-fra.yaml")
    advs = {p["id"] for p in load("formal/specification/reference/spec-adversary/adversary.yaml")["profiles"]}
    names, parsed = {}, {}
    for pid, c in cards.items():
        if pid not in (cv.get("exempt") or {}):
            parsed[pid] = used_names(cp.parse_statement(cp.eval_text(c), ctx["params"])[0], {})
            for n, arities in parsed[pid].items():
                names.setdefault(n, set()).update(arities)
    check_observers(doc, elem, parsed, err)
    check_levels(elem, err)
    check_bounds(doc, elem, err)
    check_counters(doc, ctx, err)
    check_received(doc, elem, senders, err, notes)
    check_findings(doc, elem, err)
    for pid, c in elem.items():
        if pid.startswith("OBS-05"):
            check_claim(pid, c, advs, ctx["profiles"], err)
        ns = c["normative_spec"]
        if not ns["clause"].startswith("paraphrase : ") and cp.norm_text(ns["clause"]) not in (cp.document_text(ns["document"]) or ""):
            err("O-11", f"{pid}: clause not found word for word in {ns['document']}")
    check_counter_traces(doc, ctx, elem, err)
    check_conforming_traces(doc, ctx, elem, parsed, err)
    check_signatures(doc, err)
    check_modes(cards, elem, err)
    check_citations(doc, cards, err)
    check_definitions(doc, names, err)
    return f, notes


def check_claim(pid, card, advs, core, err):
    cl = card.get("claim") or {}
    reads, claimed = cl.get("reads"), set(cl.get("profiles") or [])
    if not claimed or not claimed <= (advs - core) | set(card["adversary"]["profiles"]) or not str(cl.get("reason", "")).strip():
        err("O-08", f"{pid}: claimed profiles, outside the core or declared by the card, and their reason are required")
    if reads is None or not set(reads) <= {"gateway", "client"} or bool(reads) != bool(claimed - core):
        err("O-08", f"{pid}: the hosts read go with a claimed profile outside the core, and only with one")
    elif "client" in reads and CLIENT_HOST not in claimed:
        err("O-08", f"{pid}: the client is read, so {CLIENT_HOST} is claimed")


def check_observers(doc, elem, parsed, err):
    observers = {o["id"]: o for o in doc.get("observers") or []}
    twins = {n for n, d in doc["conventions"]["definitions"].items() if d.get("twin")}
    for pid, c in elem.items():
        if not pid.startswith(("OBS-01", "OBS-02")):
            continue
        ob = c.get("observation") or {}
        who = observers.get(ob.get("observer"))
        if who is None:
            err("O-02", f"{pid}: observer missing or not declared in observers")
        elif not set(c["adversary"]["profiles"]) <= set(who["profiles"]):
            err("O-02", f"{pid}: a profile of the card is not one of observer {who['id']}")
        if "Équivalence" in c["obligation"]["natures"]:
            if not ob.get("compared") or "temps" not in (ob.get("excluded") or []):
                err("O-02", f"{pid}: an equivalence says what is compared and excludes time")
            if re.search(r"(τ|wall)\(", c["formal"]["statement"]):
                err("O-02", f"{pid}: an equivalence uses no clock")
            if not set(parsed.get(pid, {})) & twins:
                err("O-02", f"{pid}: an equivalence pairs two runs with a declared twin predicate")


def check_levels(elem, err):
    for pid, c in elem.items():
        natures, carriers, level = set(c["obligation"]["natures"]), c["carriers"], c.get("level")
        want = "mesure" if "Cible" in natures else "modele" if natures & MODEL_NATURES else "code"
        if level != want:
            err("O-03", f"{pid}: level {level}, its natures give {want}")
        if "Cible" in natures and (len(natures) > 1 or any(cp.family(t) != "EXP" for t in carriers)):
            err("O-03", f"{pid}: Cible stands alone and is carried by EXP only")
        if "Cible" not in natures and any(cp.family(t) == "EXP" for t in carriers):
            err("O-03", f"{pid}: a measurement task carries only Cible")
        m = c.get("measure")
        if ("Cible" in natures) != bool(m):
            err("O-03", f"{pid}: measure goes with Cible, and only with it")
        elif m and not (m.get("task") in carriers and str(m.get("quantity", "")).strip() and str(m.get("threshold", "")).strip() and m.get("state") == OPEN_MEASURE):
            err("O-03", f"{pid}: a measurement gives its carrier task, quantity, threshold and the state '{OPEN_MEASURE}'")


def written_value(text):
    m = re.fullmatch(r"(\d+)( Kio)?", str(text))
    return int(m[1]) * (1024 if m[2] else 1) if m else None


def check_bounds(doc, elem, err):
    listed = set()
    for b in doc.get("bounds") or []:
        bid = b["id"]
        quote = cp.norm_text(str(b.get("quote", "")))
        if not quote or quote not in (cp.document_text(b.get("document", "")) or ""):
            err("O-04", f"{bid}: quote not found word for word in its document")
        if not re.search(rf"(?<!\d){re.escape(str(b['as_written']))}(?!\d)", quote) or written_value(b["as_written"]) != b["value"]:
            err("O-04", f"{bid}: value {b['value']} is not the one written in the quote ({b['as_written']})")
        if not b.get("held_by"):
            err("O-04", f"{bid}: no card holds this bound")
        for p in b.get("held_by") or []:
            listed.add((bid, p))
            if p not in elem or elem[p].get("level") == "mesure":
                err("O-04", f"{bid}: {p} is not a card of level modele or code")
            elif not re.search(rf"(?<!\d){b['value']}(?!\d)", elem[p]["formal"]["statement"]):
                err("O-04", f"{bid}: the statement of {p} does not contain {b['value']}")
        if any((elem.get(p) or {}).get("level") != "mesure" for p in b.get("measured_by") or []):
            err("O-04", f"{bid}: measured_by names a card that is not a measurement")
        if not b.get("measured_by") and not str(b.get("not_measured", "")).strip():
            err("O-04", f"{bid}: say which card measures it, or why none does")
    declared = {(b, p) for p, c in elem.items() for b in c.get("bounds") or []}
    for b, p in sorted(declared ^ listed):
        err("O-04", f"{b}: the lists of the bound and of {p} differ")


def check_counters(doc, ctx, err):
    windows = doc["conventions"].get("windows") or []
    for tid, lines, facts in all_traces(doc):
        given = {k: v for k, v in (facts.get("functions") or {}).items() if k in COUNTERS}
        want = counters(make_trace(ctx, lines, facts), windows)
        if tid.startswith(("CT-", "CF-")) and not given:
            continue  # completed by the validator, see replay
        for name in COUNTERS:
            if given.get(name, {}) != want.get(name, {}):
                err("O-05", f"{tid}: {name} is {given.get(name, {})}, the events give {want.get(name, {})}")


def check_received(doc, elem, senders, err, notes):
    if senders is None:
        senders = {s: load(f"formal/properties/{s}/{s}.yaml").get("transmitted") or [] for s in SENDERS}
    got = doc.get("received") or []
    for s, items in senders.items():
        for t in items:
            if t["to"] == doc["task"] and not any(r["from"] == s.upper() and r["item"] == t["item"] for r in got):
                err("O-06", f"item of {s} not answered: {t['item'][:60]}")
    for r in got:
        taken = r.get("status") == "reprise" and r.get("properties") and all(p in elem for p in r["properties"])
        refused = r.get("status") == "refusée" and not r.get("properties")
        if not str(r.get("answer", "")).strip() or not (taken or refused):
            err("O-06", f"{r['id']}: an answer, and either 'reprise' with existing properties or 'refusée' without any, are required")
    cle = os.path.join(cp.ROOT, "formal/properties/prop-cle/prop-cle.yaml")
    if os.path.exists(cle):
        n = sum(t.get("to") == doc["task"] for t in load("formal/properties/prop-cle/prop-cle.yaml").get("transmitted") or [])
        notes.append(f"note: prop-cle.yaml transmits {n} item(s) to PROP-OBS, not checked here")


def check_findings(doc, elem, err):
    traces = {t["id"]: t for t in doc.get("counter_traces") or []}
    for x in doc.get("findings") or []:
        fid = x["id"]
        if cp.norm_text(x["quote"]) not in (cp.document_text(x["document"]) or ""):
            err("O-07", f"{fid}: contract quote not found word for word")
        if not x.get("anchors"):
            err("O-07", f"{fid}: no code anchor")
        cp._check_rust(lambda rule, msg: err("O-07", msg), fid, {"status": "examinée", "revision": x["revision"], "anchors": x.get("anchors") or [{}]})
        if x.get("severity") not in SEVERITIES or not str(x.get("follow_up", "")).strip():
            err("O-07", f"{fid}: a severity among {', '.join(SEVERITIES)} and a follow-up are required")
        if x.get("property") not in elem:
            err("O-07", f"{fid}: {x.get('property')} is not an elementary property")
        ct = x.get("counter_trace")
        if (traces.get(ct) or {}).get("card") != x.get("property"):
            err("O-07", f"{fid}: {ct} is not a counter-trace of {x.get('property')}")


def replay(doc, ctx, card, rule, t, err):
    """(value, firings) of a card on a counter-trace or a conforming trace, whose counters the validator completes; None if it cannot be evaluated."""
    facts = copy.deepcopy(t.get("trace_facts") or {})
    made = counters(make_trace(ctx, t["trace"], facts), doc["conventions"].get("windows") or [])
    facts["functions"] = {**(facts.get("functions") or {}), **made}
    for e in make_trace(ctx, t["trace"], facts).ev:
        a = (doc.get("event_additions") or {}).get(e["name"]) or {}
        if len(e["args"]) != len(ctx["params"][e["name"]]) - len(a.get("dropped") or []) + len(a.get("added") or []):
            err(rule, f"{t['id']}: wrong number of arguments for {e['name']}")
    try:
        return evaluate(doc, ctx, card, t["trace"], facts)
    except (cp.Unbound, TypeError, ValueError) as exc:
        err(rule, f"{t['id']}: {card['id']} cannot be evaluated ({type(exc).__name__}: {exc})")
        return None


def check_counter_traces(doc, ctx, elem, err):
    exempt = doc["conventions"].get("exempt") or {}
    covered = set()
    for t in doc.get("counter_traces") or []:
        card = elem.get(t.get("card"))
        if card is None or t["card"] in exempt:
            err("O-09", f"{t['id']}: {t.get('card')} is not an elementary card with events")
            continue
        got = replay(doc, ctx, card, "O-09", t, err)
        if got is None:
            continue
        if not got[1]:
            err("O-09", f"{t['id']}: the antecedent of {t['card']} does not fire")
        elif got[0]:
            err("O-09", f"{t['id']}: {t['card']} is true on its counter-trace")
        covered.add(t["card"])
    for pid in elem:
        if pid not in exempt and pid not in covered:
            err("O-09", f"{pid}: no counter-trace")


def check_conforming_traces(doc, ctx, elem, parsed, err):
    covered = set()
    for t in doc.get("conforming_traces") or []:
        if not t.get("targets"):
            err("O-13", f"{t['id']}: no target")
        for pid in t.get("targets") or []:
            if pid not in elem or pid not in parsed:
                err("O-13", f"{t['id']}: {pid} is not an elementary card with events")
                continue
            covered.add(pid)
            got = replay(doc, ctx, elem[pid], "O-13", t, err)
            if got is not None and not got[1]:
                err("O-13", f"{t['id']}: the antecedent of {pid} does not fire")
            elif got is not None and not got[0]:
                err("O-13", f"{t['id']}: {pid} is false on this conforming trace")
    for pid in sorted(set(elem) & set(parsed)):
        if WINDOWED & set(parsed[pid]) and pid not in covered:
            err("O-13", f"{pid}: a window counter needs a conforming trace")


def check_signatures(doc, err):
    for s in SENDERS:
        theirs = load(f"formal/properties/{s}/{s}.yaml").get("event_additions") or {}
        for e, a in (doc.get("event_additions") or {}).items():
            if e in theirs and a != theirs[e]:
                err("O-14", f"{e}: added or dropped arguments differ from those of {s}.yaml")


def check_modes(cards, elem, err):
    for pid, c in elem.items():
        for mode in c["modes"]:
            seen = [set(cards[r]["formal"]["events"]) for r in c["reachability"] if r in cards and mode in cards[r]["modes"]]
            lacking = sorted(set(c["antecedent"]) - set().union(*seen))
            if not seen or lacking:
                err("O-15", f"{pid}: no reachability in {mode} for {', '.join(lacking) or 'this card'}")
    for rid, c in cards.items():
        if c["kind"] == "reachability" and "static_psk" in c["modes"] and any("ReleaseApplied(" in x for x in expand(c["formal"]["trace"])):
            err("O-15", f"{rid}: ReleaseApplied in a reachability that declares static_psk")


def strings(node):
    if isinstance(node, dict):
        node = list(node.values())
    if isinstance(node, list):
        for x in node:
            yield from strings(x)
    elif isinstance(node, str):
        yield node


def check_citations(doc, cards, err):
    ids = [x["id"] for key in CITABLE for x in doc.get(key) or []]
    known = set(ids)
    for i in sorted(known):
        if ids.count(i) > 1:
            err("O-16", f"{i} is declared twice")
    for ref in sorted({r for x in strings(doc) for r in CITED.findall(x)} - known):
        err("O-16", f"{ref} is cited and does not exist")
    by_revision = {(r["id"], p) for r in doc.get("revisions") or [] for p in r.get("properties") or []}
    by_card = {(r, pid) for pid, c in cards.items() for r in c.get("revisions") or []}
    for r, p in sorted(by_revision ^ by_card):
        err("O-16", f"{r}: the lists of the revision and of {p} differ")
    for r in doc.get("revisions") or []:
        if not r.get("properties"):
            err("O-16", f"{r['id']}: no card concerned")


def check_definitions(doc, used, err):
    defs = doc["conventions"].get("definitions") or {}
    for n in sorted(set(used) - set(defs) - BUILT_IN):
        err("O-10", f"{n} is used and has no definition")
    for n in sorted(set(defs) - set(used)):
        err("O-10", f"{n} is defined and never used")
    for n in sorted(set(defs) & set(used)):
        if not str(defs[n].get("meaning", "")).strip() or used[n] != {defs[n].get("arity")}:
            err("O-10", f"{n}: a meaning and the arity used {sorted(used[n])} are required")
    for tid, _, facts in all_traces(doc):
        for n, tuples in (facts.get("predicates") or {}).items():
            if (defs.get(n) or {}).get("symmetric") and any(t[::-1] not in tuples for t in tuples):
                err("O-10", f"{tid}: {n} is symmetric and its tuples are not")


# ---------------------------------------------------------------- markdown

def compact(lines):
    return " ; ".join(f"{x['repeat']} fois [{' ; '.join(x['lines'])}]" if isinstance(x, dict) else x for x in lines)


def md_blocks(doc):
    el = [c for c in doc["properties"] if c["kind"] == "elementary"]
    level = [[c["id"], c["level"], ", ".join(c["obligation"]["natures"]), ", ".join(c["carriers"]),
              f"{c['measure']['quantity']} ; seuil : {c['measure']['threshold']} ; {c['measure']['state']}" if c.get("measure") else ""] for c in el]
    seen = [[o["id"], o["name"], ", ".join(o["profiles"]), o["sees"], o["not_seen"],
             "; ".join(f"{c['id']} (compare : {', '.join(c['observation'].get('compared') or []) or 'sans comparaison'} ; exclut : "
                       f"{', '.join(c['observation'].get('excluded') or []) or 'rien'})" for c in el if (c.get("observation") or {}).get("observer") == o["id"])]
            for o in doc["observers"]]
    bounds = [[b["id"], b["per"], b["quantity"], str(b["value"]), b["section"], b["quote"], ", ".join(b["held_by"]),
               ", ".join(b.get("measured_by") or []) or f"aucune : {b['not_measured']}"] for b in doc["bounds"]]
    defs = [[n, str(d["arity"]), d["meaning"]] for n, d in sorted(doc["conventions"]["definitions"].items())]
    finds = [[x["id"], f"{x['severity']} ; {x['follow_up']}", x["statement"], x["section"] + " : " + x["quote"],
              ", ".join(f"`{a['file']}:{a['line']}`" for a in x["anchors"]) + f" à `{x['revision'][:8]}`", x["property"], x.get("counter_trace") or ""] for x in doc["findings"]]
    return {"definitions": cp.table(["Nom", "Arité", "Sens"], defs),
            "observateurs": cp.table(["Observateur", "Qui", "Profils", "Voit", "Ne voit pas ou hors comparaison", "Fiches"], seen),
            "niveaux": cp.table(["Fiche", "Niveau", "Natures", "Lots", "Mesure"], level),
            "bornes": cp.table(["Borne", "Par", "Grandeur", "Valeur", "Section", "Texte du contrat", "Tenue (modèle ou code)", "Mesurée (cible)"], bounds),
            "contretraces": cp.table(["Contre-trace", "Fiche", "Ce qu'elle montre", "Événements"], [[t["id"], t["card"], t["summary"], compact(t["trace"])] for t in doc["counter_traces"]]),
            "conformes": cp.table(["Trace conforme", "Fiches qui restent vraies", "Ce qu'elle montre", "Événements"], [[t["id"], ", ".join(t["targets"]), t["summary"], compact(t["trace"])] for t in doc["conforming_traces"]]),
            "constats": cp.table(["Constat", "Gravité et classement", "Écart relevé", "Contrat", "Code", "Fiche", "Contre-trace"], finds),
            "receptions": cp.table(["Réception", "De", "Élément", "Suite", "Réponse", "Fiches"], [[r["id"], r["from"], r["item"], r["status"], r["answer"], ", ".join(r.get("properties") or [])] for r in doc["received"]])}


def replace_obs(md, blocks):
    for n in BLOCKS_OBS:
        md = re.sub(rf"(<!-- BEGIN:{n} -->\n).*?(<!-- END:{n} -->)", lambda m: m[1] + blocks[n] + "\n" + m[2], md, flags=re.S)
    return md


def check_all_md(doc, md):
    f, notes = cp.check_md(doc, md)
    want = md_blocks(doc)
    for n in BLOCKS_OBS:
        b = re.search(rf"<!-- BEGIN:{n} -->\n(.*?)<!-- END:{n} -->", md, re.S)
        if not b or b[1] != want[n] + "\n":
            f.append(("O-12", f"block {n} differs from the registry (run --write)"))
    return f, notes


# ---------------------------------------------------------------- invalid cases and entry point

def self_test(doc, md, ctx):
    out = []
    with open(os.path.join(HERE, "invalid-cases.yaml"), encoding="utf-8") as fh:
        cases = yaml.safe_load(fh)["cases"]
    for c in cases:
        try:
            if "md_replace" in c:
                old, new = c["md_replace"]
                assert old in md
                got = check_all_md(doc, md.replace(old, new, 1))[0]
            elif "senders" in c:
                got = check_obs(doc, ctx, c["senders"])[0]
            else:
                patched = cp.patch(doc, c["patch"])
                got = cp.check_registry(patched, ctx) if c.get("shared") else check_obs(patched, ctx)[0]
        except (AssertionError, KeyError, IndexError, StopIteration, TypeError, AttributeError, ValueError) as exc:
            out.append(f"{c['id']}: case could not run ({type(exc).__name__}: {exc})")
            continue
        if not [m for r, m in got if r == c["expect"] and c["message"] in m]:
            out.append(f"{c['id']}: expected {c['expect']} '{c['message']}', got {sorted({r for r, _ in got})}")
    print(f"invalid cases: {len(cases)}")
    return out


def main(argv):
    ctx = cp.context()
    doc = load("formal/properties/prop-obs/prop-obs.yaml")
    found = cp.check_registry(doc, ctx)
    more, notes = check_obs(doc, ctx)
    found += more
    path = os.path.join(HERE, "PROP-OBS.md")
    with open(path, encoding="utf-8") as fh:
        md = fh.read()
    if "--write" in argv and not found:
        md = replace_obs(cp.replace_blocks(md, cp.render(doc)), md_blocks(doc))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(md)
    more, n2 = check_all_md(doc, md)
    found += more
    for n in notes + n2:
        print(n)
    kinds = [c["kind"] for c in doc["properties"]]
    print(f"prop-obs.yaml: elementary={kinds.count('elementary')} reachability={kinds.count('reachability')} "
          f"profile_traces={len(doc['profile_traces'])} counter_traces={len(doc['counter_traces'])} "
          f"conforming_traces={len(doc['conforming_traces'])} bounds={len(doc['bounds'])} findings={len(doc['findings'])}")
    errors = [f"{r} {m}" for r, m in found] + self_test(doc, md, ctx)
    for e in errors:
        print("ERROR", e)
    print(f"errors: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
