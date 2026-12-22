#!/usr/bin/env python3
"""Validate a PROP property registry beyond PROP-SCHEMA, and keep its .md in step.

    python3 -I formal/properties/prop-fra/check_props.py                 # this lot + invalid cases
    python3 -I formal/properties/prop-fra/check_props.py <registry.yaml>...  # any PROP lot
    python3 -I formal/properties/prop-fra/check_props.py --write [...]   # regenerate the .md blocks first

The .md is <directory of the registry>/<task>.md. Lot fields expected on top of the schema:
top level `obligations`, `coverage`, `replay_cases` (may be absent), `revisions`, `ambiguities`,
`limits`, `transmitted`; per property `antecedent`, `refutation`, `mutation`, `carriers`, and
`clauses` on elementary ones; `rust.anchors` when `rust.status` is examinée.
Not checked: the logic of a statement, the truth of a Rust correspondence, whether a mutation
really yields the expected counterexample. Needs Python 3, PyYAML, git. Last line "errors: N".
"""
import copy
import json
import os
import re
import subprocess
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))


def _root():
    d = HERE
    while d != os.path.dirname(d):
        if os.path.exists(os.path.join(d, ".git")):
            return d
        d = os.path.dirname(d)
    raise RuntimeError("repository root not found")


ROOT = os.environ.get("PROP_ROOT") or _root()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT, "formal/properties/prop-schema"))
import check_prop_schema as schema  # noqa: E402

FAMILY_TOOL = {"TAM": "tamarin", "TLA": "tla", "TIM": "timed", "RUST": "rust", "EXP": "target"}
# words that may remain of a catalogue obligation once every clause is removed
CONNECTORS = {"et", "ou", "le", "la", "les", "un", "une"}
REPLAY_KEYS = ["id", "message", "from", "to", "phase", "cache", "restart", "disclosure", "threats", "expected_event"]
CALL = re.compile(r"\b([A-Z][A-Za-z]+)\(")
PERSONAL = re.compile(r"/home/[a-z0-9_]+|/Users/[A-Za-z0-9_]+|\bTODO\b|\bTBD\b")
BLOCKS = ["couverture", "proprietes", "rejeux", "revisions", "ambiguites", "limites", "reserves"]


def git(*args):
    p = subprocess.run(["git", "-C", ROOT, *args], capture_output=True, text=True)
    return p.stdout if p.returncode == 0 else None


def context():
    ref = schema.load_reference(ROOT)
    cat = open(os.path.join(ROOT, schema.SCHEMA["sources"]["catalogue"]), encoding="utf-8").read()
    texts = {m[1]: m[2].strip() for m in re.finditer(r"^\| ([A-Z]+-\d\d) \| (.*?) \| [^|]+ \| [^|]+ \|$", cat, re.M)}
    mt = yaml.safe_load(open(os.path.join(ROOT, "formal/properties/prop-schema/mutation-lot.yaml"), encoding="utf-8"))
    evs = yaml.safe_load(open(os.path.join(ROOT, "formal/specification/reference/spec-events/events.yaml"), encoding="utf-8"))["events"]
    adv = yaml.safe_load(open(os.path.join(ROOT, "formal/specification/reference/spec-adversary/adversary.yaml"), encoding="utf-8"))
    return {"params": {e["id"]: list(e["params"]) for e in evs}, "profiles": set(adv["core_profiles"]["names"]),
            "ref": ref, "texts": texts, "mutations": {m["id"]: m for m in mt["mutations"]}}


def family(task_id):
    return task_id.split("-")[0]


# ---------------------------------------------------------------- rules

def check_registry(doc, ctx):
    """Return a list of (rule, message) for one registry document."""
    f = []
    ref = ctx["ref"]

    def err(rule, msg):
        f.append((rule, msg))

    f.extend(schema.validate_property_registry(doc, ref))
    cards = {c.get("id"): c for c in doc.get("properties") or []}
    obligations = doc.get("obligations") or []
    coverage = doc.get("coverage") or {}
    task = ref["tasks"].get(doc.get("task"), {})
    if sorted(obligations) != sorted(task.get("obligations") or []) or sorted(coverage) != sorted(obligations):
        err("X-01", f"obligations of the registry, of coverage and of task {doc.get('task')} differ")
    listed = {}
    for oid, clauses in coverage.items():
        rest = ctx["texts"].get(oid, "")
        for cl in clauses:
            where = f"{oid} {cl.get('id')}"
            if cl.get("text") and cl["text"] in rest:
                rest = rest.replace(cl["text"], " ", 1)
            else:
                err("X-02", f"{where}: text is not a remaining part of the catalogue obligation")
            props = cl.get("properties") or []
            nc = cl.get("not_covered") or {}
            if bool(props) == bool(nc):
                err("X-03", f"{where}: give either properties or not_covered")
            if nc and not (nc.get("reason") and nc.get("owner") in ref["tasks"]):
                err("X-03", f"{where}: not_covered needs a reason and an existing owner task")
            for p in props:
                c = cards.get(p)
                if c is None or c.get("kind") != "elementary" or (c.get("obligation") or {}).get("id") != oid:
                    err("X-03", f"{where}: {p} is not an elementary property of {oid}")
                listed.setdefault(p, set()).add(cl.get("id"))
        left = [w for w in re.findall(r"\w+", rest) if w.lower() not in CONNECTORS]
        if left:
            err("X-02", f"{oid}: words of the obligation in no clause: {' '.join(left)}")
    for oid in obligations:
        got = {n for c in cards.values() if c.get("kind") == "elementary" and (c.get("obligation") or {}).get("id") == oid
               for n in c["obligation"].get("natures", [])}
        for n in ref["obligations"].get(oid, []):
            if n not in got:
                err("X-04", f"{oid}: catalogue nature {n} carried by no elementary property")
    needed = {}  # reachability id -> carriers of the properties citing it
    for pid, c in cards.items():
        fm = c.get("formal") or {}
        events = fm.get("events") or []
        statement = str(fm.get("statement", ""))
        oid = (c.get("obligation") or {}).get("id")
        if oid not in obligations:
            err("X-01", f"{pid}: obligation outside the registry")
        called = {e for e in CALL.findall(statement) if e in ref["events"]}
        unknown = {e for e in CALL.findall(statement) if e not in ref["events"]}
        if unknown or called != set(events):
            err("X-06", f"{pid}: events of the statement and formal.events differ: {sorted(unknown | (called ^ set(events)))}")
        carriers = c.get("carriers") or []
        tools = set()
        for t in carriers:
            task_t = ref["tasks"].get(t)
            if task_t is None:
                err("X-09", f"{pid}: carrier {t} is not a task")
                continue
            if task_t.get("obligations") and oid not in task_t["obligations"]:
                err("X-09", f"{pid}: carrier {t} does not carry {oid}")
            tools.add(FAMILY_TOOL.get(family(t)))
        if c.get("kind") == "elementary":
            for n in (c.get("obligation") or {}).get("natures", []):
                fams = schema.SCHEMA["dec09_nature_families"].get(n, [])
                if not any(family(t) in fams for t in carriers):
                    err("X-09", f"{pid}: no carrier of family {fams} for nature {n}")
            if set(c.get("clauses") or []) != listed.get(pid, set()) or pid not in listed:
                err("X-03", f"{pid}: clauses {c.get('clauses')} differ from the coverage table")
            ant = c.get("antecedent") or []
            if not ant or not set(ant) <= set(events):
                err("X-05", f"{pid}: antecedent must be a non-empty subset of formal.events")
            reach = c.get("reachability") or []
            if not reach:
                err("X-05", f"{pid}: no reachability")
            seen_events, seen_modes = set(), set()
            for r in reach:
                e = cards.get(r) or {}
                efm = e.get("formal") or {}
                seen_events |= set(efm.get("events") or []) & set(CALL.findall(str(efm.get("statement", ""))))
                seen_modes |= set(e.get("modes") or [])
                needed.setdefault(r, set()).update(carriers)
            if not set(ant) <= seen_events:
                err("X-05", f"{pid}: reachability does not reach {sorted(set(ant) - seen_events)}")
            if not set(c.get("modes") or []) <= seen_modes:
                err("X-05", f"{pid}: a mode of the property has no reachability")
            if not str(c.get("refutation", "")).strip():
                err("X-08", f"{pid}: no refutation")
            m = c.get("mutation") or {}
            if "ref" in m:
                row = ctx["mutations"].get(m["ref"])
                if row is None or oid not in row["obligations"]:
                    err("X-08", f"{pid}: mutation {m['ref']} is unknown or not about {oid}")
            elif not str(m.get("custom", "")).strip():
                err("X-08", f"{pid}: no mutation")
            if pid not in str(m.get("expected", "")):
                err("X-08", f"{pid}: mutation.expected does not name the property")
        else:
            trace = str(fm.get("nominal_trace", ""))
            if any(e not in trace for e in events):
                err("X-07", f"{pid}: nominal trace does not name every event")
        missing = tools - {None} - set(c.get("tool_symbols") or {})
        if missing:
            err("X-10", f"{pid}: no tool symbol for {sorted(missing)}")
        _check_rust(err, pid, c.get("rust") or {})
    for r, carriers in needed.items():
        lack = carriers - set((cards.get(r) or {}).get("carriers") or [])
        if lack:
            err("X-09", f"{r}: non-vacuity not carried by {sorted(lack)}")
    _check_replays(err, doc, cards, ref)
    _check_arguments(err, doc, cards, ctx)
    _check_adversary(err, doc, cards, ctx)
    for r in doc.get("revisions") or []:
        if not (r.get("id") and r.get("change") and r.get("reason")):
            err("X-14", f"revision {r.get('id')}: id, change and reason are required")
    if not doc.get("revisions"):
        err("X-14", "no revisions section")
    for t in doc.get("transmitted") or []:
        if t.get("to") not in ref["tasks"] or not t.get("item"):
            err("X-14", f"transmitted: {t.get('to')!r} is not a task or item is empty")
    if PERSONAL.search(json.dumps(doc, ensure_ascii=False, default=str)):
        err("X-13", "personal path or placeholder in the registry")
    return f


def _args(text):
    """Top-level argument count of every Event(...) call of a statement: list of (event, count)."""
    out = []
    for m in CALL.finditer(text):
        depth, n, j, seen = 1, 1, m.end(), False
        while j < len(text) and depth:
            ch = text[j]
            depth += (ch in "([") - (ch in ")]")
            if depth == 1 and ch in ",;":
                n += 1
            seen = seen or not ch.isspace()
            j += 1
        out.append((m[1], n if seen else 0))
    return out


def _check_arguments(err, doc, cards, ctx):
    """X-17: arguments of an event used in a statement = events.yaml parameters, minus the dropped, plus the added of event_additions.
    Applies to a registry that declares event_additions."""
    if "event_additions" not in doc:
        return
    params, adds = ctx["params"], doc.get("event_additions") or {}
    for ev, a in adds.items():
        if ev not in params or not isinstance(a, dict):
            err("X-17", f"event_additions: {ev} is not an event of events.yaml")
            continue
        added, dropped = a.get("added") or [], a.get("dropped") or []
        if not set(dropped) <= set(params[ev]) or set(added) & set(params[ev]) or len(set(added)) != len(added) \
                or not (added or dropped):
            err("X-17", f"event_additions: {ev} drops a parameter that does not exist or adds a duplicate")
    for pid, c in cards.items():
        for ev, n in _args(str((c.get("formal") or {}).get("statement", ""))):
            if ev not in params:
                continue
            a = adds.get(ev) if isinstance(adds.get(ev), dict) else {}
            want = len(params[ev]) - len(a.get("dropped") or []) + len(a.get("added") or [])
            if n != want:
                err("X-17", f"{pid}: {ev} is used with {n} arguments, events.yaml and event_additions give {want}")


def _check_adversary(err, doc, cards, ctx):
    """X-18: each property and replay case names profiles of adversary.yaml, how the object is obtained and presented.
    Applies to a registry in which at least one card or replay case does it; a reachability names every profile of the properties citing it."""
    items = list(cards.items()) + [(r.get("id"), r) for r in doc.get("replay_cases") or []]
    if not any("adversary" in x or "profiles" in x for _, x in items):
        return
    def box(x):
        return x.get("adversary") if "adversary" in x else x
    for pid, x in items:
        b = box(x) or {}
        prof = b.get("profiles") or []
        if not prof or not set(prof) <= ctx["profiles"]:
            err("X-18", f"{pid}: profiles must be a non-empty subset of the core profiles of adversary.yaml")
        if not str(b.get("obtains", "")).strip() or not str(b.get("presents", "")).strip():
            err("X-18", f"{pid}: say how the adversary obtains and how it presents the object")
    for pid, c in cards.items():
        if c.get("kind") != "elementary":
            continue
        for r in c.get("reachability") or []:
            lack = set((c.get("adversary") or {}).get("profiles") or []) - set(((cards.get(r) or {}).get("adversary") or {}).get("profiles") or [])
            if lack:
                err("X-18", f"{r}: reachability does not name profile {sorted(lack)} of {pid}")


def _check_rust(err, pid, rs):
    anchors = rs.get("anchors") or []
    if (rs.get("status") == "examinée") != bool(anchors):
        err("X-11", f"{pid}: rust.anchors goes with status examinée, and only with it")
    for a in anchors:
        src = git("show", f"{rs.get('revision')}:{a.get('file')}")
        lines = src.split("\n") if src is not None else []
        n = a.get("line", 0)
        if not (0 < n <= len(lines) and a.get("contains") and a["contains"] in lines[n - 1]):
            err("X-11", f"{pid}: anchor {a.get('file')}:{n} does not contain {a.get('contains')!r} at the revision")


def _check_replays(err, doc, cards, ref):
    seen = set()
    for r in doc.get("replay_cases") or []:
        rid = r.get("id")
        if not re.match(r"^RPL-\d\d$", str(rid)) or rid in seen:
            err("X-12", f"replay case {rid}: identifier invalid or repeated")
        seen.add(rid)
        if any(r.get(k) in (None, "", []) for k in REPLAY_KEYS):
            err("X-12", f"{rid}: missing field among {REPLAY_KEYS}")
        if r.get("expected_event") not in ref["events"]:
            err("X-12", f"{rid}: unknown expected event")
        if any(t not in ref["men"] for t in r.get("threats") or []):
            err("X-12", f"{rid}: unknown threat")
        ex, nx = r.get("excluded_by") or [], r.get("not_excluded") or {}
        if bool(ex) == bool(nx):
            err("X-12", f"{rid}: give either excluded_by or not_excluded")
        if nx and not (nx.get("reason") and nx.get("owner") in ref["tasks"]):
            err("X-12", f"{rid}: not_excluded needs a reason and an existing owner task")
        for p in ex:
            if (cards.get(p) or {}).get("kind") != "elementary":
                err("X-12", f"{rid}: {p} is not an elementary property of the registry")


# ---------------------------------------------------------------- markdown

def cell(x):
    return str(x).replace("|", "\\|")


def table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + " --- |" * len(head)]
    out += ["| " + " | ".join(cell(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def render(doc):
    """Generated blocks of the .md, from the registry only."""
    cards = doc["properties"]
    cov = []
    for oid, clauses in doc["coverage"].items():
        for cl in clauses:
            what = ", ".join(cl.get("properties") or []) or \
                f"non couvert : {cl['not_covered']['reason']} (propriétaire {cl['not_covered']['owner']})"
            cov.append([oid, cl["id"], cl["text"], what, cl.get("note", "")])
    props = []
    for oid in doc["obligations"]:
        props.append(f"### {oid}")
        for c in cards:
            if c["obligation"]["id"] != oid:
                continue
            fm = c["formal"]
            lines = [f"#### {c['id']} : {c['summary']}", "",
                     f"Natures : {', '.join(c['obligation']['natures'])}. Modes : {', '.join(c['modes'])}"
                     + (" (static_psk : NV-01, NV-02, population possiblement vide)" if "static_psk" in c["modes"] else "")
                     + f". Menaces : {', '.join(c['threats'])}. Lots porteurs : {', '.join(c['carriers'])}.",
                     f"Contrat : {c['normative_spec']['section']}."]
            if c.get("adversary"):
                ad = c["adversary"]
                lines.append(f"Adversaire : {', '.join(ad['profiles'])}. Obtient : {ad['obtains']}. Présente : {ad['presents']}.")
            lines += ["",
                     "```text", fm["statement"], "```", "",
                     f"- Portée : {fm['scope']}.",
                     f"- Trace nominale : {fm['nominal_trace']}"]
            if c["hypotheses"]:
                lines.append("- Hypothèses : " + " ; ".join(f"{h['id']} ({h['parameters']})" for h in c["hypotheses"]) + ".")
            if c["kind"] == "elementary":
                m = c["mutation"]
                lines += [f"- Atteignabilité : {', '.join(c['reachability'])}.",
                          f"- Réfutation : {c['refutation']}",
                          f"- Mutation : {m.get('ref') or m.get('custom')} Attendu : {m['expected']}"]
            rs = c["rust"]
            anchors = ", ".join(f"`{a['file']}:{a['line']}`" for a in rs.get("anchors") or [])
            lines.append(f"- Rust : {rs['status']}" + (f" à `{rs['revision'][:8]}` ({anchors})" if anchors else "")
                         + f". {rs['correspondence']}")
            props.append("\n".join(lines))
    rpl = [[r["id"], r["message"], r["from"], r["to"], r["phase"], r["cache"], "oui" if r["restart"] else "non",
            r["disclosure"], ", ".join(r.get("profiles") or []), r.get("obtains", ""), r.get("presents", ""),
            ", ".join(r.get("excluded_by") or []) or f"**non exclu** : {r['not_excluded']['reason']} ({r['not_excluded']['owner']})",
            r["expected_event"], ", ".join(r["threats"]), r.get("note", "")] for r in doc.get("replay_cases") or []]
    return {
        "couverture": table(["Obligation", "Clause", "Texte du catalogue", "Propriétés", "Note"], cov),
        "proprietes": "\n\n".join(props),
        "rejeux": table(["Cas", "Message", "D'où", "Vers où", "Phase", "Cache", "Redémarrage", "Divulgation",
                         "Profils", "Obtient", "Présente", "Exclu par", "Événement attendu", "Menaces", "Note"], rpl),
        "revisions": table(["Révision", "Changement", "Motif"], [[r["id"], r["change"], r["reason"]] for r in doc["revisions"]])
        + (("\n\n" + table(["Événement", "Arguments ajoutés", "Arguments retirés"],
                             [[e, ", ".join(a.get("added") or []), ", ".join(a.get("dropped") or [])]
                              for e, a in doc["event_additions"].items()])) if doc.get("event_additions") else ""),
        "ambiguites": table(["Ambiguïté", "Lecture retenue"], [[a["id"], a["reading"]] for a in doc.get("ambiguities") or []]),
        "limites": "\n".join(f"- {x}" for x in doc.get("limits") or []),
        "reserves": table(["Destinataire", "Réserve transmise"], [[t["to"], t["item"]] for t in doc.get("transmitted") or []]),
    }


def replace_blocks(md, blocks):
    for name in BLOCKS:
        pat = re.compile(rf"(<!-- BEGIN:{name} -->\n).*?(<!-- END:{name} -->)", re.S)
        md = pat.sub(lambda m: m[1] + blocks[name] + "\n" + m[2], md)
    return md


def check_md(doc, md):
    f = []
    notes = []
    m = re.match(r"---\n(.*?)\n---\n", md, re.S)
    try:
        head = yaml.safe_load(m[1]) if m else None
    except yaml.YAMLError:
        head = None
    if not isinstance(head, dict):
        return [("X-15", "no YAML header")], notes
    f += schema.validate_legacy_header(head)
    if head.get("task") != doc.get("task") or head.get("verdict") != schema.OPEN \
            or head.get("reviewer") != schema.SCHEMA["reviewer_placeholder"]:
        f.append(("X-15", "header: task of the registry, verdict ouverte and reviewer 'à désigner' expected"))
    for i in head.get("inputs") or []:
        if git("cat-file", "-e", str(i.get("git_blob_or_sha256"))) is None:
            f.append(("X-15", f"header input {i.get('path')}: blob unknown to the repository"))
        elif (git("rev-parse", f"HEAD:{i.get('path')}") or "").strip() != i.get("git_blob_or_sha256"):
            notes.append(f"note: input {i.get('path')} changed since it was read")
    want = render(doc)
    for name in BLOCKS:
        b = re.search(rf"<!-- BEGIN:{name} -->\n(.*?)<!-- END:{name} -->", md, re.S)
        if not b or b[1] != want[name] + "\n":
            f.append(("X-16", f"block {name} differs from the registry (run --write)"))
    if PERSONAL.search(md):
        f.append(("X-13", "personal path or placeholder in the .md"))
    return f, notes


# ---------------------------------------------------------------- invalid cases

def patch(doc, ops):
    doc = json.loads(json.dumps(doc))  # break YAML aliases
    for op in ops:
        parts = str(op.get("set", op.get("del", op.get("append")))).split("/")
        cur = doc
        for i, p in enumerate(parts):
            if isinstance(cur, list):
                p = int(p) if p.isdigit() else next(n for n, x in enumerate(cur) if x.get("id") == p)
            if i == len(parts) - 1:
                if "set" in op:
                    cur[p] = copy.deepcopy(op["value"])
                elif "append" in op:
                    cur[p].append(copy.deepcopy(op["value"]))
                else:
                    del cur[p]
            else:
                cur = cur[p]
    return doc


def self_test(path, ctx):
    out = []
    cases = yaml.safe_load(open(os.path.join(HERE, "invalid-cases.yaml"), encoding="utf-8"))["cases"]
    doc = yaml.safe_load(open(path, encoding="utf-8"))
    md = open(os.path.join(os.path.dirname(path), doc["task"] + ".md"), encoding="utf-8").read()
    for c in cases:
        try:
            if "md_replace" in c:
                old, new = c["md_replace"]
                assert old in md
                got = check_md(doc, md.replace(old, new, 1))[0]
            else:
                got = check_registry(patch(doc, c["patch"]), ctx)
        except (AssertionError, KeyError, IndexError, StopIteration, TypeError) as exc:
            out.append(f"{c['id']}: case could not run ({type(exc).__name__}: {exc})")
            continue
        hit = [m for r, m in got if r == c["expect"] and c["message"] in m]
        if not hit:
            out.append(f"{c['id']}: expected {c['expect']} '{c['message']}', got {sorted({r for r, _ in got})}")
    print(f"invalid cases: {len(cases)}")
    return out


def main(argv):
    write = "--write" in argv
    paths = [a for a in argv if a != "--write"]
    own = not paths
    paths = paths or [os.path.join(HERE, "prop-fra.yaml")]
    ctx = context()
    errors = []
    for path in paths:
        doc = yaml.safe_load(open(path, encoding="utf-8"))
        found = check_registry(doc, ctx)
        mdp = os.path.join(os.path.dirname(os.path.abspath(path)), str(doc.get("task")) + ".md")
        if os.path.exists(mdp):
            md = open(mdp, encoding="utf-8").read()
            if write and not found:
                md = replace_blocks(md, render(doc))
                open(mdp, "w", encoding="utf-8").write(md)
            more, notes = check_md(doc, md)
            found += more
            for n in notes:
                print(n)
        else:
            found.append(("X-15", f"missing {os.path.basename(mdp)}"))
        errors += [f"{os.path.basename(path)}: {r} {m}" for r, m in found]
        cards = doc.get("properties") or []
        print(f"{os.path.basename(path)}: elementary={sum(c.get('kind') == 'elementary' for c in cards)} "
              f"reachability={sum(c.get('kind') == 'reachability' for c in cards)} "
              f"replay_cases={len(doc.get('replay_cases') or [])}")
    if own:
        errors += self_test(paths[0], ctx)
    for e in errors:
        print("ERROR", e)
    print(f"errors: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
