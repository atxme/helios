#!/usr/bin/env python3
"""Validate a PROP property registry beyond PROP-SCHEMA, and keep its .md in step.

    python3 -I formal/properties/prop-fra/check_props.py                 # this lot + invalid cases
    python3 -I formal/properties/prop-fra/check_props.py <registry.yaml>...  # any PROP lot
    python3 -I formal/properties/prop-fra/check_props.py --write [...]   # regenerate the .md blocks first

The .md is <directory of the registry>/<task>.md. Lot fields expected on top of the schema:
top level `obligations`, `coverage`, `replay_cases` (may be absent), `revisions`, `ambiguities`,
`limits`, `transmitted`, `proposed_hypotheses` (may be absent, rule X-27); per property `antecedent`, `refutation`, `mutation`, `carriers`, and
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
BLOCKS = ["conventions", "couverture", "proprietes", "rejeux", "profils", "revisions", "ambiguites", "limites", "reserves"]


_GIT = {}


def git(*args):
    if args not in _GIT:
        _GIT[args] = _git(*args)
    return _GIT[args]


def _git(*args):
    p = subprocess.run(["git", "-C", ROOT, *args], capture_output=True, text=True)
    return p.stdout if p.returncode == 0 else None


def context():
    ref = schema.load_reference(ROOT)
    cat = open(os.path.join(ROOT, schema.SCHEMA["sources"]["catalogue"]), encoding="utf-8").read()
    texts = {m[1]: m[2].strip() for m in re.finditer(r"^\| ([A-Z]+-\d\d) \| (.*?) \| [^|]+ \| [^|]+ \|$", cat, re.M)}
    mt = yaml.safe_load(open(os.path.join(ROOT, "formal/properties/prop-schema/mutation-lot.yaml"), encoding="utf-8"))
    evs = yaml.safe_load(open(os.path.join(ROOT, "formal/specification/reference/spec-events/events.yaml"), encoding="utf-8"))["events"]
    adv = yaml.safe_load(open(os.path.join(ROOT, "formal/specification/reference/spec-adversary/adversary.yaml"), encoding="utf-8"))
    return {"params": {e["id"]: list(e["params"]) for e in evs}, "actors": {e["id"]: e.get("actor") for e in evs}, "profiles": set(adv["core_profiles"]["names"]),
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

    cards = {c.get("id"): c for c in doc.get("properties") or []}
    ref = _check_proposed(err, doc, cards, ref)
    f.extend(schema.validate_property_registry(doc, ref))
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
            function_only = pid in ((doc.get("conventions") or {}).get("exempt") or {}) and not events
            if not function_only and (not ant or not set(ant) <= set(events)):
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
    exempt = (doc.get("conventions") or {}).get("exempt") or {}
    # an exempted function property carries no event: the schema's requirement of formal.events does not apply to it
    f[:] = [(r, m) for r, m in f if not (r == "C-02" and m.split(":")[0] in exempt and "formal.events" in m and not (cards.get(m.split(":")[0], {}).get("formal") or {}).get("events"))]
    _check_replays(err, doc, cards, ref)
    _check_arguments(err, doc, cards, ctx)
    _check_adversary(err, doc, cards, ctx)
    _check_conventions(err, doc, cards, ctx)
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


def _restates(statement, citing):
    """True when a proposed hypothesis is, word for word, what a card citing it states: its statement, its conclusion or its summary."""
    flat = lambda x: " ".join("".join(ch for ch in str(x or "").casefold() if ch not in ".,;:!?…«»\"'()").split())
    text = flat(statement)
    for c in citing:
        full = flat((c.get("formal") or {}).get("statement"))
        parts = {full, flat(full.split("⇒", 1)[1]) if "⇒" in full else full, flat(c.get("summary"))} - {""}
        if any(x in text for x in parts):
            return True
    return False


def _check_proposed(err, doc, cards, ref):
    """X-27: a hypothesis that hypotheses.yaml does not hold may be cited by a card only when the registry proposes it:
    state 'proposée', a statement, an owner task other than the lot itself that receives it in `transmitted`, the exact list of the
    cards citing it, each declaring that it conditions the result, and a reason why it is not circular. A statement that repeats word
    for word (case, punctuation and spacing set aside) the statement, the conclusion or the summary of a card citing it is refused;
    beyond that, a single conjunct or a rewording included, the content is not judged (SG-7).
    Returns the reference with the well-formed proposals added to the known hypotheses; any other unknown one stays refused (C-07)."""
    known, ok = set(ref["hyp"]), set()
    for h in doc.get("proposed_hypotheses") or []:
        hid = h.get("id") if isinstance(h, dict) else None
        if not hid or hid in known or hid in ok:
            err("X-27", f"proposed hypothesis {hid!r}: identifier missing, repeated or already in hypotheses.yaml")
            continue
        citing = sorted(pid for pid, c in cards.items() if any(isinstance(x, dict) and x.get("id") == hid for x in c.get("hypotheses") or []))
        sent = any(t.get("to") == h.get("owner") and hid in str(t.get("item", "")) for t in doc.get("transmitted") or [])
        entries = [x for c in cards.values() for x in c.get("hypotheses") or [] if isinstance(x, dict) and x.get("id") == hid]
        if h.get("state") != "proposée" or not str(h.get("statement", "")).strip() or not sent:  # X-14 requires the receiver to be a task
            err("X-27", f"proposed hypothesis {hid}: state 'proposée', a statement and an owner task that receives it in transmitted are required")
        elif h.get("owner") == doc.get("task"):
            err("X-27", f"proposed hypothesis {hid}: the owner must be another task than the one proposing it")
        elif any(x.get("conditions_result") is not True for x in entries):
            err("X-27", f"proposed hypothesis {hid}: a card citing it must declare conditions_result true")
        elif not str(h.get("circularity", "")).strip() or _restates(h.get("statement"), [cards[pid] for pid in citing]):
            err("X-27", f"proposed hypothesis {hid}: say why it is not circular; its statement may not repeat the statement, the conclusion or the summary of a card citing it")
        elif not citing or sorted(h.get("properties") or []) != citing:
            err("X-27", f"proposed hypothesis {hid}: properties must list exactly the cards citing it ({citing})")
        else:
            ok.add(hid)
    return {**ref, "hyp": known | ok} if ok else ref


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
    Applies to every registry: one that declares no event_additions uses the parameters of events.yaml as they are."""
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
    Applies to every registry; a reachability names every profile of the properties citing it."""
    items = list(cards.items()) + [(r.get("id"), r) for r in doc.get("replay_cases") or []]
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


# ---------------------------------------------------------------- statement evaluator (X-23 to X-25)
# A small finite evaluator: statements of the registry are parsed and evaluated on a finite trace (ordered list of events).
TOKEN = re.compile(r"\s*(?:(\d+)|([^\W\d][\w']*)|(⇒|⇔|∧|∨|¬|∀|∃|∄|≠|≤|≥|∈|[=<>(),;.@|+\-]))")


class Unbound(Exception):
    pass


def tokenize(text):
    out, pos = [], 0
    text = text.rstrip()
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise ValueError(f"cannot read {text[pos:pos + 20]!r}")
        pos = m.end()
        out.append(("num", int(m[1])) if m[1] else ("id", m[2]) if m[2] else ("sym", m[3]))
    return out


class Parser:
    def __init__(self, text, events):
        self.t, self.i, self.events = tokenize(text), 0, events
        self.quantified = set()
        self.instants = set()

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def eat(self, sym=None):
        tok = self.peek()
        if tok[0] is None or (sym is not None and tok[1] != sym):
            raise ValueError(f"expected {sym!r} near token {self.i}")
        self.i += 1
        return tok

    def is_sym(self, *syms):
        return self.peek()[0] == "sym" and self.peek()[1] in syms

    def parse(self):
        f = self.formula()
        if self.i != len(self.t):
            raise ValueError("trailing tokens")
        return f

    def formula(self):
        if self.is_sym("∀", "∃", "∄"):
            kind = self.eat()[1]
            names = []
            while True:
                names.append(self.eat()[1])
                if self.is_sym(","):
                    self.eat()
                    continue
                break
            self.eat(".")
            self.quantified |= set(names)
            return (kind, tuple(names), self.formula())
        left = self.disj()
        if self.is_sym("⇒"):
            self.eat()
            return ("imp", left, self.formula())
        return left

    def disj(self):
        items = [self.conj()]
        while self.is_sym("∨"):
            self.eat()
            items.append(self.conj())
        return items[0] if len(items) == 1 else ("or", items)

    def conj(self):
        items = [self.unary()]
        while self.is_sym("∧"):
            self.eat()
            items.append(self.unary())
        return items[0] if len(items) == 1 else ("and", items)

    def unary(self):
        if self.is_sym("¬"):
            self.eat()
            return ("not", self.unary())
        if self.is_sym("∀", "∃", "∄"):
            return self.formula()
        if self.is_sym("("):
            self.eat()
            f = self.formula()
            self.eat(")")
            return f
        left = self.expr()
        if self.is_sym("=", "≠", "<", "≤", ">", "≥"):
            op = self.eat()[1]
            return ("cmp", op, left, self.expr())
        return left

    def expr(self):
        left = self.primary()
        while self.is_sym("+", "-"):
            op = self.eat()[1]
            left = ("arith", op, left, self.primary())
        return left

    def primary(self):
        tok = self.peek()
        if tok[0] == "num":
            self.eat()
            if self.peek() == ("id", "s"):
                self.eat()
            return ("num", tok[1])
        if self.is_sym("|"):
            self.eat()
            e = self.expr()
            self.eat("|")
            return ("abs", e)
        if tok[0] == "id":
            self.eat()
            if self.is_sym("("):
                self.eat("(")
                args = []
                while not self.is_sym(")"):
                    args.append(self.expr())
                    if self.is_sym(",", ";"):
                        self.eat()
                self.eat(")")
                if tok[1] in self.events:
                    inst = None
                    if self.is_sym("@"):
                        self.eat()
                        inst = self.eat()[1]
                        self.instants.add(inst)
                    return ("ev", tok[1], tuple(args), inst)
                return ("fn", tok[1], tuple(args))
            return ("id", tok[1])
        raise ValueError(f"unexpected token {tok}")


def parse_statement(text, events):
    p = Parser(text, events)
    f = p.parse()
    return f, p.quantified, p.instants


def eval_text(card):
    s = str(card["formal"]["statement"])
    if s.startswith("(∀ ts,now ∈ u64"):
        s = s[s.index(") ∧ (") + 4:]
    return s


def parse_event_line(line, events, params):
    """'Name(a,b;c) tau=3 wall=1000 same=1' -> dict; same=1 puts the event at the instant of the line above."""
    m = re.match(r"^\s*([A-Z][A-Za-z]+)\((.*)\)((?:\s+\w+=\d+)*)\s*$", line)
    if not m or m[1] not in events:
        raise ValueError(f"not an event line: {line!r}")
    args, depth, cur = [], 0, ""
    for ch in m[2]:
        if ch in "([":
            depth += 1
        if ch in ")]":
            depth -= 1
        if ch in ",;" and depth == 0:
            args.append(cur.strip())
            cur = ""
        else:
            cur += ch
    args.append(cur.strip())
    args = [int(a) if a.isdigit() else a for a in args]
    attrs = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", m[3])}
    return {"name": m[1], "args": args, "attrs": attrs}


class Trace:
    def __init__(self, lines, facts, events, params):
        self.ev = [parse_event_line(x, events, params) for x in lines]
        self.facts = facts or {}
        self.honest = set(self.facts.get("honest") or [])
        self.fmap = self.facts.get("functions") or {}
        self.preds = {n: {tuple(a) for a in v} for n, v in (self.facts.get("predicates") or {}).items()}
        syms = set()
        for v in self.preds.values():
            syms |= {a for t in v for a in t if isinstance(a, str)}
        for e in self.ev:
            syms |= {a for a in e["args"] if isinstance(a, str) and a != "_"}
        for m in self.fmap.values():
            syms |= {k for k in m if isinstance(k, str)} | {v for v in m.values() if isinstance(v, str)}
        self.syms = sorted(syms)
        self.nums = sorted({a for e in self.ev for a in e["args"] if isinstance(a, int)})
        base = self.facts.get("wall_base", 1000000)
        for k, e in enumerate(self.ev):
            e["tau"] = e["attrs"].get("tau", k)
            e["wall"] = e["attrs"].get("wall", base + e["tau"])
            e["at"] = k
            if e["attrs"].get("same"):
                if k == 0:
                    raise ValueError("same=1 on the first line")
                e.update({f: self.ev[k - 1][f] for f in ("at", "tau", "wall")})


class Evaluator:
    def __init__(self, trace, quantified, instants, literals, predicates=()):
        self.tr, self.vars, self.instants, self.literals = trace, set(quantified), set(instants), set(literals)
        self.predicates = set(predicates)
        self.steps = 0
        self.fired = 0

    # -- terms
    def val(self, t, env):
        k = t[0]
        if k == "num":
            return t[1]
        if k == "id":
            n = t[1]
            if n in env:
                return env[n]
            if n in self.vars:
                raise Unbound(n)
            return n
        if k == "abs":
            return abs(self.val(t[1], env))
        if k == "arith":
            a, b = self.val(t[2], env), self.val(t[3], env)
            return a + b if t[1] == "+" else a - b
        if k == "fn":
            name, args = t[1], [self.val(a, env) for a in t[2]]
            if name == "τ":
                return self.tr.ev[args[0]]["tau"]
            if name == "wall":
                return self.tr.ev[args[0]]["wall"]
            if name == "fresh":
                return args[0] != 0 and abs(args[0] - args[1]) <= 30
            if name in self.predicates:
                return tuple(args) in self.tr.preds.get(name, set())
            if name in self.tr.fmap:
                key = args[0] if len(args) == 1 else "|".join(map(str, args))
                return self.tr.fmap[name].get(key, f"?{name}({key})")
            return f"{name}({','.join(map(str, args))})"
        if k == "ev":
            return self.holds(t, env)
        raise ValueError(f"term {t}")

    def free(self, f, bound=frozenset()):
        k = f[0]
        if k == "id":
            return {f[1]} - set(bound) if f[1] in self.vars else set()
        if k == "num":
            return set()
        if k in ("∀", "∃", "∄"):
            return self.free(f[2], set(bound) | set(f[1]))
        if k in ("and", "or"):
            return set().union(*[self.free(x, bound) for x in f[1]])
        if k == "imp":
            return self.free(f[2], bound) - self.free(f[1], bound)
        if k == "not":
            return self.free(f[1], bound)
        if k == "cmp":
            return self.free(f[2], bound) | self.free(f[3], bound)
        if k in ("abs",):
            return self.free(f[1], bound)
        if k == "arith":
            return self.free(f[2], bound) | self.free(f[3], bound)
        if k in ("fn", "ev"):
            out = set().union(*[self.free(a, bound) for a in f[2]]) if f[2] else set()
            if k == "ev" and f[3] in self.vars and f[3] not in bound:
                out.add(f[3])
            return out
        return set()

    @staticmethod
    def flat(f):
        return [y for x in f[1] for y in Evaluator.flat(x)] if f[0] == "and" else [f]

    def domain(self, v):
        return range(len(self.tr.ev)) if v in self.instants else self.tr.syms + self.tr.nums

    # -- atoms
    def matches(self, f, env):
        _, name, args, inst = f
        for e in self.tr.ev:
            idx = e["at"]
            if e["name"] != name or len(e["args"]) != len(args):
                continue
            new = dict(env)
            ok = True
            if inst is not None:
                if inst in new:
                    ok = new[inst] == idx
                else:
                    new[inst] = idx
            for pat, got in zip(args, e["args"]):
                if not ok:
                    break
                if pat == ("id", "_"):
                    continue
                if pat[0] == "id" and pat[1] in self.vars:
                    if pat[1] in new:
                        ok = new[pat[1]] == got
                    else:
                        new[pat[1]] = got
                else:
                    ok = self.val(pat, new) == got
            if ok:
                yield new

    def _unify(self, pat, got, env):
        if pat[0] == "id" and pat[1] in self.vars:
            if pat[1] in env:
                return env[pat[1]] == got
            env[pat[1]] = got
            return True
        if self.free(pat) - set(env):
            raise Unbound("predicate argument")
        return self.val(pat, env) == got

    def solve(self, cs, env):
        self.steps += 1
        if self.steps > 2_000_000:
            raise RuntimeError("evaluation too large")
        if not cs:
            yield env
            return
        for k, c in enumerate(cs):
            if c[0] == "and":
                yield from self.solve(self.flat(c) + cs[:k] + cs[k + 1:], env)
                return
        for k, c in enumerate(cs):
            if c[0] == "ev":
                rest = cs[:k] + cs[k + 1:]
                for e2 in self.matches(c, env):
                    yield from self.solve(rest, e2)
                return
        for k, c in enumerate(cs):
            if c[0] == "fn" and c[1] in self.predicates and self.free(c) - set(env):
                # a declared predicate binds its free variables from the true tuples of the trace
                for tup in sorted(self.tr.preds.get(c[1], set()), key=str):
                    new = dict(env)
                    if len(tup) == len(c[2]) and all(self._unify(p, v, new) for p, v in zip(c[2], tup)):
                        yield from self.solve(cs[:k] + cs[k + 1:], new)
                return
        for k, c in enumerate(cs):
            if not self.free(c) - set(env):
                if self.holds(c, env):
                    yield from self.solve(cs[:k] + cs[k + 1:], env)
                return
        for k, c in enumerate(cs):
            if c[0] == "cmp" and c[1] == "=":
                for a, b in ((c[2], c[3]), (c[3], c[2])):
                    if a[0] == "id" and a[1] in self.vars and a[1] not in env and not self.free(b) - set(env):
                        yield from self.solve(cs[:k] + cs[k + 1:], {**env, a[1]: self.val(b, env)})
                        return
        for k, c in enumerate(cs):
            if c[0] == "or":
                for d in c[1]:
                    yield from self.solve(self.flat(d) + cs[:k] + cs[k + 1:], env)
                return
            if c[0] == "∃":
                yield from self.solve(self.flat(c[2]) + cs[:k] + cs[k + 1:], {x: y for x, y in env.items() if x not in c[1]})
                return
        v = sorted(self.free(cs[0]) - set(env))[0]
        for x in self.domain(v):
            yield from self.solve(cs, {**env, v: x})

    def holds(self, f, env):
        k = f[0]
        if k == "ev":
            return any(True for _ in self.matches(f, env))
        if k == "fn" and f[1] == "honnete":
            return self.val(f[2][0], env) in self.tr.honest
        if k == "and":
            return any(True for _ in self.solve(self.flat(f), env))
        if k == "or":
            return any(self.holds(x, env) for x in f[1])
        if k == "not":
            return not self.holds(f[1], env)
        if k == "imp":
            ok = True
            for e2 in self.solve(self.flat(f[1]), env):
                self.fired += 1
                ok = ok and self.holds(f[2], e2)
            return ok
        if k == "cmp":
            a, b = self.val(f[2], env), self.val(f[3], env)
            return {"=": a == b, "≠": a != b, "<": a < b, "≤": a <= b, ">": a > b, "≥": a >= b}[f[1]]
        if k == "∃":
            return any(True for _ in self.solve(self.flat(f[2]), {x: y for x, y in env.items() if x not in f[1]}))
        if k == "∄":
            return not any(True for _ in self.solve(self.flat(f[2]), {x: y for x, y in env.items() if x not in f[1]}))
        if k == "∀":
            return self.holds(f[2], {x: y for x, y in env.items() if x not in f[1]})
        if k in ("fn", "id", "num", "abs", "arith"):
            return bool(self.val(f, env))
        raise ValueError(f"formula {f}")


def eval_card_on_trace(card, trace, ctx, literals):
    f, quantified, instants = parse_statement(eval_text(card), ctx["params"])
    free = set(ctx.get("free_variables") or [])
    return Evaluator(trace, quantified | free, instants, literals).holds(f, {})


def norm_text(x):
    return re.sub(r"\s+", " ", x.replace("`", "")).strip()


_DOCS = {}
LAST_MATRIX = {}
EVAL_CACHE = {}


def document_text(path):
    if path not in _DOCS:
        full = os.path.join(ROOT, path)
        _DOCS[path] = norm_text(open(full, encoding="utf-8").read()) if os.path.exists(full) else None
    return _DOCS[path]


def render_trace(lines):
    return " ; ".join(f"{i + 1}. {x}" for i, x in enumerate(lines))


def _children(f):
    """Sub-nodes of a parsed node: a tagged node skips its tag, a bare tuple of arguments keeps its first element."""
    return f[1:] if f and isinstance(f[0], str) else f


def _identifiers(f, acc):
    if isinstance(f, tuple):
        if f and f[0] == "id":
            acc["ids"].add(f[1])
        elif f and f[0] == "fn":
            acc["fns"].add(f[1])
        for x in _children(f):
            _identifiers(x, acc)
    elif isinstance(f, (list,)):
        for x in f:
            _identifiers(x, acc)
    return acc


def _events_of(f, out):
    if isinstance(f, tuple):
        if f and f[0] == "ev":
            out.add(f[1])
        for x in _children(f):
            _events_of(x, out)
    elif isinstance(f, list):
        for x in f:
            _events_of(x, out)
    return out


def _stage_args(f, acc):
    if isinstance(f, tuple):
        if f and f[0] == "ev" and f[1] == "RequestRejected" and len(f[2]) > 1:
            acc.append(f[2][1])
        for x in _children(f):
            _stage_args(x, acc)
    elif isinstance(f, list):
        for x in f:
            _stage_args(x, acc)
    return acc


def _check_conventions(err, doc, cards, ctx):
    """X-19 to X-25. Apply to every registry: `conventions` is required."""
    cv = doc.get("conventions")
    if not isinstance(cv, dict):
        err("X-19", "conventions is required: honnete, stages, functions, literals (X-19 to X-25 apply to every PROP registry)")
        return None
    params = ctx["params"]
    exempt = cv.get("exempt") or {}
    predicates = set(cv.get("predicates") or [])
    for pid, reason in exempt.items():
        c = cards.get(pid) or {}
        if c.get("kind") != "elementary" or not str(reason).strip() or (c.get("formal") or {}).get("events"):
            err("X-26", f"conventions.exempt: {pid} must be an elementary property without events, with a reason")
    cards = {k: v for k, v in cards.items() if k not in exempt}
    h = cv.get("honnete") or {}
    orion = sorted(e for e, a in ctx["actors"].items() if a == "Orion")
    if h.get("predicate") != "honnete(p)" or sorted(h.get("orion_events") or []) != orion \
            or not h.get("excluded_profiles") or set(h["excluded_profiles"]) & set(h.get("kept_profiles") or []) \
            or set(h["excluded_profiles"]) | set(h.get("kept_profiles") or []) != ctx["profiles"] \
            or not str(h.get("meaning", "")).strip():
        err("X-19", "conventions.honnete needs the predicate honnete(p), a meaning, the Orion events of events.yaml and excluded and kept profiles that partition the core profiles of adversary.yaml")
    stages = {}
    for st in cv.get("stages") or []:
        dtext = document_text(str((st.get("source") or {}).get("document", "")))
        quote = norm_text(str(st.get("quote", "")))
        if st.get("id") in stages or not quote or dtext is None or quote not in dtext:
            err("X-20", f"stage {st.get('id')}: identifier repeated or quote not found word for word in its document")
        stages[st.get("id")] = st
    if not stages:
        err("X-20", "conventions.stages is empty")
    literals = set(cv.get("literals") or []) | set(stages)
    functions = set(cv.get("functions") or []) | predicates
    free = set(cv.get("free_variables") or [])
    ast = {}
    for pid, c in cards.items():
        text = eval_text(c)
        try:
            f, quantified, instants = parse_statement(text, params)
        except (ValueError, IndexError) as exc:
            err("X-24", f"{pid}: statement cannot be parsed by the evaluator ({exc})")
            continue
        ast[pid] = (f, quantified, instants)
        used = _events_of(f, set())
        ids = _identifiers(f, {"ids": set(), "fns": set()})
        stray = {i for i in ids["ids"] if i not in quantified and i not in free and i not in literals and i != "_" and i not in instants}
        if stray:
            err("X-21", f"{pid}: identifiers neither quantified nor declared in conventions.literals: {sorted(stray)}")
        if ids["fns"] - functions - {"honnete"}:
            err("X-21", f"{pid}: functions not declared in conventions.functions: {sorted(ids['fns'] - functions - {'honnete'})}")
        for a in _stage_args(f, []):
            if not (a[0] == "id" and (a[1] in quantified or a[1] in stages)):
                err("X-20", f"{pid}: refusal stage {a[1] if a[0] == 'id' else a} is outside the closed list of conventions.stages")
        if used & set(orion):
            top = f
            while top[0] in ("∀", "∃", "∄"):
                top = top[2]
            guarded = "honnete(" in text or (top[0] == "imp" and _events_of(top[1], set()) & set(orion))
            if not guarded:
                err("X-19", f"{pid}: the statement requires an Orion event and is not restricted to honnete(p)")
    # contract quotations
    for pid, c in cards.items():
        ns = c.get("normative_spec") or {}
        clause = str(ns.get("clause", ""))
        if clause.startswith("paraphrase : "):
            continue
        dtext = document_text(str(ns.get("document", "")))
        if dtext is None or norm_text(clause) not in dtext:
            err("X-22", f"{pid}: clause is neither marked 'paraphrase : ' nor found word for word in {ns.get('document')}")
    # traces
    traces = []
    for pid, c in cards.items():
        fm = c.get("formal") or {}
        if c.get("kind") != "reachability":
            continue
        lines = fm.get("trace")
        if not isinstance(lines, list) or not lines:
            err("X-23", f"{pid}: formal.trace must be an ordered list of events with their arguments")
            continue
        traces.append((pid, lines, fm.get("trace_facts"), None, None, c.get("adversary", {}).get("profiles") or []))
        if str(fm.get("nominal_trace", "")) != render_trace(lines):
            err("X-23", f"{pid}: nominal_trace is not the rendering of formal.trace")
    for pt in doc.get("profile_traces") or []:
        traces.append((pt.get("id"), pt.get("trace") or [], pt.get("trace_facts"), pt.get("targets") or [], pt.get("profiles") or [], pt.get("profiles") or []))
    result = {}
    tobj = {}
    fired = {}
    for tid, lines, facts, targets, tprof, _ in traces:
        try:
            tr = Trace(lines, facts, params, params)
        except (ValueError, KeyError) as exc:
            err("X-23", f"{tid}: trace line unreadable ({exc})")
            continue
        for e in tr.ev:
            ad = (doc.get("event_additions") or {}).get(e["name"])
            ad = ad if isinstance(ad, dict) else {}
            want = len(params[e["name"]]) - len(ad.get("dropped") or []) + len(ad.get("added") or [])
            if len(e["args"]) != want:
                err("X-23", f"{tid}: {e['name']} has {len(e['args'])} arguments, {want} expected")
            if e["name"] == "RequestRejected" and len(e["args"]) > 1 and e["args"][1] not in stages:
                err("X-20", f"{tid}: refusal stage {e['args'][1]} is outside the closed list of conventions.stages")
        tobj[tid] = tr
        row = {}
        for pid, c in cards.items():
            if pid not in ast:
                continue
            if tid in cards:
                if c.get("kind") == "reachability" and pid != tid:
                    continue
            else:
                if pid not in targets:
                    continue
            f, quantified, instants = ast[pid]
            try:
                key = (tuple(lines), json.dumps(facts, sort_keys=True), eval_text(c), tuple(sorted(free)), tuple(sorted(predicates)))
                if key not in EVAL_CACHE:
                    evl = Evaluator(tr, quantified | free, instants, literals, predicates)
                    EVAL_CACHE[key] = (evl.holds(f, {}), evl.fired)
                ok, fired[(tid, pid)] = EVAL_CACHE[key]
            except (Unbound, ValueError, RuntimeError, KeyError, IndexError, TypeError) as exc:
                err("X-24", f"{tid}: {pid} cannot be evaluated ({type(exc).__name__}: {exc})")
                continue
            row[pid] = ok
            if tid in cards and pid == tid and not ok:
                err("X-24", f"{tid}: its own statement is false on its own trace")
            elif pid != tid and not ok:
                err("X-24", f"{tid}: {pid} is false on this trace")
        result[tid] = row
    LAST_MATRIX.clear()
    LAST_MATRIX.update({"rows": result, "fired": fired})
    # profile coverage: each (property, profile) has a trace, and one of them reaches the antecedent
    pts = doc.get("profile_traces") or []
    never = cv.get("never_reached") or {}
    for pid, c in cards.items():
        if c.get("kind") != "elementary":
            continue
        pp = set((c.get("adversary") or {}).get("profiles") or [])
        for prof in pp:
            if not any(pid in (pt.get("targets") or []) and prof in (pt.get("profiles") or []) and set(pt.get("profiles") or []) <= pp for pt in pts):
                err("X-25", f"{pid}: no profile trace for {prof} (a trace naming only profiles of the property, targeting it)")
            elif pid in ast and pid not in never and not any(pid in (pt.get("targets") or []) and prof in (pt.get("profiles") or [])
                                                             and fired.get((pt.get("id"), pid), 0) > 0 for pt in pts):
                err("X-25", f"{pid}: no profile trace reaches its antecedent for {prof}")
    for pid, reason in never.items():
        st = " ".join(str(((cards.get(pid) or {}).get("formal") or {}).get("statement", "")).split())
        if (cards.get(pid) or {}).get("kind") != "elementary" or not str(reason).strip() or not st.endswith("⇒ 0 = 1") \
                or any(n > 0 for (_, p), n in fired.items() if p == pid):
            err("X-25", f"conventions.never_reached: {pid} must be an elementary property whose conclusion is 0 = 1 and whose antecedent no trace reaches, with a reason")
    for pt in pts:
        for t in pt.get("targets") or []:
            if (cards.get(t) or {}).get("kind") != "elementary" or not set(pt.get("profiles") or []) <= set((cards[t].get("adversary") or {}).get("profiles") or []):
                err("X-25", f"{pt.get('id')}: target {t} is not a property declaring all the profiles of the trace")
    return result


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
    cv = doc.get("conventions") or {}
    conv = ""
    if cv:
        h = cv["honnete"]
        conv = "\n".join([f"- `{h['predicate']}` : {h['meaning']}",
                          f"- Profils exclus (p n'est pas honnête) : {', '.join(h['excluded_profiles'])}.",
                          f"- Profils conservés (p reste honnête) : {', '.join(h['kept_profiles'])}.",
                          f"- Événements d'Orion : {', '.join(h['orion_events'])}.",
                          f"- Variable libre déclarée : {', '.join(cv.get('free_variables') or [])}. Fonctions de modèle : {', '.join(cv.get('functions') or [])}.",
                          f"- Constantes littérales admises : {', '.join(cv.get('literals') or [])}."]
                         + ([f"- Prédicats de modèle (vrais seulement pour les tuples donnés par la trace) : {', '.join(cv['predicates'])}."] if cv.get("predicates") else [])
                         + ([f"- Propriétés de fonction exemptées des règles X-19 à X-25 : " + " ; ".join(f"{k} ({v})" for k, v in cv["exempt"].items()) + "."] if cv.get("exempt") else [])
                         + ["",
                          table(["Étage de refus", "Source", "Citation du contrat"],
                                [[st["id"], st["source"]["section"], st["quote"]] for st in cv.get("stages") or []])])
    prof = table(["Trace", "Profils", "Propriétés visées", "Résumé", "Événements"],
                 [[pt["id"], ", ".join(pt["profiles"]), ", ".join(pt["targets"]), pt["summary"], render_trace(pt["trace"])]
                  for pt in doc.get("profile_traces") or []]) if doc.get("profile_traces") else ""
    return {
        "conventions": conv, "profils": prof,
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
    paths = [a for a in argv if not a.startswith("--")]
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
    if "--matrix" in argv and LAST_MATRIX:
        pids = sorted({p for r in LAST_MATRIX["rows"].values() for p in r})
        print("trace\t" + "\t".join(pids))
        for tid, row in LAST_MATRIX["rows"].items():
            print(tid + "\t" + "\t".join(("." if p not in row else "F" if not row[p] else "ok" if LAST_MATRIX["fired"].get((tid, p)) else "vac") for p in pids))
    if own:
        errors += self_test(paths[0], ctx)
    for e in errors:
        print("ERROR", e)
    print(f"errors: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
