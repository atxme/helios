#!/usr/bin/env python3
"""Check conflicts.yaml (AUD-04) against the clause index, the sources and AUD-04.md (run from the repository root)."""
import collections, glob, re, subprocess, sys
import yaml

D = "formal/specification/audit/"
OUT = D + "aud-04/"
SRC = {
    "contract": "docs/specification/NEGOCIATION-DE-CLE-V5.md",
    "adr": "docs/adr/ADR-005-NEGOCIATION-DE-CLE.md",
    "rotation": "docs/specification/ROTATION-CERTIFICATS.md",
    "catalogue": "docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md",
}
TYPES = {"valeur divergente", "ordre", "population", "condition", "contradiction logique", "conflit entre sources"}
STATUS = {"réelle", "apparente", "incertaine"}
WEIGHT = {"haute", "moyenne", "faible"}
TARGET = {"AUD-05", "AUD-06"}
FORBIDDEN = re.compile(r"\b(%s)\b" % "|".join(["TO" + "DO", "FIX" + "ME", "T" + "BD", "X" * 3, "HA" + "CK"]))
COUNT_KEYS = ("entries", "réelle", "apparente", "incertaine", "new", "referrals", "statements", "triage points")
DISP = {"contradiction", "renvoi AUD-05", "renvoi AUD-06", "écartée"}
errs = []
err = errs.append

base = yaml.safe_load(open("formal/TASK-REGISTRY.yaml", encoding="utf-8"))["baseline_revision"]


def show(path):
    raw = subprocess.run(["git", "show", "%s:%s" % (base, path)], capture_output=True, check=True).stdout
    return raw.decode("utf-8").split("\n")


text = {k: show(p) for k, p in SRC.items()}
nlines = {k: len(v) - (1 if v[-1] == "" else 0) for k, v in text.items()}

idx = {}
for f in sorted(glob.glob(D + "aud-01/clauses-*.yaml")):
    for c in yaml.safe_load(open(f, encoding="utf-8"))["clauses"]:
        idx[c["id"]] = c

dec = {x["id"]: x for x in yaml.safe_load(open(D + "aud-02/decisions.yaml", encoding="utf-8"))["decisions"]}
anc = {x["id"]: x for x in yaml.safe_load(open(D + "aud-07/anchors.yaml", encoding="utf-8"))}

cat = text["catalogue"]
oblig = set()
for l in cat:
    m = re.match(r"\| ((?:ENR|IDE|FIL|AUT|FRA|CLE|ETAT|VIE|OBS)-\d\d) \|", l)
    if m:
        oblig.add(m.group(1))
if len(oblig) != 51:
    err("catalogue: %d obligations found, expected 51" % len(oblig))

questions = set(re.findall(r"^\| (Q-\d\d) \|", open("formal/governance/OPEN-QUESTIONS.md", encoding="utf-8").read(), re.M))
lots = {t["id"] for t in yaml.safe_load(open("formal/TASK-REGISTRY.yaml", encoding="utf-8"))["tasks"]}

doc = yaml.safe_load(open(OUT + "conflicts.yaml", encoding="utf-8"))
if doc.get("baseline_revision") != base:
    err("baseline_revision %r differs from the registry baseline %r" % (doc.get("baseline_revision"), base))
conflicts = doc["conflicts"]
refs = doc["referrals"]

seen = set()
stat = collections.Counter()
ntype = collections.Counter()
nstatements = 0
nnew = 0
for n, c in enumerate(conflicts, 1):
    cid = c.get("id", "?")
    if cid in seen:
        err("%s: duplicate id" % cid)
    seen.add(cid)
    if cid != "CT-%02d" % n:
        err("%s: id out of sequence, expected CT-%02d" % (cid, n))
    for k in ("title", "topic", "type", "status", "justification", "statements", "precedence", "options",
              "origin", "is_new", "modeling_weight", "reading", "decides"):
        if k not in c:
            err("%s: missing field %s" % (cid, k))
    if c.get("type") not in TYPES:
        err("%s: bad type %r" % (cid, c.get("type")))
    if c.get("status") not in STATUS:
        err("%s: bad status %r" % (cid, c.get("status")))
    if c.get("modeling_weight") not in WEIGHT:
        err("%s: bad modeling_weight %r" % (cid, c.get("modeling_weight")))
    if not isinstance(c.get("is_new"), bool):
        err("%s: is_new must be a boolean" % cid)
    if not c.get("origin"):
        err("%s: empty origin" % cid)
    if isinstance(c.get("is_new"), bool) and c["is_new"] != str(c.get("origin", "")).startswith("nouvelle"):
        err("%s: is_new must be true exactly when origin starts with 'nouvelle'" % cid)
    stat[c.get("status")] += 1
    ntype[c.get("type")] += 1
    nnew += 1 if c.get("is_new") else 0
    if c.get("status") == "apparente" and not c.get("reading"):
        err("%s: an apparent entry needs the reading that dissolves it" % cid)
    if c.get("status") == "incertaine" and not c.get("decides"):
        err("%s: an uncertain entry needs what would decide it" % cid)
    sts = c.get("statements") or []
    if len(sts) < 2:
        err("%s: fewer than two statements" % cid)
    for s in sts:
        nstatements += 1
        src = s.get("source")
        if src not in SRC:
            err("%s: bad source %r" % (cid, src))
            continue
        if s.get("file") != SRC[src]:
            err("%s: file %r does not match source %s" % (cid, s.get("file"), src))
        if s.get("sha") != base:
            err("%s: statement sha %r is not the baseline" % (cid, s.get("sha")))
        a, b = s["lines"]
        if not (1 <= a <= b <= nlines[src]):
            err("%s: lines %s outside %s (1-%d)" % (cid, s["lines"], src, nlines[src]))
            continue
        q = s.get("quote", "")
        if len(q) < 12:
            err("%s: quote too short: %r" % (cid, q))
        if not any(q in l for l in text[src][a - 1:b]):
            err("%s: quote not found on a single line of %s:%d-%d: %r" % (cid, src, a, b, q[:60]))
        cl = s.get("clause")
        if src == "contract":
            if cl not in idx:
                err("%s: clause %r not in the AUD-01 index" % (cid, cl))
            else:
                lo, hi = idx[cl]["lines"]
                if hi < a or lo > b:
                    err("%s: clause %s lines %s do not overlap the cited %s" % (cid, cl, idx[cl]["lines"], s["lines"]))
        elif cl != "n/a":
            err("%s: clause must be n/a for source %s" % (cid, src))
        rf = s.get("ref", "")
        if src == "adr" and rf:
            if rf not in dec:
                err("%s: ADR decision %r not in AUD-02" % (cid, rf))
            else:
                lo, hi = dec[rf]["adr_lines"]
                if hi < a or lo > b:
                    err("%s: decision %s lines %s do not overlap the cited %s" % (cid, rf, dec[rf]["adr_lines"], s["lines"]))
        if src == "rotation" and rf:
            if rf not in anc:
                err("%s: anchor %r not in AUD-07" % (cid, rf))
            else:
                lo, hi = anc[rf]["lines"]
                if hi < a or lo > b:
                    err("%s: anchor %s lines %s do not overlap the cited %s" % (cid, rf, anc[rf]["lines"], s["lines"]))
        if src == "catalogue" and rf in oblig:
            if not any(l.startswith("| %s |" % rf) for l in text["catalogue"][a - 1:b]):
                err("%s: obligation row %s not within the cited catalogue lines" % (cid, rf))
    opts = c.get("options") or []
    if len(opts) < 2:
        err("%s: fewer than two options" % cid)
    oids = [o.get("id") for o in opts]
    if len(set(oids)) != len(oids):
        err("%s: duplicate option ids" % cid)
    for o in opts:
        if not o.get("text"):
            err("%s: option %s without text" % (cid, o.get("id")))
        cons = o.get("consequences") or {}
        for o2 in cons.get("obligations", []):
            if o2 not in oblig:
                err("%s: unknown obligation %s" % (cid, o2))
        for q2 in cons.get("questions", []):
            if q2 not in questions:
                err("%s: unknown question %s" % (cid, q2))
        for l2 in cons.get("lots", []):
            if l2 not in lots:
                err("%s: unknown lot %s" % (cid, l2))
        for k in ("obligations", "questions", "lots"):
            if k not in cons:
                err("%s: option %s lacks consequences.%s" % (cid, o.get("id"), k))

rseen = set()
for r in refs:
    if r["id"] in rseen:
        err("%s: duplicate referral id" % r["id"])
    rseen.add(r["id"])
    if r["target"] not in TARGET:
        err("%s: bad target %r" % (r["id"], r["target"]))
    if r["clause"] not in idx:
        err("%s: clause %r not in the AUD-01 index" % (r["id"], r["clause"]))
    if not r.get("note"):
        err("%s: empty note" % r["id"])
    if r.get("origin") not in ("triage", "recherche", "AUD-03", "AUD-07"):
        err("%s: bad origin %r" % (r["id"], r.get("origin")))
    if r.get("origin") == "triage" and not r.get("points"):
        err("%s: a triage referral must list its triage points" % r["id"])

# triage of the 138 points of the three AUD-01 READMEs
tri = doc["triage"]
expected = (["B03-%02d" % i for i in range(1, 33)] + ["B04a-%02d" % i for i in range(1, 39)]
            + ["B04b-%02d" % i for i in range(1, 69)])
got = [x["point"] for x in tri]
if got != expected:
    err("triage: points are not exactly B03-01..32, B04a-01..38, B04b-01..68 in order")
tdisp = collections.Counter()
for x in tri:
    tdisp[x["disposition"]] += 1
    if x["disposition"] not in DISP:
        err("%s: bad disposition %r" % (x["point"], x["disposition"]))
    for r in x["refs"]:
        if r not in seen and r not in rseen:
            err("%s: unknown reference %s" % (x["point"], r))
    if x["disposition"] == "contradiction" and not any(r.startswith("CT-") for r in x["refs"]):
        err("%s: a contradiction point must cite a CT entry" % x["point"])
    if x["disposition"] == "écartée" and not x["note"]:
        err("%s: a discarded point needs its reason" % x["point"])
    if x["disposition"] == "renvoi AUD-05" and not x["note"]:
        err("%s: a referral point needs a note" % x["point"])

for r in refs:
    for pt in r.get("points", []):
        if pt not in got:
            err("%s: unknown triage point %s" % (r["id"], pt))

# a point attached to an entry must share a clause with it, or be listed as exempt
README = {"B03": D + "aud-01/README.md", "B04a": D + "aud-01/README-11-15.md", "B04b": D + "aud-01/README-16-22.md"}
CLAUSE = re.compile(r"C-(?:P|00|\d\d(?:\.\d)?)-\d+")
ptext = {}
for key, path in README.items():
    body = open(path, encoding="utf-8").read()
    sec = re.search(r"^## 4\..*?(?=^## 5\.)", body, re.M | re.S).group(0)
    cur = None
    for line in sec.split("\n"):
        m = re.match(r"(\d+)\. ", line)
        if m:
            cur = "%s-%02d" % (key, int(m.group(1)))
            ptext[cur] = ""
        if cur:
            ptext[cur] += line + "\n"
cl_of = {c["id"]: {s["clause"] for s in c["statements"] if s["clause"] != "n/a"} for c in conflicts}
EXEMPT = {  # attached by object, not by clause identifier (reviewed by hand against the source lines)
    "B03-18": "CT-54 cites the summary rows and the release; the point cites the signed-field clauses of section 8",
    "B03-29": "CT-26 compares the contract anchor rule with the rotation specification, not the clauses C-03.4-19 and -20",
    "B04a-31": "CT-22 and CT-26 cite the preamble and section 18, the point cites the rotation clauses",
}
for x in tri:
    if x["disposition"] != "contradiction":
        continue
    cts = [r for r in x["refs"] if r.startswith("CT-")]
    pc = set(CLAUSE.findall(ptext.get(x["point"], "")))
    cc = set().union(*[cl_of.get(r, set()) for r in cts]) if cts else set()
    if not (pc & cc) and x["point"] not in EXEMPT:
        err("%s: shares no clause with %s (point cites %s)" % (x["point"], ",".join(cts), sorted(pc)[:6]))

# consistency with AUD-04.md
actual = {"entries": len(conflicts), "réelle": stat["réelle"], "apparente": stat["apparente"],
          "incertaine": stat["incertaine"], "new": nnew, "referrals": len(refs), "statements": nstatements, "triage points": len(tri)}
md = open(OUT + "AUD-04.md", encoding="utf-8").read()
for k in COUNT_KEYS:
    m = re.search(r"^%s: (\d+)$" % re.escape(k), md, re.M)
    if not m:
        err("AUD-04.md: count line '%s: N' missing" % k)
    elif int(m.group(1)) != actual[k]:
        err("AUD-04.md: %s is %s, conflicts.yaml has %d" % (k, m.group(1), actual[k]))
for cid in seen:
    if "### %s " % cid not in md and "#### %s " % cid not in md:
        err("AUD-04.md: no heading for %s" % cid)

for f in glob.glob(OUT + "*"):
    t = open(f, encoding="utf-8").read()
    for i, l in enumerate(t.split("\n"), 1):
        if FORBIDDEN.search(l) and not f.endswith("check_conflicts.py"):
            err("%s:%d: forbidden marker" % (f, i))

print("entries: %d ; statements: %d ; referrals: %d" % (len(conflicts), nstatements, len(refs)))
print("status counts:", dict(sorted(stat.items())))
print("type counts:", dict(sorted(ntype.items())))
print("new w.r.t. earlier deliverables:", nnew)
print("triage of the AUD-01 points:", len(tri), dict(sorted(tdisp.items())))
print("errors: %d" % len(errs))
for e in errs:
    print("ERROR", e)
sys.exit(1 if errs else 0)
