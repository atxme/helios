#!/usr/bin/env python3
"""Check ambiguities.yaml (AUD-05) against the AUD-01 clause index, the sources at the baseline and AUD-05.md.
Run from the repository root: python3 formal/specification/audit/aud-05/check_ambiguities.py"""
import collections, glob, re, subprocess, sys
import yaml

D = "formal/specification/audit/"
CATALOGUE = "docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md"
NATURES = {"terme non défini", "instant ou ordre non fixé", "population ou quantificateur", "observable", "valeur ou unité",
           "portée d'un mode", "comportement sur erreur", "autre"}
SEVERITIES = ["bloquante", "structurante", "locale", "rédactionnelle"]
DISPOSITIONS = ["retenue", "fusionnée", "renvoyée-AUD-04", "renvoyée-AUD-06", "écartée"]
TARGETS = {"AUD-04", "AUD-06"}
errs = []
err = errs.append

base = yaml.safe_load(open("formal/TASK-REGISTRY.yaml", encoding="utf-8"))
baseline = base["baseline_revision"]
tasks = {t["id"] for t in base["tasks"]}
_cache = {}


def show(path):
    if path not in _cache:
        raw = subprocess.run(["git", "show", "%s:%s" % (baseline, path)], capture_output=True, check=True).stdout.decode("utf-8")
        lines = raw.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        _cache[path] = lines
    return _cache[path]


obligations = set()
for line in show(CATALOGUE):
    m = re.match(r"\| ((?:ENR|IDE|FIL|AUT|FRA|CLE|ETAT|VIE|OBS)-\d\d) \|", line)
    if m:
        obligations.add(m.group(1))
if len(obligations) != 51:
    err("catalogue: %d obligations found, expected 51" % len(obligations))

index = {}
for f in sorted(glob.glob(D + "aud-01/clauses-*.yaml")):
    for c in yaml.safe_load(open(f, encoding="utf-8"))["clauses"]:
        index[c["id"]] = c
anchors = {a["id"]: a for a in yaml.safe_load(open(D + "aud-07/anchors.yaml", encoding="utf-8"))}

doc = yaml.safe_load(open(D + "aud-05/ambiguities.yaml", encoding="utf-8"))
if set(doc) != {"task", "batch", "baseline_revision", "repo_sha", "sources", "counts", "ambiguities", "renvois", "questions", "aud03_precise", "trace"}:
    err("top-level keys: %s" % sorted(doc))
if doc.get("baseline_revision") != baseline:
    err("baseline_revision differs from the registry")

# ---------------------------------------------------------------- original entries of the three READMEs
expected = {"A": "README.md", "B": "README-11-15.md", "C": "README-16-22.md"}
found = {}
for part, name in expected.items():
    text = open(D + "aud-01/" + name, encoding="utf-8").read().split("\n")
    start = next(i for i, l in enumerate(text) if l.startswith("## 4."))
    stop = next(i for i, l in enumerate(text) if i > start and l.startswith("## 5."))
    nums = [int(m.group(1)) for l in text[start:stop] for m in [re.match(r"^(\d+)\. ", l)] if m]
    if len(nums) != len(set(nums)):
        err("%s: duplicate point numbers in section 4" % name)
    found[part] = set(nums)
    if found[part] != set(range(1, max(nums) + 1)):
        err("%s: point numbers are not contiguous: missing %s" % (name, sorted(set(range(1, max(nums) + 1)) - found[part])))
origin_total = sum(len(v) for v in found.values())
all_ids = {"IDX-%s-%02d" % (p, n) for p, v in found.items() for n in v}

# ---------------------------------------------------------------- ambiguities
amb_ids, readings_total, stmt_kinds = set(), 0, collections.Counter()
by_sev, by_nat, by_q = collections.Counter(), collections.Counter(), collections.Counter()
new_ct = 0
question_ids = {q["id"] for q in doc["questions"]}
for a in doc["ambiguities"]:
    w = a.get("id", "?")
    if not re.match(r"^AMB-\d\d$", w):
        err("%s: malformed id" % w)
    if w in amb_ids:
        err("%s: duplicate id" % w)
    amb_ids.add(w)
    for k in ("title", "nature", "severity", "question", "question_status", "origin_kind", "statements", "readings", "effects", "obligations", "lots"):
        if k not in a or a[k] in (None, "", []):
            if not (k in ("obligations", "lots") and k in a):
                err("%s: missing or empty %s" % (w, k))
    if a.get("nature") not in NATURES:
        err("%s: bad nature %r" % (w, a.get("nature")))
    if a.get("severity") not in SEVERITIES:
        err("%s: bad severity %r" % (w, a.get("severity")))
    if a.get("question") not in question_ids:
        err("%s: unknown question %r" % (w, a.get("question")))
    if a.get("question_status") not in ("existante", "proposée"):
        err("%s: bad question_status" % w)
    if a.get("origin_kind") not in ("index", "nouvelle"):
        err("%s: bad origin_kind" % w)
    if a.get("origin_kind") == "index" and not a.get("index_entries"):
        err("%s: origin_kind index without index_entries" % w)
    if a.get("origin_kind") == "nouvelle":
        new_ct += 1
        if a.get("index_entries"):
            err("%s: nouvelle with index_entries" % w)
    for e in a.get("index_entries", []):
        if e not in all_ids:
            err("%s: index entry %s not in the READMEs" % (w, e))
    if len(a.get("readings", [])) < 2:
        err("%s: fewer than two readings" % w)
    rids = [r.get("id") for r in a.get("readings", [])]
    if len(set(rids)) != len(rids):
        err("%s: duplicate reading ids" % w)
    for r in a.get("readings", []):
        if not str(r.get("text", "")).strip():
            err("%s: empty reading %s" % (w, r.get("id")))
        readings_total += 1
    for o in a.get("obligations", []):
        if o not in obligations:
            err("%s: unknown obligation %s" % (w, o))
    for lot in a.get("lots", []):
        if lot not in tasks:
            err("%s: unknown lot %s" % (w, lot))
    for s in a.get("statements", []):
        kind = "clause" if "clause" in s else "anchor" if "anchor" in s else "direct"
        stmt_kinds[kind] += 1
        if s.get("source_sha") != baseline[:8]:
            err("%s: statement source_sha %r is not %s" % (w, s.get("source_sha"), baseline[:8]))
        if kind == "clause":
            c = index.get(s["clause"])
            if not c:
                err("%s: clause %s not in the AUD-01 index" % (w, s["clause"]))
            elif s["lines"] != c["lines"] or s["quote"] != c["quote"]:
                err("%s: statement for %s differs from the index entry" % (w, s["clause"]))
        if kind == "anchor":
            an = anchors.get(s["anchor"])
            if not an or s["lines"] != an["lines"] or s["quote"] != an["quote"]:
                err("%s: anchor %s unknown or different from aud-07/anchors.yaml" % (w, s.get("anchor")))
        lines = show(s["file"])
        lo, hi = s["lines"]
        if not (1 <= lo <= hi <= len(lines)):
            err("%s: lines %s out of bounds in %s (%d lines)" % (w, s["lines"], s["file"], len(lines)))
        elif not any(s["quote"] in lines[i - 1] for i in range(lo, hi + 1)):
            err("%s: quote not found in %s lines %d-%d: %r" % (w, s["file"], lo, hi, s["quote"][:50]))
    by_sev[a.get("severity")] += 1
    by_nat[a.get("nature")] += 1
    by_q[a.get("question")] += 1

# questions
for q in doc["questions"]:
    refs = q.get("ambiguities", [])
    for r in refs:
        if r not in amb_ids:
            err("%s: unknown ambiguity %s" % (q["id"], r))
    got = sorted(a["id"] for a in doc["ambiguities"] if a["question"] == q["id"])
    if sorted(refs) != got:
        err("%s: ambiguity list differs from the entries" % q["id"])
    if q["status"] == "proposée" and (not refs or not q.get("scope") or not q.get("concerned")):
        err("%s: proposed question needs ambiguities, scope and concerned" % q["id"])
    if q["status"] == "existante" and not re.match(r"^Q-0[1-9]$", q["id"]):
        err("%s: existing question outside Q-01..Q-09" % q["id"])
    if q["status"] == "proposée" and re.match(r"^Q-0[1-9]$", q["id"]):
        err("%s: proposed question reuses an existing id" % q["id"])
if len(question_ids) != len(doc["questions"]):
    err("duplicate question ids")

# renvois
ren_ids = set()
for r in doc["renvois"]:
    if not re.match(r"^REN-\d\d$", r["id"]) or r["id"] in ren_ids:
        err("%s: bad or duplicate renvoi id" % r["id"])
    ren_ids.add(r["id"])
    if r["target"] not in TARGETS:
        err("%s: bad target %r" % (r["id"], r["target"]))
    if not (r.get("statements") or r["origin"]):
        err("%s: no statement and no origin" % r["id"])
    for s in r.get("statements", []):
        if "clause" in s and s["clause"] not in index:
            err("%s: clause %s not in the index" % (r["id"], s["clause"]))
        lines = show(s["file"])
        lo, hi = s["lines"]
        if not (1 <= lo <= hi <= len(lines)) or not any(s["quote"] in lines[i - 1] for i in range(lo, hi + 1)):
            err("%s: statement not found at %s %s" % (r["id"], s["file"], s["lines"]))

# AUD-03 table
if len(doc["aud03_precise"]) != 24:
    err("aud03_precise has %d obligations, expected 24" % len(doc["aud03_precise"]))
for o, refs in doc["aud03_precise"].items():
    if o not in obligations:
        err("aud03_precise: unknown obligation %s" % o)
    if not refs or any(r not in amb_ids for r in refs):
        err("aud03_precise %s: empty or unknown ambiguity" % o)

# trace
tr_ids, disp = set(), collections.Counter()
covered_by_amb = collections.defaultdict(set)
for a in doc["ambiguities"]:
    for e in a.get("index_entries", []):
        covered_by_amb[e].add(a["id"])
for t in doc["trace"]:
    e = t["id"]
    if e in tr_ids:
        err("%s: duplicate trace entry" % e)
    tr_ids.add(e)
    d = t.get("disposition")
    disp[d] += 1
    if d not in DISPOSITIONS:
        err("%s: bad disposition %r" % (e, d))
        continue
    if not t.get("label"):
        err("%s: empty label" % e)
    if d in ("retenue", "fusionnée") and not t["ambiguities"] and not t.get("merged_into"):
        err("%s: %s without target ambiguity" % (e, d))
    for r in t.get("ambiguities", []) + t.get("merged_into", []):
        if r not in amb_ids:
            err("%s: unknown ambiguity %s" % (e, r))
    if sorted(t.get("ambiguities", [])) != sorted(covered_by_amb.get(e, [])):
        err("%s: trace ambiguities differ from the index_entries of the entries" % e)
    if d.startswith("renvoyée"):
        if t.get("renvoi") not in ren_ids:
            err("%s: unknown renvoi %r" % (e, t.get("renvoi")))
        elif next(r for r in doc["renvois"] if r["id"] == t["renvoi"])["target"] != "AUD-0" + d[-1]:
            err("%s: renvoi target does not match the disposition" % e)
    if d == "écartée" and not t.get("motif"):
        err("%s: écartée without motif" % e)
    for r in t.get("also_renvoi", []):
        if r not in ren_ids:
            err("%s: unknown also_renvoi %s" % (e, r))
if tr_ids != all_ids:
    err("trace entries differ from the README entries: missing %s, extra %s" % (sorted(all_ids - tr_ids)[:5], sorted(tr_ids - all_ids)[:5]))
if origin_total != len(doc["trace"]):
    err("trace has %d entries, the READMEs have %d" % (len(doc["trace"]), origin_total))
for rr in doc["renvois"]:
    for o in rr["origin"]:
        if o.startswith("IDX-") and o not in all_ids:
            err("%s: unknown origin %s" % (rr["id"], o))

# ---------------------------------------------------------------- counts against the document and AUD-05.md
c = doc["counts"]
if c["ambiguities"] != len(doc["ambiguities"]) or c["severity"] != {s: by_sev.get(s, 0) for s in SEVERITIES}:
    err("counts block of the YAML differs from the entries")
if c["dispositions"] != {d: disp.get(d, 0) for d in DISPOSITIONS}:
    err("dispositions in counts differ from the trace")
if c["new_vs_index"] != new_ct:
    err("new_vs_index differs from the entries")
ren_ct = collections.Counter(r["target"] for r in doc["renvois"])
n_new_q = sum(1 for q in doc["questions"] if q["status"] == "proposée")
md = open(D + "aud-05/AUD-05.md", encoding="utf-8").read()
cut = md.find("## 11. Sortie de")
body = md if cut < 0 else md[:cut]
want = [
    ("ambiguïtés : %d" % len(doc["ambiguities"])),
    ("gravité bloquante : %d ; structurante : %d ; locale : %d ; rédactionnelle : %d" % tuple(by_sev.get(s, 0) for s in SEVERITIES)),
    ("entrées d'origine : %d (README.md %d, README-11-15.md %d, README-16-22.md %d)" % (origin_total, len(found["A"]), len(found["B"]), len(found["C"]))),
    ("dispositions : retenue %d ; fusionnée %d ; renvoyée-AUD-04 %d ; renvoyée-AUD-06 %d ; écartée %d" % tuple(disp.get(d, 0) for d in DISPOSITIONS)),
    ("nouvelles par rapport à l'index : %d" % new_ct),
    ("renvois : AUD-04 %d ; AUD-06 %d" % (ren_ct.get("AUD-04", 0), ren_ct.get("AUD-06", 0))),
    ("questions nouvelles proposées : %d" % n_new_q),
]
consistent = True
for w in want:
    if "- " + w not in body:
        err("AUD-05.md does not contain the count line: %s" % w)
        consistent = False
for a in doc["ambiguities"]:
    if "### %s · " % a["id"] not in body:
        err("AUD-05.md has no section for %s" % a["id"])
        consistent = False
for t in doc["trace"]:
    if "| %s |" % t["id"] not in body:
        err("AUD-05.md trace table lacks %s" % t["id"])
        consistent = False

print("ambiguities: %d (readings: %d)" % (len(doc["ambiguities"]), readings_total))
print("by severity: " + ", ".join("%s=%d" % (s, by_sev.get(s, 0)) for s in SEVERITIES))
print("by nature: " + ", ".join("%s=%d" % (n, by_nat[n]) for n in sorted(by_nat)))
print("by question: " + ", ".join("%s=%d" % (q, by_q[q]) for q in sorted(by_q)))
print("origin entries parsed from the READMEs: A=%d B=%d C=%d total=%d" % (len(found["A"]), len(found["B"]), len(found["C"]), origin_total))
print("trace dispositions: " + ", ".join("%s=%d" % (d, disp.get(d, 0)) for d in DISPOSITIONS))
print("new relative to the index: %d" % new_ct)
print("statements checked: clause=%d anchor=%d direct=%d" % (stmt_kinds["clause"], stmt_kinds["anchor"], stmt_kinds["direct"]))
print("renvois: AUD-04=%d AUD-06=%d" % (ren_ct.get("AUD-04", 0), ren_ct.get("AUD-06", 0)))
print("proposed questions: %d" % n_new_q)
print("aud-03 obligations to clarify mapped: %d" % len(doc["aud03_precise"]))
print("counts consistent with AUD-05.md: %s" % ("yes" if consistent else "no"))
for e in errs:
    print("ERROR", e)
print("errors: %d" % len(errs))
sys.exit(1 if errs else 0)
