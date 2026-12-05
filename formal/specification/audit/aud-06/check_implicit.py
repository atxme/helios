#!/usr/bin/env python3
"""Check implicit.yaml (AUD-06) against the clause index, the catalogue, the baseline contract and AUD-06.md.

Run from the repository root:
    python3 formal/specification/audit/aud-06/check_implicit.py
The script reads the contract and the catalogue at the baseline revision (git show), the clause index,
the audit files and the registry from the working tree, and AUD-04 at the commit that delivered it.
It checks mechanical facts only: it does not judge necessity, wording or completeness of the entries.
"""
import collections
import glob
import random
import re
import subprocess
import sys

import yaml

D = "formal/specification/audit/"
OUT = D + "aud-06/"
CONTRACT = "docs/specification/NEGOCIATION-DE-CLE-V5.md"
CATALOGUE = "docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md"
AUD04_REV = "cc603eae"
AUD04_PATH = D + "aud-04/AUD-04.md"

STATUSES = ["nécessaire", "plausible", "à confirmer"]
FAMILIES = ["third-party", "state-invariant", "storage", "atomicity", "delivery", "mutual-exclusion",
            "restart-cancel", "clock", "resource-bound", "operator", "crypto-composition"]
COMPONENTS = ["wireguard", "tls", "quic", "astra", "tpm", "os-network", "os-storage", "n/a"]
OVERLAP_LEVELS = ["none", "partial"]
PROPOSED = ["hypothese", "propriete", "ifc", "limite"]
DEP_KINDS = ["obligation", "claim", "scenario"]
DIS_KINDS = ["not-necessary", "written", "covered-by-hyp", "covered-by-obligation", "aud04",
             "rotation-spec", "implementation-detail"]
DISPOSITIONS = ["retenu", "fusionné", "écarté"]
AUD02_DISPOSITIONS = ["retained", "written", "not-carried", "aud04", "catalogue"]
ENTRY_KEYS = ["id", "title", "statement", "family", "component", "depends_on", "necessity", "presupposed_by",
              "status", "status_reason", "scenario", "not_excluded_by", "non_circularity", "overlap", "rust",
              "proposed", "tasks"]
HEADER_KEYS = ["task", "batch", "repo_sha", "inputs", "tool", "command", "bounds", "verdict", "limits",
               "reviewer", "artifacts"]

errs = []


def err(msg):
    errs.append(msg)


def git_show(rev, path):
    return subprocess.run(["git", "show", "%s:%s" % (rev, path)], capture_output=True, check=True).stdout.decode("utf-8")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


doc = yaml.safe_load(read(OUT + "implicit.yaml"))
base = doc["baseline_revision"]
if base != yaml.safe_load(read("formal/TASK-REGISTRY.yaml"))["baseline_revision"]:
    err("baseline_revision differs from the registry")
contract = git_show(base, CONTRACT).split("\n")
if contract and contract[-1] == "":
    contract.pop()
N = len(contract)
catalogue_text = git_show(base, CATALOGUE)

# Catalogue identifiers.
cat_ids = {"obligation": set(), "scenario": set(), "hyp": set()}
for ln in catalogue_text.split("\n"):
    m = re.match(r"\| ((?:ENR|IDE|FIL|AUT|FRA|CLE|ETAT|VIE|OBS)-\d\d) \|", ln)
    if m:
        cat_ids["obligation"].add(m.group(1))
    m = re.match(r"\| (MEN-\d\d) \|", ln)
    if m:
        cat_ids["scenario"].add(m.group(1))
    m = re.match(r"\| (HYP-\d\d) \|", ln)
    if m:
        cat_ids["hyp"].add(m.group(1))
if (len(cat_ids["obligation"]), len(cat_ids["scenario"]), len(cat_ids["hyp"])) != (51, 30, 20):
    err("catalogue: expected 51 obligations, 30 scenarios, 20 hypotheses, got %s" % [len(v) for v in cat_ids.values()])

# Clause index.
index = {}
for f in sorted(glob.glob(D + "aud-01/clauses-*.yaml")):
    for c in yaml.safe_load(read(f))["clauses"]:
        index[c["id"]] = c

questions = set(re.findall(r"\| (Q-\d\d) \|", read("formal/governance/OPEN-QUESTIONS.md")))
decisions_text = read("formal/governance/DECISIONS.md")
registry_tasks = {t["id"] for t in yaml.safe_load(read("formal/TASK-REGISTRY.yaml"))["tasks"]}
aud08_text = read(D + "aud-08/AUD-08-gateway.md") + read(D + "aud-08/AUD-08-orion.md")
aud08_ids = set(re.findall(r"\*\*(D-\d\d)", aud08_text))
aud03_text = read(D + "aud-03/AUD-03.md")
aud03_ids = set(re.findall(r"\*\*((?:K|L)-\d\d)", aud03_text))
aud07_text = read(D + "aud-07/AUD-07.md")
aud07_ids = set(re.findall(r"\| (P\d\d) \|", aud07_text)) | set(re.findall(r"\| (E-\d\d) \|", aud07_text))
notions_ids = set(re.findall(r"\*\*(G\d+b?)\*\*", read("formal/models/composition/cmp-01/NOTIONS.md")))
decisions02 = yaml.safe_load(read(D + "aud-02/decisions.yaml"))["decisions"]
aud02_unclear = {e["id"] for e in decisions02 if e["status_v5"] == "unclear"}
aud02_all = {e["id"] for e in decisions02}

entries = doc["entries"]
ids = [e["id"] for e in entries]
if len(ids) != len(set(ids)):
    err("duplicate entry ids")
for i in ids:
    if not re.match(r"^IMP-\d\d$", i):
        err("%s: malformed id" % i)
if ids != sorted(ids):
    err("entries are not sorted by id")
dis_ids = [x["id"] for x in doc["dismissed"]]
if len(dis_ids) != len(set(dis_ids)):
    err("duplicate dismissed ids")
targets = set(ids) | set(dis_ids)


def check_ref(ref, where):
    """Accept a catalogue identifier of any kind or a Q identifier."""
    if ref in cat_ids["obligation"] or ref in cat_ids["scenario"] or ref in cat_ids["hyp"] or ref in questions:
        return
    err("%s: unknown reference %s" % (where, ref))


for e in entries:
    w = e.get("id", "?")
    for k in ENTRY_KEYS:
        if k not in e or e[k] in (None, "", []) and k not in ("rust",):
            err("%s: missing or empty field %s" % (w, k))
    if e.get("family") not in FAMILIES:
        err("%s: bad family %r" % (w, e.get("family")))
    if e.get("component") not in COMPONENTS:
        err("%s: bad component %r" % (w, e.get("component")))
    if e.get("status") not in STATUSES:
        err("%s: bad status %r" % (w, e.get("status")))
    if e.get("status") == "nécessaire":
        for k in ("scenario", "not_excluded_by"):
            if len(str(e.get(k, "")).strip()) < 60:
                err("%s: status nécessaire needs a concrete %s" % (w, k))
    ov = e.get("overlap", {})
    if ov.get("level") not in OVERLAP_LEVELS:
        err("%s: bad overlap level" % w)
    for k in ("hyp", "q", "residual", "note"):
        if k not in ov:
            err("%s: overlap lacks %s" % (w, k))
    if ov.get("level") == "partial" and not (ov.get("hyp") or ov.get("q") or ov.get("residual")):
        err("%s: partial overlap names no HYP, Q or residual hypothesis" % w)
    if ov.get("level") == "none" and (ov.get("hyp") or ov.get("q") or ov.get("residual")):
        err("%s: overlap none but HYP, Q or residual listed" % w)
    for h in ov.get("hyp", []):
        if h not in cat_ids["hyp"]:
            err("%s: unknown HYP %s" % (w, h))
    for q in ov.get("q", []):
        if q not in questions:
            err("%s: unknown question %s" % (w, q))
    for r in ov.get("residual", []):
        if r not in decisions_text:
            err("%s: residual hypothesis %s not found in DECISIONS.md" % (w, r))
    if e.get("proposed", {}).get("kind") not in PROPOSED or not e.get("proposed", {}).get("note"):
        err("%s: bad proposed" % w)
    for t in e.get("tasks", []):
        if t not in registry_tasks:
            err("%s: unknown registry task %s" % (w, t))
    rust = e.get("rust", {})
    if not rust.get("note") or "aud08" not in rust:
        err("%s: rust needs aud08 and note" % w)
    for d_id in rust.get("aud08", []):
        if d_id not in aud08_ids:
            err("%s: unknown AUD-08 gap %s" % (w, d_id))
    if not e.get("depends_on"):
        err("%s: no dependent property" % w)
    for dep in e.get("depends_on", []):
        if dep.get("kind") not in DEP_KINDS:
            err("%s: bad dependency kind %r" % (w, dep.get("kind")))
            continue
        if dep["kind"] == "claim":
            c = index.get(dep["ref"])
            if not c or not c["section"].startswith("17."):
                err("%s: claim %s is not a section 17 clause of the index" % (w, dep["ref"]))
        else:
            if dep["ref"] not in cat_ids[dep["kind"]]:
                err("%s: unknown %s %s" % (w, dep["kind"], dep["ref"]))
    if not e.get("presupposed_by"):
        err("%s: no presupposing statement" % w)
    for c in e.get("presupposed_by", []):
        cid = c.get("clause")
        cl = index.get(cid)
        if not cl:
            err("%s: unknown clause %s" % (w, cid))
            continue
        if c.get("file") != CONTRACT:
            err("%s: %s cites file %r" % (w, cid, c.get("file")))
        if not base.startswith(str(c.get("sha"))) or len(str(c.get("sha"))) < 8:
            err("%s: %s cites sha %r, not a prefix of the baseline" % (w, cid, c.get("sha")))
        a, b = (c.get("lines") or [0, 0])[:2]
        if not (1 <= a <= b <= N):
            err("%s: %s lines %s out of bounds (1..%d)" % (w, cid, c.get("lines"), N))
            continue
        quote = c.get("quote", "")
        if len(quote) < 15 or not any(quote in contract[n - 1] for n in range(a, b + 1)):
            err("%s: %s quote not found verbatim on lines %d-%d" % (w, cid, a, b))
        if not (cl["lines"][0] <= b and a <= cl["lines"][1]):
            err("%s: %s cited lines %d-%d do not overlap the clause lines %s" % (w, cid, a, b, cl["lines"]))
        if not (cl["lines"][0] <= a <= cl["lines"][1] or any(
                quote in contract[n - 1] and cl["lines"][0] <= n <= cl["lines"][1] for n in range(a, b + 1))):
            err("%s: %s quote lies outside the clause lines %s" % (w, cid, cl["lines"]))

# Clues.
clues = doc["clues"]
if sorted(clues) != sorted(ids):
    err("clues: keys differ from entry ids")
for k, cl in clues.items():
    for x in cl.get("aud03", []):
        if not (x in aud03_ids or re.match(r"^lacune-(\d|aléa)$", x)):
            err("clues %s: unknown AUD-03 reference %s" % (k, x))
    for x in cl.get("aud07", []):
        if x not in aud07_ids:
            err("clues %s: unknown AUD-07 reference %s" % (k, x))
    for x in cl.get("notions", []):
        if x not in notions_ids:
            err("clues %s: unknown CMP-01 gap %s" % (k, x))
    for x in cl.get("aud02", []):
        if x not in aud02_all:
            err("clues %s: unknown AUD-02 decision %s" % (k, x))

# Dismissed.
for x in doc["dismissed"]:
    if x.get("reason_kind") not in DIS_KINDS or len(str(x.get("reason", ""))) < 40 or not x.get("subject"):
        err("%s: bad dismissed entry" % x.get("id"))
    for r in x.get("refs", []):
        check_ref(r, x["id"])

# AUD-04 referrals: eight returns of section 4 and the fifteen points of section 5 routed to AUD-06.
aud04 = git_show(AUD04_REV, AUD04_PATH).split("\n")
rn_expected = {m.group(1) for ln in aud04 for m in [re.match(r"\| (RN-\d\d) \| AUD-06 \|", ln)] if m}
pt_expected = {m.group(1) for ln in aud04 for m in [re.match(r"\| (B0[34][ab]?-\d\d) \| renvoi AUD-06 \|", ln)] if m}
got = {x["id"] for x in doc["aud04_referrals"]}
if len(got) != len(doc["aud04_referrals"]):
    err("aud04_referrals: duplicate ids")
if rn_expected != {i for i in got if i.startswith("RN-")}:
    err("aud04_referrals: RN set differs from AUD-04 section 4: %s" % sorted(rn_expected ^ got))
if pt_expected != {i for i in got if not i.startswith("RN-")}:
    err("aud04_referrals: point set differs from AUD-04 section 5: %s" % sorted(pt_expected ^ got))
for x in doc["aud04_referrals"]:
    if x.get("disposition") not in DISPOSITIONS or x.get("target") not in targets or not x.get("reason"):
        err("aud04_referrals %s: bad disposition or target" % x.get("id"))
    if x.get("disposition") in ("retenu", "fusionné") and not str(x.get("target")).startswith("IMP-"):
        err("aud04_referrals %s: retained or merged must target an IMP entry" % x.get("id"))
    if x.get("disposition") == "écarté" and not str(x.get("target")).startswith("DIS-"):
        err("aud04_referrals %s: dismissed must target a DIS entry" % x.get("id"))

# AUD-07 section 4: the points whose value is "non spécifié".
ns_expected = set()
for ln in aud07_text.split("\n"):
    m = re.match(r"\| (P\d\d) \|", ln)
    if m and ln.split(" | ")[3].startswith("non spécifié"):
        ns_expected.add(m.group(1))
got07 = {x["id"] for x in doc["aud07_points"]}
if ns_expected != got07:
    err("aud07_points: differs from AUD-07 section 4 non-specified points: %s" % sorted(ns_expected ^ got07))
for x in doc["aud07_points"]:
    if x.get("disposition") not in DISPOSITIONS or x.get("target") not in targets:
        err("aud07_points %s: bad disposition or target" % x.get("id"))

# CMP-01 gaps G1..G13.
got_g = {x["id"] for x in doc["notions_gaps"]}
if not {"G%d" % i for i in range(1, 14)} <= got_g or not got_g <= notions_ids:
    err("notions_gaps: must cover G1..G13 and only known gaps: %s" % sorted(got_g))
for x in doc["notions_gaps"]:
    if x.get("disposition") not in DISPOSITIONS:
        err("notions_gaps %s: bad disposition" % x.get("id"))
    t = x.get("target", "")
    if t not in targets and t not in cat_ids["hyp"]:
        err("notions_gaps %s: unknown target %s" % (x.get("id"), t))

# AUD-03 gaps 1..8.
if sorted(x["id"] for x in doc["aud03_gaps"]) != list(range(1, 9)):
    err("aud03_gaps: must cover the eight main gaps")
for x in doc["aud03_gaps"]:
    if x.get("disposition") not in DISPOSITIONS or x.get("target") not in targets:
        err("aud03_gaps %s: bad disposition or target" % x.get("id"))

# AUD-02 unclear dispositions: each of the 79 appears exactly once.
seen = collections.Counter(i for g in doc["aud02_unclear"] for i in g["ids"])
if set(seen) != aud02_unclear or any(v != 1 for v in seen.values()):
    err("aud02_unclear: ids differ from the 79 unclear decisions: %s" % sorted(set(seen) ^ aud02_unclear))
for g in doc["aud02_unclear"]:
    if g.get("disposition") not in AUD02_DISPOSITIONS:
        err("aud02_unclear: bad disposition %r" % g.get("disposition"))
    if g["disposition"] == "retained" and g.get("target") not in ids:
        err("aud02_unclear: retained group targets %r" % g.get("target"))

# Self-check sample.
sc = doc.get("selfcheck", {})
if sc:
    pool = sorted(ids)
    if sc.get("sample") != random.Random(sc.get("seed")).sample(pool, sc.get("size")) or sc.get("size", 0) < 10:
        err("selfcheck: the recorded sample is not reproducible from seed %r" % sc.get("seed"))
    if not sc.get("result"):
        err("selfcheck: result missing")
else:
    err("selfcheck: block missing")

# Statistics, printed as "key: value" lines and compared with AUD-06.md.
by_status = collections.Counter(e["status"] for e in entries)
by_family = collections.Counter(e["family"] for e in entries)
hyp_names = collections.Counter(h for e in entries for h in e["overlap"]["hyp"])
lines = ["entries: %d" % len(entries)]
lines += ["status %s: %d" % (s, by_status.get(s, 0)) for s in STATUSES]
lines += ["family %s: %d" % (f, by_family.get(f, 0)) for f in FAMILIES]
lines += ["overlap with HYP (entries): %d" % sum(1 for e in entries if e["overlap"]["hyp"]),
          "overlap with HYP (distinct): %d" % len(hyp_names),
          "overlap with Q (entries): %d" % sum(1 for e in entries if e["overlap"]["q"]),
          "overlap with residual hypothesis (entries): %d" % sum(1 for e in entries if e["overlap"]["residual"]),
          "overlap none: %d" % sum(1 for e in entries if e["overlap"]["level"] == "none"),
          "citations: %d" % sum(len(e["presupposed_by"]) for e in entries),
          "dismissed candidates: %d" % len(doc["dismissed"]),
          "AUD-04 referrals: %d (retenu %d, fusionné %d, écarté %d)" % (
              len(doc["aud04_referrals"]),
              *[sum(1 for x in doc["aud04_referrals"] if x["disposition"] == d) for d in DISPOSITIONS]),
          "AUD-07 points: %d" % len(doc["aud07_points"]),
          "CMP-01 gaps: %d" % len(doc["notions_gaps"]),
          "AUD-02 unclear: %d" % len(aud02_unclear)]

md = read(OUT + "AUD-06.md")
block = None
for m in re.finditer(r"```text\n(.*?)\n```", md, re.S):
    if m.group(1).startswith("entries: "):
        block = m.group(1).split("\n")
        break
if block is None:
    err("AUD-06.md: statistics block not found")
else:
    if block != lines:
        err("AUD-06.md: statistics block differs from the computed counts: %s" % sorted(set(block) ^ set(lines)))
for i in ids + dis_ids:
    if i not in md:
        err("AUD-06.md does not mention %s" % i)

# AUD-06.md header.
header = yaml.safe_load(md.split("---\n", 2)[1]) if md.startswith("---\n") else None
if not header:
    err("AUD-06.md: YAML header missing")
else:
    for k in HEADER_KEYS:
        if k not in header or header[k] in (None, ""):
            err("AUD-06.md header: field %s missing or empty" % k)
    if header.get("verdict") != "ouverte":
        err("AUD-06.md header: verdict must be ouverte")
    if header.get("task") != "AUD-06" or header.get("batch") != "B09":
        err("AUD-06.md header: task or batch")
    repo = str(header.get("repo_sha", "")).split()[0]
    if repo != doc["repo_sha"]:
        err("AUD-06.md header: repo_sha differs from implicit.yaml")
    paths = set()
    for inp in header.get("inputs", []):
        p = inp["path"]
        paths.add(p)
        rev = AUD04_REV if p == AUD04_PATH else repo
        try:
            blob = subprocess.run(["git", "rev-parse", "%s:%s" % (rev, p)], capture_output=True, check=True).stdout.decode().strip()
        except subprocess.CalledProcessError:
            err("AUD-06.md header: %s not found at %s" % (p, rev))
            continue
        if str(inp.get("git_blob_or_sha256")).split()[0] != blob:
            err("AUD-06.md header: blob of %s differs from git rev-parse %s" % (p, rev))
    if AUD04_PATH not in paths:
        err("AUD-06.md header: AUD-04 input missing")
    for need in ("AGENTS.md", "formal/AGENTS.md", "formal/ACCEPTANCE-CRITERIA.md", CATALOGUE, CONTRACT):
        if need not in paths:
            err("AUD-06.md header: input %s missing" % need)

for ln in lines:
    print(ln)
print("errors: %d" % len(errs))
for m in errs:
    print("ERROR", m)
sys.exit(1 if errs else 0)
