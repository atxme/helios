#!/usr/bin/env python3
"""Check implicit.yaml (AUD-06) against the clause index, the catalogue, the baseline texts and AUD-06.md.

Run from the repository root:
    python3 formal/specification/audit/aud-06/check_implicit.py
The script reads the contract, the catalogue and the cited ADR and rotation texts at the baseline revision
(git show), the clause index, the audit files and the registry from the working tree. The referral identifiers
of AUD-04 and AUD-05 are read from implicit.yaml (field sources, with the revision they come from), never from
Git: those revisions are not ancestors of this branch. AUD-06.md is re-rendered with render_aud06.py and must be
identical to the file on disk.
It checks mechanical facts only: it does not judge necessity, wording or completeness of the entries.
"""
import collections
import glob
import os
import random
import re
import subprocess
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import render_aud06  # noqa: E402

D = "formal/specification/audit/"
OUT = D + "aud-06/"
CONTRACT = "docs/specification/NEGOCIATION-DE-CLE-V5.md"
CATALOGUE = "docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md"

STATUSES = ["nécessaire", "plausible", "à confirmer"]
VERIFIABLE = ["reading", "model", "target", "decision"]
FAMILIES = ["third-party", "state-invariant", "storage", "atomicity", "delivery", "mutual-exclusion",
            "restart-cancel", "clock", "resource-bound", "operator", "crypto-composition"]
COMPONENTS = ["wireguard", "tls", "quic", "astra", "tpm", "os-network", "os-storage", "os-platform", "n/a"]
OVERLAP_LEVELS = ["none", "partial", "total"]
PROPOSED = ["hypothese", "propriete", "ifc", "limite", "question"]
DEP_KINDS = ["obligation", "claim", "scenario"]
DIS_KINDS = ["not-necessary", "written", "covered-by-hyp", "covered-by-obligation", "aud04", "rotation-spec",
             "implementation-detail"]
DISPOSITIONS = ["retenu", "fusionné", "écarté"]
AUD02_DISPOSITIONS = ["retained", "written", "not-carried", "aud04", "catalogue"]
CORRECTIONS = ["fait", "partiel", "contesté"]
REVIEW_IDS = (["P1-%d" % i for i in range(1, 4)] + ["P2-%d" % i for i in range(1, 13)]
              + ["P3-%d" % i for i in range(1, 9)] + ["M-%d" % i for i in range(1, 7)])
ENTRY_KEYS = ["id", "title", "statement", "family", "component", "depends_on", "necessity", "presupposed_by",
              "other_sources", "status", "verifiable_by", "status_reason", "scenario", "not_excluded_by",
              "non_circularity", "overlap", "rust", "proposed", "tasks"]
HEADER_KEYS = ["task", "batch", "repo_sha", "inputs", "tool", "command", "bounds", "verdict", "limits",
               "reviewer", "artifacts"]

errs = []


def err(msg):
    errs.append(msg)


_cache = {}


def git_show(rev, path):
    key = (rev, path)
    if key not in _cache:
        _cache[key] = subprocess.run(["git", "show", "%s:%s" % key], capture_output=True, check=True).stdout.decode("utf-8")
    return _cache[key]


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
aud03_ids = set(re.findall(r"\*\*((?:K|L)-\d\d)", read(D + "aud-03/AUD-03.md")))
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
if dis_ids != sorted(dis_ids):
    err("dismissed entries are not sorted by id")
targets = set(ids) | set(dis_ids)


def check_ref(ref, where):
    """Accept a catalogue identifier of any kind or a Q identifier."""
    if ref in cat_ids["obligation"] or ref in cat_ids["scenario"] or ref in cat_ids["hyp"] or ref in questions:
        return
    err("%s: unknown reference %s" % (where, ref))


for e in entries:
    w = e.get("id", "?")
    for k in ENTRY_KEYS:
        if k not in e or (e[k] in (None, "", []) and k not in ("rust", "other_sources")):
            err("%s: missing or empty field %s" % (w, k))
    if e.get("family") not in FAMILIES:
        err("%s: bad family %r" % (w, e.get("family")))
    if e.get("component") not in COMPONENTS:
        err("%s: bad component %r" % (w, e.get("component")))
    if e.get("status") not in STATUSES:
        err("%s: bad status %r" % (w, e.get("status")))
    if e.get("verifiable_by") not in VERIFIABLE:
        err("%s: bad verifiable_by %r" % (w, e.get("verifiable_by")))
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
    if ov.get("level") == "total" and (ov.get("hyp") or not ov.get("q")):
        err("%s: total overlap must name a question and no hypothesis (a total HYP overlap makes the entry not implicit)" % w)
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
        elif dep["ref"] not in cat_ids[dep["kind"]]:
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
        if not any(quote in contract[n - 1] and cl["lines"][0] <= n <= cl["lines"][1] for n in range(a, b + 1)):
            err("%s: %s quote lies outside the clause lines %s" % (w, cid, cl["lines"]))
    for o in e.get("other_sources", []):
        a, b = (o.get("lines") or [0, 0])[:2]
        try:
            text = git_show(base, o["file"]).split("\n")
        except (subprocess.CalledProcessError, KeyError):
            err("%s: other source %r not found at the baseline" % (w, o.get("file")))
            continue
        if not (1 <= a <= b <= len(text)) or not any(o.get("quote", "") in text[n - 1] for n in range(a, b + 1)):
            err("%s: other source quote not found verbatim in %s lines %s" % (w, o.get("file"), o.get("lines")))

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

# Referrals: identifiers come from the lists recorded with their source revision.
src = doc["sources"]


def check_referrals(key, expected, label):
    got = [x["id"] for x in doc[key]]
    if len(got) != len(set(got)):
        err("%s: duplicate ids" % key)
    if set(got) != set(expected):
        err("%s: ids differ from the recorded %s list: %s" % (key, label, sorted(set(got) ^ set(expected))))
    for x in doc[key]:
        if x.get("disposition") not in DISPOSITIONS or x.get("target") not in targets or not x.get("reason"):
            err("%s %s: bad disposition or target" % (key, x.get("id")))
        if x.get("disposition") in ("retenu", "fusionné") and not str(x.get("target")).startswith("IMP-"):
            err("%s %s: retained or merged must target an IMP entry" % (key, x.get("id")))
        if x.get("disposition") == "écarté" and not str(x.get("target")).startswith("DIS-"):
            err("%s %s: dismissed must target a DIS entry" % (key, x.get("id")))


for k in ("aud04", "aud05"):
    if not re.match(r"^[0-9a-f]{8}$", str(src.get(k, {}).get("rev", ""))):
        err("sources.%s: revision must be an 8 hex digit commit prefix" % k)
check_referrals("aud04_referrals", src["aud04"]["rn"] + src["aud04"]["points"], "AUD-04 (%s)" % src["aud04"]["rev"])
check_referrals("aud05_referrals", src["aud05"]["ren"] + src["aud05"]["points"] + src["aud05"]["also_dismissed_points"],
                "AUD-05 (%s)" % src["aud05"]["rev"])
if len(src["aud04"]["rn"]) != 5 or len(src["aud04"]["points"]) != 8:
    err("sources.aud04: expected 5 returns and 8 index points (version 6273c9db)")
if len(src["aud05"]["ren"]) != 7 or len(src["aud05"]["points"]) != 2:
    err("sources.aud05: expected 7 referrals and 2 index points (version 818f9004)")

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

# Review corrections: one line per finding of the independent review.
rc_ids = [x["id"] for x in doc["review_corrections"]]
if sorted(rc_ids) != sorted(REVIEW_IDS) or len(rc_ids) != len(set(rc_ids)):
    err("review_corrections: must list each of %s once" % REVIEW_IDS)
for x in doc["review_corrections"]:
    if x.get("decision") not in CORRECTIONS or not x.get("note") or not x.get("entries"):
        err("review_corrections %s: bad decision, entries or note" % x.get("id"))

# Inputs recorded in the YAML: in-branch revisions are verified with git, external ones by format only.
for i in doc["inputs"]:
    if not re.match(r"^[0-9a-f]{40}$", str(i.get("blob"))) or not re.match(r"^[0-9a-f]{8}$", str(i.get("rev"))):
        err("inputs %s: bad blob or revision" % i.get("path"))
        continue
    if doc["repo_sha"].startswith(i["rev"]):
        r = subprocess.run(["git", "rev-parse", "%s:%s" % (i["rev"], i["path"])], capture_output=True)
        if r.returncode != 0 or r.stdout.decode().strip() != i["blob"]:
            err("inputs %s: blob differs from git rev-parse %s" % (i["path"], i["rev"]))
paths = {i["path"] for i in doc["inputs"]}
for need in ("AGENTS.md", "formal/AGENTS.md", "formal/ACCEPTANCE-CRITERIA.md", CATALOGUE, CONTRACT,
             D + "aud-04/AUD-04.md", D + "aud-05/AUD-05.md", OUT + "REVIEW-B09-AUD-06.md"):
    if need not in paths:
        err("inputs: %s missing" % need)

# Self-check sample.
sc = doc.get("selfcheck", {})
if sc:
    if sc.get("sample") != random.Random(sc.get("seed")).sample(sorted(ids), sc.get("size")) or sc.get("size", 0) < 10:
        err("selfcheck: the recorded sample is not reproducible from seed %r" % sc.get("seed"))
    if len(str(sc.get("result", ""))) < 200:
        err("selfcheck: result missing")
else:
    err("selfcheck: block missing")

# Statistics, computed here independently of render_aud06 and printed as "key: value" lines.
by_status = collections.Counter(e["status"] for e in entries)
by_ver = collections.Counter(e["verifiable_by"] for e in entries)
by_family = collections.Counter(e["family"] for e in entries)
hyp_names = {h for e in entries for h in e["overlap"]["hyp"]}
lines = ["entries: %d" % len(entries)]
lines += ["status %s: %d" % (s, by_status.get(s, 0)) for s in STATUSES]
lines += ["verifiable by %s: %d" % (v, by_ver.get(v, 0)) for v in VERIFIABLE]
lines += ["family %s: %d" % (f, by_family.get(f, 0)) for f in FAMILIES]
lines += ["overlap with HYP (entries): %d" % sum(1 for e in entries if e["overlap"]["hyp"]),
          "overlap with HYP (distinct): %d" % len(hyp_names),
          "overlap with Q (entries): %d" % sum(1 for e in entries if e["overlap"]["q"]),
          "overlap with residual hypothesis (entries): %d" % sum(1 for e in entries if e["overlap"]["residual"]),
          "overlap total: %d" % sum(1 for e in entries if e["overlap"]["level"] == "total"),
          "overlap none: %d" % sum(1 for e in entries if e["overlap"]["level"] == "none"),
          "citations: %d" % sum(len(e["presupposed_by"]) for e in entries),
          "other sources: %d" % sum(len(e["other_sources"]) for e in entries),
          "dismissed candidates: %d" % len(doc["dismissed"])]
for key, label in (("aud04_referrals", "AUD-04 referrals"), ("aud05_referrals", "AUD-05 referrals")):
    cnt = collections.Counter(x["disposition"] for x in doc[key])
    lines.append("%s: %d (retenu %d, fusionné %d, écarté %d)" % (label, len(doc[key]), cnt["retenu"], cnt["fusionné"], cnt["écarté"]))
lines += ["AUD-07 points: %d" % len(doc["aud07_points"]), "CMP-01 gaps: %d" % len(doc["notions_gaps"]),
          "AUD-02 unclear: %d" % len(aud02_unclear)]
cnt = collections.Counter(x["decision"] for x in doc["review_corrections"])
lines.append("review findings: %d (fait %d, partiel %d, contesté %d)" % (
    len(doc["review_corrections"]), cnt["fait"], cnt["partiel"], cnt["contesté"]))

# AUD-06.md: header, then byte equality with the re-rendered file.
md = read(OUT + "AUD-06.md")
blocks = re.findall(r"```text\n(.*?)\n```", md, re.S)
if len(blocks) < 2 or not blocks[0].startswith("entries: "):
    err("AUD-06.md: statistics block and check output block not found")
    check_block = None
else:
    check_block = blocks[-1]
    if blocks[0].split("\n") != lines:
        err("AUD-06.md: statistics block differs from the computed counts: %s" % sorted(set(blocks[0].split("\n")) ^ set(lines)))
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
    if str(header.get("repo_sha", "")).split()[0] != doc["repo_sha"]:
        err("AUD-06.md header: repo_sha differs from implicit.yaml")
    if [i["path"] for i in header.get("inputs", [])] != [i["path"] for i in doc["inputs"]]:
        err("AUD-06.md header: inputs differ from implicit.yaml")
if check_block is not None:
    rendered = render_aud06.render(doc, check_block)
    if rendered != md.rstrip("\n") and rendered != md:
        err("AUD-06.md differs from the output of render_aud06.py")
for i in ids + dis_ids:
    if i not in md:
        err("AUD-06.md does not mention %s" % i)

output = lines + ["errors: %d" % len(errs)]
if check_block is not None and check_block != "\n".join(output):
    err("AUD-06.md: the reproduced check output differs from the actual output")
    output = lines + ["errors: %d" % len(errs)]
for ln in output:
    print(ln)
for m in errs:
    print("ERROR", m)
sys.exit(1 if errs else 0)
