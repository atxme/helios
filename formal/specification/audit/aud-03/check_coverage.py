#!/usr/bin/env python3
"""Check coverage.yaml (AUD-03) against the catalogue and the clause index (run from the repository root)."""
import collections, glob, re, subprocess, sys
import yaml

D, CON = "formal/specification/audit/", "docs/specification/NEGOCIATION-DE-CLE-V5.md"
CAT = "docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md"
ROLE_C, VCAND, VERD = {"principal", "partiel", "support"}, {"confirmé", "à retirer", "à compléter"}, {"fidèle", "à préciser", "écart"}
COV = {"complète", "partielle", "aucune", "hors vérification formelle"}
CMP = {"identique", "obligation plus faible", "obligation plus forte", "non comparable", "contrat muet"}
ROLE_O = {"fonde", "précise", "exception", "condition"}
MOTIFS = {"hors périmètre déclaré", "détail d'encodage couvert par une obligation de niveau supérieur",
          "exigence d'exploitation ou de test", "non couverte : à instruire"}
errs = []
err = errs.append

base = yaml.safe_load(open("formal/TASK-REGISTRY.yaml", encoding="utf-8"))["baseline_revision"]
def show(p): return subprocess.run(["git", "show", "%s:%s" % (base, p)], capture_output=True, check=True).stdout.decode().split("\n")
cat, con = show(CAT), show(CON)
ncon = len(con) - (1 if con[-1] == "" else 0)
rows = {}
for n, l in enumerate(cat, 1):
    m = re.match(r"\| ((?:ENR|IDE|FIL|AUT|FRA|CLE|ETAT|VIE|OBS)-\d\d) \|", l)
    if m: rows[m.group(1)] = n
if len(rows) != 51: err("catalogue: %d obligations found, expected 51" % len(rows))
idx = {}
for f in sorted(glob.glob(D + "aud-01/clauses-*.yaml")):
    for c in yaml.safe_load(open(f, encoding="utf-8"))["clauses"]:
        idx[c["id"]] = c
sect = {k: c["section"] for k, c in idx.items() if c["section"] in ("17.1", "17.2", "17.3")}
doc = yaml.safe_load(open(D + "aud-03/coverage.yaml", encoding="utf-8"))
if set(doc) != {"claims", "obligations", "uncovered_requirements"}: err("top-level keys: %s" % sorted(doc))

def known(l, table, kind, where): [err("%s: unknown %s %s" % (where, kind, c)) for c in l if c not in table]

claims = {}
for c in doc["claims"]:
    cid = c.get("claim_id"); w = "claim %s" % cid
    err("%s: missing keys" % w) if not {"claim_id", "contract_lines", "claim", "mechanism_clauses", "obligations", "initial_candidates", "candidates_verdict", "added", "coverage", "residual"} <= set(c) else None
    if cid in claims: err("%s: duplicate" % w)
    claims[cid] = c
    if c.get("coverage") not in COV: err("%s: coverage %r" % (w, c.get("coverage")))
    cl = c.get("contract_lines") or []
    if cl and not (1 <= cl[0] <= cl[1] <= ncon): err("%s: contract_lines out of bounds %s" % (w, cl))
    known(c.get("mechanism_clauses", []), idx, "clause", w)
    os_ = c.get("obligations", []); known([o["id"] for o in os_], rows, "obligation", w)
    for o in os_:
        if o.get("role") not in ROLE_C or not o.get("covers") or not o.get("gap"): err("%s: bad obligation entry %s" % (w, o.get("id")))
    ini = c.get("initial_candidates", []); known(ini, rows, "obligation", w)
    vd = c.get("candidates_verdict", [])
    if sorted(v["id"] for v in vd) != sorted(ini): err("%s: candidates_verdict does not match initial_candidates" % w)
    for v in vd:
        if v.get("verdict") not in VCAND or (v["verdict"] != "confirmé" and not v.get("reason")): err("%s: bad verdict %s" % (w, v.get("id")))
    err("%s: added inconsistent" % w) if any(a["id"] in ini or a["id"] not in {o["id"] for o in os_} for a in c.get("added", [])) else None
    pg = [o["gap"] for o in os_ if o["role"] == "principal"]
    if c.get("coverage") == "complète" and (c.get("residual") != "none" or not pg or any(g != "none" for g in pg)):
        err("%s: complète needs a principal obligation, residual none and gap none on every principal" % w)
    if sect.get(cid) == "17.3" and not c.get("overclaim_risk"): err("%s: overclaim_risk missing" % w)
for cid in sect:
    if cid not in claims: err("clause %s (section %s) missing from claims" % (cid, sect[cid]))
err("claims outside section 17: %s" % [k for k in claims if k not in sect]) if set(claims) - set(sect) else None

obls = {}
for o in doc["obligations"]:
    oid = o.get("id"); w = "obligation %s" % oid
    if oid in obls: err("%s: duplicate" % w)
    obls[oid] = o
    for k in ("id", "catalogue_lines", "statement", "sections_cited", "natures", "clauses", "comparison", "modes", "sections_check", "claims", "verdict", "issue"):
        if k not in o: err("%s: missing %s" % (w, k))
    if oid not in rows: err("%s: not in catalogue" % w); continue
    a, b = o["catalogue_lines"]
    if not (1 <= a <= b <= len(cat)) or oid not in "\n".join(cat[a - 1:b]): err("%s: id not on catalogue_lines %s" % (w, o["catalogue_lines"]))
    known([c["id"] for c in o["clauses"]], idx, "clause", w)
    if not o["clauses"] or any(c["role"] not in ROLE_O for c in o["clauses"]): err("%s: bad clauses" % w)
    for k in ("quantifier", "population", "exceptions", "hypotheses"):
        v = o["comparison"].get(k, {})
        if v.get("value") not in CMP or not v.get("why"): err("%s: comparison %s" % (w, k))
    if o["verdict"] not in VERD: err("%s: verdict" % w)
    if o["verdict"] != "fidèle" and o["issue"] == "none": err("%s: issue missing" % w)
    if o["verdict"] == "fidèle" and any(v["value"] != "identique" and v["value"] != "non comparable" for v in o["comparison"].values()):
        err("%s: fidèle with a weaker/stronger field" % w)
    for x in o["claims"]:
        if x not in claims: err("%s: unknown claim %s" % (w, x))
for oid in rows:
    if oid not in obls: err("obligation %s missing from obligations" % oid)

unc, grp = collections.Counter(), set()
attached = {(c["id"], c["role"]) for o in obls.values() for c in o["clauses"]}
for s in doc["uncovered_requirements"]:
    for it in s["items"]:
        if it["motif"] == "non couverte : à instruire":
            grp.add(it.get("group") or "?")
            if (it["clause"], "fonde") in attached or (it["clause"], "précise") in attached: err("uncovered %s is also attached fonde/précise" % it["clause"])
        c = idx.get(it["clause"])
        if not c: err("uncovered: unknown clause %s" % it["clause"]); continue
        if it["motif"] not in MOTIFS: err("uncovered %s: motif" % it["clause"])
        if not it.get("justification"): err("uncovered %s: no justification" % it["clause"])
        unc[it["motif"]] += 1
print("claims: %d (%s); obligations: %d" % (len(claims), dict(collections.Counter(sect.values())), len(obls)))
print("coverage of 17.1 rows (32 claims):", dict(collections.Counter(claims[k]["coverage"] for k in claims if sect.get(k) == "17.1" and k != "C-17.1-33")))
print("coverage of all claims:", dict(collections.Counter(c["coverage"] for c in claims.values())))
print("verdicts:", dict(collections.Counter(o["verdict"] for o in obls.values())))
gaps = collections.Counter(v["value"] for o in obls.values() for v in o["comparison"].values() if v["value"] != "identique")
print("comparison fields not identical:", dict(gaps))
print("candidate verdicts:", dict(collections.Counter(v["verdict"] for c in claims.values() for v in c["candidates_verdict"])))
print("uncovered clauses by motif:", dict(unc), "; distinct gaps to instruct:", len(grp))
print("errors: %d" % len(errs))
for e in errs: print("ERROR", e)
sys.exit(1 if errs else 0)
