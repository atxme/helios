#!/usr/bin/env python3
"""Contrôle de adversary.yaml (SPEC-ADVERSARY, lot B12).

Usage : python3 formal/specification/reference/spec-adversary/check_adversary.py
Dépend de PyYAML et de git ; lit les sources à la baseline par `git show`.
Sortie finale : `errors: N` ; code de sortie non nul si N > 0.
Le script contrôle la forme et les citations. Il ne juge pas la justesse d'une
lecture ni d'un profil, et ne rend aucun verdict sur une obligation.
"""
import glob
import re
import subprocess
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
BASELINE = "fced071d8946c6a9c04ce050b06a9d36b11aafc3"
CATALOGUE = "docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md"
ERRORS = []


def err(msg):
    ERRORS.append(msg)
    print("ERREUR :", msg)


_cache = {}


def baseline_lines(path):
    if path not in _cache:
        r = subprocess.run(["git", "-C", str(ROOT), "show", f"{BASELINE}:{path}"],
                           capture_output=True, text=True)
        _cache[path] = r.stdout.split("\n") if r.returncode == 0 else None
    return _cache[path]


def load(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


doc = load(HERE / "adversary.yaml")
raw_text = (HERE / "adversary.yaml").read_text(encoding="utf-8")

# ---------------------------------------------------------------- registres externes
index = {}
for f in sorted(glob.glob(str(ROOT / "formal/specification/audit/aud-01/clauses-*.yaml"))):
    for c in load(f)["clauses"]:
        index[c["id"]] = c
amb_doc = load(ROOT / "formal/specification/audit/aud-05/ambiguities.yaml")
AMB = {a["id"]: a for a in amb_doc["ambiguities"]}
IMP = {e["id"] for e in load(ROOT / "formal/specification/audit/aud-06/implicit.yaml")["entries"]}
CT = {c["id"] for c in load(ROOT / "formal/specification/audit/aud-04/conflicts.yaml")["conflicts"]}
OBLIGATIONS = [o["id"] for o in load(ROOT / "formal/specification/audit/aud-03/coverage.yaml")["obligations"]]
QTEXT = (ROOT / "formal/governance/OPEN-QUESTIONS.md").read_text(encoding="utf-8")
QS = set(re.findall(r"\| (Q-\d+) \|", QTEXT))
DTEXT = "".join((ROOT / "formal/specification/audit/aud-08" / n).read_text(encoding="utf-8")
                for n in ("AUD-08-gateway.md", "AUD-08-orion.md"))
DS = set(re.findall(r"\bD-\d+\b", DTEXT))

MODES = {"ml_kem", "static_psk", "both"}
HOSTS = {"ADV-HOST-CLI", "ADV-HOST-GW", "ADV-HOST-OP"}
INSTANTS = {"before", "during", "after", "deferred", "any"}
KINDS = set(doc["vocabulary"]["capability_kinds"])
PSTATUS = set(doc["vocabulary"]["profile_status"])
OWNERS = set(doc["vocabulary"]["owners"])


def unique(items, key, what):
    seen = set()
    for it in items:
        k = it.get(key)
        if k in seen:
            err(f"{what} : identifiant dupliqué {k}")
        seen.add(k)
    return seen


def need(d, fields, what):
    for f in fields:
        if f not in d or d[f] in (None, "", []):
            if f in ("implies", "extends") and f in d:
                continue
            err(f"{what} : champ obligatoire absent ou vide « {f} »")


# ---------------------------------------------------------------- sources
sources = {s["id"]: s for s in doc["sources"]}
unique(doc["sources"], "id", "sources")
for s in doc["sources"]:
    need(s, ["id", "file", "lines", "sha", "quote"], f"source {s.get('id')}")
    if s.get("sha") != BASELINE:
        err(f"source {s['id']} : SHA différent de la baseline")
    ls = baseline_lines(s["file"])
    if ls is None:
        err(f"source {s['id']} : fichier absent à la baseline : {s['file']}")
        continue
    a, b = s["lines"]
    found = [n for n in range(a, b + 1) if 1 <= n <= len(ls) and s["quote"] in ls[n - 1]]
    if not found:
        err(f"source {s['id']} : citation introuvable sur une ligne physique de {s['file']}:{a}-{b} : {s['quote']!r}")
    if "\n" in s["quote"]:
        err(f"source {s['id']} : la citation couvre plusieurs lignes")
    if s["file"].endswith("NEGOCIATION-DE-CLE-V5.md"):
        cl = s.get("clause")
        if not cl:
            err(f"source {s['id']} : clause d'index absente pour le contrat")
        elif cl != "hors-index":
            c = index.get(cl)
            if c is None:
                err(f"source {s['id']} : clause {cl} absente de l'index AUD-01")
            elif not (c["lines"][0] <= a <= c["lines"][1]):
                err(f"source {s['id']} : clause {cl} ne couvre pas la ligne {a}")


def check_src(ref, where):
    if ref not in sources:
        err(f"{where} : référence de source inconnue {ref}")


# ---------------------------------------------------------------- capacités
caps = {c["id"]: c for c in doc["capabilities"]}
unique(doc["capabilities"], "id", "capacités")
FAMILIES = set(doc["tool_projection"]["by_family"])
for c in doc["capabilities"]:
    need(c, ["id", "family", "label", "definition", "holder", "scope", "instants", "sources", "basis", "kind", "access"],
         f"capacité {c.get('id')}")
    if c["kind"] not in KINDS:
        err(f"capacité {c['id']} : nature inconnue {c['kind']}")
    if c["family"] not in FAMILIES:
        err(f"capacité {c['id']} : famille sans projection par outil : {c['family']}")
    ins = c["instants"] if isinstance(c["instants"], list) else [c["instants"]]
    for i in ins:
        if i not in INSTANTS:
            err(f"capacité {c['id']} : instant inconnu {i}")
    for s in c["sources"]:
        check_src(s, f"capacité {c['id']}")
    if c["kind"] == "disclosure" and set(c["access"]) != {"export", "usage_only"}:
        err(f"capacité {c['id']} : une divulgation déclare les deux accès (export, usage_only)")
    for i in c.get("implies", []):
        if i not in caps:
            err(f"capacité {c['id']} : implique une capacité inconnue {i}")
    if not re.fullmatch(r"CAP-[A-Z]+-\d\d", c["id"]):
        err(f"capacité {c['id']} : forme d'identifiant")
REQUIRED_CAPS = [
    # divulgations demandées par le coordinateur, une capacité chacune
    "CAP-DISC-01", "CAP-DISC-02", "CAP-DISC-03", "CAP-DISC-04", "CAP-DISC-05", "CAP-DISC-06", "CAP-DISC-07",
    "CAP-DISC-09", "CAP-DISC-10", "CAP-DISC-11", "CAP-DISC-12", "CAP-DISC-13", "CAP-DISC-15", "CAP-DISC-17",
    "CAP-DISC-18", "CAP-DISC-19", "CAP-DISC-20", "CAP-HOST-01", "CAP-HOST-02", "CAP-HOST-03", "CAP-HOST-04",
    "CAP-NET-01", "CAP-NET-02", "CAP-NET-03", "CAP-TIME-01", "CAP-TIME-02", "CAP-TIME-03", "CAP-PQ-01"]
for r in REQUIRED_CAPS:
    if r not in caps:
        err(f"capacité demandée absente : {r}")
if "horizon" not in caps.get("CAP-PQ-01", {}).get("definition", "").lower():
    err("CAP-PQ-01 : l'horizon n'est pas nommé dans la définition")

# ---------------------------------------------------------------- profils
profiles = {p["id"]: p for p in doc["profiles"]}
unique(doc["profiles"], "id", "profils")
for p in doc["profiles"]:
    need(p, ["id", "name", "rank", "status", "extends", "modes", "description", "origin"], f"profil {p.get('id')}")
    if "adds" not in p:
        err(f"profil {p.get('id')} : champ « adds » absent")
    if p["status"] not in PSTATUS:
        err(f"profil {p['id']} : statut inconnu {p['status']}")
    for m in p["modes"]:
        if m not in MODES - {"both"}:
            err(f"profil {p['id']} : mode inconnu {m}")
    for e in p["extends"]:
        if e not in profiles:
            err(f"profil {p['id']} : extends inconnu {e}")
    for g in p["adds"]:
        if g["cap"] not in caps:
            err(f"profil {p['id']} : capacité inconnue {g['cap']}")
        for i in g["instants"]:
            if i not in INSTANTS:
                err(f"profil {p['id']} : instant inconnu {i}")
        if g.get("generations", "same") not in ("same", "mixed"):
            err(f"profil {p['id']} : valeur de generations inconnue")
        if g["cap"].startswith("CAP-DISC"):
            if not g.get("access") or not set(g["access"]) <= {"export", "usage_only"}:
                err(f"profil {p['id']} : la divulgation {g['cap']} doit choisir export ou usage_only")
            if g.get("owner") not in OWNERS:
                err(f"profil {p['id']} : propriétaire de {g['cap']} absent ou inconnu")


def effective(pid, stack=()):
    if pid in stack:
        err(f"profil {pid} : cycle dans extends")
        return {}
    p = profiles[pid]
    res = {}
    for e in p["extends"]:
        if e in profiles:
            for c, (s, mx, ac) in effective(e, stack + (pid,)).items():
                cur = res.setdefault(c, [set(), False, set()])
                cur[0].update(s)
                cur[1] = cur[1] or mx
                cur[2].update(ac)
    for g in p["adds"]:
        cur = res.setdefault(g["cap"], [set(), False, set()])
        cur[0].update(g["instants"])
        cur[1] = cur[1] or g.get("generations") == "mixed"
        cur[2].update(g.get("access", []))
    return {c: (v[0], v[1], v[2]) for c, v in res.items()}


EFF = {pid: effective(pid) for pid in profiles}
for pid, e in EFF.items():
    for cid, (ins, mx, ac) in e.items():
        if cid.startswith("CAP-DISC") and (ins & {"after", "deferred"}) and "export" not in ac:
            err(f"profil {pid} : {cid} après ou différée exige l'accès export")
used = set()
for pid, e in EFF.items():
    used |= set(e)
    if not e:
        err(f"profil {pid} : aucune capacité")
for cid in caps:
    if cid not in used:
        err(f"capacité {cid} : utilisée par aucun profil")
# les capacités composites : les profils qui les portent contiennent ce qu'elles impliquent
for pid, e in EFF.items():
    for cid in list(e):
        for imp in caps[cid].get("implies", []):
            if imp not in e:
                err(f"profil {pid} : porte {cid} sans {imp}, qu'elle implique")
# inclusion : un profil étendu est inclus ; inclusion stricte implique rang strictement croissant
def includes(big, small):
    eb, es = EFF[big], EFF[small]
    return all(c in eb and s <= eb[c][0] and (not mx or eb[c][1]) and ac <= eb[c][2] for c, (s, mx, ac) in es.items())


inclusions = 0
for a in profiles:
    for b in profiles:
        if a != b and includes(b, a):
            inclusions += 1
            if includes(a, b):
                err(f"profils {a} et {b} : capacités identiques, doublon")
            elif not profiles[a]["rank"] < profiles[b]["rank"]:
                err(f"inclusion {a} dans {b} : le rang ne croît pas ({profiles[a]['rank']} contre {profiles[b]['rank']})")
for pid, p in profiles.items():
    for e in p["extends"]:
        if e in profiles and not includes(pid, e):
            err(f"profil {pid} : extends {e} sans inclusion des capacités")
        if e in profiles and not profiles[e]["rank"] < p["rank"] and p["rank"] != profiles[e]["rank"]:
            err(f"profil {pid} : rang inférieur à celui de {e}")
        if e in profiles and p["rank"] <= profiles[e]["rank"]:
            err(f"profil {pid} : rang non strictement supérieur à celui de {e}")
row_lines = {}
for pid, p in profiles.items():
    cr = p.get("catalogue_row")
    if cr:
        for o in cr["obligations"]:
            if o not in OBLIGATIONS:
                err(f"profil {pid} : obligation inconnue {o} dans catalogue_row")

# ---------------------------------------------------------------- MEN
cat = baseline_lines(CATALOGUE)
men = {m["id"]: m for m in doc["men_map"]}
unique(doc["men_map"], "id", "men_map")
for i in range(1, 31):
    mid = f"MEN-{i:02d}"
    if mid not in men:
        err(f"{mid} : absent de la table MEN vers profil")
ADDRESSED_ADV = {a for a, v in AMB.items() if "SPEC-ADVERSARY" in v.get("lots", [])}
for mid, m in men.items():
    need(m, ["id", "catalogue_line", "statement", "statement_source", "question", "profiles", "capabilities", "obligations", "status",
             "note", "source"], f"{mid}")
    if m["status"] not in ("couvert", "ambigu", "non_couvert"):
        err(f"{mid} : statut inconnu {m['status']}")
    if m["status"] == "non_couvert":
        err(f"{mid} : scénario non couvert par un profil")
    for p in m["profiles"]:
        if p not in profiles:
            err(f"{mid} : profil inconnu {p}")
    u = set()
    for p in m["profiles"]:
        if p in EFF:
            u |= set(EFF[p])
    if set(m["capabilities"]) != u:
        err(f"{mid} : capacités différentes de l'union des profils")
    line = cat[m["catalogue_line"] - 1] if cat and 0 < m["catalogue_line"] <= len(cat) else ""
    if not line.startswith(f"| {mid} |"):
        err(f"{mid} : ligne {m['catalogue_line']} du catalogue ne porte pas ce scénario")
    cells = [c.strip() for c in line.strip().strip("|").split("|")]
    if len(cells) >= 3 and (m["statement"] != cells[1] or m["question"] != cells[2]):
        err(f"{mid} : énoncé ou question différent du catalogue à la baseline")
    check_src(m["statement_source"], mid)
    if m["statement_source"] in sources and sources[m["statement_source"]]["quote"] != m["statement"]:
        err(f"{mid} : la citation de la source n'est pas l'énoncé du scénario")
    parsed = re.findall(r"`([A-Z]{3,4}-\d\d)`", line.rstrip().rstrip("|").split("|")[-1])
    if parsed != m["obligations"]:
        err(f"{mid} : obligations différentes de la ligne du catalogue ({parsed})")
    check_src(m["source"], mid)
    # critère d'ambiguïté (vocabulary.men_status_criterion)
    incomparable = [(a, b) for a in m["profiles"] for b in m["profiles"]
                    if a < b and a in EFF and b in EFF and not includes(a, b) and not includes(b, a)]
    reg = [a for a in m["ambiguities"] if a in ADDRESSED_ADV]
    if m["status"] == "ambigu":
        k = m.get("ambiguity_kind")
        if k not in ("acteur_non_nomme", "observable_non_defini"):
            err(f"{mid} : ambigu sans ambiguity_kind valide")
        if k == "acteur_non_nomme" and not incomparable:
            err(f"{mid} : ambigu pour acteur non nommé mais tous ses profils sont comparables par inclusion")
        if k == "observable_non_defini" and not reg:
            err(f"{mid} : ambigu pour observable non défini sans ambiguïté du registre adressée à SPEC-ADVERSARY")
    else:
        if reg:
            err(f"{mid} : couvert alors qu'il cite {reg} (observable non défini) : critère d'ambiguïté non respecté")
        if m.get("ambiguity_kind"):
            err(f"{mid} : couvert avec ambiguity_kind")
    for a in m["ambiguities"]:
        if a not in AMB:
            err(f"{mid} : ambiguïté {a} absente du registre")

# ---------------------------------------------------------------- obligations
rules = {r["id"]: r for r in doc["out_of_claim_rules"]}
unique(doc["out_of_claim_rules"], "id", "règles hors revendication")
for r in doc["out_of_claim_rules"]:
    need(r, ["id", "why"], f"règle {r.get('id')}")
    if "source" not in r:
        err(f"règle {r['id']} : source absente")
    else:
        check_src(r["source"], f"règle {r['id']}")
    if "clause" in r and r["clause"] not in index:
        err(f"règle {r['id']} : clause {r['clause']} absente de l'index")
obl = {o["id"]: o for o in doc["obligations"]}
unique(doc["obligations"], "id", "obligations")
if len(OBLIGATIONS) != 51:
    err(f"coverage.yaml : {len(OBLIGATIONS)} obligations au lieu de 51")
for o in OBLIGATIONS:
    if o not in obl:
        err(f"obligation {o} : absente de la table")
for oid, o in obl.items():
    if oid not in OBLIGATIONS:
        err(f"obligation {oid} : hors liste de coverage.yaml")
    need(o, ["id", "catalogue_line", "natures", "men"], f"obligation {oid}")
    for k in ("claimed_under", "out_of_claim", "open", "not_stated"):
        if k not in o:
            err(f"obligation {oid} : liste {k} absente")
    cl = o.get("claimed_under", [])
    oc = o.get("out_of_claim", [])
    op = o.get("open", [])
    ns = o.get("not_stated", [])
    if not (cl or oc or op or ns):
        err(f"obligation {oid} : aucune entrée (revendiquée, hors revendication, non énoncée ou ouverte)")
    allent = []
    for kind, lst in (("claimed", cl), ("out", oc), ("open", op), ("not_stated", ns)):
        for e in lst:
            if e["profile"] not in profiles:
                err(f"obligation {oid} : profil inconnu {e['profile']}")
            if e["mode"] not in MODES:
                err(f"obligation {oid} : mode inconnu {e['mode']}")
            if kind == "claimed":
                check_src(e["basis"], f"obligation {oid}")
                if e["profile"] == "ADV-IMP-04" and e.get("status") != "dérivée, à confirmer" and e["basis"] in sources \
                        and sources[e["basis"]]["lines"][0] == 93:
                    err(f"obligation {oid} : revendication sous ADV-IMP-04 non marquée « dérivée, à confirmer »")
                if e["profile"] in HOSTS and not e.get("part"):
                    err(f"obligation {oid} : revendication sous {e['profile']} sans champ part")
            if kind == "out":
                if e["rule"] not in rules:
                    err(f"obligation {oid} : règle inconnue {e['rule']}")
            if kind == "open":
                need(e, ["question"], f"obligation {oid} ouverte sous {e['profile']}")
                for m in e["men"]:
                    if m not in men:
                        err(f"obligation {oid} : MEN inconnu {m}")
            if kind == "not_stated":
                need(e, ["statement", "reason", "source"], f"obligation {oid} non énoncée sous {e['profile']}")
                check_src(e["source"], f"obligation {oid}")
            allent.append((kind, e))

    def ovl(m1, m2):
        return m1 == m2 or "both" in (m1, m2)

    for i, (k1, e1) in enumerate(allent):
        for k2, e2 in allent[i + 1:]:
            if e1["profile"] != e2["profile"] or k1 == k2 or not ovl(e1["mode"], e2["mode"]):
                continue
            s1, s2 = e1.get("statement"), e2.get("statement")
            if s1 and s2 and s1 != s2:
                continue
            pair = {k1, k2}
            if pair == {"claimed", "out"}:
                c_ = e1 if k1 == "claimed" else e2
                r_ = rules.get((e2 if k1 == "claimed" else e1).get("rule"), {})
                if not c_.get("part") or not r_.get("part"):
                    err(f"obligation {oid} : profil {e1['profile']} classé à la fois revendiqué et hors revendication sans part des deux côtés")
            else:
                err(f"obligation {oid} : profil {e1['profile']} mode {e1['mode']} à la fois {sorted(pair)} (un seul classement, ou une part)")
    # ETAT-03 : deux énoncés par mode (DEC-12, N3)
    if oid == "ETAT-03":
        for e in cl:
            if e.get("statement") not in ("freshness", "membership"):
                err("ETAT-03 : revendication sans énoncé élémentaire (freshness ou membership)")
            if e.get("statement") == "membership" and e["mode"] != "ml_kem":
                err(f"ETAT-03 : appartenance revendiquée en mode {e['mode']} sous {e['profile']} (ml_kem seulement)")
        for e in cl:
            if e.get("statement") == "freshness":
                has = [n for n in ns if n["profile"] == e["profile"] and n["mode"] == "static_psk" and n["statement"] == "membership"]
                if not has:
                    err(f"ETAT-03 : {e['profile']} sans « non énoncée » pour l'appartenance en static_psk")
        for n in ns:
            if n["mode"] != "static_psk" or n["statement"] != "membership":
                err("ETAT-03 : seule l'appartenance en static_psk est « non énoncée »")
        for e in op:
            if e["profile"] == "ADV-IMP-04" and e["mode"] == "both":
                err("ETAT-03 : IMP-04 en static_psk ne peut pas être ouverte en mode both (appartenance non énoncée)")
    elif ns:
        err(f"obligation {oid} : « non énoncée » réservé à ETAT-03")
    # chaque MEN qui cite l'obligation est reflété
    expected = sorted({mid for mid, m in men.items() if oid in m["obligations"]})
    if sorted(o["men"]) != expected:
        err(f"obligation {oid} : liste de MEN incohérente avec men_map")
    # chaque couple MEN x profil est classé
    cls = {(e["profile"]) for e in cl + oc + op + ns}
    for mid in expected:
        for p in men[mid]["profiles"]:
            if p not in cls:
                err(f"obligation {oid} : couple {mid} et {p} sans classement")

# ---------------------------------------------------------------- ADV-IMP-04
imp = doc.get("adv_imp_04")
if not imp:
    err("adv_imp_04 : section absente")
else:
    need(imp, ["present_in_catalogue", "coherence", "opinion", "opinion_reasons", "status"], "adv_imp_04")
    if imp["opinion"] not in ("à admettre", "à ne pas admettre"):
        err("adv_imp_04 : avis hors des deux valeurs permises")
    for k in ("can", "cannot", "unknown"):
        if not imp["coherence"].get(k):
            err(f"adv_imp_04 : coherence.{k} vide")
    if "ADV-IMP-04" not in profiles or profiles["ADV-IMP-04"]["status"] != "admis":
        err("ADV-IMP-04 : profil absent ou non marqué « admis » (approbation du relecteur, DEC-13)")
    for k in ("reviewer_approval", "ren27_approval"):
        if k not in imp or not imp[k].get("conditions"):
            err(f"adv_imp_04 : {k} absente ou sans conditions")
    if imp.get("reviewer_approval", {}).get("decision") != "approuvé sous condition":
        err("adv_imp_04 : l'approbation du relecteur doit être inscrite telle quelle (approuvé sous condition)")
    if "gate.yaml" not in " ".join(imp.get("ren27_approval", {}).get("conditions", [])):
        err("adv_imp_04 : l'écart avec gate.yaml sur REN-27 n'est pas consigné")
    if "prouvée ou réfutée" in imp.get("observation_on_REN27", "") and "vaut pour" in imp.get("observation_on_REN27", ""):
        err("adv_imp_04 : phrase d'inclusion fautive (« prouvée ou réfutée vaut pour ») non corrigée")
    if not imp.get("observation_on_REN27", "").count("réfutée"):
        err("adv_imp_04 : la correction du sens de l'inclusion est absente")
    if "ADV-IMP-04@ml_kem" not in " ".join(imp["reviewer_approval"].get("conditions", [])):
        err("adv_imp_04 : condition des deux instances de mode absente")

# ---------------------------------------------------------------- grille PQ
grid = doc["pq_grid"]
objs = {"PSK", "clés de transport WireGuard", "trafic capturé"}
variants = [c for c in grid if c.get("variant")]
grid = [c for c in grid if not c.get("variant")]
if not variants or any(v["status"] != "ouvert" for v in variants) or not any(v["variant"] == "ADV-HNDL-SYM" and v["variant"] in profiles for v in variants):
    err("grille PQ : la variante ADV-HNDL-SYM doit être une case ouverte et un profil existant")
cells = {(c["object"], c["mode"], c["argument"]) for c in grid}
for o in objs:
    for m in ("ml_kem", "static_psk"):
        for a in ("symbolique", "computationnel"):
            if (o, m, a) not in cells:
                err(f"grille PQ : case absente {o}/{m}/{a}")
if len(grid) != 12:
    err(f"grille PQ : {len(grid)} cases au lieu de 12")
for c in grid:
    need(c, ["contract_claim", "claim_source", "adversary_knows", "status", "note"], f"grille PQ {c['object']}/{c['mode']}/{c['argument']}")
    check_src(c["claim_source"], "grille PQ")
    if c["status"] not in ("ouvert", "hors_revendication"):
        err(f"grille PQ {c['object']}/{c['mode']}/{c['argument']} : statut {c['status']} (aucun argument revu n'existe)")
    if c["mode"] == "static_psk" and c["status"] != "hors_revendication":
        err(f"grille PQ {c['object']}/{c['mode']}/{c['argument']} : revendication post-quantique en static_psk")
    if c["mode"] == "ml_kem" and c["status"] != "ouvert":
        err(f"grille PQ {c['object']}/{c['mode']}/{c['argument']} : ml_kem sans argument revu doit être ouvert")
    if c.get("reviewed_argument"):
        err(f"grille PQ {c['object']}/{c['mode']}/{c['argument']} : argument revu déclaré sans revue")

# ---------------------------------------------------------------- écarts
devs = {d["id"]: d for d in doc["deviations"]}
unique(doc["deviations"], "id", "écarts")
for i in range(1, 13):
    if f"DEV-{i:02d}" not in devs:
        err(f"DEV-{i:02d} : écart absent (les douze sont soumis au relecteur)")
for d in doc["deviations"]:
    need(d, ["id", "subject", "catalogue_cite", "change", "direction", "needs_approval", "reviewer_decision", "reviewer_condition"],
         f"écart {d.get('id')}")
    check_src(d["catalogue_cite"], d["id"])
    if d.get("needs_approval") is not True:
        err(f"{d['id']} : l'écart doit être soumis à l'approbation")
    if d.get("reviewer_decision") not in ("approuvé", "approuvé sous condition", "refusé"):
        err(f"{d['id']} : décision du relecteur hors énumération")
for k in ("DEV-01", "DEV-08", "DEV-09", "DEV-12"):
    if k in devs and devs[k].get("reviewer_decision") != "approuvé sous condition":
        err(f"{k} : le relecteur l'approuve sous condition")
if "DEV-12" in devs and "neutre" in devs["DEV-12"]["direction"]:
    err("DEV-12 : direction « neutre » inexacte (revendication nouvelle sous un adversaire plus fort)")
if "DISC-07" in " ".join(devs.get("DEV-08", {}).get("change", "").split()) and "Aucun instant n'est retiré" in devs["DEV-08"]["change"]:
    err("DEV-08 : « aucun instant n'est retiré » est inexact")
if "after" not in caps.get("CAP-DISC-07", {}).get("instants", []):
    err("CAP-DISC-07 : l'instant « after » (copie résiduelle) est requis par la condition de DEV-08")
for la in doc["local_ambiguities"]:
    need(la, ["id", "subject", "question", "treated_by"], f"ambiguïté locale {la.get('id')}")
ra = doc.get("reviewer_approvals", [])
if not ra or not all(a.get("decision") for a in ra):
    err("reviewer_approvals : approbations du relecteur absentes")

# ---------------------------------------------------------------- noyau de profils
core = doc["core_profiles"]
need(core, ["names", "origin", "criterion", "exit_rule", "registry_rule"], "core_profiles")
for n in core["names"]:
    if n not in profiles:
        err(f"noyau : profil inconnu {n}")
if {pid for pid, p in profiles.items() if p.get("tier") == "noyau"} != set(core["names"]):
    err("noyau : champs tier différents de core_profiles.names")
for pid, p in profiles.items():
    if p.get("tier") not in ("noyau", "registre"):
        err(f"profil {pid} : tier inconnu")
classified = set()
for o in doc["obligations"]:
    for k in ("claimed_under", "out_of_claim", "open", "not_stated"):
        classified |= {e["profile"] for e in o[k]}
def _anc(pid):
    r = set()
    for e in profiles[pid]["extends"]:
        r |= {e} | _anc(e)
    return r


for n in core["names"]:
    if n in profiles and n not in classified:
        if not any(n in _anc(m_) for m_ in core["names"] if m_ in classified and m_ in profiles):
            err(f"noyau : {n} n'apparaît dans aucune entrée de la table des obligations ni comme parent d'un profil du noyau qui y apparaît")
for n in ("ADV-TRUST", "ADV-IMP-04"):
    if n not in core["names"]:
        err(f"noyau : {n} doit en faire partie")

# ---------------------------------------------------------------- capacités de transition de confiance (P1-2)
for c in ("CAP-ENV-01", "CAP-ENV-02", "CAP-ENV-03", "CAP-ENV-04"):
    if c not in caps:
        err(f"capacité de transition de confiance absente : {c}")
for mid in ("MEN-06", "MEN-07", "MEN-17"):
    if mid in men and "ADV-TRUST" not in men[mid]["profiles"]:
        err(f"{mid} : doit être rattaché à ADV-TRUST (transitions de confiance)")
if "ADV-TRUST" in profiles and not {"CAP-ENV-01", "CAP-ENV-02", "CAP-ENV-03", "CAP-ENV-04", "CAP-FLT-01"} <= set(EFF["ADV-TRUST"]):
    err("ADV-TRUST : doit porter CAP-ENV-01 à 04 et CAP-FLT-01")

# ---------------------------------------------------------------- projection par outil
tp = doc["tool_projection"]
for fam, v in tp["by_family"].items():
    for k in ("tamarin", "tlaplus", "timed", "not_expressible"):
        if not v.get(k):
            err(f"projection {fam} : champ {k} absent")
for cid in tp["overrides"]:
    if cid not in caps:
        err(f"projection : capacité inconnue {cid}")
for c in caps.values():
    if c["family"] not in tp["by_family"]:
        err(f"projection : famille {c['family']} sans entrée")

# ---------------------------------------------------------------- registres cités
for m in set(re.findall(r"\bAMB-\d+\b", raw_text)):
    if m not in AMB:
        err(f"AMB cité mais absent du registre AUD-05 : {m}")
for m in set(re.findall(r"\bIMP-\d+\b", raw_text)):
    if m not in IMP:
        err(f"IMP cité mais absent du registre AUD-06 : {m}")
for m in set(re.findall(r"\bCT-\d+\b", raw_text)):
    if m not in CT:
        err(f"CT cité mais absent du registre AUD-04 : {m}")
for m in set(re.findall(r"\bQ-\d+\b", raw_text)):
    if m not in QS:
        err(f"Q cité mais absent de OPEN-QUESTIONS.md : {m}")
for m in set(re.findall(r"\bD-\d+\b", raw_text)):
    if m not in DS:
        err(f"écart D cité mais absent d'AUD-08 : {m}")
for m in set(re.findall(r"\bHYP-(\d+)\b", raw_text)):
    if not 1 <= int(m) <= 20:
        err(f"HYP-{m} hors du catalogue")
for pat in ("TO" + "DO", "FIX" + "ME", "T" + "BD"):
    if re.search(rf"\b{pat}\b", raw_text):
        err(f"marqueur interdit {pat}")

AUD07 = (ROOT / "formal/specification/audit/aud-07/AUD-07.md").read_text(encoding="utf-8")
for m in set(re.findall(r"\bND-\d\d\b", raw_text)):
    if not re.search(rf"\| {m} \|", AUD07):
        err(f"ND cité mais absent d'AUD-07 §6 : {m}")

# ---------------------------------------------------------------- .md contre YAML
md = (HERE / "SPEC-ADVERSARY.md").read_text(encoding="utf-8")
for must in ("## Approbations du relecteur (DEC-13)", "## Corrections après revue B12", "Désaccords et points ouverts", "Propositions soumises à l'approbation du relecteur"):
    if must not in md:
        err(f"SPEC-ADVERSARY.md : section absente « {must} »")
for d in devs:
    if d not in md:
        err(f"SPEC-ADVERSARY.md : {d} absent")
mdmen = dict(re.findall(r"^\| (MEN-\d\d) \| .* \| (couvert|ambigu|non_couvert) \| [^|]* \|$", md, re.M))
for mid, m in men.items():
    if mdmen.get(mid) != m["status"]:
        err(f"SPEC-ADVERSARY.md : statut de {mid} ({mdmen.get(mid)}) différent du YAML ({m['status']})")
nam = sum(1 for m in men.values() if m["status"] == "ambigu")
mm = re.search(r"\*\*(\d+) sont ambigus\*\*", md)
if not mm or int(mm.group(1)) != nam:
    err(f"SPEC-ADVERSARY.md : décompte des MEN ambigus différent du YAML ({nam})")
mdprof = set(re.findall(r"^\| `(ADV-[A-Z0-9-]+)` \| \d \|", md, re.M))
if mdprof != set(profiles):
    err(f"SPEC-ADVERSARY.md : table des profils différente du YAML ({sorted(mdprof ^ set(profiles))})")

# ambiguïtés adressées à SPEC-ADVERSARY
addressed = sorted(a for a, v in AMB.items() if "SPEC-ADVERSARY" in v.get("lots", []))
treated = {a["id"] for a in doc["ambiguities"]}
unhandled = {a["id"]: a for a in doc.get("ambiguities_unhandled", [])}
for a in addressed:
    if a not in treated and a not in unhandled:
        err(f"ambiguïté {a} adressée à SPEC-ADVERSARY ni traitée ni listée")
for a in doc["ambiguities"]:
    need(a, ["id", "treated_in", "note"], f"ambiguïté {a.get('id')}")
    if a["id"] not in AMB:
        err(f"ambiguïté {a['id']} absente du registre")
for a in unhandled.values():
    need(a, ["id", "reason"], f"ambiguïté non traitée {a['id']}")

# ---------------------------------------------------------------- bilan
print(f"capacités: {len(caps)}  profils: {len(profiles)}  inclusions (paires, clôture): {inclusions}")
print(f"sources: {len(sources)}  MEN: {len(men)}  obligations: {len(obl)}  grille PQ: {len(grid)}  écarts: {len(devs)}")
nclaim = sum(len(o['claimed_under']) for o in obl.values())
nout = sum(len(o['out_of_claim']) for o in obl.values())
nopen = sum(len(o['open']) for o in obl.values())
print(f"entrées d'obligations : revendiquées {nclaim}, hors revendication {nout}, ouvertes {nopen}")
print(f"ambiguïtés adressées à SPEC-ADVERSARY : {addressed} ; traitées : {sorted(treated)}")
print(f"errors: {len(ERRORS)}")
sys.exit(1 if ERRORS else 0)
