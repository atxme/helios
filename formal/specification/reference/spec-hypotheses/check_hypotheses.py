#!/usr/bin/env python3
"""Contrôle de hypotheses.yaml (SPEC-HYPOTHESES, lot B12).

Usage : python3 formal/specification/reference/spec-hypotheses/check_hypotheses.py
Dépend de PyYAML et de git ; lit les sources à la baseline par `git show`.
Sortie finale : `errors: N` ; code de sortie non nul si N > 0.
Le script contrôle la forme, les citations et la cohérence des registres. Il ne
juge ni la justesse d'une lecture ni la validité d'un argument de circularité,
et il ne rend aucun verdict sur une obligation.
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


def load(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


_cache = {}


def baseline_lines(path):
    if path not in _cache:
        r = subprocess.run(["git", "-C", str(ROOT), "show", f"{BASELINE}:{path}"], capture_output=True, text=True)
        _cache[path] = r.stdout.split("\n") if r.returncode == 0 else None
    return _cache[path]


def need(d, fields, what):
    for f in fields:
        if f not in d or d[f] in (None, "", []):
            err(f"{what} : champ obligatoire absent ou vide « {f} »")


doc = load(HERE / "hypotheses.yaml")
raw = (HERE / "hypotheses.yaml").read_text(encoding="utf-8")

# ---------------------------------------------------------------- registres
index = {}
for f in sorted(glob.glob(str(ROOT / "formal/specification/audit/aud-01/clauses-*.yaml"))):
    for c in load(f)["clauses"]:
        index[c["id"]] = c
AMB = {a["id"]: a for a in load(ROOT / "formal/specification/audit/aud-05/ambiguities.yaml")["ambiguities"]}
IMPL = {e["id"]: e for e in load(ROOT / "formal/specification/audit/aud-06/implicit.yaml")["entries"]}
CT = {c["id"] for c in load(ROOT / "formal/specification/audit/aud-04/conflicts.yaml")["conflicts"]}
OBLIGATIONS = [o["id"] for o in load(ROOT / "formal/specification/audit/aud-03/coverage.yaml")["obligations"]]
TASKS = {t["id"] for t in load(ROOT / "formal/TASK-REGISTRY.yaml")["tasks"]}
DECISIONS = {d["id"]: d for d in load(ROOT / "formal/specification/audit/aud-02/decisions.yaml")["decisions"]}
GATE = load(ROOT / "formal/specification/audit/aud-gate/gate.yaml")
QS = set(re.findall(r"\| (Q-\d+) \|", (ROOT / "formal/governance/OPEN-QUESTIONS.md").read_text(encoding="utf-8")))
DTEXT = "".join((ROOT / "formal/specification/audit/aud-08" / n).read_text(encoding="utf-8")
                for n in ("AUD-08-gateway.md", "AUD-08-orion.md"))
DS = set(re.findall(r"\bD-\d+\b", DTEXT))
CMP_SRC = {s["id"] for s in load(ROOT / "formal/models/composition/cmp-01/sources.yaml")["sources"]}
CORPUS = (ROOT / "formal/models/composition/cmp-01/CORPUS.md").read_text(encoding="utf-8")
CMP_LEVEL = {}
for m in re.finditer(r"^### (S\d\d) — .* — (.+)$", CORPUS, re.M):
    CMP_LEVEL[m.group(1)] = m.group(2).strip()
NOTIONS = (ROOT / "formal/models/composition/cmp-01/NOTIONS.md").read_text(encoding="utf-8")
GAPS = set(re.findall(r"\*\*(G\d+b?)\*\*", NOTIONS))
adv = load(ROOT / "formal/specification/reference/spec-adversary/adversary.yaml")
CAPS = {c["id"] for c in adv["capabilities"]}

V = doc["vocabulary"]
STATES = set(V["justification_states"])
ORDER = V["state_order_weakest_first"]
NATURES = set(V["natures"])
CIRC = set(V["circularity_verdicts"])
MODES = set(V["modes"])
BACKENDS = set(V["backends"])
KINDS = {"primitive", "modeling", "platform", "operation", "boundary"}

# ---------------------------------------------------------------- sources
sources = {s["id"]: s for s in doc["sources"]}
if len(sources) != len(doc["sources"]):
    err("sources : identifiants dupliqués")
for s in doc["sources"]:
    need(s, ["id", "file", "lines", "sha", "quote"], f"source {s.get('id')}")
    if s.get("sha") != BASELINE:
        err(f"source {s['id']} : SHA différent de la baseline")
    ls = baseline_lines(s["file"])
    if ls is None:
        err(f"source {s['id']} : fichier absent à la baseline")
        continue
    a, b = s["lines"]
    if not any(1 <= n <= len(ls) and s["quote"] in ls[n - 1] for n in range(a, b + 1)):
        err(f"source {s['id']} : citation introuvable sur une ligne physique de {s['file']}:{a}-{b} : {s['quote'][:60]!r}")
    if s["file"].endswith("NEGOCIATION-DE-CLE-V5.md"):
        cl = s.get("clause")
        if not cl:
            err(f"source {s['id']} : clause d'index absente")
        elif cl != "hors-index":
            c = index.get(cl)
            if c is None:
                err(f"source {s['id']} : clause {cl} absente de l'index")
            elif not (c["lines"][0] <= a <= c["lines"][1]):
                err(f"source {s['id']} : clause {cl} ne couvre pas la ligne {a}")


def check_src(ref, where):
    if ref not in sources:
        err(f"{where} : référence de source inconnue {ref}")


# ---------------------------------------------------------------- catalogue : lignes des HYP
cat = baseline_lines(CATALOGUE)
cat_hyp = {}
for n, line in enumerate(cat, 1):
    m = re.match(r"\| (HYP-\d\d) \|", line)
    if m:
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        cat_hyp[m.group(1)] = (n, cells)
if sorted(cat_hyp) != [f"HYP-{i:02d}" for i in range(1, 21)]:
    err("catalogue : les 20 hypothèses ne sont pas toutes trouvées à la baseline")

# ---------------------------------------------------------------- nœuds
hyps = {h["id"]: h for h in doc["hypotheses"]}
cands = {c["id"]: c for c in doc["candidates"]}
hetat = {e["id"]: e for e in doc["h_etat03"]}
cat_et03 = ""
for _l in (baseline_lines(CATALOGUE) or []):
    if _l.startswith("| ETAT-03 |"):
        cat_et03 = [c.strip() for c in _l.strip().strip("|").split("|")][1]
for coll, what in ((doc["hypotheses"], "hypothèses"), (doc["candidates"], "candidates"), (doc["h_etat03"], "H-ETAT03")):
    ids = [x["id"] for x in coll]
    if len(ids) != len(set(ids)):
        err(f"{what} : identifiants dupliqués")
NODES = set(hyps) | set(cands) | set(hetat)


def check_facets(facets, where):
    for f in facets:
        need(f, ["aspect", "kind", "state", "establishes"], f"{where} facette")
        if "sources" not in f:
            err(f"{where} facette : liste « sources » absente (vide permise)")
            continue
        if f["state"] not in STATES:
            err(f"{where} : état de facette inconnu {f['state']}")
        if f["kind"] not in KINDS:
            err(f"{where} : nature de facette inconnue {f['kind']}")
        for s in f["sources"]:
            sid = s.get("cmp01")
            if sid not in CMP_SRC:
                err(f"{where} : source CMP-01 inconnue {sid}")
                continue
            lvl = CMP_LEVEL.get(sid)
            if lvl != s.get("level"):
                err(f"{where} : niveau de {sid} ({s.get('level')!r}) différent de CORPUS.md ({lvl!r})")
        if f["state"] == "preuve importée":
            good = [s for s in f["sources"] if str(s.get("level", "")).startswith("consultée") and s.get("repere")]
            if not good:
                err(f"{where} : « preuve importée » sans source de niveau consultée avec repère")
            if not f.get("gap"):
                err(f"{where} : « preuve importée » sans écart de portée (gap)")
        for s in f["sources"]:
            if str(s.get("level", "")).startswith(("résumé", "introuvable", "non consultée")) and "à lire" not in s.get("status", ""):
                err(f"{where} : source {s['cmp01']} de niveau {s['level']} sans mention « source à lire »")


def check_circ(c, where, obls=None):
    need(c, ["verdict", "argument"], f"{where} circularité")
    v = c.get("verdict")
    if v not in CIRC:
        err(f"{where} : verdict de circularité inconnu {v}")
    if len(c.get("argument", "")) < 60:
        err(f"{where} : argument de circularité trop court")
    ids = set(re.findall(r"\b[A-Z]{3,4}-\d\d\b", c.get("argument", "")))
    if v != "non_hypothese_renvoyee" and obls is not None and not (ids & set(obls)):
        err(f"{where} : l'argument de circularité ne nomme aucune des obligations de l'entrée ({sorted(obls)[:6]}...)")
    if v == "partielle_a_borner":
        bd = c.get("bound", "")
        if len(bd) < 40 or not (set(re.findall(r"\b[A-Z]{3,4}-\d\d\b", bd)) | set(re.findall(r"\b(?:CAP|HYP|HC|NV)-\d+\b|\bCAP-[A-Z]+-\d+\b", bd))):
            err(f"{where} : « partielle_a_borner » sans borne écrite exploitable (champ bound)")
    elif "bound" in c:
        err(f"{where} : champ bound réservé à partielle_a_borner")
    if v == "circulaire_refusee":
        rf = c.get("refusal")
        if not rf:
            err(f"{where} : refusée sans bloc refusal (obligation équivalente)")
        else:
            need(rf, ["obligation", "equivalent_part", "obligation_source", "reclassification_rule"], f"{where} refusal")
            if rf.get("obligation") not in OBLIGATIONS:
                err(f"{where} : refusal.obligation inconnue")
            check_src(rf.get("obligation_source"), where)
            sq = sources.get(rf.get("obligation_source"), {}).get("quote", "")
            if rf.get("obligation") and not sq.startswith(f"| {rf['obligation']} |"):
                err(f"{where} : la source du refus n'est pas la ligne de {rf.get('obligation')}")
    elif "refusal" in c and "reclassification_motif" not in c:
        err(f"{where} : verdict {v} avec un bloc de refus et sans reclassification_motif : hypothèse refusée reclassée sans motif")


# ---------------------------------------------------------------- HYP-01..20
for i in range(1, 21):
    hid = f"HYP-{i:02d}"
    if hid not in hyps:
        err(f"{hid} : absente du registre")
        continue
    h = hyps[hid]
    need(h, ["id", "statement", "statement_source", "catalogue_scope", "catalogue_scope_source", "nature", "scope", "excludes",
             "used_by_obligations", "used_by_men", "justification", "formulation_ambiguities", "circularity", "removed_by_capabilities"
             if hid not in ("HYP-07", "HYP-17", "HYP-12") else "id"], hid)
    n, cells = cat_hyp.get(hid, (None, None))
    if cells and (h["statement"] != cells[1] or h["catalogue_scope"] != cells[2]):
        err(f"{hid} : énoncé ou portée différent du catalogue à la baseline")
    if n and h.get("catalogue_line") != n:
        err(f"{hid} : ligne du catalogue {h.get('catalogue_line')} au lieu de {n}")
    check_src(h["statement_source"], hid)
    check_src(h["catalogue_scope_source"], hid)
    if h["statement_source"] in sources and sources[h["statement_source"]]["quote"] != h["statement"]:
        err(f"{hid} : la citation de la source n'est pas l'énoncé exact")
    if h["nature"] not in NATURES:
        err(f"{hid} : nature inconnue {h['nature']}")
    sc = h["scope"]
    need(sc, ["actors", "components", "modes", "backends"], f"{hid} portée")
    for m in sc.get("modes", []):
        if m not in MODES:
            err(f"{hid} : mode inconnu {m}")
    for b in sc.get("backends", []):
        if b not in BACKENDS:
            err(f"{hid} : backend inconnu {b}")
    j = h["justification"]
    if j["state"] not in STATES:
        err(f"{hid} : état de justification inconnu {j['state']}")
    if not j.get("facets"):
        err(f"{hid} : aucune facette de justification")
    else:
        check_facets(j["facets"], hid)
        weakest = min((f["state"] for f in j["facets"]), key=lambda s: ORDER.index(s) if s in ORDER else 99)
        if j["state"] != weakest:
            err(f"{hid} : état {j['state']} différent de la facette la moins justifiée ({weakest})")
    check_circ(h["circularity"], hid, [o for o in h["used_by_obligations"]] if len(h["used_by_obligations"]) < 51 else None)
    if h["circularity"]["verdict"] == "non_hypothese_renvoyee" and not h.get("dependency_kind"):
        err(f"{hid} : renvoyée sans dependency_kind (la liste d'obligations n'est pas une dépendance)")
    for o in h["used_by_obligations"]:
        if o not in OBLIGATIONS:
            err(f"{hid} : obligation inconnue {o}")
    for m in h["used_by_men"]:
        if not re.fullmatch(r"MEN-(0[1-9]|[12]\d|30)", m):
            err(f"{hid} : scénario inconnu {m}")
    for d in h["depends_on_hyp"]:
        if d not in NODES:
            err(f"{hid} : dépendance inconnue {d}")
    for c in h["removed_by_capabilities"]:
        if c not in CAPS:
            err(f"{hid} : capacité inconnue {c} (adversary.yaml)")
    for t in h["importing_lots"] + h.get("measure_lots", []):
        if t not in TASKS:
            err(f"{hid} : lot inconnu {t}")
    if not h["importing_lots"] and hid not in ("HYP-17",):
        err(f"{hid} : aucun lot importateur")
    if not h["formulation_ambiguities"]:
        err(f"{hid} : ambiguïtés de formulation non renseignées")
for hid in hyps:
    if hid not in cat_hyp:
        err(f"{hid} : hors catalogue")

# ---------------------------------------------------------------- candidates
for cid, c in cands.items():
    need(c, ["id", "kind", "title", "statement", "nature", "origin", "why_needed", "would_justify", "without_it", "proposed_state",
             "obligations", "circularity", "importing_lots"], cid)
    if not re.fullmatch(r"HC-\d\d", cid):
        err(f"{cid} : forme d'identifiant")
    if c["kind"] not in ("hypothese", "limite"):
        err(f"{cid} : kind inconnu")
    if c["nature"] not in NATURES:
        err(f"{cid} : nature inconnue {c['nature']}")
    if c["proposed_state"] not in STATES:
        err(f"{cid} : état proposé inconnu {c['proposed_state']}")
    if c.get("status") != "proposition" or c.get("added_to_catalogue") is not False:
        err(f"{cid} : doit rester une proposition hors catalogue")
    check_circ(c["circularity"], cid, c["obligations"])
    for o in c["obligations"]:
        if o not in OBLIGATIONS:
            err(f"{cid} : obligation inconnue {o}")
    for d in c["depends_on_hyp"]:
        if d not in NODES:
            err(f"{cid} : dépendance inconnue {d}")
    for t in c["importing_lots"]:
        if t not in TASKS:
            err(f"{cid} : lot inconnu {t}")
    for m in c["modes"]:
        if m not in MODES:
            err(f"{cid} : mode inconnu {m}")
    for b in c["backends"]:
        if b not in BACKENDS:
            err(f"{cid} : backend inconnu {b}")
    if c["circularity"]["verdict"] == "circulaire_refusee" and "enonce" in c:
        err(f"{cid} : refusée mais conservée comme hypothèse")
if "HC-09" in cands:
    st = cands["HC-09"]["statement"]
    if "CAP-STO-03" not in st or "network.toml" not in st or "rechargement" not in st:
        err("HC-09 : doit laisser l'édition de network.toml, le rechargement et l'abaissement local dans le modèle (CAP-STO-03)")
    if cands["HC-09"]["circularity"]["verdict"] != "partielle_a_borner":
        err("HC-09 : verdict de circularité attendu partielle_a_borner avec la borne CAP-STO-03")
if "HC-03" in cands and "DEC-13" not in (cands["HC-03"]["without_it"] + cands["HC-03"]["why_needed"]):
    err("HC-03 : la réserve de DEC-13 (revue spécialisée) manque")
origins = " ".join(" ".join(c["origin"]) for c in cands.values())
for g in sorted(GAPS):
    if not re.search(rf"\b{g}\b", origins):
        err(f"trou de NOTIONS.md {g} sans proposition HC- (ni dans une origine)")
for d in ("D-44", "D-49"):
    if d not in origins and f"AUD-08 {d}" not in origins:
        err(f"écart {d} sans proposition HC-")

# ---------------------------------------------------------------- IMP orientées par gate.yaml
to_hyp = sorted(e["id"] for e in GATE["implicit"] if "SPEC-HYPOTHESES" in e.get("to", []))
cards = doc["gate_imp_cards"]
for i in to_hyp:
    if i not in cards and i not in doc["imp_not_hypotheses"]:
        err(f"{i} : orientée vers SPEC-HYPOTHESES sans fiche ni motif")
for i, cid in cards.items():
    if i not in IMPL:
        err(f"{i} : IMP absente du registre AUD-06")
    if cid not in cands:
        err(f"{i} : fiche {cid} absente")
    elif i not in " ".join(cands[cid]["origin"]):
        err(f"{cid} : l'origine ne cite pas {i}")
for i in doc["imp_not_hypotheses"]:
    if i not in IMPL:
        err(f"{i} : IMP absente du registre")
if sorted(cards) != sorted(i for i in to_hyp):
    err(f"cartes d'IMP différentes de gate.yaml : {sorted(cards)} contre {to_hyp}")

# ---------------------------------------------------------------- H-ETAT03
want = {f"H-ETAT03-{b}-{m}" for b in ("linux", "wgnt") for m in ("ml_kem", "static_psk")}
if set(hetat) != want:
    err(f"fiches H-ETAT03 attendues {sorted(want)}, trouvées {sorted(hetat)}")
for hid, e in hetat.items():
    need(e, ["backend", "mode", "content", "exact_claim", "states_what", "non_equivalence", "removal_test", "measure_required",
             "inherited_by", "depends_on_hyp", "imports"], hid)
    if e.get("discharged") is not False:
        err(f"{hid} : une fiche H-ETAT03 ne peut jamais être déchargée sans mesure sur cible")
    parts = {c["part"] for c in e["content"]}
    need_parts = {"IMP-01", "IMP-02", "HYP-09"} if e["mode"] == "ml_kem" else {"IMP-02", "HYP-09"}
    if parts != need_parts:
        err(f"{hid} : contenu {sorted(parts)} au lieu de {sorted(need_parts)}")
    for l in ("TLA-04", "TIM-06", "CMP-05"):
        if l not in e["inherited_by"]:
            err(f"{hid} : doit être héritée par {l}")
    ne = e["non_equivalence"]
    need(ne, ["statement", "arguments", "status"], f"{hid} non-équivalence")
    if len(ne.get("arguments", [])) < 3:
        err(f"{hid} : argument de non-équivalence insuffisant")
    need(e["removal_test"], ["expectation", "status"], f"{hid} test de retrait")
    if len(e["removal_test"].get("expectation", "")) < 80 or "ETAT-03" not in e["removal_test"].get("expectation", ""):
        err(f"{hid} : test de retrait vide ou sans lien avec ETAT-03")
    ob_src = e.get("obligation_statement_source")
    check_src(ob_src, hid)
    ob_txt = sources.get(ob_src, {}).get("quote", "")
    cellET = cat_et03 if "cat_et03" in globals() else ""
    if len(ne.get("statement", "")) < 80 or ne["statement"].strip() == cellET.strip():
        err(f"{hid} : énoncé de non-équivalence absent ou identique à l'énoncé de l'obligation")
    if cellET and (cellET[:60] in " ".join(ne.get("arguments", [])) and len(cellET) > 60 and ne["statement"].count(cellET[:60]) > 1):
        err(f"{hid} : l'argument de non-équivalence recopie l'obligation")
    if not any("ETAT-03" in a_ for a_ in ne.get("arguments", [])) or not any("H-ETAT03" in a_ for a_ in ne.get("arguments", [])):
        err(f"{hid} : les arguments de non-équivalence doivent nommer ETAT-03 et H-ETAT03")
    for a_ in ne.get("arguments", []):
        if len(a_) < 40:
            err(f"{hid} : argument de non-équivalence trop court")
    if not e.get("states_what") or "established_what" in e:
        err(f"{hid} : champ states_what (« énonce ») requis, established_what interdit")
    if not e.get("identical_content_note") or not e.get("imp01_nature"):
        err(f"{hid} : notes du relecteur (contenu identique par backend, nature d'IMP-01) absentes")
    if e["mode"] == "ml_kem" and "réfuter" not in e["imp01_nature"]:
        err(f"{hid} : IMP-01 doit être dite propriété de course que la mesure peut réfuter mais pas établir")
    ra = e.get("reviewer_approval", {})
    if ra.get("decision") != "approuvé sous condition" or len(ra.get("conditions", [])) < 4:
        err(f"{hid} : approbation du relecteur absente ou sans conditions")
    mr = e["measure_required"]
    need(mr, ["items", "protocols", "status"], f"{hid} mesure")
    if mr.get("available") is not False:
        err(f"{hid} : aucune cible n'est disponible, `available` doit être faux")
    for t in mr["protocols"]:
        if t not in TASKS:
            err(f"{hid} : protocole inconnu {t}")
    for d in e["depends_on_hyp"]:
        if d not in NODES:
            err(f"{hid} : dépendance inconnue {d}")
    for t in e["inherited_by"]:
        if t not in TASKS:
            err(f"{hid} : lot inconnu {t}")
for m_ in ("ml_kem", "static_psk"):
    a_, b_ = hetat.get(f"H-ETAT03-linux-{m_}"), hetat.get(f"H-ETAT03-wgnt-{m_}")
    if a_ and b_ and [c["text"] for c in a_["content"]] != [c["text"] for c in b_["content"]]:
        err(f"H-ETAT03 {m_} : contenus linux et wgnt différents sans source propre à WireGuard-NT")
if re.search(r"discharged:\s*true", raw, re.I):
    err("une fiche est marquée déchargée")
if hetat.get("H-ETAT03-linux-static_psk") and "IMP-01" in {c["part"] for c in hetat["H-ETAT03-linux-static_psk"]["content"]}:
    err("H-ETAT03-*-static_psk : IMP-01 est vide en static_psk")

# ---------------------------------------------------------------- graphe sans cycle
adj = {}
for e in doc["graph"]["hyp_edges"]:
    if e["from"] not in NODES or e["to"] not in NODES:
        err(f"graphe : nœud inconnu dans {e['from']} vers {e['to']}")
        continue
    adj.setdefault(e["from"], set()).add(e["to"])
state = {}


def dfs(u, path):
    state[u] = 1
    for v in adj.get(u, ()):
        if state.get(v) == 1:
            err(f"graphe : cycle {' -> '.join(path + [u, v])}")
        elif v not in state:
            dfs(v, path + [u])
    state[u] = 2


for u in list(adj):
    if u not in state:
        dfs(u, [])
# arêtes déclarées = champs depends_on_hyp
declared = {(x["id"], d) for x in list(hyps.values()) + list(cands.values()) + list(hetat.values()) for d in x["depends_on_hyp"]}
listed = {(e["from"], e["to"]) for e in doc["graph"]["hyp_edges"]}
if declared != listed:
    err("graphe : arêtes différentes des champs depends_on_hyp")

# ---------------------------------------------------------------- garanties importées (N6)
ig = doc["imported_guarantees"]
for f in ("producer", "revision", "verdict", "transitive_hypotheses", "backend", "mode"):
    if f not in ig["schema"]["fields"]:
        err(f"garanties importées : champ {f} absent du schéma")
for g in ig["candidate_imports"]:
    need(g, ["id", "producer", "revision", "verdict", "transitive_hypotheses", "backend", "mode"], f"import {g.get('id')}")
    for h in g["transitive_hypotheses"]:
        if h not in hyps:
            err(f"import {g['id']} : hypothèse inconnue {h}")
if not ig.get("non_initial_state_declaration"):
    err("garanties importées : déclaration de l'état non initial absente")

# ---------------------------------------------------------------- non-vacuité
nv = {x["id"]: x for x in doc["nonvacuity"]}
for mode in ("ml_kem", "static_psk"):
    if not any(x["mode"] in (mode, "both") for x in nv.values()):
        err(f"non-vacuité : aucune condition pour le mode {mode}")
for k in ("NV-01", "NV-02"):
    if k not in nv:
        err(f"non-vacuité : {k} absente")
if "NV-02" in nv and "inatteignable" not in nv["NV-02"]["status"]:
    err("NV-02 : doit signaler que static_psk est probablement inatteignable côté Orion par import")
if "NV-01" in nv and not nv["NV-01"]["status"].startswith("non établie"):
    err("NV-01 : précondition nommée à déclarer non établie")
for x in nv.values():
    check_src(x["source"], x["id"])

# ---------------------------------------------------------------- AMB-89
a89 = doc["amb_89"]
need(a89, ["sample", "readings", "opinion", "status", "population", "sample_method"], "amb_89")
samp = a89["sample"]
ids = [s["id"] for s in samp]
if len(set(ids)) != len(ids):
    err("amb_89 : échantillon avec doublons")
if len(set(ids)) < 15:
    err(f"amb_89 : {len(set(ids))} dispositions échantillonnées, 15 au moins demandées")
for s in samp:
    d = DECISIONS.get(s["id"])
    if d is None:
        err(f"amb_89 : disposition {s['id']} absente d'AUD-02")
        continue
    if d["status_v5"] != "unclear":
        err(f"amb_89 : {s['id']} n'est pas `unclear`")
    if d["relation"] != s["relation"]:
        err(f"amb_89 : {s['id']} relation {s['relation']} différente d'AUD-02 ({d['relation']})")
    need(s, ["adr_source", "would_carry", "carried_item", "effect_under_L1"], f"amb_89 {s['id']}")
    check_src(s["adr_source"], f"amb_89 {s['id']}")
    for c in s["contract_counterpart"]:
        check_src(c, f"amb_89 {s['id']}")
    if not s["contract_counterpart"] and not s.get("contract_search"):
        err(f"amb_89 {s['id']} : ni contrepartie du contrat ni mention de recherche")
cnt = a89["counts"]
if cnt["sampled"] != len(samp):
    err("amb_89 : effectif de l'échantillon incohérent")
byc = {}
for s in samp:
    byc[s["would_carry"]] = byc.get(s["would_carry"], 0) + 1
if (byc.get("exigence", 0) != cnt["carry_requirement_absent_from_contract"]
        or byc.get("exigence contraire", 0) != cnt["carry_requirement_contrary_to_contract"]
        or byc.get("information absente du contrat", 0) != cnt["carry_information_absent_from_contract"]
        or byc.get("aucune", 0) != cnt["carry_nothing_new"]):
    err(f"amb_89 : décompte incohérent avec l'échantillon {byc}")
op = a89["opinion"]
need(op, ["recommendation", "L1", "L2", "L3", "conditions", "status"], "amb_89 avis")
if "approuv" not in op.get("status", ""):
    err("amb_89 : l'avis doit inscrire l'approbation du relecteur")
conds = {c["id"] for c in op.get("conditions", [])}
for k in range(1, 8):
    if f"L1-{k}" not in conds:
        err(f"amb_89 : condition L1-{k} absente")
l11 = next((c["text"] for c in op.get("conditions", []) if c["id"] == "L1-1"), "")
for need_id in ("A-V4-104", "A-V4-133", "A-V4-134"):
    if need_id not in l11:
        err(f"amb_89 : L1-1 doit inclure {need_id}")
if "A-AM1-49" not in a89.get("scope_excludes", []):
    err("amb_89 : A-AM1-49 doit sortir du champ de L1 (L1-5)")
if a89.get("what_l1_loses") is None or len(a89["what_l1_loses"]) < 4:
    err("amb_89 : ce que L1 fait perdre n'est pas dit")
rs = a89.get("reviewer_sample", [])
if len(rs) != 8:
    err("amb_89 : les 8 dispositions du relecteur doivent figurer")
for r_ in rs:
    d_ = DECISIONS.get(r_["id"])
    if d_ is None or d_["status_v5"] != "unclear" or d_["relation"] != r_["relation"]:
        err(f"amb_89 : disposition du relecteur {r_['id']} incohérente avec AUD-02")
if "approuv" not in a89.get("status", ""):
    err("amb_89 : l'approbation du relecteur n'est pas inscrite")
if not doc.get("reviewer_approvals") or len(doc["reviewer_approvals"]) < 5:
    err("reviewer_approvals : approbations de AMB-89 et des quatre fiches H-ETAT03 requises")
unclear_all = [d for d in DECISIONS.values() if d["status_v5"] == "unclear"]
if len(unclear_all) != 79:
    err(f"AUD-02 : {len(unclear_all)} dispositions unclear au lieu de 79")

# ---------------------------------------------------------------- ambiguïtés adressées à SPEC-HYPOTHESES
addressed = sorted(a for a, v in AMB.items() if "SPEC-HYPOTHESES" in v.get("lots", []))
treated = {a["id"] for a in doc["ambiguities"]}
unhandled = {a["id"] for a in doc.get("ambiguities_unhandled", [])}
for a in addressed:
    if a not in treated and a not in unhandled:
        err(f"ambiguïté {a} adressée à SPEC-HYPOTHESES ni traitée ni listée")
for a in doc["ambiguities"]:
    need(a, ["id", "treated_in", "note"], f"ambiguïté {a.get('id')}")
    if a["id"] not in AMB:
        err(f"ambiguïté {a['id']} absente du registre")

# ---------------------------------------------------------------- registres cités
for m in set(re.findall(r"\bAMB-\d+\b", raw)):
    if m not in AMB:
        err(f"AMB cité mais absent du registre : {m}")
for m in set(re.findall(r"\bIMP-\d+\b", raw)):
    if m not in IMPL:
        err(f"IMP cité mais absent du registre : {m}")
for m in set(re.findall(r"\bCT-\d+\b", raw)):
    if m not in CT:
        err(f"CT cité mais absent du registre : {m}")
for m in set(re.findall(r"\bQ-\d+\b", raw)):
    if m not in QS:
        err(f"Q cité mais absent de OPEN-QUESTIONS.md : {m}")
for m in set(re.findall(r"\bD-\d+\b", raw)):
    if m not in DS:
        err(f"écart D cité mais absent d'AUD-08 : {m}")
for m in set(re.findall(r"\bHYP-(\d+)\b", raw)):
    if not 1 <= int(m) <= 20:
        err(f"HYP-{m} hors du catalogue")
for m in set(re.findall(r"\bCAP-[A-Z]+-\d\d\b", raw)):
    if m not in CAPS:
        err(f"capacité citée mais absente d'adversary.yaml : {m}")
for pat in ("TO" + "DO", "FIX" + "ME", "T" + "BD"):
    if re.search(rf"\b{pat}\b", raw):
        err(f"marqueur interdit {pat}")

# ---------------------------------------------------------------- .md contre YAML
md = (HERE / "SPEC-HYPOTHESES.md").read_text(encoding="utf-8")
for must in ("## Approbations du relecteur (DEC-13)", "## Corrections après revue B12", "Désaccords et points ouverts", "Propositions soumises à l'approbation du relecteur"):
    if must not in md:
        err(f"SPEC-HYPOTHESES.md : section absente « {must} »")
if "Ce qu'elle établit" in md:
    err("SPEC-HYPOTHESES.md : colonne « Ce qu'elle établit » à renommer « Ce qu'elle énonce »")
if "Ce qu'elle énonce" not in md:
    err("SPEC-HYPOTHESES.md : colonne « Ce qu'elle énonce » absente")
for x in list(cands) + list(hetat):
    if x not in md:
        err(f"SPEC-HYPOTHESES.md : {x} absent")
mdh = {}
for m_ in re.finditer(r"^\| (HYP-\d\d) \| .* \| ([^|]+) \| ([a-z_]+) \|$", md, re.M):
    mdh[m_.group(1)] = (m_.group(2).strip(), m_.group(3))
for hid, h in hyps.items():
    if mdh.get(hid) != (h["justification"]["state"], h["circularity"]["verdict"]):
        err(f"SPEC-HYPOTHESES.md : état ou circularité de {hid} différent du YAML ({mdh.get(hid)})")
sc_ = doc["summary_counts"]
calc = {}
for x in list(hyps.values()) + list(cands.values()):
    calc[x["circularity"]["verdict"]] = calc.get(x["circularity"]["verdict"], 0) + 1
if sc_["circularity"] != calc:
    err("summary_counts.circularity différent du calcul")
calc_s = {}
for h in hyps.values():
    if h["circularity"]["verdict"] != "non_hypothese_renvoyee":
        calc_s[h["justification"]["state"]] = calc_s.get(h["justification"]["state"], 0) + 1
if sc_.get("states_excluding_renvoyees") != calc_s:
    err("summary_counts.states_excluding_renvoyees différent du calcul")

# ---------------------------------------------------------------- bilan
circ = {}
for x in list(hyps.values()) + list(cands.values()):
    circ[x["circularity"]["verdict"]] = circ.get(x["circularity"]["verdict"], 0) + 1
states = {}
for h in hyps.values():
    states[h["justification"]["state"]] = states.get(h["justification"]["state"], 0) + 1
print(f"hypothèses: {len(hyps)}  candidates: {len(cands)}  fiches H-ETAT03: {len(hetat)}  sources: {len(sources)}")
print(f"états des 20 HYP: {states}")
print(f"circularité (HYP + HC): {circ}")
print(f"états des HYP hors renvoyées (HYP-07, HYP-17): {calc_s}")
print(f"arêtes hypothèse vers hypothèse: {len(declared)}  échantillon AMB-89: {len(samp)}")
print(f"IMP orientées vers SPEC-HYPOTHESES: {to_hyp}")
print(f"ambiguïtés adressées à SPEC-HYPOTHESES: {addressed} ; traitées: {sorted(treated)}")
print(f"errors: {len(ERRORS)}")
sys.exit(1 if ERRORS else 0)
