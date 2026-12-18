#!/usr/bin/env python3
"""Validateur commun d'EXP-01 (handshake WireGuard Linux) et d'EXP-02 (handshake WireGuard-NT), B46.

Un seul validateur pour les deux lots : ils ont le même schéma (grandeurs locales, contrat d'observation, ordres, chemin
du code, protocole, trace attendue) et la symétrie Linux / Windows est elle-même contrôlée (E-17), ce qu'un validateur par
lot ne pourrait pas faire sans se dupliquer. Il lit EXP-PLAN (plan, validateur de référentiel) sans rien y écrire.

Contrôle, pour chaque lot, le fichier machine `exp-0N.yaml`, `EXP-0N.md` et `result-EXP-0N.yaml` contre le plan et les
registres du référentiel, puis rejoue les cas invalides de `exp-01/invalid/` et `exp-02/invalid/` : chacun doit être refusé
pour la règle qu'il nomme. Aucune mesure, aucun réseau, aucun cargo. Exécution :
    python3 -I formal/validation/exp-01/check_exp_0102.py
Dernière ligne : `errors: N`. Le dépôt est cherché depuis ce fichier, ou dans EXP_0102_ROOT (copie hors dépôt).
"""
import copy
import glob
import hashlib
import importlib.util
import os
import json
import re
import sys

import yaml

sys.dont_write_bytecode = True  # rien ne s'écrit dans exp-plan/ ni dans exp-01/

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("EXP_0102_ROOT") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))
LOT_DIR = {"EXP-01": "formal/validation/exp-01", "EXP-02": "formal/validation/exp-02"}

RULES = {
    "E-00": "Un document mal formé est un constat, jamais une exception.",
    "E-01": "Identité du lot : task, batch, label protocole, verdict ouverte, target_real faux, dépendances du registre, champ open.",
    "E-02": "Le rattachement (obligations, contrats, variantes, clauses, hypothèses, plateformes, grandeurs, événements) est celui de la ligne du lot dans EXP-PLAN.",
    "E-03": "Tout identifiant cité existe : référentiel, EXP-PLAN, grandeurs et intervalles locaux ; aucune clause refusée d'IFC en appui.",
    "E-04": "Une grandeur locale porte un seul genre d'instant, un événement de ce genre, une horloge, un instrument et une plateforme du lot déclarés.",
    "E-05": "Le contrat d'observation couvre chaque grandeur, avec l'instrument du plan, la résolution, ce qui est permis et ce qui ne l'est pas.",
    "E-06": "Aucune grandeur ne mélange pose, handshake et observation : une famille, une horloge par type d'événement de trace ; toute durée croisant des familles ou des horloges passe par un intervalle déclaré et son pont d'horloge.",
    "E-07": "Les ordres sont déclarés exacts ou encadrés ; un ordre qui croise des familles ou des horloges est encadré et dit ce qu'il ne conclut pas ; une chaîne pose, handshake, confirmation existe.",
    "E-08": "Le chemin du code est relu : fichier, ligne et symbole existent ; les sources tierces portent version et sha256 du plan ; une source non lue n'est jamais citée comme lue.",
    "E-09": "Le protocole écrit l'attendu avant l'exécution, ordonne instrument, pose, handshake, observation, confirmation, donne des critères de réussite et d'échec, une contre-épreuve et la reproduction.",
    "E-10": "La trace attendue a ses champs obligatoires, son horloge de référence et couvre pose, handshake, observation et confirmation.",
    "E-11": "L'exemple de trace est marqué synthétique, jamais mesuré, et conforme au schéma.",
    "E-12": "Aucun secret dans les fichiers : empreintes de 12 caractères seulement, aucune clé en base 64, aucun champ de clé.",
    "E-13": "Les conversions d'unité sont déclarées et leurs constantes recalculées.",
    "E-14": "result-EXP-0N.yaml est valide pour PROP-SCHEMA, protocole ouverte, entrées du dépôt existantes aux empreintes bien formées (hexadécimal minuscule, 40 ou 64 caractères), limites et outil honnêtes ; une entrée modifiée depuis la production est une note de péremption (suivie par IND-01), jamais une erreur.",
    "E-15": "EXP-0N.md : en-tête étendu, sections, mention de chaque élément du fichier machine.",
    "E-16": "Aucun chemin personnel ni marqueur de reste à faire dans les livrables.",
    "E-17": "Symétrie Linux et Windows : mêmes phases, mêmes étapes, mêmes champs de trace, mêmes genres locaux.",
    "E-18": "Chaque grandeur, genre ou intervalle défini localement est déclaré comme manque d'EXP-PLAN.",
    "E-19": "Chaque règle hors E-19 a au moins un cas invalide qui la déclenche ; quatre cas d'auto-contrôle prouvent que le banc signale un cas mal écrit.",
}

HEADER_KEYS = ["task", "batch", "repo_sha", "inputs", "tool", "command", "bounds", "verdict", "limits", "reviewer",
               "artifacts", "label"]
SECTIONS = ["Contrat d'observation", "Chemin dans le code", "Protocole", "Trace attendue", "Ce qui reste ouvert", "Limites"]
OBSERVABILITY = {"direct", "bracket", "wire"}
PHASE_RANK = {"instrument": 0, "pose": 1, "handshake": 2, "observation": 3, "confirmation": 4}
TRACE_FIELDS = ["run_id", "trial", "origin", "platform", "peer", "event", "quantity", "family", "clock", "t", "unit",
                "value_raw", "psk_fingerprint", "instrument", "source_ref"]
FORBIDDEN_FIELD = re.compile(r"(psk|key|secret|private|cle)", re.I)
DURATION_FIELD = re.compile(r"(duration|delta|latency|delay|duree|delai|elapsed)", re.I)
REQUIRED_REPRO = {"versions", "commit-des-criteres", "sha256-des-traces"}
UNIX_FROM_1601_100NS = 11644473600 * 10**7
B64_KEY = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")
PERSONAL = re.compile(r"/ho" + r"me/[A-Za-z0-9_.-]+|/Users/[A-Za-z0-9_.-]+|[A-Za-z]:\\Users\\")
MEASURED_PHRASES = [
    re.compile(r"(?i)\b(?:trace|exemple|ligne|essai)s?\s+(?:a été |ont été |est |sont )?(?:mesuré|tiré)"),
    re.compile(r"(?i)\b(?:a|ont) été mesuré"),
    re.compile(r"(?i)mesuré[es]?s? sur (?:la |une )?cible"),
    re.compile(r"(?i)origin[\"']?\s*[:=]\s*[\"']?measured"),
    re.compile(r"(?i)measured[\"']?\s*[:=]\s*true"),
    re.compile(r"(?i)\bmesuré le\b"),
]
RESTE_RE = re.compile(r"\b(?:" + "TO" + "DO|FIX" + r"ME)\b")
LOCAL_ID = {
    "q": re.compile(r"(?<![A-Za-z])Q-\d\d\b"),
    "lq": re.compile(r"\bLQ-\d\d-\d\d\b"),
    "ins": re.compile(r"\bINS-\d\d\b"),
    "mh": re.compile(r"\bMH-\d\d\b"),
    "tp": re.compile(r"\bTP-\d\d\b"),
    "int": re.compile(r"(?<![A-Za-z])INT-\d\d\b"),
    "lint": re.compile(r"\bLINT-\d\d-\d\d\b"),
    "vc": re.compile(r"\bVC-\d\d\b"),
    "ac": re.compile(r"\bAC-\d\d\b"),
    "ir": re.compile(r"\bIR-\d\d\b"),
    "plt": re.compile(r"\bPLT-[A-Z]+\b"),
    "ck": re.compile(r"\bCK-[A-Z]+(?:-[A-Z]+)?\b"),
}


def _plan_mod():
    path = os.path.join(ROOT, "formal/validation/exp-plan/check_exp_plan.py")
    os.environ["EXP_PLAN_ROOT"] = ROOT
    spec = importlib.util.spec_from_file_location("check_exp_plan_for_exp_0102", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PM = _plan_mod()
_lst, _dct, _blank, _strings = PM._lst, PM._dct, PM._blank, PM._strings


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _ids(seq, key="id"):
    return [x.get(key) for x in _lst(seq) if isinstance(x, dict)]


# --------------------------------------------------------------------------- données du plan

def load_plan():
    plan = _load(os.path.join(ROOT, "formal/validation/exp-plan/exp-plan.yaml"))
    kinds = _dct(plan.get("instant_kinds"))
    return {
        "plan": plan,
        "quantities": {q["id"]: q for q in _lst(plan.get("quantities")) if isinstance(q, dict)},
        "instruments": {i["id"]: i for i in _lst(plan.get("instruments")) if isinstance(i, dict)},
        "clocks": set(_ids(plan.get("clocks"))),
        "kinds": kinds,
        "intervals": {i["id"]: i for i in _lst(plan.get("intervals")) if isinstance(i, dict)},
        "mh": set(_ids(plan.get("measurement_hypotheses"))),
        "tps": {t["id"]: t for t in _lst(plan.get("third_party_sources")) if isinstance(t, dict)},
        "platforms": set(_ids(plan.get("platforms"))),
        "vc": set(_ids(plan.get("validation_conditions"))),
        "ac": set(_ids(_dct(plan.get("access")).get("requirements"))),
        "ir": set(_ids(plan.get("instrumentation_rules"))),
        "rows": {l["id"]: l for l in _lst(plan.get("lots")) if isinstance(l, dict)},
    }


def kinds_of(doc, P):
    k = dict(P["kinds"])
    for name, v in _dct(_dct(doc).get("local_instant_kinds")).items():
        k[name] = v
    return k


def family_of_kind(kinds, name):
    return _dct(kinds.get(name) if isinstance(name, str) else None).get("family")


def quantity_table(doc, P):
    """Grandeurs d'un lot : celles du plan que le lot reprend, puis ses grandeurs locales."""
    table = {}
    for q in _lst(_dct(doc).get("plan_quantities")):
        if isinstance(q, str) and q in P["quantities"]:
            table[q] = P["quantities"][q]
    for q in _lst(_dct(doc).get("local_quantities")):
        if isinstance(q, dict) and isinstance(q.get("id"), str):
            table[q["id"]] = q
    return table


def lq_pool(docs):
    pool = set()
    for d in docs:
        pool |= {q.get("id") for q in _lst(_dct(d).get("local_quantities")) if isinstance(q, dict)}
    return pool


def lint_pool(docs):
    pool = set()
    for d in docs:
        pool |= {q.get("id") for q in _lst(_dct(d).get("local_intervals")) if isinstance(q, dict)}
    return pool


# --------------------------------------------------------------------------- règles sur le fichier machine

def validate_lot(lot, doc, ref, P, all_docs):
    try:
        return _validate_lot(lot, doc, ref, P, all_docs)
    except Exception as exc:  # un document mal formé est un constat
        return [("E-00", f"{lot} : le document n'a pas pu être lu ({type(exc).__name__}: {exc})")]


def _validate_lot(lot, doc, ref, P, all_docs):
    f = []

    def add(rule, msg):
        f.append((rule, f"{lot} : {msg}"))

    if not isinstance(doc, dict):
        return [("E-00", f"{lot} : le fichier machine n'est pas un mapping")]
    n = lot[-2:]
    kinds = kinds_of(doc, P)
    plats = _lst(doc.get("platforms"))
    row = _dct(P["rows"].get(lot))
    task = ref["tasks"].get(lot) or {}
    quantities = quantity_table(doc, P)

    # E-01 identité
    if doc.get("task") != lot or doc.get("lot") != lot:
        add("E-01", f"task et lot doivent être {lot}")
    if doc.get("batch") != "B46":
        add("E-01", "batch doit être B46")
    if doc.get("label") != "protocole":
        add("E-01", f"label {doc.get('label')!r}, attendu 'protocole'")
    if doc.get("verdict") != "ouverte":
        add("E-01", f"verdict {doc.get('verdict')!r}, attendu 'ouverte'")
    if doc.get("target_real") is not False:
        add("E-01", "target_real doit être faux")
    if set(_lst(doc.get("depends_on"))) != set(task.get("depends_on") or []):
        add("E-01", f"depends_on {_lst(doc.get('depends_on'))} ≠ registre {task.get('depends_on')}")
    if _blank(doc.get("open")):
        add("E-01", "le champ open (mesure requise) est vide")
    if _blank(_dct(doc.get("baseline")).get("repo_sha")):
        add("E-01", "baseline.repo_sha est vide")

    # E-02 rattachement à la ligne du lot
    if set(_lst(doc.get("obligations"))) != set(task.get("obligations") or []):
        add("E-02", f"obligations {_lst(doc.get('obligations'))} ≠ registre {task.get('obligations')}")
    for key in ("obligations", "contracts", "variants", "clauses", "hypotheses", "platforms"):
        if set(_lst(doc.get(key))) != set(_lst(row.get(key))):
            add("E-02", f"{key} {sorted(map(str, _lst(doc.get(key))))} ≠ ligne du lot dans EXP-PLAN {sorted(map(str, _lst(row.get(key))))}")
    if set(_lst(doc.get("plan_quantities"))) != set(_lst(row.get("quantities"))):
        add("E-02", "plan_quantities ≠ grandeurs de la ligne du lot dans EXP-PLAN")
    for e in _lst(row.get("events")):
        if e not in _lst(doc.get("events")):
            add("E-02", f"événement {e} de la ligne du lot absent")
    for fam in _lst(row.get("required_families")):
        if fam not in _lst(doc.get("required_families")):
            add("E-02", f"famille requise {fam} absente")
    for need in ("pose", "handshake", "observation", "confirmation"):
        if need not in _lst(doc.get("required_families")):
            add("E-02", f"required_families doit contenir {need}")
    for e in _lst(doc.get("events")):
        if e not in ref["events"]:
            add("E-02", f"événement {e} inconnu du référentiel")
    for m in _lst(doc.get("measurement_hypotheses")):
        if m not in P["mh"]:
            add("E-02", f"hypothèse de mesure {m} inconnue d'EXP-PLAN")
    for p in plats:
        if p not in P["platforms"]:
            add("E-02", f"plateforme {p} inconnue d'EXP-PLAN")

    # E-04 grandeurs locales
    seen = set()
    for q in _lst(doc.get("local_quantities")):
        if not isinstance(q, dict):
            add("E-04", "une grandeur locale n'est pas un mapping")
            continue
        qid = q.get("id")
        if not isinstance(qid, str) or not re.fullmatch(rf"LQ-{n}-\d\d", qid):
            add("E-04", f"identifiant de grandeur locale invalide : {qid!r} (attendu LQ-{n}-xx)")
        if qid in seen or qid in P["quantities"]:
            add("E-04", f"identifiant {qid} en double ou concurrent d'EXP-PLAN")
        seen.add(qid)
        kind = q.get("kind")
        if not isinstance(kind, str) or kind not in kinds:
            add("E-04", f"{qid} : genre d'instant {kind!r} inconnu")
        elif q.get("event") not in _lst(_dct(kinds[kind]).get("events")):
            add("E-04", f"{qid} : l'événement {q.get('event')!r} n'est pas un événement du genre {kind}")
        if q.get("event") not in ref["events"]:
            add("E-04", f"{qid} : événement {q.get('event')!r} inconnu du référentiel")
        if q.get("clock") not in P["clocks"]:
            add("E-04", f"{qid} : horloge {q.get('clock')!r} inconnue")
        ins = P["instruments"].get(q.get("instrument"))
        if ins is None:
            add("E-04", f"{qid} : instrument {q.get('instrument')!r} inconnu")
        elif q.get("platform") not in _lst(ins.get("platforms")):
            add("E-04", f"{qid} : l'instrument {q.get('instrument')} n'existe pas sur {q.get('platform')}")
        if q.get("platform") not in plats:
            add("E-04", f"{qid} : plateforme {q.get('platform')!r} hors des plateformes du lot")
        if q.get("observability") not in OBSERVABILITY:
            add("E-04", f"{qid} : observabilité {q.get('observability')!r} hors vocabulaire")
        for k in ("name", "unit", "note"):
            if _blank(q.get(k)):
                add("E-04", f"{qid} : champ {k} vide")
        if q.get("derived_from") is not None:
            if q.get("derived_from") not in P["quantities"]:
                add("E-04", f"{qid} : derived_from {q.get('derived_from')!r} n'est pas une grandeur d'EXP-PLAN")
            elif P["quantities"][q["derived_from"]].get("event") != q.get("event"):
                add("E-04", f"{qid} : l'événement diffère de celui de la grandeur d'origine")
            if q.get("conversion") not in _ids(doc.get("conversions")):
                add("E-13", f"{qid} : conversion {q.get('conversion')!r} non déclarée")
    for name, kd in _dct(doc.get("local_instant_kinds")).items():
        if name in P["kinds"]:
            add("E-04", f"genre local {name} concurrent d'un genre d'EXP-PLAN")
        if not isinstance(kd, dict) or _blank(kd.get("family")) or _blank(kd.get("events")):
            add("E-04", f"genre local {name} sans famille ou sans événement")
            continue
        for e in _lst(kd.get("events")):
            if e not in ref["events"]:
                add("E-04", f"genre local {name} : événement {e} inconnu")

    # E-05 contrat d'observation
    oc = [x for x in _lst(doc.get("observation_contract")) if isinstance(x, dict)]
    oc_q = [x.get("quantity") for x in oc]
    if len(oc_q) != len(set(oc_q)):
        add("E-05", "une grandeur a plusieurs entrées dans le contrat d'observation")
    for qid in quantities:
        if qid not in oc_q:
            add("E-05", f"la grandeur {qid} n'a pas d'entrée dans le contrat d'observation")
    for x in oc:
        qid = x.get("quantity")
        if qid not in quantities:
            add("E-05", f"contrat d'observation : grandeur {qid!r} hors du lot")
            continue
        if x.get("instrument") != quantities[qid].get("instrument"):
            add("E-05", f"{qid} : instrument {x.get('instrument')!r} ≠ celui de la grandeur {quantities[qid].get('instrument')!r}")
        for k in ("resolution", "allows", "forbids"):
            if _blank(x.get(k)):
                add("E-05", f"{qid} : champ {k} vide")

    # E-06 trois instants
    ts = _dct(doc.get("trace_schema"))
    ets = [e for e in _lst(ts.get("event_types")) if isinstance(e, dict)]
    et_q = [e.get("quantity") for e in ets]
    if len(et_q) != len(set(et_q)):
        add("E-06", "une grandeur a plusieurs types d'événement de trace")
    for qid in quantities:
        if qid not in et_q:
            add("E-06", f"la grandeur {qid} n'a pas de type d'événement de trace")
    et_by_q = {e.get("quantity"): e for e in ets}
    for e in ets:
        qid = e.get("quantity")
        q = quantities.get(qid)
        if q is None:
            add("E-06", f"type d'événement : grandeur {qid!r} hors du lot")
            continue
        fam = e.get("family")
        if not isinstance(fam, str) or "," in fam or "/" in fam or " " in fam.strip():
            add("E-06", f"{qid} : la famille doit être un seul mot, obtenu {fam!r}")
        want = family_of_kind(kinds, q.get("kind"))
        if fam != want:
            add("E-06", f"{qid} : famille {fam!r} ≠ famille du genre d'instant {want!r}")
        if e.get("clock") != q.get("clock"):
            add("E-06", f"{qid} : horloge {e.get('clock')!r} ≠ horloge de la grandeur {q.get('clock')!r}")
        if e.get("event") != q.get("event"):
            add("E-06", f"{qid} : événement {e.get('event')!r} ≠ celui de la grandeur {q.get('event')!r}")
    local_bridges = {_dct(b).get("id") for b in _lst(doc.get("local_bridges"))}
    all_int = dict(P["intervals"])
    for i in _lst(doc.get("local_intervals")):
        if isinstance(i, dict):
            all_int[i.get("id")] = i
    for d in _lst(ts.get("derived_durations")):
        d = _dct(d)
        a, b = d.get("from"), d.get("to")
        if a not in quantities or b not in quantities:
            add("E-06", f"durée {d.get('id')} : extrémité inconnue ({a}, {b})")
            continue
        iv = all_int.get(d.get("interval"))
        if iv is None:
            add("E-06", f"durée {d.get('id')} : intervalle {d.get('interval')!r} non déclaré")
            continue
        if (iv.get("from"), iv.get("to")) != (a, b):
            add("E-06", f"durée {d.get('id')} : extrémités ≠ celles de l'intervalle {d.get('interval')}")
        ca, cb = quantities[a].get("clock"), quantities[b].get("clock")
        fa = family_of_kind(kinds, quantities[a].get("kind"))
        fb = family_of_kind(kinds, quantities[b].get("kind"))
        if (ca != cb or fa != fb) and iv.get("clock_bridge") not in P["mh"] and iv.get("clock_bridge") not in local_bridges:
            add("E-06", f"durée {d.get('id')} : horloges ou familles différentes sans pont d'horloge MH déclaré")
    for b in _lst(doc.get("local_bridges")):
        b = _dct(b)
        if not re.fullmatch(rf"LMH-{n}-\d\d", str(b.get("id"))):
            add("E-06", f"pont local {b.get('id')!r} : identifiant attendu LMH-{n}-xx")
        if _blank(b.get("statement")) or _blank(b.get("scope")):
            add("E-06", f"pont local {b.get('id')} : énoncé ou portée vide")
        if b.get("exp_plan_gap") is not True:
            add("E-06", f"pont local {b.get('id')} : défini localement sans exp_plan_gap vrai")
    for i in _lst(doc.get("local_intervals")):
        i = _dct(i)
        if i.get("from") not in quantities or i.get("to") not in quantities or i.get("from") == i.get("to"):
            add("E-06", f"intervalle {i.get('id')} : extrémités invalides")
        if i.get("clock_bridge") not in P["mh"] and i.get("clock_bridge") not in local_bridges:
            add("E-06", f"intervalle {i.get('id')} : pont d'horloge {i.get('clock_bridge')!r} inconnu")
        if not re.fullmatch(rf"LINT-{n}-\d\d", str(i.get("id"))):
            add("E-06", f"intervalle {i.get('id')!r} : identifiant attendu LINT-{n}-xx")
    for fld in _lst(ts.get("fields")):
        name = str(_dct(fld).get("name", ""))
        if DURATION_FIELD.search(name):
            add("E-06", f"le champ de trace {name} est une durée : les durées se calculent à l'analyse, jamais dans la trace brute")

    # E-07 ordres
    ors = [o for o in _lst(doc.get("orderings")) if isinstance(o, dict)]
    if len({o.get("id") for o in ors}) != len(ors):
        add("E-07", "identifiants d'ordre en double")
    full_chain = False
    for o in ors:
        oid = o.get("id")
        ch = _lst(o.get("chain"))
        if o.get("kind") not in ("exact", "bracket"):
            add("E-07", f"{oid} : kind {o.get('kind')!r}, attendu exact ou bracket")
        if len(ch) < 2 or any(c not in quantities for c in ch):
            add("E-07", f"{oid} : chaîne invalide ou grandeur hors du lot")
            continue
        fams = [family_of_kind(kinds, quantities[c].get("kind")) for c in ch]
        clks = {quantities[c].get("clock") for c in ch}
        if o.get("kind") == "exact" and (len(set(fams)) > 1 or len(clks) > 1):
            add("E-07", f"{oid} : un ordre exact ne croise ni familles ni horloges")
        for k in ("concludes", "cannot_conclude"):
            if _blank(o.get(k)):
                add("E-07", f"{oid} : champ {k} vide")
        if o.get("interval") is not None and o.get("interval") not in all_int:
            add("E-07", f"{oid} : intervalle {o.get('interval')!r} non déclaré")
        try:
            ip, ih = fams.index("pose"), fams.index("handshake")
            ic = fams.index("confirmation")
            if ip < ih < ic:
                full_chain = True
        except ValueError:
            pass
    if not full_chain:
        add("E-07", "aucune chaîne ne suit pose, puis handshake, puis confirmation")

    # E-08 chemin du code et sources tierces
    cps = [c for c in _lst(doc.get("code_path")) if isinstance(c, dict)]
    if len({c.get("id") for c in cps}) != len(cps):
        add("E-08", "identifiants du chemin du code en double")
    sides = {c.get("side") for c in cps}
    if not {"gateway", "orion"} <= sides:
        add("E-08", "le chemin du code doit couvrir la gateway et Orion")
    for c in cps:
        cid = c.get("id")
        path = os.path.join(ROOT, str(c.get("file")))
        if c.get("side") not in ("gateway", "orion") or _blank(c.get("role")):
            add("E-08", f"{cid} : côté ou rôle invalide")
        if not os.path.isfile(path):
            add("E-08", f"{cid} : fichier {c.get('file')} absent du dépôt")
            continue
        lines = _read(path).splitlines()
        ln = c.get("line")
        if not isinstance(ln, int) or not 1 <= ln <= len(lines):
            add("E-08", f"{cid} : ligne {ln!r} hors du fichier")
            continue
        window = "\n".join(lines[max(0, ln - 4): ln + 3])
        if str(c.get("symbol")) not in window:
            add("E-08", f"{cid} : le symbole {c.get('symbol')!r} n'est pas à la ligne {ln} (±3) de {c.get('file')}")
    reads = [t for t in _lst(doc.get("third_party_reads")) if isinstance(t, dict)]
    if len({t.get("id") for t in reads}) != len(reads):
        add("E-08", "identifiants de lecture tierce en double")
    for t in reads:
        tid = t.get("id")
        tp = P["tps"].get(t.get("tp"))
        if tp is None:
            add("E-08", f"{tid} : source {t.get('tp')!r} inconnue d'EXP-PLAN")
            continue
        if tp.get("status") != "lu localement":
            add("E-08", f"{tid} : {t.get('tp')} est « {tp.get('status')} » dans EXP-PLAN, elle ne peut pas être citée comme lue")
            continue
        if t.get("version") != tp.get("version"):
            add("E-08", f"{tid} : version {t.get('version')!r} ≠ {tp.get('version')!r} d'EXP-PLAN")
        known = _dct(tp.get("files_sha256"))
        if t.get("file") in known:
            if t.get("sha256") != known[t.get("file")]:
                add("E-08", f"{tid} : sha256 de {t.get('file')} ≠ celui d'EXP-PLAN")
        elif t.get("additional") is not True or not re.fullmatch(r"[0-9a-f]{64}", str(t.get("sha256"))):
            add("E-08", f"{tid} : fichier {t.get('file')} absent d'EXP-PLAN sans marque additional ni sha256")
        if _blank(t.get("reads")) or not isinstance(t.get("line"), int) or _blank(t.get("symbol")):
            add("E-08", f"{tid} : ligne, symbole ou lecture manquant")
        crate = f"{tp.get('name')}-{tp.get('version')}"
        for local in glob.glob(os.path.expanduser(f"~/.cargo/registry/src/*/{crate}/src/{t.get('file')}")):
            data = open(local, "rb").read()
            if hashlib.sha256(data).hexdigest() != t.get("sha256"):
                add("E-08", f"{tid} : le fichier local {crate}/{t.get('file')} n'a pas le sha256 consigné")
            ls = data.decode("utf-8", "replace").splitlines()
            ln = t.get("line")
            if isinstance(ln, int) and 1 <= ln <= len(ls):
                if str(t.get("symbol")) not in "\n".join(ls[max(0, ln - 4): ln + 3]):
                    add("E-08", f"{tid} : le symbole {t.get('symbol')!r} n'est pas à la ligne {ln} (±3) de {crate}/{t.get('file')}")
            else:
                add("E-08", f"{tid} : ligne {ln!r} hors du fichier local")
            break
    unread = [u for u in _lst(doc.get("unread_sources")) if isinstance(u, dict)]
    if not unread:
        add("E-08", "aucune source non lue déclarée")
    for u in unread:
        tp = P["tps"].get(u.get("tp"))
        if tp is None or tp.get("status") != "non lu":
            add("E-08", f"source non lue {u.get('tp')!r} : inconnue ou lue dans EXP-PLAN")
        if "non lu" not in str(u.get("status")) or "vérifier" not in str(u.get("status")):
            add("E-08", f"source non lue {u.get('tp')!r} : le statut doit dire « non lu » et « à vérifier »")

    # E-09 protocole
    pr = _dct(doc.get("protocol"))
    pcs = [p for p in _lst(pr.get("preconditions")) if isinstance(p, dict)]
    if len(pcs) < 4 or any(_blank(p.get("id")) or _blank(p.get("text")) for p in pcs):
        add("E-09", "au moins quatre préconditions, chacune avec identifiant et texte")
    pop = _dct(pr.get("population"))
    if not isinstance(pop.get("nominal_per_mode"), int) or pop.get("nominal_per_mode", 0) < 1 \
            or not isinstance(pop.get("counter_test_each"), int) or pop.get("counter_test_each", 0) < 1 or _blank(pop.get("note")):
        add("E-09", "population des essais incomplète")
    steps = [s for s in _lst(pr.get("steps")) if isinstance(s, dict)]
    if len({s.get("id") for s in steps}) != len(steps):
        add("E-09", "identifiants d'étape en double")
    last = -1
    seen_phase = set()
    covered = set()
    for s in steps:
        sid = s.get("id")
        ph = s.get("phase")
        if ph not in PHASE_RANK:
            add("E-09", f"{sid} : phase {ph!r} inconnue")
            continue
        if PHASE_RANK[ph] < last:
            add("E-09", f"{sid} : la phase {ph} suit une phase plus tardive (ordre instrument, pose, handshake, observation, confirmation)")
        last = max(last, PHASE_RANK[ph])
        seen_phase.add(ph)
        if _blank(s.get("action")):
            add("E-09", f"{sid} : action vide")
        if _blank(s.get("expected")) or s.get("expected_written_before") is not True:
            add("E-09", f"{sid} : l'attendu doit être écrit avant l'exécution (expected non vide, expected_written_before vrai)")
        for ins in _lst(s.get("instrument")):
            i = P["instruments"].get(ins)
            if i is None:
                add("E-09", f"{sid} : instrument {ins!r} inconnu")
            elif not set(_lst(i.get("platforms"))) & set(plats):
                add("E-09", f"{sid} : l'instrument {ins} n'existe sur aucune plateforme du lot")
        if _blank(s.get("instrument")):
            add("E-09", f"{sid} : aucun instrument")
        for r in _lst(s.get("records")):
            if r not in quantities:
                add("E-09", f"{sid} : grandeur relevée {r!r} hors du lot")
            covered.add(r)
    for ph in PHASE_RANK:
        if ph not in seen_phase:
            add("E-09", f"aucune étape de la phase {ph}")
    for qid in quantities:
        if qid not in covered:
            add("E-09", f"la grandeur {qid} n'est relevée par aucune étape")
    crit = _dct(pr.get("criteria"))
    for k in ("success", "failure"):
        items = [c for c in _lst(crit.get(k)) if isinstance(c, dict)]
        if not items or any(_blank(c.get("id")) or _blank(c.get("text")) for c in items):
            add("E-09", "critères de réussite absents ou incomplets" if k == "success" else "critères d'échec absents ou incomplets")
    if _blank(crit.get("qualification")):
        add("E-09", "qualification des écarts (VC-04) absente")
    ces = [c for c in _lst(pr.get("counter_tests")) if isinstance(c, dict)]
    if not ces:
        add("E-09", "aucune contre-épreuve")
    for c in ces:
        if _blank(c.get("mutation")) or _blank(c.get("expected_failure")) or _blank(c.get("instrument")) or _blank(c.get("records")):
            add("E-09", f"contre-épreuve {c.get('id')} incomplète (mutation, instrument, grandeurs, échec attendu)")
        for r in _lst(c.get("records")):
            if r not in quantities:
                add("E-09", f"contre-épreuve {c.get('id')} : grandeur {r!r} hors du lot")
        for ins in _lst(c.get("instrument")):
            if ins not in P["instruments"]:
                add("E-09", f"contre-épreuve {c.get('id')} : instrument {ins!r} inconnu")
    rep = _dct(pr.get("reproduction"))
    if _blank(rep.get("text")) or not REQUIRED_REPRO <= set(_lst(rep.get("artifacts_required"))):
        add("E-09", "reproduction : texte et artefacts versions, commit-des-criteres, sha256-des-traces requis")

    # E-10 trace attendue
    names = [str(_dct(x).get("name")) for x in _lst(ts.get("fields"))]
    for need in TRACE_FIELDS:
        if need not in names:
            add("E-10", f"champ de trace obligatoire absent : {need}")
    if _blank(ts.get("clock_reference")) or _blank(ts.get("format")):
        add("E-10", "horloge de référence ou format de la trace non décrit")
    fams = {e.get("family") for e in ets}
    for need in ("pose", "handshake", "observation", "confirmation", "publication"):
        if need not in fams:
            add("E-10", f"la trace attendue ne couvre pas la famille {need}")

    # E-11 exemple synthétique
    ex = _dct(ts.get("synthetic_example"))
    if ex.get("synthetic") is not True or ex.get("measured") is not False:
        add("E-11", "l'exemple doit porter synthetic vrai et measured faux")
    if "SYNTHÉTIQUE" not in str(ex.get("banner", "")):
        add("E-11", "la bannière de l'exemple doit dire SYNTHÉTIQUE")
    rows = [r for r in _lst(ex.get("rows")) if isinstance(r, dict)]
    if not rows:
        add("E-11", "l'exemple de trace est vide")
    row_fams = set()
    for r in rows:
        if r.get("origin") != "synthetic":
            add("E-11", f"ligne {r.get('source_ref')} : origin {r.get('origin')!r}, attendu synthetic")
        if r.get("measured"):
            add("E-11", f"ligne {r.get('source_ref')} : marquée mesurée")
        for k in TRACE_FIELDS:
            if k not in r:
                add("E-11", f"ligne {r.get('source_ref')} : champ {k} absent")
        for k in r:
            if k not in names:
                add("E-11", f"ligne {r.get('source_ref')} : champ {k} hors du schéma")
        e = et_by_q.get(r.get("quantity"))
        if e is None:
            add("E-11", f"ligne {r.get('source_ref')} : grandeur {r.get('quantity')!r} sans type d'événement")
        else:
            for k in ("family", "clock", "event"):
                if r.get(k) != e.get(k):
                    add("E-11", f"ligne {r.get('source_ref')} : {k} {r.get(k)!r} ≠ {e.get(k)!r} du type d'événement")
            if r.get("instrument") != quantities.get(r.get("quantity"), {}).get("instrument"):
                add("E-11", f"ligne {r.get('source_ref')} : instrument ≠ celui de la grandeur")
            row_fams.add(e.get("family"))
        if r.get("platform") not in plats:
            add("E-11", f"ligne {r.get('source_ref')} : plateforme hors du lot")
        if not re.fullmatch(r"[0-9a-f]{12}", str(r.get("psk_fingerprint"))):
            add("E-11", f"ligne {r.get('source_ref')} : psk_fingerprint doit avoir 12 caractères hexadécimaux")
    for need in ("pose", "handshake", "observation", "confirmation"):
        if rows and need not in row_fams:
            add("E-11", f"l'exemple ne couvre pas la famille {need}")
    for s in _strings(doc):
        if any(rx.search(s) for rx in MEASURED_PHRASES):
            add("E-11", f"texte présentant une trace comme mesurée : {s[:60]!r}")

    # E-12 secrets
    for s in _strings(doc):
        if B64_KEY.search(s):
            add("E-12", f"valeur ressemblant à une clé en base 64 : {B64_KEY.search(s).group(0)[:10]}…")
    for nm in names:
        if FORBIDDEN_FIELD.search(nm) and nm != "psk_fingerprint":
            add("E-12", f"champ de trace {nm} : seul psk_fingerprint peut parler d'une clé")

    # E-13 conversions
    for cv in _lst(doc.get("conversions")):
        cv = _dct(cv)
        if not isinstance(cv.get("factor_ns_per_unit"), int) or cv.get("factor_ns_per_unit", 0) <= 0:
            add("E-13", f"{cv.get('id')} : facteur invalide")
        off = cv.get("offset_100ns")
        if not isinstance(off, int) or off < 0 or (off != 0 and off != UNIX_FROM_1601_100NS):
            add("E-13", f"{cv.get('id')} : décalage {off!r} ≠ 0 ni {UNIX_FROM_1601_100NS} (1601 vers 1970, en intervalles de 100 ns)")
        if _blank(cv.get("zero_means")) or _blank(cv.get("from")) or _blank(cv.get("to")):
            add("E-13", f"{cv.get('id')} : description incomplète")
    if lot == "EXP-02" and not any(isinstance(c, dict) and c.get("offset_100ns") == UNIX_FROM_1601_100NS for c in _lst(doc.get("conversions"))):
        add("E-13", "EXP-02 doit déclarer la conversion de LastHandshake (1601 vers 1970)")

    # E-18 manques d'EXP-PLAN
    gaps = [g for g in _lst(doc.get("gaps_in_exp_plan")) if isinstance(g, dict)]
    if len({g.get("id") for g in gaps}) != len(gaps) or any(_blank(g.get("id")) or _blank(g.get("text")) for g in gaps):
        add("E-18", "manques d'EXP-PLAN : identifiants en double ou texte vide")
    dels = [g for g in _lst(doc.get("delegations")) if isinstance(g, dict)]
    del_ids = {g.get("id") for g in dels}
    for g in dels:
        if _blank(g.get("id")) or _blank(g.get("text")) or "exp-plan.yaml" not in str(g.get("source")):
            add("E-18", f"délégation {g.get('id')} : texte vide ou source d'exp-plan.yaml absente")
    gtext = " ".join(str(g.get("text")) for g in gaps + dels)
    for q in _lst(doc.get("local_quantities")) + _lst(doc.get("local_intervals")):
        if not isinstance(q, dict):
            continue
        if q.get("exp_plan_gap") is True:
            continue
        if q.get("exp_plan_gap") is False and q.get("delegated_by") in del_ids and q.get("delegated_by"):
            continue
        add("E-18", f"{q.get('id')} : définie localement sans exp_plan_gap vrai ni délégation d'EXP-PLAN")
    for name in _dct(doc.get("local_instant_kinds")):
        if name not in gtext:
            add("E-18", f"genre local {name} non cité dans les manques d'EXP-PLAN")
    for q in _lst(doc.get("local_quantities")):
        if isinstance(q, dict) and q.get("id") and q.get("id") not in gtext:
            add("E-18", f"grandeur locale {q.get('id')} non couverte par les manques d'EXP-PLAN")
    if _lst(doc.get("local_quantities")) and not gaps:
        add("E-18", "grandeurs locales sans manque d'EXP-PLAN déclaré")

    # E-03 et E-16 balayage de tous les identifiants et de l'hygiène
    f += sweep_text(lot, list(_strings(doc)), ref, P, all_docs, doc, "fichier machine")
    return f


def sweep_text(lot, strings, ref, P, all_docs, doc, where):
    """E-03 (identifiants) et E-16 (hygiène) sur un ensemble de textes."""
    f = []
    pools = {
        "hyp": ref["hyp"], "h_etat03": ref["hyp"], "clause": ref["clauses"] | ref["refused"],
        "variant": ref["variants"] | {"IFC-04-linux", "IFC-04-wgnt"}, "contract": ref["contracts"],
        "imp": ref["imp"], "dev": ref["devs"], "ct": ref["ct"], "obl": ref["obligations"],
    }
    local = {
        "q": set(P["quantities"]), "lq": lq_pool(all_docs), "ins": set(P["instruments"]), "mh": P["mh"],
        "tp": set(P["tps"]), "int": set(P["intervals"]), "lint": lint_pool(all_docs), "vc": P["vc"], "ac": P["ac"],
        "ir": P["ir"], "plt": P["platforms"], "ck": P["clocks"],
    }
    for s in strings:
        for kind, rx in PM.ID_RE.items():
            for tok in rx.findall(s):
                if not any(tok in pool for pool in pools.values()):
                    f.append(("E-03", f"{lot} ({where}) : identifiant cité inconnu : {tok}"))
        for kind, rx in LOCAL_ID.items():
            for tok in rx.findall(s):
                if tok not in local[kind]:
                    f.append(("E-03", f"{lot} ({where}) : identifiant cité inconnu : {tok}"))
        if PERSONAL.search(s):
            f.append(("E-16", f"{lot} ({where}) : chemin personnel : {PERSONAL.search(s).group(0)}"))
        if RESTE_RE.search(s):
            f.append(("E-16", f"{lot} ({where}) : marqueur de reste à faire"))
    return f


# --------------------------------------------------------------------------- symétrie

def validate_pair(docs):
    f = []
    a, b = docs.get("EXP-01"), docs.get("EXP-02")
    if not isinstance(a, dict) or not isinstance(b, dict):
        return [("E-17", "les deux fichiers machine sont requis pour la symétrie")]

    def phases(d):
        return [_dct(s).get("phase") for s in _lst(_dct(_dct(d).get("protocol")).get("steps"))]

    def step_ids(d):
        return [_dct(s).get("id") for s in _lst(_dct(_dct(d).get("protocol")).get("steps"))]

    def fields(d):
        return [_dct(x).get("name") for x in _lst(_dct(_dct(d).get("trace_schema")).get("fields"))]

    def kinds(d):
        return _dct(d.get("local_instant_kinds"))

    if phases(a) != phases(b):
        f.append(("E-17", "les phases du protocole diffèrent entre EXP-01 et EXP-02"))
    if step_ids(a) != step_ids(b):
        f.append(("E-17", "les identifiants d'étape diffèrent entre EXP-01 et EXP-02"))
    if fields(a) != fields(b):
        f.append(("E-17", "les champs de trace diffèrent entre EXP-01 et EXP-02"))
    if kinds(a) != kinds(b):
        f.append(("E-17", "les genres d'instant locaux diffèrent entre EXP-01 et EXP-02"))
    if set(_lst(a.get("required_families"))) != set(_lst(b.get("required_families"))):
        f.append(("E-17", "les familles requises diffèrent entre EXP-01 et EXP-02"))
    pa, pb = _dct(_dct(a.get("protocol")).get("population")), _dct(_dct(b.get("protocol")).get("population"))
    if pa.get("nominal_per_mode") != pb.get("nominal_per_mode") or pa.get("counter_test_each") != pb.get("counter_test_each"):
        f.append(("E-17", "les populations diffèrent entre EXP-01 et EXP-02"))
    if len(_lst(_dct(a.get("protocol")).get("counter_tests"))) != len(_lst(_dct(b.get("protocol")).get("counter_tests"))):
        f.append(("E-17", "le nombre de contre-épreuves diffère entre EXP-01 et EXP-02"))
    return f


# --------------------------------------------------------------------------- markdown

def validate_markdown(lot, text, doc, ref, P, all_docs):
    f = []

    def add(msg):
        f.append(("E-15", f"{lot} : {msg}"))

    m = re.match(r"---\n(.*?)\n---\n", text, re.S)
    if not m:
        return [("E-15", f"{lot} : le .md n'a pas d'en-tête YAML")]
    try:
        h = yaml.safe_load(m[1])
    except yaml.YAMLError as exc:
        return [("E-15", f"{lot} : en-tête illisible : {exc}")]
    if not isinstance(h, dict):
        return [("E-15", f"{lot} : en-tête non mapping")]
    for k in HEADER_KEYS:
        if k not in h or h[k] is None:
            add(f"clé d'en-tête manquante : {k}")
    if h.get("task") != lot or h.get("batch") != "B46":
        add(f"task et batch de l'en-tête doivent être {lot} et B46")
    if h.get("verdict") != "ouverte" or h.get("label") != "protocole":
        add("l'en-tête doit porter label protocole et verdict ouverte")
    if h.get("reviewer") != "à désigner":
        add("reviewer doit être « à désigner » avant la revue")
    body = text[m.end():]
    for s in SECTIONS:
        if s not in body:
            add(f"section absente : {s}")
    for w in ("protocole", "synthétique"):
        if w not in body:
            add(f"le mot « {w} » n'apparaît pas dans le corps")
    d = _dct(doc)
    want = list(quantity_table(d, P))
    for k in ("local_intervals", "local_bridges", "delegations", "orderings", "code_path", "third_party_reads", "gaps_in_exp_plan", "conversions"):
        want += [x.get("id") for x in _lst(d.get(k)) if isinstance(x, dict)]
    pr = _dct(d.get("protocol"))
    for k in ("preconditions", "steps", "counter_tests"):
        want += [x.get("id") for x in _lst(pr.get(k)) if isinstance(x, dict)]
    for k in ("success", "failure"):
        want += [x.get("id") for x in _lst(_dct(pr.get("criteria")).get(k)) if isinstance(x, dict)]
    want += [x.get("id") for x in _lst(_dct(d.get("trace_schema")).get("derived_durations")) if isinstance(x, dict)]
    want += _lst(d.get("platforms"))
    for w in want:
        if w and str(w) not in body:
            add(f"{w} n'est pas mentionné dans le .md")
    for c in ("AUT-03", "ETAT-03"):
        if c not in body:
            add(f"l'obligation {c} n'est pas mentionnée")
    lim = str(h.get("limits", ""))
    if "PyYAML" not in lim:
        add("limits : l'écart d'outil python3 et PyYAML (hôte contre TOOLS-PIN) n'est pas consigné")
    for w in ("non lu", "aucune cible"):
        if w not in lim.lower():
            add(f"limits : « {w} » absent")
    for kw in ("Q-", "INS-"):
        if kw not in body:
            add(f"le corps ne cite aucune grandeur ou instrument ({kw})")
    # E-11 dans le .md : bannière, lignes JSON et phrases
    ex = _dct(_dct(d.get("trace_schema")).get("synthetic_example"))
    sec = re.search(r"^### 5\.1 .*?(?=^## |\Z)", body, re.S | re.M)
    if not sec:
        f.append(("E-11", f"{lot} : la section 5.1 de l'exemple synthétique est absente du .md"))
    else:
        sec = sec[0]
        banner = str(ex.get("banner", ""))
        if _blank(banner) or "EXEMPLE SYNTHÉTIQUE" not in banner or f"**{banner}**" not in sec:
            f.append(("E-11", f"{lot} : la bannière de l'exemple du .md n'est pas celle, synthétique, du fichier machine"))
        blocks = re.findall(r"```json\n(.*?)```", sec, re.S)
        if len(blocks) != 1:
            f.append(("E-11", f"{lot} : la section 5.1 doit porter un seul bloc json, obtenu {len(blocks)}"))
        else:
            md_rows = []
            for ln in blocks[0].splitlines():
                if not ln.strip():
                    continue
                try:
                    md_rows.append(json.loads(ln))
                except ValueError:
                    f.append(("E-11", f"{lot} : ligne JSON illisible dans l'exemple du .md : {ln[:40]!r}"))
            for rw in md_rows:
                if not isinstance(rw, dict) or rw.get("origin") != "synthetic" or rw.get("measured"):
                    f.append(("E-11", f"{lot} : une ligne de l'exemple du .md n'est pas d'origine synthetic"))
            if md_rows != [x for x in _lst(ex.get("rows"))]:
                f.append(("E-11", f"{lot} : les lignes de l'exemple du .md diffèrent de synthetic_example du fichier machine"))
    for rx in MEASURED_PHRASES:
        mm = rx.search(text)
        if mm:
            f.append(("E-11", f"{lot} : le .md présente une trace comme mesurée : {text[max(0, mm.start() - 20):mm.end() + 20]!r}"))
    for rule, msg in sweep_text(lot, [text], ref, P, all_docs, doc, "le .md"):
        f.append((rule, msg))
    return f


# --------------------------------------------------------------------------- résultat

def git_blob_sha(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def validate_result(lot, res, doc, md_text, ref, P, all_docs):
    f = []

    def add(msg):
        f.append(("E-14", f"{lot} : {msg}"))

    if not isinstance(res, dict):
        return [("E-14", f"{lot} : le résultat n'est pas un mapping")]
    for rule, msg in ref["ps"].validate_result(res, None, False):
        add(f"PROP-SCHEMA {rule} : {msg}")
    if res.get("task") != lot or res.get("batch") != "B46":
        add(f"task et batch du résultat doivent être {lot} et B46")
    if res.get("label") != "protocole" or res.get("verdict") != "ouverte" or res.get("target_real") is not False:
        add("le résultat doit porter label protocole, verdict ouverte, target_real faux")
    if res.get("example") is not False:
        add("example doit être faux")
    st = _dct(res.get("status"))
    if st.get("reviewed_by") is not None:
        add("reviewed_by doit être nul avant la revue")
    for c in _lst(res.get("components")):
        if _dct(_dct(c).get("target_trace")).get("executed_on_real_target") is not False:
            add("une composante déclare une exécution sur cible réelle")
    lot_h = set(_lst(_dct(doc).get("hypotheses")))
    for hyp in _lst(res.get("hypotheses")):
        hid = _dct(hyp).get("id")
        if hid not in lot_h:
            add(f"hypothèse {hid} hors de celles du lot")
        if _dct(hyp).get("discharged_by") is not None:
            add(f"hypothèse {hid} déclarée déchargée sans mesure sur cible")
    if _dct(res.get("model")).get("path") != f"{LOT_DIR[lot]}/exp-{lot[-2:]}.yaml":
        add("model.path doit nommer le fichier machine du lot")
    if "check_exp_0102.py" not in str(res.get("command")):
        add("command doit nommer le validateur commun")
    lim = str(res.get("limits"))
    for w in ("PyYAML", "non lu", "Protocole"):
        if w not in lim:
            add(f"limits : « {w} » absent")
    if res.get("artifacts") not in ([], None):
        add("artifacts doit être vide : aucune trace archivée")
    inputs = [i for i in _lst(res.get("inputs")) if isinstance(i, dict)]
    paths = [i.get("path") for i in inputs]
    if len(paths) != len(set(paths)):
        add("inputs : chemin en double")
    for i in inputs:
        p = str(i.get("path"))
        if p.startswith("/") or p.startswith("~") or ".cargo" in p or ".." in p.split("/"):
            add(f"inputs : {p} n'est pas un chemin du dépôt")
            continue
        full = os.path.join(ROOT, p)
        if not os.path.isfile(full):
            add(f"inputs : {p} absent du dépôt")
            continue
        want = str(i.get("git_blob_or_sha256"))
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", want):
            add(f"inputs : {p} : empreinte mal formée (40 ou 64 caractères hexadécimaux en minuscules attendus)")
            continue
        try:
            with open(full, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            add(f"inputs : {p} illisible ({type(exc).__name__})")
            continue
        got = git_blob_sha(data) if len(want) == 40 else hashlib.sha256(data).hexdigest()
        if want != got:
            f.append(("N-14", f"{lot} : inputs : {p} : entrée modifiée depuis la production (péremption suivie par IND-01), blob consigné {want[:10]}, courant {got[:10]}"))
    for need in ("formal/validation/exp-plan/exp-plan.yaml", "formal/properties/prop-schema/PROP-SCHEMA.md",
                 "docs/testing/TESTING.md", "formal/specification/reference/spec-interfaces/interfaces.yaml"):
        if need not in paths:
            add(f"inputs : {need} manque")
    cps = {c.get("file") for c in _lst(_dct(doc).get("code_path")) if isinstance(c, dict)}
    for c in sorted(cps):
        if c not in paths:
            add(f"inputs : le fichier de code lu {c} manque")
    h = re.match(r"---\n(.*?)\n---\n", md_text or "", re.S)
    if h:
        try:
            hd = yaml.safe_load(h[1]) or {}
        except yaml.YAMLError:
            hd = {}
        mp = sorted((i.get("path"), i.get("git_blob_or_sha256")) for i in _lst(hd.get("inputs")) if isinstance(i, dict))
        rp = sorted((i.get("path"), i.get("git_blob_or_sha256")) for i in inputs)
        if mp != rp:
            add("les entrées de l'en-tête du .md diffèrent de celles du résultat")
    for s in _strings(res):
        if PERSONAL.search(s):
            f.append(("E-16", f"{lot} : chemin personnel dans le résultat : {PERSONAL.search(s).group(0)}"))
        if RESTE_RE.search(s):
            f.append(("E-16", f"{lot} : marqueur de reste à faire dans le résultat"))
        if B64_KEY.search(s):
            f.append(("E-12", f"{lot} : valeur ressemblant à une clé dans le résultat"))
    f += [r for r in sweep_text(lot, list(_strings(res)), ref, P, all_docs, doc, "le résultat") if r[0] == "E-03"]
    return f


# --------------------------------------------------------------------------- cas invalides

def _expand_reste(node):
    """Les cas invalides écrivent @RESTE@ pour un marqueur de reste à faire : le dépôt n'en porte aucun."""
    if isinstance(node, str):
        return node.replace("@RESTE@", "TO" + "DO").replace("@WINHOME@", "C:" + "\\Us" + "ers\\bob")
    if isinstance(node, dict):
        return {k: _expand_reste(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_expand_reste(v) for v in node]
    return node


def judge_case(case, lot, bundle, ref, P):
    """Rend (règles déclenchées, anomalie, constats) ; une anomalie est un cas mal écrit, jamais un refus."""
    target = case.get("document", "lot")
    case = PM._expand_home(case)
    case = _expand_reste(case)
    docs = dict(bundle["docs"])
    try:
        if target == "lot":
            docs[lot] = PM.apply_patch(docs[lot], case["patch"])
            got = validate_lot(lot, docs[lot], ref, P, list(docs.values())) + validate_pair(docs)
        elif target == "result":
            res = PM.apply_patch(bundle["results"][lot], case["patch"])
            md_text = bundle["mds"][lot]
            for rp in _lst(case.get("md_replace")):
                if rp["old"] not in md_text:
                    raise KeyError(f"texte à remplacer absent : {rp['old']!r}")
                md_text = md_text.replace(rp["old"], rp["new"])
            got = validate_result(lot, res, docs[lot], md_text, ref, P, list(docs.values()))
        elif target == "markdown":
            text = bundle["mds"][lot]
            for r in case["replace"]:
                if r["old"] not in text:
                    raise KeyError(f"texte à remplacer absent : {r['old']!r}")
                text = text.replace(r["old"], r["new"])
            got = validate_markdown(lot, text, docs[lot], ref, P, list(docs.values()))
        else:
            return set(), f"document {target!r} inconnu", []
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        return set(), f"le correctif ne s'applique pas ({exc!r})", []
    return {r for r, _ in got}, None, got


def verdict_case(case, rules, anomaly, found):
    """Une erreur si le cas n'est pas refusé pour la règle qu'il nomme, et pour chacun des constats qu'il attend."""
    cid = case.get("id", "?")
    if anomaly:
        return f"{cid} : {anomaly}"
    if case.get("expect") == "N-14":
        hard = sorted(x for x in rules if not x.startswith("N-"))
        if hard or "N-14" not in rules:
            return f"{cid} : la péremption doit rester une note sans erreur (règles obtenues {sorted(rules)})"
        for want in _lst(case.get("expect_messages")):
            if not any(want in m for r, m in found if r == "N-14"):
                return f"{cid} : la note attendue manque : {want!r}"
        return None
    if case.get("expect") not in rules:
        return f"{cid} : cas invalide accepté ou mauvaise règle (attendu {case.get('expect')}, obtenu {sorted(rules)})"
    have = {m for r, m in found if r == case.get("expect")}
    for want in _lst(case.get("expect_messages")):
        if not any(want in m for m in have):
            return f"{cid} : le constat attendu manque : {want!r}"
    return None


def run_cases(bundle, ref, P, errs):
    covered = set()
    total = 0
    for lot, d in LOT_DIR.items():
        for path in sorted(glob.glob(os.path.join(ROOT, d, "invalid", "*.yaml"))):
            case = PM._expand_home(_load(path))
            case.setdefault("id", os.path.basename(path))
            rules, anomaly, found = judge_case(case, lot, bundle, ref, P)
            err = verdict_case(case, rules, anomaly, found)
            total += 1
            if err:
                errs.append(err)
            else:
                covered.add(case["expect"])
    for r in RULES:
        if r not in covered and r != "E-19":
            errs.append(f"E-19 la règle {r} n'a aucun cas invalide qui la déclenche")
    bad = [
        {"id": "AUTO-1", "expect": "E-01", "document": "lot", "patch": []},
        {"id": "AUTO-2", "expect": "E-01", "document": "lot", "patch": [{"op": "delete", "path": "obligations"}]},
        {"id": "AUTO-3", "expect": "E-01", "document": "autre", "patch": []},
        {"id": "AUTO-4", "expect": "E-01", "document": "markdown", "replace": [{"old": "\x00absent", "new": "x"}]},
    ]
    for case in bad:
        rules, anomaly, found = judge_case(case, "EXP-01", bundle, ref, P)
        if verdict_case(case, rules, anomaly, found) is None:
            errs.append(f"auto-contrôle : le cas {case['id']} aurait dû être signalé")
    return total


def load_bundle():
    docs, mds, results = {}, {}, {}
    for lot, d in LOT_DIR.items():
        n = lot[-2:]
        base = os.path.join(ROOT, d)
        p = os.path.join(base, f"exp-{n}.yaml")
        docs[lot] = _load(p) if os.path.exists(p) else None
        p = os.path.join(base, f"{lot}.md")
        mds[lot] = _read(p) if os.path.exists(p) else ""
        p = os.path.join(base, f"result-{lot}.yaml")
        results[lot] = _load(p) if os.path.exists(p) else None
    return {"docs": docs, "mds": mds, "results": results}


def main():
    errs = []
    notes = []
    ref = PM.load_reference()
    P = load_plan()
    bundle = load_bundle()
    alld = list(bundle["docs"].values())
    for lot in LOT_DIR:
        doc = bundle["docs"][lot]
        if doc is None:
            errs.append(f"E-00 {lot} : fichier machine absent")
            continue
        for r, m in validate_lot(lot, doc, ref, P, alld):
            errs.append(f"{r} {m}")
        if bundle["mds"][lot]:
            for r, m in validate_markdown(lot, bundle["mds"][lot], doc, ref, P, alld):
                errs.append(f"{r} {m}")
        else:
            errs.append(f"E-15 {lot} : le .md est absent")
        if bundle["results"][lot] is not None:
            for r, m in validate_result(lot, bundle["results"][lot], doc, bundle["mds"][lot], ref, P, alld):
                if r.startswith("N-"):
                    notes.append(f"note E-14 {m}")
                else:
                    errs.append(f"{r} {m}")
        else:
            errs.append(f"E-14 {lot} : result-{lot}.yaml est absent")
    for r, m in validate_pair(bundle["docs"]):
        errs.append(f"{r} {m}")
    n = run_cases(bundle, ref, P, errs)
    for e in errs:
        print("ERROR", e)
    for nt in notes:
        print(nt)
    q = {lot: len(quantity_table(bundle["docs"][lot], P)) if bundle["docs"][lot] else 0 for lot in LOT_DIR}
    print(f"lots={len(LOT_DIR)} grandeurs_exp01={q['EXP-01']} grandeurs_exp02={q['EXP-02']} regles={len(RULES)} cas_invalides={n}")
    print(f"errors: {len(errs)}")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
