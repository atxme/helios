#!/usr/bin/env python3
"""Validateur commun d'EXP-03 (effet d'un changement de PSK) et d'EXP-04 (valeurs anciennes ou tardives), B47.

Un seul validateur pour les deux lots : même schéma de base que EXP-01 et EXP-02 (grandeurs locales, contrat d'observation,
ordres, chemin du code, protocole, trace attendue), mêmes règles E-00 à E-19 adaptées aux phases et aux familles de chaque
lot, plus des règles propres : symétrie Linux et Windows à l'intérieur du lot (E-17), cohérence entre les deux lots (E-20),
mélange des domaines temporels CK-DRV-LINUX et CK-DRV-NT (E-21), sources non lues (E-22), contre-épreuves (E-23), modes de
changement de PSK et inférences (E-24, E-25), série annexe de continuité (E-26), injection de saut d'horloge (E-27),
domaines temporels des pilotes (E-28), provenance d'une valeur ancienne (E-29) et scénarios de délai et de remise à zéro
(E-30). Le validateur est autonome : il ne réutilise que le validateur de référentiel d'EXP-PLAN, qu'il lit sans rien y écrire.

Contrôle, pour chaque lot, le fichier machine `exp-0N.yaml`, `EXP-0N.md` et `result-EXP-0N.yaml` contre le plan et les
registres du référentiel, puis rejoue les cas invalides de `exp-03/invalid/` et `exp-04/invalid/` : chacun doit être refusé
pour la règle qu'il nomme. Aucune mesure, aucun réseau, aucun cargo. Exécution :
    python3 -I formal/validation/exp-03/check_exp_0304.py
Dernière ligne : `errors: N`. Le dépôt est cherché depuis ce fichier, ou dans EXP_0304_ROOT (copie hors dépôt).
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
ROOT = os.environ.get("EXP_0304_ROOT") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))
LOT_DIR = {"EXP-03": "formal/validation/exp-03", "EXP-04": "formal/validation/exp-04"}
BATCH = "B47"
VALIDATOR = "check_exp_0304.py"
# Configuration propre à chaque lot : familles de trace, ordre des phases du protocole, chaîne d'ordre attendue,
# champs de trace en plus du noyau commun.
LOT_CFG = {
    "EXP-03": {
        "families": ["pose", "handshake", "publication", "restauration"],
        "phases": ["instrument", "pose", "handshake", "observation"],
        "chain": ["pose", "handshake", "publication"],
        "extra_fields": ["side", "change_mode", "counters_raw"],
    },
    "EXP-04": {
        "families": ["handshake", "publication", "observation", "injection"],
        "phases": ["instrument", "handshake", "publication", "injection", "observation", "restauration"],
        "chain": ["handshake", "publication", "injection"],
        "extra_fields": ["side", "case_id", "t_mono_ns"],
    },
}
TARGETS = {"noyau", "pilote", "noyau_et_pilote", "instrument", "contrat"}
KERNEL_TARGETS = {"noyau", "pilote", "noyau_et_pilote"}
MODE_KINDS = {"in_place", "remove_readd", "replace_peers"}
DOMAIN_STATUS = ("à vérifier", "non lu", "lu partiellement")
PROV_KINDS = {"routine", "prior_to_pose", "after_clock_step", "after_reset"}
VALUE_CLASSES = {"new_with_capture", "new_without_capture", "equal", "older", "absent_or_zero"}
SCENARIO_KINDS = {"publication_delay", "reset_to_zero", "step_forward", "step_backward"}
MODE_IDS = re.compile(r"MD-\d\d")

RULES = {
    "E-00": "Un document mal formé est un constat, jamais une exception.",
    "E-01": "Identité du lot : task, batch B47, label protocole, verdict ouverte, target_real faux, dépendances du registre, champ open.",
    "E-02": "Le rattachement (obligations, contrats, variantes, clauses, hypothèses, plateformes, grandeurs du plan, événements) est celui de la ligne du lot dans EXP-PLAN ; les grandeurs empruntées hors de la ligne sont déclarées manques d'EXP-PLAN.",
    "E-03": "Tout identifiant cité existe : référentiel, EXP-PLAN, grandeurs et intervalles locaux, identifiants locaux du lot ; aucune clause refusée d'IFC en appui.",
    "E-04": "Une grandeur locale porte un seul genre d'instant, un événement de ce genre, une horloge, un instrument et une plateforme du lot déclarés.",
    "E-05": "Le contrat d'observation couvre chaque grandeur, avec l'instrument du plan, la résolution, ce qui est permis et ce qui ne l'est pas.",
    "E-06": "Aucune grandeur ne mélange les familles : une famille, une horloge par type d'événement de trace ; toute durée croisant des familles ou des horloges passe par un intervalle déclaré et son pont d'horloge.",
    "E-07": "Les ordres sont déclarés exacts ou encadrés ; un ordre qui croise des familles ou des horloges est encadré et dit ce qu'il ne conclut pas ; la chaîne de familles propre au lot existe.",
    "E-08": "Le chemin du code est relu : fichier, ligne et symbole existent ; les sources tierces portent version et sha256 du plan ; une source non lue n'est jamais citée comme lue.",
    "E-09": "Le protocole écrit l'attendu avant l'exécution, ordonne ses phases, donne des critères de réussite et d'échec, des contre-épreuves et la reproduction ; chaque grandeur est relevée par une étape ou une contre-épreuve.",
    "E-10": "La trace attendue a ses champs obligatoires et ceux du lot, son horloge de référence et couvre les familles du lot.",
    "E-11": "L'exemple de trace est marqué synthétique, jamais mesuré, et conforme au schéma.",
    "E-12": "Aucun secret dans les fichiers : empreintes de 12 caractères seulement, aucune clé en base 64, aucun champ de clé.",
    "E-13": "Les conversions d'unité sont déclarées et leurs constantes recalculées ; la conversion de LastHandshake de WireGuard-NT est déclarée.",
    "E-14": "result-EXP-0N.yaml est valide pour PROP-SCHEMA, protocole ouverte, entrées du dépôt existantes aux empreintes bien formées, limites et outil honnêtes ; une entrée modifiée depuis la production est une note de péremption, jamais une erreur.",
    "E-15": "EXP-0N.md : en-tête étendu, sections, mention de chaque élément du fichier machine.",
    "E-16": "Aucun chemin personnel ni marqueur de reste à faire dans les livrables.",
    "E-17": "Symétrie Linux et Windows à l'intérieur du lot : chaque grandeur est appariée ou déclarée d'une seule plateforme avec sa raison ; chaque étape et contre-épreuve couvre les deux plateformes ou dit pourquoi une est sans objet.",
    "E-18": "Chaque grandeur, genre ou intervalle défini localement est déclaré comme manque d'EXP-PLAN.",
    "E-19": "Chaque règle hors E-19 a au moins un cas invalide qui la déclenche ; quatre cas d'auto-contrôle prouvent que le banc signale un cas mal écrit.",
    "E-20": "Cohérence entre les deux lots : même commit de base, mêmes champs de trace communs, même population, mêmes genres locaux partagés, même format de contre-épreuve.",
    "E-21": "Les domaines temporels CK-DRV-LINUX et CK-DRV-NT ne se mélangent dans aucune chaîne, aucun intervalle ni aucune durée.",
    "E-22": "Un énoncé qui s'appuie sur une source non lue (TP-04, TP-05, TP-06) porte « non lu » ou « à vérifier » ; aucun énoncé d'un lot ne dit « établi » ni « vérifié » d'un comportement du noyau ou du pilote.",
    "E-23": "Une contre-épreuve nomme sa cible (noyau, pilote, instrument ou contrat), ce qu'elle détecte et ce qu'elle ne peut pas détecter ; une contre-épreuve de noyau ou de pilote ne prétend pas garder le code de Helios ni la logique d'Orion (gardes de D-56).",
    "E-24": "EXP-03 : les modes de changement de PSK (sur place, retrait puis réinscription, remplacement des pairs) citent le code relu, leurs plateformes et un énoncé « à vérifier » ; le mode sur place est propre à Linux.",
    "E-25": "EXP-03 : les inférences sur les clés de transport, qu'on ne lit pas, disent ce que l'observation permet et ce qu'elle interdit.",
    "E-26": "EXP-03 : la continuité applicative est une série annexe de INS-07 sur les deux plateformes, jointe par un pont d'horloge, et les critères reprennent les seuils du contrat.",
    "E-27": "EXP-04 : l'injection de saut d'horloge est une proposition (INS-11), avec sauts en avant et en arrière, restauration (AC-06), cible dédiée (AC-07) et étape de restauration.",
    "E-28": "EXP-04 : le domaine temporel de CK-DRV-LINUX et celui de CK-DRV-NT sont des hypothèses nommées, jamais établies, avec leur test de départage.",
    "E-29": "EXP-04 : la provenance d'une valeur ancienne est classée (routine, antérieure à la pose, après saut, après réinitialisation) avec classes de valeur et lien à D-56.",
    "E-31": "Le .md est exactement le rendu de son fichier machine par gen_md_0304.py : toute différence, même dans une phrase, est refusée.",
    "E-30": "EXP-04 : les scénarios couvrent le délai de publication, la remise à zéro, le saut en avant et le saut en arrière, avec attendu écrit avant l'exécution.",
}

HEADER_KEYS = ["task", "batch", "repo_sha", "inputs", "tool", "command", "bounds", "verdict", "limits", "reviewer",
               "artifacts", "label"]
SECTIONS = ["Contrat d'observation", "Chemin dans le code", "Protocole", "Trace attendue", "Ce qui reste ouvert", "Limites"]
OBSERVABILITY = {"direct", "bracket", "wire"}
TRACE_FIELDS = ["run_id", "trial", "origin", "platform", "peer", "event", "quantity", "family", "clock", "t", "unit",
                "value_raw", "psk_fingerprint", "instrument", "source_ref"]
FORBIDDEN_FIELD = re.compile(r"(psk|key|secret|private|cle)", re.I)
DURATION_FIELD = re.compile(r"(duration|delta|latency|delay|duree|delai|elapsed)", re.I)
REQUIRED_REPRO = {"versions", "commit-des-criteres", "sha256-des-traces"}
LOCAL_REF = re.compile(r"(?<![A-Za-z0-9-])(?:CP|TPR|MD|CE|CR|PC|SS|IN|DD|OR|CV|G|S|PV|SC|TD|CI|DL|RS|LMH)-\d\d\b")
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
    for b in _lst(_dct(doc).get("borrowed_quantities")):
        q = _dct(b).get("id")
        if isinstance(q, str) and q in P["quantities"]:
            table[q] = P["quantities"][q]
    for q in _lst(_dct(doc).get("local_quantities")):
        if isinstance(q, dict) and isinstance(q.get("id"), str):
            table[q["id"]] = q
    return table


def ids_of(node):
    """Tous les identifiants `id` d'un document, pour les références locales (CP, TPR, MD, CE, CR, PC, S, ...)."""
    out = set()

    def walk(x):
        if isinstance(x, dict):
            if isinstance(x.get("id"), str):
                out.add(x["id"])
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(node)
    return out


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
    cfg = LOT_CFG[lot]
    kinds = kinds_of(doc, P)
    plats = _lst(doc.get("platforms"))
    row = _dct(P["rows"].get(lot))
    task = ref["tasks"].get(lot) or {}
    quantities = quantity_table(doc, P)

    # E-01 identité
    if doc.get("task") != lot or doc.get("lot") != lot:
        add("E-01", f"task et lot doivent être {lot}")
    if doc.get("batch") != BATCH:
        add("E-01", f"batch doit être {BATCH}")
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
    for need in cfg["families"]:
        if need not in _lst(doc.get("required_families")):
            add("E-02", f"required_families doit contenir {need}")
    gap_ids0 = {_dct(g).get("id") for g in _lst(doc.get("gaps_in_exp_plan"))}
    for b in _lst(doc.get("borrowed_quantities")):
        b = _dct(b)
        if b.get("id") not in P["quantities"]:
            add("E-02", f"grandeur empruntée {b.get('id')!r} inconnue d'EXP-PLAN")
        elif b.get("id") in _lst(row.get("quantities")):
            add("E-02", f"grandeur empruntée {b.get('id')} déjà dans la ligne du lot : elle appartient à plan_quantities")
        if b.get("gap") not in gap_ids0:
            add("E-02", f"grandeur empruntée {b.get('id')} : le manque d'EXP-PLAN {b.get('gap')!r} n'est pas déclaré")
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
        pos = -1
        okc = True
        for want in cfg["chain"]:
            nxt = [k for k in range(pos + 1, len(fams)) if fams[k] == want]
            if not nxt:
                okc = False
                break
            pos = nxt[0]
        if okc:
            full_chain = True
    if not full_chain:
        add("E-07", "aucune chaîne ne suit les familles " + ", puis ".join(cfg["chain"]))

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
    PHASE_RANK = {ph: k for k, ph in enumerate(cfg["phases"])}
    if _lst(pr.get("phase_order")) != cfg["phases"]:
        add("E-09", f"phase_order doit être {cfg['phases']}")
    for s in steps:
        sid = s.get("id")
        ph = s.get("phase")
        if ph not in PHASE_RANK:
            add("E-09", f"{sid} : phase {ph!r} inconnue")
            continue
        if PHASE_RANK[ph] < last:
            add("E-09", f"{sid} : la phase {ph} suit une phase plus tardive (ordre " + ", ".join(cfg["phases"]) + ")")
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
    if len({c.get("id") for c in ces}) != len(ces):
        add("E-09", "identifiants de contre-épreuve en double")
    for c in ces:
        for r in _lst(c.get("records")):
            covered.add(r)
    for c in ces:
        if _blank(c.get("mutation")) or _blank(c.get("expected_failure")) or _blank(c.get("instrument")) or _blank(c.get("records")):
            add("E-09", f"contre-épreuve {c.get('id')} incomplète (mutation, instrument, grandeurs, échec attendu)")
        for r in _lst(c.get("records")):
            if r not in quantities:
                add("E-09", f"contre-épreuve {c.get('id')} : grandeur {r!r} hors du lot")
        for ins in _lst(c.get("instrument")):
            if ins not in P["instruments"]:
                add("E-09", f"contre-épreuve {c.get('id')} : instrument {ins!r} inconnu")
    for qid in quantities:
        if qid not in covered:
            add("E-09", f"la grandeur {qid} n'est relevée par aucune étape ni contre-épreuve")
    rep = _dct(pr.get("reproduction"))
    if _blank(rep.get("text")) or not REQUIRED_REPRO <= set(_lst(rep.get("artifacts_required"))):
        add("E-09", "reproduction : texte et artefacts versions, commit-des-criteres, sha256-des-traces requis")

    # E-10 trace attendue
    names = [str(_dct(x).get("name")) for x in _lst(ts.get("fields"))]
    for need in TRACE_FIELDS + cfg["extra_fields"]:
        if need not in names:
            add("E-10", f"champ de trace obligatoire absent : {need}")
    if len(names) != len(set(names)):
        add("E-10", "champ de trace en double")
    if _blank(ts.get("clock_reference")) or _blank(ts.get("format")):
        add("E-10", "horloge de référence ou format de la trace non décrit")
    fams = {e.get("family") for e in ets}
    for need in cfg["families"]:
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
    for need in cfg["families"]:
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
    if not any(isinstance(c, dict) and c.get("offset_100ns") == UNIX_FROM_1601_100NS for c in _lst(doc.get("conversions"))):
        add("E-13", f"{lot} doit déclarer la conversion de LastHandshake (1601 vers 1970)")
    for cv in _lst(doc.get("conversions")):
        cv = _dct(cv)
        if cv.get("offset_100ns") == UNIX_FROM_1601_100NS and cv.get("factor_ns_per_unit") != 100:
            add("E-13", f"{cv.get('id')} : un intervalle de 100 ns vaut 100 ns, facteur {cv.get('factor_ns_per_unit')!r}")
        if cv.get("offset_100ns") == 0 and cv.get("factor_ns_per_unit") != 10**9:
            add("E-13", f"{cv.get('id')} : secondes et nanosecondes sans décalage, facteur attendu 1000000000")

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

    f += rules_platform(lot, doc, P, quantities, plats)
    f += rules_domains(lot, doc, P, quantities, ets, all_int, ors, ces)
    f += rules_counter(lot, doc, ces)
    if lot == "EXP-03":
        f += rules_exp03(lot, doc, P, steps)
    if lot == "EXP-04":
        f += rules_exp04(lot, doc, P, steps, quantities)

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
    known_local = ids_of(doc)
    for s in strings:
        for kind, rx in PM.ID_RE.items():
            for tok in rx.findall(s):
                if not any(tok in pool for pool in pools.values()):
                    f.append(("E-03", f"{lot} ({where}) : identifiant cité inconnu : {tok}"))
        for kind, rx in LOCAL_ID.items():
            for tok in rx.findall(s):
                if tok not in local[kind]:
                    f.append(("E-03", f"{lot} ({where}) : identifiant cité inconnu : {tok}"))
        for mm in LOCAL_REF.finditer(s):
            near = s[max(0, mm.start() - 10):mm.start()] + " " + s[mm.end():mm.end() + 32]
            if "EXP-0" in near:
                continue
            if mm.group(0) not in known_local:
                f.append(("E-03", f"{lot} ({where}) : identifiant local inconnu du lot : {mm.group(0)}"))
        if PERSONAL.search(s):
            f.append(("E-16", f"{lot} ({where}) : chemin personnel : {PERSONAL.search(s).group(0)}"))
        if RESTE_RE.search(s):
            f.append(("E-16", f"{lot} ({where}) : marqueur de reste à faire"))
    return f


# --------------------------------------------------------------------------- symétrie entre lots

def validate_pair(docs):
    f = []
    a, b = docs.get("EXP-03"), docs.get("EXP-04")
    if not isinstance(a, dict) or not isinstance(b, dict):
        return [("E-20", "les deux fichiers machine sont requis pour la cohérence entre lots")]

    def fields(d):
        return [_dct(x).get("name") for x in _lst(_dct(_dct(d).get("trace_schema")).get("fields"))][: len(TRACE_FIELDS) + 1]

    if _dct(a.get("baseline")).get("repo_sha") != _dct(b.get("baseline")).get("repo_sha"):
        f.append(("E-20", "le commit de base diffère entre EXP-03 et EXP-04"))
    if fields(a) != fields(b):
        f.append(("E-20", "les champs de trace communs diffèrent entre EXP-03 et EXP-04"))
    pa, pb = _dct(_dct(a.get("protocol")).get("population")), _dct(_dct(b.get("protocol")).get("population"))
    if pa.get("nominal_per_mode") != pb.get("nominal_per_mode") or pa.get("counter_test_each") != pb.get("counter_test_each"):
        f.append(("E-20", "les populations diffèrent entre EXP-03 et EXP-04"))
    ka, kb = _dct(a.get("local_instant_kinds")), _dct(b.get("local_instant_kinds"))
    for k in set(ka) & set(kb):
        if ka[k] != kb[k]:
            f.append(("E-20", f"le genre local {k} diffère entre EXP-03 et EXP-04"))
    for d, lab in ((a, "EXP-03"), (b, "EXP-04")):
        for c in _lst(_dct(d.get("protocol")).get("counter_tests")):
            for k in ("id", "platforms", "target", "mutation", "instrument", "records", "expected_failure", "detects", "cannot_detect"):
                if k not in _dct(c):
                    f.append(("E-20", f"{lab} : contre-épreuve {_dct(c).get('id')} sans la clé {k}"))
    for k in ("conversions",):
        ca = {x.get("id"): x for x in _lst(a.get(k)) if isinstance(x, dict)}
        cb = {x.get("id"): x for x in _lst(b.get(k)) if isinstance(x, dict)}
        for cid in set(ca) & set(cb):
            if ca[cid].get("offset_100ns") != cb[cid].get("offset_100ns") or ca[cid].get("factor_ns_per_unit") != cb[cid].get("factor_ns_per_unit"):
                f.append(("E-20", f"la conversion {cid} diffère entre EXP-03 et EXP-04"))
    return f


# --------------------------------------------------------------------------- règles propres à B47

CLAIMED = re.compile(r"\b(?:est|sont|a été|ont été) (?:établi|vérifié|prouvé|confirmé)(?:e|s|es)?\b")
KERNEL_WORDS = re.compile(r"(?i)\b(noyau|pilote|wireguard\.dll|wireguardnt)\b")
ORION_LOGIC = re.compile(r"(?i)\b(?:détecte|garde|protège|éprouve)[^.;]{0,60}(?:logique|preuve) d'Orion")


def rules_platform(lot, doc, P, quantities, plats):
    """E-17 : symétrie Linux et Windows à l'intérieur du lot."""
    f = []

    def add(msg):
        f.append(("E-17", f"{lot} : {msg}"))

    ps = _dct(doc.get("platform_symmetry"))
    pairs = [x for x in _lst(ps.get("pairs")) if isinstance(x, dict)]
    singles = [x for x in _lst(ps.get("single_platform")) if isinstance(x, dict)]
    if not ps:
        add("platform_symmetry absent")
    seen = {}
    for pr in pairs:
        a, b = pr.get("linux"), pr.get("wgnt")
        if a not in quantities or b not in quantities:
            add(f"paire ({a}, {b}) : grandeur hors du lot")
            continue
        if quantities[a].get("platform") != "PLT-LINUX" or quantities[b].get("platform") != "PLT-WGNT":
            add(f"paire ({a}, {b}) : plateformes attendues PLT-LINUX puis PLT-WGNT")
        if quantities[a].get("kind") != quantities[b].get("kind") and \
                family_of_kind(kinds_of(doc, P), quantities[a].get("kind")) != family_of_kind(kinds_of(doc, P), quantities[b].get("kind")):
            add(f"paire ({a}, {b}) : familles différentes")
        for q in (a, b):
            if q in seen:
                add(f"{q} apparaît dans deux paires")
            seen[q] = "pair"
    modes = {m.get("id") for m in _lst(doc.get("psk_change_modes")) if isinstance(m, dict)}
    for sg in singles:
        sid = sg.get("id")
        if sid in seen:
            add(f"{sid} est à la fois apparié et déclaré d'une seule plateforme")
        seen[sid] = "single"
        if _blank(sg.get("reason")):
            add(f"{sid} : raison de la plateforme unique vide")
        if sg.get("platform") not in plats:
            add(f"{sid} : plateforme {sg.get('platform')!r} hors du lot")
        if sid in quantities:
            if quantities[sid].get("platform") != sg.get("platform"):
                add(f"{sid} : plateforme déclarée ≠ plateforme de la grandeur")
        elif sid not in modes:
            add(f"{sid} : ni grandeur ni mode du lot")
    for q in quantities:
        if q not in seen:
            add(f"la grandeur {q} n'est ni appariée ni déclarée d'une seule plateforme")
    pr = _dct(doc.get("protocol"))
    for kind, items in (("étape", _lst(pr.get("steps"))), ("contre-épreuve", _lst(pr.get("counter_tests")))):
        for it in items:
            it = _dct(it)
            ip = set(_lst(it.get("platforms")))
            if not ip or not ip <= set(plats):
                add(f"{kind} {it.get('id')} : plateformes absentes ou hors du lot")
                continue
            na = _dct(it.get("not_applicable"))
            for miss in set(plats) - ip:
                if _blank(na.get(miss)):
                    add(f"{kind} {it.get('id')} : {miss} sans objet sans raison écrite")
            for extra in na:
                if extra in ip:
                    add(f"{kind} {it.get('id')} : {extra} à la fois couverte et sans objet")
    return f


def rules_domains(lot, doc, P, quantities, ets, all_int, ors, ces):
    """E-21 : pas de mélange des domaines temporels des deux pilotes ; E-22 : sources non lues."""
    f = []
    drv = {"CK-DRV-LINUX", "CK-DRV-NT"}

    def mixed(ids):
        return len(drv & {quantities[c].get("clock") for c in ids if c in quantities}) > 1

    for o in _lst(doc.get("orderings")):
        o = _dct(o)
        if mixed(_lst(o.get("chain"))):
            f.append(("E-21", f"{lot} : l'ordre {o.get('id')} mêle CK-DRV-LINUX et CK-DRV-NT"))
    for iv in list(_lst(doc.get("local_intervals"))) + list(all_int.values()):
        iv = _dct(iv)
        if mixed([iv.get("from"), iv.get("to")]):
            f.append(("E-21", f"{lot} : l'intervalle {iv.get('id')} mêle CK-DRV-LINUX et CK-DRV-NT"))
    for d in _lst(_dct(doc.get("trace_schema")).get("derived_durations")):
        d = _dct(d)
        if mixed([d.get("from"), d.get("to")]):
            f.append(("E-21", f"{lot} : la durée {d.get('id')} mêle CK-DRV-LINUX et CK-DRV-NT"))
    for e in ets:
        e = _dct(e)
        q = quantities.get(e.get("quantity"))
        if q and (e.get("clock") in drv or q.get("clock") in drv):
            ck = e.get("clock") if e.get("clock") in drv else q.get("clock")
            want = "PLT-LINUX" if ck == "CK-DRV-LINUX" else "PLT-WGNT"
            if q.get("platform") != want:
                f.append(("E-21", f"{lot} : {e.get('quantity')} porte {ck} sur la plateforme {q.get('platform')}, attendu {want}"))
    for r in _lst(_dct(_dct(doc.get("trace_schema")).get("synthetic_example")).get("rows")):
        r = _dct(r)
        if r.get("clock") == "CK-DRV-LINUX" and r.get("platform") != "PLT-LINUX":
            f.append(("E-21", f"{lot} : ligne {r.get('source_ref')} : CK-DRV-LINUX hors de PLT-LINUX"))
        if r.get("clock") == "CK-DRV-NT" and r.get("platform") != "PLT-WGNT":
            f.append(("E-21", f"{lot} : ligne {r.get('source_ref')} : CK-DRV-NT hors de PLT-WGNT"))
    for st in _strings(doc):
        if re.search(r"TP-0[456]", st) and not re.fullmatch(r"TP-0[456]", st) and not re.search(r"(?i)non lu|pas lu|à vérifier", st):
            f.append(("E-22", f"{lot} : énoncé citant une source non lue sans « non lu » ni « à vérifier » : {st[:60]!r}"))
        if KERNEL_WORDS.search(st) and CLAIMED.search(st):
            f.append(("E-22", f"{lot} : énoncé donnant un comportement du noyau ou du pilote pour établi : {st[:60]!r}"))
    return f


def rules_counter(lot, doc, ces):
    """E-23 : contre-épreuves."""
    f = []
    for c in ces:
        cid = c.get("id")
        if c.get("target") not in TARGETS:
            f.append(("E-23", f"{lot} : {cid} : cible {c.get('target')!r} hors de {sorted(TARGETS)}"))
        for k in ("detects", "cannot_detect", "expected_failure"):
            if _blank(c.get(k)):
                f.append(("E-23", f"{lot} : {cid} : champ {k} vide"))
        if c.get("target") in KERNEL_TARGETS:
            cd = str(c.get("cannot_detect"))
            if "D-56" not in cd and "code de Helios" not in cd:
                f.append(("E-23", f"{lot} : {cid} : une contre-épreuve de noyau ou de pilote doit dire qu'elle ne garde ni le code de Helios ni la logique d'Orion (D-56)"))
        if ORION_LOGIC.search(str(c.get("detects"))):
            f.append(("E-23", f"{lot} : {cid} : detects prétend détecter la logique d'Orion"))
        if c.get("expected_written_before") is False:
            f.append(("E-23", f"{lot} : {cid} : l'attendu doit être écrit avant l'exécution"))
        if not re.search(r"(?i)attendu.{0,40}écrit avant", str(c.get("expected_failure"))):
            f.append(("E-23", f"{lot} : {cid} : expected_failure doit dire que l'attendu est écrit avant l'exécution"))
    return f


def rules_exp03(lot, doc, P, steps):
    f = []

    def add(rule, msg):
        f.append((rule, f"{lot} : {msg}"))

    cps = {c.get("id"): c for c in _lst(doc.get("code_path")) if isinstance(c, dict)}
    tprs = {c.get("id") for c in _lst(doc.get("third_party_reads")) if isinstance(c, dict)}
    plats = set(_lst(doc.get("platforms")))
    modes = [m for m in _lst(doc.get("psk_change_modes")) if isinstance(m, dict)]
    if len({m.get("id") for m in modes}) != len(modes):
        add("E-24", "identifiants de mode en double")
    for m in modes:
        mid = m.get("id")
        if not MODE_IDS.fullmatch(str(mid)):
            add("E-24", f"identifiant de mode {mid!r} : MD-xx attendu")
        if m.get("kind") not in MODE_KINDS:
            add("E-24", f"{mid} : genre {m.get('kind')!r} hors de {sorted(MODE_KINDS)}")
        mp = set(_lst(m.get("platforms")))
        if not mp or not mp <= plats:
            add("E-24", f"{mid} : plateformes absentes ou hors du lot")
        if m.get("actor") not in ("gateway", "orion"):
            add("E-24", f"{mid} : acteur {m.get('actor')!r} invalide")
        if not _lst(m.get("code_path")):
            add("E-24", f"{mid} : aucun point du chemin du code")
        for cid in _lst(m.get("code_path")):
            if cid not in cps:
                add("E-24", f"{mid} : point du chemin du code {cid!r} inconnu")
            elif cps[cid].get("side") != m.get("actor"):
                add("E-24", f"{mid} : {cid} est du côté {cps[cid].get('side')}, l'acteur est {m.get('actor')}")
        for t in _lst(m.get("third_party")):
            if t not in tprs:
                add("E-24", f"{mid} : lecture tierce {t!r} inconnue")
        if _blank(m.get("claim")) or "à vérifier" not in str(m.get("claim_status")):
            add("E-24", f"{mid} : énoncé vide ou statut sans « à vérifier »")
        if m.get("kind") == "in_place" and (mp != {"PLT-LINUX"} or m.get("actor") != "gateway"):
            add("E-24", f"{mid} : l'écriture sur place est propre à la gateway Linux (aucune écriture de pair sans remplacement sous WireGuard-NT)")
        if m.get("kind") == "remove_readd" and m.get("actor") == "orion" and "PLT-WGNT" in mp:
            add("E-24", f"{mid} : Orion Windows remplace les pairs d'un seul set_config, il ne retire pas puis réinscrit")
    got = {m.get("kind") for m in modes}
    for k in MODE_KINDS:
        if k not in got:
            add("E-24", f"aucun mode de genre {k}")
    infs = [x for x in _lst(doc.get("inferences")) if isinstance(x, dict)]
    if len(infs) < 3:
        add("E-25", "au moins trois inférences sur les clés de transport")
    for x in infs:
        for k in ("id", "observation", "allows", "forbids"):
            if _blank(x.get(k)):
                add("E-25", f"{x.get('id')} : champ {k} vide")
        if re.search(r"(?i)clés de transport (?:ont|sont|restent|ne sont)", str(x.get("allows"))) and "compatible" not in str(x.get("allows")):
            add("E-25", f"{x.get('id')} : allows affirme l'état des clés de transport sans « compatible »")
    if not any("clés de transport" in str(x.get("forbids")) for x in infs):
        add("E-25", "aucune inférence n'interdit de conclure sur les clés de transport")
    ss = [x for x in _lst(doc.get("side_series")) if isinstance(x, dict)]
    if not ss:
        add("E-26", "aucune série annexe de continuité applicative")
    qs = quantity_table(doc, P)
    for x in ss:
        if x.get("instrument") != "INS-07":
            add("E-26", f"{x.get('id')} : l'instrument de continuité est INS-07")
        if set(_lst(x.get("platforms"))) != plats:
            add("E-26", f"{x.get('id')} : INS-07 doit couvrir les deux plateformes du lot")
        if x.get("join") not in qs:
            add("E-26", f"{x.get('id')} : grandeur de jointure {x.get('join')!r} hors du lot")
        if x.get("join_bridge") not in P["mh"]:
            add("E-26", f"{x.get('id')} : pont d'horloge {x.get('join_bridge')!r} inconnu")
        for k in ("content", "derived", "forbids"):
            if _blank(x.get(k)):
                add("E-26", f"{x.get('id')} : champ {k} vide")
    crit = " ".join(str(c.get("text")) for c in _lst(_dct(_dct(doc.get("protocol")).get("criteria")).get("success")) if isinstance(c, dict))
    for tok in ("5 s", "1 s", "iperf3", "20"):
        if tok not in crit:
            add("E-26", f"les critères de réussite ne reprennent pas le seuil du contrat « {tok} »")
    if not any(s.get("platforms") and "INS-07" in _lst(s.get("instrument")) for s in steps):
        add("E-26", "aucune étape ne relève la série annexe INS-07")
    return f


def rules_exp04(lot, doc, P, steps, quantities):
    f = []

    def add(rule, msg):
        f.append((rule, f"{lot} : {msg}"))

    step_by = {s.get("id"): s for s in steps}
    ci = _dct(doc.get("clock_injection"))
    tool = _dct(ci.get("tool"))
    if tool.get("id") != "INS-11" or tool.get("id") not in P["instruments"]:
        add("E-27", "l'outil d'injection est INS-11")
    if tool.get("status") != "proposition":
        add("E-27", "l'outil d'injection est une proposition, jamais un outil choisi")
    if "à vérifier" not in str(tool.get("sources")) or _blank(tool.get("linux")) or _blank(tool.get("windows")):
        add("E-27", "l'outil doit décrire Linux et Windows et dire qu'aucune source n'est lue (« à vérifier »)")
    if not set(_lst(tool.get("platforms"))) >= set(_lst(doc.get("platforms"))):
        add("E-27", "l'outil d'injection doit couvrir les plateformes du lot")
    cis = [x for x in _lst(ci.get("steps")) if isinstance(x, dict)]
    dirs = {x.get("direction") for x in cis}
    if not {"forward", "backward"} <= dirs:
        add("E-27", "sauts en avant et en arrière tous deux requis")
    mags = [x.get("magnitude_s") for x in cis]
    if any(not isinstance(m, int) or m <= 0 for m in mags):
        add("E-27", "grandeur d'un saut invalide (entier de secondes positif)")
    if not any(isinstance(m, int) and m >= 300 for m in mags) or not any(isinstance(m, int) and 0 < m <= 5 for m in mags):
        add("E-27", "il faut un saut d'au moins 300 s (seuil de récupération de la gateway) et un saut d'au plus 5 s")
    if len({x.get("id") for x in cis}) != len(cis):
        add("E-27", "identifiants de saut en double")
    rs = _dct(ci.get("restoration"))
    if not {"AC-06", "AC-07"} <= set(_lst(rs.get("access"))) or not {"AC-06", "AC-07"} <= P["ac"]:
        add("E-27", "la restauration doit citer AC-06 et la cible dédiée AC-07")
    rstep = step_by.get(rs.get("step"))
    if rstep is None or rstep.get("phase") != "restauration":
        add("E-27", "la restauration doit être une étape de la phase restauration")
    if not isinstance(rs.get("tolerance_ms"), int) or rs.get("tolerance_ms", 0) <= 0 or _blank(rs.get("reference")):
        add("E-27", "tolérance (ms) et référence de la restauration requises")
    inj = [s for s in steps if s.get("phase") == "injection"]
    if not inj:
        add("E-27", "aucune étape d'injection")
    for s in inj:
        if "INS-11" not in _lst(s.get("instrument")) or "Q-15" not in _lst(s.get("records")):
            add("E-27", f"{s.get('id')} : une étape d'injection emploie INS-11 et relève Q-15")
    tds = [x for x in _lst(doc.get("time_domains")) if isinstance(x, dict)]
    by = {x.get("clock"): x for x in tds}
    for ck in ("CK-DRV-LINUX", "CK-DRV-NT"):
        x = by.get(ck)
        if x is None:
            add("E-28", f"domaine temporel de {ck} absent")
            continue
        if ck not in P["clocks"]:
            add("E-28", f"{ck} inconnue d'EXP-PLAN")
        if not any(w in str(x.get("status")) for w in DOMAIN_STATUS):
            add("E-28", f"{ck} : statut {x.get('status')!r} hors de {DOMAIN_STATUS}")
        cands = [c for c in _lst(x.get("candidates")) if isinstance(c, dict)]
        if len(cands) < 2:
            add("E-28", f"{ck} : au moins deux hypothèses de domaine")
        for c in cands:
            if _blank(c.get("id")) or _blank(c.get("statement")) or "hypothèse" not in str(c.get("statement")):
                add("E-28", f"{ck} : hypothèse sans identifiant ou sans le mot « hypothèse »")
        if _blank(x.get("discriminating_test")) or _blank(x.get("sources")):
            add("E-28", f"{ck} : test de départage ou sources vides")
        if not set(_lst(x.get("quantities"))) <= set(quantities):
            add("E-28", f"{ck} : grandeur hors du lot")
        if ck == "CK-DRV-LINUX" and "TP-04" not in str(x.get("sources")):
            add("E-28", "CK-DRV-LINUX : le noyau est TP-04, non lu")
        if ck == "CK-DRV-NT" and "TP-05" not in str(x.get("sources")):
            add("E-28", "CK-DRV-NT : le pilote est TP-05, non lu")
    vc = [c for c in _lst(doc.get("value_classes")) if isinstance(c, dict)]
    if {c.get("id") for c in vc} != VALUE_CLASSES or any(_blank(c.get("definition")) for c in vc):
        add("E-29", f"value_classes doit définir exactement {sorted(VALUE_CLASSES)}")
    pvs = [x for x in _lst(doc.get("provenance_cases")) if isinstance(x, dict)]
    kinds = {x.get("kind") for x in pvs}
    if not PROV_KINDS <= kinds:
        add("E-29", f"cas de provenance manquants : {sorted(PROV_KINDS - kinds)}")
    for x in pvs:
        if x.get("kind") not in PROV_KINDS:
            add("E-29", f"{x.get('id')} : genre {x.get('kind')!r} inconnu")
        if x.get("expected_class") not in VALUE_CLASSES:
            add("E-29", f"{x.get('id')} : classe attendue {x.get('expected_class')!r} inconnue")
        if _blank(x.get("expected")) or x.get("expected_written_before") is not True:
            add("E-29", f"{x.get('id')} : attendu absent ou non écrit avant l'exécution")
        if x.get("kind") == "prior_to_pose" and "D-56" not in str(x.get("guarded_by")):
            add("E-29", f"{x.get('id')} : une valeur antérieure à la pose renvoie aux gardes de D-56")
        if not set(_lst(x.get("platforms"))) <= set(_lst(doc.get("platforms"))) or not _lst(x.get("platforms")):
            add("E-29", f"{x.get('id')} : plateformes absentes ou hors du lot")
    scs = [x for x in _lst(doc.get("scenarios")) if isinstance(x, dict)]
    if not SCENARIO_KINDS <= {x.get("kind") for x in scs}:
        add("E-30", f"scénarios manquants : {sorted(SCENARIO_KINDS - {x.get('kind') for x in scs})}")
    for x in scs:
        if x.get("kind") not in SCENARIO_KINDS:
            add("E-30", f"{x.get('id')} : genre {x.get('kind')!r} inconnu")
        if _blank(x.get("expected")) or x.get("expected_written_before") is not True:
            add("E-30", f"{x.get('id')} : attendu absent ou non écrit avant l'exécution")
        for sid in _lst(x.get("steps")):
            if sid not in step_by:
                add("E-30", f"{x.get('id')} : étape {sid!r} inconnue")
        if not _lst(x.get("steps")):
            add("E-30", f"{x.get('id')} : aucune étape")
        if x.get("kind") in ("step_forward", "step_backward"):
            ids = {c.get("id"): c for c in cis}
            c = ids.get(x.get("injection"))
            want = "forward" if x.get("kind") == "step_forward" else "backward"
            if c is None or c.get("direction") != want:
                add("E-30", f"{x.get('id')} : saut d'injection absent ou de sens contraire")
    return f


# --------------------------------------------------------------------------- markdown

_GEN = {}


def md_drift(lot, text, doc):
    """E-31 : rejoue le générateur commité sur le fichier machine et compare au .md."""
    f = []
    try:
        if "mod" not in _GEN:
            path = os.path.join(ROOT, "formal/validation/exp-03/gen_md_0304.py")
            spec = importlib.util.spec_from_file_location("gen_md_0304_for_check", path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = mod
            spec.loader.exec_module(mod)
            _GEN["mod"] = mod
        m = re.match(r"---\n(.*?)\n---\n", text, re.S)
        hd = yaml.safe_load(m[1]) if m else {}
        blobs = {i["path"]: i["git_blob_or_sha256"] for i in _lst(_dct(hd).get("inputs")) if isinstance(i, dict)}
        want, _ = _GEN["mod"].render(lot, copy.deepcopy(doc), blobs)
    except Exception as exc:
        return [("E-31", f"{lot} : rendu du .md impossible ({type(exc).__name__}: {exc})")]
    if want != text:
        a, b = want.splitlines(), text.splitlines()
        k = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
        f.append(("E-31", f"{lot} : le .md diffère du rendu de son fichier machine à la ligne {k + 1} : {(b[k] if k < len(b) else '')[:70]!r}"))
    return f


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
    if h.get("task") != lot or h.get("batch") != BATCH:
        add(f"task et batch de l'en-tête doivent être {lot} et {BATCH}")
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
    for k in ("local_intervals", "local_bridges", "delegations", "orderings", "code_path", "third_party_reads", "gaps_in_exp_plan", "conversions",
              "psk_change_modes", "inferences", "side_series", "provenance_cases", "scenarios", "time_domains", "value_classes", "borrowed_quantities"):
        want += [x.get("id") for x in _lst(d.get(k)) if isinstance(x, dict)]
    pr = _dct(d.get("protocol"))
    for k in ("preconditions", "steps", "counter_tests"):
        want += [x.get("id") for x in _lst(pr.get(k)) if isinstance(x, dict)]
    for k in ("success", "failure"):
        want += [x.get("id") for x in _lst(_dct(pr.get("criteria")).get(k)) if isinstance(x, dict)]
    want += [x.get("id") for x in _lst(_dct(d.get("trace_schema")).get("derived_durations")) if isinstance(x, dict)]
    want += _lst(d.get("platforms"))
    want += [x.get("id") for x in _lst(_dct(d.get("clock_injection")).get("steps")) if isinstance(x, dict)]
    for w in want:
        if w and str(w) not in body:
            add(f"{w} n'est pas mentionné dans le .md")
    for c in _lst(d.get("obligations")):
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
    f += md_drift(lot, text, doc)
    if B64_KEY.search(text):
        f.append(("E-12", f"{lot} : le .md contient une valeur ressemblant à une clé en base 64 : {B64_KEY.search(text).group(0)[:10]}…"))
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
    if res.get("task") != lot or res.get("batch") != BATCH:
        add(f"task et batch du résultat doivent être {lot} et {BATCH}")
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
    if VALIDATOR not in str(res.get("command")):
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
        return node.replace("@RESTE@", "TO" + "DO").replace("@MACHOME@", "/Us" + "ers/bob").replace("@WINHOME@", "C:" + "\\Us" + "ers\\bob")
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
            got += md_drift(lot, bundle["mds"][lot], docs[lot])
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
    if "expect_count" in case and len(have) != case["expect_count"]:
        return f"{cid} : {len(have)} constats pour la règle {case.get('expect')}, {case['expect_count']} attendus"
    return None


def run_cases(bundle, ref, P, errs):
    covered = set()
    total = 0
    for lot, d in LOT_DIR.items():
        for path in sorted(glob.glob(os.path.join(ROOT, d, "invalid", "*.yaml"))):
            case = _expand_reste(PM._expand_home(_load(path)))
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
        rules, anomaly, found = judge_case(case, "EXP-03", bundle, ref, P)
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
    print(f"lots={len(LOT_DIR)} grandeurs_exp03={q['EXP-03']} grandeurs_exp04={q['EXP-04']} regles={len(RULES)} cas_invalides={n}")
    print(f"errors: {len(errs)}")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
