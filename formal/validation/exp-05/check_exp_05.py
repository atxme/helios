#!/usr/bin/env python3
"""Validateur d'EXP-05 (annulation après effet backend), B47.

Même schéma de base que EXP-01 à EXP-04 (grandeurs locales, contrat d'observation, ordres, chemin du code, protocole,
trace attendue) et mêmes règles E-00 à E-19, plus des règles propres au lot : périmètre de plateforme (E-17), injection
d'interruption (E-20), fenêtres d'annulation (E-21), sources non lues (E-22), contre-épreuves (E-23), ordre appel, effet,
acquittement, annulation, restauration des scénarios (E-24), inférences sur l'état du pair (E-25), génération portée par
chaque événement de rollback et de restauration (E-26), corrections D-08 et D-16, tests de garde et corrections ouvertes et closes confrontées au registre (E-27),
contre-épreuve de génération (E-28), honnêteté de l'injecteur (E-29), cohérence de l'exemple de trace (E-30), rendu du
.md (E-31), chemin du code requis (E-32) et instrument et hypothèses locaux (E-33).

Contrôle le fichier machine `exp-05.yaml`, `EXP-05.md` et `result-EXP-05.yaml` contre le plan et les registres du
référentiel, puis rejoue les cas invalides de `exp-05/invalid/` : chacun doit être refusé pour la règle qu'il nomme.
Aucune mesure, aucun réseau, aucun cargo. Exécution :
    python3 -I formal/validation/exp-05/check_exp_05.py
Dernière ligne : `errors: N`. Le dépôt est cherché depuis ce fichier, ou dans EXP_05_ROOT (copie hors dépôt).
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

sys.dont_write_bytecode = True  # rien ne s'écrit dans exp-plan/ ni dans les autres lots

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("EXP_05_ROOT") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))
LOT_DIR = {"EXP-05": "formal/validation/exp-05"}
BATCH = "B47"
VALIDATOR = "check_exp_05.py"
LOT_CFG = {
    "EXP-05": {
        "families": ["pose", "annulation", "rollback", "restauration"],
        "phases": ["instrument", "pose", "annulation", "restauration", "observation"],
        "chain": ["pose", "annulation", "rollback", "restauration"],
        "extra_fields": ["txid", "window", "injection_id", "generation", "generation_basis"],
    },
}
TARGETS = {"restauration_generation", "restauration_cible", "instrument", "injecteur", "contrat"}
GEN_BASIS = {"journal", "derivee", "aucune", "non_observee"}
GUARD_GEN = {"none", "named"}
DIRECTIONS = {"retard", "erreur"}
LIFETIME_S = 90  # MAX_CONNECTION_LIFETIME (aether-key-negotiation lib.rs), constante du code lu
CARRY_FAMILIES = {"rollback", "restauration"}
REQUIRED_SYMBOLS = ["MAX_CONNECTION_LIFETIME", "impl Drop for RollbackGuard", "reserved_generation.is_some_and",
                    "wg.configure_peer(&peer)", "tokio::spawn(async move", "check.apply(", "RollbackGuard::arm(",
                    "set_reserved_generation"]
REQUIRED_FICHES = {"D-08", "D-16"}
# Contraintes d'ordre entre événements d'un même scénario : (avant, après), vérifiées quand les deux sont présents.
ORDER_PAIRS = [
    ("InstallCallIssued", "InstallEffectApplied"), ("InstallEffectApplied", "InstallAcknowledged"),
    ("InstallCallIssued", "InstallAcknowledged"),
    ("RestoreCallIssued", "RestoreEffectApplied"), ("RestoreEffectApplied", "RestoreAcknowledged"),
    ("RestoreCallIssued", "RestoreAcknowledged"), ("RestoreCallIssued", "RestoreFailed"),
    ("RestoreAcknowledged", "SlotClearEffectApplied"),
    ("TransactionTaskCancelled", "RollbackTriggered"),
    ("InstallAcknowledged", "RestoreCallIssued"), ("InstallCallIssued", "RollbackTriggered"),
]
# Le scénario SC-02 place l'effet de la pose après l'annulation (IFC-04.c10) : ces paires ne sont pas imposées.
RESTORE_FROM = {"guard", "prepare"}


def pairs_for(w):
    """Paires d'ordre d'une fenêtre : la ligne de rollback précède la restauration quand celle-ci vient de la garde, la suit quand
    elle vient de prepare (W2 : abandon dans prepare, puis ligne de la garde)."""
    if _dct(w).get("restoration_from") == "prepare":
        return ORDER_PAIRS + [("InstallEffectApplied", "RestoreCallIssued"), ("RestoreCallIssued", "RollbackTriggered")]
    return ORDER_PAIRS + [("RollbackTriggered", "RestoreCallIssued")]


DOMAIN_STATUS = ("à vérifier", "non lu", "lu partiellement")

RULES = {
    "E-00": "Un document mal formé est un constat, jamais une exception.",
    "E-01": "Identité du lot : task, batch B47, label protocole, verdict ouverte, target_real faux, dépendances du registre, champ open.",
    "E-02": "Le rattachement (obligations, contrats, variantes, clauses, hypothèses, plateformes, grandeurs du plan, événements) est celui de la ligne du lot dans EXP-PLAN ; les événements ajoutés hors de la ligne sont déclarés manques d'EXP-PLAN.",
    "E-03": "Tout identifiant cité existe : référentiel, EXP-PLAN, grandeurs et intervalles locaux, identifiants locaux du lot ; aucune clause refusée d'IFC en appui.",
    "E-04": "Une grandeur locale porte un seul genre d'instant, un événement de ce genre, une horloge, un instrument et une plateforme du lot déclarés.",
    "E-05": "Le contrat d'observation couvre chaque grandeur, avec l'instrument du plan, la résolution, ce qui est permis et ce qui ne l'est pas.",
    "E-06": "Aucune grandeur ne mélange les familles : une famille, une horloge par type d'événement de trace ; toute durée croisant des familles ou des horloges passe par un intervalle déclaré et son pont d'horloge.",
    "E-07": "Les ordres sont déclarés exacts ou encadrés ; un ordre qui croise des familles ou des horloges est encadré et dit ce qu'il ne conclut pas ; la chaîne pose, annulation, rollback, restauration existe.",
    "E-08": "Le chemin du code est relu : fichier, ligne et symbole existent ; les sources tierces portent version et sha256 du plan ; une source non lue n'est jamais citée comme lue.",
    "E-09": "Le protocole écrit l'attendu avant l'exécution, ordonne ses phases, donne des critères de réussite et d'échec, des contre-épreuves et la reproduction ; chaque grandeur est relevée par une étape ou une contre-épreuve.",
    "E-10": "La trace attendue a ses champs obligatoires et ceux du lot, son horloge de référence et couvre les familles du lot.",
    "E-11": "L'exemple de trace est marqué synthétique, jamais mesuré, et conforme au schéma.",
    "E-12": "Aucun secret dans les fichiers : empreintes de 12 caractères seulement, aucune clé en base 64, aucun champ de clé.",
    "E-13": "Les conversions d'unité sont déclarées et leurs constantes recalculées.",
    "E-14": "result-EXP-05.yaml est valide pour PROP-SCHEMA, protocole ouverte, entrées du dépôt existantes aux empreintes bien formées, limites et outil honnêtes ; une entrée modifiée depuis la production est une note de péremption, jamais une erreur.",
    "E-15": "EXP-05.md : en-tête étendu, sections, mention de chaque élément du fichier machine.",
    "E-16": "Aucun chemin personnel ni marqueur de reste à faire dans les livrables.",
    "E-17": "Périmètre de plateforme : le lot est PLT-LINUX seul avec sa raison ; ce qui est exclu dit pourquoi ; chaque étape et contre-épreuve reste dans le périmètre.",
    "E-18": "Chaque grandeur, genre, intervalle, instrument ou hypothèse définis localement sont déclarés comme manque d'EXP-PLAN.",
    "E-19": "Chaque règle hors E-19 a au moins un cas invalide qui la déclenche ; quatre cas d'auto-contrôle prouvent que le banc signale un cas mal écrit.",
    "E-20": "Injection d'interruption : proposition sans changement de code (ou changement de code dit et alternative décrite), accès AC-03, AC-06 et AC-07, restauration, points relatifs à Q-01 à Q-03, durées de gel cohérentes avec le plafond de 90 s.",
    "E-21": "Fenêtres d'annulation : chacune dit si la garde nomme une génération, si la tâche est détruite, le chemin du code et la façon de l'atteindre ; chaque point d'injection est rattaché à une fenêtre.",
    "E-22": "Un énoncé qui s'appuie sur une source non lue (TP-04, TP-05, TP-06) porte « non lu » ou « à vérifier » ; aucun énoncé du lot ne dit « établi » ni « vérifié » d'un comportement du noyau.",
    "E-23": "Une contre-épreuve nomme sa cible, ce qu'elle détecte et ce qu'elle ne peut pas détecter ; elle ne prétend pas garder le code de Helios au-delà de ses tests unitaires nommés.",
    "E-24": "Chaque scénario écrit avant l'exécution l'ordre appel, effet, acquittement, annulation, restauration, compatible avec les contraintes du lot et avec sa fenêtre et son injection.",
    "E-25": "Les inférences sur l'état du pair disent ce que l'observation permet et ce qu'elle interdit, dont l'identité d'empreinte et la restauration invisible.",
    "E-26": "Chaque événement de rollback et de restauration porte sa génération et la base de cette génération, cohérentes avec la fenêtre.",
    "E-27": "Les corrections D-08 et D-16 attendues sont des fiches fusionnées dont les tests existent dans la fiche et dans le code ; l'observabilité de chaque attendu est dite. Le lot déclare les listes open_corrections et closed_corrections, non vides ensemble, chaque fiche y figurant une seule fois ; chaque entrée est confrontée au registre (fiche présente, statut identique, texte) ; une correction ouverte n'est ni fusionne ni clos ; une correction close est fusionne ou clos et porte le merged_in de la fiche s'il existe.",
    "E-28": "La contre-épreuve de génération dit ce qu'elle voit, ce qu'elle ne distingue pas (génération contre propriété) et nomme les tests unitaires qui gardent D-08.",
    "E-29": "L'injecteur est une proposition honnête : source non lue, version à relever, perturbation de la mesure et hypothèse de non-perturbation réfutable.",
    "E-30": "L'exemple de trace respecte, ligne à ligne, les ordres du lot, ses fenêtres et ses injections.",
    "E-31": "Le .md est exactement le rendu de son fichier machine par gen_md_05.py : toute différence, même dans une phrase, est refusée.",
    "E-32": "Le chemin du code contient les points exigés du lot et les lectures tierces du chemin netlink avec le comportement du noyau « à vérifier ».",
    "E-33": "Un instrument local et une hypothèse de mesure locale portent identifiant, statut proposition, source non lue et réfutation.",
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
LOCAL_REF = re.compile(r"(?<![A-Za-z0-9-])(?:CP|TPR|CE|CR|PC|IN|DD|OR|CV|G|S|SC|CX|IJ|IP|WR)-\d\d\b(?!-\d)")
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
    "lins": re.compile(r"\bLINS-\d\d-\d\d\b"),
    "lmh": re.compile(r"\bLMH-\d\d-\d\d\b"),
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
        elif e not in _lst(row.get("events")) and e not in " ".join(str(_dct(g).get("text")) for g in _lst(doc.get("gaps_in_exp_plan"))):
            add("E-02", f"événement {e} ajouté hors de la ligne du lot sans manque d'EXP-PLAN qui le cite")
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
        if "observability_in_lot" in x:
            if x.get("observability_in_lot") not in OBSERVABILITY:
                add("E-05", f"{qid} : observability_in_lot {x.get('observability_in_lot')!r} hors vocabulaire")
            if x.get("observability_in_lot") != quantities[qid].get("observability") and _blank(x.get("observability_reason")):
                add("E-05", f"{qid} : observabilité du lot différente de celle du plan sans raison écrite")
        elif quantities[qid].get("observability") == "direct" and qid in P["quantities"]:
            add("E-05", f"{qid} : une grandeur du plan « direct » dit son observabilité dans le lot (observability_in_lot)")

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
    if sides != {"gateway"}:
        add("E-08", "le chemin du code est celui de la gateway seule (Orion est hors de la ligne du lot)")
    for c in cps:
        cid = c.get("id")
        path = os.path.join(ROOT, str(c.get("file")))
        if c.get("side") != "gateway" or _blank(c.get("role")):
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
            i = _instr(P, doc).get(ins)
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
            if ins not in _instr(P, doc):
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
    cvs = [c for c in _lst(doc.get("conversions")) if isinstance(c, dict)]
    if not cvs:
        add("E-13", "aucune conversion déclarée (horodatage du témoin d'appels)")
    for cv in cvs:
        if not isinstance(cv.get("factor_ns_per_unit"), int) or isinstance(cv.get("factor_ns_per_unit"), bool) or cv.get("factor_ns_per_unit", 0) <= 0:
            add("E-13", f"{cv.get('id')} : facteur invalide")
        off = cv.get("offset_100ns")
        if off != 0:
            add("E-13", f"{cv.get('id')} : décalage {off!r} ; les horodatages du lot sont absolus depuis 1970, décalage 0 attendu")
        if cv.get("factor_ns_per_unit") != 10**9:
            add("E-13", f"{cv.get('id')} : secondes décimales vers nanosecondes, facteur attendu 1000000000, obtenu {cv.get('factor_ns_per_unit')!r}")
        if _blank(cv.get("zero_means")) or _blank(cv.get("from")) or _blank(cv.get("to")):
            add("E-13", f"{cv.get('id')} : description incomplète")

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
    for q in _lst(doc.get("local_quantities")) + _lst(doc.get("local_intervals")) + _lst(doc.get("local_instruments")) + _lst(doc.get("local_hypotheses")):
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
    for q in _lst(doc.get("local_quantities")) + _lst(doc.get("local_intervals")) + _lst(doc.get("local_instruments")) + _lst(doc.get("local_hypotheses")):
        if isinstance(q, dict) and q.get("id") and q.get("id") not in gtext:
            add("E-18", f"{q.get('id')} définie localement et non couverte par les manques d'EXP-PLAN")
    if _lst(doc.get("local_quantities")) and not gaps:
        add("E-18", "grandeurs locales sans manque d'EXP-PLAN déclaré")

    f += rules_lot(lot, doc, P, ref, quantities, plats, steps, ces, ors, ets, all_int)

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
        "lins": {i.get("id") for d in all_docs for i in _lst(_dct(d).get("local_instruments")) if isinstance(i, dict)},
        "lmh": {i.get("id") for d in all_docs for i in _lst(_dct(d).get("local_hypotheses")) if isinstance(i, dict)},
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



# --------------------------------------------------------------------------- règles propres à EXP-05

CLAIMED = re.compile(r"\b(?:est|sont|a été|ont été) (?:établi|vérifié|prouvé|confirmé)(?:e|s|es)?\b")
KERNEL_WORDS = re.compile(r"(?i)\b(noyau|wireguard)\b")
OVERCLAIM = re.compile(r"(?i)\b(?:éprouve|protège|garde)\b[^.;]{0,40}\bD-(?:08|16)\b")
PROVES = re.compile(r"(?i)\b(?:prouve|garantit|établit)\b")
ISO_NS = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z")
_FIX = {}


def load_fixes():
    if "fx" not in _FIX:
        try:
            d = _load(os.path.join(ROOT, "formal/governance/corrections/fixes.yaml"))
            _FIX["fx"] = {x["id"]: x for x in _lst(_dct(d).get("fixes")) if isinstance(x, dict) and "id" in x}
        except Exception:
            _FIX["fx"] = {}
    return _FIX["fx"]


def fn_exists(file, name):
    path = os.path.join(ROOT, str(file))
    if not str(file).startswith("crates/") or not os.path.isfile(path):
        return False
    return re.search(r"\bfn " + re.escape(str(name)) + r"\b", _read(path)) is not None


def _instr(P, doc):
    table = dict(P["instruments"])
    for i in _lst(_dct(doc).get("local_instruments")):
        if isinstance(i, dict) and isinstance(i.get("id"), str):
            table[i["id"]] = i
    return table


def _uniq(items, key="id"):
    ids = [_dct(x).get(key) for x in items]
    return len(ids) == len(set(map(str, ids)))


def rules_lot(lot, doc, P, ref, quantities, plats, steps, ces, ors, ets, all_int):
    f = []

    def add(rule, msg):
        f.append((rule, f"{lot} : {msg}"))

    n = lot[-2:]
    cps = {c.get("id"): c for c in _lst(doc.get("code_path")) if isinstance(c, dict)}
    windows = {w.get("id"): w for w in _lst(doc.get("cancellation_windows")) if isinstance(w, dict)}
    ij = _dct(doc.get("interruption_injection"))
    injections = {x.get("id"): x for x in _lst(ij.get("injections")) if isinstance(x, dict)}
    points = {x.get("id"): x for x in _lst(doc.get("injection_points")) if isinstance(x, dict)}
    step_by = {s.get("id"): s for s in steps}
    instr = _instr(P, doc)
    fixes = load_fixes()

    # E-17 périmètre de plateforme
    ps = _dct(doc.get("platform_scope"))
    if not ps:
        add("E-17", "platform_scope absent")
    if set(_lst(ps.get("platforms"))) != set(plats) or set(plats) != {"PLT-LINUX"}:
        add("E-17", "le lot est PLT-LINUX seul (ligne d'EXP-PLAN) : platform_scope.platforms et platforms doivent l'être")
    if _blank(ps.get("reason")):
        add("E-17", "raison du périmètre de plateforme vide")
    excl = [x for x in _lst(ps.get("excluded")) if isinstance(x, dict)]
    for x in excl:
        if x.get("platform") not in P["platforms"] or _blank(x.get("reason")):
            add("E-17", f"plateforme exclue {x.get('platform')!r} : inconnue d'EXP-PLAN ou sans raison")
    for pl in P["platforms"] - set(plats):
        if pl not in {x.get("platform") for x in excl}:
            add("E-17", f"la plateforme {pl} d'EXP-PLAN n'est ni couverte ni exclue avec sa raison")
    if _blank(ps.get("orion_out_of_lot")):
        add("E-17", "ce qui est d'Orion et hors de la ligne du lot n'est pas dit")
    for kind, items in (("étape", steps), ("contre-épreuve", ces)):
        for it in items:
            ip = set(_lst(it.get("platforms")))
            if kind == "contre-épreuve" and not ip:
                add("E-17", f"{kind} {it.get('id')} : plateformes absentes")
            if ip and not ip <= set(plats):
                add("E-17", f"{kind} {it.get('id')} : plateforme hors du lot")

    # E-20 injection d'interruption
    tool = _dct(ij.get("tool"))
    if tool.get("status") != "proposition":
        add("E-20", "l'outil d'injection est une proposition, jamais un outil choisi")
    lins_ids = {i.get("id") for i in _lst(doc.get("local_instruments")) if isinstance(i, dict)}
    if tool.get("id") not in lins_ids:
        add("E-20", f"l'outil d'injection {tool.get('id')!r} n'est pas un instrument local déclaré")
    if not isinstance(tool.get("requires_code_change"), bool):
        add("E-20", "requires_code_change doit dire, par un booléen, si l'injection change le code")
    elif tool.get("requires_code_change") is False and _blank(tool.get("why_no_code_change")):
        add("E-20", "une injection sans changement de code dit pourquoi aucun changement n'est nécessaire")
    alt = _dct(tool.get("alternative_with_code_change"))
    if _blank(alt.get("text")) or "code" not in str(alt.get("text")) or _blank(alt.get("status")):
        add("E-20", "l'alternative avec changement de code est décrite (texte et statut)")
    access = _lst(ij.get("access"))
    for need in ("AC-03", "AC-06", "AC-07"):
        if need not in access:
            add("E-20", f"accès {need} requis par l'injection")
    for a in access:
        if a not in P["ac"]:
            add("E-20", f"accès {a!r} inconnu d'EXP-PLAN")
    rs = _dct(ij.get("restoration"))
    rstep = step_by.get(rs.get("step"))
    if rstep is None or "AC-06" not in str(rstep.get("action")):
        add("E-20", "la restauration de l'injection renvoie à une étape du protocole qui la joue (AC-06)")
    if _blank(rs.get("steps")) or _blank(ij.get("target_note")):
        add("E-20", "restauration ou note de cible dédiée vide")
    if not _uniq(_lst(doc.get("injection_points"))) or not _uniq(_lst(ij.get("injections"))):
        add("E-20", "identifiants de point ou d'injection en double")
    for pid, pt in points.items():
        if not re.fullmatch(r"IP-\d\d", str(pid)) or pt.get("window") not in windows or _blank(pt.get("position")) or _blank(pt.get("text")):
            add("E-21", f"point d'injection {pid!r} : identifiant, fenêtre, position ou texte invalide")
        rel = _lst(pt.get("relative_to"))
        if not rel or any(r not in quantities for r in rel):
            add("E-21", f"point d'injection {pid!r} : relatif à une grandeur hors du lot ou à rien")
    for iid, inj in injections.items():
        if not re.fullmatch(r"IJ-\d\d", str(iid)) or _blank(inj.get("name")) or _blank(inj.get("method")):
            add("E-20", f"injection {iid!r} : identifiant, nom ou méthode invalide")
        pt = points.get(inj.get("point"))
        if pt is None:
            add("E-20", f"{iid} : point d'injection {inj.get('point')!r} inconnu")
        elif pt.get("window") != inj.get("window"):
            add("E-20", f"{iid} : fenêtre {inj.get('window')!r} ≠ celle de son point {pt.get('window')!r}")
        if inj.get("window") not in windows:
            add("E-20", f"{iid} : fenêtre {inj.get('window')!r} inconnue")
        hs = inj.get("hold_s")
        if inj.get("direction") not in DIRECTIONS:
            add("E-20", f"{iid} : sens {inj.get('direction')!r} hors de {sorted(DIRECTIONS)}")
        if not isinstance(hs, int) or isinstance(hs, bool) or hs < 0:
            add("E-20", f"{iid} : durée de gel invalide {hs!r}")
            continue
        if inj.get("direction") == "retard" and hs <= 0:
            add("E-20", f"{iid} : un retard a une durée de gel positive")
        if inj.get("direction") == "erreur" and hs != 0:
            add("E-20", f"{iid} : une erreur injectée n'a pas de durée de gel")
        if not isinstance(inj.get("expected_lifetime_exceeded"), bool) or inj.get("expected_lifetime_exceeded") != (hs > LIFETIME_S):
            add("E-20", f"{iid} : expected_lifetime_exceeded incohérent avec le gel de {hs} s et le plafond de {LIFETIME_S} s")
    holds = [inj for inj in injections.values() if inj.get("direction") == "retard" and isinstance(inj.get("hold_s"), int)]
    if not any(i["hold_s"] > LIFETIME_S for i in holds) or not any(0 < i["hold_s"] <= LIFETIME_S for i in holds):
        add("E-20", f"il faut un gel plus long et un gel plus court que le plafond de {LIFETIME_S} s (contre-épreuve de l'injecteur)")
    if not any(i.get("direction") == "erreur" for i in injections.values()):
        add("E-20", "aucune injection d'erreur")

    # E-21 fenêtres d'annulation
    if not windows or not _uniq(_lst(doc.get("cancellation_windows"))):
        add("E-21", "fenêtres d'annulation absentes ou en double")
    for wid, w in windows.items():
        if not re.fullmatch(r"W\d", str(wid)):
            add("E-21", f"fenêtre {wid!r} : identifiant W<chiffre> attendu")
        if w.get("guard_generation") not in GUARD_GEN or w.get("restore_generation") not in GUARD_GEN:
            add("E-21", f"{wid} : guard_generation et restore_generation hors de {sorted(GUARD_GEN)}")
        elif w.get("guard_generation") == "named" and w.get("restore_generation") != "named":
            add("E-21", f"{wid} : une garde qui nomme la génération restaure sous cette génération")
        if w.get("restoration_from") not in RESTORE_FROM:
            add("E-21", f"{wid} : restoration_from hors de {sorted(RESTORE_FROM)}")
        elif (w.get("restoration_from") == "prepare") != (w.get("guard_generation") == "none" and w.get("restore_generation") == "named"):
            add("E-21", f"{wid} : une restauration venue de prepare est celle d'une garde sans génération dont la restauration nomme la génération, et inversement")
        if not isinstance(w.get("cancellation"), bool):
            add("E-21", f"{wid} : cancellation doit être un booléen")
        for k in ("name", "reachable_how", "generation_note"):
            if _blank(w.get(k)):
                add("E-21", f"{wid} : champ {k} vide")
        cp = _lst(w.get("code_path"))
        if not cp or any(c not in cps for c in cp):
            add("E-21", f"{wid} : chemin du code vide ou point inconnu")
    ws = list(windows.values())
    if not any(w.get("guard_generation") == "none" and w.get("cancellation") is True for w in ws):
        add("E-21", "aucune fenêtre d'annulation dont la garde ne nomme aucune génération")
    if not any(w.get("guard_generation") == "named" and w.get("cancellation") is True for w in ws):
        add("E-21", "aucune fenêtre d'annulation dont la garde nomme la génération")
    if not any(w.get("cancellation") is False for w in ws):
        add("E-21", "aucune fenêtre sans destruction de tâche (référence)")
    rems = [x for x in _lst(doc.get("window_remainders")) if isinstance(x, dict)]
    if len(rems) < 3 or not _uniq(rems):
        add("E-21", "au moins trois fenêtres non couvertes déclarées comme restes, d'identifiants distincts")
    for x in rems:
        if not re.fullmatch(r"WR-\d\d", str(x.get("id"))) or _blank(x.get("text")) or x.get("covered") is not False:
            add("E-21", f"reste {x.get('id')!r} : identifiant WR-xx, texte non vide et covered faux attendus")
    for wid in windows:
        if wid not in {pt.get("window") for pt in points.values()} and wid not in {s.get("window") for s in _lst(doc.get("scenarios")) if isinstance(s, dict)}:
            add("E-21", f"la fenêtre {wid} n'est atteinte par aucun point d'injection ni scénario")

    # E-24 scénarios
    scs = [s for s in _lst(doc.get("scenarios")) if isinstance(s, dict)]
    if not scs or not _uniq(scs):
        add("E-24", "scénarios absents ou identifiants en double")
    evs = set(_lst(doc.get("events")))
    for sc in scs:
        sid = sc.get("id")
        if not re.fullmatch(r"SC-\d\d", str(sid)):
            add("E-24", f"scénario {sid!r} : identifiant SC-xx attendu")
        order = _lst(sc.get("event_order"))
        w = windows.get(sc.get("window"))
        if w is None:
            add("E-24", f"{sid} : fenêtre {sc.get('window')!r} inconnue")
            w = {}
        if not order or len(set(map(str, order))) != len(order) or any(e not in evs for e in order):
            add("E-24", f"{sid} : ordre d'événements vide, répété ou hors des événements du lot")
        if sc.get("expected_written_before") is not True or _blank(sc.get("expected")):
            add("E-24", f"{sid} : l'attendu doit être écrit avant l'exécution")
        if sc.get("generation") != w.get("restore_generation"):
            add("E-24", f"{sid} : generation {sc.get('generation')!r} ≠ restore_generation de la fenêtre {w.get('restore_generation')!r}")
        if ("TransactionTaskCancelled" in order) != (w.get("cancellation") is True):
            add("E-24", f"{sid} : la destruction de la tâche doit être présente si et seulement si la fenêtre l'annonce")
        inj = sc.get("injection")
        if inj == "none":
            if w.get("cancellation") is True:
                add("E-24", f"{sid} : une fenêtre avec destruction de tâche n'est atteinte que par une injection")
        elif inj not in injections:
            add("E-24", f"{sid} : injection {inj!r} inconnue")
        elif injections[inj].get("window") != sc.get("window"):
            add("E-24", f"{sid} : l'injection {inj} est de la fenêtre {injections[inj].get('window')}, le scénario de {sc.get('window')}")
        pos = {e: k for k, e in enumerate(order)}
        for a, b in pairs_for(w):
            if a in pos and b in pos and pos[a] > pos[b]:
                add("E-24", f"{sid} : {a} doit précéder {b}")
        if "InstallAcknowledged" in pos and "InstallEffectApplied" not in pos:
            add("E-24", f"{sid} : un acquittement de la pose sans effet de la pose")
        if "RestoreFailed" in pos and "RestoreAcknowledged" in pos:
            add("E-24", f"{sid} : une restauration ne peut être à la fois acquittée et en échec")
        if "RestoreFailed" in pos and "RestoreCallIssued" not in pos:
            add("E-24", f"{sid} : un échec de restauration suppose un appel de restauration")
        if "RestoreEffectApplied" in pos and "RestoreCallIssued" not in pos:
            add("E-24", f"{sid} : un effet de restauration suppose son appel")
    for iid in injections:
        if iid not in {s.get("injection") for s in scs}:
            add("E-24", f"l'injection {iid} n'est jouée par aucun scénario")
    for wid in windows:
        if wid not in {s.get("window") for s in scs}:
            add("E-24", f"la fenêtre {wid} n'a aucun scénario")
    def has(pred):
        return any(pred(_lst(s.get("event_order"))) for s in scs)
    if not has(lambda o: "InstallEffectApplied" in o and "TransactionTaskCancelled" in o and o.index("InstallEffectApplied") > o.index("TransactionTaskCancelled")):
        add("E-24", "aucun scénario ne place l'effet de la pose après l'annulation (IFC-04.c10)")
    if not has(lambda o: "InstallAcknowledged" in o and "TransactionTaskCancelled" in o and o.index("InstallAcknowledged") > o.index("TransactionTaskCancelled")):
        add("E-24", "aucun scénario ne place l'acquittement de la pose après l'annulation")
    if not has(lambda o: "InstallEffectApplied" in o and "InstallAcknowledged" not in o):
        add("E-24", "aucun scénario d'échec de la pose après effet (effet sans acquittement)")
    if not has(lambda o: "RestoreFailed" in o):
        add("E-24", "aucun scénario d'échec de la restauration")
    if not has(lambda o: "SlotClearEffectApplied" in o):
        add("E-24", "aucun scénario d'effacement du slot (D-16)")
    if not has(lambda o: "RestoreEffectApplied" in o and "RestoreFailed" in o):
        add("E-24", "aucun scénario de restauration faite dont l'accusé est perdu")

    # E-25 inférences sur l'état du pair
    infs = [x for x in _lst(doc.get("peer_state_inferences")) if isinstance(x, dict)]
    if len(infs) < 4 or not _uniq(infs):
        add("E-25", "au moins quatre inférences d'identifiants distincts")
    for x in infs:
        if not re.fullmatch(r"IN-\d\d", str(x.get("id"))):
            add("E-25", f"inférence {x.get('id')!r} : identifiant IN-xx attendu")
        for k in ("observation", "allows", "forbids"):
            if _blank(x.get(k)):
                add("E-25", f"{x.get('id')} : champ {k} vide")
        if re.search(r"(?i)slot (?:logique )?est restauré", str(x.get("allows"))):
            add("E-25", f"{x.get('id')} : allows affirme l'état du slot logique, que le journal ne dit pas")
    for needle, why in (("écriture de restauration", "l'identité d'empreinte ne prouve aucune écriture de restauration"), ("D-16", "la restauration invisible que D-16 efface"),
                        ("génération", "la génération numérique, non lue")):
        if not any(needle in str(x.get("forbids")) for x in infs):
            add("E-25", f"aucune inférence n'interdit : {why}")
    if set(_lst(doc.get("generation_basis"))) != GEN_BASIS:
        add("E-25", f"generation_basis doit lister {sorted(GEN_BASIS)}")

    # E-26 génération portée par chaque événement de rollback et de restauration
    carry = {e.get("quantity"): e.get("carries_generation") is True for e in ets}
    for e in ets:
        fam = e.get("family")
        if (fam in CARRY_FAMILIES) != (e.get("carries_generation") is True):
            add("E-26", f"{e.get('quantity')} : carries_generation doit être vrai pour les familles {sorted(CARRY_FAMILIES)} et pour elles seules")
    ts = _dct(doc.get("trace_schema"))
    ex_rows = [r for r in _lst(_dct(ts.get("synthetic_example")).get("rows")) if isinstance(r, dict)]
    bytrial = {}
    for r in ex_rows:
        q = r.get("quantity")
        gen, basis = r.get("generation"), r.get("generation_basis")
        w = windows.get(r.get("window"))
        if carry.get(q):
            if basis not in GEN_BASIS:
                add("E-26", f"ligne {r.get('source_ref')} : un événement de {r.get('family')} porte generation_basis dans {sorted(GEN_BASIS)}, obtenu {basis!r}")
            elif basis in ("journal", "derivee"):
                if not isinstance(gen, int) or isinstance(gen, bool):
                    add("E-26", f"ligne {r.get('source_ref')} : base {basis} sans génération entière")
            elif gen not in ("", None):
                add("E-26", f"ligne {r.get('source_ref')} : base {basis} avec une génération écrite")
            if w is not None:
                # la ligne RollbackTriggered est celle de la garde ; les événements de restauration portent la génération de la restauration
                named = w.get("guard_generation") if r.get("event") == "RollbackTriggered" else w.get("restore_generation")
                if named == "none" and basis != "aucune":
                    add("E-26", f"ligne {r.get('source_ref')} : fenêtre {r.get('window')} sans génération nommée pour {r.get('event')}, base {basis!r} au lieu de aucune")
                if named == "named" and basis == "aucune":
                    add("E-26", f"ligne {r.get('source_ref')} : fenêtre {r.get('window')} qui nomme une génération pour {r.get('event')}, base aucune")
            bytrial.setdefault((r.get("run_id"), r.get("trial")), []).append(r)
        elif gen not in ("", None) or basis not in ("", None):
            add("E-26", f"ligne {r.get('source_ref')} : un événement hors rollback et restauration ne porte pas de génération")
    for key, rows in bytrial.items():
        gens = {r.get("generation") for r in rows if isinstance(r.get("generation"), int)}
        if len(gens) > 1:
            add("E-26", f"essai {key} : les événements d'un même rollback portent des générations différentes {sorted(gens)}")

    # E-30 cohérence de l'exemple de trace
    trials = {}
    for r in ex_rows:
        trials.setdefault((r.get("run_id"), r.get("trial")), []).append(r)
    for key, rows in trials.items():
        for fld in ("window", "injection_id", "txid", "peer"):
            if len({str(r.get(fld)) for r in rows}) > 1:
                add("E-30", f"essai {key} : le champ {fld} change d'une ligne à l'autre")
        for r in rows:
            if not ISO_NS.fullmatch(str(r.get("t"))):
                add("E-30", f"ligne {r.get('source_ref')} : instant {r.get('t')!r} ni ISO 8601 UTC ni à la nanoseconde")
            if r.get("window") not in ("", None) and r.get("window") not in windows:
                add("E-30", f"ligne {r.get('source_ref')} : fenêtre {r.get('window')!r} inconnue")
            inj = r.get("injection_id")
            if inj != "none" and inj not in injections:
                add("E-30", f"ligne {r.get('source_ref')} : injection {inj!r} inconnue")
            elif inj in injections and injections[inj].get("window") != r.get("window"):
                add("E-30", f"ligne {r.get('source_ref')} : l'injection {inj} n'est pas de la fenêtre {r.get('window')}")
            w = windows.get(r.get("window"))
            if w is not None and r.get("event") == "TransactionTaskCancelled" and w.get("cancellation") is not True:
                add("E-30", f"ligne {r.get('source_ref')} : destruction de tâche dans une fenêtre qui n'en a pas")
            if w is not None and w.get("cancellation") is True and inj == "none":
                add("E-30", f"ligne {r.get('source_ref')} : fenêtre avec destruction de tâche sans injection")
        by_ev = {}
        for r in rows:
            by_ev.setdefault(r.get("event"), []).append(r)
        for a, b in pairs_for(windows.get(rows[0].get("window"))):
            for ra in by_ev.get(a, []):
                for rb in by_ev.get(b, []):
                    if ra.get("clock") == rb.get("clock") and str(ra.get("t")) > str(rb.get("t")):
                        add("E-30", f"essai {key} : {a} ({ra.get('t')}) doit précéder {b} ({rb.get('t')}) sur {ra.get('clock')}")

    # E-27 corrections attendues
    cxs = [x for x in _lst(doc.get("correction_expectations")) if isinstance(x, dict)]
    if not _uniq(cxs):
        add("E-27", "identifiants d'attendu de correction en double")
    got = {x.get("fiche") for x in cxs}
    for need in REQUIRED_FICHES:
        if need not in got:
            add("E-27", f"la fiche {need} n'a pas d'attendu")
    for x in cxs:
        fid = x.get("fiche")
        fx = fixes.get(fid)
        if not re.fullmatch(r"CX-\d\d", str(x.get("id"))):
            add("E-27", f"attendu {x.get('id')!r} : identifiant CX-xx attendu")
        if fx is None:
            add("E-27", f"{x.get('id')} : fiche {fid!r} absente de fixes.yaml")
            fx = {}
        elif fx.get("status") != "fusionne":
            add("E-27", f"{x.get('id')} : la fiche {fid} est « {fx.get('status')} », seule une fiche fusionnée porte un attendu de code corrigé")
        if x.get("expected_written_before") is not True or _blank(x.get("expected")):
            add("E-27", f"{x.get('id')} : l'attendu doit être écrit avant l'exécution")
        if not isinstance(x.get("observable_by_protocol"), bool) or _blank(x.get("observable_how")):
            add("E-27", f"{x.get('id')} : dire, par un booléen et un texte, ce que le protocole en observe")
        elif x.get("observable_by_protocol") is False and not re.search(r"\b(?:ni|non|pas)\b", str(x.get("observable_how"))):
            add("E-27", f"{x.get('id')} : un attendu non observable dit ce qui ne l'est pas")
        gts = [g for g in _lst(x.get("guard_tests")) if isinstance(g, dict)]
        if not gts:
            add("E-27", f"{x.get('id')} : aucun test de garde nommé")
        for g in gts:
            if g.get("name") not in _lst(fx.get("tests")):
                add("E-27", f"{x.get('id')} : le test {g.get('name')!r} n'est pas dans les tests de la fiche {fid}")
            if not fn_exists(g.get("file"), g.get("name")):
                add("E-27", f"{x.get('id')} : le test {g.get('name')!r} n'existe pas comme fn dans {g.get('file')!r}")
    declared = []
    for key, closed in (("open_corrections", False), ("closed_corrections", True)):
        kind = "close" if closed else "ouverte"
        if not isinstance(doc.get(key), list):
            add("E-27", f"{key} : liste à déclarer")
        for o in _lst(doc.get(key)):
            if not isinstance(o, dict) or _blank(o.get("id")):
                add("E-27", f"{key} : entrée sans identifiant de fiche")
                continue
            oid = str(o.get("id"))
            declared.append(oid)
            fx = fixes.get(oid)
            where = f"correction {kind} {oid!r}"
            if fx is None:
                add("E-27", f"{where} : fiche absente de fixes.yaml")
                continue
            if fx.get("status") != o.get("status"):
                add("E-27", f"{where} : statut différent de la fiche")
            if _blank(o.get("text")):
                add("E-27", f"{where} : texte absent")
            done = fx.get("status") in ("fusionne", "clos")
            if closed and not done:
                add("E-27", f"{where} : la fiche n'est ni fusionne ni clos")
            if closed and o.get("merged_in") != fx.get("merged_in"):
                add("E-27", f"{where} : merged_in différent de la fiche")
            if not closed and done:
                add("E-27", f"{where} : déjà fusionnée ou close")
    for oid in sorted({x for x in declared if declared.count(x) > 1}):
        add("E-27", f"la fiche {oid} est déclarée plus d'une fois dans les corrections")
    if not _lst(doc.get("open_corrections")) and not _lst(doc.get("closed_corrections")):
        add("E-27", "aucune correction déclarée, ni ouverte ni close")

    # E-23 contre-épreuves
    for c in ces:
        cid = c.get("id")
        if c.get("target") not in TARGETS:
            add("E-23", f"{cid} : cible {c.get('target')!r} hors de {sorted(TARGETS)}")
        for k in ("detects", "cannot_detect", "expected_failure"):
            if _blank(c.get(k)):
                add("E-23", f"{cid} : champ {k} vide")
        if OVERCLAIM.search(str(c.get("detects"))):
            add("E-23", f"{cid} : detects prétend garder D-08 ou D-16, que seuls leurs tests unitaires gardent")
        if c.get("expected_written_before") is not True:
            add("E-23", f"{cid} : l'attendu doit être écrit avant l'exécution")
        if not re.search(r"(?i)attendu.{0,40}écrit avant", str(c.get("expected_failure"))):
            add("E-23", f"{cid} : expected_failure doit dire que l'attendu est écrit avant l'exécution")
        for k in ("mutation", "instrument", "records", "id", "platforms"):
            if _blank(c.get(k)):
                add("E-23", f"{cid} : clé {k} absente")
    targets = {c.get("target") for c in ces}
    for need in ("restauration_generation", "instrument", "injecteur", "restauration_cible"):
        if need not in targets:
            add("E-23", f"aucune contre-épreuve de cible {need}")

    # E-28 contre-épreuve de génération
    gce = [c for c in ces if c.get("target") == "restauration_generation"]
    if not gce:
        add("E-28", "aucune contre-épreuve de la restauration par génération")
    for c in gce:
        cid = c.get("id")
        cd = str(c.get("cannot_detect"))
        if "génération" not in cd or not ("propriété" in cd or "défi" in cd) or "D-08" not in cd:
            add("E-28", f"{cid} : cannot_detect doit dire que la génération et la propriété ne se distinguent pas dans la trace et renvoyer aux tests de D-08")
        if PROVES.search(str(c.get("detects"))):
            add("E-28", f"{cid} : detects prétend prouver ou garantir ce que seul un test unitaire garde")
        if "génération" not in str(c.get("expected_failure")):
            add("E-28", f"{cid} : l'échec attendu ne nomme pas la génération")
        if "trop lâche" in str(c.get("detects")):
            add("E-28", f"{cid} : detects crédite le sens « trop lâche », que le pair réservé rend inobservable")
        if "trop lâche" in str(c.get("expected_failure")) and "non observable" not in str(c.get("expected_failure")):
            add("E-28", f"{cid} : l'échec attendu cite le sens « trop lâche » sans dire qu'il n'est pas observable")
        if "trop lâche" not in cd or "CR-08" not in cd:
            add("E-28", f"{cid} : cannot_detect doit dire que le sens « trop lâche » et CR-08 ne sont pas atteints")
        gts = [g for g in _lst(c.get("guard_tests")) if isinstance(g, dict)]
        names = {g.get("name") for g in gts}
        d08 = set(_lst(fixes.get("D-08", {}).get("tests")))
        if not d08 or not d08 <= names:
            add("E-28", f"{cid} : guard_tests doit nommer tous les tests de la fiche D-08 {sorted(d08 - names)}")
        for g in gts:
            if not fn_exists(g.get("file"), g.get("name")):
                add("E-28", f"{cid} : le test {g.get('name')!r} n'existe pas comme fn dans {g.get('file')!r}")
            if g.get("fiche") and g.get("name") not in _lst(fixes.get(g.get("fiche"), {}).get("tests")):
                add("E-28", f"{cid} : le test {g.get('name')!r} n'est pas dans la fiche {g.get('fiche')}")
        for rq in ("Q-02", "Q-03"):
            if rq not in _lst(c.get("records")):
                add("E-28", f"{cid} : la contre-épreuve relève {rq}")

    cr08 = [x for x in _lst(_dct(_dct(doc.get("protocol")).get("criteria")).get("failure")) if isinstance(x, dict) and x.get("id") == "CR-08"]
    if not cr08 or "non atteint" not in str(cr08[0].get("text")):
        add("E-28", "CR-08 doit dire qu'il n'est atteint par aucune épreuve du protocole (gardé par les tests unitaires de D-08)")
    if not any("CR-08" in str(_dct(g).get("text")) for g in _lst(doc.get("gaps_in_exp_plan"))):
        add("E-28", "CR-08 non atteint doit être déclaré dans les manques")

    # E-29 honnêteté de l'injecteur
    if "non lu" not in str(tool.get("sources")) or "vérifier" not in str(tool.get("sources")):
        add("E-29", "les sources de l'injecteur doivent dire « non lu » et « à vérifier »")
    for i in [x for x in _lst(doc.get("local_instruments")) if isinstance(x, dict)]:
        if _blank(i.get("perturbs")) or "durée" not in str(i.get("perturbs")):
            add("E-29", f"{i.get('id')} : la perturbation de la mesure par l'instrument (durées) n'est pas dite")
    lmh = [h for h in _lst(doc.get("local_hypotheses")) if isinstance(h, dict)]
    if not any("ne change que" in str(h.get("statement")) for h in lmh):
        add("E-29", "aucune hypothèse de non-perturbation de l'ordre par le témoin d'appels")
    if not any(re.search(r"(?i)noyau", str(h.get("statement"))) and "à vérifier" in str(h.get("statement")) for h in lmh):
        add("E-29", "aucune hypothèse sur l'application de l'écriture par le noyau marquée « à vérifier »")
    mech = str(tool.get("mechanism"))
    for kw in ("when=", "sendto", "recvfrom", "rang"):
        if kw not in mech:
            add("E-29", f"le mécanisme de l'injecteur doit dire {kw!r} (occurrence choisie par rang, appels du socket netlink)")
    pc_text = " ".join(str(_dct(p).get("text")) for p in _lst(_dct(doc.get("protocol")).get("preconditions")))
    if "ptrace_scope" not in pc_text:
        add("E-29", "les préconditions doivent relever la portée de ptrace (ptrace_scope, durcissement de l'unité)")
    if "strace" not in pc_text or "multi-fil" not in pc_text:
        add("E-29", "les préconditions doivent relever la version de l'injecteur et le runtime multi-fil")

    # E-32 chemin du code requis et lectures tierces du chemin netlink
    syms = " ".join(str(c.get("symbol")) for c in cps.values())
    for sym in REQUIRED_SYMBOLS:
        if sym not in syms:
            add("E-32", f"le chemin du code ne contient pas le point exigé {sym!r}")
    reads = [t for t in _lst(doc.get("third_party_reads")) if isinstance(t, dict)]
    if not any("netlink_request" in str(t.get("symbol")) for t in reads) or not any("set_peer" in str(t.get("symbol")) for t in reads):
        add("E-32", "les lectures tierces doivent couvrir netlink_request et set_peer (chemin de l'écriture de pair)")
    t1 = [t for t in reads if t.get("id") == "TPR-01"]
    if not t1 or "netlink-packet-generic" not in str(t1[0].get("reads")) or "à vérifier" not in str(t1[0].get("reads")):
        add("E-32", "TPR-01 doit dire que la valeur initiale nulle de l'identifiant de famille vient de netlink-packet-generic, non lu, à vérifier")
    if "TP-04" not in {u.get("tp") for u in _lst(doc.get("unread_sources")) if isinstance(u, dict)}:
        add("E-32", "le module noyau (TP-04) doit être déclaré non lu")

    # E-33 instruments et hypothèses locaux
    lins = [i for i in _lst(doc.get("local_instruments")) if isinstance(i, dict)]
    if not lins:
        add("E-33", "aucun instrument local (injecteur d'interruption)")
    for i in lins:
        if not re.fullmatch(rf"LINS-{n}-\d\d", str(i.get("id"))):
            add("E-33", f"instrument local {i.get('id')!r} : identifiant LINS-{n}-xx attendu")
        if i.get("status") != "proposition":
            add("E-33", f"{i.get('id')} : un instrument local est une proposition")
        if "non lu" not in str(i.get("source")) or "vérifier" not in str(i.get("source")):
            add("E-33", f"{i.get('id')} : source non lue et à vérifier à dire")
        for k in ("name", "interface", "perturbs", "resolution"):
            if _blank(i.get(k)):
                add("E-33", f"{i.get('id')} : champ {k} vide")
        if not set(_lst(i.get("platforms"))) <= set(plats) or not _lst(i.get("platforms")):
            add("E-33", f"{i.get('id')} : plateformes hors du lot")
    if not lmh:
        add("E-33", "aucune hypothèse de mesure locale")
    for h in lmh:
        if not re.fullmatch(rf"LMH-{n}-\d\d", str(h.get("id"))):
            add("E-33", f"hypothèse locale {h.get('id')!r} : identifiant LMH-{n}-xx attendu")
        for k in ("statement", "refutable_by", "if_false"):
            if _blank(h.get(k)):
                add("E-33", f"{h.get('id')} : champ {k} vide")
        if h.get("exp_plan_gap") is not True:
            add("E-33", f"{h.get('id')} : définie localement sans exp_plan_gap vrai")

    # E-22 sources non lues
    for st in _strings(doc):
        if re.search(r"TP-0[456]", st) and not re.fullmatch(r"TP-0[456]", st) and not re.search(r"(?i)non lu|pas lu|à vérifier", st):
            add("E-22", f"énoncé citant une source non lue sans « non lu » ni « à vérifier » : {st[:60]!r}")
        if KERNEL_WORDS.search(st) and CLAIMED.search(st):
            add("E-22", f"énoncé donnant un comportement du noyau pour établi : {st[:60]!r}")
    return f


# --------------------------------------------------------------------------- markdown

_GEN = {}


def md_drift(lot, text, doc):
    """E-31 : rejoue le générateur commité sur le fichier machine et compare au .md."""
    f = []
    try:
        if "mod" not in _GEN:
            path = os.path.join(ROOT, "formal/validation/exp-05/gen_md_05.py")
            spec = importlib.util.spec_from_file_location("gen_md_05_for_check", path)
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


def result_drift(lot, res, doc, md_text):
    """E-31 : le résultat est aussi le rendu du générateur commité (entrées prises dans l'en-tête du .md)."""
    try:
        md_drift(lot, md_text, doc)  # charge le générateur
        m = re.match(r"---\n(.*?)\n---\n", md_text or "", re.S)
        hd = yaml.safe_load(m[1]) if m else {}
        blobs = {i["path"]: i["git_blob_or_sha256"] for i in _lst(_dct(hd).get("inputs")) if isinstance(i, dict)}
        _, want = _GEN["mod"].render(lot, copy.deepcopy(doc), blobs)
    except Exception as exc:
        return [("E-31", f"{lot} : rendu du résultat impossible ({type(exc).__name__}: {exc})")]
    if want != res:
        keys = [k for k in sorted(set(want) | set(_dct(res))) if want.get(k) != _dct(res).get(k)]
        return [("E-31", f"{lot} : le résultat diffère du rendu de son fichier machine (clés {keys})")]
    return []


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
    for k in ("local_intervals", "local_instruments", "local_hypotheses", "delegations", "orderings", "code_path", "third_party_reads",
              "gaps_in_exp_plan", "conversions", "cancellation_windows", "scenarios", "correction_expectations", "open_corrections", "closed_corrections",
              "peer_state_inferences"):
        want += [x.get("id") for x in _lst(d.get(k)) if isinstance(x, dict)]
    ijd = _dct(d.get("interruption_injection"))
    want += [x.get("id") for x in _lst(d.get("injection_points")) if isinstance(x, dict)]
    want += [x.get("id") for x in _lst(ijd.get("injections")) if isinstance(x, dict)]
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
                 "docs/testing/TESTING.md", "formal/specification/reference/spec-interfaces/interfaces.yaml",
                 "formal/governance/corrections/fixes.yaml"):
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
    f += result_drift(lot, res, doc, md_text)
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
    # Une fiche fictive, le temps du cas : le registre peut n'en avoir plus aucune ouverte.
    fixes, extra = load_fixes(), _dct(case.get("register"))
    if set(extra) & set(fixes):
        return set(), f"fiche fictive déjà au registre : {sorted(set(extra) & set(fixes))}", []
    fixes.update(extra)
    try:
        if target == "lot":
            docs[lot] = PM.apply_patch(docs[lot], case["patch"])
            got = validate_lot(lot, docs[lot], ref, P, list(docs.values()))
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
    finally:
        for fid in extra:
            del fixes[fid]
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
    if case.get("expect_only") is True and sorted(r for r in rules if not r.startswith("N-") and (r != "E-31" or case.get("expect") == "E-31")) != [case.get("expect")]:
        return f"{cid} : règles obtenues {sorted(rules)}, la seule règle {case.get('expect')} était attendue (expect_only)"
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
        rules, anomaly, found = judge_case(case, "EXP-05", bundle, ref, P)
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
    n = run_cases(bundle, ref, P, errs)
    for e in errs:
        print("ERROR", e)
    for nt in notes:
        print(nt)
    q = len(quantity_table(bundle["docs"]["EXP-05"], P)) if bundle["docs"]["EXP-05"] else 0
    print(f"lots={len(LOT_DIR)} grandeurs={q} regles={len(RULES)} cas_invalides={n}")
    print(f"errors: {len(errs)}")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
