#!/usr/bin/env python3
"""Validateur d'EXP-PLAN (B46) : plan machine des protocoles de mesure sur cible.

Contrôle `exp-plan.yaml`, `EXP-PLAN.md` et `result-EXP-PLAN.yaml` contre les registres du référentiel
(registre des tâches, catalogue des obligations, hypothèses, interfaces, événements, sémantique, fiches d'écart),
puis rejoue les cas invalides de `invalid/` : chacun doit être refusé pour la règle qu'il nomme.

Aucune mesure, aucun réseau, aucun cargo. Exécution :
    python3 -I formal/validation/exp-plan/check_exp_plan.py
Dernière ligne : `errors: N`. Le dépôt est cherché depuis ce fichier, ou dans EXP_PLAN_ROOT (copie hors dépôt).
"""
import copy
import glob
import importlib.util
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("EXP_PLAN_ROOT") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))

RULES = {
    "R-00": "Le plan est un document bien formé : un document mal formé est un constat, jamais une exception.",
    "R-01": "Chaque lot EXP du registre a exactement une ligne ; aucun lot inconnu.",
    "R-02": "Les obligations d'une ligne sont celles du registre pour ce lot.",
    "R-03": "Plan et lots portent label protocole, verdict ouverte, target_real faux et un champ open.",
    "R-04": "Tout identifiant cité (HYP, HC, H-ETAT03, IFC, clause, variante, IMP, D, CT, obligation, événement) existe au référentiel.",
    "R-05": "Aucune clause refusée d'IFC n'est citée comme hypothèse ou clause d'appui.",
    "R-06": "Une grandeur atomique porte un seul genre d'instant, un événement de ce genre, une horloge et un instrument déclarés.",
    "R-07": "Un intervalle relie deux grandeurs existantes distinctes ; horloges différentes exigent un pont d'horloge déclaré.",
    "R-08": "Plateformes, instruments, grandeurs et lignes sont mutuellement cohérents.",
    "R-09": "Une ligne cite toute hypothèse que le référentiel confie à la mesure de ce lot.",
    "R-10": "Une ligne cite tout contrat IFC dont ce lot est consommateur.",
    "R-11": "Une hypothèse de mesure se rattache à des identifiants existants, se réfute et n'impose pas le résultat.",
    "R-12": "Les conditions de validation VC-01 à VC-10 sont toutes présentes et renseignées.",
    "R-13": "Les épingles et sources tierces ont un état du vocabulaire ; ce qui n'est pas épinglé est listé.",
    "R-14": "Aucun chemin personnel ni marqueur de reste à faire dans les livrables.",
    "R-15": "Les dépendances d'une ligne sont celles du registre.",
    "R-16": "Une ligne cite tout événement que events.yaml confie à ce lot.",
    "R-17": "EXP-PLAN.md : en-tête de onze clés et mention de chaque lot, plateforme, instrument et condition.",
    "R-18": "Accès : exigences AC-01 à AC-08, bancs existants avec limites, question ouverte.",
    "R-19": "Règles d'instrumentation IR-01 à IR-05 présentes.",
    "R-20": "result-EXP-PLAN.yaml est valide pour PROP-SCHEMA et cohérent avec le plan.",
    "R-21": "Une ligne couvre les familles d'instants (pose, handshake, publication, observation) qu'elle déclare requises.",
}

HEADER_KEYS = ["task", "batch", "repo_sha", "inputs", "tool", "command", "bounds", "verdict", "limits", "reviewer",
               "artifacts"]
KIND_STATUS = {"pinned_in_tools_pin", "pinned_in_repo", "observed_host", "to_pin"}
TP_STATUS = {"lu localement", "non lu"}
OBSERVABILITY = {"direct", "bracket", "wire"}
EVENT_MODES = {"direct", "bracket", "wire", "none"}
REQUIRED_VC = [f"VC-{i:02d}" for i in range(1, 11)]
REQUIRED_AC = [f"AC-{i:02d}" for i in range(1, 9)]
REQUIRED_IR = [f"IR-{i:02d}" for i in range(1, 6)]

ID_RE = {
    "hyp": re.compile(r"\b(?:HYP-\d{2}|HC-\d{2})\b"),
    "h_etat03": re.compile(r"\bH-ETAT03-[a-z]+-[a-z_]+\b"),
    "clause": re.compile(r"\bIFC-\d{2}\.[cr]\d+\b"),
    "variant": re.compile(r"\bIFC-\d{2}-[a-z]+\b"),
    "contract": re.compile(r"\bIFC-\d{2}\b(?![.-])"),
    "imp": re.compile(r"\bIMP-\d{2}\b"),
    "dev": re.compile(r"(?<![A-Za-z-])D-\d{2}\b"),
    "ct": re.compile(r"\bCT-\d{2}\b"),
    "obl": re.compile(r"\b(?:AUT|CLE|ENR|ETAT|FIL|IDE|OBS|VIE|FRA)-\d{2}\b"),
}
PERSONAL = re.compile(r"/ho" + r"me/[A-Za-z0-9_.-]+|/Users/[A-Za-z0-9_.-]+|[A-Za-z]:\\Users\\")
TODO = re.compile(r"\b(?:" + "TO" + "DO|FIX" + r"ME)\b")


def _load_yaml(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _blank(x):
    return x is None or (isinstance(x, (str, list, dict)) and len(x) == 0) or (isinstance(x, str) and not x.strip())


def _strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v)


def _lst(x):
    return x if isinstance(x, list) else []


def _dct(x):
    return x if isinstance(x, dict) else {}


# --------------------------------------------------------------------------- référentiel

def _prop_schema():
    path = os.path.join(ROOT, "formal/properties/prop-schema/check_prop_schema.py")
    spec = importlib.util.spec_from_file_location("check_prop_schema_for_exp_plan", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    old = os.environ.get("PROP_SCHEMA_ROOT")
    os.environ["PROP_SCHEMA_ROOT"] = ROOT
    try:
        spec.loader.exec_module(mod)
    finally:
        if old is None:
            os.environ.pop("PROP_SCHEMA_ROOT", None)
        else:
            os.environ["PROP_SCHEMA_ROOT"] = old
    return mod


def load_reference():
    """Identifiants et attributs des registres, lus sans les modifier."""
    ps = _prop_schema()
    base = ps.load_reference(ROOT)
    refdir = os.path.join(ROOT, "formal/specification/reference")
    ifc = _load_yaml(os.path.join(refdir, "spec-interfaces/interfaces.yaml"))
    hyp = _load_yaml(os.path.join(refdir, "spec-hypotheses/hypotheses.yaml"))
    events = _load_yaml(os.path.join(refdir, "spec-events/events.yaml"))
    fixes = _load_yaml(os.path.join(ROOT, "formal/governance/corrections/fixes.yaml"))
    sem_text = open(os.path.join(refdir, "spec-semantics/semantics.yaml"), encoding="utf-8").read()
    gate_text = open(os.path.join(ROOT, "formal/specification/audit/aud-gate/gate.yaml"), encoding="utf-8").read()
    tasks = base["tasks"]
    exp_lots = sorted(t for t in tasks if re.fullmatch(r"EXP-\d\d", t))
    variants = {v for vs in base["variants"].values() for v in vs}
    for c in ifc["contracts"]:
        for b in c.get("backend_restrictions") or []:
            variants.add(b["id"])
    measure = {}
    for h in hyp["hypotheses"]:
        for lot in h.get("measure_lots") or []:
            measure.setdefault(lot, set()).add(h["id"])
    for h in hyp["h_etat03"]:
        for lot in _dct(h.get("measure_required")).get("protocols") or []:
            measure.setdefault(lot, set()).add(h["id"])
    consumers = {}
    for c in ifc["contracts"]:
        for co in c.get("consumers") or []:
            consumers.setdefault(co["lot"], set()).add(c["id"])
    event_consumers = {}
    for e in events["events"]:
        for lot in e.get("consumer_lots") or []:
            event_consumers.setdefault(lot, set()).add(e["id"])
    return {
        "ps": ps,
        "tasks": tasks,
        "exp_lots": exp_lots,
        "obligations": set(base["obligations"]),
        "hyp": set(base["hyp"]),
        "clauses": set(base["clauses"]),
        "refused": set(base["refused"]),
        "refused_statements": {str(r.get("statement", "")).strip() for c in ifc["contracts"]
                               for r in c.get("refused_clauses") or []},
        "variants": variants,
        "contracts": {c["id"] for c in ifc["contracts"]},
        "imp": {x["imp"] for x in ifc.get("imp_directed") or []} | set(re.findall(r"IMP-\d\d", sem_text + gate_text)),
        "events": set(base["events"]),
        "devs": {f["id"] for f in fixes["fixes"] if f.get("disposition") != "retire"},  # une fiche retirée ne se cite pas
        "ct": set(re.findall(r"CT-\d\d", sem_text)) | set(re.findall(r"CT-\d\d", gate_text)),
        "measure": measure,
        "consumers": consumers,
        "event_consumers": event_consumers,
    }


# --------------------------------------------------------------------------- règles sur le plan

def validate_plan(plan, ref):
    """Retourne la liste des constats (règle, message) ; un document mal formé est un constat, jamais une exception."""
    try:
        return _validate_plan(plan, ref)
    except Exception as exc:  # noqa: BLE001 - un plan illisible doit être signalé, pas faire échouer le script
        return [("R-00", f"le plan n'a pas pu être contrôlé : {type(exc).__name__}: {exc}")]


def _validate_plan(plan, ref):
    f = []

    def add(rule, msg):
        f.append((rule, msg))

    if not isinstance(plan, dict):
        return [("R-01", "le plan n'est pas un mapping")]
    platforms = {p.get("id"): p for p in _lst(plan.get("platforms")) if isinstance(p, dict)}
    instruments = {i.get("id"): i for i in _lst(plan.get("instruments")) if isinstance(i, dict)}
    clocks = {c.get("id") for c in _lst(plan.get("clocks")) if isinstance(c, dict)}
    kinds = _dct(plan.get("instant_kinds"))
    quantities = {q.get("id"): q for q in _lst(plan.get("quantities")) if isinstance(q, dict)}
    mh_ids = {m.get("id") for m in _lst(plan.get("measurement_hypotheses")) if isinstance(m, dict)}
    lots = _lst(plan.get("lots"))

    # R-01, R-15, R-03
    ids = [l.get("id") for l in lots if isinstance(l, dict)]
    for lot in ref["exp_lots"]:
        n = ids.count(lot)
        if n != 1:
            add("R-01", f"le lot {lot} a {n} ligne(s), une seule est attendue")
    for i in ids:
        if i not in ref["exp_lots"]:
            add("R-01", f"la ligne {i} ne correspond à aucun lot EXP du registre")
    for key in ("label", "verdict"):
        want = "protocole" if key == "label" else "ouverte"
        if plan.get(key) != want:
            add("R-03", f"plan : {key} vaut {plan.get(key)!r}, attendu {want!r}")
    if plan.get("target_real") is not False:
        add("R-03", "plan : target_real doit être faux (aucune cible réelle)")
    for l in lots:
        if not isinstance(l, dict):
            add("R-01", "une ligne de lot n'est pas un mapping")
            continue
        lid = l.get("id")
        if l.get("label") != "protocole":
            add("R-03", f"{lid} : label {l.get('label')!r}, attendu 'protocole'")
        if l.get("verdict") != "ouverte":
            add("R-03", f"{lid} : verdict {l.get('verdict')!r}, attendu 'ouverte'")
        if l.get("target_real") is not False:
            add("R-03", f"{lid} : target_real doit être faux")
        if _blank(l.get("open")):
            add("R-03", f"{lid} : le champ open (mesure requise) est vide")
        task = ref["tasks"].get(lid)
        if task is None:
            continue
        # R-02
        want = set(task.get("obligations") or [])
        if set(_lst(l.get("obligations"))) != want:
            add("R-02", f"{lid} : obligations {sorted(_lst(l.get('obligations')))} ≠ registre {sorted(want)}")
        # R-15
        if set(_lst(l.get("depends_on"))) != set(task.get("depends_on") or []):
            add("R-15", f"{lid} : depends_on {sorted(_lst(l.get('depends_on')))} ≠ registre "
                        f"{sorted(task.get('depends_on') or [])}")
        # R-04 sur les champs structurés
        for c in _lst(l.get("contracts")):
            if c not in ref["contracts"]:
                add("R-04", f"{lid} : contrat {c} inconnu")
        for v in _lst(l.get("variants")):
            if v not in ref["variants"]:
                add("R-04", f"{lid} : variante {v} inconnue")
        for c in _lst(l.get("clauses")):
            if c in ref["refused"]:
                add("R-05", f"{lid} : clause refusée {c} citée comme appui")
            elif c not in ref["clauses"]:
                add("R-04", f"{lid} : clause {c} inconnue")
        for h in _lst(l.get("hypotheses")):
            if h not in ref["hyp"]:
                add("R-04", f"{lid} : hypothèse {h} inconnue")
            if h in ref["refused"]:
                add("R-05", f"{lid} : clause refusée {h} citée comme hypothèse")
        for e in _lst(l.get("events")):
            if e not in ref["events"]:
                add("R-04", f"{lid} : événement {e} inconnu")
        # R-09, R-10, R-16
        for h in sorted(ref["measure"].get(lid, set())):
            if h not in _lst(l.get("hypotheses")):
                add("R-09", f"{lid} : l'hypothèse {h} est confiée à ce lot par le référentiel et n'est pas citée")
        for c in sorted(ref["consumers"].get(lid, set())):
            if c not in _lst(l.get("contracts")):
                add("R-10", f"{lid} : le contrat {c} nomme ce lot comme consommateur et n'est pas cité")
        for e in sorted(ref["event_consumers"].get(lid, set())):
            if e not in _lst(l.get("events")):
                add("R-16", f"{lid} : l'événement {e} est confié à ce lot par events.yaml et n'est pas cité")
        # R-08 plateformes et grandeurs de la ligne
        if _blank(l.get("platforms")):
            add("R-08", f"{lid} : aucune plateforme")
        for p in _lst(l.get("platforms")):
            if p not in platforms:
                add("R-08", f"{lid} : plateforme {p} non déclarée")
        fams = set()
        for q in _lst(l.get("quantities")):
            qq = quantities.get(q)
            if qq is None:
                add("R-08", f"{lid} : grandeur {q} inconnue")
                continue
            if qq.get("platform") not in _lst(l.get("platforms")):
                add("R-08", f"{lid} : la grandeur {q} est sur {qq.get('platform')}, hors des plateformes du lot")
            fams.add(_dct(kinds.get(qq.get("kind")) if isinstance(qq.get("kind"), str) else None).get("family"))
        # R-21
        for fam in _lst(l.get("required_families")):
            if fam not in fams:
                add("R-21", f"{lid} : aucune grandeur de la famille {fam}")
        if _blank(l.get("measured")):
            add("R-08", f"{lid} : grandeur mesurée non décrite")

    # R-06 grandeurs
    event_to_kind = {}
    for k, v in kinds.items():
        for e in _lst(_dct(v).get("events")):
            event_to_kind.setdefault(e, set()).add(k)
            if e not in ref["events"]:
                add("R-04", f"genre {k} : événement {e} inconnu")
    for qid, q in quantities.items():
        kind = q.get("kind")
        if not isinstance(kind, str) or kind not in kinds:
            add("R-06", f"{qid} : genre d'instant {kind!r} invalide (un seul genre du vocabulaire)")
        elif q.get("event") not in _lst(kinds[kind].get("events")):
            add("R-06", f"{qid} : l'événement {q.get('event')!r} n'est pas du genre {kind}")
        for banned in ("kinds", "events", "families", "family"):
            if banned in q:
                add("R-06", f"{qid} : le champ {banned} mélangerait plusieurs instants")
        if q.get("clock") not in clocks:
            add("R-06", f"{qid} : horloge {q.get('clock')!r} non déclarée")
        if q.get("observability") not in OBSERVABILITY:
            add("R-06", f"{qid} : observabilité {q.get('observability')!r} hors vocabulaire")
        ins = instruments.get(q.get("instrument"))
        if ins is None:
            add("R-06", f"{qid} : instrument {q.get('instrument')!r} non déclaré")
        else:
            if q.get("platform") not in _lst(ins.get("platforms")):
                add("R-08", f"{qid} : l'instrument {ins.get('id')} ne couvre pas {q.get('platform')}")
            if qid not in _lst(ins.get("quantities")):
                add("R-08", f"{qid} : l'instrument {ins.get('id')} ne la déclare pas dans quantities")
    for iid, ins in instruments.items():
        for p in _lst(ins.get("platforms")):
            if p not in platforms:
                add("R-08", f"{iid} : plateforme {p} non déclarée")
        for q in _lst(ins.get("quantities")):
            if q not in quantities:
                add("R-08", f"{iid} : grandeur {q} inconnue")
            elif quantities[q].get("instrument") != iid:
                add("R-08", f"{iid} : la grandeur {q} déclare un autre instrument")
        for k in ("interface", "resolution", "perturbs", "source"):
            if _blank(ins.get(k)):
                add("R-08", f"{iid} : champ {k} vide")
        if not isinstance(ins.get("exists_in_repo"), bool):
            add("R-08", f"{iid} : exists_in_repo doit être vrai ou faux")

    # R-07 intervalles
    iv_ids = set()
    for iv in _lst(plan.get("intervals")):
        iv = _dct(iv)
        iv_ids.add(iv.get("id"))
        a, b = quantities.get(iv.get("from")), quantities.get(iv.get("to"))
        if a is None or b is None:
            add("R-07", f"{iv.get('id')} : borne inconnue ({iv.get('from')}, {iv.get('to')})")
            continue
        if a is b:
            add("R-07", f"{iv.get('id')} : les deux bornes sont la même grandeur")
        if a.get("clock") != b.get("clock"):
            bridge = iv.get("clock_bridge")
            if bridge not in mh_ids:
                add("R-07", f"{iv.get('id')} : horloges {a.get('clock')} et {b.get('clock')} sans pont déclaré")
    for e in _lst(plan.get("events")):
        e = _dct(e)
        if e.get("id") not in ref["events"]:
            add("R-04", f"table des événements : {e.get('id')} inconnu")
        if e.get("mode") not in EVENT_MODES:
            add("R-06", f"événement {e.get('id')} : mode {e.get('mode')!r} hors vocabulaire")
        for q in _lst(e.get("quantities")):
            if q not in quantities:
                add("R-06", f"événement {e.get('id')} : grandeur {q} inconnue")
            elif quantities[q].get("event") != e.get("id"):
                add("R-06", f"événement {e.get('id')} : la grandeur {q} porte l'événement {quantities[q].get('event')}")
        if e.get("mode") != "none" and _blank(e.get("quantities")):
            add("R-06", f"événement {e.get('id')} : mode {e.get('mode')} sans grandeur")

    # R-13 épingles et sources
    tp = {t.get("id"): t for t in _lst(plan.get("third_party_sources")) if isinstance(t, dict)}
    for t in tp.values():
        if t.get("status") not in TP_STATUS:
            add("R-13", f"source tierce {t.get('id')} : état {t.get('status')!r} hors vocabulaire")
        if t.get("status") == "non lu" and t.get("to_read") is not True:
            add("R-13", f"source tierce {t.get('id')} non lue sans to_read vrai")
    for pid, p in platforms.items():
        for t in _lst(p.get("third_party")):
            if t not in tp:
                add("R-13", f"{pid} : source tierce {t} inconnue")
        to_pin = [x for x in _lst(p.get("pins")) if _dct(x).get("status") == "to_pin"]
        for x in _lst(p.get("pins")):
            x = _dct(x)
            if x.get("status") not in KIND_STATUS:
                add("R-13", f"{pid} : épingle {x.get('item')!r} d'état {x.get('status')!r} hors vocabulaire")
            if _blank(x.get("source")) or _blank(x.get("value")):
                add("R-13", f"{pid} : épingle {x.get('item')!r} sans valeur ou sans source")
        if to_pin and _blank(p.get("missing_in_tools_pin")):
            add("R-13", f"{pid} : des éléments à épingler mais missing_in_tools_pin vide")
        for k in ("data_plane", "observation_chain", "pose_gateway", "pose_orion"):
            if _blank(p.get(k)):
                add("R-13", f"{pid} : champ {k} vide")
        if p.get("backend") not in ("linux", "wgnt"):
            add("R-13", f"{pid} : backend {p.get('backend')!r} hors vocabulaire")
    if not platforms:
        add("R-13", "aucune plateforme déclarée")

    # R-11 hypothèses de mesure
    for m in _lst(plan.get("measurement_hypotheses")):
        m = _dct(m)
        mid = m.get("id")
        if _blank(m.get("relates_to")):
            add("R-11", f"{mid} : aucun rattachement")
        for r in _lst(m.get("relates_to")):
            if r in ref["refused"]:
                add("R-05", f"{mid} : rattachée à la clause refusée {r}")
            elif r not in ref["hyp"] and r not in ref["clauses"]:
                add("R-04", f"{mid} : rattachement {r} inconnu")
        if m.get("imposes_result") is not False:
            add("R-11", f"{mid} : imposes_result doit être faux")
        for k in ("statement", "refutable_by", "if_false"):
            if _blank(m.get(k)):
                add("R-11", f"{mid} : champ {k} vide")
        if str(m.get("statement", "")).strip() in ref["refused_statements"]:
            add("R-11", f"{mid} : l'énoncé reprend une clause refusée d'IFC")
    if not mh_ids:
        add("R-11", "aucune hypothèse de mesure")

    # R-12 conditions de validation
    vc = {v.get("id"): v for v in _lst(plan.get("validation_conditions")) if isinstance(v, dict)}
    for need in REQUIRED_VC:
        v = vc.get(need)
        if v is None:
            add("R-12", f"condition {need} absente")
        elif _blank(v.get("text")) or _blank(v.get("title")) or _blank(v.get("links")):
            add("R-12", f"condition {need} incomplète")

    # R-18 accès
    acc = _dct(plan.get("access"))
    req = {a.get("id"): a for a in _lst(acc.get("requirements")) if isinstance(a, dict)}
    for need in REQUIRED_AC:
        if need not in req or _blank(req[need].get("text")):
            add("R-18", f"exigence {need} absente ou vide")
    if _blank(acc.get("current_status")) or _blank(acc.get("open_question")):
        add("R-18", "current_status et open_question sont requis")
    ex = _lst(acc.get("existing_instruments"))
    if not ex:
        add("R-18", "aucun banc existant décrit")
    for b in ex:
        b = _dct(b)
        for k in ("covers", "does_not_cover", "why_not_target"):
            if _blank(b.get(k)):
                add("R-18", f"banc {b.get('id')} : champ {k} vide")

    # R-19 règles d'instrumentation
    ir = {r.get("id"): r for r in _lst(plan.get("instrumentation_rules")) if isinstance(r, dict)}
    for need in REQUIRED_IR:
        if need not in ir or _blank(ir[need].get("text")):
            add("R-19", f"règle {need} absente ou vide")

    # R-04 balayage de tous les identifiants cités dans le texte
    pools = {
        "hyp": ref["hyp"], "h_etat03": ref["hyp"], "clause": ref["clauses"] | ref["refused"],
        "variant": ref["variants"] | {"IFC-04-linux", "IFC-04-wgnt"}, "contract": ref["contracts"],
        "imp": ref["imp"], "dev": ref["devs"], "ct": ref["ct"], "obl": ref["obligations"],
    }
    for s in _strings(plan):
        for kind, rx in ID_RE.items():
            for tok in rx.findall(s):
                # un jeton déjà reconnu par un autre motif (ex. H-ETAT03-… et variante) n'est pas une erreur
                if not any(tok in pool for pool in pools.values()):
                    add("R-04", f"identifiant cité inconnu : {tok}")

    # R-14 hygiène
    for s in _strings(plan):
        if PERSONAL.search(s):
            add("R-14", f"chemin personnel dans le plan : {PERSONAL.search(s).group(0)}")
        if TODO.search(s):
            add("R-14", f"marqueur de reste à faire dans le plan : {TODO.search(s).group(0)}")
    return f


# --------------------------------------------------------------------------- markdown

def validate_markdown(text, plan, ref):
    f = []

    def add(msg):
        f.append(("R-17", msg))

    m = re.match(r"---\n(.*?)\n---\n", text, re.S)
    if not m:
        return [("R-17", "EXP-PLAN.md n'a pas d'en-tête YAML")]
    try:
        h = yaml.safe_load(m[1])
    except yaml.YAMLError as exc:
        return [("R-17", f"en-tête illisible : {exc}")]
    if not isinstance(h, dict):
        return [("R-17", "en-tête non mapping")]
    for k in HEADER_KEYS:
        if k not in h or h[k] is None:
            add(f"clé d'en-tête manquante : {k}")
    if h.get("task") != "EXP-PLAN" or h.get("batch") != "B46":
        add("task et batch doivent être EXP-PLAN et B46")
    if h.get("verdict") != "ouverte":
        add("le verdict de l'en-tête doit être 'ouverte'")
    body = text[m.end():]
    if "protocole" not in body:
        add("le mot « protocole » n'apparaît pas dans le corps")
    want = []
    for l in _lst(_dct(plan).get("lots")):
        want.append(_dct(l).get("id"))
    for k in ("platforms", "instruments"):
        want += [_dct(x).get("id") for x in _lst(_dct(plan).get(k))]
    want += [_dct(x).get("id") for x in _lst(_dct(plan).get("validation_conditions"))]
    want += [_dct(x).get("id") for x in _lst(_dct(plan).get("measurement_hypotheses"))]
    for w in want:
        if w and w not in body:
            add(f"{w} n'est pas mentionné dans EXP-PLAN.md")
    if PERSONAL.search(text):
        f.append(("R-14", f"chemin personnel dans EXP-PLAN.md : {PERSONAL.search(text).group(0)}"))
    if TODO.search(text):
        f.append(("R-14", "marqueur de reste à faire dans EXP-PLAN.md"))
    return f


# --------------------------------------------------------------------------- résultat

def validate_result(doc, plan, ref):
    f = []
    if not isinstance(doc, dict):
        return [("R-20", "le résultat n'est pas un mapping")]
    for rule, msg in ref["ps"].validate_result(doc, None, False):
        f.append(("R-20", f"PROP-SCHEMA {rule} : {msg}"))
    if doc.get("task") != "EXP-PLAN" or doc.get("batch") != "B46":
        f.append(("R-20", "task et batch du résultat doivent être EXP-PLAN et B46"))
    if doc.get("label") != "protocole" or doc.get("verdict") != "ouverte" or doc.get("target_real") is not False:
        f.append(("R-20", "le résultat doit porter label protocole, verdict ouverte, target_real faux"))
    for s in _strings(doc):
        if PERSONAL.search(s):
            f.append(("R-14", f"chemin personnel dans le résultat : {PERSONAL.search(s).group(0)}"))
        if TODO.search(s):
            f.append(("R-14", "marqueur de reste à faire dans le résultat"))
    return f


# --------------------------------------------------------------------------- cas invalides

def _tokens(path):
    out = []
    for part in path.split("."):
        m = re.fullmatch(r"([^\[\]]*)(?:\[(.+?)\])?", part)
        out.append((m[1], m[2]))
    return out


def _step(node, name, sel):
    child = node[name] if name else node
    if sel is None:
        return child
    if sel.isdigit():
        return child[int(sel)]
    key, val = sel.split("=", 1)
    for x in child:
        if str(x.get(key)) == val:
            return x
    raise KeyError(f"no element {sel} under {name}")


def apply_patch(doc, ops):
    doc = copy.deepcopy(doc)
    for op in ops:
        toks = _tokens(op["path"])
        node = doc
        for name, sel in toks[:-1]:
            node = _step(node, name, sel)
        name, sel = toks[-1]
        kind = op["op"]
        if kind == "set":
            if sel is None:
                node[name] = op["value"]
            else:
                container = node[name]
                target = _step(node, name, sel)
                container[container.index(target)] = op["value"]
        elif kind == "delete":
            if sel is None:
                del node[name]
            else:
                container = node[name]
                container.remove(_step(node, name, sel))
        elif kind == "append":
            (node[name] if name else node).append(op["value"])
        elif kind == "remove_item":
            node[name].remove(op["value"])
        else:
            raise ValueError(f"unknown op {kind}")
    return doc


def _expand_home(node):
    """Les cas invalides écrivent @HOME@ pour un chemin personnel : le dépôt ne porte aucun chemin de ce genre."""
    if isinstance(node, str):
        return node.replace("@HOME@", "/ho" + "me")
    if isinstance(node, dict):
        return {k: _expand_home(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_expand_home(v) for v in node]
    return node


def judge_case(case, plan, md_text, result, ref):
    """Rend (règles déclenchées, anomalie) pour un cas ; une anomalie est un cas mal écrit, pas un refus."""
    target = case.get("document", "plan")
    case = _expand_home(case)
    try:
        if target == "plan":
            got = validate_plan(apply_patch(plan, case["patch"]), ref)
        elif target == "result":
            got = validate_result(apply_patch(result, case["patch"]), plan, ref)
        elif target == "markdown":
            text = md_text
            for r in case["replace"]:
                if r["old"] not in text:
                    raise KeyError(f"texte à remplacer absent : {r['old']!r}")
                text = text.replace(r["old"], r["new"])
            got = validate_markdown(text, plan, ref)
        else:
            return set(), f"document {target!r} inconnu"
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        return set(), f"le correctif ne s'applique pas ({exc!r})"
    return {r for r, _ in got}, None


def verdict_case(case, rules, anomaly):
    """Une erreur si le cas n'est pas refusé pour la règle qu'il nomme."""
    cid = case.get("id", "?")
    if anomaly:
        return f"{cid} : {anomaly}"
    if case.get("expect") not in rules:
        return f"{cid} : cas invalide accepté ou mauvaise règle (attendu {case.get('expect')}, obtenu {sorted(rules)})"
    return None


def run_cases(plan, md_text, result, ref, errs):
    covered = set()
    cases = sorted(glob.glob(os.path.join(HERE, "invalid", "*.yaml")))
    for path in cases:
        case = _load_yaml(path)
        case.setdefault("id", os.path.basename(path))
        rules, anomaly = judge_case(case, plan, md_text, result, ref)
        err = verdict_case(case, rules, anomaly)
        if err:
            errs.append(err)
        else:
            covered.add(case["expect"])
    for r in RULES:
        if r not in covered:
            errs.append(f"la règle {r} n'a aucun cas invalide qui la déclenche")
    # auto-contrôle : le banc de cas doit lui-même savoir refuser un mauvais cas
    bad = [
        {"id": "AUTO-1", "expect": "R-01", "document": "plan", "patch": []},
        {"id": "AUTO-2", "expect": "R-01", "document": "plan", "patch": [{"op": "delete", "path": "lots[id=EXP-99]"}]},
        {"id": "AUTO-3", "expect": "R-01", "document": "autre", "patch": []},
        {"id": "AUTO-4", "expect": "R-01", "document": "markdown", "replace": [{"old": "\x00absent", "new": "x"}]},
    ]
    for case in bad:
        rules, anomaly = judge_case(case, plan, md_text, result, ref)
        if verdict_case(case, rules, anomaly) is None:
            errs.append(f"auto-contrôle : le cas {case['id']} aurait dû être signalé")
    return len(cases)


def main():
    errs = []
    ref = load_reference()
    plan = _load_yaml(os.path.join(HERE, "exp-plan.yaml"))
    md_path = os.path.join(HERE, "EXP-PLAN.md")
    md_text = open(md_path, encoding="utf-8").read() if os.path.exists(md_path) else ""
    res_path = os.path.join(HERE, "result-EXP-PLAN.yaml")
    result = _load_yaml(res_path) if os.path.exists(res_path) else None
    for rule, msg in validate_plan(plan, ref):
        errs.append(f"{rule} {msg}")
    if md_text:
        for rule, msg in validate_markdown(md_text, plan, ref):
            errs.append(f"{rule} {msg}")
    else:
        errs.append("R-17 EXP-PLAN.md est absent")
    if result is not None:
        for rule, msg in validate_result(result, plan, ref):
            errs.append(f"{rule} {msg}")
    else:
        errs.append("R-20 result-EXP-PLAN.yaml est absent")
    n = run_cases(plan, md_text, result, ref, errs)
    for e in errs:
        print("ERROR", e)
    print(f"lots={len(_lst(plan.get('lots')))} plateformes={len(_lst(plan.get('platforms')))} "
          f"grandeurs={len(_lst(plan.get('quantities')))} instruments={len(_lst(plan.get('instruments')))} "
          f"regles={len(RULES)} cas_invalides={n}")
    print(f"errors: {len(errs)}")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
