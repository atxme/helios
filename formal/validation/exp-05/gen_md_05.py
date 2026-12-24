"""Génère EXP-05.md et result-EXP-05.yaml depuis exp-05.yaml (B47, tâche 3).

Le validateur check_exp_05.py rejoue ce rendu et refuse tout .md qui s'en écarte (règle E-31) : on corrige le fichier
machine ou ce générateur, puis on régénère avec `python3 -I formal/validation/exp-05/gen_md_05.py`.
"""
import hashlib
import json
import os

import yaml

R = os.environ.get("EXP_05_ROOT") or os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
if not R.endswith("/"):
    R += "/"
V = R + "formal/validation/"


def blob(path):
    data = open(path, "rb").read()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def esc(x):
    return str(x).replace("|", "/").replace("\n", " ")


def table(head, rows):
    out = "| " + " | ".join(head) + " |\n|" + "|".join(["---"] * len(head)) + "|\n"
    for r in rows:
        out += "| " + " | ".join(esc(c) for c in r) + " |\n"
    return out


plan = yaml.safe_load(open(V + "exp-plan/exp-plan.yaml", encoding="utf-8"))
PQ = {q["id"]: q for q in plan["quantities"]}
BASE_INPUTS = ["formal/TASK-REGISTRY.yaml", "formal/BATCHES.yaml", "formal/governance/CORRECTIONS.md", "formal/governance/gov-approval/APPROVAL.md",
               "formal/governance/tools-pin/TOOLS-PIN.md", "formal/properties/prop-schema/PROP-SCHEMA.md",
               "formal/specification/reference/spec-interfaces/interfaces.yaml", "formal/specification/reference/spec-hypotheses/hypotheses.yaml",
               "formal/specification/reference/spec-events/events.yaml", "docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md",
               "docs/testing/TESTING.md", "formal/validation/exp-plan/EXP-PLAN.md", "formal/validation/exp-plan/exp-plan.yaml", "Cargo.lock",
               "formal/governance/corrections/fixes.yaml", "formal/governance/checkpoints/B61.md", "docs/specification/NEGOCIATION-DE-CLE-V5.md",
               "formal/validation/exp-02/EXP-02.md", "formal/validation/exp-02/exp-02.yaml", "formal/validation/exp-03/EXP-03.md", "formal/validation/exp-03/exp-03.yaml"]
LIMITS = ("Protocole : aucune cible réelle (APPROVAL.md), aucune trace, aucune mesure ; le seul exemple de trace est SYNTHÉTIQUE. "
          "Module noyau WireGuard (TP-04) et wireguard-tools (TP-06) non lu : tout énoncé sur le moment où le noyau applique une écriture de pair, sur son accusé ou sur la clé nulle est « à vérifier ». "
          "Ni la disponibilité de strace et de ses options d'injection ni leur comportement sur un fil du runtime de heliosd ne sont lus : l'injecteur est une proposition « à vérifier » sur la cible. "
          "La crate defguard_wireguard_rs 0.12.6 est lue aux fichiers cités, leurs SHA-256 sont dans le .md : les sources Cargo sont hors dépôt, donc hors inputs. "
          "Le classement « périmé » d'IND-01 pour l'écart d'outil python3 et PyYAML (3.14.4 et 6.0.3 relevés sur l'hôte, 3.12.3 et 6.0.1 épinglés par TOOLS-PIN pour le conteneur) sont suivis par l'importeur IND-01 ; TOOLS-PIN n'est pas modifié (DEC-20). "
          "Ancres relevées à 97de5da0 (Helios 6.7.16, Orion 7.7.12) puis recalées sur main 6a45cdee (CP-12, SC-07, révision du 2026-12-24) ; baseline et empreintes d'entrées restent celles de la production (péremption suivie par IND-01) ; rien n'est repris des cartes d'AUD-08. "
          "Le protocole n'injecte l'échec de restauration qu'en W5 (IJ-04, IJ-05) : la seconde demande de restauration à la sortie de la connexion (contrat §13, étape 4) n'est pas jouée. "
          "Les cas invalides INV-05-340, 470, 475, 477 et 479 supposent la fiche D-93 « escalade » : ils sont à reprendre si son statut change. "
          "Orion, le démarrage de la gateway (EXP-06) et la restauration après arrêt du processus sont hors du lot.")
TITLE = "EXP-05 — Annulation après effet backend"
INTRO = ("Ce protocole dit comment mesurer, sur la gateway Linux, l'ordre de l'appel d'écriture d'un PSK au backend, de son effet réel, de son acquittement, de la destruction de la tâche de la négociation et de la restauration du slot ; "
         "ce que l'état observable du pair (empreinte du PSK, génération) permet de conclure et ne permet pas ; comment interrompre la négociation après l'effet sans modifier le code ; ce que doit produire le code corrigé par D-08 et D-16 ; "
         "et au moins une contre-épreuve qui échouerait si la restauration se trompait de génération. Il ne contient aucune mesure : aucune cible réelle n'est autorisée (APPROVAL.md), la trace d'exemple est synthétique.")
BASE = ("Obligations : ETAT-02 (une restauration n'écrase pas l'état d'une transaction plus récente : le slot suit la dernière transaction qui l'a possédé) et ETAT-05 (annulation après effet backend : effet de la pose après l'échec ou l'annulation de l'appel, restauration, acquittement). "
        "Contrats : IFC-04 (clause stricte c11 : l'acquittement ne précède jamais l'effet, ordre total ; clause permissive c10 : l'effet peut se produire à un instant libre entre l'appel et l'acquittement, y compris après l'échec ou l'annulation) et IFC-11 (c6 : restauration tout ou rien, échec de restauration observable ; c7 : un échec de restauration laisse le slot preparing, en échec fermé, sans reprise automatique, D-26). "
        "Le contrat NEGOCIATION-DE-CLE-V5 §11.1 incrémente la génération à la réservation et au commit et n'exécute un rollback que si le slot est encore preparing sous la même génération et la même transaction ; §11.3 impose la restauration sur tout échec avant la signature, qu'une pose ait commencé ou non, avec une clé nulle si le slot précédent était vide, et un repos de dix secondes après un rollback dont l'installation a été tentée. "
        "Le plafond de 90 s de la connexion, le délai de 45 s de la confirmation et le repos de dix secondes sont des constantes du code lu, non des seuils de ce lot. "
        "EXP-PLAN borne le lot à la gateway Linux : le client Windows n'y intervient pas. Q-10 et Q-13 d'EXP-PLAN, relatives à la référence de handshake d'Orion, sont périmées et ne sont pas utilisées ici.")
OPEN_EXTRA = ("Écarts de forme et de contrat vus pendant la lecture, hors du périmètre du lot et signalés au coordinateur : la clause IFC-04.c12 (variante implémentation) cite encore sync_peers, que le code lu n'appelle plus pour la pose ; "
              "après l'erreur d'écriture d'une pose, le code lu ne rétablit que la valeur en mémoire du PSK et n'émet pas de seconde écriture (CP-12) ; "
              "la ligne de journal « key negotiation rolled back » est émise à l'entrée de rollback, avant la restauration et même quand elle est sans effet (CP-15). D-57 est corrigée et déclarée close.")


def render(lot, d=None, blobs=None):
    """Rend (md, résultat) ; blobs impose les empreintes d'entrées (le validateur reprend celles de l'en-tête du .md)."""
    n = lot[-2:]
    ld = V + f"exp-{n}/"
    if d is None:
        d = yaml.safe_load(open(ld + f"exp-{n}.yaml", encoding="utf-8"))
    qs = {}
    for q in d["plan_quantities"]:
        qs[q] = dict(PQ[q], origin="plan")
    for q in d["local_quantities"]:
        qs[q["id"]] = dict(q, origin="locale")
    files = sorted({c["file"] for c in d["code_path"]} | {g["file"] for x in d["correction_expectations"] for g in x["guard_tests"]})
    seen = set()
    inp = []
    for p in BASE_INPUTS + files:
        if p in seen:
            continue
        seen.add(p)
        inp.append({"path": p, "git_blob_or_sha256": (blobs[p] if blobs and p in blobs else blob(R + p))})
    hdr = {"task": lot, "batch": "B47", "repo_sha": d["baseline"]["repo_sha"], "inputs": inp,
           "tool": {"name": "python3 + PyYAML", "version": "3.14.4 / 6.0.3 (relevé sur l'hôte ; TOOLS-PIN §1.2 consigne 3.12.3 / 6.0.1 pour le conteneur)"},
           "command": "python3 -I formal/validation/exp-05/check_exp_05.py ; python3 -I formal/properties/prop-schema/check_prop_schema.py",
           "bounds": "n/a (protocole de mesure ; lecture du dépôt et du registre Cargo local ; aucune mesure, aucun build, aucun réseau, aucune cible)",
           "verdict": "ouverte", "limits": LIMITS, "reviewer": "à désigner", "artifacts": [],
           "producer": "Claude Sonnet 5.5 (B47, tâche 3)", "label": "protocole"}
    md = "---\n" + yaml.safe_dump(hdr, allow_unicode=True, sort_keys=False, width=120) + "---\n\n"
    md += f"# {TITLE}\n\n{INTRO}\n\n"
    md += "## 1. Base et périmètre\n\n" + BASE + "\n\n"
    md += f"- Lot : {lot}, batch B47, label protocole, verdict ouverte ; dépend de {', '.join(d['depends_on'])}.\n"
    md += f"- Obligations : {', '.join(d['obligations'])} ; contrats {', '.join(d['contracts'])} ; variantes {', '.join(d['variants'])} ; clauses {', '.join(d['clauses'])}.\n"
    md += f"- Hypothèses : {', '.join(d['hypotheses'])}.\n- Plateformes : {', '.join(d['platforms'])}. {d['platform_scope']['reason']}\n"
    for x in d["platform_scope"]["excluded"]:
        md += f"- Exclu : {x['platform']} : {x['reason']}.\n"
    md += f"- Hors lot : {d['platform_scope']['orion_out_of_lot']}\n"
    md += f"- Base de code : {d['baseline']['repo_sha']} ; {d['baseline']['note']}\n\n"
    md += "## 2. Contrat d'observation\n\nL'ordre à établir est : appel de la pose, effet réel de la pose, acquittement de la pose, destruction de la tâche de la négociation, déclenchement du rollback, appel de la restauration, effet de la restauration, acquittement de la restauration ou échec. Chaque événement est horodaté sur l'horloge de sa grandeur ; aucun ordre n'est conclu au-delà de ce que ces horloges et ces instruments permettent.\n\n### 2.1 Grandeurs\n\n"
    md += table(["Grandeur", "Plateforme", "Genre", "Événement", "Horloge", "Instrument", "Observabilité", "Origine"],
                [[k, v.get("platform", "PLT-LINUX"), v.get("kind"), v.get("event"), v.get("clock"), v.get("instrument"), v.get("observability", ""), v["origin"]] for k, v in qs.items()])
    md += "\n### 2.2 Ce que chaque mesure permet et interdit\n\n"
    md += table(["Grandeur", "Instrument", "Observabilité dans le lot", "Résolution", "Permet", "Interdit"], [[o["quantity"], o["instrument"], (o.get("observability_in_lot") or "comme au plan") + (" : " + o["observability_reason"] if o.get("observability_reason") else ""), o["resolution"], o["allows"], o["forbids"]] for o in d["observation_contract"]])
    md += "\n### 2.3 Intervalles, conversions, instrument et hypothèses locaux\n\n"
    md += table(["Intervalle", "De", "À", "Pont", "Note"], [[i["id"], i["from"], i["to"], i["clock_bridge"], i["name"] + " : " + i.get("note", "")] for i in d["local_intervals"]])
    md += "\n" + table(["Conversion", "De", "Vers", "Facteur (ns par unité)", "Décalage (100 ns)", "Zéro signifie"], [[c["id"], c["from"], c["to"], c["factor_ns_per_unit"], c["offset_100ns"], c["zero_means"]] for c in d["conversions"]])
    md += "\n" + table(["Instrument local", "Nom", "Interface", "Statut", "Source", "Perturbe", "Résolution"], [[i["id"], i["name"], i["interface"], i["status"], i["source"], i["perturbs"], i["resolution"]] for i in d["local_instruments"]])
    md += "\n" + table(["Hypothèse locale", "Énoncé", "Réfutable par", "Si fausse"], [[h["id"], h["statement"], h["refutable_by"], h["if_false"]] for h in d["local_hypotheses"]])
    md += "\n### 2.4 Ordres\n\n" + table(["Ordre", "Genre", "Chaîne", "Conclut", "Ne conclut pas"], [[o["id"], o["kind"], " < ".join(o["chain"]), o["concludes"], o["cannot_conclude"]] for o in d["orderings"]])
    md += "\n### 2.5 Fenêtres d'annulation\n\nLa tâche d'une négociation n'est détruite que par le plafond de 90 s (ou l'arrêt du runtime) : les fenêtres disent où se trouve la négociation quand elle l'est, et si la garde de rollback connaît la génération réservée.\n\n"
    md += table(["Fenêtre", "Nom", "Restauration venue de", "Génération de la garde", "Génération de la restauration", "Destruction de la tâche", "Code", "Comment l'atteindre", "Note de génération"],
                [[w["id"], w["name"], w["restoration_from"], w["guard_generation"], w["restore_generation"], "oui" if w["cancellation"] else "non", ", ".join(w["code_path"]), w["reachable_how"], w["generation_note"]] for w in d["cancellation_windows"]])
    md += "\nFenêtres non couvertes, déclarées comme restes :\n\n" + "\n".join(f"- **{x['id']}** : {x['text']}" for x in d["window_remainders"]) + "\n"
    ij = d["interruption_injection"]
    t = ij["tool"]
    md += "\n### 2.6 Injection d'interruption (proposition)\n\n"
    md += (f"L'outil {t['id']} est une **proposition**, jamais un outil choisi : {t['mechanism']}. Changement de code requis : {'oui' if t['requires_code_change'] else 'non'}. "
           f"{t['why_no_code_change']}. Sources : {t['sources']}. Alternative avec changement de code ({t['alternative_with_code_change']['status']}) : {t['alternative_with_code_change']['text']}.\n\n")
    md += f"Accès : {', '.join(ij['access'])}. Restauration : {ij['restoration']['steps']} (étape {ij['restoration']['step']}). {ij['target_note']}\n\n"
    md += table(["Point", "Fenêtre", "Position", "Relatif à", "Texte"], [[p["id"], p["window"], p["position"], ", ".join(p["relative_to"]), p["text"]] for p in d["injection_points"]])
    md += "\n" + table(["Injection", "Nom", "Point", "Fenêtre", "Méthode", "Sens", "Gel (s)", "Dépasse le plafond"],
                       [[x["id"], x["name"], x["point"], x["window"], x["method"], x["direction"], x["hold_s"], "oui" if x["expected_lifetime_exceeded"] else "non"] for x in ij["injections"]])
    md += "\n### 2.7 Scénarios (attendu écrit avant l'exécution)\n\n"
    md += table(["Scénario", "Fenêtre", "Injection", "Ordre des événements", "Génération", "Attendu"], [[s["id"], s["window"], s["injection"], " < ".join(s["event_order"]), s["generation"], s["expected"]] for s in d["scenarios"]])
    md += "\n### 2.8 Code corrigé : ce qu'on attend de D-08 et de D-16\n\n"
    md += table(["Attendu", "Fiche", "Attendu écrit avant exécution", "Observable par le protocole", "Comment", "Tests de garde"],
                [[x["id"], x["fiche"], x["expected"], "oui" if x["observable_by_protocol"] else "non", x["observable_how"], " ; ".join(g["name"] + " (" + g["file"] + ")" for g in x["guard_tests"])] for x in d["correction_expectations"]])
    if d["open_corrections"]:
        md += "\n" + table(["Correction ouverte", "Statut", "Texte"], [[o["id"], o["status"], o["text"]] for o in d["open_corrections"]])
    else:
        md += "\nAucune correction ouverte déclarée pour ce lot.\n"
    md += "\n" + table(["Correction close", "Statut", "Fusion", "Texte"], [[o["id"], o["status"], o.get("merged_in", ""), o["text"]] for o in d["closed_corrections"]])
    md += "\n### 2.9 Ce que l'état du pair permet de conclure\n\nLe lot lit l'empreinte du PSK du pair (12 caractères, jamais le PSK) et le journal de heliosd. La génération numérique n'est pas une sortie de la gateway pendant un rollback : sa valeur est lue au journal debug quand il la porte, déduite de la fenêtre sinon (champ generation_basis : " + ", ".join(d["generation_basis"]) + ").\n\n"
    md += table(["Inférence", "Observation", "Permet", "Interdit"], [[x["id"], x["observation"], x["allows"], x["forbids"]] for x in d["peer_state_inferences"]])
    md += "\n### 2.10 Manques d'EXP-PLAN\n\n" + "\n".join(f"- **{g['id']}** : {g['text']}" for g in d["gaps_in_exp_plan"]) + "\n"
    md += "\n## 3. Chemin dans le code\n\nChaque point est relu au fichier et à la ligne de la base de code ; le validateur vérifie que le symbole figure à la ligne (à trois lignes près).\n\n"
    md += table(["Point", "Côté", "Fichier", "Ligne", "Symbole", "Rôle"], [[c["id"], c["side"], c["file"], c["line"], c["symbol"], c["role"]] for c in d["code_path"]])
    md += "\n### 3.1 Sources tierces lues localement\n\n" + table(["Lecture", "Source", "Fichier", "Ligne", "Symbole", "Version", "SHA-256", "Lu"],
        [[x["id"], x["tp"], x["file"], x["line"], x["symbol"], x["version"], x["sha256"], x["reads"] + (" (hors plan : additional)" if x.get("additional") else "")] for x in d["third_party_reads"]])
    md += "\n### 3.2 Sources non lues\n\n" + "\n".join(f"- **{u['tp']}** : {u['what']} — {u['status']}." for u in d["unread_sources"]) + "\n"
    p = d["protocol"]
    md += "\n## 4. Protocole\n\n" + p["scope"].strip() + "\n\nOrdre des phases : " + ", ".join(p["phase_order"]) + ".\n\n### 4.1 Préconditions\n\n" + "\n".join(f"- **{x['id']}** : {x['text']}" for x in p["preconditions"])
    md += f"\n\n### 4.2 Population\n\nPar mode : {p['population']['nominal_per_mode']} essais nominaux par scénario ; par contre-épreuve : {p['population']['counter_test_each']}. {p['population']['note']}\n\n"
    md += "### 4.3 Étapes\n\nChaque attendu est écrit avant l'exécution.\n\n" + table(["Étape", "Phase", "Action", "Instruments", "Grandeurs", "Attendu"], [[s["id"], s["phase"], s["action"], ", ".join(s["instrument"]), ", ".join(s["records"]), s["expected"]] for s in p["steps"]])
    md += "\n### 4.4 Critères\n\nRéussite :\n\n" + "\n".join(f"- **{c['id']}** : {c['text']}" for c in p["criteria"]["success"]) + "\n\nÉchec :\n\n" + "\n".join(f"- **{c['id']}** : {c['text']}" for c in p["criteria"]["failure"]) + "\n\nQualification : " + p["criteria"]["qualification"] + "\n"
    md += "\n### 4.5 Contre-épreuves\n\nUne contre-épreuve ne détecte que ce que son instrument peut voir : la colonne « Ne peut pas détecter » est aussi importante que la colonne « Détecte ».\n\n"
    md += table(["Contre-épreuve", "Plateformes", "Cible", "Mutation", "Attendu (écrit avant exécution)", "Détecte", "Ne peut pas détecter", "Tests de garde"],
                [[c["id"], ", ".join(c["platforms"]), c["target"], c["mutation"], c["expected_failure"], c["detects"], c["cannot_detect"], " ; ".join(g["name"] for g in c.get("guard_tests", []))] for c in p["counter_tests"]])
    md += "\nLes gardes de la restauration par génération (D-08) et de la réclamation immédiate (D-16) sont les tests unitaires nommés, pas ces contre-épreuves.\n"
    md += "\n### 4.6 Reproduction\n\n" + p["reproduction"]["text"] + "\n"
    ts = d["trace_schema"]
    md += "\n## 5. Trace attendue\n\nFormat : " + ts["format"] + ". Horloge de référence : " + ts["clock_reference"] + ".\n\n"
    md += table(["Champ", "Type", "Note"], [[x["name"], x["type"], x["note"]] for x in ts["fields"]])
    md += "\n" + table(["Grandeur", "Événement", "Famille", "Horloge", "Porte la génération"], [[e["quantity"], e["event"], e["family"], e["clock"], "oui" if e.get("carries_generation") else "non"] for e in ts["event_types"]])
    md += "\nDurées calculées à l'analyse, jamais écrites dans la trace :\n\n" + table(["Durée", "Intervalle", "De", "À", "Note"], [[x["id"], x["interval"], x["from"], x["to"], x["note"]] for x in ts["derived_durations"]])
    ex = ts["synthetic_example"]
    md += "\n### 5.1 Exemple synthétique\n\n**" + ex["banner"] + "**\n\n```json\n" + "\n".join(json.dumps(r, ensure_ascii=False) for r in ex["rows"]) + "\n```\n"
    md += "\n## 6. Ce qui reste ouvert\n\n" + d["open"].strip() + "\n\n" + OPEN_EXTRA + "\n"
    md += "\n### Révisions\n\n" + "\n".join(f"- **{r['date']}** ({r['motive']}) : {r['text']}" for r in d.get("revisions", [])) + "\n"
    md += "\n## 7. Limites\n\n" + LIMITS + "\n\nAucune exécution n'a eu lieu : aucune valeur de ce document n'est un résultat, la vérification porte sur la cohérence du protocole avec le plan, le référentiel et le code relu, pas sur le comportement du noyau.\n"
    hyps = [{"id": h, "state": "mesure sur cible requise", "conditions_result": True, "discharged_by": None} for h in d["hypotheses"]]
    res = {"schema_version": 1, "kind": "result", "example": False, "result_id": f"RES-{lot}-01", "task": lot, "batch": "B47", "repo_sha": d["baseline"]["repo_sha"], "inputs": inp,
           "tool": hdr["tool"], "command": "python3 -I formal/validation/exp-05/check_exp_05.py", "bounds": hdr["bounds"], "verdict": "ouverte", "limits": LIMITS, "reviewer": "à désigner",
           "artifacts": [], "producer": hdr["producer"], "label": "protocole", "target_real": False,
           "status": {"operational": "prêt", "reviewed_by": None, "stale_reason": None, "stale_inputs": []}, "property_ids": [], "natures": ["Cible"], "modes": ["ml_kem", "static_psk"], "backend": "linux",
           "model": {"path": f"formal/validation/exp-{n}/exp-{n}.yaml", "revision": d["baseline"]["repo_sha"], "configuration": "protocole de mesure, aucun modèle exécuté"},
           "scope": {"kind": "mesure", "bounds_detail": {"mesures": 0, "plateformes": 1, "grandeurs": len(qs)}, "excluded_states": ["toute exécution sur cible", "toute trace mesurée"], "interruption_cause": "cible absente"},
           "gate_readings": [], "fairness": [], "deviations": [], "hypotheses": hyps, "imports": [], "static_psk": {"preconditions": ["NV-01", "NV-02"], "population_may_be_empty": True},
           "components": [{"id": "C1", "nature": "Cible", "verdict": "ouverte", "depends_on_imports": [], "hypotheses": ["HYP-18"], "target_trace": {"executed_on_real_target": False, "ref": None}}],
           "objections": [], "flags": [], "validity": {"counterexample": {"found": None}, "nonvacuity": [], "sensitivity": [], "circularity": [], "reproduction": {}},
           "open": {"tried": "Lecture du contrat IFC-04 et IFC-11, du code de la gateway aux points relevés, des sources Cargo locales du chemin netlink et des fiches D-08, D-16, D-27 ; rédaction du protocole, de son fichier machine et du validateur.",
                    "reason": "Aucune cible réelle autorisée (APPROVAL.md) ; module noyau WireGuard non lu ; disponibilité de l'injecteur strace sur la cible non relevée.",
                    "resume": "Obtenir une décision du responsable sur une cible dédiée autorisée (AC-01, AC-07), écrire le lecteur INS-03 et le témoin LINS-05-01, relever les versions (PC-02), puis exécuter formal/validation/exp-05/exp-05.yaml avec les conditions VC-01 à VC-10."}}
    return md, res


def main():
    ld = V + "exp-05/"
    md, res = render("EXP-05")
    open(ld + "EXP-05.md", "w", encoding="utf-8").write(md)
    with open(ld + "result-EXP-05.yaml", "w", encoding="utf-8") as fh:
        fh.write("# Résultat de EXP-05 au format PROP-SCHEMA. Protocole : aucune cible réelle, aucune mesure, verdict ouverte.\n")
        yaml.safe_dump(res, fh, allow_unicode=True, sort_keys=False, width=120)


if __name__ == "__main__":
    main()
