#!/usr/bin/env python3
"""Render AUD-06.md from implicit.yaml (AUD-06 / B09).

Run from the repository root:
    python3 formal/specification/audit/aud-06/render_aud06.py
The text of AUD-06.md is generated: edit implicit.yaml and this script, never the Markdown.
check_implicit.py re-renders the file with render() and requires byte equality.
"""
import collections
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
YAML_PATH = os.path.join(HERE, "implicit.yaml")
MD_PATH = os.path.join(HERE, "AUD-06.md")

STATUSES = ["nécessaire", "plausible", "à confirmer"]
VERIFIABLE = ["reading", "model", "target", "decision"]
VERIFIABLE_FR = {"reading": "par lecture", "model": "par modèle", "target": "par mesure sur cible", "decision": "par décision"}
FAMILIES = ["third-party", "state-invariant", "storage", "atomicity", "delivery", "mutual-exclusion", "restart-cancel",
            "clock", "resource-bound", "operator", "crypto-composition"]
FAMILY_FR = {"third-party": "comportement d'un composant tiers", "state-invariant": "invariant d'état jamais écrit",
             "storage": "stockage et durabilité", "atomicity": "atomicité", "delivery": "ordre de livraison et d'exécution",
             "mutual-exclusion": "exclusion mutuelle", "restart-cancel": "redémarrage et annulation", "clock": "horloge",
             "resource-bound": "borne de ressource", "operator": "hypothèse sur l'opérateur",
             "crypto-composition": "composition cryptographique"}
DISPOSITIONS = ["retenu", "fusionné", "écarté"]
CORRECTIONS = ["fait", "partiel", "contesté"]
HYP_NOTE = {
    "HYP-02": "non-forgeabilité de ML-DSA, non la liaison du chiffré par ML-KEM",
    "HYP-03": "confidentialité du secret ML-KEM, non sa liaison au chiffré",
    "HYP-04": "fraîcheur symbolique des valeurs, non la duplication d'état hors fork",
    "HYP-05": "survie d'une écriture durable, non le contrat de persistance, ni l'écrasement par un autre écrivain, ni le magasin d'Orion",
    "HYP-07": "capacités de l'adversaire, non la population honnête par adresse",
    "HYP-08": "authentification du tunnel et frontière déployée, non le routage ni l'absence d'émission en clair",
    "HYP-09": "PSK sélectionné par un handshake, non l'ordre pose/handshake ni la rotation du PSK d'une paire",
    "HYP-01": "liaison d'une livraison à la connexion, non la désactivation effective de la reprise et du 0-RTT",
    "HYP-14": "extraction et séparation de HKDF, non la rotation du PSK d'une même paire",
    "HYP-15": "bornes d'horloge et de compteur, non la cadence des rekeys",
    "HYP-18": "réceptacle des observations et acquittements du backend ; ne fixe ni la résolution, ni la monotonie, ni l'ordre d'exécution",
    "HYP-19": "entropie des secrets tirés honnêtement (recouvrement presque total pour IMP-26)",
    "HYP-20": "secret X25519 d'une preuve honnête inconnu (recouvrement presque total pour IMP-26)",
    "HYP-11": "limites d'accès à l'état protégé, non l'écriture concurrente légitime",
}
Q_NOTE = {"Q-01": "contrat d'observation WireGuard", "Q-02": "délais de reprise", "Q-03": "composition et déchiffrement tardif",
          "Q-06": "bornes de retrait et observation périodique", "Q-07": "points de réévaluation (recouvrement total)",
          "Q-08": "durabilité et restauration"}


def stats_lines(doc):
    """Return the statistics lines printed by check_implicit.py (same wording, same order)."""
    e = doc["entries"]
    st = collections.Counter(x["status"] for x in e)
    vb = collections.Counter(x["verifiable_by"] for x in e)
    fm = collections.Counter(x["family"] for x in e)
    hyp = {h for x in e for h in x["overlap"]["hyp"]}
    out = ["entries: %d" % len(e)]
    out += ["status %s: %d" % (s, st.get(s, 0)) for s in STATUSES]
    out += ["verifiable by %s: %d" % (v, vb.get(v, 0)) for v in VERIFIABLE]
    out += ["family %s: %d" % (f, fm.get(f, 0)) for f in FAMILIES]
    out += ["overlap with HYP (entries): %d" % sum(1 for x in e if x["overlap"]["hyp"]),
            "overlap with HYP (distinct): %d" % len(hyp),
            "overlap with Q (entries): %d" % sum(1 for x in e if x["overlap"]["q"]),
            "overlap with residual hypothesis (entries): %d" % sum(1 for x in e if x["overlap"]["residual"]),
            "overlap total: %d" % sum(1 for x in e if x["overlap"]["level"] == "total"),
            "overlap none: %d" % sum(1 for x in e if x["overlap"]["level"] == "none"),
            "citations: %d" % sum(len(x["presupposed_by"]) for x in e),
            "other sources: %d" % sum(len(x["other_sources"]) for x in e),
            "dismissed candidates: %d" % len(doc["dismissed"])]
    for key, label in (("aud04_referrals", "AUD-04 referrals"), ("aud05_referrals", "AUD-05 referrals")):
        c = collections.Counter(x["disposition"] for x in doc[key])
        out.append("%s: %d (retenu %d, fusionné %d, écarté %d)" % (label, len(doc[key]), c["retenu"], c["fusionné"], c["écarté"]))
    out += ["AUD-07 points: %d" % len(doc["aud07_points"]), "CMP-01 gaps: %d" % len(doc["notions_gaps"]),
            "AUD-02 unclear: %d" % sum(len(g["ids"]) for g in doc["aud02_unclear"])]
    c = collections.Counter(x["decision"] for x in doc["review_corrections"])
    out.append("review findings: %d (fait %d, partiel %d, contesté %d)" % (
        len(doc["review_corrections"]), c["fait"], c["partiel"], c["contesté"]))
    return out


def header(doc):
    h = ["---", "task: AUD-06", "batch: B09",
         "repo_sha: %s   # tête de la branche docs/verification-formelle-v5 (f3260fa2) ; sources normatives lues à %s" % (doc["repo_sha"], doc["baseline_revision"]),
         "inputs:"]
    for i in doc["inputs"]:
        h += ["  - path: " + i["path"], "    git_blob_or_sha256: %s   # git rev-parse %s:%s ; %s" % (i["blob"], i["rev"], i["path"], i["note"])]
    h += ["tool:", "  - name: python3 + PyYAML", '    version: "3.12.3 / 6.0.1"',
          "command: >-", "  python3 formal/specification/audit/aud-06/check_implicit.py",
          "bounds: >-",
          "  n/a (lecture et rédaction ; aucun outil de preuve, aucun build ; auto-contrôles par tirage, graines %s)" % doc["selfcheck"]["seed"],
          "verdict: ouverte",
          "limits: >-",
          "  Registre d'exigences inférées, corrigé après la revue indépendante (accepté sous corrections) ; les corrections ne sont pas re-vérifiées par le relecteur et les objections P1 ne sont levées ni par un second relecteur ni par l'auteur seul (DEC-13).",
          "  Le contrôle mécanique garantit identifiants, énumérations, citations littérales, bornes de lignes, rendu et décomptes, pas la nécessité d'une exigence ni l'exhaustivité du relevé.",
          "  Le contrat (3145 lignes) n'a pas été relu en entier ; ROTATION-CERTIFICATS.md (lignes 2966-2974, 3744-3760, 4288-4296), l'ADR-005 (lignes 114-121, 487-491), AUD-04 (f8510f3d) et AUD-05 (9636899a) ne sont lus que par sections ; ADR-006 à ADR-008, TESTING.md, le Rust et les modèles formels ne sont pas lus.",
          "  Aucun comportement de WireGuard, de QUIC, de TLS, du noyau, de WireGuard-NT, du TPM ni de DPAPI n'a été observé : les entrées vérifiables par mesure sur cible restent ouvertes. AUD-04 et AUD-05 sont en cours de correction. Aucune adoption n'est arbitrée (AUD-GATE).",
          "  Reprise possible : seconde relecture des objections P1, arbitrage de chaque entrée à AUD-GATE, mesures EXP-01 à EXP-12.",
          "reviewer: relecteur indépendant de B09 (Claude Sonnet 5.5), distinct du producteur ; revue REVIEW-B09-AUD-06.md à cfde001c (accepté sous corrections) ; objections P1 non levées par un second relecteur",
          "artifacts: n/a (aucun artefact hors Git)", "---", ""]
    return h


def render(doc, check_output=None):
    E = doc["entries"]
    n = len(E)
    st = collections.Counter(x["status"] for x in E)
    L = []
    a = L.append
    stats = stats_lines(doc)
    if check_output is None:
        check_output = "\n".join(stats + ["errors: 0"])
    a("# AUD-06 / B09 : exigences implicites du contrat v5")
    a("")
    a("Fichiers : `implicit.yaml` (les %d entrées, lisibles par machine), `check_implicit.py` (contrôle), `render_aud06.py` (rendu de ce fichier), ce fichier. "
      "Sources lues à la baseline `fced071d` ; lignes du contrat (3145 lignes) et identifiants `C-…` de l'index AUD-01. "
      "**Ce registre ne décide rien** : le coordinateur arbitre l'adoption de chaque entrée au jalon AUD-GATE. Ce fichier est rendu depuis `implicit.yaml` par "
      "`render_aud06.py` ; `check_implicit.py` exige que le rendu soit identique octet pour octet." % n)
    a("")
    a("**Statut de revue.** Corrigé après la revue indépendante `REVIEW-B09-AUD-06.md` (`cfde001c` : accepté sous corrections, 0 P0, 3 P1, 12 P2, 8 P3, 6 exigences "
      "manquantes). Chaque constat est traité au §10 (fait, partiel ou contesté). Les corrections ne sont pas re-vérifiées par le relecteur ; les trois objections P1 "
      "sont levées par leur auteur seulement et restent soumises à `DEC-13`.")
    a("")
    a("## 0. À retenir")
    a("")
    nec = [x["id"] for x in E if x["status"] == "nécessaire"]
    a("- %d exigences implicites : %d `nécessaire`, %d `plausible`, %d `à confirmer`. Les statuts mesurent la **nécessité** ; un second axe, `vérifiable par`, dit "
      "comment on la clôt (lecture, modèle, mesure sur cible, décision). Les deux axes ne sont plus confondus (revue P2-6)." % (n, st["nécessaire"], st["plausible"], st["à confirmer"]))
    a("- Les %d `nécessaire` (%s) portent sur la preuve de handshake d'`ETAT-03`, la persistance du plancher et l'ordonnancement des écritures backend ; chacune a un "
      "scénario concret que le texte n'exclut pas. IMP-04 est repassée `à confirmer` : sa fausseté suppose un adversaire (TLS, ML-DSA et PSK statique) que le catalogue ne nomme pas." % (len(nec), ", ".join(nec)))
    a("- Retirées du registre après la revue : IMP-07 (écrite comme critère conditionnel), IMP-18 (liste fermée écrite, bascule de gateway par redémarrage) et IMP-22 "
      "(l'erreur d'horloge est écrite comme erreur d'exploitation). Ajoutées : IMP-30 à IMP-36 (écrivain unique du plan de données, contrat de persistance du plancher, "
      "écrasement du PSK au démarrage, duplication d'état du DRBG, piles QUIC et TLS, connaissance des clés retirées).")
    a("- Les renvois sont traités sur les versions corrigées : AUD-04 à `f8510f3d` (RN-15 à RN-19, 8 points) et AUD-05 à `9636899a` (REN-20 à REN-26, 2 points, plus IDX-C-28 et IDX-C-46) (§5).")
    a("- Les entrées dont la substance est déjà une `HYP-xx` sont écartées (§4). Les recouvrements restants sont tous partiels, sauf IMP-16 et IMP-17, qui recouvrent entièrement `Q-07` "
      "et sont présentées comme points de décision.")
    a("")
    a("## 1. Méthode")
    a("")
    a("**Définition retenue.** Une exigence implicite est une exigence qu'aucun texte normatif n'énonce et sans laquelle une propriété revendiquée (§17 du contrat, obligation du catalogue) "
      "ne tient pas, ou qu'un énoncé écrit présuppose pour avoir un sens. Hors périmètre et renvoyés : énoncés incompatibles (AUD-04), énoncés à plusieurs lectures (AUD-05), écarts entre "
      "le Rust et le contrat (AUD-08). Une exigence écrite mais sans obligation (23 lacunes d'AUD-03) n'est citée que si elle repose elle-même sur un présupposé non écrit ; une exigence écrite "
      "dans un texte non normatif ou historique (corps v4 de l'ADR-005, règles R2 et R3 d'AUD-02) n'est pas tenue pour écrite : elle est citée comme indice.")
    a("")
    a("**Procédure.**")
    a("")
    a("1. Lecture du catalogue en entier (51 obligations, 30 scénarios `MEN`, 20 hypothèses `HYP`) et du mode d'emploi de l'index AUD-01 (README §0 et §1) ; règles appliquées : ne pas filtrer "
      "sur `must` seul, lire la `quote` quand un intervalle est partagé, tenir le champ `obligations` pour une proposition, rouvrir le contrat aux lignes avant de fonder un énoncé.")
    a("2. Lecture ciblée du contrat là où une preuve échouerait en silence (§4.3, §4.5, §7.3 à §7.5, §9.1, §11 à §14 en entier, extraits de §15, §16 et du préambule), puis, après la revue, de "
      "`ROTATION-CERTIFICATS.md` (bascule de gateway, révocation de client, essais) et de l'ADR-005 (lignes citées par le relecteur). Le reste est interrogé par l'index et par recherche de termes (§11).")
    a("3. Recherche des présupposés par famille : environnement (horloge, stockage, atomicité, ordre de livraison), composants tiers, invariants d'état non écrits, exclusion mutuelle, bornes "
      "de ressource, redémarrage et annulation, hypothèses sur l'opérateur, composition cryptographique.")
    a("4. Quatre épreuves par candidat : (a) **nécessité** (une propriété nommée est fausse, ou un énoncé écrit privé de sens, sans l'exigence) ; (b) **exclusion par un texte** (recherche de termes "
      "dans tout le contrat et lecture du voisinage) ; (c) **non-circularité** (l'exigence n'est pas l'obligation reformulée ; `formal/ACCEPTANCE-CRITERIA.md`) ; (d) **recouvrement** avec une `HYP-xx`, "
      "une question `Q-xx` ou l'hypothèse résiduelle `H-ETAT03-<backend>-<mode>` (DEC-12). Un candidat déjà écrit, déjà couvert par une `HYP-xx`, contradictoire, ambigu ou écart de code est écarté avec son motif (§4).")
    a("5. Exploitation des entrées : AUD-02 (aucune exigence tirée d'une disposition `unclear`, §6.4), AUD-03, AUD-07 §4, AUD-08 (indice, jamais source), CMP-01, `OPEN-QUESTIONS.md`, `DECISIONS.md`, "
      "AUD-04 et AUD-05 (renvois, §5).")
    a("")
    a("**Axe 1, nécessité (`status`).** `nécessaire` : la propriété nommée est fausse sans l'exigence sous un adversaire ou un profil de panne du catalogue, scénario concret à l'appui. `plausible` : "
      "une lecture raisonnable de la propriété ou de l'énoncé la requiert ; la preuve n'échoue pas forcément sans elle. `à confirmer` : la nécessité dépend d'une décision normative ou d'une capacité "
      "adverse que le catalogue ne fixe pas, ou d'un argument non établi. Le statut ne dit rien de l'adoption ni de la difficulté de vérification.")
    a("")
    a("**Axe 2, vérifiabilité (`verifiable_by`).** `reading` : la lecture du dépôt suffit à fixer l'exigence ; `model` : elle se tranche par une propriété ou une hypothèse de modèle ; `target` : "
      "elle exige une mesure sur cible (WireGuard Linux et WireGuard-NT, QUIC, TLS, TPM, DPAPI) ; `decision` : elle exige une décision normative ou d'exploitation. Règle uniforme : le fait que "
      "le dépôt ne montre pas un comportement tiers relève de l'axe 2, jamais de l'axe 1.")
    a("")
    a("**Devenir proposé.** `hypothese`, `propriete`, `ifc` (clause d'un contrat d'interface), `limite` (limite documentée) ou `question` (décision à prendre) ; jamais décidé ici.")
    a("")
    a("## 2. Tableau de synthèse")
    a("")
    a("Entrées par famille et par statut.")
    a("")
    a("| Famille | nécessaire | plausible | à confirmer | Total | Entrées |")
    a("| --- | ---: | ---: | ---: | ---: | --- |")
    for f in FAMILIES:
        es = [x for x in E if x["family"] == f]
        a("| %s (`%s`) | %d | %d | %d | %d | %s |" % (FAMILY_FR[f], f, *[sum(1 for x in es if x["status"] == s) for s in STATUSES], len(es), ", ".join(x["id"] for x in es) or "aucune"))
    a("| **Total** | %d | %d | %d | %d | |" % (st["nécessaire"], st["plausible"], st["à confirmer"], n))
    a("")
    a("Entrées par statut (nécessité) et par vérifiabilité.")
    a("")
    a("| Vérifiable | nécessaire | plausible | à confirmer | Total |")
    a("| --- | ---: | ---: | ---: | ---: |")
    for v in VERIFIABLE:
        es = [x for x in E if x["verifiable_by"] == v]
        a("| %s (`%s`) | %d | %d | %d | %d |" % (VERIFIABLE_FR[v], v, *[sum(1 for x in es if x["status"] == s) for s in STATUSES], len(es)))
    a("")
    a("La famille « composant tiers » concentre les entrées qui ne se closent que par mesure ; la famille « horloge » est vide depuis le retrait d'IMP-22 (DIS-11, DIS-22).")
    a("")
    a("| Id | Exigence (titre) | Statut | Vérifiable | Dépend de (principal) | Recouvrement |")
    a("| --- | --- | --- | --- | --- | --- |")
    for x in E:
        deps = ", ".join(d["ref"] for d in x["depends_on"][:3])
        ov = x["overlap"]
        cov = ", ".join(ov["hyp"] + ov["q"] + [r.replace("<backend>-<mode>", "…") for r in ov["residual"]]) or "aucun"
        a("| %s | %s | %s | %s | %s | %s |" % (x["id"], x["title"], x["status"], x["verifiable_by"], deps, cov))
    a("")
    a("## 3. Entrées")
    a("")
    a("Chaque citation donne l'identifiant de clause de l'index AUD-01, le fichier, les lignes, le SHA `fced071d` et la citation exacte ; `check_implicit.py` les vérifie toutes. "
      "« Rust (AUD-08) » est un indice, jamais une source normative. Identifiants non contigus : les entrées retirées ne sont pas réutilisées.")
    a("")
    for x in E:
        cl = doc["clues"][x["id"]]
        a("### %s · %s" % (x["id"], x["title"]))
        a("")
        a("- **Exigence.** " + " ".join(x["statement"].split()))
        comp = "" if x["component"] == "n/a" else ", composant `%s`" % x["component"]
        a("- **Famille.** `%s`%s." % (x["family"], comp))
        deps = ["`%s` (%s)" % (d["ref"], {"obligation": "obligation", "claim": "ligne du §17", "scenario": "scénario"}[d["kind"]]) for d in x["depends_on"]]
        a("- **Propriétés qui en dépendent.** " + ", ".join(deps) + ".")
        a("- **Argument de nécessité.** " + " ".join(x["necessity"].split()))
        a("- **Énoncés écrits qui la présupposent.**")
        for c in x["presupposed_by"]:
            ln = "l. %d" % c["lines"][0] if c["lines"][0] == c["lines"][1] else "l. %d-%d" % tuple(c["lines"])
            a("  - `%s`, `%s`, %s, SHA `%s` : « %s »" % (c["clause"], c["file"], ln, c["sha"], c["quote"]))
        for o in x["other_sources"]:
            ln = "l. %d" % o["lines"][0] if o["lines"][0] == o["lines"][1] else "l. %d-%d" % tuple(o["lines"])
            a("  - Autre texte (indice ou précision), `%s`, %s, SHA `fced071d` : « %s »" % (o["file"], ln, o["quote"]))
        a("- **Statut (nécessité) et vérifiabilité.** %s ; vérifiable %s. %s" % (x["status"], VERIFIABLE_FR[x["verifiable_by"]], " ".join(x["status_reason"].split())))
        if x["status"] == "nécessaire":
            a("- **Scénario où la propriété tombe.** " + " ".join(x["scenario"].split()))
            a("- **Non exclu par un texte.** " + " ".join(x["not_excluded_by"].split()))
        elif x["scenario"] not in ("n/a", ""):
            a("- **Scénario conditionnel.** " + " ".join(x["scenario"].split()))
        a("- **Non-circularité.** " + " ".join(x["non_circularity"].split()))
        ov = x["overlap"]
        bits = []
        if ov["hyp"]:
            bits.append("hypothèses " + ", ".join("`%s`" % h for h in ov["hyp"]))
        if ov["q"]:
            bits.append("questions " + ", ".join("`%s`" % q for q in ov["q"]))
        if ov["residual"]:
            bits.append("hypothèse résiduelle `%s` (DEC-12)" % ov["residual"][0])
        lvl = {"partial": "partiel", "none": "aucun", "total": "total"}[ov["level"]]
        a("- **Recouvrement** (%s). %s%s" % (lvl, ("Avec " + " ; ".join(bits) + ". ") if bits else "", " ".join(ov["note"].split())))
        a("- **Rust (AUD-08).** %s%s" % (("écarts " + ", ".join(x["rust"]["aud08"]) + ". ") if x["rust"]["aud08"] else "Aucun écart numéroté. ", " ".join(x["rust"]["note"].split())))
        a("- **Devenir proposé** (non décidé) : `%s`. %s" % (x["proposed"]["kind"], " ".join(x["proposed"]["note"].split())))
        a("- **Lots du registre.** " + ", ".join("`%s`" % t for t in x["tasks"]) + ".")
        parts = []
        for k, label in (("aud03", "AUD-03"), ("aud07", "AUD-07"), ("notions", "CMP-01"), ("aud02", "AUD-02")):
            if cl.get(k):
                parts.append("%s : %s" % (label, ", ".join(cl[k])))
        if parts:
            a("- **Indices exploités.** " + " ; ".join(parts) + ".")
        a("")
    a("## 4. Candidats écartés")
    a("")
    a("Éléments rencontrés qui ne sont pas des exigences implicites, avec leur motif. `written` : écrit ; `covered-by-hyp` : substance déjà portée par une `HYP-xx` ; "
      "`covered-by-obligation` : portée par une obligation ; `not-necessary` : aucune propriété n'en dépend ; `aud04` : contradiction ; `rotation-spec` et `implementation-detail` : hors périmètre.")
    a("")
    a("| Id | Objet | Motif | Raison | Références |")
    a("| --- | --- | --- | --- | --- |")
    for x in doc["dismissed"]:
        a("| %s | %s | `%s` | %s | %s |" % (x["id"], x["subject"], x["reason_kind"], " ".join(x["reason"].split()), ", ".join(x["refs"])))
    a("")
    a("## 5. Traitement des renvois d'AUD-04 et d'AUD-05")
    a("")
    s4, s5 = doc["sources"]["aud04"], doc["sources"]["aud05"]
    a("### 5.1 AUD-04, version corrigée `%s`" % s4["rev"])
    a("")
    a("Source : `AUD-04.md` à `%s` (corrigé après sa revue ; ses renvois vers AUD-06 sont RN-15 à RN-19 et 8 points de l'index, au lieu de 8 et 15 à la première version `cc603eae`). "
      "La liste des identifiants attendus est consignée dans `implicit.yaml` (`sources.aud04`) ; `check_implicit.py` ne lit pas Git pour AUD-04, dont la version n'est pas un ancêtre de cette branche. "
      "AUD-04 a accepté les motifs d'écart de la première version et retiré RN-20, RN-22, RN-24 et RN-25 de ses renvois." % s4["rev"])
    a("")
    a("| Renvoi | Disposition | Cible | Motif |")
    a("| --- | --- | --- | --- |")
    for x in doc["aud04_referrals"]:
        a("| %s | %s | %s | %s |" % (x["id"], x["disposition"], x["target"], x["reason"]))
    a("")
    c4 = collections.Counter(x["disposition"] for x in doc["aud04_referrals"])
    a("Bilan : %d retenus, %d fusionnés, %d écartés. Correspondance avec la première version : RN-15 = RN-21, RN-16 = RN-23, RN-17 = RN-26, RN-18 = RN-27 ; RN-19 est nouveau (code des dépassements de limite : "
      "écarté, DIS-27). L'ordre de la révocation (§8 de la première version) est devenu CT-55 d'AUD-04." % (c4["retenu"], c4["fusionné"], c4["écarté"]))
    a("")
    a("### 5.2 AUD-05, version `%s`" % s5["rev"])
    a("")
    a("Source : `AUD-05.md` à `%s` (remis, en cours de correction), section « Renvois vers AUD-04 et AUD-06 » : 7 renvois (REN-20 à REN-26) et 2 points de l'index renvoyés (`renvoyée-AUD-06`), plus IDX-C-28 et IDX-C-46, "
      "qu'AUD-04 renvoyait à AUD-06 et qu'AUD-05 écarte. Identifiants consignés dans `implicit.yaml` (`sources.aud05`)." % s5["rev"])
    a("")
    a("| Renvoi | Disposition | Cible | Motif |")
    a("| --- | --- | --- | --- |")
    for x in doc["aud05_referrals"]:
        a("| %s | %s | %s | %s |" % (x["id"], x["disposition"], x["target"], x["reason"]))
    a("")
    c5 = collections.Counter(x["disposition"] for x in doc["aud05_referrals"])
    a("Bilan : %d retenus, %d fusionnés, %d écartés. Les REN d'AUD-05 sont susceptibles de changer avec sa revue ; les motifs ci-dessus citent les textes, non l'état d'AUD-05." % (c5["retenu"], c5["fusionné"], c5["écarté"]))
    a("")
    a("## 6. Autres sources exploitées")
    a("")
    a("### 6.1 AUD-07 §4 : les 9 points « non spécifié »")
    a("")
    a("| Point | Disposition | Cible | Motif |")
    a("| --- | --- | --- | --- |")
    for x in doc["aud07_points"]:
        a("| %s | %s | %s | %s |" % (x["id"], x["disposition"], x["target"], x["reason"]))
    a("")
    a("Les 17 écarts E-01 à E-17 de la frontière Astra sont lus ; E-01, E-02, E-04, E-07, E-13 et E-15 nourrissent IMP-16 et IMP-17, E-05 et E-06 sont renvoyés à AUD-05 (DIS-23), E-17 relève d'AUD-04 (CT-27).")
    a("")
    a("### 6.2 CMP-01 : les 13 trous de la chaîne ML-KEM → HKDF → PSK → WireGuard")
    a("")
    a("| Trou | Disposition | Cible | Motif |")
    a("| --- | --- | --- | --- |")
    for x in doc["notions_gaps"]:
        a("| %s | %s | %s | %s |" % (x["id"], x["disposition"], x["target"], x["reason"]))
    a("")
    a("Les trous de composition proprement dits relèvent de CMP-02 à CMP-05 et de `HYP-02`, `HYP-03`, `HYP-13`, `HYP-14`, `HYP-17` : ce ne sont pas des exigences implicites au sens de ce lot.")
    a("")
    a("### 6.3 AUD-03 : les huit lacunes principales")
    a("")
    a("| Lacune | Objet | Disposition | Cible | Motif |")
    a("| --- | --- | --- | --- | --- |")
    for x in doc["aud03_gaps"]:
        a("| %d | %s | %s | %s | %s |" % (x["id"], x["subject"], x["disposition"], x["target"], x["reason"]))
    a("")
    a("L'écart L-01 (plancher relevé sans preuve de handshake) est écrit (DIS-24) ; IMP-04 en tire le seul présupposé non écrit (la portée par mode).")
    a("")
    a("### 6.4 AUD-02 : les 79 dispositions `unclear`")
    a("")
    a("Règle appliquée : aucune exigence n'est tirée d'une disposition `unclear` (R3) ; elles servent d'indices. Les 79 sont classées, chacune exactement une fois (contrôlé).")
    a("")
    a("| Disposition | Cible | Dispositions | Note |")
    a("| --- | --- | --- | --- |")
    for g in doc["aud02_unclear"]:
        a("| %s | %s | %s | %s |" % (g["disposition"], g["target"] or "n/a", ", ".join(g["ids"]), g["note"]))
    a("")
    a("## 7. Recouvrements avec `HYP`, `Q` et l'hypothèse résiduelle")
    a("")
    hyp, q, res = collections.defaultdict(list), collections.defaultdict(list), []
    for x in E:
        for h in x["overlap"]["hyp"]:
            hyp[h].append(x["id"])
        for k in x["overlap"]["q"]:
            q[k].append(x["id"])
        if x["overlap"]["residual"]:
            res.append(x["id"])
    a("Les 24 recouvrements de la première version ont été revus un à un après la revue (P3-1 et §5.2 de la revue) : les liens sans rapport ont été retirés (HYP-01 d'IMP-11, HYP-08 d'IMP-06 et d'IMP-08, HYP-16 d'IMP-12, d'IMP-23 "
      "et d'IMP-24, HYP-06 d'IMP-14 et d'IMP-15, HYP-11 d'IMP-13 et d'IMP-27, HYP-10 d'IMP-17, HYP-04 d'IMP-26, HYP-18 d'IMP-05). Un recouvrement est **partiel** : l'hypothèse ou la question porte une partie du sujet, "
      "pas l'exigence ; **total** : la question porte tout le sujet (IMP-16, IMP-17 avec `Q-07`).")
    a("")
    a("| Hypothèse | Entrées | Ce qu'elle couvre et ce qu'elle laisse |")
    a("| --- | --- | --- |")
    for h in sorted(hyp):
        a("| `%s` | %s | %s |" % (h, ", ".join(hyp[h]), HYP_NOTE.get(h, "")))
    unused = sorted(set("HYP-%02d" % i for i in range(1, 21)) - set(hyp))
    a("")
    a("Hypothèses sans entrée liée : %s." % ", ".join("`%s`" % h for h in unused))
    a("")
    a("| Question | Entrées | Remarque |")
    a("| --- | --- | --- |")
    for k in sorted(q):
        a("| `%s` | %s | %s |" % (k, ", ".join(q[k]), Q_NOTE.get(k, "")))
    a("")
    a("Questions sans entrée liée : %s." % ", ".join("`%s`" % k for k in sorted(set("Q-%02d" % i for i in range(1, 10)) - set(q))))
    a("")
    a("**Hypothèse résiduelle `H-ETAT03-<backend>-<mode>` (DEC-12) et non-circularité de la conjonction.** IMP-01, IMP-02 et IMP-03 (%s) sont les candidats de contenu de la résiduelle ; IMP-04 en délimite la portée par mode. "
      "Prises ensemble avec `HYP-09`, IMP-01 et IMP-02 donnent presque directement la clause « un handshake observé après la pose a utilisé le candidat » de `ETAT-03` (revue P2-1). Ce n'est pas une circularité à "
      "condition de les traiter comme la résiduelle : elles ne contiennent ni la validité de la confirmation, ni la liaison à la transaction et au challenge, ni l'identité du pair interrogé, ni la stricte supériorité de la "
      "séquence ; elles ne sont jamais déchargées sans mesure sur cible, et tout résultat qui les emploie est « établie sous hypothèses » et hérite de l'hypothèse (DEC-12). Le retrait d'IMP-01 ou d'IMP-02 dans une copie du modèle "
      "doit donner le contre-exemple décrit à leur champ « scénario »." % ", ".join(res))
    a("")
    a("## 8. Renvois vers AUD-04 et AUD-05")
    a("")
    a("Éléments rencontrés pendant ce lot, non traités ici.")
    a("")
    a("**Vers AUD-04.** L'ordre de la révocation (§11.1 l. 1563-1565 contre le préambule l. 161-163) est devenu CT-55 d'AUD-04 ; l'idle timeout face à « le timeout QUIC n'existe plus » est CT-39 ; deux et onze secondes sont CT-01.")
    a("")
    a("**Vers AUD-05.** « Pose » (envoi, acquittement ou effet, l. 1591, 2288-2294) ; « immédiatement avant la pose » (l. 1591, 2288) ; « le candidat » en `static_psk` (l. 1608-1612) ; « atomique » (l. 1860) ; "
      "« sur un chemin sain » (l. 2012) ; intention pour `not_after` et pour la révocation par objet signé côté client (AUD-07 E-05, E-06, DIS-23).")
    a("")
    a("## 9. Statistiques")
    a("")
    a("Décomptes recalculés par `check_implicit.py` (une ligne `clé: valeur` par décompte, reprise ci-dessous et comparée par le script ; le rendu entier est aussi comparé).")
    a("")
    a("```text")
    L.extend(stats)
    a("```")
    a("")
    a("## 10. Corrections après revue")
    a("")
    a("Une ligne par constat de `REVIEW-B09-AUD-06.md` (`cfde001c`). `fait` : corrigé ; `partiel` : corrigé en partie, le reste contesté ; `contesté` : non suivi, avec la preuve dans le texte source. "
      "Avant toute correction, le texte source a été rouvert : contrat (l. 1620-1650, 1820, 2616, 2122-2124, 2509-2510, 2769-2773), `ROTATION-CERTIFICATS.md` (l. 2971, 3756-3757, 4293), ADR-005 (l. 118-120, 490).")
    a("")
    a("| Constat | Décision | Entrées touchées | Détail |")
    a("| --- | --- | --- | --- |")
    for x in doc["review_corrections"]:
        a("| %s | %s | %s | %s |" % (x["id"], x["decision"], x["entries"], " ".join(x["note"].split())))
    a("")
    a("## 11. Auto-contrôle")
    a("")
    sc = doc["selfcheck"]
    a("Graine %d, %d entrées tirées par `random.Random(%d).sample` sur la liste triée des identifiants courants : %s. Le script reproduit le tirage." % (sc["seed"], sc["size"], sc["seed"], ", ".join(sc["sample"])))
    a("")
    a(" ".join(sc["result"].split()))
    a("")
    a("## 12. Limites")
    a("")
    a("- **Corrections non re-vérifiées.** Le relecteur n'a pas rouvert les corrections ; les objections P1 (IMP-04, IMP-15, IMP-18) sont levées par l'auteur seul, ce qui ne suffit pas à `DEC-13`.")
    a("- **Contrat partiellement relu.** §1, §2, §5, §7.1 à §7.2, §8, §10.1, §15.2 (corps), §15.3, §17 à §22 sont interrogés par l'index et par recherche de termes ; d'autres clauses écrites peuvent rendre une entrée non implicite.")
    a("- **Rien n'est observé.** Aucun comportement de WireGuard, de QUIC, de TLS, du TPM ni de DPAPI n'a été mesuré ; les entrées vérifiables par mesure sur cible attendent `EXP-01` à `EXP-12`. Le Rust est cité d'après AUD-08, lui-même établi par lecture.")
    a("- **Textes lus par sections.** `ROTATION-CERTIFICATS.md`, ADR-005, AUD-04 (`f8510f3d`) et AUD-05 (`9636899a`) ; ADR-006 à ADR-008, `TESTING.md` et les modèles formels ne sont pas lus. Les présupposés propres à la rotation sont ceux d'AUD-07.")
    a("- **AUD-04 et AUD-05 en évolution.** Une nouvelle correction de leurs renvois modifierait le §5.")
    a("- **Pas d'arbitrage.** Aucune entrée n'est adoptée ni rejetée ; `AUD-GATE` décide. `nécessaire` signifie que la propriété est fausse dans le modèle sans l'exigence, pas que le contrat doit être amendé.")
    a("")
    a("## 13. Sortie de `check_implicit.py` (telle quelle)")
    a("")
    a("```text")
    a(check_output.rstrip("\n"))
    a("```")
    a("")
    return "\n".join(header(doc) + L)


if __name__ == "__main__":
    data = yaml.safe_load(open(YAML_PATH, encoding="utf-8"))
    out = sys.argv[1] if len(sys.argv) > 1 else MD_PATH
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(render(data))
    print("written", out)
