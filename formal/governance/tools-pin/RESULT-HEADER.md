# En-tête provisoire des livrables B02 à B13

Format minimal importable, proposé au §2.e de `REVIEW-OPERATIONS-B01.md` et
retenu par l’arbitrage B01 (P1-1). `PROP-SCHEMA` (B14) l’étend. Chaque
livrable de B02 à B13 commence par ce bloc YAML (délimité par `---`), et le
point de reprise du batch en reprend le contenu.

```yaml
---
task: TOOLS-PIN            # identifiant du registre
batch: B02                 # identifiant du batch
repo_sha: <sha de la révision de campagne sur laquelle les entrées ont été lues>
inputs:                    # une entrée par fichier lu ou modèle exécuté
  - path: formal/ACCEPTANCE-CRITERIA.md
    git_blob_or_sha256: <git rev-parse REV:path, ou sha256 si hors Git>
tool:                      # une entrée par outil utilisé (liste si plusieurs)
  name: tamarin-prover
  version: "1.12.0"        # version exacte observée, voir TOOLS-PIN.md
command: >-                # commande rejouable telle quelle, plafonds compris
  tamarin-prover --prove f.spthy +RTS -M8G -N8 -RTS
bounds: <profondeur, taille des paramètres, fils, durée, graine>
verdict: ouverte           # établie sous hypothèses | contredite dans le modèle | ouverte
limits: <ce qui n’est pas couvert ; cause d’interruption ; reprise possible>
reviewer: <agent ou personne distincte du producteur>
artifacts:                 # artefacts hors Git
  - path: ~/.cache/helios-formal/<lot>/<run>.log
    sha256: <empreinte>
---
```

Règles : `verdict` n’admet que les trois valeurs de
`formal/ACCEPTANCE-CRITERIA.md` ; aucun champ n’est omis (valeur `n/a`
justifiée si sans objet) ; les lignes d’index `AUD-01` citent le SHA de la
source (`baseline_revision`). Le validateur `validate_registry.py` ne contrôle
pas cet en-tête (hors périmètre de B02).
