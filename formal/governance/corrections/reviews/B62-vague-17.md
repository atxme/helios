# B62, vague 17 : relectures de D-112 et D-149

Date : 2026-12-25. Coordinateur : Fable. Lot écrit par un implémenteur après
une étude de conception (phase 1, lecture seule) et relu par un agent distinct
(rondes 1 et 2), sur `fix/formal-D-112`, parti de `main` `803d82e2`. Ce fichier
résume les verdicts et sert de source à la fiche D-153. Régression complète sur
`main` `45941063` : 32 étapes, code de retour 0. Rien n'a tourné sur un noyau
réel.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-112` | D-112 | à corriger (un Important reproduit), puis approuvé ; ronde 3 (ordre proposé par le relecteur, deux retouches) non relue |
| `fix/formal-D-112` | D-149 | approuvé |

## Conception retenue pour D-112

- Décision du responsable (ECA-39, SRS-PSK-058) : retrait à 24 h ou 100 Gio ;
  plafond strict à 25 h ou 120 Gio où la gateway Linux bloque le pair si le
  PSK n'est pas confirmé retiré.
- Blocage par `drop` par adresse de tunnel du pair dans la table du pare-feu,
  IPv4 et IPv6, dans les deux sens, avant la règle des flux établis ; reporté
  à chaque application du ruleset. Écartés : retrait du pair ou de ses
  `AllowedIPs` (même plan de données que le refus), arrêt de l'interface.
- Décisions du coordinateur, soumises au responsable (question 24) : plafond
  tenu par `heliosd` ; aucune coupure des autres pairs ; `psk_blocked`
  réutilisé ; sur compteurs illisibles, coupure avant le plafond seulement si
  le retrait est dû, a été refusé et que deux lectures de suite ont échoué.
- Aucun format ne change (`blocked_peers` n'est ni écrit ni lu ; `/api/firewall`
  garde sa structure, avec des lignes en plus). Seulement des `drop` ; règles,
  ordre, politique par défaut, MSS et NAT identiques hors eux. Port public et
  handshake restent ouverts.

## D-112, constats

- Important, reproduit par le relecteur, corrigé en ronde 2 : tout retrait
  refusé posait une marque, y compris pour silence, que rien n'effaçait ; une
  seule lecture échouée coupait ensuite un pair sain.
- Reproduit, corrigé en ronde 2 : une adresse bloquée donnée à un autre pair au
  rechargement coupait le nouveau titulaire.
- Fenêtre confirmée par lecture en ronde 2, fermée en ronde 3 : au
  rechargement, l'ancienne adresse du pair bloqué était libérée avant la
  synchronisation du pilote ; l'ordre est inversé.
- Mutations : 12 sur 14 en ronde 1 ; 6 sur 6 en ronde 2.
- Limites écrites au §12.3 : dépassement possible de deux périodes de relevé ;
  rien si le démon est mort ou bloqué ; blocage non persisté ; remontée échouée
  avec l'ancienne interface en place ; seul le PSK committé est jugé ; compteur
  remis à zéro ; volume non jugé sur compteurs illisibles sans retrait refusé.

## D-149

- Reproduit par essai : un slot resté en préparation après une restauration
  refusée n'était plus jamais retiré et toute négociation du pair était
  refusée jusqu'au redémarrage. La boucle reprend la restauration à chaque
  période. Fermeture d'un trou : la reprise n'agit que sur la même transaction
  encore en préparation, SRS-PSK-031 reste vrai, Orion ne peut pas croire son
  commit accepté après une restauration.

## Restes

- D-153 : le candidat d'une première négociation dont la restauration est
  refusée n'a aucun plafond.
- Non vérifié : nft sur noyau réel, coupure effective d'un flux continu,
  `daemon::run`, refus de la seconde application au rechargement (journalisé,
  sans essai).
- `docs/engineering/` à mettre à jour par le responsable : SyRS SYS-04
  (`SyRS.md:100`) ; SRS-PSK-052, -058, PAR-55 et PAR-56 ; SDD-MEC-11 règle 4,
  SDD-MEC-12 (`SDD.md:553`), SDD-MEC-13 ; ECA-39 (`ECARTS.md:52`) ;
  `RTM.md:268` ; VTP-SYS-04 ; `VTR.md:127` ; FORMAL-MAPPING.
