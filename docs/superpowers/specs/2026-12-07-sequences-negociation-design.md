# Séquences aléatoires sur le serveur de négociation v5 — conception courte

Validée le 7 décembre 2026 par le responsable (approche A, invariants ci-dessous).

## Intention

Le fuzzing existant éprouve des messages isolés. Les défauts graves d'une passerelle VPN viennent des **enchaînements** : une préparation annulée au milieu d'une écriture, un `release` qui croise un candidat, un rejeu, une révocation puis une réadmission. Ce travail joue des séquences aléatoires reproductibles d'opérations sur le cycle de vie des slots PSK de `heliosd` (`GatewayHandler`, `key_negotiation/transaction.rs`, spec NEGOCIATION-DE-CLE-V5 §11–§12) et vérifie des invariants après chaque pas.

Non-objectifs : changer le produit (un invariant violé est un constat, remonté au responsable, pas corrigé en silence) ; nouvelle dépendance (AGENTS.md : pas de dépendance quand un mécanisme existant suffit) ; CI (aucun déclencheur nouveau) ; Orion (chantier suivant).

## Approches

- **A (retenue)** : tests de séquences dans `crates/heliosd/src/key_negotiation/tests/`, générateur pseudo-aléatoire maison à graine, interpréteur « octets → opérations », fixtures existantes (`gateway_with`, `TestDataPlane`, `request_on_connection`, portes d'écriture). Peu de graines fixes dans la régression, beaucoup en local par variable d'environnement ; échec = graine + trace d'opérations.
- B (plus tard) : le même interpréteur en cible `cargo-fuzz` derrière une feature de test, si A trouve des choses.
- C (écartée) : `proptest`, nouvelle dépendance.

## Opérations

Préparer (`static_psk` / `ml_kem`, connexion A ou B — challenge distinct —, identifiant neuf ou réutilisé) ; handshake observé ; confirmer ; rollback (par la connexion qui a réservé ou par une autre) ; `release` dans le tunnel (transaction courante, déplacée ou inconnue) ; récupération (`reclaimable` avec handshakes d'âges variés, vieillissement d'un slot validé) puis effacement ; retrait du pair de l'admission + balayage `revoke_unadmitted` ; réadmission ; panne du plan de données (écritures en échec, observations en échec) ; préparation interrompue avant ou après une écriture numérotée (future abandonnée).

## Invariants (après chaque opération terminée)

1. Cohérence plan de données / slot : `Committed` ⇒ la dernière écriture est le candidat posé par la préparation qui a validé ; `ConfiguredStatic` ⇒ le PSK statique configuré ; `Preparing` avec installation commencée ⇒ un candidat différent du PSK précédent ; `Empty` ⇒ le PSK de base configuré, ou rien (`None`) après un effacement ; `Revoked` ⇒ aucune écriture `Some` après la révocation.
2. Aucun commit signé quand le plan de données ne porte plus le candidat de cette transaction.
3. Un rollback qui aboutit remet exactement le PSK précédent.
4. Un `ConfiguredStatic` n'est jamais effacé par `release`, récupération ou échéance.
5. Après révocation, aucun PSK n'est reposé tant que le pair n'est pas réadmis.
6. Un rejeu refusé n'annule jamais la réservation qu'il rejoue (AUD-08 D-09).
7. Au plus une préparation en cours par pair.
8. Le plancher de sécurité du pair ne fait que monter.

Sous panne injectée, les invariants 1 et 3 ne s'appliquent qu'aux écritures acquittées ; l'exigence devient « pas d'écriture `Some` d'un PSK que le slot ne nomme pas ».

## Laissé au constructeur

La forme exacte de l'oracle de l'invariant 1 se lit dans le code (`abandon`, `clear_slot`, `settle_admission`, `install_candidate`) ; la consigner en commentaire. Le budget de la régression (nombre de graines × longueur) se cale sur le coût mesuré des signatures ML-DSA-87 en profil test.
