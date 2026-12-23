# Relecture de la correction D-60

Relecteur Claude Sonnet 5.6 distinct, lecture seule, sur `1c2d9f09`,
2026-12-23. Résumé écrit par la session hôte. Verdict : **approuvé avec
réserves**, aucun critique.

Conforme au code, champ par champ : §8.1 à §8.4, §9.1, §10, enrôlement et
`release`. Aucune propriété du §17 affaiblie, aucun octet servi changé. Le
relecteur a procédé par lecture ; les octets ont été rejoués à part par la
session hôte ([vecteurs-octets.rs](vecteurs-octets.rs)).

| Constat | Suite |
| --- | --- |
| Important : ADR-005 l. 913-914 dit encore « forme binaire de 32 octets dans les signatures et le HKDF » ; son schéma du PSK décrit déjà des clés préfixées par leur longueur | correction confiée à Fable par le responsable (2026-12-23) |
| Important : le code n’impose pas l’unicité du texte signé (`trim()` dans `crates/aether/src/wg.rs`) | fiche D-67 |
| Mineur : document `.orion` absent du tableau du §8 ; ancre `#113-rollback` morte | corrigés, `71548d0d` |
| Mineur : commentaires devenus faux dans `authentication.rs` (avant `pq_release_signing_bytes`) et en tête de `certificates/encoding.rs` | à corriger avec D-67 |

La fusion sur `main` a été faite avant le retour du relecteur, sur demande du
responsable ; ses constats sur le contrat ont été traités juste après.
