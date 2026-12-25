# B62, vague 18 : relecture de D-145

Date : 2026-12-25. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct, sur `fix/formal-D-145`, parti de `main` `89185feb`. Ce
fichier résume le verdict et sert de source aux fiches D-154 et D-155.
Régression complète sur `main` `c14a0e47` : 32 étapes, code de retour 0.

## Verdict

| Lot | Fiche | Verdict |
|---|---|---|
| `fix/formal-D-145` | D-145 | approuvé, sans constat à corriger |

## D-145

- Reproduit sur cinq cas (classique, négocié `ml_kem`, pose refusée, même
  profil, annulation pendant `up`).
- Erreur interne `NothingPosed` ; interface et formats inchangés. À cette seule
  erreur, l'ancienne entrée échue est remise dans le suivi en mémoire, puis
  retirée ; toute autre erreur garde la règle d'avant.
- « Rien posé » est vrai partout où il est déclaré, par lecture des trois
  chemins (Linux, Windows, macOS) : aucune des étapes marquées ne touche le
  pilote. Aucun ancien PSK ne revient dans le pilote ; le retrait pose une clé
  aléatoire. Verrou de l'emplacement tenu pendant `up`.
- Mutations : 6 sur 7 ; la septième (marquer aussi l'échec de
  `configure_interface`) ne peut pas être essayée sans interface réelle : la
  frontière ne repose que sur la lecture.
- Première régression en échec à l'étape « Analyse Rust, features par
  défaut » : `NothingPosed::wrap` n'est appelée que par le backend réel et par
  les essais ; ni l'implémenteur ni le relecteur n'avaient analysé sans
  `--all-features`. Corrigé par le coordinateur (`39f1f478`, une annotation,
  non relue) ; seconde régression complète passée.
- Non vérifié : backend réel sur une interface, compilation Windows et macOS.

## Restes

- D-154 : sur le même profil, après « rien posé », `pose_attempted` reste levé
  et Orion passe en échec puis tente une réparation inutile.
- D-155 (antérieur, par lecture) : `down` marque l'adaptateur démonté même si
  la suppression de l'interface échoue ; le retrait d'un PSK resté dessus
  serait abandonné.
