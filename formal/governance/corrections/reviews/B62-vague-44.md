# B62, vague 44 : corrections du responsable sur `main` (`df5e812d..46f21d6f`), relues par la campagne

Date : 2026-12-26. Coordinateur : Fable. Le responsable a poussé sur `main`,
pendant que la campagne travaillait, 54 commits (fusions comprises) qui
corrigent « à part » D-185, D-189, la suite de D-182 (réponse à D-195), D-65,
une part de D-190 (ECA-59) et étendent D-194. Deux relecteurs de la campagne,
distincts de l’auteur, les ont relus **par lecture seule** : aucun `cargo`,
aucun essai, rien d’exécuté. Tout ce qui suit est donc « par lecture ».

## Conséquence pour la campagne

Le lot `fix/formal-D-189` (D-189 et reste de D-185, tête `9324d7bf`, relu et
approuvé, régression complète passée sur un `main` local) **n’est pas
fusionné** : il double les corrections du responsable et entre en conflit avec
elles sur sept fichiers. La branche reste poussée comme référence. Le délai
proposé par la campagne (6 h 30) est remplacé par celui du responsable
(24 heures, ROTATION §10.2).

## Côté gateway, Astra, outil de l’opérateur, console

| Fiche | Verdict | Ce qui manque |
|---|---|---|
| D-189 | tenu en partie | le journal de révocation ne dit pas de ne pas redémarrer avant l’installation du remplaçant (`heliosd/src/certificates/service.rs:387-389`) ; le délai de 24 heures n’est dit par aucun journal, écran ni alerte, et rien ne se passe à l’échéance ; la coupure ne passe que par la console et son texte omet le réenrôlement |
| D-185 | tenu en partie | aucune annonce d’irréversibilité ni confirmation de la publication dans Orion, ni exigence côté Rust ; remplaçant installé non publié : Orion (`gatewayRows.ts:77,117`) et la console (`CertificateDomainPanel.tsx:485`) disent de redémarrer `heliosd`, alors que la publication passe par le tunnel ; tout statut hors 429/500/503 tient le refus de publier pour définitif (`gateway_identity.rs:1767-1772`), 403 d’un opérateur non admis compris |
| D-182, D-195 | tenu | résidus faibles : application à la main sur la seule marque de la gateway ; magasin d’Astra plein |
| D-196 | ni aggravé ni corrigé | question 35 toujours ouverte ; `fix/formal-D-196` fusionne sans conflit |
| D-65 | tenu | l’installation d’une transition de gateway ne borne pas sa feuille (`aether/src/certificates/gateway.rs:432`) ; « aucun certificat en service plus long » n’est pas vérifiable dans le dépôt |
| D-194 étendue | tenu | toute fiche non déclarée est marquée, pair sain compris : tout retrait bloque un retour arrière ; un `network.toml` tronqué mais présent marque tout le parc |

Non relus : `7b637123` (ECA-62), `5e6cb7da` au-delà de son intitulé.

## Côté Orion

- Fusion cohérente avec D-190, D-192, D-187, D-188 ; aucune fenêtre de fuite
  rouverte vue sous Linux : la garde est posée avant le seul vidage
  d’adresses et levée après le routage. La cadence de cinq minutes du
  responsable a disparu à la fusion, celle de la campagne subsiste.
- **ECA-61 (P0, Windows)** : le mécanisme écrit ne correspond pas au code. La
  bibliothèque n’y retire ni adresses ni routes ; la coupure vient d’un
  `adapter.down()` puis `up()` joué dès que la MTU est renseignée
  (`wgapi_windows.rs:765-772`) ; un échec entre les deux laisse l’adaptateur
  bas. Qu’un adaptateur bas laisse sortir le trafic est déduit. Correction
  proposée : adaptateur déjà monté, configurer avec `mtu: None`, puis poser la
  MTU à part. Rien de compilable ici.
- **ECA-60 (plantage sous Linux)** : conforme au fait constaté (vague 42). En
  plus, le moteur relancé répond `adapter_is_up=false` alors que l’interface
  capte. Un nettoyage hors processus est nécessaire.
- La fuite DNS de D-197 est toujours présente sur `46f21d6f`
  (`field_rules.rs:150-170`, `dns.rs:93`).
- Ses essais passent par le vrai chemin mais surveillent une route IPv4, pas
  des paquets. Sa CI Windows ne couvre pas ECA-61 ; la campagne ne l’a pas vue
  tourner et ne la cite pas comme preuve.

## Suite

Fiche D-198 pour ce qui manque à D-185 et D-189. Elle n’est pas lancée : le
responsable travaille sur les mêmes fichiers, la campagne attend qu’il dise
qui la prend.
