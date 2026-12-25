# B62, vague 22 : relectures de D-157 et D-156

Date : 2026-12-25. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (rondes 1 et 2 ; la ronde 3, un essai et un commentaire,
n’est pas relue), sur `fix/formal-D-156`, parti de `main` `45fda8a3`. Ce
fichier résume les verdicts et sert de source aux fiches D-163 à D-165.
Régression complète : 32 étapes, code de retour 0, sur `a0b3a6d9` (fusion du
lot sur `main` `b11ca307`). Le `main` poussé, `a8f2e585`, est la même fusion
refaite sur `05732613` : il n’en diffère que par quatre fichiers de
`docs/engineering/` du responsable ; la régression n’y a pas été rejouée
(`engineering_docs.py` : 0 anomalie ; verrous Cargo vérifiés). Rien n’a
tourné de bout en bout avec un Astra et une gateway réels, ni sous Windows.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-156` | D-157 | approuvé |
| `fix/formal-D-156` | D-156 | à corriger (un Important reproduit, ronde 1), puis approuvé (ronde 2) |

## D-157

- Une validation renvoyée après une réponse perdue est renvoyée à l’identique,
  aux mêmes octets, au lieu d’être signée de nouveau ; la gateway la reconnaît.

## D-156

- Le slot du candidat est jugé avant toute écriture de clés, sur le fichier
  relu sous le verrou du magasin (essai rouge sans le rechargement) ; un
  candidat dont le bail est échu est remplacé sur présentation d’un grant
  vérifié, jamais sur l’horloge seule.
- Important de la ronde 1, reproduit : après la fin du bail, la reprise d’une
  récupération échouait à jamais. Corrigé en ronde 2.
- Écart de l’implémenteur à la correction proposée, jugé sûr et meilleur : la
  promotion se termine sans redéposer quand le magasin porte déjà `next` égal
  à la candidate et `last_committed_stage` égal à ce `stage_id`, pour le
  commit gardé du grant présenté. Seul `commit_staged_candidate` écrit cet
  état, et ses trois appelants viennent après un dépôt confirmé. Un commit
  parti mais jamais arrivé ne laisse rien en local : il est redéposé, et sans
  réponse rien n’est promu.
- Mutations de la ronde 2 : 6 sur 7 ; la septième (refus d’un autre grant
  alors qu’un commit est gardé) est couverte par l’essai de la ronde 3
  (`bf5b3903`), vu rouge par l’implémenteur.
- §7.3 du contrat de rotation exact, récupération comprise ; la limite
  « la reprise lit d’abord l’opération Astra, qui expire » y est écrite.

## Restes

- D-163 : une récupération en erreur n’est jamais retirée
  (`orion-engine/src/service/certificates.rs`, retrait sur `Recovered`
  seulement) : après un refus définitif ou l’expiration de l’opération Astra,
  aucune nouvelle récupération avant le redémarrage d’Orion. Antérieur.
- D-164 : réponse de la gateway perdue puis redémarrage d’Orion : la
  génération confirmée par la gateway n’est jamais adoptée par le poste ; le
  fermer demande un champ gardé sur disque.
- D-165 : rejeu de la validation après la promotion par la gateway : `403`.
