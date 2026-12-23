## Fix round 4

Producteur neuf. Base `482fdda0`. Commits sur `formal-v5/B15` : `e14a8577` et `fb4e2b41` (`check_props.py`, règle X-27), `93e54277` (lot PROP-IDE).
Code d'Orion relu au SHA du worktree : `crates/orion-core/src/key_negotiation.rs` l. 1178-1244 (`prepare_for_profile_via` : une lecture
`gateway_trust` l. 1203-1206, avant `prepare`), l. 681-792 (`prepare` : boucle, une connexion par cible, seconde cible sur `rejected` l. 782),
l. 309-350 (`targets_for`), l. 923-978 (`open_challenge`, course d'adresses). Ce fichier est identique à `f9555c87`, révision des ancres.
Aucun autre appelant n'ouvre le canal mTLS ni ne lit l'état (`grep` de `client_endpoint_on_socket`, `request_challenge`, `gateway_trust`) :
la libération passe par HTTP dans le tunnel.

### Constats

| Constat | Traitement |
| --- | --- |
| C-R2-1 | Fait. L'argument `connection` de `OrionTrustStateRead` est retiré ; l'événement porte un identifiant de tentative (`attempt`) et les six fiches exigent `OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ j < i ∧ Q` (avec `s` pour IDE-01-P08 et P09), forme du relecteur, sans ajout. `att` a son entrée dans `conventions.definitions` (arité 1, sens, événement source, rapports). L'unicité est une fiche : IDE-03-P16. Elle demande que l'identifiant figure sur l'événement qui ouvre la tentative : `OrionNegotiationStarted` reçoit aussi l'argument `attempt` (voir « hors constats »). |
| I-R3-1 | Fait. `H-RELOAD-SER` est rédigée « aucune opération autre que ce rechargement ne modifie les attributions… », inscrite dans une section `proposed_hypotheses` du registre (état `proposée`, destinataire SPEC-HYPOTHESES, transmission), et citée dans le champ `hypotheses` d'IDE-02-P06. La référence à HC-09 est retirée de la limite ; l'entrée dit pourquoi HC-09 ne s'applique pas. L'énoncé d'IDE-02-P06 ne change pas. |
| m-R3-1 | Fait. IDE-03-E04 : une tentative `a1`, une lecture, un instantané `on_a1`, deux connexions `s2` (refusée au rang `target`) puis `s1` (acceptée), aucune mise à jour avant la réponse (l'énoncé l'exige). |
| Écarts | Faits dans `limits`, `transmitted` et R-06 : (a) clos par D-60, (d) corrigé par D-62, (b) = D-65, (c) = D-66. D-63, D-64 et D-67 ne correspondent à aucun écart inscrit dans ce registre : rien n'a été ajouté. |

### C-R2-1 : preuves à l'évaluateur

Traces les plus courtes, refaites à la main (script de travail hors dépôt), mêmes résultats pour les six fiches :

| Trace | Résultat |
| --- | --- |
| début, lecture, connexion, requête, réponse (fidèle la plus courte) | vrai |
| deux connexions d'une tentative, première refusée, seconde acceptée | vrai |
| course : deux connexions avant la requête | vrai |
| instantané d'une tentative précédente, aucune lecture dans la tentative | faux |
| deux tentatives concurrentes du même profil, l'autre lit un état défavorable | vrai |
| idem, l'autre tentative lit en dernier | vrai |
| la tentative lit un état défavorable et l'événement a lieu | faux |
| aucune lecture | faux |
| lecture après l'événement | faux |
| profil sans état de confiance | vrai (garde) |

Gardés comme cas : REG-R4a (deux connexions : énoncé de la ronde 3 faux, nouveau vrai), REG-R4b (état défavorable : faux), REG-R4c (instantané
réutilisé : énoncé sans lien de tentative vrai à tort, nouveau faux), REG-R4d (concurrence : énoncé « dernier début du profil » faux, nouveau vrai),
pour chacune des six fiches (24 cas, qui remplacent les 24 REG-R3a à d). REG-R4-reuse : identifiant réemployé, IDE-03-P14 vraie à tort, IDE-03-P16 fausse.

IDE-03-P16 : trois débuts aux identifiants distincts avec `attempt_no` répété : vrai ; identifiant réemployé par une nouvelle séquence : faux ;
identifiant partagé par deux profils : faux.

Matrice : les 28 atteignabilités et les 10 traces par profil contre toutes les propriétés d'événements, aucune fausse (X-24) ; IDE-03-E04 contre
92 fiches, 81 antécédents déclenchés, aucune fausse. Chacune des six fiches est déclenchée sur au moins 22 traces.

### I-R3-1 : l'hypothèse n'implique pas la conclusion

- REG-R3-reload-silent et REG-R3-reload-admitted-before : seul le rechargement agit (aucune autre opération entre les deux instantanés, donc
  H-RELOAD-SER tient) ; il applique une partie de ses ajouts, avec ou sans `PeerAdmitted` ; IDE-02-P06 vaut faux.
- REG-R4-reload-other-peer : gateway fidèle, la génération d'un autre pair est validée entre les deux instantanés (hypothèse violée) ; IDE-02-P06 vaut
  faux. C'est ce qui rend l'hypothèse nécessaire.
- L'hypothèse reste en prose : aucun événement ne dit qu'une opération appartient au rechargement, elle n'est donc pas évaluable.

Pour que le champ `hypotheses` accepte une hypothèse absente de `hypotheses.yaml` (règle C-07 du schéma, fichier non permis), `check_props.py`
reçoit la règle X-27 : une hypothèse inconnue n'est admise que si le registre la propose (état `proposée`, énoncé, transmission au destinataire,
liste exacte des fiches qui la citent). Sept cas invalides (INV-X27a à g, dans `prop-ide/invalid-cases.yaml`), dont deux qui montrent qu'une
hypothèse inconnue non proposée reste refusée. Six mutants de ces lignes et du bloc engendré : six tués (le sixième après ajout du cas INV-X27g).

### Énoncés changés

Dans les trois constats : IDE-01-P08, IDE-01-P09, IDE-03-P10, IDE-03-P12, IDE-03-P13, IDE-03-P14 (C-R2-1), IDE-03-E04 (m-R3-1).

Hors des trois constats, tous imposés par l'unicité demandée au constat 1 :

1. **IDE-03-P16, fiche nouvelle** : `∀ pr,r,n,pr2,r2,n2,a,i,j. OrionNegotiationStarted(pr,r,n;a)@i ∧ OrionNegotiationStarted(pr2,r2,n2;a)@j ⇒ i = j ∧ pr = pr2`.
   Nature État, clause C02 d'IDE-03, porteurs TLA-08 et TAM-09, profils ADV-NET et ADV-TRUST, atteignabilité IDE-03-E04, Rust `non_examinée`
   (le code n'a pas d'identifiant de tentative : c'est un observable du modèle).
2. **IDE-01-P13 et AUT-03-P08, forme seulement** : `OrionNegotiationStarted` passe à quatre arguments (X-17) ; l'identifiant y est quantifié sans
   contrainte (`na`). Sens inchangé ; vérifié sur la trace fidèle la plus courte (vrai) et sur la faute (sans début, reprise sans échec : faux).
3. **IDE-01-E01 et AUT-03-E02 (atteignabilités)** : même raison ; IDE-01-E01 lie sa lecture et son début à `att(s)`.

Non-énoncés changés : définition de `pq_target` (« une feuille appariée » et non « la seule » : deux paires peuvent partager la feuille TLS, c'est
le cas d'IDE-03-E04 et du code, `targets_for`) ; `prof` (rapport avec `att`) ; textes, portées et ancres Rust des six fiches ; réexamen D-42.

Anciens et nouveaux textes :

### IDE-01-P08
- ancien : `∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s),pt,snap;s)@j ∧ j < i ∧ tls_root(snap,gfp)`
- nouveau : `∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s),pt,snap;att(s))@j ∧ j < i ∧ tls_root(snap,gfp)`
### IDE-01-P09
- ancien : `∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s),pt,snap;s)@j ∧ j < i ∧ readable(snap) ∧ ¬revoked(gfp,snap)`
- nouveau : `∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s),pt,snap;att(s))@j ∧ j < i ∧ readable(snap) ∧ ¬revoked(gfp,snap)`
### IDE-03-P10
- ancien : `∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ∧ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(ca_pq,issuer,dg,dsc,dx,dph)@dd ∧ dd < i) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;s0)@j ∧ j < i ∧ leaf_authorised(snap,gleaf(resp))`
- nouveau : `∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ∧ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(ca_pq,issuer,dg,dsc,dx,dph)@dd ∧ dd < i) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ j < i ∧ leaf_authorised(snap,gleaf(resp))`
### IDE-03-P12
- ancien : `∀ t,to,s0,c,g,resp,i,gfp,a,k. ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;s0)@j ∧ j < i ∧ pair_authorised(snap,gfp,gleaf(resp))`
- nouveau : `∀ t,to,s0,c,g,resp,i,gfp,a,k. ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ j < i ∧ pair_authorised(snap,gfp,gleaf(resp))`
### IDE-03-P13
- ancien : `∀ s0,t,m,c0,tgt0,ts0,req0,gfp,a,i,k. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@i ∧ ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;s0)@j ∧ j < i ∧ pq_target(snap,gfp,pqfp_of(tgt0))`
- nouveau : `∀ s0,t,m,c0,tgt0,ts0,req0,gfp,a,i,k. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@i ∧ ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ j < i ∧ pq_target(snap,gfp,pqfp_of(tgt0))`
### IDE-03-P14
- ancien : `∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;s0)@j ∧ j < i ∧ ¬leaf_retired(snap,gleaf(resp))`
- nouveau : `∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ j < i ∧ ¬leaf_retired(snap,gleaf(resp))`
### IDE-01-P13
- ancien : `∀ s,fp,sd,i. ChannelAuthenticatedAtGateway(s,fp,sd)@i ∧ honnete(owner(fp)) ∧ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,owner(fp),dg,dsc,dx,dph)@dd ∧ dd < i) ⇒ ∃ pr,r,n,k,gfp,a,j. OrionNegotiationStarted(pr,r,n)@k ∧ ChannelAuthenticatedAtOrion(s,gfp,a)@j ∧ k < j ∧ j < i ∧ pr = prof(s) ∧ presents(pr,fp)`
- nouveau : `∀ s,fp,sd,i. ChannelAuthenticatedAtGateway(s,fp,sd)@i ∧ honnete(owner(fp)) ∧ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,owner(fp),dg,dsc,dx,dph)@dd ∧ dd < i) ⇒ ∃ pr,r,n,na,k,gfp,a,j. OrionNegotiationStarted(pr,r,n;na)@k ∧ ChannelAuthenticatedAtOrion(s,gfp,a)@j ∧ k < j ∧ j < i ∧ pr = prof(s) ∧ presents(pr,fp)`
### AUT-03-P08
- ancien : `∀ t,i,r,n2,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2)@k ∧ i < k ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k`
- nouveau : `∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2)@k ∧ i < k ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k`
### AUT-03-P08
- ancien : `∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2)@k ∧ i < k ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k`
- nouveau : `∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2;na)@k ∧ i < k ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k`
### AUT-03-E02
- ancien : `∃ t,c,f,e,r,n,cause,psk,x,y. honnete(p1_of(profile_of(t))) ∧ ConfirmationSent(t,c)@f ∧ TimerExpired(commit_wait,orion,t)@e ∧ NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@x ∧ OrionNegotiationStarted(profile_of(t),r,n)@y ∧ f < e ∧ e < x ∧ x < y ∧ ¬(∃ s0,g,l. CommitVerifiedByOrion(t,accepted;s0,c,g)@l) ∧ ¬(∃ u. OrionDeclaredUp(t)@u)`
- nouveau : `∃ t,c,f,e,r,n,na,cause,psk,x,y. honnete(p1_of(profile_of(t))) ∧ ConfirmationSent(t,c)@f ∧ TimerExpired(commit_wait,orion,t)@e ∧ NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@x ∧ OrionNegotiationStarted(profile_of(t),r,n)@y ∧ f < e ∧ e < x ∧ x < y ∧ ¬(∃ s0,g,l. CommitVerifiedByOrion(t,accepted;s0,c,g)@l) ∧ ¬(∃ u. OrionDeclaredUp(t)@u)`
### AUT-03-E02
- ancien : `∃ t,c,f,e,r,n,na,cause,psk,x,y. honnete(p1_of(profile_of(t))) ∧ ConfirmationSent(t,c)@f ∧ TimerExpired(commit_wait,orion,t)@e ∧ NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@x ∧ OrionNegotiationStarted(profile_of(t),r,n)@y ∧ f < e ∧ e < x ∧ x < y ∧ ¬(∃ s0,g,l. CommitVerifiedByOrion(t,accepted;s0,c,g)@l) ∧ ¬(∃ u. OrionDeclaredUp(t)@u)`
- nouveau : `∃ t,c,f,e,r,n,na,cause,psk,x,y. honnete(p1_of(profile_of(t))) ∧ ConfirmationSent(t,c)@f ∧ TimerExpired(commit_wait,orion,t)@e ∧ NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@x ∧ OrionNegotiationStarted(profile_of(t),r,n;na)@y ∧ f < e ∧ e < x ∧ x < y ∧ ¬(∃ s0,g,l. CommitVerifiedByOrion(t,accepted;s0,c,g)@l) ∧ ¬(∃ u. OrionDeclaredUp(t)@u)`
### IDE-01-E01
- ancien : `∃ s,fp,sd,gfp,pa,sn,sn2,pr,r,n,p,t,c0,gen,m,g,a,b,c,d,e,f,h,k. honnete(p) ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@a ∧ ChannelAuthenticatedAtOrion(s,gfp,pa)@b ∧ GatewayTrustStateRead(s,pt_conn,sn)@c ∧ OrionTrustStateRead(pr,pt_conn,sn2;s)@d ∧ OrionNegotiationStarted(pr,r,n)@e ∧ CommitSigned(p,t,c0,gen,m;g)@f ∧ CommitVerifiedByOrion(t,accepted;s,c0,g)@h ∧ OrionDeclaredUp(t)@k ∧ e < a ∧ a < f ∧ f < h ∧ h < k`
- nouveau : `∃ s,fp,sd,gfp,pa,sn,sn2,pr,r,n,p,t,c0,gen,m,g,a,b,c,d,e,f,h,k. honnete(p) ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@a ∧ ChannelAuthenticatedAtOrion(s,gfp,pa)@b ∧ GatewayTrustStateRead(s,pt_conn,sn)@c ∧ OrionTrustStateRead(pr,pt_conn,sn2;att(s))@d ∧ OrionNegotiationStarted(pr,r,n;att(s))@e ∧ CommitSigned(p,t,c0,gen,m;g)@f ∧ CommitVerifiedByOrion(t,accepted;s,c0,g)@h ∧ OrionDeclaredUp(t)@k ∧ e < a ∧ a < f ∧ f < h ∧ h < k`
### IDE-03-E04
- ancien : `∃ s0,s1,t,t2,c0,c2,tgt1,tgt2,ts0,ts2,m,req1,req2,code,why,to,c,g,resp,fam,ep,ls,na,gen1,i,l,u,w,x,y. honnete(p1_of(prof(s0))) ∧ RequestSent(s0,t;c0,tgt1,ts0,m,req1)@i ∧ RequestRejected(s0,target,code,why)@l ∧ RequestSent(s1,t2;c2,tgt2,ts2,m,req2)@u ∧ ResponseVerifiedByOrion(t2,accepted,to;s1,c,g,resp)@w ∧ TrustGenerationRetired(gateway,gen1,na)@x ∧ OrionTrustStateUpdated(fam,ep,ls)@y ∧ tgt1 ≠ tgt2 ∧ i < l ∧ l < u ∧ u < w`
- nouveau : `∃ s0,s1,t,t2,c0,c2,tgt1,tgt2,ts0,ts2,m,req1,req2,code,why,to,c,g,resp,fam,ep,ls,na,gen1,r,n,sn,gfp,a1,a2,o,v,d0,d1,i,l,u,w,x,y. honnete(p1_of(prof(s0))) ∧ ChannelAuthenticatedAtOrion(s0,gfp,a1)@d0 ∧ RequestSent(s0,t;c0,tgt1,ts0,m,req1)@i ∧ RequestRejected(s0,target,code,why)@l ∧ ChannelAuthenticatedAtOrion(s1,gfp,a2)@d1 ∧ RequestSent(s1,t2;c2,tgt2,ts2,m,req2)@u ∧ ResponseVerifiedByOrion(t2,accepted,to;s1,c,g,resp)@w ∧ OrionNegotiationStarted(prof(s0),r,n;att(s0))@o ∧ OrionTrustStateRead(prof(s0),pt_conn,sn;att(s0))@v ∧ TrustGenerationRetired(gateway,gen1,na)@x ∧ OrionTrustStateUpdated(fam,ep,ls)@y ∧ att(s0) = att(s1) ∧ s0 ≠ s1 ∧ tgt1 ≠ tgt2 ∧ o < v ∧ v < d0 ∧ d0 < i ∧ i < l ∧ l < d1 ∧ d1 < u ∧ u < w ∧ w < y ∧ ¬(∃ pt2,sn2,z. OrionTrustStateRead(prof(s0),pt2,sn2;att(s0))@z ∧ z ≠ v) ∧ ¬(∃ fam2,ep2,ls2,y2. OrionTrustStateUpdated(fam2,ep2,ls2)@y2 ∧ y2 < w)`

IDE-03-P16 n'a pas d'ancien texte. IDE-02-P06 : énoncé inchangé.

### Révisions SG-7 à approuver

- **R-12** (réécrite) : les lectures d'état exigées sont celles de la tentative de la connexion (`attempt`, `att(s)`) ; la forme par connexion est retirée.
- **R-13** (amendée) : renvoie à R-14 pour l'identifiant ; IDE-02-P06 sous H-RELOAD-SER proposée.
- **R-14** (nouvelle) : argument `attempt` sur `OrionNegotiationStarted` et `OrionTrustStateRead` ; fonction `att` ; fiche IDE-03-P16 ; changements
  de forme d'IDE-01-P13, AUT-03-P08, AUT-03-E02, IDE-01-E01 ; IDE-03-E04 ; définition de `pq_target` ; H-RELOAD-SER inscrite.
- **R-06** : l'écart (a) est dit clos par D-60.
- Transmissions : SPEC-EVENTS (deux arguments `attempt` ; aucun événement ne relie une connexion d'Orion à sa tentative) ; SPEC-HYPOTHESES (H-RELOAD-SER).

### Écart par rapport à la consigne, et points où je ne l'ai pas suivie à la lettre

- La consigne ne nomme que `OrionTrustStateRead` pour l'argument ajouté. Je l'ai ajouté aussi à `OrionNegotiationStarted` : sans cela l'unicité
  ne peut pas être un énoncé sur des événements (l'identifiant n'apparaîtrait que sur les lectures, et « une lecture par identifiant » serait
  fausse pour une implémentation fidèle au contrat qui relit). Conséquence : deux énoncés de propriété changent de forme hors constats. Si le
  relecteur préfère l'unicité en hypothèse nommée plutôt qu'en fiche, IDE-03-P16 et ces deux changements se retirent sans toucher aux six fiches.
- « Le `.md` ne se retouche pas à la main » : deux ajouts de structure ont été faits à la main (section « Hypothèses proposées » avec ses
  marqueurs, une phrase d'introduction des cas REG-R4) et l'empreinte de `check_props.py` dans l'en-tête ; tout le reste est engendré par `--write`.
- Brouillon `85e7c7bd` : repris après revérification, les six énoncés (identiques), la rédaction de H-RELOAD-SER (moins une phrase sur le §7.3 de la
  rotation que je n'ai pas vérifiée), des textes de fiches. Non repris : IDE-01-P06, IDE-02-P02, P03, P07, P09, IDE-03-P04, AUT-03-P03, le
  renforcement d'IDE-01-P13 et la réécriture d'AUT-03-P08, les arguments sur `OrionNegotiationEnded` et `NegotiationAttemptFailed`, les points
  `pt_attempt` et `pt_resolve`. Ces changements ne sont nécessaires à aucun des trois constats et je n'ai démontré aucune fausseté par trace
  fidèle pour eux : ils restent des pistes du brouillon, non jugées ici.

### Réserves et non vérifié

1. `att(s)` relie une connexion à sa tentative par définition : aucun événement d'`events.yaml` ne porte les deux. Un modèle qui rattacherait une
   connexion à une tentative close satisferait les six fiches à tort ; seule l'unicité est énoncée. Écrit dans `limits`, transmis à SPEC-EVENTS.
2. IDE-03-P16 porte sur un observable d'instrumentation, absent du contrat et du code. Dans un modèle Tamarin où l'identifiant est frais, elle
   est presque immédiate ; elle n'est falsifiable que par un modèle ou une instrumentation à compteur.
3. Les traces autres qu'IDE-03-E04 et les cas REG-R4 gardent trois lectures par tentative (migration mécanique `;sX` vers `;a_sX`), alors que le
   code n'en fait qu'une. Le contrat ne l'interdit pas ; noté dans `limits`. PT-NET et REG-C4a gardent une lecture sans début de tentative
   (traces héritées, aucune fiche ne l'interdit).
4. Écart (a) : le §8 corrigé par D-60 n'est pas dans cette branche. Les énoncés de FIL-02, AUT-01-P20 et P21 visent encore « 32 octets décodés » ;
   R-06 dit qu'ils restent exacts pour l'encodage du code, je ne l'ai pas revérifié. À relire à la fusion.
5. D-62 : correctif lu par `git show --stat` seulement, ni relu ni rejoué.
6. AUT-03-P08 sous tentatives concurrentes d'un même profil : non réexaminée (le brouillon la dit fausse dans ce cas ; le code n'en produit pas).
7. Concurrence dans le code d'Orion : je n'ai lu que la boucle des essais (`backend/negotiation.rs`) et relevé `abort_task` dans `connect` ;
   le reste du contrôleur n'a pas été relu. Les six fiches ne dépendent pas de l'absence de concurrence.
8. Heliosd (rechargement, registre des certificats) non lu : la fiche IDE-02-P06 garde `rust.status: non_examinée`.
9. Les mutants des rondes précédentes (`mut-t2`) ne sont pas sur cette machine : non relancés. Seuls six mutants des lignes nouvelles l'ont été.
10. Aucun modèle, cargo, Tamarin ni TLC.

### Contrôles

Sur l'arbre commité `93e54277`, propre :

- `check_ide.py` : errors 0, 121 propriétés élémentaires, 28 atteignabilités, 56 cas invalides tous détectés.
- `check_props.py` (PROP-FRA) : errors 0, 27 + 16, 102 cas invalides. Aucun énoncé FRA changé, `prop-fra.yaml` non modifié.
- `check-all.sh` (lancé juste avant le dernier commit, mêmes contenus à l'empreinte d'en-tête près) : tout à 0 sauf `check_ind01.py`
  (errors 2, attendu) et les trois validateurs EXP (environnement).
- Mutants des lignes nouvelles, lancés sur un arbre à 0 erreur : 6 sur 6 tués.
