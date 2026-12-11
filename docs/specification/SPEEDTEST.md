# Speedtest Orion et Helios

Le Speedtest intégré mesure le chemin WireGuard entre Orion et les sockets
TCP et UDP de la passerelle sur sa VIP IPv4, port 55182. Les mesures locales
au service ne traversent pas le relais FORWARD et son NAT44. Le moteur HTTP
est réservé aux essais et à la compatibilité explicite.

## Compatibilité du protocole brut

Le format réseau reste en **version 3**. Le port, la magie, les types, les
longueurs et le sens des champs sont inchangés.

| Échange | Champs utiles en version 3 |
| --- | --- |
| TCP HELLO, READY, GO et SUMMARY | 24 octets de contrôle. SUMMARY ajoute 24 octets de compteurs et de durée au récepteur. |
| UDP HELLO, READY, GO | En-tête de 32 octets. HELLO fixe direction, durée et débit de pacing. READY et GO conservent la session et la durée. |
| UDP DATA | Numéro de séquence à partir de zéro. Les émetteurs Helios et Orion envoient 1 200 octets dont 1 168 de charge utile. |
| UDP END | Descendant. Deux entiers de 64 bits en ordre réseau, nombre et octets émis. Le numéro de séquence répète le nombre émis. |
| UDP FINISH | Montant. Le numéro de séquence indique le nombre émis. Une retransmission réemploie exactement la même trame. |
| UDP SUMMARY | Montant. Deux entiers de 64 bits en ordre réseau, octets et datagrammes reçus. Le numéro de séquence répète le nombre reçu. |

Un Orion mis à jour accepte un résumé cohérent d’une ancienne passerelle v3.
Une ancienne passerelle compte encore les doublons en montée. Le client
détecte un résumé impossible, par exemple un nombre reçu supérieur au nombre
émis. Le format v3 ne permet pas de détecter un doublon masqué par la perte
d’un autre datagramme côté ancienne passerelle. Une passerelle mise à jour
conserve le même format de résumé pour un ancien Orion. Celui-ci garde sa
propre méthode de calcul et d’affichage.

HELLO et GO sont admis selon la VIP source et les mêmes règles que le
reste du service. L’adresse de socket, la session et la direction bornent
chaque échange. Un GO en double ne démarre pas un second transfert.
La passerelle accepte au plus 32 flux TCP bruts et 32 sessions UDP, dont
quatre UDP par IP source et 32 envois UDP actifs. Une réservation UDP
sans GO expire après 3 s. Un résumé montant est conservé pendant 2 s
pour permettre une répétition limitée. Les flux TCP ont une durée de vie
maximale de 75 s, avec des délais distincts de lecture et d’écriture.
L’accès réseau et le bind au tunnel sont inchangés.

## Interpréter le résultat

- **Ping**. Onze sondes UDP successives, une seconde d’attente chacune. Une
  sonde sans réponse est comptée comme perdue et le test continue. Le service
  n’est déclaré injoignable que si aucune des trois premières sondes ne
  revient. Un pong tardif d’une sonde perdue est ignoré. Le résultat publie le
  nombre de réponses et de pertes, et Orion les affiche dès qu’une sonde est
  perdue. La médiane, l’écart absolu médian (présenté comme gigue) et le
  centile 95 portent sur les réponses reçues. Sur onze valeurs, ce centile
  est la plus grande.
- **TCP**. Quatre flux par direction, dix secondes par jambe par défaut. Un
  test UDP seul annonce zéro flux TCP. Le
  débit utile vient des compteurs du récepteur. Chaque flux exclut sa mise
  en régime, avec une limite de deux secondes. L’émission en direct est
  encore estimée par les octets passés à la socket du client jusqu’au
  résumé final de la passerelle.
- **UDP**. Chaque jambe est cadencée sur le débit TCP de la direction, à 85 %
  avec une borne de 1 à 400 Mb/s sur les datagrammes. La durée maximale
  d’une jambe qualité est de cinq secondes. Le débit utile est
  `8 × octets / durée d’émission demandée / 10⁶` en Mb/s. La durée demandée
  sert de référence commune. L’attente d’END ou de SUMMARY et les délais de
  récupération restent hors du dénominateur.
- **Pertes et gigue**. Le récepteur déduplique dans 64 blocs de 64 séquences.
  Un paquet réordonné au-delà de cette fenêtre est omis pour éviter de
  compter à nouveau un doublon. Le descendant attend jusqu’à 100 ms après
  END si des datagrammes manquent. Le montant conserve jusqu’à 100 ms de
  réception après FINISH, dans la fenêtre maximale de la session. Si la
  trame de contrôle distante manque, la perte reste inconnue. Orion montre
  les deux directions séparément. La projection agrégée antérieure
  pondère les deux pertes par le nombre de datagrammes émis lorsqu’il est
  connu dans les deux sens. La gigue UDP repose sur les variations
  d’intervalles d’arrivée en descente, après déduplication. SUMMARY v3
  ne transporte pas la gigue montante.
- **Résultat partiel**. Sans END, Orion peut établir le débit descendant à
  partir des datagrammes reçus et de la durée demandée. Sans SUMMARY
  exploitable, le débit reçu et la perte en montée restent inconnus. Le
  débit proposé par Orion reste visible comme émission offerte. Le client
  attend le résumé pendant au plus 1 s, avec retransmissions de FINISH
  espacées d’au moins 250 ms, aux délais de lecture socket près. Les octets
  proposés ne sont jamais reportés comme reçus.

## Coûts et validation

Le service attend la disponibilité des sockets et l’arrêt, avec une échéance
UDP armée uniquement quand une session existe. La boucle DATA ne parcourt
plus les sessions pour les expirer. Le chemin TCP de transfert conserve
les sockets bloquantes, avec une charge utile immuable partagée construite
avant GO. Les récepteurs conservent leur tampon de 1 Mio par flux. Les
compteurs de progression Orion sont publiés par flux au plus toutes les
50 ms pendant le transfert, puis à la fin. Les datagrammes UDP réutilisent
un tampon de la taille du paquet. Ces changements réduisent le travail
attendu, dont deux scrutations nominales de 100 ms au repos. Le nombre de
réveils système et les gains de débit dépendent de la cible et de la charge.

Pour reproduire la qualification fonctionnelle, exécuter les tests Speedtest
d’`aether`, d’`helios-api` et d’`orion-core` avec la feature
`orion-core/certificate-signing` si l’ensemble des modules de tests est
compilé. Les tests de sockets simulent aussi une passerelle v3 et des
trames retardées, dupliquées ou absentes. Pour une comparaison de débit,
exécuter séparément sur la référence et le candidat
`bash scripts/netns-bench.sh --throughput` si iperf3 est disponible sur
le banc de développement. Sur cible, répéter les deux directions TCP avec
la même durée utile, le même nombre de flux, la même version du noyau ou
de WireGuardNT, le même matériel et au moins cinq répétitions alternées.
Consigner débit reçu, CPU, tailles, pertes, délais de préparation et watts
au repos. Le Speedtest peut servir de charge locale avec les outils de
[profilage](../development/profiling.md). Une comparaison avec le relais
complet demande un hôte récepteur distinct.

Les tests en boucle locale établissent le comportement du protocole. Les
mesures sur Linux physique et WireGuardNT restent nécessaires pour qualifier
les performances et l’énergie du produit.
