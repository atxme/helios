# Campagne d'audit de la gateway

Deux scripts de `scripts/audit/` produisent des relevés. Aucun ne corrige.

## Sur la gateway

```sh
sudo bash gateway-audit.sh --install        # une fois : paquets d'audit
sudo bash gateway-audit.sh --aide-baseline  # une fois : référence d'intégrité
sudo bash gateway-audit.sh                  # à chaque campagne
sudo bash gateway-audit.sh --syscalls       # avant de restreindre heliosd
```

`--install` ajoute des paquets à l'hôte ; `aide-common`, `rkhunter` et
`chkrootkit` peuvent activer leurs propres tâches périodiques. La référence AIDE
décrit l'état du jour : elle détecte les changements ultérieurs, pas une
compromission antérieure.

`summary.tsv` donne le code de sortie de chaque étape et les étapes sautées.
Un code non nul signale souvent des constats, pas une panne.

## Depuis un poste opérateur

```sh
bash scripts/audit/network-audit.sh <adresse> [nom:port:adresse ...]
```

`nmap` n'est utilisé que s'il est installé. Le résultat dépend du réseau depuis
lequel le poste atteint la gateway.

## Hors campagne

- OpenVAS/Greenbone : demande sa propre machine ; à ne pas installer sur la
  gateway.
- `tcpdump` : à la demande, pour valider un flux précis.
- Unités, noyau et TPM réels ne se valident que sur cible.

## Conservation

Les relevés décrivent tout l'hôte. Ils restent privés et ne sont jamais versés
au dépôt.
