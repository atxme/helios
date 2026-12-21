# Livraison des installateurs Orion

Les installateurs Orion ont deux chaînes distinctes. Authenticode permet au
chargeur Windows d'identifier l'éditeur interne ; les signatures hybrides
Ed25519 + ML-DSA-65 de l'ADR-002 autorisent le contenu Helios. Une clé de l'une
ne doit jamais servir à l'autre et `helios-publisher` ne manipule aucun
certificat X.509.

| Repère | Accès direct |
| --- | --- |
| Installation | [WireGuardNT](#dépendance-wireguardnt) · [Association .orion et icône](#association-orion-et-icône-de-document) |
| Signature | [Autorité Authenticode](#autorité-interne-authenticode) · [Build et horodatage](#build-et-horodatage-obligatoires) · [Station privée](#fabrication-et-signature-sur-la-station-privée) |
| Déploiement | [Amorçage circulaire](#amorçage-circulaire) · [Privilèges des paquets](#privilèges-des-paquets) |

## Dépendance WireGuardNT

`defguard_wireguard_rs` 0.12 ouvre, sur Windows x86-64,
`resources-windows/binaries/wireguard-amd64.dll` relativement au répertoire
courant. Sur ARM64 il ouvre `wireguard-arm64.dll`. Ces noms viennent de sa
source ; ils ne sont pas une convention inventée par le bundle Orion.

Le build Windows prépare automatiquement les ressources avant de compiler
Orion. Pour préparer les DLL sans compiler le client, utiliser :

```sh
cargo xtask orion-deps
```

La commande télécharge l'archive officielle WireGuardNT 1.1, refuse plus de
16 Mio, vérifie son SHA-256 épinglé, puis extrait les deux DLL et la licence
dans `resources-windows/`. Ce répertoire et l'archive en cache restent hors Git.
La configuration Tauri Windows exécute aussi cette commande avant le build et
place le répertoire sous `bundle.resources`.

## Association `.orion` et icône de document

Les profils clients portent l'extension `.orion` — `.orionprofile` jusqu'en
août 2026. Les documents déjà écrits restent **lus** : `ORION_SUFFIXES` de
`orion-core` accepte les deux suffixes, et le filtre du double-clic aussi.
Seul l'enregistrement système change : l'installateur ne déclare plus que
`.orion`, donc un double-clic sur un ancien fichier ne démarre plus Orion. Le
glisser sur le bouton *Importer* fonctionne toujours, et le renommer suffit.

Le gabarit WiX de Tauri écrit un ProgID **annoncé sans icône**, ce qui fait
retomber Windows sur celle de l'exécutable : un profil s'affichait alors avec
l'icône de l'application qui l'ouvre. `bundle.fileAssociations` n'a pas de champ
d'icône, d'où le fragment `windows/orion-profile-icon.wxs`, référencé par
`wix.fragmentPaths` et `wix.componentRefs`. Il pose deux valeurs sous
`HKLM\Software\Classes\Orion.orion` : le nom affiché dans la colonne *Type* de
l'Explorateur, et un `DefaultIcon` visant `orion-profile.ico`, livrée en
ressource à côté de `orion.exe`.

L'identifiant `Orion.orion` est celui que le gabarit fabrique à partir de
`productName` et de l'extension déclarée. Le couplage est **testé**
(`windows_bundle_gives_orion_profiles_their_own_icon`) : renommer le produit ou
l'extension sans suivre cette clé produirait un installateur qui se construit,
s'installe, et affiche la mauvaise icône.

**Limite connue.** Cela ne vaut que pour le MSI. Le paquet NSIS
(`cargo xtask orion-msi --with-nsis`) écrit sa propre association avec l'icône
de l'exécutable ; le MSI est le format livré.

## Autorité interne Authenticode

Créer l'autorité dans un emplacement protégé hors du dépôt :

```sh
bash scripts/orion-internal-ca.sh /media/coffre/autorite-orion
```

La recette OpenSSL produit :

- `authority-offline/orion-root-ca.key`, qui reste hors ligne ;
- `authority-offline/orion-root-ca.cer`, seule racine à distribuer ;
- `signing-station/orion-code-signing.pfx`, importé uniquement sur le poste de
  signature Windows.

L'import de la racine sur chaque poste client est une opération
d'administration hors bande :

```powershell
Import-Certificate -FilePath .\orion-root-ca.cer -CertStoreLocation Cert:\LocalMachine\Root
```

L'import du PFX se fait dans `Cert:\CurrentUser\My` sur le poste de signature.
Son empreinte SHA-1 publique alimente `ORION_SIGNING_CERT_SHA1`.

Depuis une console PowerShell ouverte sous le compte Windows dédié au runner :

```powershell
.\scripts\setup-orion-signing.ps1 `
  -PfxPath C:\transfert\orion-code-signing.pfx `
  -RootCertificatePath C:\transfert\orion-root-ca.cer `
  -ExpectedThumbprint EMPREINTE_SHA1_SANS_SEPARATEURS
```

Le script demande le mot de passe sans l'écrire dans la ligne de commande,
contrôle l'empreinte, l'EKU Code Signing et l'expiration, puis importe la clé
sans la rendre exportable. Il approuve la racine pour le seul compte de
signature et configure l'horodateur RFC 3161 utilisé dans l'exemple officiel
de SignTool. La copie de transfert du PFX est supprimée manuellement après le
premier build vérifié ; la racine privée reste dans `authority-offline`.

## Build et horodatage obligatoires

Le fichier `tauri.windows.conf.json` force tous les artefacts Windows produits
par Tauri à passer par `windows/sign-orion.ps1`. Ce script refuse de signer si
l'empreinte du certificat ou l'URL RFC 3161 manque, appelle `signtool` avec
`/fd SHA256 /tr … /td SHA256`, puis vérifie avec `/pa /tw`.

```powershell
$env:ORION_SIGNING_CERT_SHA1 = "EMPREINTE_SHA1_SANS_SEPARATEURS"
$env:ORION_TIMESTAMP_URL = "http://timestamp.digicert.com"
npm run tauri build --prefix apps/orion -- --features wireguard
```

Le serveur d'horodatage doit être disponible pendant le build. Une signature
sans jeton temporel n'est pas une release : après expiration du certificat,
Windows ne pourrait plus établir que le binaire avait été signé pendant sa
période de validité.

## Fabrication et signature sur la station privée

Le dépôt public ne sélectionne que des runners GitHub hébergés. Pour automatiser
le MSI, installer [le workflow fourni](../../.github/orion-signing.yml.example)
sous `.github/workflows/orion-signing.yml` dans un miroir privé de livraison
destiné aux seules révisions approuvées. Le workflow vérifie la visibilité privée,
et accepte les tags de release ou un déclenchement manuel sur `main`.

Avant d’enregistrer la station, limiter l’accès au miroir aux opérateurs,
désactiver les forks, protéger `main` et les tags `v*`, et configurer
l’environnement `orion-signing` avec des références éligibles explicites, une
approbation indépendante et l’interdiction d’auto-approbation. Ne pas rattacher la
station au dépôt public. Utiliser un groupe réservé au miroir et à ce workflow
si l’offre GitHub le permet. Sans protections équivalentes, jouer le build
depuis une console sur une station privée, sur la révision vérifiée.

La station Windows utilise un compte dédié et la clé Authenticode non exportable.
Ne pas charger de contributions externes ou de caches partagés dans cet
environnement. Installer les outils à partir de sources vérifiées et restreindre
les sorties réseau au nécessaire. Fournir l’empreinte du certificat,
l’horodateur et le trousseau public d’éditeur en dehors du code. Pour un build
manuel, renseigner `ORION_SIGNING_CERT_SHA1`, `ORION_TIMESTAMP_URL` et
`HELIOS_PUBLISHER_KEYRING_PATH`, puis appeler `cargo xtask orion-msi`. Après
le build, exiger une signature `Valid`, le certificat attendu et un
horodatage, puis calculer les empreintes des MSI avant transfert. Le workflow
privé reprend ces contrôles pour les MSI qu’il produit.

Le chemin `cargo xtask orion-msi --unsigned` reste disponible uniquement pour
les essais locaux. Aucun artefact empruntant ce chemin n'est publié par la
release.

## Amorçage circulaire

Le premier installateur ne peut pas installer la racine qui doit déjà le rendre
digne de confiance. La racine `orion-root-ca.cer` est donc provisionnée avant
le premier lancement, par stratégie de groupe, gestion de parc ou commande
d'administration explicitement exécutée. L'installateur Orion ne modifie jamais
le magasin `Root`.

Ce même ordre vaut pour une machine neuve restaurée : racine hors bande, puis
vérification Authenticode, puis installation. Un certificat public EV pourrait
supprimer ce bootstrap interne et améliorer la réputation SmartScreen ; cette
décision de coût reste hors de ce lot.

## Privilèges des paquets

Sous Windows, depuis F11, le manifeste de `orion.exe` demande `asInvoker` : la
fenêtre n'est pas élevée. Le plan de données est confié à `orion.exe --engine`,
que l'IHM lance par `ShellExecuteExW` `runas` ; l'UAC apparaît donc une fois, au
lancement, et un refus s'affiche comme « Orion a besoin de l'autorisation
administrateur pour monter le tunnel. ». Le paquet NSIS fixe
`installMode: perMachine` ; le MSI de Tauri s'installe pour la machine par défaut,
ce qui n'est pas constaté dans le dépôt (**à valider en recette**). En release, l'IHM
(avant l'UAC) puis le moteur refusent de démarrer si l'exécutable, une DLL, son
dossier ou le parent de ce dossier sont modifiables par un compte non
administrateur, ou si le dossier ou l'exécutable est atteint par un point
d'analyse (code de sortie 4, « Orion est installé dans un dossier modifiable sans
droits administrateur : démarrage refusé. ») ; un ancêtre au-delà du parent n'est
pas contrôlé. La mise à jour passe par l'arrêt complet d'Orion. Le coffre vit sous
`%ProgramData%\helios\orion\<SID>` (ADR-006 §7). Rien de cela n'a été observé
sous Windows : voir MANUAL-TESTING, « Séparation des privilèges (F11) ».
Sous Linux, le `postinst` du paquet `.deb` pose seulement
`cap_net_admin=ep` sur `/usr/bin/orion`; `libcap2-bin` est une dépendance du
paquet. La recette cible doit vérifier le tunnel réel, les routes et le
lancement WebKitGTK après installation.
