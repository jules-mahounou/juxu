# juxu

Cartographie de la **surface d'attaque exposée du Bénin** : quels services
(SSH, serveurs web, DNS, bases de données…) sont visibles sur l'Internet
béninois, avec quels ports ouverts et quelles vulnérabilités connues.

Fonctionne comme [`wood`](https://github.com/jules-mahounou/wood) : un
collecteur autonome, qui tourne en arrière-plan et remplit sa propre base.

## Comment ça marche

Un pipeline en trois briques, qui ne lit que des **catalogues publics** :

1. **Délimiter le Bénin** — les préfixes IPv4 attribués au pays, via l'API de
   données de **RIPEstat** (dérivée des registres AFRINIC).
2. **Enrichir chaque IP** — l'endpoint gratuit et sans clé **Shodan InternetDB**
   renvoie, par IP, les ports ouverts, les CPE, les hostnames et les CVE connues.
3. **Stocker** — tout va dans **SQLite** (`juxu.db`). La base sert aussi de
   **mémoire de progression** : chaque IP traitée (active *ou* vide) y est notée,
   donc le collecteur reprend là où il s'était arrêté après une coupure.

> **Cadre légal.** juxu est **passif** : il consulte des annuaires que d'autres
> ont constitués, il ne scanne ni ne touche aucune machine. La ligne rouge reste
> d'agir sur une IP trouvée (s'y connecter, tester une faille) sans autorisation.

## Prérequis

Python 3 uniquement. **Aucune dépendance externe** (le code n'utilise que la
bibliothèque standard). Les installeurs ci-dessous ajoutent en plus la commande
`juxu` via `pip install -e .`.

## La commande `juxu`

Une fois installé (voir plus bas), la commande `juxu` est disponible partout :

```bash
juxu ranges                         # 1. plages du Bénin (RIPEstat)
juxu scan --cidr 102.214.143.0/24   # 2. test sur un seul bloc (254 IP)
juxu scan                           #    ... ou tout le Bénin
juxu status                         # 3. état du daemon + résumé
juxu stats                          #    résumé seul
juxu watch                          #    suivre le journal en direct
juxu hits --search openssh          # 4. filtre : tous les OpenSSH exposés
juxu hits --vuln                    # 4bis. ceux avec une CVE connue
juxu hits --port 53                 # 4ter. tous les DNS exposés
juxu upgrade                        # met à jour (git pull)
```

Options utiles de `scan` : `--workers N` (requêtes en parallèle, défaut 10),
`--max N` (s'arrêter après N IP, pour un test), `--cidr` (un seul bloc).
Coupe avec `Ctrl-C` quand tu veux : relance, il reprend.

> Sans rien installer, tout marche aussi avec `python bjscan.py <commande>`.

## Installation en arrière-plan

Le mode `daemon` scanne en continu et refait une passe chaque semaine
(InternetDB se met à jour hebdomadairement). Un installeur par plateforme.

### Windows

```powershell
.\install_windows.ps1
```

Le script **demande lui-même les droits administrateur (UAC)**, puis crée une
tâche planifiée `juxu` qui démarre à l'ouverture de session, tourne sans fenêtre
(`pythonw`) sous ton compte, et se relance si elle tombe.

- État : `Get-ScheduledTask juxu | Get-ScheduledTaskInfo`
- Arrêt : `Unregister-ScheduledTask -TaskName juxu -Confirm:$false`

*Pour un vrai service Windows qui tourne même sans session ouverte, installe
[NSSM](https://nssm.cc/) puis : `nssm install juxu pythonw.exe "C:\chemin\bjscan.py daemon"`.*

### Serveur Linux

```bash
chmod +x install_linux.sh && ./install_linux.sh
```

Crée et active un service **systemd** (`juxu.service`), démarrage auto + relance.

- Suivi : `journalctl -u juxu -f`
- Arrêt : `sudo systemctl disable --now juxu`

### Termux (Android)

```bash
chmod +x install_termux.sh && ./install_termux.sh
```

Installe un script de démarrage pour **Termux:Boot** (à installer depuis F-Droid)
et prend un `termux-wake-lock` pour que le scan ne s'endorme pas.

## Journal et données

- `juxu.log` — le journal (trouvailles et erreurs), à côté du script.
- `juxu.db` — la base SQLite. Interrogeable directement :
  `sqlite3 juxu.db "SELECT ip, ports, vulns FROM hosts WHERE vulns != '[]'"`.

## Limites connues

- InternetDB est un **instantané hebdomadaire** et moins détaillé qu'un Shodan
  payant (pas la bannière/version fine, seulement les CPE). Pour du
  version-level précis : Shodan payant ou Censys.
- IPv4 seulement pour l'instant (RIPEstat renvoie aussi l'IPv6 et les AS du
  Bénin — pistes d'extension).
