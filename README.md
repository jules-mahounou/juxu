# juxu

**Observatoire (passif) de la surface d'attaque exposée du Bénin.**

juxu lit des catalogues publics pour dresser, à l'échelle du pays, la carte de
ce qui est exposé sur Internet — services, ports ouverts, vulnérabilités,
certificats pourris, domaines usurpables, secrets fuités — **sans jamais toucher
une machine**. C'est l'outil que bâtirait un CERT national, en open source.

Il fonctionne comme [`wood`](https://github.com/jules-mahounou/wood) : un
collecteur autonome, qui tourne en arrière-plan et remplit sa propre base.

## Les modules

| Module | Ce qu'il fait | Source | Doc |
|--------|---------------|--------|-----|
| `ipscan` | ports/CVE par IP du Bénin | RIPEstat + Shodan InternetDB | [doc](docs/ipscan.md) |
| `ct` | découverte des domaines `.bj` | crt.sh (Certificate Transparency) | [doc](docs/ct.md) |
| `dnsx` | posture email (MX/SPF/DMARC) | DNS-over-HTTPS | [doc](docs/dns-email.md) |
| `tls` | hygiène des certificats | handshake TLS ⚠ | [doc](docs/tls.md) |
| `cve` | gravité CVSS/EPSS/KEV | Shodan CVEDB | [doc](docs/cve.md) |
| `geo` | géolocalise les hôtes actifs | ip-api.com | [doc](docs/geo.md) |
| `leaks` | secrets `.bj` sur GitHub (défensif) | API GitHub (jeton) | [doc](docs/leaks.md) |
| `report` | stats, risk, rapport HTML | base locale | [doc](docs/report.md) |
| `serve` | tableau de bord de veille en direct | base locale | [doc](docs/serve.md) |
| `vault` | coffre à clés API (multi-comptes, bascule auto) | `secrets.json` | [doc](docs/secrets.md) |

> **Cadre légal.** Tout est **passif** : lecture de catalogues publics, aucun
> contact avec les cibles — **sauf le module `tls`**, qui ouvre un handshake HTTPS
> (comme un navigateur). Pour cette raison, **le daemon ne lance PAS `tls` par
> défaut** : l'observatoire est strictement passif. Tu l'actives à la main avec
> `juxu tls`, ou pour le service avec `juxu daemon --with-tls`.
> La ligne rouge reste d'agir sur une IP trouvée (s'y connecter pour tester une
> faille, brute-force…) sans autorisation. Le module `leaks` est à usage
> strictement défensif (voir sa doc).

## Prérequis

Python 3 seulement. **Aucune dépendance externe** (le code n'utilise que la
bibliothèque standard). Les installeurs ajoutent la commande `juxu` via `pip`.

## La commande `juxu`

```bash
# Découverte & collecte
juxu ranges                 # préfixes IPv4 du Bénin
juxu scan --workers 20      # ports/CVE par IP
juxu ct                     # domaines .bj (crt.sh)
juxu email                  # posture MX/SPF/DMARC
juxu tls                    # hygiène des certificats
juxu cve                    # gravité des CVE (CVSS/EPSS/KEV)
juxu leaks                  # fuites GitHub (nécessite une clé — voir secret)

# Clés API (GitHub, Shodan...) : multi-comptes, bascule auto si une expire
juxu secret add --label perso --token ghp_xxx
juxu secret list
juxu secret rm <id>

# Restitution
juxu status                 # état du daemon + résumé
juxu stats
juxu hits --vuln            # services vulnérables, triés par gravité
juxu host 102.214.143.14    # détail d'une IP : ports + liste des CVE + geo
juxu risk                   # la liste priorisée (KEV ou EPSS élevé d'abord)
juxu disclose exemple.bj    # rapport factuel pour un mainteneur (faits sourcés + [POTENTIEL])
juxu report                 # génère report.html (statique)
juxu serve                  # tableau de bord de veille en direct (http://127.0.0.1:48723)

# Divers
juxu watch                  # journal en direct
juxu upgrade                # git pull
```

> Sans rien installer, tout marche aussi avec `python -m juxuobs <commande>`.

## Installation en arrière-plan

Le mode `daemon` enchaîne tous les modules passifs en boucle et refait une passe
chaque semaine. Un installeur par plateforme.

### Windows
```powershell
.\install_windows.ps1
```
Demande les droits admin (UAC), installe la commande `juxu` et une tâche
planifiée qui lance le daemon au démarrage de session.
- Vérifier : `juxu status` · Arrêt : `Unregister-ScheduledTask -TaskName juxu -Confirm:$false`
- Vrai service sans session : voir [NSSM](https://nssm.cc/).

### Serveur Linux
```bash
chmod +x install_linux.sh && ./install_linux.sh
```
Service **systemd**. Suivi : `journalctl -u juxu -f` · Arrêt : `sudo systemctl disable --now juxu`

### Termux (Android)
```bash
chmod +x install_termux.sh && ./install_termux.sh
```
Démarrage via **Termux:Boot** (à installer depuis F-Droid) + `termux-wake-lock`.

## Données

- `juxu.db` — base SQLite (toutes les tables des modules).
- `juxu.log` — journal (à côté du code).
- `report.html` — tableau de bord généré par `juxu report`.

## Limites connues

- InternetDB est un **instantané hebdomadaire**, moins détaillé qu'un Shodan
  payant (CPE, pas la bannière/version fine).
- Couverture bornée au **passif** : on ne scanne pas activement (masscan/nmap),
  ce serait illégal hors autorisation. Le plafond de complétude est volontaire.
- IPv4 pour le balayage d'IP ; l'IPv6 et les AS restent des pistes d'extension.
