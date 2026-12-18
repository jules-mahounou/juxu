# Calibration — ne pas être un criard alarmiste

Une liste brute de CVE n'est pas du renseignement. `juxuobs/severity.py` traduit
chaque CVE en un **verdict** honnête, et le tri suit ce verdict partout
(`hits`, `host`, `risk`, `disclose`).

## Le verdict (EPSS d'abord, pas CVSS)

- **CVSS** = gravité théorique (0–10).
- **EPSS** = probabilité réelle d'exploitation à 30 jours.
- **KEV** = exploitée en ce moment dans la nature.

Rangs, du plus urgent au plus bas :

| Rang | Étiquette | Condition |
|------|-----------|-----------|
| 4 | CRITIQUE — activement exploitée (KEV) | `kev` |
| 3 | ÉLEVÉ — exploitation probable | `EPSS ≥ 50%` |
| 2 | MOYEN — exploitation plausible | `EPSS ≥ 10%` |
| 1 | FAIBLE | reste |
| 0 | **BRUIT probable** | `CVSS ≥ 7` mais `EPSS` minuscule |

Le rang 0 est volontairement **sous** « faible » : un CVSS élevé avec un EPSS
minuscule est le piège classique (souvent un faux positif de détection de
version). `risk` ne remonte en Priorité 1 que KEV **ou** EPSS ≥ 50 %.

## Le caveat rétroportage

Une CVE déduite d'une bannière n'est **jamais** une certitude : Debian/Ubuntu
rétroportent le correctif sans changer le numéro de version. Toute CVE issue
d'une version porte donc `CVE_CAVEAT` et le mot **potentiel** — jamais
« vous êtes vulnérable ».

## Confiance des fuites GitHub

`juxuobs/leaks.py` note chaque occurrence `eleve / moyen / faible` par la forme
(préfixes AKIA/ghp_/sk_live_, clé privée, JWT, entropie) et le contexte
(chemins exemple/test/doc, valeurs placeholder) — **sans jamais utiliser la
clé**. Seules `eleve`/`moyen` remontent dans `risk`, `disclose` et le dashboard.
