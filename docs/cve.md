# Module `cve` — gravité des vulnérabilités

**Rôle.** Transformer une liste brute de CVE en **priorités**. « 3000 services »
→ « les 12 qui comptent vraiment ».

**Source.** **CVEDB** (`cvedb.shodan.io`, gratuit, sans clé, le cousin
d'InternetDB).

**Ce qu'on ajoute à chaque CVE vue sur un hôte.**
- **CVSS** : gravité technique (0 à 10).
- **EPSS** : probabilité réelle d'exploitation dans les 30 jours.
- **KEV** : drapeau « **activement exploitée dans la nature** » — le vrai signal
  rouge, celui qui fait passer une faille avant toutes les autres.

**Table.** `cves(cve, cvss, epss, kev, summary, checked_at)`.

**Commande.** `juxu cve`

Le tri est utilisé par `juxu hits` (par gravité) et `juxu risk` (KEV d'abord).

**Légal.** Lecture d'une base publique. Passif.
