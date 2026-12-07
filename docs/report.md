# Module `report` — restitution

**Rôle.** Lire ce que l'observatoire a récolté et le rendre exploitable.

**Commandes.**
- `juxu stats` — résumé chiffré (IP, domaines, CVE, certificats, fuites).
- `juxu status` — pareil, avec l'état du daemon (actif / au repos).
- `juxu hits` — les services trouvés, **triés par gravité** (KEV puis CVSS).
  Filtres : `--port 53`, `--vuln`, `--search openssh`.
- `juxu host <ip>` — le détail d'une IP : ports, logiciels, hostnames, et la
  **liste des CVE** triées par gravité (KEV d'abord, avec CVSS/EPSS si `juxu cve`
  a été lancé).
- `juxu risk` — la **liste priorisée** à l'échelle du pays :
  1. vulnérabilités activement exploitées (KEV) ;
  2. certificats invalides / expirés ;
  3. domaines usurpables (mail sans SPF/DMARC) ;
  4. fuites de secrets GitHub.
- `juxu report` — génère `report.html`, un tableau de bord autonome à ouvrir
  dans un navigateur (aucune dépendance, aucun script externe).

**Légal.** Ne fait que lire la base locale.
