# Module `ipscan` — balayage des IP du Bénin

**Rôle.** Le collecteur d'origine : la carte des IP exposées du Bénin.

**Sources (publiques, passives).**
- **RIPEstat** `country-resource-list` → les préfixes IPv4 attribués au Bénin
  (dérivés du registre AFRINIC).
- **Shodan InternetDB** (`internetdb.shodan.io/<ip>`, gratuit, sans clé) →
  pour chaque IP : ports ouverts, CPE, hostnames, tags, CVE connues.

**Méthode.** Chaque bloc CIDR est déroulé en IP, chaque IP interrogée. La base
SQLite sert aussi de **mémoire de progression** : toute IP traitée (active ou
vide) est notée, donc le scan **reprend après une coupure**.

**Tables.** `ranges(cidr, done)`, `hosts(ip, has_data, ports, cpes, hostnames,
tags, vulns, checked_at)`.

**Commandes.**
```bash
juxu ranges                        # charge les préfixes
juxu scan --cidr 102.214.143.0/24  # un bloc (test)
juxu scan --workers 20             # tout le Bénin, 20 requêtes en //
```

**Légal.** Lecture de catalogues publics. On ne touche aucune machine.
