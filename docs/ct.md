# Module `ct` — découverte de domaines par Certificate Transparency

**Rôle.** Trouver les domaines et sous-domaines `.bj` que le balayage d'IP ne
voit pas (serveurs en virtual-host, interfaces oubliées).

**Source.** **crt.sh** — chaque certificat HTTPS jamais émis est publié dans des
journaux publics (Certificate Transparency). On y cherche le suffixe `.bj`.

**Méthode.** Requête `crt.sh?q=%.bj&output=json`, extraction et dédoublonnage des
noms, mémorisation de la date d'expiration vue en CT (`ct_not_after`).

**Table.** `domains(name, source, ct_not_after, ip, first_seen, last_seen)`.

**Commandes.**
```bash
juxu ct                    # tout le .bj
juxu ct --query %.gouv.bj  # seulement l'État
```

**Légal.** Lecture d'un journal public. Aucune connexion aux cibles.

**Note.** `crt.sh` peut être lent sur une requête large comme `%.bj` : c'est
normal, laisse finir.
