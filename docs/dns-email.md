# Module `dnsx` — résolution DNS et posture email

**Rôle.** Pour chaque domaine `.bj` découvert, mesurer s'il est **usurpable**
pour du phishing.

**Source.** **DNS-over-HTTPS** (`dns.google`) — aucune dépendance, passe partout
où le HTTPS passe.

**Ce qu'on vérifie.**
- **MX** : le domaine reçoit-il du mail ?
- **SPF** (`v=spf1` en TXT) : déclare-t-il qui a le droit d'envoyer en son nom ?
- **DMARC** (`v=DMARC1` sur `_dmarc.<domaine>`) : impose-t-il une politique ?

Un domaine avec **MX mais sans SPF/DMARC** est trivialement usurpable : n'importe
qui peut envoyer un mail qui semble venir de lui.

**Table.** `email_posture(domain, mx, spf, dmarc, checked_at)` (+ `domains.ip`).

**Commande.** `juxu email`

**Légal.** Requêtes DNS normales. Passif.
