# Module `tls` — hygiène des certificats

**Rôle.** Détecter, à l'échelle du pays, exactement la panne de ton serveur
`gestock` : certificats **expirés**, **bientôt expirés**, **auto-signés**, ou
émis pour un autre domaine.

**Méthode.** Pour chaque domaine `.bj` qui répond en HTTPS, un **handshake TLS**
sur le port 443, puis lecture du certificat présenté (date d'expiration,
émetteur) ou du motif d'invalidité renvoyé par la vérification.

> **⚠ Le seul module qui ouvre une connexion vers la cible.** Un handshake TLS,
> c'est exactement ce que fait un navigateur quand on visite un site : léger et
> considéré comme normal. Mais c'est un **contact réel**, pas de la lecture de
> catalogue. À utiliser de façon responsable. Tous les autres modules sont
> purement passifs.

**Table.** `tls_certs(host, valid, days_left, not_after, issuer, problem,
checked_at)`.

**Commande.** `juxu tls`

**Opt-in dans le daemon.** Parce qu'il n'est pas passif, ce module **n'est pas
lancé par le daemon par défaut**. Pour l'inclure dans le service de fond :
`juxu daemon --with-tls`. Sinon, l'observatoire reste strictement passif.
