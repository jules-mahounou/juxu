# Module `geo` — géolocalisation des hôtes actifs

**Rôle.** Donner des coordonnées (ville, lat/lon, opérateur) aux IP **actives**,
pour les placer sur la carte du tableau de bord.

**Source.** **ip-api.com** (gratuit, sans clé). On n'envoie que les IP déjà
actives (`has_data=1`), par paquets de 100 via l'endpoint batch.

**Table.** `geo(ip, lat, lon, city, org, checked_at)`.

**Commande.** `juxu geo`

**Note.** ip-api gratuit est en HTTP et limité (~15 requêtes batch/min) : le
module temporise entre les paquets. Comme il n'y a que quelques milliers d'IP
actives (pas 150 000), ça reste rapide.

**Légal.** Lecture d'une base de géolocalisation publique. Passif.
