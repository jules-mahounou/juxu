# Coffre à clés (`vault`) et onglet « Secrets »

**Rôle.** Gérer plusieurs clés API (GitHub, Shodan…), de plusieurs comptes, avec
**bascule automatique** : si une clé est expirée ou a atteint son quota, juxu
passe à la suivante.

**Où sont les clés.** Dans `secrets.json`, à côté du code, **jamais versionné**
(ignoré par git) et en lecture propriétaire seul. Elles ne quittent pas la
machine ; le dashboard ne les affiche que **masquées** (`ghp_…5678`).

## En ligne de commande

```bash
juxu secret add --label "compte perso" --token ghp_xxx   # service github par défaut
juxu secret add --service shodan --label "labo" --token xxxx
juxu secret list                                          # masquées, avec statut
juxu secret rm 509abfd6                                   # par id (vu dans list)
```

## Dans le dashboard

Onglet **« Clés / secrets »** : la liste (masquée, avec statut), un formulaire
pour ajouter une clé, un bouton pour en supprimer. L'ajout passe par le serveur
local (127.0.0.1) et écrit dans `secrets.json`.

## Bascule automatique

Quand un module (ex. `leaks`) a besoin d'une clé GitHub, il essaie les clés **une
par une** :
- clé qui répond → marquée `ok` ;
- `401` → marquée `expiree/invalide`, on passe à la suivante ;
- `403`/`429` (quota) → marquée `quota atteint`, on passe à la suivante.

La variable d'environnement (`GITHUB_TOKEN`) reste prise en compte **en dernier
recours**, après les clés du coffre.
