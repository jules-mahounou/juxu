# `juxu disclose <domaine|IP>` — le rapport pour un mainteneur

Produit un rapport **factuel et défendable** destiné à prévenir un responsable
(divulgation responsable). Principe : on ne rapporte que ce qu'on a **observé**,
avec sa **source publique** et sa **date** ; tout ce qui est déduit est marqué
`[POTENTIEL]` et renvoyé à un test autorisé.

```
juxu disclose exemple.bj
juxu disclose 41.x.x.x
```

Trois niveaux, par solidité décroissante :

- **`[FAIT]`** — vérifiable **à l'identique** par le mainteneur, indépendant du
  point de vue : SPF/DMARC manquants (DNS), cert TLS invalide/expiré, listing
  ouvert, fichier sensible, secret crédible sur GitHub, existence du domaine.
- **`[OBSERVÉ]`** — signalé par un **catalogue tiers** (Shodan InternetDB), avec
  sa **date** : ports ouverts, base de données signalée exposée, bannières de
  version. Un catalogue voit la cible depuis *ses* scanners, à *sa* date : un
  port « ouvert » peut être filtré depuis ailleurs ou avoir changé — donc
  « à confirmer », jamais un état courant garanti.
- **`[POTENTIEL]`** — une inférence, jamais une accusation : une CVE déduite de
  la version annoncée (un correctif rétroporté peut déjà couvrir la faille), ou
  une URL à paramètres (simple candidat à l'injection).

La confirmation d'un `[OBSERVÉ]` ou d'un `[POTENTIEL]` exige un **test actif
sous mandat écrit** — jamais sans.

Pourquoi c'est important : un outil qui crie au loup brûle sa crédibilité. En
n'affirmant que l'observable public et en renvoyant le reste au mandat, le
rapport reste vrai, légalement propre, et ouvre naturellement la conversation
qui mène au mandat.
