# `juxu disclose <domaine|IP>` — le rapport pour un mainteneur

Produit un rapport **factuel et défendable** destiné à prévenir un responsable
(divulgation responsable). Principe : on ne rapporte que ce qu'on a **observé**,
avec sa **source publique** et sa **date** ; tout ce qui est déduit est marqué
`[POTENTIEL]` et renvoyé à un test autorisé.

```
juxu disclose exemple.bj
juxu disclose 41.x.x.x
```

Deux sections :

- **`[FAIT]`** — vérifiable par le mainteneur lui-même : ports ouverts (Shodan
  InternetDB, daté), base de données exposée, SPF/DMARC manquants (DNS), cert TLS
  invalide/expiré, listing ouvert, fichier sensible, secret crédible sur GitHub.
- **`[POTENTIEL]`** — une inférence, jamais une accusation : une CVE déduite de
  la version annoncée (un correctif rétroporté peut déjà couvrir la faille), ou
  une URL à paramètres (simple candidat à l'injection). **Aucune** de ces lignes
  n'est confirmée ; la confirmation exige un **test actif sous mandat écrit**.

Pourquoi c'est important : un outil qui crie au loup brûle sa crédibilité. En
n'affirmant que l'observable public et en renvoyant le reste au mandat, le
rapport reste vrai, légalement propre, et ouvre naturellement la conversation
qui mène au mandat.
