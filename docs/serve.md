# Module `serve` — tableau de bord de veille en direct

**Rôle.** Un vrai dashboard de veille : carte du Bénin + tuiles + tableaux, qui
se met à jour tout seul tant que le daemon collecte.

**Lancement.**
```bash
juxu serve                 # http://127.0.0.1:48723
juxu serve --port 50001    # autre port
```

- Serveur HTTP en **bibliothèque standard** (zéro dépendance côté Python).
- N'écoute que sur **127.0.0.1** (ta machine seule), sur un **port peu banal**
  (48723 par défaut) pour éviter les collisions avec d'autres services.
- `/` sert la page ; `/api/data` sert l'état courant en JSON.
- La page se rafraîchit toutes les 20 s.

**La carte.** Marqueurs colorés par gravité : rouge = CVE activement exploitée
(KEV), orange = vulnérable, bleu = actif. Clic = détails (IP, ville, opérateur,
ports, CVE).

**Interface.** Dark monochrome, avec une **barre latérale** (Carte, puis les
données, puis la config) — le même langage visuel que l'admin xyd.

**Les tables (Grid.js).** Chaque entrée de la barre latérale ouvre une table
**triable, cherchable et paginée** :
- **Hôtes actifs** — IP, ville, opérateur, ports, un **compteur de CVE** coloré
  (rouge = KEV, orange = vulnérable), niveau de risque. **Clic sur l'IP** →
  panneau de détail avec la **liste complète des CVE** triées par gravité.
- **Domaines .bj** — nom, IP, date d'expiration du certificat vue en CT.
- **Certificats KO**, **Email usurpable**, **Fuites GitHub**, **Clés / secrets**.

**Note.** La page charge Leaflet, les tuiles OpenStreetMap et Grid.js depuis
Internet (côté navigateur) : il faut une connexion pour l'afficher. Les données,
elles, viennent de ta base locale.
