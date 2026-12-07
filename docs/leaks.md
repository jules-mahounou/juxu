# Module `leaks` — fuites de secrets `.bj` sur GitHub

**Rôle.** Repérer les `.env`, clés et mots de passe que des développeurs ont
poussés par erreur dans des dépôts **publics**, et qui mentionnent un domaine
`.bj`.

> **Usage strictement défensif.** Le but est qu'une organisation découvre **sa
> propre** fuite et la colmate (révoquer la clé, nettoyer l'historique). Le
> module n'exfiltre rien : il ne mémorise que l'URL publique du fichier déjà
> exposé. S'en servir contre autrui sort du cadre.

**Source.** API de recherche de code GitHub. Elle **exige un jeton** : le module
lit `GITHUB_TOKEN` dans l'environnement et s'abstient proprement s'il est absent.

**Activer.**
```bash
# Jeton GitHub avec le scope "public_repo", puis :
export GITHUB_TOKEN=ghp_xxx        # Linux/Termux
$env:GITHUB_TOKEN="ghp_xxx"        # Windows PowerShell
juxu leaks
juxu leaks --domain exemple.bj     # cibler un domaine précis
```

**Table.** `leaks(url, repo, path, pattern, found_at)`.
