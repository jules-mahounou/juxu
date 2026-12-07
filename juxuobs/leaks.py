"""
Module leaks — fuites de secrets .bj dans le code public de GitHub.

C'est ton intuition : des developpeurs poussent par erreur des fichiers .env,
des cles, des mots de passe dans des depots publics. On cherche ceux qui
mentionnent des domaines .bj.

USAGE STRICTEMENT DEFENSIF : permettre a une organisation de decouvrir SA propre
fuite et de la colmater (revoquer la cle, nettoyer l'historique). Ce module
n'exfiltre rien : il ne liste que l'URL publique du fichier deja expose.

Necessite un jeton GitHub (la recherche de code l'exige), lu dans la variable
d'environnement GITHUB_TOKEN. Sans jeton, le module s'abstient proprement.
"""

import os

from .core import db, log, http_json, now

API = "https://api.github.com/search/code?q={}&per_page=20"

# Motifs de recherche (qualifieurs GitHub). On reste sur les fichiers de config.
PATTERNS = [
    ".bj filename:.env",
    ".bj DB_PASSWORD",
    ".bj filename:settings.py",
]


def hunt(c, extra_query=None):
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        log("[leaks] GITHUB_TOKEN absent — module ignore. "
            "Cree un jeton (scope public_repo) et exporte GITHUB_TOKEN pour l'activer.")
        return 0
    headers = {"Authorization": f"Bearer {token}",
               "Accept": "application/vnd.github+json"}
    queries = list(PATTERNS) + ([extra_query] if extra_query else [])
    found = 0
    for q in queries:
        import urllib.parse
        url = API.format(urllib.parse.quote(q))
        try:
            d = http_json(url, headers=headers, timeout=20, retries=1)
        except Exception as e:
            log(f"[leaks] echec recherche '{q}': {e}")
            continue
        for it in d.get("items", []):
            repo = it.get("repository", {}).get("full_name", "?")
            path = it.get("path", "?")
            hu = it.get("html_url", "")
            if not hu:
                continue
            cur = c.execute("INSERT OR IGNORE INTO leaks VALUES(?,?,?,?,?)",
                            (hu, repo, path, q, now()))
            if cur.rowcount:
                found += 1
                log(f"  [!!] fuite possible : {repo}/{path}")
    c.commit()
    log(f"[leaks] {found} nouvelle(s) occurrence(s) enregistree(s).")
    return found
