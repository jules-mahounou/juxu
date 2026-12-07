"""
Module leaks — fuites de secrets .bj dans le code public de GitHub.

C'est ton intuition : des developpeurs poussent par erreur des fichiers .env,
des cles, des mots de passe dans des depots publics. On cherche ceux qui
mentionnent des domaines .bj.

USAGE STRICTEMENT DEFENSIF : permettre a une organisation de decouvrir SA propre
fuite et de la colmater (revoquer la cle, nettoyer l'historique). Ce module
n'exfiltre rien : il ne liste que l'URL publique du fichier deja expose.

Les cles GitHub sont gerees par le coffre (`vault`) : plusieurs comptes
possibles, avec bascule automatique si l'une expire ou atteint son quota.
Ajoute-les avec `juxu secret add` ou l'onglet du dashboard.
"""

import urllib.parse
import urllib.error

from .core import log, http_json, now
from . import vault

API = "https://api.github.com/search/code?q={}&per_page=20"

PATTERNS = [
    ".bj filename:.env",
    ".bj DB_PASSWORD",
    ".bj filename:settings.py",
]


def _search(q, toks):
    """Essaie chaque cle jusqu'a ce qu'une reponde. Renvoie le JSON ou None."""
    url = API.format(urllib.parse.quote(q))
    for kid, tok in toks:
        headers = {"Authorization": f"Bearer {tok}",
                   "Accept": "application/vnd.github+json"}
        try:
            d = http_json(url, headers=headers, timeout=20, retries=0)
            vault.mark("github", kid, "ok")
            return d
        except urllib.error.HTTPError as e:
            if e.code == 401:
                vault.mark("github", kid, "expiree/invalide")
                log("[leaks] une cle est expiree/invalide -> bascule sur la suivante.")
                continue
            if e.code in (403, 429):
                vault.mark("github", kid, "quota atteint")
                log("[leaks] une cle a atteint son quota -> bascule sur la suivante.")
                continue
            raise
        except Exception as e:
            log(f"[leaks] erreur reseau sur une cle: {e}")
            continue
    return None


def hunt(c, extra_query=None):
    toks = vault.tokens("github")
    if not toks:
        log("[leaks] aucune cle GitHub. Ajoute-en une : "
            "'juxu secret add --label perso --token ghp_...' ou via l'onglet du dashboard.")
        return 0
    queries = list(PATTERNS) + ([extra_query] if extra_query else [])
    found = 0
    for q in queries:
        d = _search(q, toks)
        if d is None:
            log("[leaks] aucune cle valide pour l'instant — recherche interrompue.")
            break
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
