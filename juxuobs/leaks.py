"""
Module leaks — fuites de secrets .bj dans le code public de GitHub.

C'est ton intuition : des developpeurs poussent par erreur des .env, des cles,
des mots de passe dans des depots publics. On cherche ceux qui mentionnent des
domaines .bj.

USAGE STRICTEMENT DEFENSIF : permettre a une organisation de decouvrir SA propre
fuite et de la colmater (revoquer la cle, nettoyer l'historique). Ce module
n'exfiltre rien et ne TESTE jamais une cle (utiliser une cle AWS pour voir si
elle est vivante = acces non autorise) : il lit l'extrait public deja indexe par
GitHub et en JUGE la credibilite par la forme, pas par l'usage.

Chaque occurrence recoit un niveau de CONFIANCE :
  - eleve  : forme d'un secret reel detectee dans l'extrait (AKIA..., ghp_...,
             cle privee, JWT...) sans marqueur de placeholder ;
  - moyen  : chaine a forte entropie, ou correspondance sans signature claire ;
  - faible : chemin d'exemple/test/doc, ou valeurs de type placeholder
             (changeme, your_key...). = bruit a ne PAS remonter a un mainteneur.

Les cles GitHub sont gerees par le coffre (`vault`) : plusieurs comptes, bascule
auto si l'une expire ou atteint son quota. Ajoute-les avec `juxu secret add`.
"""

import re
import math
import urllib.parse
import urllib.error
from collections import Counter

from .core import log, http_json, now
from . import vault

# text-match : GitHub renvoie l'EXTRAIT du fichier qui a matche -> on peut juger
# la credibilite sans cloner le depot (toujours passif, lecture d'un index public).
API = "https://api.github.com/search/code?q={}&per_page=20"
ACCEPT = "application/vnd.github.text-match+json"

PATTERNS = [
    ".bj filename:.env",
    ".bj DB_PASSWORD",
    ".bj filename:settings.py",
    '.bj "BEGIN RSA PRIVATE KEY"',
]

# Formes de secrets REELS (prefixes/structures non ambigus).
_SECRET_RE = [
    re.compile(r"AKIA[0-9A-Z]{16}"),                              # AWS access key
    re.compile(r"gh[pousr]_[0-9A-Za-z]{30,}"),                    # token GitHub
    re.compile(r"sk_live_[0-9A-Za-z]{16,}"),                      # Stripe live
    re.compile(r"AIza[0-9A-Za-z_\-]{35}"),                        # Google API
    re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),                  # Slack
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),            # cle privee
    re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),  # JWT
]
# Chemins qui trahissent un exemple / un test / de la doc -> presque toujours faux.
_EXCLUDE_PATH = re.compile(
    r"(^|/)(node_modules|vendor|tests?|spec|fixtures?|examples?|samples?|docs?|"
    r"dist|build)(/|$)|\.(md|lock|dist|min\.js)$|"
    r"\.env\.(example|sample|dist|template|local\.example)$", re.I)
# Valeurs bidon classiques.
_PLACEHOLDER = re.compile(
    r"(change[_-]?me|your[_-]?|example|placeholder|dummy|x{4,}|<[^>]+>|"
    r"secret[_-]?key[_-]?here|password123|test123|votre[_-]?|foobar|s3cr3t)", re.I)


def _entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum((k / n) * math.log2(k / n) for k in Counter(s).values())


def score(path, fragments):
    """Retourne (confidence, reason). Juge sur le chemin + l'extrait, jamais en
    utilisant le secret."""
    p = (path or "").lower()
    if _EXCLUDE_PATH.search(p):
        return "faible", "chemin d'exemple/test/doc (placeholder probable)"
    text = "\n".join(fragments or [])
    if text:
        for rx in _SECRET_RE:
            if rx.search(text):
                if _PLACEHOLDER.search(text):
                    return "moyen", "forme de secret reel mais marqueurs de placeholder"
                return "eleve", "forme de secret reel detectee dans l'extrait"
        for tok in re.findall(r"[A-Za-z0-9+/=_\-]{20,}", text):
            if _entropy(tok) >= 3.8 and not _PLACEHOLDER.search(tok):
                return "moyen", "chaine a forte entropie (candidat secret)"
        if _PLACEHOLDER.search(text):
            return "faible", "valeurs de type placeholder"
        return "moyen", "correspondance sans signature de secret claire"
    return "moyen", "occurrence sans extrait de contenu"


def _frags(item):
    out = []
    for m in item.get("text_matches", []) or []:
        frag = m.get("fragment")
        if frag:
            out.append(frag)
    return out


def _search(q, toks):
    """Essaie chaque cle jusqu'a ce qu'une reponde. Renvoie le JSON ou None."""
    url = API.format(urllib.parse.quote(q))
    for kid, tok in toks:
        headers = {"Authorization": f"Bearer {tok}", "Accept": ACCEPT}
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
    found = hi = 0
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
            conf, reason = score(path, _frags(it))
            cur = c.execute(
                "INSERT OR IGNORE INTO "
                "leaks(url, repo, path, pattern, found_at, confidence, reason) "
                "VALUES(?,?,?,?,?,?,?)", (hu, repo, path, q, now(), conf, reason))
            if cur.rowcount:
                found += 1
                if conf == "eleve":
                    hi += 1
                    log(f"  [!!] fuite CREDIBLE ({conf}) : {repo}/{path} — {reason}")
                else:
                    log(f"  [..] occurrence ({conf}) : {repo}/{path} — {reason}")
    c.commit()
    log(f"[leaks] {found} nouvelle(s) occurrence(s), dont {hi} credible(s) (confiance eleve).")
    return found
