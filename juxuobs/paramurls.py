"""
Module paramurls — URLs a parametres (candidats d'injection) via Wayback Machine.

L'API CDX de web.archive.org a deja archive des millions d'URLs du web. On en
extrait celles qui portent un '?parametre=' : ce sont des CANDIDATS (SQLi/XSS),
pas des failles. 100 % passif : on lit l'archive, on ne touche JAMAIS le site
cible, on n'envoie aucune charge, on ne teste aucune injection.

Un candidat = "un parametre a surveiller", a signaler au proprietaire. La
confirmation d'une faille (envoi d'une charge) serait du contact ACTIF et n'est
PAS faite ici.
"""

from urllib.parse import urlparse, parse_qs

from .core import db, log, http_json

# url=DOMAINE/*  -> toutes les pages archivees du domaine ; on filtre cote client.
CDX = ("http://web.archive.org/cdx/search/cdx?url={}/*"
       "&output=json&fl=original&collapse=urlkey&limit=5000")


def collect(c, limit_domains=80, per_domain=200):
    """Recupere les URLs a parametres des domaines pas encore traites."""
    doms = [r[0] for r in c.execute(
        "SELECT name FROM domains WHERE name NOT IN "
        "(SELECT DISTINCT domain FROM param_urls) ORDER BY name")]
    doms = doms[:limit_domains]
    if not doms:
        log("[paramurls] rien a collecter.")
        return 0
    log(f"[paramurls] Wayback pour {len(doms)} domaines...")
    total = 0
    for dom in doms:
        try:
            rows = http_json(CDX.format(dom), timeout=30, retries=1)
        except Exception:
            continue  # archive indispo : on retentera a la prochaine passe
        kept = 0
        # rows[0] est l'entete ["original"] quand il y a des resultats
        for r in (rows[1:] if rows and rows[0] == ["original"] else rows):
            url = r[0] if isinstance(r, list) else r
            q = urlparse(url).query
            if not q:
                continue
            params = ",".join(sorted(parse_qs(q).keys()))
            if not params:
                continue
            c.execute("INSERT OR IGNORE INTO param_urls VALUES(?,?,?,datetime('now'))",
                      (url, dom, params))
            kept += 1
            if kept >= per_domain:
                break
        total += kept
        c.commit()
    log(f"[paramurls] {total} URLs a parametres archivees (candidats, non testes).")
    return total
