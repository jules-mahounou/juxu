"""
Module dirlist — directory listing ("Index of /") expose.  CONTACT LEGER.

Pour chaque domaine resolu, des GET normaux (comme un navigateur) sur quelques
dossiers courants, et on repere les reponses "Index of /" (auto-index laisse
ouvert sur Apache/Nginx). AUCUNE charge envoyee : on ne fait que demander des
pages publiques. Soumis au disjoncteur 'contact leger' (desactive par defaut).
"""

from .core import db, log, http_probe, lc_todo, lc_mark

PATHS = ["/", "/uploads/", "/files/", "/images/", "/backup/", "/data/",
         "/old/", "/download/"]
MARKERS = ("index of /", "<title>index of", "directory listing for")


def _is_listing(body):
    b = (body or "").lower()
    return any(m in b for m in MARKERS)


def scan(c, limit=60):
    doms = lc_todo(c, "dirlist", limit)
    if not doms:
        log("[dirlist] rien a verifier (ou aucun domaine resolu).")
        return 0
    log(f"[dirlist] CONTACT LEGER : {len(doms)} domaines...")
    found = 0
    for dom in doms:
        for scheme in ("https", "http"):
            base = f"{scheme}://{dom}"
            reachable = False
            for p in PATHS:
                st, _, body = http_probe(base + p, timeout=10)
                if st is None:
                    continue
                reachable = True
                if st == 200 and _is_listing(body):
                    url = base + p
                    c.execute("INSERT OR IGNORE INTO dir_listing "
                              "VALUES(?,?,datetime('now'))", (url, dom))
                    found += 1
                    log(f"  [!] listing ouvert : {url}")
            if reachable:
                break  # un schema a repondu : inutile de tester l'autre
        lc_mark(c, "dirlist", dom)
        c.commit()
    log(f"[dirlist] termine, {found} listings ouverts trouves.")
    return found
