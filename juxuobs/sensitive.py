"""
Module sensitive — fichiers sensibles exposes.  CONTACT LEGER.

GET normaux sur des chemins classiques (.env, .git, dumps SQL...). On ne signale
QUE si le contenu correspond vraiment au fichier (statut 200 + signature) pour
eviter les fausses alertes (pages d'erreur deguisees en 200). Aucune charge
envoyee. Soumis au disjoncteur 'contact leger' (desactive par defaut).
"""

from .core import db, log, http_probe, lc_todo, lc_mark


def _env(b):
    return ("=" in b) and any(k in b for k in
                              ("DB_", "APP_", "SECRET", "API_", "PASSWORD"))


def _gitcfg(b):
    return "[core]" in b.lower()


def _githead(b):
    return b.strip().startswith("ref:")


def _sql(b):
    return any(k in b.upper() for k in ("INSERT INTO", "CREATE TABLE", "DROP TABLE"))


def _phpinfo(b):
    lb = b.lower()
    return ("phpinfo()" in lb) or ("<title>phpinfo()" in lb) or ("php version" in lb)


# chemin -> (type affiche, fonction de validation du contenu)
CHECKS = [
    ("/.env",             "env",       _env),
    ("/.git/config",      "git",       _gitcfg),
    ("/.git/HEAD",        "git",       _githead),
    ("/backup.sql",       "sql-dump",  _sql),
    ("/database.sql",     "sql-dump",  _sql),
    ("/dump.sql",         "sql-dump",  _sql),
    ("/phpinfo.php",      "phpinfo",   _phpinfo),
    ("/wp-config.php.bak", "wp-config", lambda b: "DB_PASSWORD" in b),
]


def scan(c, limit=60):
    doms = lc_todo(c, "sensitive", limit)
    if not doms:
        log("[sensitive] rien a verifier.")
        return 0
    log(f"[sensitive] CONTACT LEGER : {len(doms)} domaines...")
    found = 0
    for dom in doms:
        for scheme in ("https", "http"):
            base = f"{scheme}://{dom}"
            reachable = False
            for path, kind, ok in CHECKS:
                st, _, body = http_probe(base + path, timeout=10)
                if st is None:
                    continue
                reachable = True
                if st == 200 and body and ok(body):
                    url = base + path
                    c.execute("INSERT OR IGNORE INTO sensitive_files "
                              "VALUES(?,?,?,datetime('now'))", (url, dom, kind))
                    found += 1
                    log(f"  [!] expose ({kind}) : {url}")
            if reachable:
                break
        lc_mark(c, "sensitive", dom)
        c.commit()
    log(f"[sensitive] termine, {found} fichiers sensibles exposes.")
    return found
