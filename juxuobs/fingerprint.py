"""
Module fingerprint — empreinte de version via en-tetes.  CONTACT LEGER.

Un seul GET sur la page d'accueil, puis lecture des en-tetes Server /
X-Powered-By et de la balise <meta name="generator">. Permet de reperer des
technos/versions anciennes (a croiser ensuite avec les CVE connues). Aucune
charge envoyee. Soumis au disjoncteur 'contact leger' (desactive par defaut).
"""

import re

from .core import db, log, http_probe, lc_todo, lc_mark

_GEN = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)


def scan(c, limit=100):
    doms = lc_todo(c, "fingerprint", limit)
    if not doms:
        log("[fingerprint] rien a verifier.")
        return 0
    log(f"[fingerprint] CONTACT LEGER : {len(doms)} domaines...")
    n = 0
    for dom in doms:
        server = powered = generator = ""
        for scheme in ("https", "http"):
            st, h, body = http_probe(f"{scheme}://{dom}/", timeout=10)
            if st is None:
                continue
            server = h.get("server", "")
            powered = h.get("x-powered-by", "")
            m = _GEN.search(body or "")
            generator = m.group(1) if m else ""
            break
        c.execute("INSERT OR REPLACE INTO fingerprints "
                  "VALUES(?,?,?,?,datetime('now'))",
                  (dom, server, powered, generator))
        lc_mark(c, "fingerprint", dom)
        if server or powered or generator:
            n += 1
            log(f"  [i] {dom} : {server} {powered} {generator}".rstrip())
        if n % 20 == 0:
            c.commit()
    c.commit()
    log(f"[fingerprint] {n} empreintes relevees.")
    return n
