"""
Module CVE — gravite des vulnerabilites via CVEDB (Shodan, gratuit, sans cle).

InternetDB nous dit "cette IP a la CVE-XXXX". Mais une liste de CVE ne dit pas
ce qui est URGENT. CVEDB ajoute, pour chaque CVE :
  - CVSS  : la gravite technique (0 a 10) ;
  - EPSS  : la probabilite reelle d'exploitation dans les 30 jours ;
  - KEV   : drapeau "activement exploitee dans la nature" (le vrai signal rouge).
On passe de "3000 services" a "les 12 qui comptent". 100 % passif.
"""

from .core import db, log, http_json, now

CVEDB = "https://cvedb.shodan.io/cve/{}"


def enrich(c, limit=None):
    import json
    # Tous les CVE vus sur les hotes, moins ceux deja enrichis.
    seen = set()
    for (vulns,) in c.execute("SELECT vulns FROM hosts WHERE vulns!='[]'"):
        for cve in json.loads(vulns):
            seen.add(cve)
    done = set(r[0] for r in c.execute("SELECT cve FROM cves"))
    todo = sorted(seen - done)
    if limit:
        todo = todo[:limit]
    if not todo:
        log("[cve] enrichissement a jour.")
        return 0
    log(f"[cve] enrichissement de {len(todo)} CVE via CVEDB...")
    n = kev = 0
    for cve in todo:
        try:
            d = http_json(CVEDB.format(cve), timeout=12, retries=1)
        except Exception:
            continue
        cvss = d.get("cvss_v3") or d.get("cvss") or 0
        epss = d.get("epss") or d.get("ranking_epss") or 0
        is_kev = 1 if d.get("kev") else 0
        c.execute("INSERT OR REPLACE INTO cves VALUES(?,?,?,?,?,?)",
                  (cve, float(cvss or 0), float(epss or 0), is_kev,
                   (d.get("summary") or "")[:300], now()))
        if is_kev:
            kev += 1
            log(f"  [!!] {cve} KEV (exploitee) CVSS={cvss} EPSS={epss}")
        n += 1
        if n % 20 == 0:
            c.commit()
    c.commit()
    log(f"[cve] {n} CVE enrichies, dont {kev} activement exploitees (KEV).")
    return n
