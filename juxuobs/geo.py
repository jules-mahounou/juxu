"""
Module geo — geolocalisation des hotes actifs (pour la carte du dashboard).

Source : ip-api.com (gratuit, sans cle). On n'envoie que les IP DEJA actives
(has_data=1), par paquets de 100 via l'endpoint batch. On recupere ville,
coordonnees et operateur. 100 % passif (lecture d'une base de geolocalisation).

Note : ip-api gratuit est en HTTP et limite a ~15 requetes batch/min ; on
temporise entre les paquets.
"""

import json
import time
import urllib.request

from .core import db, log, UA, now

BATCH = "http://ip-api.com/batch?fields=status,lat,lon,city,org,query"


def _post(ips):
    body = json.dumps(ips).encode()
    req = urllib.request.Request(BATCH, data=body,
                                 headers={"User-Agent": UA,
                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def enrich(c, limit=None):
    ips = [r[0] for r in c.execute(
        "SELECT ip FROM hosts WHERE has_data=1 AND ip NOT IN (SELECT ip FROM geo)")]
    if limit:
        ips = ips[:limit]
    if not ips:
        log("[geo] geolocalisation a jour.")
        return 0
    log(f"[geo] geolocalisation de {len(ips)} hotes actifs...")
    n = 0
    for i in range(0, len(ips), 100):
        chunk = ips[i:i + 100]
        try:
            res = _post(chunk)
        except Exception as e:
            log(f"[geo] echec batch: {e}")
            time.sleep(5)
            continue
        for item in res:
            if item.get("status") != "success":
                continue
            c.execute("INSERT OR REPLACE INTO geo VALUES(?,?,?,?,?,?)",
                      (item.get("query"), item.get("lat"), item.get("lon"),
                       item.get("city", ""), item.get("org", ""), now()))
            n += 1
        c.commit()
        time.sleep(4)  # respecter la limite de ip-api
    log(f"[geo] {n} hotes geolocalises.")
    return n
