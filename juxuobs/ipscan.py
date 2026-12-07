"""
Module ipscan — le collecteur d'origine.

Brique 1 : RIPEstat donne les prefixes IPv4 du Benin (derives d'AFRINIC).
Brique 2 : Shodan InternetDB (gratuit, sans cle) enrichit chaque IP.
Brique 3 : SQLite stocke le butin ET la progression (reprise apres coupure).
"""

import ipaddress
import urllib.error
from concurrent.futures import ThreadPoolExecutor

from .core import db, log, http_json

RIPE = ("https://stat.ripe.net/data/country-resource-list/"
        "data.json?v4_format=prefix&resource=BJ")
IDB = "https://internetdb.shodan.io/{}"


def fetch_ranges(c):
    pref = http_json(RIPE)["data"]["resources"]["ipv4"]
    for p in pref:
        c.execute("INSERT OR IGNORE INTO ranges(cidr) VALUES(?)", (p,))
    c.commit()
    total = sum(ipaddress.ip_network(p).num_addresses for p in pref)
    log(f"[ip] {len(pref)} prefixes IPv4 du Benin en base (~{total:,} adresses).")
    return pref


def _query(ip):
    """('data',dict) | ('empty',None) | ('later',None). Ne leve jamais."""
    try:
        return "data", http_json(IDB.format(ip), timeout=12, retries=0)
    except urllib.error.HTTPError as e:
        return ("empty", None) if e.code == 404 else ("later", None)
    except Exception:
        return "later", None


def _record(c, ip, status, d):
    if status == "data":
        import json
        c.execute("INSERT OR REPLACE INTO hosts "
                  "VALUES(?,?,?,?,?,?,?,datetime('now'))",
                  (ip, 1, json.dumps(d.get("ports", [])), json.dumps(d.get("cpes", [])),
                   json.dumps(d.get("hostnames", [])), json.dumps(d.get("tags", [])),
                   json.dumps(d.get("vulns", []))))
    elif status == "empty":
        c.execute("INSERT OR REPLACE INTO hosts "
                  "VALUES(?,0,'[]','[]','[]','[]','[]',datetime('now'))", (ip,))


def _chunks(lst, n):
    for i in range(0, len(lst), n):
        yield lst[i:i + n]


def scan(c, cidrs=None, workers=10, limit=None):
    if cidrs is None:
        cidrs = [r[0] for r in c.execute("SELECT cidr FROM ranges WHERE done=0")]
    if not cidrs:
        log("[ip] aucun bloc a traiter — lance 'ranges' d'abord.")
        return
    done_ips = set(r[0] for r in c.execute("SELECT ip FROM hosts"))
    processed = hits = 0
    for cidr in cidrs:
        net = ipaddress.ip_network(cidr)
        pending = [str(ip) for ip in net.hosts() if str(ip) not in done_ips]
        if not pending:
            c.execute("UPDATE ranges SET done=1 WHERE cidr=?", (cidr,)); c.commit()
            continue
        log(f"[ip] bloc {cidr} : {len(pending)} IP a tester")
        had_later = reached = False
        for batch in _chunks(pending, 500):
            # 1) toutes les requetes reseau, SANS toucher a la base (pas de verrou)
            try:
                with ThreadPoolExecutor(max_workers=workers) as ex:
                    results = list(zip(batch, ex.map(_query, batch)))
            except KeyboardInterrupt:
                log("[ip] interrompu — progression sauvegardee."); return
            # 2) ecriture courte : le verrou n'est tenu que le temps des INSERT
            for ip, (status, d) in results:
                if status == "later":
                    had_later = True
                else:
                    _record(c, ip, status, d); done_ips.add(ip)
                    if status == "data":
                        hits += 1
                        v = d.get("vulns", [])
                        log(f"  [+] {ip} ports={d.get('ports')}"
                            + (f" CVE={v[:3]}" if v else ""))
                processed += 1
            c.commit()
            if limit and processed >= limit:
                reached = True; break
        if reached:
            log(f"[ip] limite de {limit} atteinte."); break
        if not had_later:
            c.execute("UPDATE ranges SET done=1 WHERE cidr=?", (cidr,)); c.commit()
    log(f"[ip] passe terminee : {processed} IP traitees, {hits} actives.")
