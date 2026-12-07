#!/usr/bin/env python3
"""
juxu / bjscan — cartographie des services exposes du Benin.

Pipeline : RIPEstat (prefixes du Benin) -> Shodan InternetDB (par IP) -> SQLite.
On ne lit que des catalogues publics : c'est passif et legal. La ligne rouge
reste d'agir sur une IP trouvee (s'y connecter, tester une faille) sans
autorisation.

Zero dependance externe (bibliotheque standard de Python 3).
Tourne sur PC, serveur et Termux.
"""

import os, json, time, sqlite3, argparse, ipaddress, threading
import urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor

# --- Emplacements : a cote du script, pour marcher en service/tache ----------
BASE = os.path.dirname(os.path.abspath(__file__))
DB   = os.path.join(BASE, "juxu.db")
LOG  = os.path.join(BASE, "juxu.log")

RIPE = ("https://stat.ripe.net/data/country-resource-list/"
        "data.json?v4_format=prefix&resource=BJ")
IDB  = "https://internetdb.shodan.io/{}"
UA   = "juxu-bjscan/1.0 (+https://github.com/jules-mahounou/juxu)"

RESCAN_DAYS = 7          # InternetDB se met a jour chaque semaine
_lock = threading.Lock()


def log(msg):
    """Affiche et ecrit dans juxu.log (robuste meme sans console, ex. pythonw)."""
    line = time.strftime("%Y-%m-%d %H:%M:%S  ") + msg
    with _lock:
        try:
            print(line, flush=True)
        except Exception:
            pass
        try:
            with open(LOG, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass


def db():
    c = sqlite3.connect(DB)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE IF NOT EXISTS ranges("
              "cidr TEXT PRIMARY KEY, done INTEGER DEFAULT 0)")
    c.execute("CREATE TABLE IF NOT EXISTS hosts("
              "ip TEXT PRIMARY KEY, has_data INTEGER, "
              "ports TEXT, cpes TEXT, hostnames TEXT, tags TEXT, "
              "vulns TEXT, checked_at TEXT)")
    return c


def http_json(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def fetch_ranges(c):
    """Brique 1 : recupere les prefixes IPv4 du Benin aupres de RIPEstat."""
    pref = http_json(RIPE)["data"]["resources"]["ipv4"]
    for p in pref:
        c.execute("INSERT OR IGNORE INTO ranges(cidr) VALUES(?)", (p,))
    c.commit()
    total = sum(ipaddress.ip_network(p).num_addresses for p in pref)
    log(f"{len(pref)} prefixes IPv4 du Benin en base (~{total:,} adresses).")
    return pref


def query_idb(ip):
    """Brique 2 : ('data',dict) | ('empty',None) | ('later',None). Ne leve jamais."""
    try:
        return "data", http_json(IDB.format(ip))
    except urllib.error.HTTPError as e:
        return ("empty", None) if e.code == 404 else ("later", None)
    except (urllib.error.URLError, TimeoutError, OSError):
        return "later", None


def record(c, ip, status, d):
    """Brique 3 : memorise CHAQUE IP traitee (trouvee OU vide) pour la reprise."""
    if status == "data":
        c.execute("INSERT OR REPLACE INTO hosts "
                  "VALUES(?,?,?,?,?,?,?,datetime('now'))",
                  (ip, 1,
                   json.dumps(d.get("ports", [])),
                   json.dumps(d.get("cpes", [])),
                   json.dumps(d.get("hostnames", [])),
                   json.dumps(d.get("tags", [])),
                   json.dumps(d.get("vulns", []))))
    elif status == "empty":
        c.execute("INSERT OR REPLACE INTO hosts "
                  "VALUES(?,0,'[]','[]','[]','[]','[]',datetime('now'))", (ip,))
    # 'later' : rien ecrit -> l'IP sera retentee a la prochaine passe


def _chunks(lst, n):
    for i in range(0, len(lst), n):
        yield lst[i:i + n]


def scan(c, cidrs=None, workers=10, limit=None):
    if cidrs is None:
        cidrs = [r[0] for r in c.execute("SELECT cidr FROM ranges WHERE done=0")]
    if not cidrs:
        log("Aucun bloc a traiter — lance d'abord 'ranges'.")
        return
    done_ips = set(r[0] for r in c.execute("SELECT ip FROM hosts"))  # memoire O(1)
    processed = hits = 0
    for cidr in cidrs:
        net = ipaddress.ip_network(cidr)
        pending = [str(ip) for ip in net.hosts() if str(ip) not in done_ips]
        if not pending:
            c.execute("UPDATE ranges SET done=1 WHERE cidr=?", (cidr,)); c.commit()
            continue
        log(f"bloc {cidr} : {len(pending)} IP a tester")
        had_later = reached = False
        for batch in _chunks(pending, 500):
            try:
                with ThreadPoolExecutor(max_workers=workers) as ex:
                    for ip, (status, d) in zip(batch, ex.map(query_idb, batch)):
                        if status == "later":
                            had_later = True
                        else:
                            record(c, ip, status, d); done_ips.add(ip)
                            if status == "data":
                                hits += 1
                                v = d.get("vulns", [])
                                log(f"  [+] {ip} ports={d.get('ports')}"
                                    + (f" CVE={v[:3]}" if v else ""))
                        processed += 1
            except KeyboardInterrupt:
                c.commit(); log("Interrompu — progression sauvegardee.")
                return
            c.commit()
            if limit and processed >= limit:
                reached = True; break
        if reached:
            log(f"Limite de {limit} atteinte."); break
        if not had_later:
            c.execute("UPDATE ranges SET done=1 WHERE cidr=?", (cidr,)); c.commit()
    log(f"Passe terminee : {processed} IP traitees, {hits} actives.")


def run_daemon(workers):
    """Boucle de fond : scanne tout, attend une semaine, repasse (snapshot frais)."""
    log("Service juxu demarre.")
    while True:
        try:
            c = db()
            fetch_ranges(c)              # (re)charge les plages du Benin
            scan(c, workers=workers)     # reprend ce qui n'est pas encore fait
            c.close()
            log(f"Passe complete. Prochaine passe dans {RESCAN_DAYS} jours.")
            time.sleep(RESCAN_DAYS * 86400)
            c = db(); c.execute("UPDATE ranges SET done=0"); c.commit(); c.close()
        except Exception as e:
            log(f"Erreur daemon: {e} — nouvel essai dans 1 h.")
            time.sleep(3600)


def cmd_stats(c):
    tot = c.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
    act = c.execute("SELECT COUNT(*) FROM hosts WHERE has_data=1").fetchone()[0]
    vul = c.execute("SELECT COUNT(*) FROM hosts "
                    "WHERE has_data=1 AND vulns!='[]'").fetchone()[0]
    todo = c.execute("SELECT COUNT(*) FROM ranges WHERE done=0").fetchone()[0]
    print(f"IP traitees            : {tot}")
    print(f"IP actives (ports ouv.): {act}")
    print(f"IP avec CVE connue     : {vul}")
    print(f"Blocs restant a scanner: {todo}")


def cmd_hits(c, a):
    q = "SELECT ip,ports,cpes,vulns FROM hosts WHERE has_data=1"
    if a.vuln:
        q += " AND vulns!='[]'"
    for ip, ports, cpes, vulns in c.execute(q):
        if a.port and a.port not in json.loads(ports):
            continue
        if a.search and a.search.lower() not in (cpes + vulns).lower():
            continue
        line = f"{ip}  ports={json.loads(ports)}"
        if json.loads(vulns):
            line += f"  CVE={json.loads(vulns)[:5]}"
        if json.loads(cpes):
            line += f"  {json.loads(cpes)}"
        print(line)


def cmd_status(c):
    tot = c.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
    act = c.execute("SELECT COUNT(*) FROM hosts WHERE has_data=1").fetchone()[0]
    vul = c.execute("SELECT COUNT(*) FROM hosts "
                    "WHERE has_data=1 AND vulns!='[]'").fetchone()[0]
    nb  = c.execute("SELECT COUNT(*) FROM ranges").fetchone()[0]
    todo = c.execute("SELECT COUNT(*) FROM ranges WHERE done=0").fetchone()[0]
    last = c.execute("SELECT MAX(checked_at) FROM hosts").fetchone()[0]
    # Daemon vivant ? heuristique via la fraicheur du journal.
    try:
        age = time.time() - os.path.getmtime(LOG)
        if age < 600:
            etat = f"actif (journal il y a {int(age)} s)"
        else:
            etat = f"au repos (journal il y a {int(age // 60)} min)"
    except OSError:
        etat = "inconnu (pas encore de journal)"
    print("juxu — etat du collecteur")
    print(f"  Daemon            : {etat}")
    print(f"  Blocs scannes     : {nb - todo}/{nb}")
    print(f"  IP traitees       : {tot}")
    print(f"  IP actives        : {act}")
    print(f"  IP avec CVE connue: {vul}")
    print(f"  Derniere activite : {last or '—'}")


def cmd_watch():
    print(f"Suivi de {LOG} (Ctrl-C pour quitter)\n")
    while not os.path.exists(LOG):
        time.sleep(0.5)
    with open(LOG, "r", encoding="utf-8", errors="replace") as f:
        f.seek(0, 2)
        try:
            while True:
                line = f.readline()
                if line:
                    print(line, end="", flush=True)
                else:
                    time.sleep(0.5)
        except KeyboardInterrupt:
            pass


def cmd_upgrade():
    import subprocess
    print(f"git pull dans {BASE} ...")
    subprocess.run(["git", "-C", BASE, "pull"])


def main():
    p = argparse.ArgumentParser(
        prog="bjscan",
        description="Cartographie des services exposes du Benin (juxu).")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("ranges", help="recupere les prefixes IPv4 du Benin (RIPEstat)")

    s = sub.add_parser("scan", help="interroge InternetDB pour chaque IP")
    s.add_argument("--cidr", help="un seul bloc (ex: 102.214.143.0/24)")
    s.add_argument("--workers", type=int, default=10, help="requetes en parallele")
    s.add_argument("--max", type=int, help="s'arreter apres N IP (test rapide)")

    d = sub.add_parser("daemon", help="boucle de fond (scan continu, repasse hebdo)")
    d.add_argument("--workers", type=int, default=10)

    sub.add_parser("stats", help="resume de la base")
    sub.add_parser("status", help="etat du daemon + resume")
    sub.add_parser("watch", help="suit le journal en direct")
    sub.add_parser("upgrade", help="met a jour juxu (git pull)")

    h = sub.add_parser("hits", help="liste les services trouves (le filtre Benin)")
    h.add_argument("--port", type=int, help="seulement ce port ouvert")
    h.add_argument("--vuln", action="store_true", help="seulement ceux avec une CVE")
    h.add_argument("--search", help="filtre texte sur cpes/vulns (ex: openssh)")

    a = p.parse_args()
    if a.cmd == "ranges":
        c = db(); fetch_ranges(c); c.close()
    elif a.cmd == "scan":
        c = db()
        if c.execute("SELECT COUNT(*) FROM ranges").fetchone()[0] == 0:
            fetch_ranges(c)
        scan(c, [a.cidr] if a.cidr else None, a.workers, a.max); c.close()
    elif a.cmd == "daemon":
        run_daemon(a.workers)
    elif a.cmd == "stats":
        c = db(); cmd_stats(c); c.close()
    elif a.cmd == "status":
        c = db(); cmd_status(c); c.close()
    elif a.cmd == "watch":
        cmd_watch()
    elif a.cmd == "upgrade":
        cmd_upgrade()
    elif a.cmd == "hits":
        c = db(); cmd_hits(c, a); c.close()


if __name__ == "__main__":
    main()
