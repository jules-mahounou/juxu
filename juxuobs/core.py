"""
Socle commun a tous les modules de juxu : emplacements, base SQLite partagee,
journal, et petits assistants HTTP.

Tout est en lecture de catalogues publics -> passif et legal. Le seul module
qui ouvre une connexion vers une cible est `tls` (un simple handshake HTTPS,
comme le fait un navigateur) ; il est documente comme tel.
"""

import os
import json
import time
import ssl
import sqlite3
import threading
import urllib.request
import urllib.error
from pathlib import Path

# Racine du depot (ce fichier est dans juxuobs/) -> la base reste a cote du code,
# donc juxu.db ne bouge pas, qu'on lance `juxu` ou la tache de fond.
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB   = os.path.join(BASE, "juxu.db")
LOG  = os.path.join(BASE, "juxu.log")

UA = "juxu-observatoire/2.0 (+https://github.com/jules-mahounou/juxu)"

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
    """Ouvre la base en ecriture et garantit que toutes les tables existent."""
    c = sqlite3.connect(DB, timeout=30)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA busy_timeout=15000")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS ranges(
        cidr TEXT PRIMARY KEY, done INTEGER DEFAULT 0);

    CREATE TABLE IF NOT EXISTS hosts(
        ip TEXT PRIMARY KEY, has_data INTEGER,
        ports TEXT, cpes TEXT, hostnames TEXT, tags TEXT, vulns TEXT,
        checked_at TEXT);

    CREATE TABLE IF NOT EXISTS domains(
        name TEXT PRIMARY KEY, source TEXT,
        ct_not_after TEXT, ip TEXT,
        first_seen TEXT, last_seen TEXT);

    CREATE TABLE IF NOT EXISTS email_posture(
        domain TEXT PRIMARY KEY, mx INTEGER, spf INTEGER, dmarc INTEGER,
        checked_at TEXT);

    CREATE TABLE IF NOT EXISTS tls_certs(
        host TEXT PRIMARY KEY, valid INTEGER, days_left INTEGER,
        not_after TEXT, issuer TEXT, problem TEXT, checked_at TEXT);

    CREATE TABLE IF NOT EXISTS cves(
        cve TEXT PRIMARY KEY, cvss REAL, epss REAL, kev INTEGER,
        summary TEXT, checked_at TEXT);

    CREATE TABLE IF NOT EXISTS leaks(
        url TEXT PRIMARY KEY, repo TEXT, path TEXT, pattern TEXT,
        found_at TEXT);

    CREATE TABLE IF NOT EXISTS geo(
        ip TEXT PRIMARY KEY, lat REAL, lon REAL, city TEXT, org TEXT,
        checked_at TEXT);
    """)
    c.commit()
    return c


def read():
    """Connexion LECTURE SEULE : ne cree rien, ne prend pas de verrou d'ecriture.
    A utiliser partout ou on ne fait que lire (ex. le serveur de veille)."""
    uri = Path(DB).as_uri() + "?mode=ro"
    c = sqlite3.connect(uri, uri=True, timeout=8)
    c.execute("PRAGMA busy_timeout=15000")
    return c


def _request(url, headers=None, timeout=20, retries=2, data=None):
    h = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        h.update(headers)
    last = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=h, data=data)
            return urllib.request.urlopen(req, timeout=timeout).read()
        except urllib.error.HTTPError as e:
            # 5xx = serveur surcharge (ex. crt.sh 502) -> on reessaie.
            # 4xx (404/403/401...) = definitif -> on remonte tel quel.
            if e.code >= 500 and attempt < retries:
                last = e
                time.sleep(3 * (attempt + 1))
                continue
            raise
        except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as e:
            last = e
            if attempt < retries:
                time.sleep(2 * (attempt + 1))
    raise last


def http_json(url, headers=None, timeout=20, retries=2):
    return json.loads(_request(url, headers, timeout, retries).decode("utf-8", "replace"))


def http_text(url, headers=None, timeout=20, retries=2):
    return _request(url, headers, timeout, retries).decode("utf-8", "replace")


def now():
    return time.strftime("%Y-%m-%d %H:%M:%S")
