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

# --- Catalogue des modules : le NIVEAU est fixe, defini dans le code --------
#   passive       = aucun contact avec la cible (lecture de catalogues publics)
#   light_contact = une requete normale vers la cible (soumise au disjoncteur)
#   local         = observation de la machine locale (services, logs)
# L'utilisateur regle enabled/horaires depuis le dash ; le niveau, lui, ne
# bouge pas (c'est une garantie, pas une preference).
MODULES = {
    "ip":          "passive",
    "geo":         "passive",
    "ct":          "passive",
    "dns":         "passive",
    "cve":         "passive",
    "leaks":       "passive",
    "expired":     "passive",        # RDAP : domaines expires (annuaire public)
    "paramurls":   "passive",        # Wayback : URLs a parametres (archive publique)
    "tls":         "light_contact",
    "dirlist":     "light_contact",  # directory listing "Index of /"
    "sensitive":   "light_contact",  # fichiers sensibles (.env, .git...)
    "fingerprint": "light_contact",  # empreinte de version via en-tetes
    "winsvc":      "local",          # services Windows de la machine locale
    "logwatch":    "local",          # evenements de securite locaux
}

# Modules actifs par defaut = comportement historique. TOUT nouveau module arrive
# DESACTIVE : rien de nouveau ne tourne tant que l'utilisateur ne l'active pas.
_ON_BY_DEFAULT = {"ip", "geo", "ct", "dns", "cve", "leaks"}

# Valeurs par defaut, ecrites UNE fois (INSERT OR IGNORE) a la creation de la base.
_DEFAULT_SETTINGS = {
    "light_contact_master": "0",   # disjoncteur global du contact leger
    "active_until":         "",    # "" = permanent ; sinon "AAAA-MM-JJ HH:MM:SS"
    "tls.verify_auto":      "0",   # ton reglage certifs devient parametrable
    **{f"enabled.{m}": ("1" if m in _ON_BY_DEFAULT else "0") for m in MODULES},
}

# Ports de bases de donnees qui ne devraient JAMAIS etre exposes a Internet.
# Sert a DERIVER (sans aucune requete) les BDD exposees depuis les ports deja
# collectes par ipscan (Shodan InternetDB).
DB_PORTS = {
    3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB", 27018: "MongoDB",
    9200: "Elasticsearch", 9300: "Elasticsearch", 6379: "Redis",
    5984: "CouchDB", 11211: "Memcached", 1433: "MSSQL", 1521: "Oracle",
    9042: "Cassandra", 8086: "InfluxDB", 5601: "Kibana", 2379: "etcd",
    7474: "Neo4j", 3050: "Firebird", 5000: "potentiel (Docker/registry)",
}

# Prefixes de sous-domaines souvent moins proteges (environnements, outils admin).
# Sert a DERIVER (sans aucune requete) les sous-domaines sensibles depuis crt.sh.
RISKY_SUBS = {
    "dev", "staging", "stage", "preprod", "test", "beta", "qa", "uat",
    "admin", "cpanel", "webmail", "mail", "ftp", "vpn", "remote", "portal",
    "intranet", "api", "db", "sql", "phpmyadmin", "pma", "jenkins", "git",
    "gitlab", "backup", "old", "demo", "jira", "grafana", "kibana", "nexus",
}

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

    CREATE TABLE IF NOT EXISTS settings(
        key TEXT PRIMARY KEY, value TEXT);

    CREATE TABLE IF NOT EXISTS domain_reg(
        domain TEXT PRIMARY KEY, expiry TEXT, status TEXT, checked_at TEXT);

    CREATE TABLE IF NOT EXISTS param_urls(
        url TEXT PRIMARY KEY, domain TEXT, params TEXT, found_at TEXT);

    CREATE TABLE IF NOT EXISTS dir_listing(
        url TEXT PRIMARY KEY, domain TEXT, checked_at TEXT);

    CREATE TABLE IF NOT EXISTS sensitive_files(
        url TEXT PRIMARY KEY, domain TEXT, kind TEXT, checked_at TEXT);

    CREATE TABLE IF NOT EXISTS fingerprints(
        domain TEXT PRIMARY KEY, server TEXT, powered_by TEXT,
        generator TEXT, checked_at TEXT);

    CREATE TABLE IF NOT EXISTS win_services(
        name TEXT PRIMARY KEY, display TEXT, state TEXT,
        start_type TEXT, checked_at TEXT);

    CREATE TABLE IF NOT EXISTS sec_events(
        id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, detail TEXT, at TEXT);

    CREATE TABLE IF NOT EXISTS lc_seen(
        domain TEXT, module TEXT, at TEXT, PRIMARY KEY(domain, module));
    """)
    # Migrations legeres : ajoute une colonne manquante sur une base deja creee
    # (CREATE IF NOT EXISTS ne modifie pas une table existante).
    def _ensure_col(table, col, decl):
        have = [r[1] for r in c.execute(f"PRAGMA table_info({table})")]
        if col not in have:
            c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
    # Niveau de confiance d'une fuite GitHub (eleve/moyen/faible) + justification.
    _ensure_col("leaks", "confidence", "TEXT DEFAULT 'moyen'")
    _ensure_col("leaks", "reason", "TEXT DEFAULT ''")
    for k, v in _DEFAULT_SETTINGS.items():
        c.execute("INSERT OR IGNORE INTO settings(key, value) VALUES(?, ?)", (k, v))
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


def http_probe(url, timeout=12, max_bytes=65536):
    """GET simple (comme un navigateur) : retourne (status, headers_dict, texte).
    Ne leve PAS sur 4xx/5xx ; (None, {}, "") en cas d'echec reseau.
    RESERVE aux modules 'contact leger' : cette fonction TOUCHE la cible."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
        return r.status, {k.lower(): v for k, v in r.headers.items()}, \
            r.read(max_bytes).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            body = e.read(max_bytes).decode("utf-8", "replace")
        except Exception:
            body = ""
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, body
    except Exception:
        return None, {}, ""


def lc_todo(c, module, limit):
    """Domaines resolus pas encore traites par ce module contact-leger."""
    rows = [r[0] for r in c.execute(
        "SELECT name FROM domains WHERE ip IS NOT NULL AND ip != '' "
        "AND name NOT IN (SELECT domain FROM lc_seen WHERE module=?)", (module,))]
    return rows[:limit]


def lc_mark(c, module, domain):
    c.execute("INSERT OR IGNORE INTO lc_seen(domain, module, at) "
              "VALUES(?,?,datetime('now'))", (domain, module))


def setting(c, key, default=""):
    row = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row[0] if row else default


def set_setting(c, key, value):
    c.execute("INSERT INTO settings(key, value) VALUES(?, ?) "
              "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
              (key, str(value)))
    c.commit()


def is_active(c, module):
    """Vrai si le module a le droit de tourner MAINTENANT. Tout collecteur
    appelle ceci avant d'agir. Combine : le niveau fixe (MODULES), le flag
    enabled du dash, la fenetre temporelle, et le disjoncteur contact leger."""
    level = MODULES.get(module)
    if level is None:
        return False
    if setting(c, f"enabled.{module}", "0") != "1":
        return False
    au = setting(c, "active_until", "")
    if au:
        try:
            if time.time() > time.mktime(time.strptime(au, "%Y-%m-%d %H:%M:%S")):
                return False          # fenetre expiree -> tout se coupe
        except ValueError:
            pass
    if level == "light_contact" and setting(c, "light_contact_master", "0") != "1":
        return False                  # contact leger exige le disjoncteur
    return True
