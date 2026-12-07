"""
Module TLS — hygiene des certificats (ton histoire gestock, a l'echelle du pays).

Pour chaque domaine .bj qui repond en HTTPS, on regarde son certificat :
  - expire / bientot expire (jours restants) ;
  - auto-signe, autorite inconnue, mauvais domaine...

ATTENTION, LE SEUL MODULE QUI OUVRE UNE CONNEXION. Il fait un handshake TLS vers
le port 443 de la cible — exactement ce que fait un navigateur quand on visite
le site. C'est leger et considere comme normal, mais c'est un contact reel, pas
de la lecture de catalogue. A utiliser de facon responsable.
"""

import ssl
import socket
import time

from .core import db, log


def check(host, timeout=8):
    """Retourne (valid, days_left, not_after, issuer, problem)."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
        not_after = cert.get("notAfter", "")
        issuer = dict(x[0] for x in cert.get("issuer", [])).get("organizationName", "?")
        left = int((ssl.cert_time_to_seconds(not_after) - time.time()) / 86400)
        problem = "expire bientot" if left < 15 else ""
        return True, left, not_after, issuer, problem
    except ssl.SSLCertVerificationError as e:
        return False, None, "", "", (getattr(e, "verify_message", None) or str(e))[:60]
    except (socket.timeout, TimeoutError):
        return None, None, "", "", "timeout"
    except (ssl.SSLError, OSError) as e:
        return None, None, "", "", str(e)[:60]


def audit(c, limit=None):
    """Audite les domaines pas encore controles (ou re-controle si demande)."""
    q = ("SELECT name FROM domains WHERE name NOT IN "
         "(SELECT host FROM tls_certs)")
    names = [r[0] for r in c.execute(q)]
    if limit:
        names = names[:limit]
    if not names:
        log("[tls] audit a jour.")
        return 0
    log(f"[tls] audit TLS de {len(names)} domaines (handshake leger)...")
    n = bad = 0
    for name in names:
        valid, left, na, issuer, problem = check(name)
        if valid is None and problem in ("timeout",) or (valid is None and not na):
            # injoignable en HTTPS : on note pour ne pas y revenir sans cesse
            c.execute("INSERT OR REPLACE INTO tls_certs "
                      "VALUES(?,?,?,?,?,?,datetime('now'))",
                      (name, 0, None, "", "", "pas de HTTPS / injoignable"))
            n += 1
            continue
        c.execute("INSERT OR REPLACE INTO tls_certs "
                  "VALUES(?,?,?,?,?,?,datetime('now'))",
                  (name, 1 if valid else 0, left, na, issuer, problem))
        if not valid or problem:
            bad += 1
            log(f"  [!] {name} : {problem or 'certificat invalide'}")
        n += 1
        if n % 20 == 0:
            c.commit()
    c.commit()
    log(f"[tls] {n} domaines audites, {bad} avec un probleme de certificat.")
    return n
