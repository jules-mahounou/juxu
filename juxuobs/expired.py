"""
Module expired — domaines expires ou proches de l'expiration (RDAP).

RDAP est l'annuaire public des enregistrements de domaines (successeur de WHOIS).
On interroge le redirecteur rdap.org, qui route vers le bon registre. 100 % passif :
on lit un annuaire public, on ne touche jamais le site.

Limite honnete : tous les TLD n'exposent pas de RDAP. Pour un domaine sans RDAP,
le statut reste "inconnu" (et on retentera) — le module ne casse rien.
"""

import time

from .core import db, log, http_json

RDAP = "https://rdap.org/domain/{}"
SOON_DAYS = 30


def _registrable(name):
    """Garde les deux derniers labels : sub.exemple.bj -> exemple.bj.
    (Approximation : les SLD type .gouv.bj restent imparfaits, mais sans risque.)"""
    parts = name.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


def _expiry(d):
    for ev in d.get("events", []):
        if ev.get("eventAction") == "expiration":
            return ev.get("eventDate", "")
    return ""


def check(c, limit=300):
    """Verifie l'expiration des domaines enregistrables pas encore connus."""
    cands = sorted({_registrable(r[0]) for r in c.execute("SELECT name FROM domains")}
                   - {r[0] for r in c.execute("SELECT domain FROM domain_reg")})
    cands = cands[:limit]
    if not cands:
        log("[expired] rien a verifier.")
        return 0
    log(f"[expired] RDAP de {len(cands)} domaines...")
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    soon = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                         time.gmtime(time.time() + SOON_DAYS * 86400))
    n = exp = 0
    for name in cands:
        try:
            d = http_json(RDAP.format(name), timeout=12, retries=1)
        except Exception:
            continue  # pas de RDAP / erreur reseau : on ne cache rien, on retentera
        ed = _expiry(d)
        if not ed:
            status = "inconnu"
        elif ed < now:
            status = "expire"
        elif ed < soon:
            status = "bientot"
        else:
            status = "ok"
        c.execute("INSERT OR REPLACE INTO domain_reg VALUES(?,?,?,datetime('now'))",
                  (name, ed, status))
        if status in ("expire", "bientot"):
            exp += 1
            log(f"  [!] {name} : {status} ({ed})")
        n += 1
        if n % 20 == 0:
            c.commit()
    c.commit()
    log(f"[expired] {n} verifies, {exp} expires/proches.")
    return n
