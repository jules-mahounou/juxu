"""
Module DNS / email — resolution et posture anti-usurpation.

Utilise DNS-over-HTTPS (dns.google) : aucune dependance, et ca marche partout
ou le HTTPS passe. On verifie, pour chaque domaine .bj decouvert :
  - MX   : le domaine recoit-il du mail ?
  - SPF  : declare-t-il qui a le droit d'envoyer en son nom ?
  - DMARC : impose-t-il une politique contre l'usurpation ?
Un domaine avec MX mais sans SPF/DMARC est facilement usurpable pour du phishing.
100 % passif.
"""

from .core import db, log, http_json

DOH = "https://dns.google/resolve?name={}&type={}"


def _answers(name, rtype):
    try:
        d = http_json(DOH.format(name, rtype), timeout=10, retries=1)
        return [a.get("data", "") for a in d.get("Answer", [])]
    except Exception:
        return []


def resolve_a(name):
    for a in _answers(name, "A"):
        if a and a[0].isdigit():
            return a
    return None


def _has_txt(name, marker):
    return any(marker.lower() in a.lower() for a in _answers(name, "TXT"))


def posture(c, limit=None):
    """Calcule MX/SPF/DMARC pour les domaines pas encore evalues."""
    q = ("SELECT name FROM domains WHERE name NOT IN "
         "(SELECT domain FROM email_posture)")
    names = [r[0] for r in c.execute(q)]
    if limit:
        names = names[:limit]
    if not names:
        log("[dns] posture email a jour.")
        return 0
    log(f"[dns] posture email de {len(names)} domaines...")
    n = weak = 0
    for name in names:
        mx = 1 if _answers(name, "MX") else 0
        spf = 1 if _has_txt(name, "v=spf1") else 0
        dmarc = 1 if _has_txt("_dmarc." + name, "v=DMARC1") else 0
        ip = resolve_a(name)
        c.execute("INSERT OR REPLACE INTO email_posture "
                  "VALUES(?,?,?,?,datetime('now'))", (name, mx, spf, dmarc))
        if ip:
            c.execute("UPDATE domains SET ip=? WHERE name=?", (ip, name))
        if mx and not (spf and dmarc):
            weak += 1
            log(f"  [!] {name} : recoit du mail mais "
                + ("sans SPF " if not spf else "")
                + ("sans DMARC" if not dmarc else ""))
        n += 1
        if n % 20 == 0:
            c.commit()
    c.commit()
    log(f"[dns] {n} domaines evalues, {weak} usurpables (MX sans SPF/DMARC).")
    return n
