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

from .core import db, log, http_json, setting, set_setting

DOH = "https://dns.google/resolve?name={}&type={}"


def _lookup(name, rtype):
    """Interroge la resolution DoH. Retourne (ok, [data]).
    ok=False UNIQUEMENT si la requete a echoue (reseau/HTTP) : dans ce cas on ne
    doit PAS enregistrer une absence (sinon un simple hoquet reseau fige un
    domaine a mx=0/spf=0/dmarc=0 pour toujours). ok=True couvre aussi bien une
    reponse avec enregistrements qu'une absence reelle (NXDOMAIN, Status=3)."""
    try:
        d = http_json(DOH.format(name, rtype), timeout=10, retries=1)
    except Exception:
        return False, []
    return True, [a.get("data", "") for a in d.get("Answer", [])]


def resolve_a(name):
    ok, ans = _lookup(name, "A")
    if not ok:
        return None
    for a in ans:
        if a and a[0].isdigit():
            return a
    return None


def _dmarc_policy(txts):
    """Rend la politique DMARC : 'reject' | 'quarantine' | 'none' | None.
    Un enregistrement DMARC sans 'p=' ou avec 'p=none' n'offre AUCUNE
    protection reelle -> on le traite comme 'none' (donc usurpable)."""
    for a in txts:
        s = a.lower().strip().strip('"')
        if "v=dmarc1" in s:
            for part in s.split(";"):
                part = part.strip().strip('"')
                if part.startswith("p="):
                    return part[2:].strip() or "none"
            return "none"
    return None


def posture(c, limit=None):
    """Calcule MX/SPF/DMARC. Traite les domaines jamais evalues ET re-teste
    ceux figes a tout-a-zero (symptome d'un ancien echec reseau cache).
    dmarc=1 seulement si la politique applique vraiment (quarantine/reject)."""
    # Migration unique : la logique DMARC a change (p=none n'est plus "protege").
    # On vide une seule fois la posture pour tout re-evaluer proprement.
    if setting(c, "migr.email_v2", "") != "1":
        c.execute("DELETE FROM email_posture")
        set_setting(c, "migr.email_v2", "1")
        log("[dns] migration : re-evaluation complete de la posture email "
            "(nouvelle logique DMARC p=none).")
    q = ("SELECT name FROM domains WHERE name NOT IN "
         "(SELECT domain FROM email_posture) "
         "UNION "
         "SELECT domain FROM email_posture WHERE mx=0 AND spf=0 AND dmarc=0")
    names = [r[0] for r in c.execute(q)]
    if limit:
        names = names[:limit]
    if not names:
        log("[dns] posture email a jour.")
        return 0
    log(f"[dns] posture email de {len(names)} domaines...")
    n = weak = skipped = 0
    for name in names:
        ok_mx, mxr = _lookup(name, "MX")
        ok_spf, txt = _lookup(name, "TXT")
        ok_dmarc, dtxt = _lookup("_dmarc." + name, "TXT")
        if not (ok_mx and ok_spf and ok_dmarc):
            skipped += 1          # echec reseau : on retentera, on ne cache rien
            continue
        mx = 1 if mxr else 0
        spf = 1 if any("v=spf1" in a.lower() for a in txt) else 0
        dmarc = 1 if _dmarc_policy(dtxt) in ("reject", "quarantine") else 0
        ip = resolve_a(name)
        c.execute("INSERT OR REPLACE INTO email_posture "
                  "VALUES(?,?,?,?,datetime('now'))", (name, mx, spf, dmarc))
        if ip:
            c.execute("UPDATE domains SET ip=? WHERE name=?", (ip, name))
        if mx and not (spf and dmarc):
            weak += 1
            log(f"  [!] {name} : recoit du mail mais "
                + ("sans SPF " if not spf else "")
                + ("sans DMARC applique" if not dmarc else ""))
        n += 1
        if n % 20 == 0:
            c.commit()
    c.commit()
    log(f"[dns] {n} domaines evalues, {weak} usurpables (MX sans SPF/DMARC)"
        + (f", {skipped} reportes (echec reseau)." if skipped else "."))
    return n
