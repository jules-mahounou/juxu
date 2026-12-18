"""
Module report — lire et restituer ce que l'observatoire a recolte.

stats/status : resume chiffre. hits : les services, tries par gravite.
risk : la liste priorisee (ce qu'il faut regarder en premier a l'echelle du pays).
html : un rapport autonome (report.html) a ouvrir dans un navigateur.
"""

import os
import json
import time

from .core import log, LOG, BASE, DB_PORTS, RISKY_SUBS
from .severity import verdict, host_rank, rank_cves, CVE_CAVEAT


def _cve_index(c):
    return {r[0]: (r[1], r[2], r[3]) for r in
            c.execute("SELECT cve, cvss, epss, kev FROM cves")}


def _count(c, where_table):
    return c.execute("SELECT COUNT(*) FROM " + where_table).fetchone()[0]


def _db_exposed_count(c):
    """BDD exposees : derive des ports deja collectes (aucune requete)."""
    n = 0
    for (ports,) in c.execute("SELECT ports FROM hosts WHERE has_data=1"):
        n += sum(1 for p in json.loads(ports) if p in DB_PORTS)
    return n


def _risky_subs_count(c):
    return sum(1 for (name,) in c.execute("SELECT name FROM domains")
               if name.split(".")[0] in RISKY_SUBS)


def stats(c):
    ip_tot = _count(c, "hosts")
    ip_act = _count(c, "hosts WHERE has_data=1")
    ip_cve = _count(c, "hosts WHERE vulns != '[]'")
    dom    = _count(c, "domains")
    usurp  = _count(c, "email_posture WHERE mx=1 AND (spf=0 OR dmarc=0)")
    certko = _count(c, "tls_certs WHERE valid=0 OR problem != ''")
    cv     = _count(c, "cves")
    kev    = _count(c, "cves WHERE kev=1")
    leak   = _count(c, "leaks")
    leak_hi = _count(c, "leaks WHERE confidence='eleve'")
    print("juxu — observatoire du Benin")
    print(f"  IP traitees            : {ip_tot}")
    print(f"  IP actives             : {ip_act}")
    print(f"  IP avec CVE            : {ip_cve}")
    print(f"  Domaines .bj connus    : {dom}")
    print(f"  Domaines usurpables    : {usurp}")
    print(f"  Certificats a probleme : {certko}")
    print(f"  CVE enrichies          : {cv}  (KEV: {kev})")
    print(f"  Fuites GitHub possibles: {leak}  (credibles: {leak_hi})")
    exp_cnt = _count(c, "domain_reg WHERE status IN ('expire','bientot')")
    print(f"  BDD exposees           : {_db_exposed_count(c)}")
    print(f"  Sous-domaines sensibles: {_risky_subs_count(c)}")
    print(f"  Domaines expires       : {exp_cnt}")
    print(f"  URLs a parametres      : {_count(c, 'param_urls')}")
    print(f"  Listings ouverts       : {_count(c, 'dir_listing')}")
    print(f"  Fichiers sensibles     : {_count(c, 'sensitive_files')}")


def status(c):
    try:
        age = time.time() - os.path.getmtime(LOG)
        etat = (f"actif (journal il y a {int(age)} s)" if age < 600
                else f"au repos (journal il y a {int(age // 60)} min)")
    except OSError:
        etat = "inconnu (pas encore de journal)"
    print(f"Daemon : {etat}\n")
    stats(c)


def hits(c, a):
    """Services trouves, tries par priorite reelle (KEV > EPSS > CVSS)."""
    idx = _cve_index(c)
    rows = []
    for ip, ports, cpes, vulns in c.execute(
            "SELECT ip,ports,cpes,vulns FROM hosts WHERE has_data=1"):
        vl = json.loads(vulns)
        if a.vuln and not vl:
            continue
        if a.port and a.port not in json.loads(ports):
            continue
        if a.search and a.search.lower() not in (cpes + vulns).lower():
            continue
        rank, epss, cvss, kev = host_rank(idx, vl)
        label = verdict(kev, cvss, epss)[1] if vl else ""
        rows.append((rank, epss, cvss, ip, json.loads(ports), vl, label))
    rows.sort(key=lambda r: (r[0], r[1], r[2]), reverse=True)
    if vl_any := any(r[5] for r in rows):
        print(f"(CVE = {CVE_CAVEAT})\n")
    for rank, epss, cvss, ip, ports, vl, label in rows:
        line = (f"[{label}] " if label else "") + f"{ip}  ports={ports}"
        if vl:
            line += f"  CVE(potentiel)={vl[:5]}"
        print(line)


def host(c, ip):
    """Détail complet d'une IP : ports, CVE (triées par gravité), geo."""
    row = c.execute("SELECT ports,cpes,hostnames,vulns FROM hosts WHERE ip=?",
                    (ip,)).fetchone()
    if not row:
        print(f"{ip} : inconnue (pas encore scannée, ou aucune donnée).")
        return
    ports, cpes, hostnames, vulns = row
    g = c.execute("SELECT city,org FROM geo WHERE ip=?", (ip,)).fetchone()
    print(f"{ip}" + (f"  —  {g[0]} / {g[1]}" if g else ""))
    print(f"  ports     : {json.loads(ports)}")
    if json.loads(cpes):
        print(f"  logiciels : {json.loads(cpes)}")
    if json.loads(hostnames):
        print(f"  hostnames : {json.loads(hostnames)}")
    vl = json.loads(vulns)
    if not vl:
        print("  CVE       : aucune")
        return
    idx = _cve_index(c)
    print(f"  CVE ({len(vl)}, triées par priorité réelle) :")
    print(f"    [!] {CVE_CAVEAT}")
    for label, cvss, epss, kev, v in rank_cves(idx, vl):
        detail = f"  [CVSS {cvss:g} · EPSS {epss:.0%}]" if (cvss or epss) \
            else "  (lance 'juxu cve' pour la gravité)"
        print(f"    {v}  ->  {label}{detail}")


def risk(c):
    """La liste priorisee : le plus dangereux d'abord (KEV, puis EPSS eleve)."""
    idx = _cve_index(c)
    # Danger reel = KEV OU EPSS >= 0.5. Le CVSS seul ne suffit PAS (bruit).
    hot = {v for v, (cvss, epss, k) in idx.items()
           if k or (epss or 0) >= 0.50}
    print("=== PRIORITE 1 — vulnerabilites a traiter (KEV ou EPSS eleve) ===")
    print(f"    [!] {CVE_CAVEAT}")
    any_hot = False
    for ip, vulns in c.execute("SELECT ip,vulns FROM hosts WHERE vulns != '[]'"):
        bad = [v for v in json.loads(vulns) if v in hot]
        if bad:
            any_hot = True
            for label, cvss, epss, kev, v in rank_cves(idx, bad):
                print(f"  {ip}  {v}  ->  {label}")
    if not any_hot:
        print("  (aucune pour l'instant — le reste des CVE est du bruit probable)")

    print("\n=== PRIORITE 2 — certificats invalides / expires ===")
    rows = c.execute("SELECT host,problem,days_left FROM tls_certs "
                     "WHERE valid=0 OR problem != '' ORDER BY days_left").fetchall()
    for host, problem, left in rows[:30]:
        print(f"  {host}  -> {problem or 'invalide'}"
              + (f" ({left} j)" if left is not None else ""))
    if not rows:
        print("  (aucun pour l'instant)")

    print("\n=== PRIORITE 3 — domaines usurpables (mail sans SPF/DMARC) ===")
    rows = c.execute("SELECT domain,spf,dmarc FROM email_posture "
                     "WHERE mx=1 AND (spf=0 OR dmarc=0)").fetchall()
    for dom, spf, dmarc in rows[:30]:
        manque = ", ".join([x for x, ok in (("SPF", spf), ("DMARC", dmarc)) if not ok])
        print(f"  {dom}  -> manque {manque}")
    if not rows:
        print("  (aucun pour l'instant)")

    print("\n=== PRIORITE 4 — fuites de secrets GitHub (credibles d'abord) ===")
    rows = c.execute(
        "SELECT repo,path,url,COALESCE(confidence,'moyen'),COALESCE(reason,'') "
        "FROM leaks ORDER BY CASE confidence WHEN 'eleve' THEN 0 "
        "WHEN 'moyen' THEN 1 ELSE 2 END").fetchall()
    shown = [r for r in rows if r[3] != "faible"]
    for repo, path, url, conf, reason in shown[:30]:
        print(f"  [{conf}] {repo}/{path}  -> {url}")
        if reason:
            print(f"           ({reason})")
    hidden = len(rows) - len(shown)
    if not rows:
        print("  (aucune, ou module non active)")
    elif not shown:
        print("  (aucune credible — que du bruit type placeholder/exemple)")
    if hidden:
        print(f"  … {hidden} occurrence(s) 'faible' masquee(s) (placeholder/exemple/test).")


def html(c):
    def tile(label, val):
        return (f'<div class="t"><div class="n">{val}</div>'
                f'<div class="l">{label}</div></div>')
    kpis = "".join([
        tile("IP actives", _count(c, "hosts WHERE has_data=1")),
        tile("Domaines .bj", _count(c, "domains")),
        tile("CVE KEV", _count(c, "cves WHERE kev=1")),
        tile("Certifs KO", _count(c, "tls_certs WHERE valid=0 OR problem != ''")),
        tile("Usurpables", _count(c, "email_posture WHERE mx=1 AND (spf=0 OR dmarc=0)")),
        tile("Fuites GitHub", _count(c, "leaks")),
    ])

    def table(title, rows, cols):
        body = "".join("<tr>" + "".join(f"<td>{x}</td>" for x in r) + "</tr>"
                       for r in rows)
        head = "".join(f"<th>{h}</th>" for h in cols)
        return (f"<h2>{title}</h2><table><tr>{head}</tr>"
                f"{body or '<tr><td>—</td></tr>'}</table>")

    certs = c.execute("SELECT host,problem,days_left FROM tls_certs "
                      "WHERE valid=0 OR problem != '' "
                      "ORDER BY days_left LIMIT 50").fetchall()
    mails = c.execute(
        "SELECT domain, CASE spf WHEN 1 THEN 'oui' ELSE 'NON' END, "
        "CASE dmarc WHEN 1 THEN 'oui' ELSE 'NON' END FROM email_posture "
        "WHERE mx=1 AND (spf=0 OR dmarc=0) LIMIT 50").fetchall()

    page = f"""<!doctype html><html lang="fr"><meta charset="utf-8">
<title>juxu — observatoire du Benin</title>
<style>
body{{font-family:system-ui,Arial,sans-serif;margin:2rem;color:#1a1a1a;background:#fafafa}}
h1{{margin:0 0 .3rem}} .sub{{color:#666;margin-bottom:1.5rem}}
.kpis{{display:flex;flex-wrap:wrap;gap:1rem;margin-bottom:2rem}}
.t{{background:#fff;border:1px solid #e3e3e3;border-radius:12px;padding:1rem 1.4rem;min-width:120px}}
.t .n{{font-size:2rem;font-weight:700}} .t .l{{color:#666;font-size:.85rem}}
table{{border-collapse:collapse;width:100%;background:#fff;margin:.5rem 0 2rem}}
th,td{{border:1px solid #e3e3e3;padding:.4rem .6rem;text-align:left;font-size:.9rem}}
th{{background:#f0f0f0}}
</style>
<h1>Observatoire de la surface d'attaque du Benin</h1>
<div class="sub">juxu — donnees publiques (RIPEstat, Shodan InternetDB/CVEDB, crt.sh, DNS).
Genere le {time.strftime('%Y-%m-%d %H:%M')}.</div>
<div class="kpis">{kpis}</div>
{table("Certificats a probleme", certs, ["Hote", "Probleme", "Jours restants"])}
{table("Domaines usurpables (mail sans SPF/DMARC)", mails, ["Domaine", "SPF", "DMARC"])}
</html>"""
    out = os.path.join(BASE, "report.html")
    with open(out, "w", encoding="utf-8") as f:
        f.write(page)
    log(f"[report] rapport ecrit : {out}")
    return out


def _looks_ip(s):
    import ipaddress
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _host_block(c, ip, idx, cat, pots):
    """Signaux d'une IP. Les ports/logiciels viennent d'un catalogue tiers
    (Shodan) : date + point de vue donnes -> ce sont des OBSERVATIONS datees
    (liste `cat`), pas l'etat courant. Un port 'ouvert' peut etre filtre depuis
    ailleurs ou avoir change. Les CVE restent des [POTENTIEL]."""
    row = c.execute("SELECT ports,cpes,vulns,checked_at FROM hosts "
                    "WHERE ip=? AND has_data=1", (ip,)).fetchone()
    if not row:
        return
    ports, cpes, vulns, checked = row
    g = c.execute("SELECT city,org FROM geo WHERE ip=?", (ip,)).fetchone()
    loc = f" — {g[0]} / {g[1]}" if g and (g[0] or g[1]) else ""
    conf = "a confirmer (peut etre filtre depuis ailleurs, ou obsolete)"
    pl = json.loads(ports)
    if pl:
        cat.append((f"{ip}{loc} : ports {pl} signalés ouverts",
                    f"Shodan InternetDB le {checked} — {conf}"))
    for p in pl:
        if p in DB_PORTS:
            cat.append((f"{ip} : port base de données {p} ({DB_PORTS[p]}) "
                        "signalé ouvert", f"Shodan InternetDB le {checked} — {conf}"))
    cp = json.loads(cpes)
    if cp:
        cat.append((f"{ip} : logiciels annoncés {cp}",
                    f"Shodan InternetDB le {checked} — bannière au moment du scan"))
    for label, cvss, epss, kev, v in rank_cves(idx, json.loads(vulns)):
        pots.append((f"{ip} : {v} — {label}", CVE_CAVEAT))


def disclose(c, target):
    """Rapport factuel pour un mainteneur : UNIQUEMENT de l'observable public,
    chaque ligne avec sa source et sa date. Les inférences sont marquées
    [POTENTIEL] et renvoyées au test autorisé. Rien n'est affirmé qu'on ne
    puisse montrer."""
    target = target.strip().lower().rstrip(".")
    idx = _cve_index(c)
    facts, cat, pots = [], [], []

    if _looks_ip(target):
        _host_block(c, target, idx, cat, pots)
    else:
        d = c.execute("SELECT ip,source,ct_not_after,last_seen FROM domains "
                      "WHERE name=?", (target,)).fetchone()
        if d:
            ip, srcd, _nota, last = d
            facts.append((f"domaine {target} connu publiquement"
                          + (f", résout vers {ip}" if ip else ""),
                          f"{srcd or 'crt.sh'}, vu le {last or '?'}"))
        em = c.execute("SELECT mx,spf,dmarc,checked_at FROM email_posture "
                       "WHERE domain=?", (target,)).fetchone()
        if em and em[0] and (not em[1] or not em[2]):
            manque = ", ".join(x for x, ok in (("SPF", em[1]), ("DMARC", em[2])) if not ok)
            facts.append((f"{target} reçoit du mail (MX) mais sans {manque} "
                          "— usurpation d'expéditeur possible",
                          f"DNS public, vu le {em[3]}"))
        t = c.execute("SELECT valid,days_left,problem,checked_at FROM tls_certs "
                      "WHERE host=?", (target,)).fetchone()
        if t and (t[2] or t[0] == 0):
            left = f" (expire dans {t[1]} j)" if t[1] is not None else ""
            facts.append((f"{target} : certificat TLS — {t[2] or 'invalide'}{left}",
                          f"transparence des certificats / handshake, vu le {t[3]}"))
        fp = c.execute("SELECT server,powered_by,generator,checked_at FROM "
                       "fingerprints WHERE domain=?", (target,)).fetchone()
        if fp and any(fp[:3]):
            srvv = ", ".join(x for x in fp[:3] if x)
            facts.append((f"{target} : versions annoncées dans les en-têtes — {srvv}",
                          f"en-tête HTTP (contact léger), vu le {fp[3]}"))
        for url, ch in c.execute("SELECT url,checked_at FROM dir_listing "
                                 "WHERE domain=?", (target,)):
            facts.append((f"listing de répertoire ouvert : {url}",
                          f"page publique (contact léger), vu le {ch}"))
        for url, kind, ch in c.execute("SELECT url,kind,checked_at FROM "
                                       "sensitive_files WHERE domain=?", (target,)):
            facts.append((f"fichier sensible exposé ({kind}) : {url}",
                          f"page publique (contact léger), vu le {ch}"))
        if d and d[0]:
            _host_block(c, d[0], idx, cat, pots)
        for url, params in c.execute("SELECT url,params FROM param_urls "
                                     "WHERE domain=? LIMIT 20", (target,)):
            pots.append((f"URL à paramètres : {url} (params: {params})",
                         "surface à tester pour injection — AUCUNE vulnérabilité "
                         "confirmée (simple candidat)"))
        like = f"%{target}%"
        for repo, path, url, conf, reason in c.execute(
                "SELECT repo,path,url,COALESCE(confidence,'moyen'),"
                "COALESCE(reason,'') FROM leaks WHERE url LIKE ? OR repo LIKE ? "
                "OR path LIKE ?", (like, like, like)):
            if conf == "faible":
                continue
            facts.append((f"secret potentiel ({conf}) dans un dépôt public : "
                          f"{repo}/{path} — {url}", f"GitHub code search ({reason})"))

    print(f"RAPPORT D'OBSERVATION — {target}")
    print("Observé uniquement depuis des sources publiques. Aucun test n'a été")
    print("effectué sur vos systèmes. But : vous permettre de vérifier et corriger.\n")
    if not facts and not cat and not pots:
        print("Rien en base pour cette cible (pas encore collectée, ou aucun signal).")
        return
    print("--- FAITS (vérifiables à l'identique par vous-même) ---")
    for line, src in facts or [("(aucun)", None)]:
        print(f"  [FAIT] {line}")
        if src:
            print(f"         source : {src}")
    print("\n--- SIGNALÉ PAR UN CATALOGUE PUBLIC (daté, à confirmer) ---")
    print("    Un catalogue voit la cible depuis SES scanners, à SA date : un port")
    print("    « ouvert » peut être filtré depuis ailleurs, ou avoir changé depuis.")
    for line, src in cat or [("(aucun)", None)]:
        print(f"  [OBSERVÉ] {line}")
        if src:
            print(f"            source : {src}")
    print("\n--- POTENTIEL (à confirmer par un test AUTORISÉ, sous mandat) ---")
    for line, note in pots or [("(aucun)", None)]:
        print(f"  [POTENTIEL] {line}")
        if note:
            print(f"              {note}")
    print("\nSeul l'observable public est listé ici. Confirmer un [OBSERVÉ] ou un")
    print("[POTENTIEL] exige votre autorisation écrite (test actif) — jamais sans.")
