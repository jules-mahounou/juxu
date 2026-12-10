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
    print("juxu — observatoire du Benin")
    print(f"  IP traitees            : {ip_tot}")
    print(f"  IP actives             : {ip_act}")
    print(f"  IP avec CVE            : {ip_cve}")
    print(f"  Domaines .bj connus    : {dom}")
    print(f"  Domaines usurpables    : {usurp}")
    print(f"  Certificats a probleme : {certko}")
    print(f"  CVE enrichies          : {cv}  (KEV: {kev})")
    print(f"  Fuites GitHub possibles: {leak}")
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
        score = max([idx.get(v, (0, 0, 0))[0] for v in vl], default=0)
        kev = any(idx.get(v, (0, 0, 0))[2] for v in vl)
        rows.append((kev, score, ip, json.loads(ports), vl))
    rows.sort(key=lambda r: (r[0], r[1]), reverse=True)
    for kev, score, ip, ports, vl in rows:
        tag = "[KEV] " if kev else (f"[CVSS {score}] " if score else "")
        line = f"{tag}{ip}  ports={ports}"
        if vl:
            line += f"  CVE={vl[:5]}"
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
    rows = sorted(((idx.get(v, (0, 0, 0))[2], idx.get(v, (0, 0, 0))[0],
                    idx.get(v, (0, 0, 0))[1], v) for v in vl), reverse=True)
    print(f"  CVE ({len(vl)}) :")
    for kev, cvss, epss, v in rows:
        tag = "[KEV] " if kev else ""
        detail = f"CVSS={cvss} EPSS={epss}" if cvss or epss else "(lance 'juxu cve' pour la gravité)"
        print(f"    {tag}{v}  {detail}")


def risk(c):
    """La liste priorisee : le plus dangereux d'abord."""
    print("=== PRIORITE 1 — vulnerabilites activement exploitees (KEV) ===")
    idx = _cve_index(c)
    kevs = {v for v, (_, _, k) in idx.items() if k}
    any_kev = False
    for ip, vulns in c.execute("SELECT ip,vulns FROM hosts WHERE vulns != '[]'"):
        bad = [v for v in json.loads(vulns) if v in kevs]
        if bad:
            any_kev = True
            print(f"  {ip}  -> {bad}")
    if not any_kev:
        print("  (aucune pour l'instant)")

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

    print("\n=== PRIORITE 4 — fuites de secrets GitHub ===")
    rows = c.execute("SELECT repo,path,url FROM leaks").fetchall()
    for repo, path, url in rows[:30]:
        print(f"  {repo}/{path}  -> {url}")
    if not rows:
        print("  (aucune, ou module non active)")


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
