"""
CLI unifiee de juxu + pipeline de fond (daemon).

Tout passe par une seule commande `juxu <sous-commande>`. Le daemon enchaine
les modules PASSIFS en boucle et refait une passe chaque semaine (les sources se
rafraichissent a ce rythme). Le module tls (handshake) et le module leaks (jeton
GitHub) sont inclus mais clairement signales.
"""

import os
import sys
import time
import platform
import argparse
import subprocess

from .core import db, log, LOG, BASE, is_active
from . import (ipscan, ct, dnsx, tls, cve, leaks, geo, report, serve, vault,
               expired, paramurls, dirlist, sensitive, fingerprint,
               winsvc, logwatch)

RESCAN_DAYS = 7


def _pipeline(workers=10):
    """Une passe. Chaque module ne tourne QUE si is_active() l'autorise
    (flag dash + fenetre horaire + disjoncteur contact leger). Un echec
    n'arrete pas le reste. Le niveau de chaque module (passif / contact leger)
    est fige dans core.MODULES ; ici on ne fait qu'obeir a la config."""
    c = db()
    steps = [
        ("ip",    lambda: (ipscan.fetch_ranges(c), ipscan.scan(c, workers=workers))),
        ("geo",   lambda: geo.enrich(c)),
        ("ct",    lambda: ct.discover(c)),
        ("dns",   lambda: dnsx.posture(c)),
        ("tls",   lambda: tls.audit(c)),
        ("cve",   lambda: cve.enrich(c)),
        ("leaks", lambda: leaks.hunt(c)),
        ("expired",   lambda: expired.check(c)),
        ("paramurls", lambda: paramurls.collect(c)),
        ("dirlist",     lambda: dirlist.scan(c)),
        ("sensitive",   lambda: sensitive.scan(c)),
        ("fingerprint", lambda: fingerprint.scan(c)),
        ("winsvc",   lambda: winsvc.snapshot(c)),
        ("logwatch", lambda: logwatch.check(c)),
    ]
    for nom, fn in steps:
        if not is_active(c, nom):
            log(f"[{nom}] desactive (config) — ignore.")
            continue
        try:
            fn()
        except KeyboardInterrupt:
            log("Interrompu."); c.close(); raise
        except Exception as e:
            log(f"[{nom}] erreur ignoree: {e}")
    c.close()


def run_daemon(workers):
    log("Service juxu (observatoire) demarre — modules actifs pilotes par la "
        "config (dash). Le contact leger reste coupe tant que le disjoncteur "
        "'light_contact_master' n'est pas arme.")
    while True:
        try:
            _pipeline(workers=workers)
            log(f"Passe complete. Prochaine passe dans {RESCAN_DAYS} jours.")
            time.sleep(RESCAN_DAYS * 86400)
            c = db(); c.execute("UPDATE ranges SET done=0"); c.commit(); c.close()
        except KeyboardInterrupt:
            log("Daemon arrete."); return
        except Exception as e:
            log(f"Erreur daemon: {e} — nouvel essai dans 1 h.")
            time.sleep(3600)


def _watch():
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


def _upgrade():
    print(f"git pull dans {BASE} ...")
    subprocess.run(["git", "-C", BASE, "pull"])


def _update():
    """Mise a jour complete : telecharge (git pull), reinstalle les dependances,
    et RELANCE la tache de fond pour charger le nouveau code (l'etape qu'on
    faisait a la main). Sous Windows, delegue le redemarrage a
    update_windows.ps1 (qui demande l'elevation UAC si la tache l'exige)."""
    print(f"[update] telechargement (git pull) dans {BASE} ...")
    r = subprocess.run(["git", "-C", BASE, "pull", "--ff-only"])
    if r.returncode != 0:
        print("[update] git pull a echoue (conflit local ?). Rien n'a ete applique.")
        return
    print("[update] reinstallation du paquet (au cas ou des dependances changent)...")
    subprocess.run([sys.executable, "-m", "pip", "install", "-e", BASE, "-q"])
    if platform.system() == "Windows":
        ps = os.path.join(BASE, "update_windows.ps1")
        if os.path.exists(ps):
            print("[update] redemarrage de la tache de fond (une fenetre UAC peut s'ouvrir)...")
            subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy",
                            "Bypass", "-File", ps])
        else:
            print("[update] update_windows.ps1 absent — relance la tache a la main :")
            print("         Stop-ScheduledTask -TaskName juxu ; Start-ScheduledTask -TaskName juxu")
    else:
        print("[update] relance le service/daemon manuellement pour charger le nouveau code.")
    print("[update] termine.")


def main():
    p = argparse.ArgumentParser(
        prog="juxu",
        description="Observatoire (passif) de la surface d'attaque du Benin.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("ranges", help="[ip] prefixes du Benin (RIPEstat)")
    s = sub.add_parser("scan", help="[ip] enrichit chaque IP (InternetDB)")
    s.add_argument("--cidr"); s.add_argument("--workers", type=int, default=10)
    s.add_argument("--max", type=int)

    cp = sub.add_parser("ct", help="[ct] decouvre les domaines .bj (crt.sh)")
    cp.add_argument("--query", default="%.bj", help="ex: %%.gouv.bj")
    sub.add_parser("email", help="[dns] posture MX/SPF/DMARC des domaines")
    sub.add_parser("tls", help="[tls] hygiene des certificats (handshake leger)")
    sub.add_parser("cve", help="[cve] gravite via CVEDB (CVSS/EPSS/KEV)")
    sub.add_parser("expired", help="[expired] domaines expires (RDAP, passif)")
    sub.add_parser("paramurls", help="[paramurls] URLs a parametres (Wayback, passif)")
    sub.add_parser("dirlist", help="[dirlist] directory listing ouvert (CONTACT LEGER)")
    sub.add_parser("sensitive", help="[sensitive] fichiers sensibles exposes (CONTACT LEGER)")
    sub.add_parser("fingerprint", help="[fingerprint] empreinte de version (CONTACT LEGER)")
    sub.add_parser("winsvc", help="[winsvc] instantane des services Windows (local)")
    sub.add_parser("logwatch", help="[logwatch] echecs de connexion locaux (local)")
    sub.add_parser("geo", help="[geo] geolocalise les hotes actifs (pour la carte)")
    lk = sub.add_parser("leaks", help="[leaks] secrets .bj sur GitHub (jeton requis)")
    lk.add_argument("--domain", help="cible un domaine precis, ex: exemple.bj")
    sv = sub.add_parser("serve", help="tableau de bord de veille en direct (serveur local)")
    sv.add_argument("--port", type=int, default=serve.DEFAULT_PORT)

    sec = sub.add_parser("secret", help="gerer les cles API (GitHub, Shodan...)")
    ss = sec.add_subparsers(dest="seccmd", required=True)
    sa = ss.add_parser("add", help="ajouter une cle")
    sa.add_argument("--service", default="github")
    sa.add_argument("--label", required=True)
    sa.add_argument("--token", required=True)
    ss.add_parser("list", help="lister les cles (masquees)")
    sr = ss.add_parser("rm", help="supprimer une cle par son id")
    sr.add_argument("id")

    d = sub.add_parser("daemon", help="pipeline en boucle (service de fond) — "
                                      "modules pilotes par la config du dash")
    d.add_argument("--workers", type=int, default=10)

    sub.add_parser("stats", help="resume chiffre")
    sub.add_parser("status", help="etat du daemon + resume")
    h = sub.add_parser("hits", help="services trouves, tries par gravite")
    h.add_argument("--port", type=int); h.add_argument("--vuln", action="store_true")
    h.add_argument("--search")
    ho = sub.add_parser("host", help="detail d'une IP (ports + CVE + geo)")
    ho.add_argument("ip")
    dc = sub.add_parser("disclose", help="rapport factuel pour un mainteneur "
                                         "(domaine ou IP) : faits sources+dates, "
                                         "inferences marquees [POTENTIEL]")
    dc.add_argument("target", help="ex: exemple.bj  ou  41.x.x.x")
    sub.add_parser("risk", help="liste priorisee (le plus dangereux d'abord)")
    sub.add_parser("report", help="genere report.html")
    sub.add_parser("watch", help="suit le journal en direct")
    sub.add_parser("upgrade", help="met a jour juxu (git pull simple)")
    sub.add_parser("update", help="mise a jour complete : pull + reinstall + relance la tache")

    a = p.parse_args()

    if a.cmd == "watch":
        _watch(); return
    if a.cmd == "upgrade":
        _upgrade(); return
    if a.cmd == "update":
        _update(); return
    if a.cmd == "daemon":
        run_daemon(a.workers); return
    if a.cmd == "serve":
        serve.serve(a.port); return
    if a.cmd == "secret":
        if a.seccmd == "add":
            vault.add(a.service, a.label, a.token); print("cle ajoutee.")
        elif a.seccmd == "rm":
            vault.remove(a.id); print("cle supprimee.")
        else:
            ks = vault.listing()
            if not ks:
                print("aucune cle. Ajoute-en une : "
                      "juxu secret add --label perso --token ghp_...")
            for k in ks:
                print(f"  [{k['id']}] {k['service']:8} {k['label']:20} "
                      f"{k['token']:14} statut={k['status']}")
        return

    c = db()
    try:
        if a.cmd == "ranges":
            ipscan.fetch_ranges(c)
        elif a.cmd == "scan":
            if c.execute("SELECT COUNT(*) FROM ranges").fetchone()[0] == 0:
                ipscan.fetch_ranges(c)
            ipscan.scan(c, [a.cidr] if a.cidr else None, a.workers, a.max)
        elif a.cmd == "ct":
            ct.discover(c, a.query)
        elif a.cmd == "email":
            dnsx.posture(c)
        elif a.cmd == "tls":
            tls.audit(c)
        elif a.cmd == "cve":
            cve.enrich(c)
        elif a.cmd == "expired":
            expired.check(c)
        elif a.cmd == "paramurls":
            paramurls.collect(c)
        elif a.cmd == "dirlist":
            dirlist.scan(c)
        elif a.cmd == "sensitive":
            sensitive.scan(c)
        elif a.cmd == "fingerprint":
            fingerprint.scan(c)
        elif a.cmd == "winsvc":
            winsvc.snapshot(c)
        elif a.cmd == "logwatch":
            logwatch.check(c)
        elif a.cmd == "geo":
            geo.enrich(c)
        elif a.cmd == "leaks":
            leaks.hunt(c, a.domain)
        elif a.cmd == "stats":
            report.stats(c)
        elif a.cmd == "status":
            report.status(c)
        elif a.cmd == "hits":
            report.hits(c, a)
        elif a.cmd == "host":
            report.host(c, a.ip)
        elif a.cmd == "disclose":
            report.disclose(c, a.target)
        elif a.cmd == "risk":
            report.risk(c)
        elif a.cmd == "report":
            report.html(c)
    finally:
        c.close()


if __name__ == "__main__":
    main()
