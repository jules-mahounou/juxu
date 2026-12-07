"""
Module serve — tableau de bord de veille en direct (serveur local).

`juxu serve` lance un petit serveur HTTP (bibliotheque standard, zero dependance)
qui sert :
  - `/`          le tableau de bord (carte du Benin + tuiles + tableaux) ;
  - `/api/data`  l'etat courant de la base, en JSON.

La page se rafraichit toute seule : tant que le daemon collecte, la veille se met
a jour sous tes yeux. Le serveur n'ecoute que sur 127.0.0.1 (ta machine seule) et
sur un port peu banal pour eviter les collisions.
"""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .core import db, read, log

DEFAULT_PORT = 48723  # volontairement non standard


def payload():
    c = read()  # lecture seule : ne bloque pas le daemon qui ecrit
    try:
        kev = set(r[0] for r in c.execute("SELECT cve FROM cves WHERE kev=1"))
        cnt = lambda w: c.execute("SELECT COUNT(*) FROM " + w).fetchone()[0]
        kpis = {
            "actives": cnt("hosts WHERE has_data=1"),
            "domaines": cnt("domains"),
            "kev": cnt("cves WHERE kev=1"),
            "certs_ko": cnt("tls_certs WHERE valid=0 OR problem != ''"),
            "usurpables": cnt("email_posture WHERE mx=1 AND (spf=0 OR dmarc=0)"),
            "fuites": cnt("leaks"),
            "geo": cnt("geo"),
        }
        points = []
        for ip, ports, vulns, lat, lon, city, org in c.execute(
                "SELECT h.ip,h.ports,h.vulns,g.lat,g.lon,g.city,g.org "
                "FROM hosts h JOIN geo g ON h.ip=g.ip WHERE h.has_data=1"):
            vl = json.loads(vulns)
            level = ("kev" if any(v in kev for v in vl)
                     else "vuln" if vl else "ok")
            points.append({"ip": ip, "lat": lat, "lon": lon, "city": city,
                           "org": org, "ports": json.loads(ports),
                           "vulns": vl, "level": level})
        certs = [{"host": h, "problem": p, "days": d} for h, p, d in c.execute(
            "SELECT host,problem,days_left FROM tls_certs "
            "WHERE valid=0 OR problem != '' ORDER BY days_left LIMIT 100")]
        mails = [{"domain": d, "spf": s, "dmarc": m} for d, s, m in c.execute(
            "SELECT domain,spf,dmarc FROM email_posture "
            "WHERE mx=1 AND (spf=0 OR dmarc=0) LIMIT 100")]
        leaks = [{"repo": r, "path": p, "url": u} for r, p, u in c.execute(
            "SELECT repo,path,url FROM leaks LIMIT 100")]
        return {"kpis": kpis, "points": points, "certs": certs,
                "mails": mails, "leaks": leaks}
    finally:
        c.close()


PAGE = """<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>juxu — veille Benin</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<style>
 body{margin:0;font-family:system-ui,Arial,sans-serif;background:#0f1115;color:#e6e6e6}
 header{padding:.8rem 1.2rem;background:#161a21;border-bottom:1px solid #262c36;display:flex;align-items:center;gap:1rem;flex-wrap:wrap}
 h1{font-size:1.1rem;margin:0}
 .kpis{display:flex;gap:.7rem;flex-wrap:wrap;margin-left:auto}
 .t{background:#1b2027;border:1px solid #262c36;border-radius:10px;padding:.4rem .8rem;min-width:70px;text-align:center}
 .t .n{font-size:1.4rem;font-weight:700} .t .l{font-size:.7rem;color:#8b94a3}
 .t.red .n{color:#ff5d5d} .t.orange .n{color:#ffb020}
 #map{height:52vh} main{padding:1rem 1.2rem}
 .grid{display:grid;grid-template-columns:1fr 1fr;gap:1.2rem}
 @media(max-width:800px){.grid{grid-template-columns:1fr}}
 h2{font-size:.95rem;color:#b9c2d0;margin:.2rem 0 .5rem}
 table{border-collapse:collapse;width:100%;font-size:.82rem}
 th,td{border-bottom:1px solid #262c36;padding:.35rem .5rem;text-align:left}
 th{color:#8b94a3;font-weight:600}
 .legend{font-size:.75rem;color:#8b94a3} .dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin:0 .2rem 0 .6rem}
 a{color:#6ea8ff}
</style></head><body>
<header>
 <h1>juxu · veille Benin</h1>
 <span class="legend"><span class="dot" style="background:#ff5d5d"></span>KEV
  <span class="dot" style="background:#ffb020"></span>vulnerable
  <span class="dot" style="background:#4f9bff"></span>actif</span>
 <div class="kpis" id="kpis"></div>
</header>
<div id="map"></div>
<main>
 <div class="grid">
  <div><h2>Certificats a probleme</h2><table id="certs"></table></div>
  <div><h2>Domaines usurpables (mail sans SPF/DMARC)</h2><table id="mails"></table></div>
 </div>
 <h2 style="margin-top:1.2rem">Fuites GitHub</h2><table id="leaks"></table>
</main>
<script>
 const COLORS={kev:'#ff5d5d',vuln:'#ffb020',ok:'#4f9bff'};
 const map=L.map('map').setView([9.3,2.3],7);
 L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',
   {maxZoom:18,attribution:'&copy; OpenStreetMap'}).addTo(map);
 let layer=L.layerGroup().addTo(map);
 function tile(l,n,cls){return `<div class="t ${cls||''}"><div class="n">${n}</div><div class="l">${l}</div></div>`}
 function rows(el,data,cols){document.getElementById(el).innerHTML=
   '<tr>'+cols.map(c=>`<th>${c[0]}</th>`).join('')+'</tr>'+
   (data.length?data.map(d=>'<tr>'+cols.map(c=>`<td>${c[1](d)}</td>`).join('')+'</tr>').join(''):'<tr><td>—</td></tr>')}
 async function refresh(){
   const d=await (await fetch('/api/data')).json();const k=d.kpis;
   document.getElementById('kpis').innerHTML=
     tile('actifs',k.actives)+tile('domaines',k.domaines)+
     tile('KEV',k.kev,'red')+tile('certifs KO',k.certs_ko,'orange')+
     tile('usurpables',k.usurpables,'orange')+tile('fuites',k.fuites,'red');
   layer.clearLayers();
   d.points.forEach(p=>{if(p.lat==null)return;
     L.circleMarker([p.lat,p.lon],{radius:6,color:COLORS[p.level],
       fillColor:COLORS[p.level],fillOpacity:.8,weight:1})
      .bindPopup(`<b>${p.ip}</b><br>${p.city||''} — ${p.org||''}<br>ports: ${p.ports.join(', ')}`
        +(p.vulns.length?`<br>CVE: ${p.vulns.slice(0,5).join(', ')}`:'')).addTo(layer)});
   rows('certs',d.certs,[['Hote',d=>d.host],['Probleme',d=>d.problem||'invalide'],['Jours',d=>d.days??'']]);
   rows('mails',d.mails,[['Domaine',d=>d.domain],['SPF',d=>d.spf?'oui':'NON'],['DMARC',d=>d.dmarc?'oui':'NON']]);
   rows('leaks',d.leaks,[['Depot',d=>d.repo+'/'+d.path],['Lien',d=>`<a href="${d.url}" target="_blank">ouvrir</a>`]]);
 }
 refresh();setInterval(refresh,20000);
</script></body></html>"""


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        try:
            if self.path.startswith("/api/data"):
                body = json.dumps(payload()).encode()
                ctype = "application/json"
            elif self.path == "/" or self.path.startswith("/index"):
                body = PAGE.encode()
                ctype = "text/html; charset=utf-8"
            else:
                self.send_response(404); self.end_headers(); return
        except Exception as e:
            body = json.dumps({"error": str(e)}).encode()
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(port=DEFAULT_PORT):
    db().close()  # garantit que les tables existent (la lecture seule ne cree rien)
    addr = ("127.0.0.1", port)
    log(f"[serve] tableau de bord sur http://127.0.0.1:{port}  (Ctrl-C pour arreter)")
    try:
        ThreadingHTTPServer(addr, _H).serve_forever()
    except KeyboardInterrupt:
        log("[serve] arrete.")
    except OSError as e:
        log(f"[serve] impossible d'ouvrir le port {port}: {e} "
            f"(essaie --port avec une autre valeur)")
