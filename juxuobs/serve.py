"""
Module serve — tableau de bord de veille en direct (serveur local).

`juxu serve` lance un petit serveur HTTP (bibliotheque standard, zero dependance)
qui sert :
  - `/`          le tableau de bord (carte + tuiles + tables triables/cherchables) ;
  - `/api/data`  l'etat courant de la base, en JSON.

Lecture seule cote base (ne bloque pas le daemon). N'ecoute que sur 127.0.0.1,
sur un port peu banal.
"""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .core import db, read, log

DEFAULT_PORT = 48723  # volontairement non standard


def payload():
    c = read()  # lecture seule : ne bloque pas le daemon qui ecrit
    try:
        kev = set(r[0] for r in c.execute("SELECT cve FROM cves WHERE kev=1"))

        def level(vl):
            return "kev" if any(v in kev for v in vl) else "vuln" if vl else "ok"

        cnt = lambda w: c.execute("SELECT COUNT(*) FROM " + w).fetchone()[0]
        kpis = {
            "actives": cnt("hosts WHERE has_data=1"),
            "domaines": cnt("domains"),
            "kev": cnt("cves WHERE kev=1"),
            "certs_ko": cnt("tls_certs WHERE valid=0 OR problem != ''"),
            "usurpables": cnt("email_posture WHERE mx=1 AND (spf=0 OR dmarc=0)"),
            "fuites": cnt("leaks"),
        }

        hosts, points = [], []
        for ip, ports, vulns, lat, lon, city, org in c.execute(
                "SELECT h.ip,h.ports,h.vulns,g.lat,g.lon,g.city,g.org "
                "FROM hosts h LEFT JOIN geo g ON h.ip=g.ip WHERE h.has_data=1"):
            vl = json.loads(vulns); pl = json.loads(ports); lv = level(vl)
            hosts.append({"ip": ip, "city": city or "", "org": org or "",
                          "ports": pl, "ncve": len(vl), "level": lv,
                          "vulns": vl})
            if lat is not None:
                points.append({"ip": ip, "lat": lat, "lon": lon, "city": city,
                               "org": org, "ports": pl, "vulns": vl, "level": lv})

        domains = [{"name": n, "ip": ip or "", "not_after": na or ""}
                   for n, ip, na in c.execute(
                       "SELECT name,ip,ct_not_after FROM domains "
                       "ORDER BY name LIMIT 5000")]
        certs = [{"host": h, "problem": p, "days": d} for h, p, d in c.execute(
            "SELECT host,problem,days_left FROM tls_certs "
            "WHERE valid=0 OR problem != '' ORDER BY days_left LIMIT 2000")]
        mails = [{"domain": d, "spf": s, "dmarc": m} for d, s, m in c.execute(
            "SELECT domain,spf,dmarc FROM email_posture "
            "WHERE mx=1 AND (spf=0 OR dmarc=0) LIMIT 2000")]
        leaks = [{"repo": r, "path": p, "url": u} for r, p, u in c.execute(
            "SELECT repo,path,url FROM leaks LIMIT 2000")]
        return {"kpis": kpis, "points": points, "hosts": hosts,
                "domains": domains, "certs": certs, "mails": mails,
                "leaks": leaks}
    finally:
        c.close()


PAGE = r"""<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>juxu - veille Benin</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/gridjs/dist/theme/mermaid.min.css">
<script src="https://cdn.jsdelivr.net/npm/gridjs/dist/gridjs.umd.js"></script>
<style>
 body{margin:0;font-family:system-ui,Arial,sans-serif;background:#0f1115;color:#e6e6e6}
 header{padding:.7rem 1.2rem;background:#161a21;border-bottom:1px solid #262c36;display:flex;align-items:center;gap:1rem;flex-wrap:wrap}
 h1{font-size:1.1rem;margin:0}
 .legend{font-size:.75rem;color:#8b94a3}
 .dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin:0 .2rem 0 .6rem}
 .kpis{display:flex;gap:.6rem;flex-wrap:wrap;margin-left:auto}
 .t{background:#1b2027;border:1px solid #262c36;border-radius:10px;padding:.35rem .8rem;min-width:66px;text-align:center}
 .t .n{font-size:1.3rem;font-weight:700} .t .l{font-size:.68rem;color:#8b94a3}
 .t.red .n{color:#ff5d5d} .t.orange .n{color:#ffb020}
 #map{height:46vh}
 main{padding:1rem 1.2rem}
 .tabs{display:flex;gap:.4rem;flex-wrap:wrap;margin-bottom:.8rem}
 .tab{background:#1b2027;border:1px solid #262c36;color:#cfd6e0;border-radius:8px;padding:.4rem .9rem;cursor:pointer;font-size:.85rem}
 .tab.on{background:#2a3340;color:#fff;border-color:#3a4656}
 .kev{color:#ff5d5d;font-weight:600}.vuln{color:#ffb020;font-weight:600}.ok{color:#4f9bff}
 a{color:#6ea8ff}
 /* theme sombre pour Grid.js */
 .gridjs-container{color:#e6e6e6;width:100%}
 .gridjs-wrapper,.gridjs-footer,.gridjs-head{background:#0f1115;border-color:#262c36;box-shadow:none}
 table.gridjs-table{background:#141922}
 td.gridjs-td,th.gridjs-th{background:#1b2027;color:#e6e6e6;border-color:#262c36}
 th.gridjs-th{color:#8b94a3}
 input.gridjs-input{background:#1b2027;color:#e6e6e6;border:1px solid #262c36}
 .gridjs-pagination,.gridjs-summary{color:#8b94a3}
 .gridjs-pagination .gridjs-pages button{background:#1b2027;color:#e6e6e6;border-color:#262c36}
 .gridjs-pagination .gridjs-pages button.gridjs-currentPage{background:#2a3340}
</style></head><body>
<header>
 <h1>juxu &middot; veille Benin</h1>
 <span class="legend"><span class="dot" style="background:#ff5d5d"></span>KEV
  <span class="dot" style="background:#ffb020"></span>vulnerable
  <span class="dot" style="background:#4f9bff"></span>actif</span>
 <div class="kpis" id="kpis"></div>
</header>
<div id="map"></div>
<main>
 <div class="tabs" id="tabs"></div>
 <div id="grid"></div>
</main>
<script>
 const COLORS={kev:'#ff5d5d',vuln:'#ffb020',ok:'#4f9bff'};
 const map=L.map('map').setView([8.5,2.3],7);
 L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',
   {maxZoom:18,attribution:'&copy; OpenStreetMap'}).addTo(map);
 let layer=L.layerGroup().addTo(map);
 let DATA=null, grid=null, current='hosts';

 function tile(l,n,cls){return `<div class="t ${cls||''}"><div class="n">${n}</div><div class="l">${l}</div></div>`}
 const H=gridjs.html;

 const TABS={
   hosts:{label:'Hotes actifs', n:d=>d.hosts.length,
     cols:['IP','Ville','Operateur','Ports','CVE','Risque'],
     rows:d=>d.hosts.map(h=>[h.ip,h.city,h.org,h.ports.join(', '),h.ncve,
        H(`<span class="${h.level}">${h.level}</span>`)])},
   domains:{label:'Domaines .bj', n:d=>d.domains.length,
     cols:['Domaine','IP','Cert. expire (CT)'],
     rows:d=>d.domains.map(x=>[x.name,x.ip,x.not_after])},
   certs:{label:'Certificats KO', n:d=>d.certs.length,
     cols:['Hote','Probleme','Jours'],
     rows:d=>d.certs.map(x=>[x.host,x.problem||'invalide',x.days??''])},
   mails:{label:'Email usurpable', n:d=>d.mails.length,
     cols:['Domaine','SPF','DMARC'],
     rows:d=>d.mails.map(x=>[x.domain,x.spf?'oui':'NON',x.dmarc?'oui':'NON'])},
   leaks:{label:'Fuites GitHub', n:d=>d.leaks.length,
     cols:['Depot','Lien'],
     rows:d=>d.leaks.map(x=>[x.repo+'/'+x.path,H(`<a href="${x.url}" target="_blank">ouvrir</a>`)])},
 };

 function drawTabs(){
   document.getElementById('tabs').innerHTML=Object.keys(TABS).map(k=>
     `<div class="tab ${k===current?'on':''}" data-k="${k}">${TABS[k].label} (${TABS[k].n(DATA)})</div>`).join('');
   document.querySelectorAll('.tab').forEach(t=>t.onclick=()=>{current=t.dataset.k;drawTabs();drawGrid()});
 }
 function drawGrid(){
   const t=TABS[current], cfg={columns:t.cols,data:t.rows(DATA),
     search:true,sort:true,pagination:{limit:15},
     language:{search:{placeholder:'Rechercher...'},pagination:{previous:'<',next:'>',showing:'',results:()=>''}}};
   if(grid){grid.updateConfig(cfg).forceRender();}
   else{grid=new gridjs.Grid(cfg);grid.render(document.getElementById('grid'));}
 }
 function drawMap(){
   layer.clearLayers();
   DATA.points.forEach(p=>{L.circleMarker([p.lat,p.lon],{radius:6,color:COLORS[p.level],
     fillColor:COLORS[p.level],fillOpacity:.8,weight:1})
    .bindPopup(`<b>${p.ip}</b><br>${p.city||''} - ${p.org||''}<br>ports: ${p.ports.join(', ')}`
      +(p.vulns.length?`<br>CVE: ${p.vulns.slice(0,5).join(', ')}`:'')).addTo(layer)});
 }
 async function refresh(){
   DATA=await (await fetch('/api/data')).json();const k=DATA.kpis;
   document.getElementById('kpis').innerHTML=
     tile('actifs',k.actives)+tile('domaines',k.domaines)+tile('KEV',k.kev,'red')
     +tile('certifs KO',k.certs_ko,'orange')+tile('usurpables',k.usurpables,'orange')
     +tile('fuites',k.fuites,'red');
   drawMap();drawTabs();drawGrid();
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
