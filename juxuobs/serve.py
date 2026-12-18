"""
Module serve - tableau de bord de veille en direct (serveur local).

`juxu serve` lance un petit serveur HTTP (bibliotheque standard, zero dependance)
qui sert `/` (le dashboard) et `/api/data` (l'etat courant, en JSON).
Lecture seule cote base. N'ecoute que sur 127.0.0.1, sur un port peu banal.

Design aligne sur l'admin xyd : dark monochrome, sidebar, cartes, pills de statut.
"""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .core import (db, read, log, setting, set_setting, MODULES,
                   DB_PORTS, RISKY_SUBS)
from . import vault

DEFAULT_PORT = 48723  # volontairement non standard


def payload():
    c = read()  # lecture seule : ne bloque pas le daemon qui ecrit
    try:
        cve_rows = {r[0]: [r[1], r[2], r[3]] for r in
                    c.execute("SELECT cve,cvss,epss,kev FROM cves")}
        kev = set(v for v, (_, _, k) in cve_rows.items() if k)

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
            "db_exposees": 0,   # rempli plus bas (derive des hotes)
            "sousdom": 0,
        }
        hosts, points = [], []
        for ip, ports, vulns, lat, lon, city, org in c.execute(
                "SELECT h.ip,h.ports,h.vulns,g.lat,g.lon,g.city,g.org "
                "FROM hosts h LEFT JOIN geo g ON h.ip=g.ip WHERE h.has_data=1"):
            vl = json.loads(vulns); pl = json.loads(ports); lv = level(vl)
            hosts.append({"ip": ip, "city": city or "", "org": org or "",
                          "ports": pl, "vulns": vl, "level": lv})
            if lat is not None:
                points.append({"ip": ip, "lat": lat, "lon": lon, "city": city,
                               "org": org, "ports": pl, "vulns": vl, "level": lv})
        # --- Signaux derives (aucune requete reseau : on lit ce qu'on a deja) ---
        db_exposed = []
        for h in hosts:
            for p in h["ports"]:
                if p in DB_PORTS:
                    db_exposed.append({"ip": h["ip"], "port": p,
                                       "service": DB_PORTS[p],
                                       "city": h["city"], "org": h["org"]})
        risky_subs = [{"name": n, "ip": ip or ""} for n, ip in c.execute(
            "SELECT name, ip FROM domains") if n.split(".")[0] in RISKY_SUBS]
        kpis["db_exposees"] = len(db_exposed)
        kpis["sousdom"] = len(risky_subs)

        domains = [{"name": n, "ip": ip or "", "not_after": na or ""}
                   for n, ip, na in c.execute(
                       "SELECT name,ip,ct_not_after FROM domains ORDER BY name LIMIT 5000")]
        certs = [{"host": h, "problem": p, "days": d} for h, p, d in c.execute(
            "SELECT host,problem,days_left FROM tls_certs "
            "WHERE valid=0 OR problem != '' ORDER BY days_left LIMIT 2000")]
        mails = [{"domain": d, "spf": s, "dmarc": m} for d, s, m in c.execute(
            "SELECT domain,spf,dmarc FROM email_posture "
            "WHERE mx=1 AND (spf=0 OR dmarc=0) LIMIT 2000")]
        leaks = [{"repo": r, "path": p, "url": u, "confidence": cf, "reason": rs}
                 for r, p, u, cf, rs in c.execute(
            "SELECT repo,path,url,COALESCE(confidence,'moyen'),"
            "COALESCE(reason,'') FROM leaks ORDER BY CASE confidence "
            "WHEN 'eleve' THEN 0 WHEN 'moyen' THEN 1 ELSE 2 END LIMIT 2000")]
        expired_rows = [{"domain": d, "expiry": e, "status": s}
                        for d, e, s in c.execute(
            "SELECT domain,expiry,status FROM domain_reg "
            "WHERE status IN ('expire','bientot') ORDER BY expiry LIMIT 2000")]
        param_rows = [{"url": u, "domain": dm, "params": p}
                      for u, dm, p in c.execute(
            "SELECT url,domain,params FROM param_urls ORDER BY domain LIMIT 5000")]
        dir_rows = [{"url": u, "domain": dm} for u, dm in c.execute(
            "SELECT url,domain FROM dir_listing ORDER BY domain LIMIT 2000")]
        sens_rows = [{"url": u, "domain": dm, "kind": k} for u, dm, k in c.execute(
            "SELECT url,domain,kind FROM sensitive_files ORDER BY domain LIMIT 2000")]
        fp_rows = [{"domain": dm, "server": s, "powered": p, "generator": g}
                   for dm, s, p, g in c.execute(
            "SELECT domain,server,powered_by,generator FROM fingerprints "
            "WHERE server!='' OR powered_by!='' OR generator!='' "
            "ORDER BY domain LIMIT 3000")]
        winsvc_rows = [{"name": nm, "display": dp, "state": st, "start": sm}
                       for nm, dp, st, sm in c.execute(
            "SELECT name,display,state,start_type FROM win_services "
            "ORDER BY state DESC, name LIMIT 3000")]
        sec_rows = [{"kind": k, "detail": dt, "at": at} for k, dt, at in c.execute(
            "SELECT kind,detail,at FROM sec_events ORDER BY id DESC LIMIT 500")]
        cfg = {
            "modules": [{"name": m, "level": lvl,
                         "enabled": setting(c, f"enabled.{m}", "0") == "1"}
                        for m, lvl in MODULES.items()],
            "light_contact_master": setting(c, "light_contact_master", "0") == "1",
            "active_until": setting(c, "active_until", ""),
            "tls_verify_auto": setting(c, "tls.verify_auto", "0") == "1",
        }
        return {"kpis": kpis, "points": points, "hosts": hosts,
                "domains": domains, "certs": certs, "mails": mails,
                "leaks": leaks, "secrets": vault.listing(masked=True),
                "cvemap": cve_rows, "config": cfg,
                "db_exposed": db_exposed, "risky_subs": risky_subs,
                "expired": expired_rows, "paramurls": param_rows,
                "dirlist": dir_rows, "sensitive": sens_rows,
                "fingerprint": fp_rows, "winsvc": winsvc_rows,
                "logwatch": sec_rows}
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
 :root{--bg:#000;--side:#070707;--grey:#c6c6c6;--text:#ededed;--muted:#8c8c8c;--dim:#5c5c5c;
   --card:#0c0c0c;--card2:#141414;--hover:#1a1a1a;--line:#222;--line2:#2e2e2e;
   --danger:#e5484d;--ok:#46a758;--warn:#f5a524;--info:#5b9cf5;--r:12px;--sidew:236px}
 *{box-sizing:border-box}
 html,body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Arial,sans-serif;font-size:14px}
 a{color:inherit;text-decoration:none}
 .app{display:grid;grid-template-columns:var(--sidew) 1fr;min-height:100vh}
 aside{position:sticky;top:0;height:100vh;background:var(--side);border-right:1px solid var(--line);display:flex;flex-direction:column;padding:14px 10px;overflow:auto}
 .brand{display:flex;align-items:center;gap:8px;padding:6px 8px}
 .brand b{font-size:16px}.brand span{color:var(--muted);font-size:11px;border:1px solid var(--line);border-radius:6px;padding:1px 6px}
 .navsec{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--dim);padding:14px 10px 6px;font-weight:600}
 nav a{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:9px;color:var(--muted);font-weight:500;margin:1px 0;cursor:pointer}
 nav a:hover{background:var(--hover);color:var(--text)}
 nav a.on{background:var(--card2);color:var(--text);box-shadow:inset 0 0 0 1px var(--line)}
 nav a .cnt{margin-left:auto;font-size:11px;font-weight:700;padding:1px 7px;border-radius:20px;background:var(--line);color:var(--grey)}
 nav a .cnt.hot{background:#3b311c;color:#f2c25c}
 nav a .cnt.bad{background:#3a1d1e;color:#ff8a8d}
 .top{position:sticky;top:0;z-index:6;height:60px;display:flex;align-items:center;gap:12px;padding:0 24px;background:rgba(0,0,0,.82);backdrop-filter:blur(12px);border-bottom:1px solid var(--line)}
 .crumbs{color:var(--muted);font-weight:500}.crumbs b{color:var(--text)}
 .legend{margin-left:auto;font-size:.75rem;color:var(--muted)}
 .dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin:0 .2rem 0 .7rem}
 main{padding:20px 24px}
 .kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:12px;margin-bottom:18px}
 @media(max-width:1100px){.kpis{grid-template-columns:repeat(3,1fr)}}
 .kpi{background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:16px}
 .kpi .n{font-size:1.7rem;font-weight:700}.kpi .l{color:var(--muted);font-size:12px;font-weight:600;margin-top:2px}
 .kpi.red .n{color:var(--danger)}.kpi.warn .n{color:var(--warn)}
 .card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:14px}
 #map{height:58vh;border-radius:var(--r);overflow:hidden;border:1px solid var(--line)}
 .pill{font-size:11px;font-weight:600;padding:2px 9px;border-radius:20px;background:var(--card2);border:1px solid var(--line);color:var(--grey);white-space:nowrap}
 .pill.bad{color:#ff8a8d;border-color:#3a1d1e;background:#1d0f10}
 .pill.warn{color:#f2c25c;border-color:#3b311c;background:#171206}
 .pill.ok{color:#6cc77c;border-color:#1f3b25;background:#0d1a10}
 .hostlink{color:var(--info);cursor:pointer;font-weight:600}
 .kev{color:var(--danger);font-weight:600}.vuln{color:var(--warn);font-weight:600}.ok{color:var(--info)}
 /* Grid.js -> theme xyd */
 .gridjs-container{color:var(--text);width:100%}
 .gridjs-wrapper,.gridjs-footer,.gridjs-head{background:transparent;border-color:var(--line);box-shadow:none}
 table.gridjs-table{background:transparent}
 td.gridjs-td,th.gridjs-th{background:var(--card);color:var(--text);border-color:var(--line)}
 th.gridjs-th{color:var(--muted)}
 input.gridjs-input{background:var(--card2);color:var(--text);border:1px solid var(--line);border-radius:9px}
 .gridjs-pagination,.gridjs-summary{color:var(--muted)}
 .gridjs-pagination .gridjs-pages button{background:var(--card2);color:var(--text);border-color:var(--line)}
 .gridjs-pagination .gridjs-pages button.gridjs-currentPage{background:var(--hover)}
 /* tables simples + formulaire secrets */
 table.plain{border-collapse:collapse;width:100%;max-width:820px}
 .plain th,.plain td{border-bottom:1px solid var(--line);padding:.5rem .6rem;text-align:left}
 .plain th{color:var(--muted);font-weight:600}
 #addf select,#addf input{background:var(--card2);color:var(--text);border:1px solid var(--line);border-radius:9px;padding:.5rem .6rem}
 button{font:inherit;font-weight:600;border:1px solid transparent;border-radius:9px;padding:8px 14px;cursor:pointer;background:var(--grey);color:#000}
 button.ghost{background:transparent;color:var(--text);border-color:var(--line2)}
 button.rm{background:transparent;color:var(--danger);border-color:#3a1d1e;padding:5px 10px}
 button.tgl{background:transparent;color:var(--muted);border-color:var(--line2);min-width:70px}
 button.tgl.tgl-on{background:var(--ok);color:#001b07;border-color:transparent}
 /* modal detail hote */
 .ovl{position:fixed;inset:0;background:rgba(0,0,0,.6);display:none;align-items:center;justify-content:center;z-index:20}
 .ovl.on{display:flex}
 .modal{background:var(--card);border:1px solid var(--line2);border-radius:var(--r);max-width:620px;width:92%;max-height:84vh;overflow:auto;padding:20px}
 .modal h3{margin:.1rem 0 .2rem}.modal .meta{color:var(--muted);font-size:13px;margin-bottom:12px}
 .cverow{display:flex;justify-content:space-between;gap:10px;padding:6px 0;border-bottom:1px solid var(--line);font-size:13px}
 .x{float:right;color:var(--muted)}
</style></head><body>
<div class="app">
 <aside>
  <div class="brand"><b>juxu</b><span>veille BJ</span></div>
  <div class="navsec">Vue</div>
  <nav id="nav-vue"></nav>
  <div class="navsec">Donnees</div>
  <nav id="nav-data"></nav>
  <div class="navsec">Config</div>
  <nav id="nav-cfg"></nav>
 </aside>
 <div>
  <div class="top">
   <div class="crumbs">juxu&nbsp;/&nbsp;<b id="crumb">Carte</b></div>
   <span class="legend"><span class="dot" style="background:var(--danger)"></span>KEV
    <span class="dot" style="background:var(--warn)"></span>vulnerable
    <span class="dot" style="background:var(--info)"></span>actif</span>
  </div>
  <main>
   <div class="kpis" id="kpis"></div>
   <div id="map"></div>
   <div id="grid" style="display:none"></div>
  </main>
 </div>
</div>
<div class="ovl" id="ovl"><div class="modal" id="modal"></div></div>
<script>
 const COLORS={kev:'var(--danger)',vuln:'var(--warn)',ok:'var(--info)'};
 const RAW={kev:'#e5484d',vuln:'#f5a524',ok:'#5b9cf5'};
 const map=L.map('map',{zoomControl:true}).setView([8.6,2.3],7);
 L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',{maxZoom:18,attribution:'&copy; OpenStreetMap'}).addTo(map);
 let layer=L.layerGroup().addTo(map);
 let DATA=null, grid=null, view='carte';
 const H=gridjs.html;
 const esc=s=>(s||'').replace(/[<>&"]/g,c=>({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;'}[c]));

 const VIEWS={
  carte:{sec:'vue',label:'Carte',cnt:d=>d.points.length},
  hosts:{sec:'data',label:'Hotes actifs',cnt:d=>d.hosts.length,
    cols:['IP','Ville','Operateur','Ports','CVE','Risque'],
    rows:d=>d.hosts.map(h=>{const cls=h.level==='kev'?'bad':h.level==='vuln'?'warn':'';
      return [H(`<a class="hostlink" data-ip="${h.ip}">${h.ip}</a>`),h.city,h.org,h.ports.join(', '),
        H(h.vulns.length?`<span class="pill ${cls}">${h.vulns.length} CVE</span>`:'<span class="pill ok">0</span>'),
        H(`<span class="${h.level}">${h.level}</span>`)]})},
  domains:{sec:'data',label:'Domaines .bj',cnt:d=>d.domains.length,
    cols:['Domaine','IP','Cert. expire (CT)'],rows:d=>d.domains.map(x=>[x.name,x.ip,x.not_after])},
  certs:{sec:'data',label:'Certificats KO',cnt:d=>d.certs.length,bad:true,
    cols:['Hote','Probleme','Jours'],rows:d=>d.certs.map(x=>[x.host,x.problem||'invalide',x.days??''])},
  mails:{sec:'data',label:'Email usurpable',cnt:d=>d.mails.length,
    cols:['Domaine','SPF','DMARC'],rows:d=>d.mails.map(x=>[x.domain,x.spf?'oui':'NON',x.dmarc?'oui':'NON'])},
  leaks:{sec:'data',label:'Fuites GitHub',cnt:d=>d.leaks.filter(x=>x.confidence!=='faible').length,bad:true,
    cols:['Confiance','Depot','Raison','Lien'],rows:d=>d.leaks.filter(x=>x.confidence!=='faible').map(x=>[x.confidence||'moyen',x.repo+'/'+x.path,x.reason||'',H(`<a href="${x.url}" target="_blank" class="hostlink">ouvrir</a>`)])},
  bdd:{sec:'data',label:'BDD exposees',cnt:d=>(d.db_exposed||[]).length,bad:true,
    cols:['IP','Port','Service','Ville','Operateur'],
    rows:d=>(d.db_exposed||[]).map(x=>[H(`<a class="hostlink" data-ip="${x.ip}">${x.ip}</a>`),x.port,x.service,x.city,x.org])},
  sousdom:{sec:'data',label:'Sous-domaines sensibles',cnt:d=>(d.risky_subs||[]).length,
    cols:['Sous-domaine','IP'],rows:d=>(d.risky_subs||[]).map(x=>[x.name,x.ip])},
  expired:{sec:'data',label:'Domaines expires',cnt:d=>(d.expired||[]).length,bad:true,
    cols:['Domaine','Expiration','Statut'],
    rows:d=>(d.expired||[]).map(x=>[x.domain,x.expiry,H(`<span class="pill ${x.status==='expire'?'bad':'warn'}">${x.status}</span>`)])},
  paramurls:{sec:'data',label:'URLs a parametres',cnt:d=>(d.paramurls||[]).length,
    cols:['URL','Parametres'],
    rows:d=>(d.paramurls||[]).map(x=>[H(`<a href="${esc(x.url)}" target="_blank" class="hostlink">${esc(x.url).slice(0,90)}</a>`),x.params])},
  dirlist:{sec:'data',label:'Listings ouverts',cnt:d=>(d.dirlist||[]).length,bad:true,
    cols:['URL','Domaine'],
    rows:d=>(d.dirlist||[]).map(x=>[H(`<a href="${esc(x.url)}" target="_blank" class="hostlink">${esc(x.url)}</a>`),x.domain])},
  sensitive:{sec:'data',label:'Fichiers sensibles',cnt:d=>(d.sensitive||[]).length,bad:true,
    cols:['URL','Type','Domaine'],
    rows:d=>(d.sensitive||[]).map(x=>[H(`<a href="${esc(x.url)}" target="_blank" class="hostlink">${esc(x.url)}</a>`),H(`<span class="pill bad">${esc(x.kind)}</span>`),x.domain])},
  fingerprint:{sec:'data',label:'Empreintes',cnt:d=>(d.fingerprint||[]).length,
    cols:['Domaine','Server','X-Powered-By','Generator'],
    rows:d=>(d.fingerprint||[]).map(x=>[x.domain,x.server,x.powered,x.generator])},
  winsvc:{sec:'data',label:'Services Windows',cnt:d=>(d.winsvc||[]).length,
    cols:['Nom','Affichage','Etat','Demarrage'],
    rows:d=>(d.winsvc||[]).map(x=>[x.name,x.display,H(`<span class="pill ${x.state==='Running'?'ok':''}">${esc(x.state)}</span>`),x.start])},
  logwatch:{sec:'data',label:'Journal securite',cnt:d=>(d.logwatch||[]).length,
    cols:['Type','Valeur','Quand'],rows:d=>(d.logwatch||[]).map(x=>[x.kind,x.detail,x.at])},
  secrets:{sec:'cfg',label:'Cles / secrets',cnt:d=>(d.secrets||[]).length},
  reglages:{sec:'cfg',label:'Reglages',cnt:d=>(d.config?d.config.modules.length:0)},
 };

 function drawNav(){
  const groups={vue:'nav-vue',data:'nav-data',cfg:'nav-cfg'};
  for(const g in groups)document.getElementById(groups[g]).innerHTML='';
  for(const k in VIEWS){const v=VIEWS[k];const n=v.cnt(DATA);
    const cls=v.bad&&n>0?'bad':(k==='hosts'&&DATA.kpis.kev>0?'':'');
    const a=document.createElement('a');a.className=(k===view?'on':'');a.dataset.k=k;
    a.innerHTML=`${v.label}<span class="cnt ${cls}">${n}</span>`;
    a.onclick=()=>{view=k;render()};
    document.getElementById(groups[v.sec]).appendChild(a)}
 }
 function kpi(l,n,cls){return `<div class="kpi ${cls||''}"><div class="n">${n}</div><div class="l">${l}</div></div>`}
 function drawKpis(){const k=DATA.kpis;
   document.getElementById('kpis').innerHTML=
     kpi('IP actives',k.actives)+kpi('Domaines .bj',k.domaines)+kpi('CVE KEV',k.kev,'red')
     +kpi('Certifs KO',k.certs_ko,'warn')+kpi('Usurpables',k.usurpables,'warn')+kpi('Fuites',k.fuites,'red')
     +kpi('BDD exposees',k.db_exposees,'red')+kpi('Sous-dom. sensibles',k.sousdom,'warn')}
 function drawMap(){layer.clearLayers();
   DATA.points.forEach(p=>{L.circleMarker([p.lat,p.lon],{radius:6,color:RAW[p.level],fillColor:RAW[p.level],fillOpacity:.85,weight:1})
    .bindPopup(`<b>${p.ip}</b><br>${p.city||''} - ${p.org||''}<br>ports: ${p.ports.join(', ')}`
      +(p.vulns.length?`<br>CVE: ${p.vulns.slice(0,5).join(', ')}`:'')).addTo(layer)})}

 function drawSecrets(el){
   const list=(DATA.secrets||[]);
   const rows=list.length?list.map(s=>`<tr><td>${esc(s.service)}</td><td>${esc(s.label)}</td><td>${esc(s.token)}</td><td>${esc(s.status)}</td><td><button class="rm" data-id="${s.id}">suppr</button></td></tr>`).join(''):'<tr><td colspan="5" class="muted">Aucune cle enregistree.</td></tr>';
   el.innerHTML=`<div class="card"><table class="plain"><tr><th>Service</th><th>Label</th><th>Cle</th><th>Statut</th><th></th></tr>${rows}</table>
     <h3 style="margin:1rem 0 .4rem">Ajouter une cle</h3>
     <form id="addf" style="display:flex;gap:.5rem;flex-wrap:wrap;align-items:center">
       <select id="svc"><option value="github">github</option><option value="shodan">shodan</option></select>
       <input id="lbl" placeholder="label (ex: compte perso)">
       <input id="tok" type="password" size="40" placeholder="jeton (ghp_...)">
       <button>Ajouter</button></form>
     <p style="color:var(--muted);font-size:12px;margin-top:.6rem">Les cles restent sur ta machine (secrets.json, non versionne). Bascule automatique si l'une expire.</p></div>`;
   document.getElementById('addf').onsubmit=async e=>{e.preventDefault();const t=document.getElementById('tok').value.trim();if(!t)return;
     await fetch('/api/secret/add',{method:'POST',body:JSON.stringify({service:document.getElementById('svc').value,label:document.getElementById('lbl').value,token:t})});
     await refresh();render()};
   el.querySelectorAll('.rm').forEach(b=>b.onclick=async()=>{await fetch('/api/secret/rm',{method:'POST',body:JSON.stringify({id:b.dataset.id})});await refresh();render()});
 }

 function setCfg(key,val){return fetch('/api/config/set',{method:'POST',body:JSON.stringify({key:key,value:val})});}

 function drawConfig(el){
   const cf=DATA.config||{modules:[],light_contact_master:false,active_until:'',tls_verify_auto:false};
   const au=cf.active_until||'';
   const modRow=m=>{
     const lvlcls=m.level==='light_contact'?'warn':(m.level==='local'?'':'ok');
     const lvltxt=m.level==='light_contact'?'contact leger':m.level;
     const dim=(m.level==='light_contact'&&!cf.light_contact_master)?' style="opacity:.5"':'';
     return `<tr${dim}><td><b>${esc(m.name)}</b></td>
       <td><span class="pill ${lvlcls}">${lvltxt}</span></td>
       <td><button class="tgl ${m.enabled?'tgl-on':''}" data-key="enabled.${m.name}" data-val="${m.enabled?0:1}">${m.enabled?'ON':'OFF'}</button></td></tr>`;};
   el.innerHTML=`<div class="card" style="max-width:780px">
     <h3 style="margin:.2rem 0 .8rem">Disjoncteur &amp; fenetre</h3>
     <div style="display:flex;gap:1.6rem;flex-wrap:wrap;align-items:center">
       <span style="display:flex;gap:.5rem;align-items:center">
         <button class="tgl ${cf.light_contact_master?'tgl-on':''}" data-key="light_contact_master" data-val="${cf.light_contact_master?0:1}">${cf.light_contact_master?'ARME':'COUPE'}</button>
         Contact leger (disjoncteur global)</span>
       <span style="display:flex;gap:.5rem;align-items:center">
         <button class="tgl ${cf.tls_verify_auto?'tgl-on':''}" data-key="tls.verify_auto" data-val="${cf.tls_verify_auto?0:1}">${cf.tls_verify_auto?'ON':'OFF'}</button>
         Verif. auto des certificats TLS</span>
     </div>
     <div style="display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;margin-top:1rem">
       <span>Actif jusqu'a :</span>
       <input id="auin" type="datetime-local">
       <button id="auset" class="ghost">Definir</button>
       <button id="auclr" class="ghost">Permanent</button>
       <span class="muted">${au?('actuel : '+esc(au)):'permanent (aucune coupure programmee)'}</span>
     </div>
     <p style="color:var(--muted);font-size:12px;margin-top:.7rem">
       Les modules "contact leger" ne tournent que si le disjoncteur est ARME.
       Une fenetre "actif jusqu'a" depassee coupe TOUS les modules.</p>
   </div>
   <div class="card" style="max-width:780px;margin-top:14px">
     <h3 style="margin:.2rem 0 .8rem">Modules</h3>
     <table class="plain"><tr><th>Module</th><th>Niveau</th><th>Etat</th></tr>
     ${cf.modules.map(modRow).join('')}</table>
   </div>`;
   el.querySelectorAll('.tgl').forEach(b=>b.onclick=async()=>{await setCfg(b.dataset.key,b.dataset.val);await refresh();render();});
   const inp=el.querySelector('#auin');
   el.querySelector('#auclr').onclick=async()=>{await setCfg('active_until','');await refresh();render();};
   el.querySelector('#auset').onclick=async()=>{const v=inp.value;if(!v)return;
     const s=v.replace('T',' ')+(v.length===16?':00':'');await setCfg('active_until',s);await refresh();render();};
 }

 function render(){
   document.getElementById('crumb').textContent=VIEWS[view].label;
   drawNav();
   const mapEl=document.getElementById('map'), gEl=document.getElementById('grid');
   if(view==='carte'){mapEl.style.display='';gEl.style.display='none';setTimeout(()=>map.invalidateSize(),50);return;}
   mapEl.style.display='none';gEl.style.display='';
   if(view==='secrets'){grid=null;drawSecrets(gEl);return;}
   if(view==='reglages'){grid=null;drawConfig(gEl);return;}
   const v=VIEWS[view],cfg={columns:v.cols,data:v.rows(DATA),search:true,sort:true,pagination:{limit:15},
     language:{search:{placeholder:'Rechercher...'},pagination:{previous:'<',next:'>',showing:'',results:()=>''}}};
   if(grid){grid.updateConfig(cfg).forceRender();}else{gEl.innerHTML='';grid=new gridjs.Grid(cfg);grid.render(gEl);}
 }

 function openHost(ip){
   const h=DATA.hosts.find(x=>x.ip===ip);if(!h)return;const cm=DATA.cvemap||{};
   const rows=h.vulns.map(v=>{const m=cm[v]||[0,0,0];return {cve:v,cvss:m[0],epss:m[1],kev:m[2]}})
     .sort((a,b)=>(b.kev-a.kev)||(b.cvss-a.cvss));
   const body=rows.length?rows.map(r=>`<div class="cverow"><span>${r.kev?'<span class="kev">[KEV] </span>':''}${r.cve}</span><span class="muted">${r.cvss||r.epss?('CVSS '+r.cvss+' · EPSS '+r.epss):'(lance juxu cve)'}</span></div>`).join(''):'<p class="muted">Aucune CVE.</p>';
   document.getElementById('modal').innerHTML=`<button class="rm x" onclick="closeHost()">fermer</button>
     <h3>${esc(ip)}</h3><div class="meta">${esc(h.city)} ${h.org?'· '+esc(h.org):''} — ports : ${h.ports.join(', ')}</div>
     <div>${body}</div>`;
   document.getElementById('ovl').classList.add('on');
 }
 function closeHost(){document.getElementById('ovl').classList.remove('on')}
 document.getElementById('ovl').onclick=e=>{if(e.target.id==='ovl')closeHost()};
 document.getElementById('grid').addEventListener('click',e=>{const a=e.target.closest('.hostlink');if(a&&a.dataset.ip)openHost(a.dataset.ip)});

 async function refresh(auto){
   DATA=await (await fetch('/api/data')).json();
   drawKpis();drawMap();
   if(!(auto&&(view==='secrets'||view==='reglages')))render();else drawNav();
 }
 refresh();setInterval(()=>refresh(true),20000);
</script></body></html>"""


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        try:
            if self.path.startswith("/api/data"):
                body = json.dumps(payload()).encode(); ctype = "application/json"
            elif self.path == "/" or self.path.startswith("/index"):
                body = PAGE.encode(); ctype = "text/html; charset=utf-8"
            else:
                self.send_response(404); self.end_headers(); return
        except Exception as e:
            body = json.dumps({"error": str(e)}).encode()
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body); return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)

    def do_POST(self):
        try:
            ln = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(ln) or b"{}")
            if self.path == "/api/secret/add":
                tok = (data.get("token") or "").strip()
                if tok:
                    vault.add(data.get("service", "github"), data.get("label", ""), tok)
            elif self.path == "/api/secret/rm":
                vault.remove(data.get("id"))
            elif self.path == "/api/config/set":
                key = data.get("key")
                allowed = ({"light_contact_master", "active_until", "tls.verify_auto"}
                           | {f"enabled.{m}" for m in MODULES})
                if key not in allowed:
                    raise ValueError("cle de config inconnue")
                cc = db()
                set_setting(cc, key, "" if data.get("value") is None else str(data.get("value")))
                cc.close()
            else:
                self.send_response(404); self.end_headers(); return
            body = b'{"ok":true}'
        except Exception as e:
            body = json.dumps({"error": str(e)}).encode()
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body); return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)


def serve(port=DEFAULT_PORT):
    db().close()  # garantit que les tables existent (la lecture seule ne cree rien)
    addr = ("127.0.0.1", port)
    log(f"[serve] tableau de bord sur http://127.0.0.1:{port}  (Ctrl-C pour arreter)")
    try:
        ThreadingHTTPServer(addr, _H).serve_forever()
    except KeyboardInterrupt:
        log("[serve] arrete.")
    except OSError as e:
        log(f"[serve] impossible d'ouvrir le port {port}: {e} (essaie --port)")
