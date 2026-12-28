"""
webapp.py - Interface web locale pour le générateur d'URL.

Lancement :  python generate_urls.py --serve
Ouvre une page : on choisit les seeds (URL / Tranco) et les sources (katana,
archives, découverte, wordlist…), on lance, et on obtient deux tableaux —
« Sites par probabilité d'exposition » et la liste d'URL — avec exports.

Le scan tourne en tâche de fond ; la page sonde l'avancement.
"""
from __future__ import annotations

import threading
import uuid
from pathlib import Path
from typing import Dict, Any

import generate_urls
import validation

try:
    from flask import Flask, request, jsonify, Response
    _FLASK = True
except ImportError:
    _FLASK = False

_JOBS: Dict[str, Dict[str, Any]] = {}
_LOCK = threading.Lock()
_MAX_JOBS = 40  # borne la mémoire : on purge les jobs terminés au-delà


def _prune_jobs() -> None:
    """Supprime les jobs terminés les plus anciens au-delà de _MAX_JOBS.

    À appeler sous _LOCK. Les dicts gardent l'ordre d'insertion, donc on
    enlève les plus vieux jobs déjà terminés d'abord.
    """
    for jid in list(_JOBS):
        if len(_JOBS) <= _MAX_JOBS:
            break
        if _JOBS[jid].get("done"):
            del _JOBS[jid]


def _log_error(context: str, exc: BaseException) -> str:
    """Écrit l'erreur complète (trace) dans logs/erreurs.log pour diagnostic.
    Renvoie le chemin du log. Ne lève jamais."""
    import traceback
    from datetime import datetime as _dt
    try:
        d = Path("logs")
        d.mkdir(parents=True, exist_ok=True)
        log = d / "erreurs.log"
        with log.open("a", encoding="utf-8") as f:
            f.write(f"\n===== {_dt.now().isoformat(timespec='seconds')} · {context} =====\n")
            f.write("".join(traceback.format_exception(type(exc), exc, exc.__traceback__)))
        return str(log)
    except Exception:
        return ""


def _save_run(rows: list, sites: list) -> str:
    """Écrit chaque scan sur le disque (results/scan-<horodatage>/) : plus besoin
    d'exporter à la main. Renvoie le dossier créé. Ne lève jamais."""
    import csv as _csv
    import json as _json
    from datetime import datetime as _dt
    try:
        stamp = _dt.now().strftime("%Y%m%d-%H%M%S")
        d = Path("results") / f"scan-{stamp}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "urls.txt").write_text(
            "\n".join(r["url"] for r in rows) + ("\n" if rows else ""), encoding="utf-8")
        with (d / "urls.csv").open("w", newline="", encoding="utf-8") as f:
            w = _csv.writer(f)
            w.writerow(["url", "statut", "vivant", "criticite", "url_finale"])
            for r in rows:
                w.writerow([r["url"], r.get("status", ""), r.get("valid", ""),
                            r.get("criticality", ""), r.get("final_url", "")])
        with (d / "sites.csv").open("w", newline="", encoding="utf-8") as f:
            w = _csv.writer(f)
            w.writerow(["domaine", "score", "vivants", "total", "indices"])
            for s in sites:
                w.writerow([s.get("domain", ""), s.get("score", ""), s.get("live", ""),
                            s.get("total", ""), "; ".join(s.get("hits", []) or [])])
        (d / "scan.json").write_text(_json.dumps(
            {"genere_le": stamp, "nb_urls": len(rows), "nb_sites": len(sites),
             "urls": rows, "sites": sites}, ensure_ascii=False, indent=2), encoding="utf-8")
        return str(d)
    except Exception:
        return ""


def _run_job(job_id: str, settings: Dict[str, Any]) -> None:
    def progress(stage, count):
        with _LOCK:
            _JOBS[job_id]["stage"] = stage
            _JOBS[job_id]["count"] = count
    try:
        out = generate_urls.run_pipeline(settings, progress=progress)
        rows = []
        for u in out["urls"]:
            r = (out["results"] or {}).get(u, {})
            rows.append({
                "url": u,
                "criticality": generate_urls.calculate_criticality(u),
                "status": r.get("status_code") or r.get("status") or "",
                "valid": r.get("valid", None),
                "final_url": r.get("final_url") if r.get("redirected") else "",
            })
        saved = _save_run(rows, out["sites"])
        with _LOCK:
            _JOBS[job_id].update(
                done=True, rows=rows, sites=out["sites"], total=len(rows),
                saved_dir=saved
            )
    except Exception as e:  # ne jamais laisser le job pendre
        logp = _log_error("scan générateur", e)
        with _LOCK:
            _JOBS[job_id].update(done=True, error=f"{type(e).__name__}: {e}", log=logp)


def _settings_from_form(data: Dict[str, Any]) -> Dict[str, Any]:
    seeds = [s.strip() for s in (data.get("seeds") or "").splitlines() if s.strip()]
    return {
        "seed_urls": seeds,
        "tranco": (data.get("tranco") or "").strip() or None,
        "tranco_top": int(data.get("tranco_top") or 0),
        "fetch_tranco": bool(data.get("fetch_tranco")),
        "domcop": (data.get("domcop") or "").strip() or None,
        "majestic": (data.get("majestic") or "").strip() or None,
        "umbrella": (data.get("umbrella") or "").strip() or None,
        "fetch_domcop": bool(data.get("fetch_domcop")),
        "fetch_majestic": bool(data.get("fetch_majestic")),
        "fetch_umbrella": bool(data.get("fetch_umbrella")),
        "fetch_dir": "lists",
        "list_top": int(data.get("list_top") or 0),
        "crt_sh": bool(data.get("crt_sh")),
        "wordlist": (data.get("wordlist") or "").strip() or None,
        "config": (data.get("config") or "").strip() or None,
        "katana": bool(data.get("katana")),
        "katana_depth": int(data.get("katana_depth") or 2),
        "katana_bin": "katana",
        "discover": bool(data.get("discover")),
        "extract_js": bool(data.get("extract_js")),
        "crawl": bool(data.get("crawl")),
        "crawl_depth": 2, "max_pages": 100,
        "common_crawl": bool(data.get("common_crawl")),
        "wayback": bool(data.get("wayback")),
        "cc_domain": (data.get("cc_domain") or "").strip() or None,
        "cc_date": "latest",
        "paths": bool(data.get("paths")),
        "keys": bool(data.get("keys")),
        "api_key": bool(data.get("api_key")),
        "smtp": bool(data.get("smtp")),
        "extensions": bool(data.get("extensions")),
        "patterns": bool(data.get("patterns")),
        "extended": bool(data.get("extended")),
        "depth": int(data.get("depth") or 1),
        "deduplicate": True,
        "validate": bool(data.get("validate", True)),
        "validate_timeout": int(data.get("timeout") or 6),
        "threads": int(data.get("threads") or 10),
        "user_agent": validation.DEFAULT_USER_AGENT,
        "verify_tls": True,
        "async_mode": bool(data.get("async_mode")),
        "async_concurrency": int(data.get("async_concurrency") or 100),
        "rank": True,
    }


def create_app(host: str = "127.0.0.1", port: int = 8711):
    app = Flask(__name__)
    allowed_hosts = {f"{h}:{port}" for h in {host, "127.0.0.1", "localhost"}}
    allowed_origins = {f"http://{h}" for h in allowed_hosts}

    @app.before_request
    def _guard():
        # Protège contre le DNS-rebinding et les POST d'autres sites ouverts
        # dans le navigateur : on n'accepte que l'accès local, sans Origin tiers.
        if request.headers.get("Host") not in allowed_hosts:
            return jsonify(error="accès refusé"), 403
        origin = request.headers.get("Origin")
        if origin is not None and origin not in allowed_origins:
            return jsonify(error="accès refusé"), 403
        return None

    @app.after_request
    def _headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline';"
            " connect-src 'self'; img-src 'self' data:; base-uri 'none';"
            " form-action 'none'; frame-ancestors 'none'"
        )
        return resp

    @app.route("/")
    def index():
        return Response(_PAGE, mimetype="text/html")

    @app.route("/run", methods=["POST"])
    def run():
        if request.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
            return jsonify(error="type de contenu invalide"), 400
        data = request.get_json(force=True, silent=True) or {}
        settings = _settings_from_form(data)
        if not settings["seed_urls"] and not settings["tranco"] and not settings["fetch_tranco"] \
                and not (settings["domcop"] or settings["majestic"] or settings["umbrella"]
                         or settings["fetch_domcop"] or settings["fetch_majestic"]
                         or settings["fetch_umbrella"]):
            return jsonify(error="Aucune seed : saisissez des URL, un Tranco ou une liste classée."), 400
        job_id = uuid.uuid4().hex
        with _LOCK:
            _prune_jobs()
            _JOBS[job_id] = {"done": False, "stage": "start", "count": 0}
        threading.Thread(target=_run_job, args=(job_id, settings), daemon=True).start()
        return jsonify(job_id=job_id)

    @app.route("/status/<job_id>")
    def status(job_id):
        with _LOCK:
            job = _JOBS.get(job_id)
            if not job:
                return jsonify(error="job inconnu"), 404
            return jsonify(job)

    return app


def serve(host: str = "127.0.0.1", port: int = 8711) -> None:
    if not _FLASK:
        print("Flask n'est pas installé. Installez-le :  pip install flask")
        return
    url = f"http://{host}:{port}"
    print(f"Interface web : {url}  (Ctrl+C pour arrêter)")
    try:
        import webbrowser
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    except Exception:
        pass
    create_app(host=host, port=port).run(host=host, port=port, threaded=True)


_PAGE = r"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>URL — générateur de cibles</title>
<style>
:root{--bg:#0f1420;--panel:#171e2e;--line:#2a3550;--fg:#e6ecf7;--muted:#8da0c0;
--acc:#4f8cff;--ok:#38c172;--bad:#e3576f;--warn:#f0ad4e}
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,Segoe UI,Roboto,sans-serif;
background:var(--bg);color:var(--fg)}
header{padding:16px 22px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:12px}
header h1{font-size:18px;margin:0;font-weight:650}header .sub{color:var(--muted);font-size:13px}
.wrap{display:grid;grid-template-columns:340px 1fr;gap:0;min-height:calc(100vh - 57px)}
.panel{background:var(--panel);border-right:1px solid var(--line);padding:18px;overflow:auto}
.panel h2{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin:18px 0 8px}
.panel h2:first-child{margin-top:0}
textarea,input[type=text],input[type=number]{width:100%;background:#0d1322;border:1px solid var(--line);
color:var(--fg);border-radius:8px;padding:8px 10px;font-size:13px}
textarea{height:96px;resize:vertical;font-family:ui-monospace,monospace}
label.chk{display:flex;align-items:center;gap:8px;font-size:13px;padding:4px 0;cursor:pointer}
.row{display:flex;gap:8px}.row>*{flex:1}
.hint{color:var(--muted);font-size:11px;margin:2px 0 0}
button{background:var(--acc);color:#fff;border:0;border-radius:8px;padding:11px 14px;font-size:14px;
font-weight:600;cursor:pointer;width:100%;margin-top:16px}button:disabled{opacity:.5;cursor:default}
.main{padding:18px 22px;overflow:auto}
.status{color:var(--muted);font-size:13px;margin-bottom:12px;min-height:18px}
.cards{display:flex;gap:12px;margin-bottom:16px;flex-wrap:wrap}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 16px;min-width:110px}
.card .n{font-size:22px;font-weight:700}.card .l{color:var(--muted);font-size:12px}
table{width:100%;border-collapse:collapse;font-size:13px;margin-bottom:26px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600;cursor:pointer;user-select:none;position:sticky;top:0;background:var(--bg)}
td.u{font-family:ui-monospace,monospace;word-break:break-all}
.badge{display:inline-block;padding:1px 7px;border-radius:20px;font-size:11px;font-weight:600}
.b-ok{background:rgba(56,193,114,.18);color:var(--ok)}.b-bad{background:rgba(227,87,111,.18);color:var(--bad)}
.b-score{background:rgba(79,140,255,.18);color:var(--acc)}
.sec{display:flex;justify-content:space-between;align-items:center;margin:4px 0 8px}
.sec h3{margin:0;font-size:15px}.sec .exp{display:flex;gap:6px}
.exp a{color:var(--acc);font-size:12px;cursor:pointer;border:1px solid var(--line);padding:3px 9px;border-radius:7px}
input.filter{max-width:240px;margin-bottom:8px}
.hits{color:var(--warn);font-size:12px}
</style></head><body>
<header><h1>URL</h1><span class="sub">générateur / agrégateur de cibles — la détection va à clearkey</span></header>
<div class="wrap">
  <div class="panel">
    <h2>Seeds</h2>
    <textarea id="seeds" placeholder="https://exemple.com&#10;https://api.exemple.com"></textarea>
    <p class="hint">Une URL par ligne. C'est la seule chose à remplir.</p>

    <h2>Profil</h2>
    <label class="chk"><input type="radio" name="profil" value="rapide" onchange="applyProfile(this.value)"> <b>Rapide</b> — chemins + test de vivacité (rapide, discret)</label>
    <label class="chk"><input type="radio" name="profil" value="complet" checked onchange="applyProfile(this.value)"> <b>Complet</b> — tout activé d'un coup (katana, crawl, crt.sh, Wayback, Common Crawl, wordlist medium)</label>
    <p class="hint">Le profil coche tout pour toi. « Complet » est plus long et plus bruyant sur les cibles. Les options ci-dessous ne servent qu'à ajuster finement.</p>

    <details class="adv" style="margin-top:12px;border-top:1px solid var(--line);padding-top:10px">
    <summary style="cursor:pointer;color:var(--acc);font-weight:600">⚙ Options avancées (facultatif)</summary>
    <div class="row" style="margin-top:8px">
      <input type="text" id="tranco" placeholder="chemin liste Tranco (.csv)">
      <input type="number" id="tranco_top" placeholder="top N" style="max-width:90px">
    </div>
    <label class="chk"><input type="checkbox" id="fetch_tranco"> télécharger la dernière liste Tranco (aucun fichier à gérer ; utilise top N)</label>

    <h2>Listes classées</h2>
    <p class="hint">Chemin d'un fichier déjà téléchargé, ou coche « télécharger ».
      Formats .csv / .csv.gz / .csv.zip.</p>
    <input type="text" id="domcop" placeholder="DomCop Top 10M (.csv/.zip)" style="margin-top:4px">
    <label class="chk"><input type="checkbox" id="fetch_domcop"> télécharger DomCop (Open PageRank — attribution)</label>
    <input type="text" id="majestic" placeholder="Majestic Million (.csv)" style="margin-top:4px">
    <label class="chk"><input type="checkbox" id="fetch_majestic"> télécharger Majestic Million</label>
    <input type="text" id="umbrella" placeholder="Cisco Umbrella 1M (.csv/.zip)" style="margin-top:4px">
    <label class="chk"><input type="checkbox" id="fetch_umbrella"> télécharger Umbrella (⚠ fraîcheur à vérifier)</label>
    <p class="hint">top N (listes classées) <input type="number" id="list_top" placeholder="0 = tout" style="width:90px;display:inline"></p>

    <h2>Crawl actif</h2>
    <label class="chk"><input type="checkbox" id="katana"> katana (crawl profond)</label>
    <label class="chk"><input type="checkbox" id="crawl"> crawler intégré (same-origin)</label>

    <h2>Sources passives</h2>
    <label class="chk"><input type="checkbox" id="common_crawl"> Common Crawl</label>
    <label class="chk"><input type="checkbox" id="wayback"> Wayback Machine</label>
    <label class="chk"><input type="checkbox" id="discover"> robots.txt + sitemap.xml</label>
    <label class="chk"><input type="checkbox" id="extract_js"> endpoints dans le JS</label>
    <label class="chk"><input type="checkbox" id="crt_sh"> crt.sh (Certificate Transparency — sous-domaines)</label>

    <h2>Génération</h2>
    <label class="chk"><input type="checkbox" id="paths" checked> chemins (wordlist/défaut)</label>
    <input type="text" id="wordlist" placeholder="wordlists/paths.txt" style="margin:4px 0">
    <div class="row">
      <label class="chk"><input type="checkbox" id="extensions"> extensions</label>
      <label class="chk"><input type="checkbox" id="api_key"> api-key</label>
    </div>
    <label class="chk"><input type="checkbox" id="smtp"> endpoints SMTP</label>
    <input type="text" id="config" placeholder="config/default.yaml" style="margin-top:4px">
    <p class="hint">depth <input type="number" id="depth" value="1" style="width:60px;display:inline"></p>

    <h2>Validation</h2>
    <label class="chk"><input type="checkbox" id="validate" checked> tester la vivacité (requis pour le classement)</label>
    <div class="row">
      <input type="number" id="threads" value="10" placeholder="threads">
      <input type="number" id="timeout" value="6" placeholder="timeout s">
    </div>
    <label class="chk"><input type="checkbox" id="async_mode" checked> validation rapide (async) — ~10× plus vite sur gros volumes</label>
    <p class="hint">concurrence async <input type="number" id="async_concurrency" value="100" style="width:70px;display:inline"></p>
    </details>

    <button id="go" onclick="launch()">Lancer</button>
  </div>

  <div class="main">
    <div class="status" id="status">Prêt. Choisissez des seeds et des sources, puis « Lancer ».</div>
    <div class="cards" id="cards" style="display:none">
      <div class="card"><div class="n" id="c-total">0</div><div class="l">URL</div></div>
      <div class="card"><div class="n" id="c-live">0</div><div class="l">vivantes</div></div>
      <div class="card"><div class="n" id="c-sites">0</div><div class="l">sites classés</div></div>
    </div>

    <div id="sitesBox" style="display:none">
      <div class="sec"><h3>Sites par probabilité d'exposition</h3>
        <div class="exp"><a onclick="dl('sites','csv')">CSV</a></div></div>
      <table id="sitesTbl"><thead><tr>
        <th onclick="sortT('sites',1)">Score</th><th onclick="sortT('sites',0)">Domaine</th>
        <th>Live</th><th>Indices</th></tr></thead><tbody></tbody></table>
    </div>

    <div id="urlsBox" style="display:none">
      <div class="sec"><h3>URL générées</h3>
        <div class="exp"><a onclick="dl('urls','txt')">TXT</a><a onclick="dl('urls','csv')">CSV</a>
        <a onclick="dl('urls','json')">JSON</a></div></div>
      <input class="filter" type="text" id="flt" placeholder="filtrer…" oninput="renderUrls()">
      <table id="urlsTbl"><thead><tr>
        <th onclick="sortT('urls',0)">URL</th><th onclick="sortT('urls',1)">Statut</th>
        <th onclick="sortT('urls',2)">Criticité</th></tr></thead><tbody></tbody></table>
    </div>
  </div>
</div>
<script>
let DATA={rows:[],sites:[]}, urlSort={c:2,d:-1}, siteSort={c:1,d:-1};
function val(id){const e=document.getElementById(id);return e.type==='checkbox'?e.checked:e.value;}
function setChk(id,v){document.getElementById(id).checked=v;}
function applyProfile(p){
  // Un profil pré-coche les options avancées : le novice n'a rien à toucher.
  const full = (p==='complet');
  ['katana','crawl','common_crawl','wayback','discover','extract_js','crt_sh',
   'smtp','extensions','api_key'].forEach(i=>setChk(i,full));
  setChk('paths',true); setChk('validate',true);
  setChk('async_mode',true);  // validation async ON dans Rapide ET Complet
  document.getElementById('wordlist').value = full ? 'wordlists/paths-medium.txt' : '';
  document.getElementById('depth').value = 1;  // pas de pagination /page/N par défaut
}
window.addEventListener('DOMContentLoaded',()=>applyProfile('complet'));
async function launch(){
  const ids=['seeds','tranco','tranco_top','fetch_tranco','domcop','majestic','umbrella','fetch_domcop',
    'fetch_majestic','fetch_umbrella','list_top','katana','crawl','common_crawl','wayback',
    'discover','extract_js','crt_sh','paths','wordlist','extensions','api_key','smtp','config',
    'depth','validate','threads','timeout','async_mode','async_concurrency'];
  const body={};ids.forEach(i=>body[i]=val(i));
  document.getElementById('go').disabled=true;
  setStatus('Lancement…');
  let r=await fetch('/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  let j=await r.json();
  if(j.error){setStatus('⚠ '+j.error);document.getElementById('go').disabled=false;return;}
  poll(j.job_id);
}
function setStatus(t){document.getElementById('status').textContent=t;}
const STAGE={seeds:'seeds',katana:'katana',katana_missing:'katana absent (ignoré)',
  discover:'robots/sitemap…',extract_js:'extraction JS…',crawl:'crawl en cours…',
  discover_done:'découverte',common_crawl:'Common Crawl…',wayback:'Wayback…',
  crtsh:'crt.sh… (peut être long)',archives:'archives',
  generated:'génération',validating:'validation en cours'};
async function poll(id){
  let r=await fetch('/status/'+id);let j=await r.json();
  if(j.error){setStatus('⚠ '+j.error+(j.log?('  •  détails : '+j.log):''));document.getElementById('go').disabled=false;return;}
  if(!j.done){setStatus('… '+(STAGE[j.stage]||j.stage)+(j.count?' ('+j.count+')':''));
    setTimeout(()=>poll(id),500);return;}
  document.getElementById('go').disabled=false;
  DATA.rows=j.rows||[];DATA.sites=j.sites||[];
  const live=DATA.rows.filter(x=>x.valid).length;
  setStatus('Terminé — '+DATA.rows.length+' URL, '+live+' vivantes.'
    +(j.saved_dir?('  •  enregistré dans '+j.saved_dir):''));
  document.getElementById('cards').style.display='flex';
  document.getElementById('c-total').textContent=DATA.rows.length;
  document.getElementById('c-live').textContent=live;
  document.getElementById('c-sites').textContent=DATA.sites.length;
  renderSites();renderUrls();
}
function badgeStatus(x){
  if(x.valid)return '<span class="badge b-ok">'+(x.status||'live')+'</span>';
  if(x.status)return '<span class="badge b-bad">'+x.status+'</span>';
  return '';
}
function renderSites(){
  if(!DATA.sites.length)return;
  document.getElementById('sitesBox').style.display='block';
  let s=[...DATA.sites].sort((a,b)=>cmp(a,b,siteSort,['domain','score']));
  let h=s.map(x=>'<tr><td><span class="badge b-score">'+x.score+'</span></td><td class="u">'+esc(x.domain)+
    '</td><td>'+x.live+'/'+x.total+'</td><td class="hits">'+esc((x.hits||[]).join(', '))+'</td></tr>').join('');
  document.querySelector('#sitesTbl tbody').innerHTML=h;
}
function renderUrls(){
  if(!DATA.rows.length)return;
  document.getElementById('urlsBox').style.display='block';
  let f=(document.getElementById('flt').value||'').toLowerCase();
  let rows=DATA.rows.filter(x=>!f||x.url.toLowerCase().includes(f));
  rows.sort((a,b)=>cmp(a,b,urlSort,['url','status','criticality']));
  let h=rows.map(x=>'<tr><td class="u">'+esc(x.url)+'</td><td>'+badgeStatus(x)+
    '</td><td>'+x.criticality+'</td></tr>').join('');
  document.querySelector('#urlsTbl tbody').innerHTML=h;
}
function cmp(a,b,st,keys){const k=keys[st.c];let va=a[k],vb=b[k];
  if(typeof va==='string'){va=(va||'').toLowerCase();vb=(vb||'').toLowerCase();}
  return (va<vb?-1:va>vb?1:0)*st.d;}
function sortT(which,c){let st=which==='urls'?urlSort:siteSort;
  st.d=(st.c===c)?-st.d:1;st.c=c;which==='urls'?renderUrls():renderSites();}
function esc(s){return (s||'').replace(/[&<>]/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[m]));}
function dl(which,fmt){
  let name,txt;
  if(which==='sites'){name='sites.csv';
    txt='domain,score,live,total,hits\n'+DATA.sites.map(x=>
      [x.domain,x.score,x.live,x.total,'"'+(x.hits||[]).join('; ')+'"'].join(',')).join('\n');}
  else{
    if(fmt==='txt'){name='urls.txt';txt=DATA.rows.map(x=>x.url).join('\n');}
    else if(fmt==='json'){name='urls.json';txt=JSON.stringify(DATA.rows,null,2);}
    else{name='urls.csv';txt='url,status,criticality,valid\n'+DATA.rows.map(x=>
      [x.url,x.status,x.criticality,x.valid].join(',')).join('\n');}
  }
  let b=new Blob([txt],{type:'text/plain'});let a=document.createElement('a');
  a.href=URL.createObjectURL(b);a.download=name;a.click();
}
</script></body></html>
"""
