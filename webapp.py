"""
webapp.py - Interface web locale pour le générateur d'URL.

Lancement :  python generate_urls.py --serve
Ouvre une page : on choisit les seeds (URL / Tranco) et les sources (katana,
archives, découverte, wordlist…), on lance, et on obtient deux tableaux —
« Sites — secrets & fichiers exposés » et la liste d'URL — avec exports.

Le scan tourne en tâche de fond ; la page sonde l'avancement.
"""
from __future__ import annotations

import threading
import uuid
from pathlib import Path
from typing import Dict, Any
from urllib.parse import urlparse

import generate_urls
import validation
import provenance
import clearkey_feed

# Modules de veille importés ICI (thread principal, au démarrage) et non dans
# le thread du job : un premier import depuis un thread enfant interbloque le
# verrou d'import de Python (import sentinel -> import generate_urls).
try:
    import monitor
    import sentinel
    import report as report_mod
    import integrations
    _VEILLE_OK = True
except Exception:  # la veille est indispo, le générateur marche quand même
    _VEILLE_OK = False

try:
    from flask import Flask, request, jsonify, Response
    _FLASK = True
except ImportError:
    _FLASK = False

_JOBS: Dict[str, Dict[str, Any]] = {}
_LOCK = threading.Lock()
_MAX_JOBS = 40  # borne la mémoire : on purge les jobs terminés au-delà
_ROWS_PREVIEW = 2000  # /status ne renvoie qu'un aperçu ; l'export complet se télécharge depuis le disque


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
            f.write(f"{type(exc).__name__}: {exc}\n")
            f.write("".join(traceback.format_exception(type(exc), exc, exc.__traceback__)))
        return str(log)
    except Exception:
        return ""


def _save_run(rows: list, sites: list, clusters: list = None, inventaire: dict = None,
              scope: dict = None, feed: list = None, hq: bool = False) -> str:
    """Écrit chaque scan sur le disque (results/scan-<horodatage>/) : plus besoin
    d'exporter à la main. Renvoie le dossier créé. Ne lève jamais : un échec
    d'écriture ne doit pas faire perdre le résultat déjà en mémoire."""
    import csv as _csv
    import json as _json
    from datetime import datetime as _dt
    clusters = clusters or []
    inventaire = inventaire or {}
    try:
        stamp = _dt.now().strftime("%Y%m%d-%H%M%S")
        d = Path("results") / f"scan-{stamp}"
        d.mkdir(parents=True, exist_ok=True)
        # Scores par hôte (sert à scores.txt ET au tri de scores-hq.txt).
        _site_score = {s.get("domain"): s.get("score", 0) for s in sites}
        _scored_apex = {}
        for _dom, _sc in _site_score.items():
            if _sc:
                _ap = generate_urls._registrable((_dom or "").split("/")[0])
                if _ap:
                    _scored_apex[_ap] = max(_scored_apex.get(_ap, 0), _sc)

        def _host_score(u):
            h = urlparse(u).netloc or u
            if _site_score.get(h):
                return _site_score[h]
            return _scored_apex.get(generate_urls._registrable(h), 0)

        # scores-hq.txt : TRÈS HAUTE QUALITÉ — le SEUL fichier produit en mode HQ.
        # Une URL n'y entre que si elle est À LA FOIS (1) pertinente sécurité —
        # risk_rank>0 : .env / .git / .ssh / config / actuator / admin / api /
        # endpoints JS… — ET (2) confirmée VIVANTE. On privilégie real_hit (vrai
        # hit calibré soft-404 : anti catch-all) quand il est présent, sinon
        # valid. En mode HQ on NE filtre PAS sur le score de site (une expo
        # vivante EST le signal, quel que soit le score de l'hôte) ; hors HQ on
        # garde le filtre site>0. Tri : risque décroissant.
        try:
            import clearkey_feed as _ck
            _use_rh = any(("real_hit" in r) for r in rows)
            _confirmed = {r["url"]: r.get("confirmed") for r in rows}

            def _live(r):
                return r.get("real_hit") if _use_rh else r.get("valid")

            # En HQ : critère strict « exposition forte » (que de la qualité).
            # Hors HQ : critère large is_risk (scores-hq.txt reste un bonus).
            _risky = _ck.is_high_value if hq else _ck.is_risk
            _hq = [r["url"] for r in rows
                   if _live(r) and _risky(r["url"])
                   and (hq or _host_score(r["url"]))]
            _hq = sorted(set(_hq),
                         key=lambda u: (-_ck.risk_rank(u), -_host_score(u), u))
            (d / "scores-hq.txt").write_text(
                "\n".join(_hq) + ("\n" if _hq else ""), encoding="utf-8")
            # scores-uhq.txt : ULTRA HAUTE QUALITÉ. Sous-ensemble de HQ dont le
            # CONTENU a été vérifié (confirmed) : l'exposition est certaine, pas
            # seulement « chemin sensible + vivant ». C'est la liste à exploiter
            # en priorité. (Écrit seulement s'il y a eu une passe de vérif :
            # chaque row porte TOUJOURS la clé "confirmed" (défaut None), donc on
            # teste la VALEUR, pas la présence de la clé — sinon on écrirait un
            # scores-uhq.txt vide même hors mode UHQ.)
            _uhq = [u for u in _hq
                    if _confirmed.get(u) is True]
            if any((r.get("confirmed") is not None) for r in rows):
                (d / "scores-uhq.txt").write_text(
                    "\n".join(_uhq) + ("\n" if _uhq else ""), encoding="utf-8")
        except Exception:
            pass

        # Les autres fichiers (dump complet, flux à sonder, scores.txt,
        # corrélation) ne sont PAS écrits en mode HQ : « le reste, j'en veux pas ».
        if not hq:
            (d / "urls.txt").write_text(
                "\n".join(r["url"] for r in rows) + ("\n" if rows else ""),
                encoding="utf-8")
            # Flux clearkey : liste réduite/diverse/« risque d'abord » à sonder.
            if feed:
                (d / "clearkey-feed.txt").write_text(
                    "\n".join(feed) + "\n", encoding="utf-8")
            with (d / "urls.csv").open("w", newline="", encoding="utf-8") as f:
                w = _csv.writer(f)
                w.writerow(["url", "statut", "vivant", "criticite", "url_finale",
                            "etat", "provenance", "fiabilite", "premiere_vue",
                            "derniere_vue", "perimetre", "sources"])
                for r in rows:
                    w.writerow([r["url"], r.get("status", ""), r.get("valid", ""),
                                r.get("criticality", ""), r.get("final_url", ""),
                                r.get("state", ""), r.get("provenance", ""),
                                r.get("reliability", ""), r.get("first_seen", "") or "",
                                r.get("last_seen", "") or "", r.get("scope", ""),
                                "; ".join(r.get("sources", []) or [])])
            # scores.txt : flux curaté restreint aux sites scorés (liste à sonder).
            _source = feed if feed else [r["url"] for r in rows]
            _order = {u: i for i, u in enumerate(_source)}
            _scored_urls = [u for u in _source if _host_score(u)]
            _scored_urls.sort(key=lambda u: (-_host_score(u), _order.get(u, 0)))
            (d / "scores.txt").write_text(
                "\n".join(_scored_urls) + ("\n" if _scored_urls else ""),
                encoding="utf-8")
            with (d / "correlation.csv").open("w", newline="", encoding="utf-8") as f:
                w = _csv.writer(f)
                w.writerow(["lien", "preuve", "domaines", "nb_hotes", "asn", "ips"])
                for c in clusters:
                    w.writerow([c.get("lien", ""), c.get("preuve", ""),
                                "; ".join(c.get("domaines", []) or []),
                                c.get("nb_hotes", ""), c.get("asn", ""),
                                "; ".join(c.get("ips", []) or [])])
        with (d / "sites.csv").open("w", newline="", encoding="utf-8") as f:
            w = _csv.writer(f)
            w.writerow(["domaine", "score", "vivants", "total", "indices"])
            for s in sites:
                w.writerow([s.get("domain", ""), s.get("score", ""), s.get("live", ""),
                            s.get("total", ""), "; ".join(s.get("hits", []) or [])])
        (d / "scan.json").write_text(_json.dumps(
            {"genere_le": stamp, "nb_urls": len(rows), "nb_sites": len(sites),
             "inventaire": inventaire, "clusters": clusters, "scope": scope or {},
             "urls": rows, "sites": sites}, ensure_ascii=False, indent=2), encoding="utf-8")
        return str(d)
    except Exception:
        return ""


def _snapshot_diff(current_dir: str, rows: list) -> dict:
    """Compare ce scan au PRÉCÉDENT (snapshot) : ce qui est apparu / a disparu.

    Passif : lit le scan.json le plus récent antérieur à celui-ci (les dossiers
    results/scan-<horodatage>/ se trient chronologiquement par leur nom). Renvoie
    les URL et domaines (apex) nouveaux / disparus, et les changements d'état
    (ex. connu -> accessible). Ne lève jamais. {} au premier run."""
    import json as _json
    try:
        cur = Path(current_dir)
        root, base = cur.parent, cur.name
        prevs = sorted(p for p in root.glob("scan-*") if p.is_dir() and p.name < base)
        if not prevs:
            return {}
        prev = prevs[-1]
        data = _json.loads((prev / "scan.json").read_text(encoding="utf-8"))
        prev_rows = data.get("urls") or []
    except Exception:
        return {}

    def _apex(u):
        return generate_urls._registrable(urlparse(u).netloc)

    cur_urls = {r["url"] for r in rows}
    prev_urls = {r.get("url") for r in prev_rows if r.get("url")}
    cur_state = {r["url"]: r.get("state") for r in rows}
    prev_state = {r.get("url"): r.get("state") for r in prev_rows}
    cur_apex = {a for u in cur_urls if (a := _apex(u))}
    prev_apex = {a for u in prev_urls if (a := _apex(u))}
    url_new = sorted(cur_urls - prev_urls)
    url_gone = sorted(prev_urls - cur_urls)
    dom_new = sorted(cur_apex - prev_apex)
    dom_gone = sorted(prev_apex - cur_apex)
    etat = [{"url": u, "avant": prev_state.get(u), "apres": cur_state.get(u)}
            for u in (cur_urls & prev_urls) if cur_state.get(u) != prev_state.get(u)]
    cap = 500
    return {
        "base": prev.name,
        "url_nouveau": len(url_new), "url_disparu": len(url_gone),
        "nb_domaines_nouveaux": len(dom_new), "nb_domaines_disparus": len(dom_gone),
        "domaines_nouveaux": dom_new[:cap], "domaines_disparus": dom_gone[:cap],
        "echantillon_url_nouvelles": url_new[:cap],
        "echantillon_url_disparues": url_gone[:cap],
        "nb_etat_change": len(etat),
        "etat_change": sorted(etat, key=lambda x: x["url"])[:cap],
    }


def _run_job(job_id: str, settings: Dict[str, Any]) -> None:
    def progress(stage, count, total=None):
        pct, label = generate_urls.stage_progress(stage, count, total)
        # Barre dans le terminal où tourne « --serve ».
        generate_urls.render_terminal_bar(stage, count, total)
        with _LOCK:
            _JOBS[job_id]["stage"] = stage
            _JOBS[job_id]["count"] = count
            _JOBS[job_id]["percent"] = pct
            _JOBS[job_id]["label"] = label
    try:
        out = generate_urls.run_pipeline(settings, progress=progress)
        pmap = out.get("provenance") or {}
        scope = out.get("scope") or {}
        scope_apexes = set(scope.get("apexes") or [])
        enforce = bool(scope.get("enforce"))
        rows = []
        for u in out["urls"]:
            r = (out["results"] or {}).get(u, {})
            meta = provenance.enrich(u, pmap, r)
            # Dans le périmètre autorisé pour la validation active ?
            in_scope = (not enforce) or (
                generate_urls._registrable(urlparse(u).netloc) in scope_apexes)
            rows.append({
                "url": u,
                "criticality": generate_urls.calculate_criticality(u),
                "status": r.get("status_code") or r.get("status") or "",
                "valid": r.get("valid", None),
                # real_hit : « vrai hit » calibré soft-404 (la réponse DIFFÈRE du
                # 404 mou de l'hôte). Signal fiable anti catch-all pour le HQ.
                "real_hit": r.get("real_hit", None),
                # UHQ : le CONTENU a été vérifié et porte la signature du type
                # (exposition confirmée), avec le type détecté.
                "confirmed": r.get("confirmed", None),
                "exposure_kind": r.get("exposure_kind", ""),
                "final_url": r.get("final_url") if r.get("redirected") else "",
                # Provenance / exhaustivité / fiabilité.
                "state": meta["state"],              # live / known / dead
                "provenance": meta["provenance"],    # observed / public / archive / guessed
                "sources": meta["sources"],
                "first_seen": meta["first_seen"],
                "last_seen": meta["last_seen"],
                "reliability": meta["reliability"],
                # Périmètre : "in" = cible autorisée (sondée) ; "out" = tiers
                # découvert, listé passivement mais JAMAIS sondé activement.
                "scope": "in" if in_scope else "out",
            })
        clusters = out.get("clusters") or []
        inventaire = out.get("inventaire") or {}
        feed = out.get("feed") or []
        feed_stats = out.get("feed_stats") or {}
        saved = _save_run(rows, out["sites"], clusters, inventaire, scope, feed,
                          hq=bool(settings.get("hq")))
        # Diff de snapshots : évolution vs le scan précédent (passif).
        evolution = _snapshot_diff(saved, rows) if saved else {}
        if saved and evolution:
            try:
                import json as _json
                (Path(saved) / "diff.json").write_text(
                    _json.dumps(evolution, ensure_ascii=False, indent=2), encoding="utf-8")
            except Exception:
                pass
        # Ne PAS garder les dizaines de milliers de lignes en mémoire ni les
        # renvoyer à chaque poll : c'est ce qui faisait ramer le navigateur
        # (payload de centaines de Mo, parsé à chaque sondage) et gonfler la
        # RAM du serveur. On ne conserve qu'un aperçu ; l'export complet se
        # télécharge depuis les fichiers déjà écrits (saved_dir). Si l'écriture
        # disque a échoué, on garde les lignes entières en secours.
        preview = rows[:_ROWS_PREVIEW] if saved else rows
        with _LOCK:
            _JOBS[job_id].update(
                done=True, rows=preview, rows_total=len(rows),
                rows_truncated=bool(saved and len(rows) > _ROWS_PREVIEW),
                sites=out["sites"], total=len(rows),
                clusters=clusters, inventaire=inventaire, scope=scope,
                evolution=evolution, saved_dir=saved,
                feed=feed, feed_stats=feed_stats,
                percent=100, label="terminé",
            )
        generate_urls.render_terminal_bar("done")
    except Exception as e:  # ne jamais laisser le job pendre
        logp = _log_error("scan générateur", e)
        generate_urls.render_terminal_bar("done")
        with _LOCK:
            _JOBS[job_id].update(done=True, error=f"{type(e).__name__}: {e}", log=logp)


def _veille_cfg_from_form(data: Dict[str, Any]) -> Dict[str, Any]:
    targets = [s.strip() for s in (data.get("targets") or "").splitlines() if s.strip()]
    try:
        rate = max(0.0, float(data.get("rate", 1.0)))  # 0 explicite reste 0, pas 1.0
    except (TypeError, ValueError):
        rate = 1.0
    return {
        "targets": targets,
        "rate": rate,
        "discover": bool(data.get("discover")),
        "nuclei": bool(data.get("nuclei")),
    }


def _run_veille_job(job_id: str, cfg: Dict[str, Any]) -> None:
    # monitor/sentinel/report_mod/integrations sont importés en tête de module
    # (thread principal) — jamais ici, pour ne pas interbloquer le verrou
    # d'import depuis ce thread enfant.
    _VPCT = {"start": 2, "discover": 15, "probe": 55, "nuclei": 90}
    def progress(stage, count, total=None):
        with _LOCK:
            _JOBS[job_id]["stage"] = stage
            _JOBS[job_id]["count"] = count
            _JOBS[job_id]["percent"] = _VPCT.get(stage, 0)
    try:
        targets = [t for t in (sentinel._norm(x) for x in cfg["targets"]) if t]
        if not targets:
            raise ValueError("aucune cible valide")
        if cfg["discover"]:
            progress("discover", 0)
            targets = sentinel.discover(targets, monitor.DEFAULT_USER_AGENT)
        paths = sentinel.load_paths("wordlists/sensitive.txt")
        store = monitor.SnapshotStore("state/sentinel-web.db")
        result = monitor.run_monitor(
            targets, paths, store, budget=monitor.Budget(),
            rate=cfg["rate"], progress=lambda o, n: progress("probe", n))
        changes = [{"kind": c.kind, "url": c.url, "detail": c.detail,
                    "criticality": c.criticality} for c in result["changes"]]
        nuclei = []
        if cfg["nuclei"] and integrations.available("nuclei"):
            live = sorted({monitor._origin(u) for u, f in result["findings"].items()
                           if f["status"] and 200 <= f["status"] < 500})
            progress("nuclei", len(live))
            nuclei = integrations.run_nuclei(live)
        rep = report_mod.write_report(result, len(targets), "reports/veille-web.html")
        with _LOCK:
            _JOBS[job_id].update(
                done=True, kind="veille", changes=changes, nuclei=nuclei,
                first_run=result["first_run"], stopped=result["stopped"],
                budget=result["budget"], targets=len(targets), report=rep,
                percent=100)
    except Exception as e:  # ne jamais laisser le job pendre
        logp = _log_error("veille", e)
        with _LOCK:
            _JOBS[job_id].update(done=True, error=f"{type(e).__name__}: {e}", log=logp)


def _settings_from_form(data: Dict[str, Any]) -> Dict[str, Any]:
    seeds = [s.strip() for s in (data.get("seeds") or "").splitlines() if s.strip()]
    s = {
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
        # Crawl léger si l'utilisateur coche « crawl » manuellement (décoché en
        # Complet) : clearkey refait le crawl profond en aval, inutile de doubler.
        "crawl_depth": 1, "max_pages": 25,
        # Plafond d'URL de sitemap par hôte (anti-doorway) ; aligné sur les
        # autres sources passives (5000). Réglable, 0 = illimité.
        "sitemap_max": int(data.get("sitemap_max") or 5000),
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
        # Parallélisme de la découverte par seed (robots/sitemap/JS/crawl) : levier
        # n°1 de vitesse sur un gros lot. Défaut 24, plafonné à 64 côté pipeline.
        "discover_workers": int(data.get("discover_workers") or 24),
        "rank": True,
        # Scan actif ciblé (opt-in). Cadré sur le périmètre : apex déclarés pour
        # le brute DNS, URL en périmètre pour le fuzzing de paramètres.
        "dns_brute": bool(data.get("dns_brute")),
        "dns_brute_wordlist": (data.get("dns_brute_wordlist") or "").strip() or None,
        "dns_brute_workers": int(data.get("dns_brute_workers") or 32),
        "param_fuzz": bool(data.get("param_fuzz")),
        "param_fuzz_wordlist": (data.get("param_fuzz_wordlist") or "").strip() or None,
        "param_fuzz_max_urls": int(data.get("param_fuzz_max_urls") or 20),
        "param_fuzz_batch": int(data.get("param_fuzz_batch") or 40),
        # Corrélation (regroupement par organisation). La résolution DNS reste
        # passive ; décochable via les options avancées.
        "correlate": bool(data.get("correlate", True)),
        "correlate_dns": bool(data.get("correlate_dns", True)),
        "correlate_asn": bool(data.get("correlate_asn", True)),
        # Périmètre : la validation ACTIVE reste cadrée sur les cibles déclarées
        # (seeds + listes). `scope_extra` ajoute des apex explicitement autorisés.
        "scope_extra": [s.strip() for s in (data.get("scope_extra") or "").splitlines() if s.strip()],
        # Flux clearkey : budgets de sélection (diversité > volume). Vides -> défauts.
        "feed_reps_per_template": int(data.get("feed_reps_per_template")
                                      or clearkey_feed.DEFAULT_REPS_PER_TEMPLATE),
        "feed_misc_per_host": int(data.get("feed_misc_per_host")
                                  or clearkey_feed.DEFAULT_MISC_PER_HOST),
        "feed_host_cap": int(data.get("feed_host_cap")
                             or clearkey_feed.DEFAULT_HOST_CAP),
        "feed_keep_assets": bool(data.get("feed_keep_assets")),
        "hq": bool(data.get("hq")),
    }
    if s["hq"]:
        # Mode TRÈS HAUTE QUALITÉ, rapide. Le drapeau hq pilote le COMPORTEMENT
        # (ne valider que les expositions FORTES, liveness real_hit, sortie
        # scores-hq.txt uniquement). Les SOURCES restent celles cochées dans les
        # options avancées : le profil HQ les pré-règle côté UI (énum hôtes +
        # wordlist sécurité + JS ; sitemap/archives/crawl/param-fuzz off), mais
        # « tout ce qu'on retire reste réactivable en avancé » — on ne force donc
        # PAS les sources ici. On assure juste la validation + des wordlists par
        # défaut + le sitemap coupé tant qu'il n'est pas réglé autrement.
        s["validate"] = True
        s["rank"] = True
        s["uhq"] = bool(data.get("uhq", True))  # vérif de contenu ON par défaut
        if s.get("sitemap_max") in (None, 5000):
            s["sitemap_max"] = -1
        _wl = Path(__file__).resolve().parent / "wordlists"
        if not s.get("wordlist"):
            _mw = _wl / "paths-medium.txt"
            if _mw.exists():
                s["wordlist"] = str(_mw)
        if not s.get("dns_brute_wordlist"):
            _sub = _wl / "subdomains.txt"
            if _sub.exists():
                s["dns_brute_wordlist"] = str(_sub)
    return s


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

    @app.route("/veille", methods=["POST"])
    def veille():
        if not _VEILLE_OK:
            return jsonify(error="module de veille indisponible"), 500
        if request.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
            return jsonify(error="type de contenu invalide"), 400
        data = request.get_json(force=True, silent=True) or {}
        cfg = _veille_cfg_from_form(data)
        if not cfg["targets"]:
            return jsonify(error="Aucune cible : saisissez au moins une URL/domaine autorisé."), 400
        job_id = uuid.uuid4().hex
        with _LOCK:
            _prune_jobs()
            _JOBS[job_id] = {"done": False, "stage": "start", "count": 0, "kind": "veille"}
        threading.Thread(target=_run_veille_job, args=(job_id, cfg), daemon=True).start()
        return jsonify(job_id=job_id)

    @app.route("/status/<job_id>")
    def status(job_id):
        with _LOCK:
            job = _JOBS.get(job_id)
            if not job:
                return jsonify(error="job inconnu"), 404
            return jsonify(job)

    @app.route("/download/<job_id>/<name>")
    def download(job_id, name):
        # Export complet servi EN STREAMING depuis les fichiers déjà écrits sur
        # le disque : le navigateur ne reçoit plus jamais les dizaines de
        # milliers de lignes d'un bloc. `name` est restreint à une liste
        # blanche, donc aucune traversée de chemin n'est possible.
        allowed = {"urls.txt", "urls.csv", "scores.txt", "scores-hq.txt",
                   "scores-uhq.txt", "sites.csv",
                   "correlation.csv", "clearkey-feed.txt", "diff.json", "scan.json"}
        if name not in allowed:
            return jsonify(error="fichier inconnu"), 404
        with _LOCK:
            job = _JOBS.get(job_id)
            saved = job.get("saved_dir") if job else None
        if not saved:
            return jsonify(error="job inconnu ou non enregistré"), 404
        p = (Path(saved) / name).resolve()
        if not p.is_file():
            return jsonify(error="fichier absent"), 404

        def _stream():
            with open(p, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    yield chunk
        resp = Response(_stream(), mimetype="application/octet-stream")
        resp.headers["Content-Disposition"] = f'attachment; filename="{name}"'
        return resp

    return app


def serve(host: str = "127.0.0.1", port: int = 8711) -> None:
    if not _FLASK:
        print("Flask n'est pas installé. Installez-le :  pip install flask")
        return
    url = f"http://{host}:{port}"
    print(f"Interface web : {url}  (Ctrl+C pour arrêter)")
    # On coupe le journal de requêtes de Werkzeug (sinon « GET /status » défile
    # 2x/s et masque la barre de progression) ; les erreurs restent affichées.
    import logging
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    try:
        import webbrowser
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    except Exception:
        pass
    create_app(host=host, port=port).run(host=host, port=port, threaded=True)


_PAGE = r"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>URL-sentinel — veille + générateur</title>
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
.hidden{display:none!important}
nav.tabs{display:flex;gap:4px;margin-left:auto}
nav.tabs a{color:var(--muted);font-size:13px;padding:6px 12px;border-radius:8px;cursor:pointer;border:1px solid transparent}
nav.tabs a.on{color:var(--fg);background:var(--panel);border-color:var(--line)}
.sev{display:inline-block;border:1px solid;border-radius:20px;padding:1px 8px;font-size:11px;font-weight:600}
.empty{color:var(--muted);text-align:center;padding:16px}
</style></head><body>
<header><h1>URL-sentinel</h1><span class="sub">veille de surface d'attaque + générateur</span>
<nav class="tabs"><a id="tab-gen" class="on" onclick="showView('gen')">Générateur</a>
<a id="tab-veille" onclick="showView('veille')">Veille</a></nav></header>
<div class="wrap" id="view-gen">
  <div class="panel">
    <h2>Seeds</h2>
    <div style="display:flex;gap:8px;align-items:center;margin-bottom:6px;flex-wrap:wrap">
      <button type="button" style="width:auto;margin:0;padding:8px 12px" onclick="document.getElementById('seedfile').click()">📂 Charger un fichier</button>
      <input type="file" id="seedfile" accept=".txt,.csv,.list,text/plain,text/csv" multiple style="display:none" onchange="loadSeedsFile(this)">
      <button type="button" style="width:auto;margin:0;padding:8px 12px;background:#1b2740;color:var(--fg)" onclick="document.getElementById('seeds').value='';seedCount()">Vider</button>
      <span class="hint" id="seedcount" style="margin:0"></span>
    </div>
    <textarea id="seeds" placeholder="https://exemple.com&#10;https://api.exemple.com" oninput="seedCount()"></textarea>
    <p class="hint">Une URL par ligne — ou charge un fichier (.txt / .csv, un par ligne). C'est la seule chose à remplir.</p>

    <h2>Profil</h2>
    <label class="chk"><input type="radio" name="profil" value="hq" checked onchange="applyProfile(this.value)"> <b>HQ</b> — très haute qualité, rapide : ne cherche QUE les expositions vivantes (.env/.git/.ssh/actuator/config…). Sortie : <code>scores-hq.txt</code> uniquement</label>
    <label class="chk"><input type="radio" name="profil" value="rapide" onchange="applyProfile(this.value)"> <b>Rapide</b> — chemins + test de vivacité (rapide, discret)</label>
    <label class="chk"><input type="radio" name="profil" value="sensible" onchange="applyProfile(this.value)"> <b>Sensible</b> — teste UNIQUEMENT les chemins secrets (.env/.git/.aws/.ssh/config/dumps/actuator…) sur chaque host, rien d'autre. Le plus rapide pour « mes sites laissent-ils fuiter des identifiants API/SMTP ? ». Sortie : <code>scores-hq.txt</code> + <code>scores-uhq.txt</code></label>
    <label class="chk"><input type="radio" name="profil" value="complet" onchange="applyProfile(this.value)"> <b>Complet</b> — tout activé d'un coup (katana, crawl, crt.sh, Wayback, Common Crawl, wordlist medium, brute DNS + fuzzing params)</label>
    <p class="hint"><b>HQ</b> est le mode recommandé : il énumère les sous-domaines (DNS brute + crt.sh), teste les chemins sensibles + les fichiers JS sur chaque hôte, et ne garde que ce qui est vivant. Rapide, un seul fichier en sortie (<code>scores-hq.txt</code>). « Complet » collecte tout (plus long, beaucoup de bruit). Rien n'est perdu : tout ce que HQ désactive (katana, crawl, Wayback, Common Crawl, fuzzing params, sitemap) reste dans les <b>options avancées</b> ci-dessous et peut être réactivé — même en HQ.</p>
    <input type="checkbox" id="hq" style="display:none">
    <input type="number" id="sitemap_max" style="display:none" value="5000">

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

    <h2>Scan actif ciblé</h2>
    <p class="hint">⚠ Uniquement sur des cibles que vous possédez ou êtes autorisé à tester.
      Cadré sur le périmètre : le brute DNS ne vise que les apex <b>déclarés</b>, le fuzzing
      que les URL <b>en périmètre</b>. Non activé par les profils — à cocher soi-même.</p>
    <label class="chk"><input type="checkbox" id="dns_brute"> brute-force DNS des sous-domaines (résolution seule)</label>
    <input type="text" id="dns_brute_wordlist" placeholder="wordlists/subdomains.txt" style="margin:4px 0">
    <label class="chk"><input type="checkbox" id="param_fuzz"> fuzzing des paramètres réfléchis (style Arjun)</label>
    <input type="text" id="param_fuzz_wordlist" placeholder="wordlists/params.txt" style="margin:4px 0">
    <div class="row">
      <input type="number" id="param_fuzz_max_urls" value="20" placeholder="max URL" style="max-width:90px">
      <input type="number" id="param_fuzz_batch" value="40" placeholder="lot params" style="max-width:90px">
    </div>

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
    <p class="hint">concurrence async <input type="number" id="async_concurrency" value="200" style="width:70px;display:inline"></p>
    <p class="hint">seeds en parallèle (découverte) <input type="number" id="discover_workers" value="24" min="1" max="64" style="width:70px;display:inline"> — levier n°1 de vitesse sur un gros lot (max 64)</p>

    <h2>Inventaire &amp; corrélation</h2>
    <label class="chk"><input type="checkbox" id="correlate" checked> regrouper les domaines par organisation (certificat + apex + hébergement)</label>
    <label class="chk"><input type="checkbox" id="correlate_dns" checked> résolution DNS passive (lie les domaines d'une même IP)</label>
    <label class="chk"><input type="checkbox" id="correlate_asn" checked> ASN (réseau d'hébergement, via whois Team Cymru)</label>
    <h2>Périmètre autorisé</h2>
    <p class="hint">La validation <b>active</b> (requêtes HTTP) ne vise que tes cibles déclarées (seeds + listes). Les hôtes tiers trouvés par la découverte sont inventoriés passivement (listés, corrélés, datés) mais <b>jamais sondés</b>. Ajoute ici d'autres apex que tu es autorisé à tester (un par ligne).</p>
    <textarea id="scope_extra" rows="2" placeholder="exemple-autorise.com&#10;autre-domaine-autorise.net"></textarea>
    <h2>Flux clearkey</h2>
    <p class="hint">Liste remise à clearkey : réduite, diverse, « risque d'abord » (un représentant par modèle d'URL, tous les endpoints sensibles, plus d'hôtes et moins de pages chacun). Champs vides = valeurs par défaut.</p>
    <input id="feed_reps_per_template" type="number" min="1" placeholder="représentants par modèle d'URL (déf. 3)">
    <input id="feed_misc_per_host" type="number" min="0" placeholder="pages « divers » par hôte (déf. 15)">
    <input id="feed_host_cap" type="number" min="1" placeholder="plafond total par hôte (déf. 40)">
    <label class="chk"><input type="checkbox" id="feed_keep_assets"> garder images/polices/css (sinon jetés ; .js et .map toujours gardés)</label>
    </details>

    <button id="go" onclick="launch()">Lancer</button>
  </div>

  <div class="main">
    <div class="status" id="status">Prêt. Choisissez des seeds et des sources, puis « Lancer ».</div>
    <div id="barwrap" style="display:none;margin:6px 0 10px">
      <div style="height:12px;border-radius:7px;background:var(--line);overflow:hidden">
        <div id="bar" style="height:100%;width:0%;border-radius:7px;background:linear-gradient(90deg,#3b82f6,#22d3ee);transition:width .3s ease"></div>
      </div>
      <div id="barpct" style="font-size:12px;color:var(--muted);margin-top:3px">0 %</div>
    </div>
    <div class="cards" id="cards" style="display:none">
      <div class="card"><div class="n" id="c-total">0</div><div class="l">URL</div></div>
      <div class="card"><div class="n" id="c-live" style="color:var(--ok)">0</div><div class="l">🟢 accessibles</div></div>
      <div class="card"><div class="n" id="c-known" style="color:var(--warn)">0</div><div class="l">🟡 connues / historiques</div></div>
      <div class="card"><div class="n" id="c-dead" style="color:var(--muted)">0</div><div class="l">🔴 devinées</div></div>
      <div class="card"><div class="n" id="c-sites">0</div><div class="l">sites classés</div></div>
      <div class="card"><div class="n" id="c-feed" style="color:var(--acc)">0</div><div class="l">flux clearkey</div></div>
    </div>

    <div id="sitesBox" style="display:none">
      <div class="sec"><h3>Sites — secrets &amp; fichiers exposés</h3>
        <div class="exp"><a onclick="dl('sites','csv')">CSV</a></div></div>
      <table id="sitesTbl"><thead><tr>
        <th onclick="sortT('sites',1)">Score</th><th onclick="sortT('sites',0)">Domaine</th>
        <th>Live</th><th>Indices</th></tr></thead><tbody></tbody></table>
    </div>

    <div id="corrBox" style="display:none">
      <div class="sec"><h3>Corrélation — organisations probables</h3>
        <div class="exp"><a onclick="dl('corr','csv')">CSV</a></div></div>
      <p class="hint" style="margin-bottom:8px">Domaines regroupés par certificat partagé, apex, hébergement (IP) et réseau (ASN). Un lien « certificat » ou « ASN » rapproche des domaines d'apparence différente.</p>
      <table id="corrTbl"><thead><tr>
        <th>Lien</th><th>Preuve</th><th>Domaines</th><th>ASN</th><th>Hôtes</th></tr></thead><tbody></tbody></table>
    </div>

    <div id="diffBox" style="display:none">
      <div class="sec"><h3>Évolution depuis le dernier scan</h3>
        <div class="exp"><a onclick="dl('diff','json')">JSON</a></div></div>
      <p class="hint" id="diffSummary" style="margin-bottom:8px"></p>
      <div id="diffDetail"></div>
    </div>

    <div id="feedBox" style="display:none">
      <div class="sec"><h3>Flux clearkey — à sonder (risque d'abord)</h3>
        <div class="exp"><a onclick="dl('feed','txt')">TXT</a></div></div>
      <p class="hint" id="feedSummary" style="margin-bottom:8px"></p>
    </div>

    <div id="urlsBox" style="display:none">
      <div class="sec"><h3>Inventaire des URL</h3>
        <div class="exp"><a onclick="dl('uhq')" title="ULTRA HAUTE QUALITÉ : expositions dont le CONTENU est vérifié (certaines), triées par risque" style="font-weight:800;color:#fff;background:var(--acc);border-color:var(--acc)">★★ scores-uhq</a><a onclick="dl('hq')" title="TRÈS HAUTE QUALITÉ : expositions fortes ET vivantes (.env/.git/.ssh/actuator/config…), triées par risque" style="font-weight:700;color:var(--acc);border-color:var(--acc)">★ scores-hq</a><a onclick="dl('urls','txt')">TXT</a><a onclick="dl('urls','csv')">CSV</a>
        <a onclick="dl('urls','json')">JSON</a><a onclick="dl('scores','csv')" title="URL des sites qui ont un score (> 0), triées par score">Scores</a></div></div>
      <p class="hint" id="urlsNote" style="margin:4px 0 8px;display:none"></p>
      <input class="filter" type="text" id="flt" placeholder="filtrer…" oninput="renderUrls()">
      <table id="urlsTbl"><thead><tr>
        <th onclick="sortT('urls',0)">URL</th><th onclick="sortT('urls',1)">État</th>
        <th onclick="sortT('urls',2)">Provenance</th><th onclick="sortT('urls',3)">1ʳᵉ vue</th>
        <th onclick="sortT('urls',4)">Statut</th>
        <th onclick="sortT('urls',5)">Criticité</th></tr></thead><tbody></tbody></table>
    </div>
  </div>
</div>
<div class="wrap hidden" id="view-veille">
  <div class="panel">
    <h2>Cibles à surveiller</h2>
    <textarea id="v-targets" placeholder="https://mon-site.fr&#10;app.mon-site.fr"></textarea>
    <p class="hint">⚠ Uniquement des sites que vous possédez ou êtes autorisé à tester.</p>
    <h2>Profil</h2>
    <label class="chk"><input type="radio" name="vprofil" value="rapide" checked onchange="vProfile(this.value)"> Rapide — chemins sensibles + diff</label>
    <label class="chk"><input type="radio" name="vprofil" value="complet" onchange="vProfile(this.value)"> Complet — + découverte passive + nuclei</label>
    <details class="adv"><summary>⚙ Options avancées (facultatif)</summary>
      <label class="chk"><input type="checkbox" id="v-discover"> découverte passive (crt.sh + subfinder)</label>
      <label class="chk"><input type="checkbox" id="v-nuclei"> nuclei (si installé)</label>
      <h2>Politesse</h2>
      <p class="hint">délai min. par hôte (secondes)</p>
      <input type="number" id="v-rate" value="1" min="0" step="0.5">
    </details>
    <button id="v-go" onclick="launchVeille()">Lancer la veille</button>
  </div>
  <div class="main">
    <div class="status" id="v-status">Prêt. Collez vos cibles autorisées, puis « Lancer la veille ».</div>
    <div id="v-box" style="display:none">
      <div class="sec"><h3>Changements depuis le dernier passage</h3></div>
      <table id="v-tbl"><thead><tr>
        <th>Type</th><th>URL</th><th>Détail</th><th>Sévérité</th></tr></thead><tbody></tbody></table>
    </div>
  </div>
</div>
<script>
let DATA={rows:[],sites:[],clusters:[],inventaire:{},scope:{},evolution:{},feed:[],feed_stats:{},job:'',rows_total:0,rows_truncated:false}, urlSort={c:5,d:-1}, siteSort={c:1,d:-1};
function seedCount(){
  const t=document.getElementById('seeds').value;
  const n=t.split(/\r?\n/).filter(x=>x.trim()).length;
  document.getElementById('seedcount').textContent = n? (n+' URL'+(n>1?'s':'')) : '';
}
// Charge un ou plusieurs fichiers (.txt/.csv) côté navigateur et remplit le
// textarea des seeds. Extrait une URL/domaine par ligne ; pour un CSV, prend la
// 1re colonne de chaque ligne. Fusionne avec l'existant en dédoublonnant.
function loadSeedsFile(input){
  const files=[...input.files]; if(!files.length) return;
  let done=0; const chunks=[];
  files.forEach(f=>{
    const r=new FileReader();
    r.onload=()=>{
      chunks.push(String(r.result||''));
      if(++done===files.length){
        const lines=[];
        chunks.join('\n').split(/\r?\n/).forEach(line=>{
          let v=(line.split(',')[0]||'').trim();     // CSV -> 1re colonne
          v=v.replace(/^["']|["']$/g,'').trim();       // guillemets
          if(v && !/^#/.test(v)) lines.push(v);        // ignore les commentaires
        });
        const cur=document.getElementById('seeds').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
        const seen=new Set(), out=[];
        [...cur,...lines].forEach(u=>{const k=u.toLowerCase(); if(!seen.has(k)){seen.add(k);out.push(u);}});
        document.getElementById('seeds').value=out.join('\n');
        seedCount();
        setStatus('✓ '+lines.length+' ligne(s) chargée(s) depuis '+files.length+' fichier(s) — '+out.length+' URL(s) au total.');
      }
    };
    r.onerror=()=>setStatus('⚠ Lecture du fichier impossible.');
    r.readAsText(f);
  });
  input.value='';  // permet de recharger le même fichier
}
function val(id){const e=document.getElementById(id);return e.type==='checkbox'?e.checked:e.value;}
function setChk(id,v){document.getElementById(id).checked=v;}
function applyProfile(p){
  // Mode HQ : très haute qualité, rapide. Le serveur impose la config focalisée
  // (énum hôtes + wordlist sécurité + JS, sitemap/archives/crawl coupés) ; ici
  // on reflète juste l'état dans l'UI et on pose le drapeau hq.
  if(p==='hq'){
    setChk('hq',true);
    ['discover','extract_js','crt_sh','dns_brute','paths','smtp','extensions',
     'api_key','validate','async_mode'].forEach(i=>setChk(i,true));
    ['katana','common_crawl','wayback','crawl','param_fuzz'].forEach(i=>setChk(i,false));
    document.getElementById('wordlist').value='wordlists/paths-medium.txt';
    document.getElementById('dns_brute_wordlist').value='wordlists/subdomains.txt';
    document.getElementById('param_fuzz_wordlist').value='';
    document.getElementById('sitemap_max').value=-1;
    document.getElementById('depth').value=1;
    document.getElementById('async_concurrency').value=200;  // gros volumes en HQ
    return;
  }
  if(p==='sensible'){
    // Variante allégée de HQ : QUE les chemins secrets (sensitive.txt), aucune
    // découverte ni énumération. Le serveur garde le comportement hq (valide le
    // fort + vérif UHQ + sortie scores-hq/uhq) et respecte ces cases + wordlist.
    setChk('hq',true);
    ['paths','validate','async_mode'].forEach(i=>setChk(i,true));
    ['discover','extract_js','crt_sh','dns_brute','katana','crawl','common_crawl',
     'wayback','param_fuzz','smtp','extensions','api_key'].forEach(i=>setChk(i,false));
    document.getElementById('wordlist').value='wordlists/sensitive.txt';
    document.getElementById('dns_brute_wordlist').value='';
    document.getElementById('param_fuzz_wordlist').value='';
    document.getElementById('sitemap_max').value=-1;
    document.getElementById('depth').value=1;
    document.getElementById('async_concurrency').value=200;
    return;
  }
  setChk('hq',false);
  document.getElementById('async_concurrency').value=100;
  document.getElementById('sitemap_max').value=5000;
  // Un profil pré-coche les options avancées : le novice n'a rien à toucher.
  const full = (p==='complet');
  // Crawl profond HTML retiré du Complet : clearkey (le scanner en aval) re-crawle
  // chaque hôte lui-même, donc crawler ici est redondant et ralentit tout le monde.
  // On garde discover (robots/sitemap) + extract_js, qui donnent des endpoints
  // distincts que clearkey ne découvre pas seul.
  ['katana','common_crawl','wayback','discover','extract_js','crt_sh',
   'smtp','extensions','api_key',
   'dns_brute','param_fuzz'].forEach(i=>setChk(i,full));
  setChk('crawl',false);  // jamais coché d'office, même en Complet
  setChk('paths',true); setChk('validate',true);
  setChk('async_mode',true);  // validation async ON dans Rapide ET Complet
  document.getElementById('wordlist').value = full ? 'wordlists/paths-medium.txt' : '';
  // Scan actif ciblé : activé d'office en Complet (reste cadré sur le périmètre).
  document.getElementById('dns_brute_wordlist').value = full ? 'wordlists/subdomains.txt' : '';
  document.getElementById('param_fuzz_wordlist').value = full ? 'wordlists/params.txt' : '';
  document.getElementById('depth').value = 1;  // pas de pagination /page/N par défaut
}
window.addEventListener('DOMContentLoaded',()=>{applyProfile('hq');showView('gen');});

// ---- Onglet Veille -------------------------------------------------------
function showView(v){
  document.getElementById('view-gen').classList.toggle('hidden',v!=='gen');
  document.getElementById('view-veille').classList.toggle('hidden',v!=='veille');
  document.getElementById('tab-gen').classList.toggle('on',v==='gen');
  document.getElementById('tab-veille').classList.toggle('on',v==='veille');
}
function vProfile(p){const full=(p==='complet');setChk('v-discover',full);setChk('v-nuclei',full);}
function vEsc(s){return String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
function vStatus(t){document.getElementById('v-status').textContent=t;}
const VSTAGE={start:'démarrage…',discover:'découverte passive (crt.sh/subfinder)…',probe:'sondage des cibles…',nuclei:'nuclei…'};
async function launchVeille(){
  const body={targets:val('v-targets'),discover:val('v-discover'),nuclei:val('v-nuclei'),rate:val('v-rate')};
  if(!body.targets.trim()){vStatus('⚠ Ajoutez au moins une cible.');return;}
  document.getElementById('v-go').disabled=true; vStatus('Lancement…');
  try{
    const r=await fetch('/veille',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const j=await r.json();
    if(j.error){vStatus('⚠ '+j.error);document.getElementById('v-go').disabled=false;return;}
    vpoll(j.job_id);
  }catch(e){vStatus('⚠ '+e);document.getElementById('v-go').disabled=false;}
}
async function vpoll(id){
  try{
    const r=await fetch('/status/'+id);const j=await r.json();
    if(!j.done){vStatus('… '+(VSTAGE[j.stage]||j.stage||'')+(j.count?' ('+j.count+')':''));setTimeout(()=>vpoll(id),500);return;}
    document.getElementById('v-go').disabled=false;
    if(j.error){vStatus('⚠ '+j.error+(j.log?('  •  détails : '+j.log):''));return;}
    renderChanges(j);
  }catch(e){vStatus('⚠ '+e);document.getElementById('v-go').disabled=false;}
}
function renderChanges(j){
  const K={exposed:['🔴','#ff5c5c','exposé'],new:['🟠','#ffb84d','nouveau'],
           status:['🔵','#5c9bff','statut'],content:['🟣','#c08cff','contenu'],gone:['⚪','#8a8f98','disparu']};
  const ch=j.changes||[];
  const head=j.first_run?('Première veille : référence enregistrée sur '+(j.targets||'?')+' cible(s).')
    :(ch.length?(ch.length+' changement(s) depuis le dernier passage.'):'Aucun changement.');
  const bud=j.budget?(' · '+j.budget.requests+' req, '+Math.round((j.budget.bytes||0)/1024)+' Ko'):'';
  const rep=j.report?('  •  rapport : '+j.report):'';
  vStatus(head+bud+(j.stopped?(' · ⚠ arrêté : '+j.stopped):'')+rep);
  document.getElementById('v-box').style.display='block';
  let rows=ch.map(c=>{const k=K[c.kind]||['•','#8a8f98',c.kind];
    return '<tr><td>'+k[0]+' '+k[2]+'</td><td class="u">'+vEsc(c.url)+'</td><td>'+vEsc(c.detail)+
      '</td><td><span class="sev" style="border-color:'+k[1]+';color:'+k[1]+'">'+c.criticality+'</span></td></tr>';}).join('');
  (j.nuclei||[]).forEach(n=>{rows+='<tr><td>🧪 nuclei</td><td class="u">'+vEsc(n.url||'')+
    '</td><td>'+vEsc(n.name||n.template||'')+'</td><td><span class="sev" style="border-color:#ff5c5c;color:#ff5c5c">'+vEsc(n.severity||'')+'</span></td></tr>';});
  document.querySelector('#v-tbl tbody').innerHTML=rows||'<tr><td colspan="4" class="empty">Rien à signaler.</td></tr>';
}
async function launch(){
  const ids=['seeds','tranco','tranco_top','fetch_tranco','domcop','majestic','umbrella','fetch_domcop',
    'fetch_majestic','fetch_umbrella','list_top','katana','crawl','common_crawl','wayback',
    'discover','extract_js','crt_sh','paths','wordlist','extensions','api_key','smtp','config',
    'dns_brute','dns_brute_wordlist','param_fuzz','param_fuzz_wordlist','param_fuzz_max_urls','param_fuzz_batch',
    'depth','validate','threads','timeout','async_mode','async_concurrency','discover_workers','correlate','correlate_dns','correlate_asn','scope_extra',
    'feed_reps_per_template','feed_misc_per_host','feed_host_cap','feed_keep_assets','hq','sitemap_max'];
  const body={};ids.forEach(i=>body[i]=val(i));
  document.getElementById('go').disabled=true;
  setStatus('Lancement…');setBar(0,true);
  let r=await fetch('/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  let j=await r.json();
  if(j.error){setStatus('⚠ '+j.error);setBar(0,false);document.getElementById('go').disabled=false;return;}
  poll(j.job_id);
}
function setStatus(t){document.getElementById('status').textContent=t;}
function setBar(pct,show){
  const w=document.getElementById('barwrap');
  if(show===false){w.style.display='none';return;}
  w.style.display='block';
  const p=Math.max(0,Math.min(100,Math.round(pct||0)));
  document.getElementById('bar').style.width=p+'%';
  document.getElementById('barpct').textContent=p+' %';
}
const STAGE={seeds:'seeds',katana:'katana',katana_missing:'katana absent (ignoré)',
  discover:'robots/sitemap…',extract_js:'extraction JS…',crawl:'crawl en cours…',
  discover_done:'découverte',common_crawl:'Common Crawl…',wayback:'Wayback…',
  crtsh:'crt.sh… (peut être long)',archives:'archives',
  dns_brute:'brute DNS des sous-domaines…',dns_brute_done:'brute DNS',
  param_fuzz:'fuzzing des paramètres…',param_fuzz_done:'fuzzing params',
  generated:'génération',validating:'validation en cours',correlate:'corrélation…'};
async function poll(id){
  let r=await fetch('/status/'+id);let j=await r.json();
  if(j.error){setStatus('⚠ '+j.error+(j.log?('  •  détails : '+j.log):''));setBar(0,false);document.getElementById('go').disabled=false;return;}
  if(!j.done){
    const lbl=j.label||STAGE[j.stage]||j.stage||'';
    const pct=(typeof j.percent==='number')?j.percent:0;
    setStatus('… '+lbl+'  —  '+Math.round(pct)+' %');
    setBar(pct,true);
    setTimeout(()=>poll(id),500);return;}
  setBar(0,false);
  document.getElementById('go').disabled=false;
  DATA.rows=j.rows||[];DATA.sites=j.sites||[];DATA.clusters=j.clusters||[];DATA.inventaire=j.inventaire||{};
  DATA.scope=j.scope||{};DATA.feed=j.feed||[];DATA.feed_stats=j.feed_stats||{};
  DATA.job=id;DATA.rows_total=(j.rows_total!=null)?j.rows_total:DATA.rows.length;DATA.rows_truncated=!!j.rows_truncated;
  const et=(DATA.inventaire.etats)||{};
  const live=(et.live!=null)?et.live:DATA.rows.filter(x=>x.state==='live').length;
  const known=(et.known!=null)?et.known:DATA.rows.filter(x=>x.state==='known').length;
  const dead=(et.dead!=null)?et.dead:DATA.rows.filter(x=>x.state==='dead').length;
  const hors=DATA.scope.enforce?(DATA.scope.hors||0):0;
  setStatus('Terminé — '+DATA.rows_total+' URL, '+live+' accessibles, '+known+' connues/historiques.'
    +(DATA.scope.enforce?('  •  validation active : '+(DATA.scope.cibles||0)+' cibles autorisées, '+hors+' tiers listés (non sondés)'):'')
    +((DATA.feed&&DATA.feed.length)?('  •  flux clearkey : '+DATA.feed.length+' URL'):'')
    +(j.saved_dir?('  •  enregistré dans '+j.saved_dir):''));
  document.getElementById('cards').style.display='flex';
  document.getElementById('c-total').textContent=DATA.rows_total;
  document.getElementById('c-live').textContent=live;
  document.getElementById('c-known').textContent=known;
  document.getElementById('c-dead').textContent=dead;
  document.getElementById('c-sites').textContent=DATA.sites.length;
  document.getElementById('c-feed').textContent=(DATA.feed||[]).length;
  DATA.evolution=j.evolution||{};
  renderSites();renderCorr();renderDiff();renderFeed();renderUrls();
}
function badgeStatus(x){
  if(x.valid)return '<span class="badge b-ok">'+(x.status||'live')+'</span>';
  if(x.status)return '<span class="badge b-bad">'+x.status+'</span>';
  return '';
}
const STATE={live:['🟢','accessible'],known:['🟡','connu'],dead:['🔴','deviné']};
const PROV={observed:'observation',public:'source publique',archive:'archive',guessed:'deviné'};
function badgeState(x){const k=STATE[x.state]||['•',x.state||''];
  const oos=(x.scope==='out')?' <span class="hint" title="hôte tiers découvert : listé passivement, non sondé">· hors périmètre</span>':'';
  return '<span title="'+k[1]+'">'+k[0]+' '+k[1]+'</span>'+oos;}
function badgeProv(x){return '<span class="badge b-score">'+(PROV[x.provenance]||x.provenance||'')+'</span>';}
function fmtSeen(s){if(!s)return '';s=String(s);return s.length>=8?(s.slice(0,4)+'-'+s.slice(4,6)+'-'+s.slice(6,8)):s;}
function renderFeed(){
  const f=DATA.feed||[], s=DATA.feed_stats||{};
  if(!f.length){document.getElementById('feedBox').style.display='none';return;}
  document.getElementById('feedBox').style.display='block';
  document.getElementById('feedSummary').innerHTML=
    '<b>'+f.length+'</b> URL retenues pour clearkey sur '+(s.uniques||f.length)+' uniques — '
    +(s.risque||0)+' endpoints à risque (en tête), '+(s.divers||0)+' pages diverses, '
    +(s.hotes||0)+' hôtes. '+(s.collapses||0)+' pages de catalogue repliées par modèle.';
}
function renderCorr(){
  if(!DATA.clusters.length){document.getElementById('corrBox').style.display='none';return;}
  document.getElementById('corrBox').style.display='block';
  const LIEN={cert:'📜 certificat',ip:'🔗 IP',asn:'🌐 ASN',apex:'🏷 apex'};
  let h=DATA.clusters.map(c=>{
    const lien=LIEN[c.lien]||c.lien;
    const doms=esc((c.domaines||[]).join(', '));
    const sub=(c.domaines&&c.domaines.length===1&&c.sous_domaines&&c.sous_domaines.length>1)
      ?('<div class="hint">'+esc(c.sous_domaines.join(', '))+'</div>'):'';
    const ips=(c.ips&&c.ips.length)?(' title="'+esc(c.ips.join(', '))+'"'):'';
    return '<tr><td>'+lien+'</td><td class="u">'+esc(c.preuve||'')+'</td><td class="u"'+ips+'>'+doms+sub+
      '</td><td class="hint">'+esc(c.asn||'')+'</td><td>'+(c.nb_hotes||0)+'</td></tr>';}).join('');
  document.querySelector('#corrTbl tbody').innerHTML=h;
}
function renderDiff(){
  const e=DATA.evolution||{};
  const box=document.getElementById('diffBox');
  if(!e.base){box.style.display='none';return;}
  box.style.display='block';
  document.getElementById('diffSummary').innerHTML=
    'vs <b>'+esc(e.base)+'</b> — '
    +'<span style="color:var(--ok)">+'+(e.url_nouveau||0)+' URL</span>, '
    +'<span style="color:var(--bad)">−'+(e.url_disparu||0)+' URL</span> · '
    +'<span style="color:var(--ok)">+'+(e.nb_domaines_nouveaux||0)+' domaines</span>, '
    +'<span style="color:var(--bad)">−'+(e.nb_domaines_disparus||0)+' domaines</span> · '
    +(e.nb_etat_change||0)+' changements d\'état';
  const lst=(titre,arr,color)=>(arr&&arr.length)
    ?('<div style="margin-top:6px"><b style="color:'+color+'">'+titre+'</b> <span class="hint">'+esc(arr.join(', '))+'</span></div>'):'';
  const chg=(e.etat_change||[]).map(c=>esc(c.url)+' ('+esc(c.avant||'?')+'→'+esc(c.apres||'?')+')');
  document.getElementById('diffDetail').innerHTML=
    lst('Nouveaux domaines',e.domaines_nouveaux,'var(--ok)')
    +lst('Domaines disparus',e.domaines_disparus,'var(--bad)')
    +lst('Changements d\'état',chg,'var(--acc)');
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
  const note=document.getElementById('urlsNote');
  if(DATA.rows_truncated){note.style.display='block';
    note.textContent='Aperçu des '+DATA.rows.length+' premières URL sur '+DATA.rows_total+' au total — le filtre et le tri portent sur cet aperçu. Export complet via TXT / CSV / JSON.';}
  else{note.style.display='none';}
  let f=(document.getElementById('flt').value||'').toLowerCase();
  let rows=DATA.rows.filter(x=>!f||x.url.toLowerCase().includes(f));
  rows.sort((a,b)=>cmp(a,b,urlSort,['url','state','provenance','first_seen','status','criticality']));
  let h=rows.map(x=>{
    const seenTip=(x.first_seen||x.last_seen)?(' title="première vue : '+fmtSeen(x.first_seen)+' · dernière vue : '+fmtSeen(x.last_seen)+'"'):'';
    return '<tr><td class="u">'+esc(x.url)+'</td><td>'+badgeState(x)+'</td><td>'+badgeProv(x)+
    '</td><td'+seenTip+'>'+fmtSeen(x.first_seen)+'</td><td>'+badgeStatus(x)+
    '</td><td>'+x.criticality+'</td></tr>';}).join('');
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
  if(which==='hq'||which==='uhq'){
    // hq  : expositions fortes ET vivantes.
    // uhq : sous-ensemble dont le CONTENU est vérifié (exposition confirmée).
    // Fichiers écrits sur le disque par le scan ; servis directement.
    const f=(which==='uhq')?'scores-uhq.txt':'scores-hq.txt';
    if(DATA.job){
      const a=document.createElement('a');a.href='/download/'+encodeURIComponent(DATA.job)+'/'+f;
      a.download=f;document.body.appendChild(a);a.click();a.remove();return;
    }
    alert(f+" est généré sur le disque à la fin du scan.");return;
  }
  if(which==='sites'){name='sites.csv';
    txt='domain,score,live,total,hits\n'+DATA.sites.map(x=>
      [x.domain,x.score,x.live,x.total,'"'+(x.hits||[]).join('; ')+'"'].join(',')).join('\n');}
  else if(which==='corr'){name='correlation.csv';
    txt='lien,preuve,domaines,nb_hotes,asn,ips\n'+DATA.clusters.map(c=>
      [c.lien,c.preuve,'"'+(c.domaines||[]).join('; ')+'"',c.nb_hotes,'"'+(c.asn||'')+'"','"'+(c.ips||[]).join('; ')+'"'].join(',')).join('\n');}
  else if(which==='diff'){name='diff.json';txt=JSON.stringify(DATA.evolution||{},null,2);}
  else if(which==='feed'){name='clearkey-feed.txt';txt=(DATA.feed||[]).join('\n');}
  else if(which==='scores'){
    // UNIQUEMENT les URL des sites qui ont un score > 0, une par ligne. Depuis
    // le disque si possible (scan complet), sinon reconstruit depuis l'aperçu.
    if(DATA.job){
      const a=document.createElement('a');a.href='/download/'+encodeURIComponent(DATA.job)+'/scores.txt';
      a.download='scores.txt';document.body.appendChild(a);a.click();a.remove();return;
    }
    name='scores.txt';
    // Repli : on part du FLUX curaté (DATA.feed, plafonné par hôte) et non du
    // dump, filtré sur les sites scorés (hôte exact ou apex), ordre du flux.
    const sc={}; (DATA.sites||[]).forEach(s=>{sc[s.domain]=s.score||0;});
    const apex=h=>{h=(h||'').split(':')[0].split('/')[0];const p=h.split('.');return p.length>=2?p.slice(-2).join('.'):h;};
    const scApex={}; Object.keys(sc).forEach(d=>{if(sc[d]>0){const a=apex(d);scApex[a]=Math.max(scApex[a]||0,sc[d]);}});
    const host=u=>{try{return new URL(u).host;}catch(e){return u;}};
    const hs=u=>{const h=host(u);return sc[h]>0?sc[h]:(scApex[apex(h)]||0);};
    const src=(DATA.feed&&DATA.feed.length)?DATA.feed:(DATA.rows||[]).map(x=>x.url);
    const ord=new Map(src.map((u,i)=>[u,i]));
    const urls=src.filter(u=>hs(u)>0).sort((a,b)=>(hs(b)-hs(a))||((ord.get(a)||0)-(ord.get(b)||0)));
    txt=urls.join('\n');}
  else{
    // Export complet des URL : téléchargé depuis les fichiers du scan (disque)
    // via /download, pour ne pas reconstruire des dizaines de milliers de
    // lignes dans le navigateur. Repli client-side sur l'aperçu si le job n'a
    // pas de dossier enregistré.
    if(DATA.job){
      const file=(fmt==='txt')?'urls.txt':(fmt==='json')?'scan.json':'urls.csv';
      const a=document.createElement('a');a.href='/download/'+encodeURIComponent(DATA.job)+'/'+file;
      a.download=file;document.body.appendChild(a);a.click();a.remove();return;
    }
    if(fmt==='txt'){name='urls.txt';txt=DATA.rows.map(x=>x.url).join('\n');}
    else if(fmt==='json'){name='urls.json';txt=JSON.stringify(DATA.rows,null,2);}
    else{name='urls.csv';txt='url,etat,provenance,fiabilite,premiere_vue,derniere_vue,sources,status,criticality,valid\n'+DATA.rows.map(x=>
      [x.url,x.state,x.provenance,x.reliability,(x.first_seen||''),(x.last_seen||''),'"'+(x.sources||[]).join('; ')+'"',x.status,x.criticality,x.valid].join(',')).join('\n');}
  }
  let b=new Blob([txt],{type:'text/plain'});let a=document.createElement('a');
  a.href=URL.createObjectURL(b);a.download=name;a.click();
}
</script></body></html>
"""
