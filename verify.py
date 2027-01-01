#!/usr/bin/env python3
"""
verify.py - Vérification de CONTENU des expositions (tier UHQ).

« HQ » (clearkey_feed.is_high_value + vivant) dit : l'URL ressemble à une
exposition forte ET répond. Mais répondre 200 ne prouve pas que le fichier
CONTIENT vraiment la chose sensible : un /.env peut renvoyer une page HTML, un
soft-200, une redirection déguisée. « UHQ » (ultra haute qualité) ajoute la
preuve : on récupère le corps (borné), on REJETTE toute page HTML, et on exige
une SIGNATURE propre au type de fichier. Seules les URL dont le contenu
correspond sont « confirmées ».

Zéro dépendance hors `requests` (déjà utilisé par validation.py). Même esprit
que le scanner clearkey en aval, mais appliqué en amont aux seules candidates
HQ (quelques dizaines) : rapide, et on ne garde que du certain.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

import requests

DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; recon/1.0)"
MAX_BYTES = 65536  # on ne lit que le début : une signature suffit

# Une page HTML/ё appli web : signe qu'on a eu une page « normale », pas le
# fichier brut. Rejet immédiat (sauf types qui PEUVENT être du HTML — aucun ici).
_HTMLISH = re.compile(rb"<!doctype html|<html[\s>]|<head[\s>]|<body[\s>]|<\?xml", re.I)

_KV = re.compile(r"(?m)^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=")
_HEX40 = re.compile(r"^[0-9a-f]{40}\s*$", re.I)


def _looks_html(body: bytes) -> bool:
    return bool(_HTMLISH.search(body[:2048]))


# --- Signatures par type -----------------------------------------------------
# Chaque entrée : (regex sur le PATH en minuscules, nom du type, vérificateur).
# Le vérificateur reçoit (texte, octets, content_type, status) -> bool.

def _env(t, b, ct, sc):
    # au moins 2 paires CLÉ=valeur, et pas une page HTML
    return len(_KV.findall(t)) >= 2


def _git_config(t, b, ct, sc):
    return "[core]" in t and ("repositoryformatversion" in t or "[remote" in t or "bare" in t)


def _git_head(t, b, ct, sc):
    s = t.strip()
    return s.startswith("ref:") or bool(_HEX40.match(s))


def _actuator_env(t, b, ct, sc):
    return '"propertySources"' in t or '"activeProfiles"' in t or '"systemProperties"' in t


def _actuator_root(t, b, ct, sc):
    return '"_links"' in t and ("actuator" in t or '"self"' in t)


def _actuator_health(t, b, ct, sc):
    return '"status"' in t and ("UP" in t or "DOWN" in t or "components" in t)


def _heapdump(t, b, ct, sc):
    # JVM HPROF binaire, ou gros flux binaire non-HTML
    if b[:18].startswith(b"JAVA PROFILE"):
        return True
    return ("octet-stream" in (ct or "")) and len(b) > 1000 and not _looks_html(b)


def _compose(t, b, ct, sc):
    return ("services:" in t or re.search(r"(?m)^version:\s*[\"']?\d", t)) and \
           ("image:" in t or "build:" in t or "ports:" in t or "environment:" in t)


def _wpconfig(t, b, ct, sc):
    # le PHP doit FUITER en clair (non exécuté) : on voit le source
    return ("<?php" in t or "define(" in t.lower()) and \
           ("db_password" in t.lower() or "db_name" in t.lower() or "db_user" in t.lower())


def _dockerfile(t, b, ct, sc):
    return bool(re.search(r"(?mi)^\s*FROM\s+\S", t))


def _jenkinsfile(t, b, ct, sc):
    low = t.lower()
    return "pipeline" in low or "stage(" in low or re.search(r"(?m)^\s*node\s*[({]", t) is not None


def _composer_json(t, b, ct, sc):
    return t.lstrip().startswith("{") and ('"require"' in t or '"name"' in t or '"autoload"' in t)


def _composer_lock(t, b, ct, sc):
    return t.lstrip().startswith("{") and ('"packages"' in t or '"content-hash"' in t)


def _sql(t, b, ct, sc):
    low = t.lower()
    return ("insert into" in low or "create table" in low or "-- mysql dump"
            in low or "drop table" in low)


def _jsmap(t, b, ct, sc):
    return '"mappings"' in t and ('"sources"' in t or '"version"' in t)


def _server_status(t, b, ct, sc):
    return "Apache Server Status" in t or "Server uptime" in t or "Scoreboard" in t


def _log(t, b, ct, sc):
    if _looks_html(b):
        return False
    # lignes de log : horodatage, niveau, IP, ou trace PHP/Apache
    pats = (r"\[\d{2,4}[-/]", r"(?mi)^\[", r"PHP (Warning|Notice|Fatal|Parse)",
            r"\b\d{1,3}(?:\.\d{1,3}){3}\b", r"(?mi)\berror\b.*:\s")
    return sum(1 for p in pats if re.search(p, t)) >= 1 and t.count("\n") >= 2


def _htpasswd(t, b, ct, sc):
    return bool(re.search(r"(?m)^[^:\s]+:\$?[A-Za-z0-9./$]{3,}", t))


def _tfstate(t, b, ct, sc):
    return '"terraform_version"' in t or ('"resources"' in t and '"mode"' in t)


def _dir_listing(t, b, ct, sc):
    return "Index of /" in t or "<title>Directory listing for" in t


def _npmrc(t, b, ct, sc):
    low = t.lower()
    return "_authtoken" in low or "//registry" in low or "_auth=" in low


def _key(t, b, ct, sc):
    return "-----BEGIN" in t and "PRIVATE KEY" in t


def _htaccess(t, b, ct, sc):
    low = t.lower()
    return not _looks_html(b) and ("rewriteengine" in low or "<files" in low
                                   or "deny from" in low or "require " in low
                                   or "authtype" in low)


# Ordre : du plus spécifique au plus générique.
_RULES: List = [
    (r"/\.git/config$", "git_config", _git_config),
    (r"/\.git/head$", "git_head", _git_head),
    (r"/actuator/env$", "actuator_env", _actuator_env),
    (r"/actuator/heapdump$", "heapdump", _heapdump),
    (r"/actuator/health$", "actuator_health", _actuator_health),
    (r"/actuator/configprops$", "actuator_env", _actuator_env),
    (r"/actuator/?$", "actuator", _actuator_root),
    (r"/\.env(?:[./_-][\w.~-]*)?$", "env", _env),
    (r"/wp-config\.php$", "wp_config", _wpconfig),
    (r"/docker-compose[\w.-]*\.ya?ml$", "docker_compose", _compose),
    (r"/dockerfile$", "dockerfile", _dockerfile),
    (r"/jenkinsfile$", "jenkinsfile", _jenkinsfile),
    (r"/composer\.json$", "composer_json", _composer_json),
    (r"/composer\.lock$", "composer_lock", _composer_lock),
    (r"\.sql$", "sql_dump", _sql),
    (r"/(?:db|database|dump)\.sql", "sql_dump", _sql),
    (r"\.(?:js|css)\.map$", "source_map", _jsmap),
    (r"/server-status$", "server_status", _server_status),
    (r"/(?:error|access|debug)[._-]?log$", "log", _log),
    (r"\.log$", "log", _log),
    (r"/\.htpasswd$", "htpasswd", _htpasswd),
    (r"/\.htaccess$", "htaccess", _htaccess),
    (r"terraform\.tfstate", "tfstate", _tfstate),
    (r"/\.npmrc$", "npmrc", _npmrc),
    (r"/(?:id_rsa|id_dsa)(?:\.pub)?$", "private_key", _key),
    (r"\.(?:pem|ppk)$", "private_key", _key),
    (r"/(?:backups?|storage/logs)/?$", "dir_listing", _dir_listing),
]
_COMPILED = [(re.compile(p), kind, fn) for p, kind, fn in _RULES]


def classify(url: str) -> Optional[tuple]:
    """Renvoie (kind, verifier) pour l'URL, ou None si aucun type connu."""
    try:
        path = (urlsplit(url).path or "").lower()
    except Exception:
        # urlsplit peut lever ValueError sur une URL malformée (port invalide,
        # IPv6 cassé…). On ne classe pas, on ne lève jamais.
        return None
    for rx, kind, fn in _COMPILED:
        if rx.search(path):
            return kind, fn
    return None


def verify_exposure(
    url: str,
    timeout: int = 6,
    user_agent: str = DEFAULT_USER_AGENT,
    verify_tls: bool = True,
) -> Dict[str, Any]:
    """Récupère le corps (borné) et teste la signature du type. Renvoie
    {url, confirmed: bool, kind: str, reason: str}. Ne lève jamais."""
    hit = classify(url)
    if not hit:
        return {"url": url, "confirmed": False, "kind": "", "reason": "type inconnu"}
    kind, verifier = hit
    headers = {"User-Agent": user_agent} if user_agent else {}
    try:
        resp = requests.get(url, timeout=timeout, headers=headers, verify=verify_tls,
                            allow_redirects=True, stream=True)
        if resp.status_code >= 400:
            return {"url": url, "confirmed": False, "kind": kind,
                    "reason": f"HTTP {resp.status_code}"}
        ctype = (resp.headers.get("Content-Type") or "").lower()
        body = b""
        for chunk in resp.iter_content(8192):
            if not chunk:
                break
            body += chunk
            if len(body) >= MAX_BYTES:
                break
        resp.close()
    except Exception as e:
        # Best-effort : au-delà des RequestException, requests/urllib3 peut lever
        # une LocationParseError BRUTE (hôte malformé, ex. "cdn...%3C") qui n'est
        # PAS une RequestException. On ne confirme pas cette URL, on ne lève
        # JAMAIS : sinon verify_many (ex.map) propagerait et tuerait tout le scan.
        return {"url": url, "confirmed": False, "kind": kind, "reason": f"erreur: {e}"}

    # Garde-fou global : une page HTML n'est jamais un fichier brut, SAUF les
    # types qui sont légitimement rendus en HTML (server-status Apache, listing
    # « Index of ») ou binaires (heapdump) — leur vérificateur teste un marqueur
    # précis, donc le garde-fou HTML ne s'y applique pas.
    if kind not in ("heapdump", "server_status", "dir_listing") and _looks_html(body):
        return {"url": url, "confirmed": False, "kind": kind, "reason": "page HTML"}

    text = body.decode("utf-8", "replace")
    try:
        ok = bool(verifier(text, body, ctype, resp.status_code))
    except Exception:
        ok = False
    return {"url": url, "confirmed": ok, "kind": kind,
            "reason": "signature confirmée" if ok else "signature absente"}


def verify_many(
    urls: List[str],
    timeout: int = 6,
    workers: int = 10,
    user_agent: str = DEFAULT_USER_AGENT,
    verify_tls: bool = True,
    on_progress: Optional[Callable[[int], None]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Vérifie en parallèle (pool borné). Renvoie {url -> résultat}."""
    urls = list(dict.fromkeys(urls))
    if not urls:
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    workers = max(1, min(workers, len(urls)))

    def _one(u):
        return verify_exposure(u, timeout=timeout, user_agent=user_agent,
                               verify_tls=verify_tls)

    done = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(_one, urls):
            out[res["url"]] = res
            done += 1
            if on_progress:
                try:
                    on_progress(done)
                except Exception:
                    pass
    return out
