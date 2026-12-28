"""
ranking.py - Score d'exposition par site (probabilité de fuite SMTP/clés).

À partir des résultats de validation (quelles URL répondent), on note chaque
domaine selon les chemins « indicateurs » qui sont VIVANTS. Un `.env` ou un
`.git` exposé pèse lourd ; un simple `/admin` quasi rien. On trie les domaines
par score décroissant pour attaquer les plus prometteurs d'abord (puis clearkey).

Le scoring exige --validate (il faut savoir ce qui répond réellement).
"""
from __future__ import annotations

from typing import Dict, List, Any
from urllib.parse import urlparse

# (sous-chaîne dans l'URL, poids, libellé). Chemins fortement corrélés aux fuites.
INDICATORS = [
    ("/.env", 40, ".env exposé"),
    ("/.git/", 40, "dépôt .git exposé"),
    ("/.git/config", 45, ".git/config"),
    ("/.aws/credentials", 45, "creds AWS"),
    ("/.ssh/", 40, "clés SSH"),
    ("/.npmrc", 25, ".npmrc"),
    ("/docker-compose", 25, "docker-compose"),
    ("/wp-config", 30, "wp-config"),
    ("/config.json", 20, "config.json"),
    ("/config.php", 20, "config.php"),
    ("/settings.py", 20, "settings.py"),
    ("/application.properties", 25, "application.properties"),
    ("/application.yml", 25, "application.yml"),
    ("/.env.local", 35, ".env.local"),
    ("/.env.prod", 40, ".env.prod"),
    ("/actuator/env", 35, "actuator/env"),
    ("/actuator", 20, "actuator"),
    ("/phpinfo", 25, "phpinfo"),
    ("/info.php", 25, "info.php"),
    ("/debug", 15, "debug"),
    ("/backup", 20, "backup"),
    ("/dump.sql", 30, "dump.sql"),
    (".sql", 20, "dump SQL"),
    (".bak", 15, "sauvegarde .bak"),
    (".map", 15, "source map"),
    ("/.terraform", 25, "terraform"),
    ("terraform.tfstate", 30, "tfstate"),
    ("/credentials", 25, "credentials"),
    ("/secrets", 25, "secrets"),
    ("/.gitlab-ci", 15, ".gitlab-ci"),
    ("/server-status", 15, "server-status"),
]


def site_scores(results: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Note chaque domaine d'après les chemins indicateurs VIVANTS.

    `results` = {url -> résultat de validation} (doit contenir 'valid').
    Renvoie une liste [{domain, score, live, total, hits}] triée par score puis
    par nombre d'URL vivantes, décroissant.
    """
    sites: Dict[str, Dict[str, Any]] = {}
    for url, r in (results or {}).items():
        dom = urlparse(url).netloc or url
        s = sites.setdefault(
            dom, {"domain": dom, "score": 0, "live": 0, "total": 0, "hits": []}
        )
        s["total"] += 1
        # « vrai hit » calibré si disponible, sinon repli sur valid (ancien comportement).
        hit = r.get("real_hit")
        if hit is None:
            hit = r.get("valid")
        if not hit:
            continue
        s["live"] += 1
        low = url.lower()
        for sub, weight, label in INDICATORS:
            if sub in low:
                s["score"] += weight
                s["hits"].append(label)
    for s in sites.values():
        s["score"] = min(s["score"], 100)
        s["hits"] = sorted(set(s["hits"]))
    return sorted(
        sites.values(), key=lambda x: (x["score"], x["live"]), reverse=True
    )
