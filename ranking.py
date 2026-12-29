"""
ranking.py - Score « secrets & fichiers exposés » par site.

À partir des résultats de validation (quelles URL répondent), on note chaque
domaine selon les chemins « indicateurs » qui sont VIVANTS : fichiers de secrets
(.env, clés), dépôts de code exposés (.git/.svn), dumps et sauvegardes, logs,
configs, artefacts CI/conteneurs, endpoints de monitoring, etc. Un `.env` ou un
`.git` exposé pèse lourd ; un simple `/admin` quasi rien. Le score (plafonné à
100) mesure donc des EXPOSITIONS CONSTATÉES, pas une simple probabilité : 0 =
rien détecté. On trie par score décroissant pour traiter le plus grave d'abord.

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
    # --- VCS & gestionnaires de version ---
    ("/.git/head", 40, ".git/HEAD"),
    ("/.svn/", 35, "dépôt .svn exposé"),
    ("/.svn/entries", 40, ".svn/entries"),
    ("/.hg/", 35, "dépôt Mercurial"),
    ("/.bzr/", 30, "dépôt Bazaar"),
    # --- Secrets / clés / identifiants ---
    ("/.env.dev", 35, ".env.dev"),
    ("/.env.development", 35, ".env.development"),
    ("/.env.staging", 35, ".env.staging"),
    ("/.env.backup", 40, ".env.backup"),
    ("/id_rsa", 45, "clé privée id_rsa"),
    ("/id_dsa", 45, "clé privée id_dsa"),
    ("/.pem", 35, "clé/certificat .pem"),
    ("/.ppk", 30, "clé PuTTY .ppk"),
    ("/.htpasswd", 35, ".htpasswd"),
    ("/.netrc", 35, ".netrc"),
    ("/.pgpass", 35, ".pgpass"),
    ("/.boto", 25, "creds .boto"),
    ("/.dockercfg", 35, ".dockercfg"),
    ("/.docker/config.json", 35, "docker config.json"),
    ("/credentials.json", 30, "credentials.json"),
    ("/service-account", 35, "clé service-account"),
    ("/.aws/config", 25, "config AWS"),
    ("/.ssh/id_rsa", 45, "clé SSH privée"),
    ("/.ssh/known_hosts", 20, "known_hosts"),
    # --- Config serveur / app ---
    ("/web.config", 25, "web.config"),
    ("/.htaccess", 20, ".htaccess"),
    ("/.user.ini", 20, ".user.ini"),
    ("/appsettings.json", 25, "appsettings.json"),
    ("/local.settings.json", 30, "Azure local.settings"),
    ("/config.yml", 20, "config.yml"),
    ("/config.yaml", 20, "config.yaml"),
    ("/secrets.yml", 35, "secrets.yml"),
    ("/secrets.yaml", 35, "secrets.yaml"),
    ("/parameters.yml", 25, "parameters.yml"),
    ("/database.yml", 30, "database.yml"),
    ("/.env.save", 40, ".env.save"),
    # --- Logs & traces ---
    ("/laravel.log", 25, "laravel.log"),
    ("/storage/logs", 25, "logs Laravel"),
    ("/error_log", 20, "error_log"),
    ("/error.log", 20, "error.log"),
    ("/access.log", 20, "access.log"),
    ("/debug.log", 20, "debug.log"),
    ("/.bash_history", 30, ".bash_history"),
    ("/npm-debug.log", 15, "npm-debug.log"),
    # --- Dumps & sauvegardes ---
    ("/backup.zip", 30, "backup.zip"),
    ("/backup.tar", 30, "backup.tar"),
    ("/backup.tar.gz", 30, "backup.tar.gz"),
    ("/db.sql", 30, "db.sql"),
    ("/database.sql", 30, "database.sql"),
    ("/dump.rdb", 30, "dump Redis"),
    (".old", 12, "fichier .old"),
    (".swp", 12, "swap Vim .swp"),
    (".orig", 12, "fichier .orig"),
    # --- CI / conteneurs / IaC ---
    ("/dockerfile", 15, "Dockerfile"),
    ("/.dockerignore", 10, ".dockerignore"),
    ("/docker-compose.yml", 25, "docker-compose.yml"),
    ("/docker-compose.override", 25, "compose override"),
    ("/.travis.yml", 12, ".travis.yml"),
    ("/.circleci", 12, "CircleCI"),
    ("/.github/workflows", 12, "GitHub Actions"),
    ("/jenkinsfile", 15, "Jenkinsfile"),
    ("/ansible.cfg", 20, "ansible.cfg"),
    ("/.vault-token", 40, "jeton Vault"),
    # --- Dépendances / lockfiles ---
    ("/composer.json", 12, "composer.json"),
    ("/composer.lock", 12, "composer.lock"),
    ("/package-lock.json", 10, "package-lock.json"),
    ("/yarn.lock", 10, "yarn.lock"),
    ("/gemfile.lock", 10, "Gemfile.lock"),
    ("/requirements.txt", 10, "requirements.txt"),
    # --- API / introspection / monitoring ---
    ("/swagger.json", 15, "swagger.json"),
    ("/openapi.json", 15, "openapi.json"),
    ("/api-docs", 12, "api-docs"),
    ("/metrics", 15, "endpoint /metrics"),
    ("/actuator/health", 12, "actuator/health"),
    ("/actuator/heapdump", 40, "actuator/heapdump"),
    ("/.well-known/security.txt", 5, "security.txt"),
    # --- IDE / éditeurs ---
    ("/.vscode/", 15, "dossier .vscode"),
    ("/.idea/", 15, "dossier .idea"),
    ("/.ds_store", 12, ".DS_Store"),
    ("/thumbs.db", 8, "Thumbs.db"),
    ("/phpunit.xml", 15, "phpunit.xml"),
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
