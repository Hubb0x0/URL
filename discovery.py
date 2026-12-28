"""
discovery.py - Découverte de vraies URL (au lieu de deviner).

Sources :
  - wordlists (chemins depuis un fichier type SecLists)
  - robots.txt (chemins Disallow/Allow + déclarations Sitemap)
  - sitemap.xml (balises <loc>, index récursifs)
  - Wayback Machine (CDX API)
  - Common Crawl (index API)
  - Certificate Transparency / crt.sh (sous-domaines réels d'un domaine)
  - extraction d'endpoints dans les fichiers JS liés à une page

Toutes les fonctions réseau échouent silencieusement (renvoient une liste
vide) en cas d'erreur : l'outil reste utilisable hors ligne.
"""

import json
import re
from typing import List, Tuple
from urllib.parse import urljoin, urlparse

import requests

import sources

DEFAULT_USER_AGENT = "url-generator/1.0 (+security-recon)"


def _headers(user_agent: str) -> dict:
    return {"User-Agent": user_agent} if user_agent else {}


def load_wordlist(path: str) -> List[str]:
    """Charge des chemins depuis un fichier (une entrée par ligne, # = commentaire)."""
    paths: List[str] = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            paths.append(line)
    return paths


def load_tranco(path: str, top_n: int = 0) -> List[str]:
    """Charge une liste Tranco (CSV « rang,domaine ») en URL https://.

    Conservé pour compatibilité : délègue à :func:`sources.load_tranco`, qui
    gère aussi les formats .csv.gz / .csv.zip. Les autres listes classées
    (DomCop, Majestic, Umbrella) vivent dans le module ``sources``.
    """
    return sources.load_tranco(path, top_n=top_n)


def fetch_robots_paths(
    base_url: str, timeout: int = 5, user_agent: str = DEFAULT_USER_AGENT
) -> Tuple[List[str], List[str]]:
    """
    Récupère robots.txt et renvoie (chemins, sitemaps).

    Les chemins proviennent des directives Disallow/Allow ; les sitemaps des
    directives Sitemap.
    """
    base = base_url.rstrip("/")
    robots_url = f"{base}/robots.txt"
    paths: List[str] = []
    sitemaps: List[str] = []
    try:
        resp = requests.get(robots_url, timeout=timeout, headers=_headers(user_agent))
        if resp.status_code >= 400:
            return paths, sitemaps
        for line in resp.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            lower = line.lower()
            if lower.startswith(("disallow:", "allow:")):
                value = line.split(":", 1)[1].strip()
                if value and value != "/":
                    paths.append(urljoin(base + "/", value))
            elif lower.startswith("sitemap:"):
                sitemaps.append(line.split(":", 1)[1].strip())
    except requests.exceptions.RequestException:
        pass
    return paths, sitemaps


def fetch_sitemap_urls(
    sitemap_url: str,
    timeout: int = 5,
    user_agent: str = DEFAULT_USER_AGENT,
    _depth: int = 0,
) -> List[str]:
    """Récupère les <loc> d'un sitemap (suit les index de sitemap, profondeur ≤ 3)."""
    if _depth > 3:
        return []
    urls: List[str] = []
    try:
        resp = requests.get(sitemap_url, timeout=timeout, headers=_headers(user_agent))
        if resp.status_code >= 400:
            return urls
        locs = re.findall(r"<loc>\s*(.*?)\s*</loc>", resp.text, re.IGNORECASE)
        is_index = "<sitemapindex" in resp.text.lower()
        for loc in locs:
            loc = loc.strip()
            if not loc:
                continue
            if is_index:
                urls.extend(
                    fetch_sitemap_urls(loc, timeout, user_agent, _depth + 1)
                )
            else:
                urls.append(loc)
    except requests.exceptions.RequestException:
        pass
    return urls


def fetch_wayback_urls(
    domain: str,
    timeout: int = 15,
    user_agent: str = DEFAULT_USER_AGENT,
    limit: int = 5000,
) -> List[str]:
    """Récupère les URL connues d'un domaine via la CDX API de Wayback Machine."""
    api = (
        "http://web.archive.org/cdx/search/cdx"
        f"?url={domain}/*&output=json&fl=original&collapse=urlkey&limit={limit}"
    )
    urls: List[str] = []
    try:
        resp = requests.get(api, timeout=timeout, headers=_headers(user_agent))
        rows = resp.json()
        # La 1re ligne est l'en-tête (["original"]).
        for row in rows[1:]:
            if row and row[0]:
                urls.append(row[0])
    except (requests.exceptions.RequestException, ValueError):
        pass
    return urls


def fetch_common_crawl_urls(
    domain: str,
    date: str = "latest",
    timeout: int = 20,
    user_agent: str = DEFAULT_USER_AGENT,
) -> List[str]:
    """Récupère les URL découvertes via l'index Common Crawl."""
    if date == "latest":
        try:
            resp = requests.get(
                "https://index.commoncrawl.org/collinfo.json",
                timeout=timeout,
                headers=_headers(user_agent),
            )
            snapshots = resp.json()
            date = snapshots[0]["id"].replace("CC-MAIN-", "")
        except (requests.exceptions.RequestException, ValueError, IndexError, KeyError):
            date = "2023-20"

    api_url = (
        f"https://index.commoncrawl.org/CC-MAIN-{date}-index"
        f"?url={domain}*&output=json"
    )
    urls: List[str] = []
    try:
        resp = requests.get(api_url, timeout=timeout, headers=_headers(user_agent))
        for line in resp.text.strip().split("\n"):
            if line:
                try:
                    data = json.loads(line)
                except ValueError:
                    continue
                url = data.get("url", "")
                if url:
                    urls.append(url)
    except requests.exceptions.RequestException:
        pass
    return urls


# Endpoints dans du JS : "/api/...", fetch("/..."), url: "/...", axios.get("/...")
_JS_ENDPOINT_RE = re.compile(r"""['"](/[A-Za-z0-9_\-./]{2,})['"]""")
_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=['"]([^'"]+)['"]""", re.IGNORECASE)


def extract_js_endpoints(
    base_url: str,
    timeout: int = 10,
    user_agent: str = DEFAULT_USER_AGENT,
    max_scripts: int = 15,
) -> List[str]:
    """
    Récupère la page `base_url`, télécharge ses fichiers .js liés et en extrait
    les chemins d'endpoints, recollés sur le domaine de base.
    """
    endpoints = set()
    try:
        resp = requests.get(base_url, timeout=timeout, headers=_headers(user_agent))
        html = resp.text
    except requests.exceptions.RequestException:
        return []

    script_srcs = _SCRIPT_SRC_RE.findall(html)[:max_scripts]
    bodies = [html]
    for src in script_srcs:
        js_url = urljoin(base_url, src)
        try:
            js_resp = requests.get(
                js_url, timeout=timeout, headers=_headers(user_agent)
            )
            bodies.append(js_resp.text)
        except requests.exceptions.RequestException:
            continue

    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    for body in bodies:
        for path in _JS_ENDPOINT_RE.findall(body):
            # Filtre le bruit évident (fichiers statiques, chemins trop courts).
            if path.endswith((".png", ".jpg", ".svg", ".css", ".woff", ".ico")):
                continue
            endpoints.add(urljoin(origin, path))
    return sorted(endpoints)


_LINK_RE = re.compile(r"""(?:href|src)\s*=\s*['"]([^'"#]+)['"]""", re.IGNORECASE)


def crawl(
    base_url: str,
    max_depth: int = 2,
    max_pages: int = 100,
    timeout: int = 10,
    user_agent: str = DEFAULT_USER_AGENT,
    same_origin: bool = True,
) -> List[str]:
    """
    Crawler borné en largeur (BFS) à partir de `base_url`.

    Suit les liens href/src en restant sur le même domaine (same_origin),
    jusqu'à max_depth niveaux et max_pages pages. Renvoie les URL découvertes.
    """
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    seen = {base_url}
    discovered = set()
    queue: List[Tuple[str, int]] = [(base_url, 0)]
    fetched = 0

    while queue and fetched < max_pages:
        url, depth = queue.pop(0)
        try:
            resp = requests.get(url, timeout=timeout, headers=_headers(user_agent))
        except requests.exceptions.RequestException:
            continue
        fetched += 1
        ctype = resp.headers.get("Content-Type", "")
        if "html" not in ctype.lower():
            continue
        for raw in _LINK_RE.findall(resp.text):
            if raw.startswith(("mailto:", "tel:", "javascript:", "data:")):
                continue
            link = urljoin(url, raw)
            link = link.split("#", 1)[0]
            if not link.startswith(("http://", "https://")):
                continue
            if same_origin and not link.startswith(origin):
                continue
            discovered.add(link)
            if link not in seen and depth + 1 <= max_depth:
                seen.add(link)
                queue.append((link, depth + 1))
    return sorted(discovered)


def fetch_crtsh_hosts(
    domain: str,
    timeout: int = 30,
    user_agent: str = DEFAULT_USER_AGENT,
    limit: int = 5000,
) -> List[str]:
    """Hôtes/sous-domaines réels d'un domaine via Certificate Transparency (crt.sh).

    Certificate Transparency est public par conception : les autorités publient
    chaque certificat émis dans des logs auditables. crt.sh est une interface
    gratuite d'interrogation de ces logs. C'est souvent la source la plus riche
    pour découvrir de vrais hôtes.

    Interroge l'API JSON publique (``?q=%25.domaine&output=json``) et renvoie des
    URL ``https://hôte`` uniques et triées. Les wildcards (``*.exemple.com``) et
    les entrées hors du domaine demandé sont ignorés. Échec silencieux (liste
    vide) en cas d'erreur réseau ou de réponse illisible.
    """
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain:
        return []
    api = f"https://crt.sh/?q=%25.{domain}&output=json"
    hosts = set()
    try:
        resp = requests.get(api, timeout=timeout, headers=_headers(user_agent))
        if resp.status_code >= 400:
            return []
        data = resp.json()
    except (requests.exceptions.RequestException, ValueError):
        return []
    if not isinstance(data, list):
        return []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        for name in str(entry.get("name_value", "")).splitlines():
            name = name.strip().lower().rstrip(".")
            if not name or name.startswith("*.") or " " in name:
                continue
            if name == domain or name.endswith("." + domain):
                hosts.add(name)
        if len(hosts) >= limit:
            break
    return [f"https://{h}" for h in sorted(hosts)]
