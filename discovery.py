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
    max_urls: int = 5000,
) -> List[str]:
    """Récupère les <loc> d'un sitemap (suit les index de sitemap, profondeur ≤ 3).

    ``max_urls`` borne le nombre d'URL rapportées (0 = illimité). On s'arrête
    DÈS que le plafond est atteint, SANS télécharger les sitemaps enfants
    restants : un seul site (doorway / ferme à contenu) dont le sitemap liste
    des millions de pages ne doit pas inonder le scan — les autres sources
    (Wayback, Common Crawl, crt.sh) sont déjà plafonnées à 5000."""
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
                remaining = (max_urls - len(urls)) if max_urls else 0
                urls.extend(
                    fetch_sitemap_urls(loc, timeout, user_agent, _depth + 1,
                                       max_urls=remaining)
                )
            else:
                urls.append(loc)
            if max_urls and len(urls) >= max_urls:
                return urls[:max_urls]
    except requests.exceptions.RequestException:
        pass
    return urls[:max_urls] if max_urls else urls


def _wayback_cdx(
    domain: str, timeout: int, user_agent: str, limit: int, fast_latest: bool
) -> dict:
    """Interroge la CDX de Wayback (une capture par URL) -> {url: timestamp8}.

    ``fast_latest=False`` renvoie la capture la PLUS ANCIENNE par URL (ordre
    chronologique + ``collapse=urlkey``) ; ``True`` ajoute ``fastLatest=true``
    pour obtenir la capture la PLUS RÉCENTE. Échec silencieux -> dict vide.
    """
    api = (
        "http://web.archive.org/cdx/search/cdx"
        f"?url={domain}/*&output=json&fl=original,timestamp"
        f"&collapse=urlkey&limit={limit}"
    )
    if fast_latest:
        api += "&fastLatest=true"
    out: dict = {}
    try:
        resp = requests.get(api, timeout=timeout, headers=_headers(user_agent))
        rows = resp.json()
        # La 1re ligne est l'en-tête (["original","timestamp"]).
        for row in rows[1:]:
            if row and row[0]:
                ts = (row[1][:8] if len(row) > 1 and row[1] else "")
                out[row[0]] = ts
    except (requests.exceptions.RequestException, ValueError):
        pass
    return out


def fetch_wayback_records(
    domain: str,
    timeout: int = 15,
    user_agent: str = DEFAULT_USER_AGENT,
    limit: int = 5000,
) -> List[Tuple[str, str, str]]:
    """URL historiques d'un domaine via la CDX de Wayback, AVEC dates.

    Renvoie des triplets ``(url, first_seen, last_seen)`` au format ``AAAAMMJJ``
    (8 chiffres, ou chaîne vide) : ``first_seen`` = capture la plus ANCIENNE,
    ``last_seen`` = la plus RÉCENTE (seconde requête ``fastLatest``). Permet de
    dater l'apparition ET de juger la FRAÎCHEUR d'une ressource d'archive. Échec
    silencieux (liste vide) en cas d'erreur réseau ou de réponse illisible.
    """
    first = _wayback_cdx(domain, timeout, user_agent, limit, fast_latest=False)
    if not first:
        return []
    # La 2e requête (plus récente) est un bonus : si elle échoue, last = first.
    last = _wayback_cdx(domain, timeout, user_agent, limit, fast_latest=True)
    records: List[Tuple[str, str, str]] = []
    for url, f_ts in first.items():
        l_ts = last.get(url, "") or f_ts
        records.append((url, f_ts, l_ts))
    return records


def fetch_wayback_urls(
    domain: str,
    timeout: int = 15,
    user_agent: str = DEFAULT_USER_AGENT,
    limit: int = 5000,
) -> List[str]:
    """Récupère les URL connues d'un domaine via la CDX API de Wayback Machine."""
    return [u for u, _, _ in fetch_wayback_records(
        domain, timeout=timeout, user_agent=user_agent, limit=limit)]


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
    except Exception:
        # Best-effort : une page injoignable OU une URL malformée (requests lève
        # RequestException, mais urllib3 peut aussi lever LocationParseError /
        # ValueError qui ne sont PAS des RequestException). On n'abandonne que
        # cette extraction, jamais le scan.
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
        except Exception:
            # Un <script src> tronqué/encodé (ex. "cdn...%3C") fait lever une
            # LocationParseError brute : on saute ce script, pas le reste.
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
    hosts, _ = fetch_crtsh(domain, timeout=timeout, user_agent=user_agent, limit=limit)
    return hosts


def fetch_crtsh(
    domain: str,
    timeout: int = 30,
    user_agent: str = DEFAULT_USER_AGENT,
    limit: int = 5000,
    max_cert_groups: int = 400,
) -> Tuple[List[str], List[List[str]]]:
    """crt.sh en une passe : hôtes du domaine ET groupes de SAN par certificat.

    Renvoie ``(hosts, cert_groups)`` :
      - ``hosts`` : URL ``https://hôte`` du domaine demandé (comme avant) ;
      - ``cert_groups`` : pour chaque certificat couvrant PLUSIEURS hôtes, la
        liste de ses hôtes (SAN), *y compris hors du domaine demandé*. C'est le
        signal clé de corrélation : un seul certificat couvrant ``mpstore.ro``
        ET ``mp.cz`` prouve un lien, même sans IP commune. Les wildcards et
        entrées illisibles sont ignorés. Échec silencieux (listes vides).
    """
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain:
        return [], []
    api = f"https://crt.sh/?q=%25.{domain}&output=json"
    hosts = set()
    cert_groups: List[List[str]] = []
    try:
        resp = requests.get(api, timeout=timeout, headers=_headers(user_agent))
        if resp.status_code >= 400:
            return [], []
        data = resp.json()
    except (requests.exceptions.RequestException, ValueError):
        return [], []
    if not isinstance(data, list):
        return [], []
    seen_groups = set()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        san = set()
        for name in str(entry.get("name_value", "")).splitlines():
            name = name.strip().lower().rstrip(".")
            if not name or name.startswith("*.") or " " in name or "." not in name:
                continue
            san.add(name)
            if name == domain or name.endswith("." + domain):
                hosts.add(name)
        # Un certificat couvrant plusieurs hôtes DISTINCTS = indice de lien.
        if len(san) > 1 and len(cert_groups) < max_cert_groups:
            key = frozenset(san)
            if key not in seen_groups:
                seen_groups.add(key)
                cert_groups.append(sorted(san))
        if len(hosts) >= limit:
            break
    return [f"https://{h}" for h in sorted(hosts)], cert_groups
