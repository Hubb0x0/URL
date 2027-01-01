#!/usr/bin/env python3
"""
generate_urls.py - CLI tool to generate URL variations from inputs.

Supports parsing .txt files, generating paths, keys, patterns, and extensions,
and exporting results to .txt, TSV, JSON, NDJSON, or HTML files.
"""

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import List, Set, Dict, Any
from urllib.parse import urlparse

import requests
from jinja2 import Template

import discovery
import activescan
import validation
import katana
import ranking
import sources
import provenance
import clearkey_feed
import verify


def _log_error(phase: str, target: str, exc: Exception) -> None:
    """Signale une erreur non fatale (une phase de découverte sur une seed) sur
    stderr, en une ligne, sans interrompre le scan. La découverte est
    best-effort : on perd au pire les extras de cette seule seed."""
    try:
        sys.stderr.write(
            "  ! %s a échoué sur %s : %s: %s\n"
            % (phase, target, type(exc).__name__, exc)
        )
        sys.stderr.flush()
    except Exception:
        pass

# Default configuration values
DEFAULT_PATHS = [
    "/api",
    "/v1",
    "/v2",
    "/admin",
    "/dashboard",
    "/settings",
    "/auth",
    "/users",
    "/products",
    "/orders",
    "/payments",
    "/search",
    "/graphql",
    "/sitemap.xml",
    "/robots.txt",
]

DEFAULT_PATTERNS = [
    "/users",
    "/users/{id}",
    "/users/{id}/posts",
    "/users/{id}/orders",
    "/products",
    "/products/{id}",
    "/categories",
    "/categories/{id}/products",
    "/orders",
    "/orders/{id}",
    "/payments",
    "/payments/{id}",
    "/search",
    "/search?q={query}",
    "/graphql",
    "/graphql?query={query}",
    "/sitemap.xml",
    "/sitemap-{page}.xml",
    "/robots.txt",
]

DEFAULT_EXTENSIONS = [
    ".json",
    ".xml",
    ".html",
    ".csv",
    ".yaml",
    ".yml",
]

DEFAULT_DEPTH = 1  # 1 = pas de variantes /page/N /vN (bruit) ; >1 pour les activer

# Scoring weights for criticality
CRITICALITY_WEIGHTS = {
    "path": {"api": 10, "admin": 15, "auth": 12, "v1": 5, "v2": 5},
    "key": {"stripe": 10, "aws": 12, "openai": 14, "github": 11, "smtp": 8},
    "exposure": {"key=": 8, "token=": 7, "auth=": 9, "secret=": 8, "credential=": 7},
    "extension": {"json": 6, "xml": 5, "yaml": 7, "csv": 4},
}


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Generate URL variations from input files.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -i urls.txt -o output.txt
  %(prog)s -i urls.txt --paths --keys --patterns --extended -o output.tsv
  %(prog)s -i urls.txt --smtp --api-key --depth 3 -o results.txt
""",
    )

    parser.add_argument(
        "-i",
        "--input",
        type=str,
        default=None,
        help="Input file containing URLs (one per line, supports comments with #)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=str,
        default=None,
        help="Output file path (.txt, .tsv, .json, .ndjson, .html)",
    )
    parser.add_argument(
        "--paths",
        action="store_true",
        help="Generate path variations based on default paths",
    )
    parser.add_argument(
        "--keys",
        action="store_true",
        help="Generate URLs with exposed API keys (Stripe, AWS, OpenAI, GitHub, SMTP)",
    )
    parser.add_argument(
        "--patterns",
        action="store_true",
        help="Generate URLs with common patterns (/users, /graphql, /sitemap.xml, etc.)",
    )
    parser.add_argument(
        "--smtp",
        action="store_true",
        help="Include SMTP-related URLs (SMTP servers, ports, TLS/SSL)",
    )
    parser.add_argument(
        "--extensions",
        action="store_true",
        help="Generate URLs with common file extensions (.json, .xml, .yaml, etc.)",
    )
    parser.add_argument(
        "--depth",
        type=int,
        default=DEFAULT_DEPTH,
        help=f"Depth for path generation (default: {DEFAULT_DEPTH})",
    )
    parser.add_argument(
        "--api-key",
        action="store_true",
        help="Generate URLs with API key variations (e.g., ?key=, X-API-Key header)",
    )
    parser.add_argument(
        "--extended",
        action="store_true",
        help="Enable extended generation (all features enabled)",
    )
    parser.add_argument(
        "--auto",
        action="store_true",
        help="Profil « tout » : active toutes les sources (katana, crawl, crt.sh, "
             "Wayback, Common Crawl, discover, JS) + validation + ranking + wordlist "
             "medium. Rien d'autre à préciser que les seeds (-i).",
    )
    parser.add_argument(
        "--paths-list",
        type=str,
        nargs="*",
        default=None,
        help="Custom paths for generation (overrides default paths)",
    )
    parser.add_argument(
        "--keys-list",
        type=str,
        nargs="*",
        default=None,
        help="Custom API keys for generation (Stripe, AWS, OpenAI, GitHub, SMTP)",
    )
    parser.add_argument(
        "--patterns-list",
        type=str,
        nargs="*",
        default=None,
        help="Custom patterns for generation",
    )
    parser.add_argument(
        "--patterns-config",
        type=str,
        default=None,
        help="Path to YAML/JSON config file for custom patterns",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="Perform active HTTP validation on generated URLs",
    )
    parser.add_argument(
        "--validate-timeout",
        type=int,
        default=5,
        help="Timeout in seconds for HTTP validation requests",
    )
    parser.add_argument(
        "--filter-type",
        type=str,
        nargs="*",
        default=None,
        help="Filter output by type (api, smtp, admin, key-exposed, etc.)",
    )
    parser.add_argument(
        "--deduplicate",
        action="store_true",
        help="Enable intelligent deduplication of generated URLs",
    )
    parser.add_argument(
        "--common-crawl",
        action="store_true",
        help="Integrate Common Crawl Index API for discovered URLs",
    )
    parser.add_argument(
        "--cc-domain",
        type=str,
        default=None,
        help="Domain to query in Common Crawl Index API",
    )
    parser.add_argument(
        "--cc-date",
        type=str,
        default="latest",
        help="Snapshot date for Common Crawl (e.g., 2023-20, latest)",
    )

    # --- Découverte réelle ---
    parser.add_argument(
        "--wordlist",
        type=str,
        default=None,
        help="Path to a wordlist file of paths (SecLists-style); overrides default paths",
    )
    parser.add_argument(
        "--discover",
        action="store_true",
        help="Parse robots.txt and sitemap.xml of each base URL to extract real paths",
    )
    parser.add_argument(
        "--wayback",
        action="store_true",
        help="Enrich with URLs from the Wayback Machine (uses --cc-domain or the seed domains)",
    )
    parser.add_argument(
        "--extract-js",
        action="store_true",
        help="Fetch each base URL, download its linked JS and extract endpoints",
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="YAML/JSON config: paths, patterns, keys, extensions",
    )

    # --- Sources de seeds / crawl actif ---
    parser.add_argument(
        "--tranco",
        type=str,
        default=None,
        help="Tranco list file (CSV 'rank,domain') used as seed domains",
    )
    parser.add_argument(
        "--tranco-top",
        type=int,
        default=0,
        help="Limit the Tranco list to the top N ranks (0 = all)",
    )
    parser.add_argument(
        "--fetch-tranco",
        action="store_true",
        help="Download the latest Tranco top-1M list automatically (into --fetch-dir); no file to manage. Use with --tranco-top N.",
    )

    # --- Autres listes classées (seeds) : fichier local et/ou téléchargement ---
    parser.add_argument(
        "--domcop",
        type=str,
        default=None,
        help="DomCop Top 10M file (CSV/.zip 'Rank,Domain,Open Page Rank') used as seed domains",
    )
    parser.add_argument(
        "--majestic",
        type=str,
        default=None,
        help="Majestic Million file (CSV 'GlobalRank,TldRank,Domain,...') used as seed domains",
    )
    parser.add_argument(
        "--umbrella",
        type=str,
        default=None,
        help="Cisco Umbrella 1M file (CSV/.zip 'rank,domain') used as seed domains",
    )
    parser.add_argument(
        "--fetch-domcop",
        action="store_true",
        help="Download the DomCop Top 10M list automatically (into --fetch-dir)",
    )
    parser.add_argument(
        "--fetch-majestic",
        action="store_true",
        help="Download the Majestic Million list automatically (into --fetch-dir)",
    )
    parser.add_argument(
        "--fetch-umbrella",
        action="store_true",
        help="Download the Cisco Umbrella 1M list automatically (fraicheur a verifier)",
    )
    parser.add_argument(
        "--fetch-dir",
        type=str,
        default="lists",
        help="Directory where auto-downloaded lists are stored (default: lists)",
    )
    parser.add_argument(
        "--list-top",
        type=int,
        default=0,
        help="Limit DomCop/Majestic/Umbrella lists to the top N ranks (0 = all)",
    )
    parser.add_argument(
        "--crt-sh",
        dest="crt_sh",
        action="store_true",
        help="Enrich with real hosts/subdomains from Certificate Transparency (crt.sh)",
    )
    parser.add_argument(
        "--katana",
        action="store_true",
        help="Run the external 'katana' crawler on the seeds for deep/specific-path URLs",
    )
    parser.add_argument(
        "--katana-depth",
        type=int,
        default=2,
        help="katana crawl depth (default: 2)",
    )
    parser.add_argument(
        "--katana-bin",
        type=str,
        default="katana",
        help="Path to the katana binary (default: katana in PATH)",
    )

    # --- Scan actif ciblé (strictement cadré sur le périmètre autorisé) ---
    # Ces deux options ne touchent QUE les cibles déclarées (apex du périmètre /
    # URL déjà en périmètre). À n'utiliser que sur des cibles que vous possédez
    # ou êtes autorisé à tester.
    parser.add_argument(
        "--dns-brute",
        dest="dns_brute",
        action="store_true",
        help="Brute-force DNS des sous-domaines des apex DÉCLARÉS (résolution seule, pas de HTTP)",
    )
    parser.add_argument(
        "--dns-brute-wordlist",
        dest="dns_brute_wordlist",
        type=str,
        default=None,
        help="Wordlist de labels de sous-domaines (défaut : wordlists/subdomains.txt)",
    )
    parser.add_argument(
        "--dns-brute-workers",
        dest="dns_brute_workers",
        type=int,
        default=32,
        help="Résolutions DNS concurrentes pour --dns-brute (défaut : 32)",
    )
    parser.add_argument(
        "--param-fuzz",
        dest="param_fuzz",
        action="store_true",
        help="Découvre les paramètres de requête réfléchis sur les URL EN PÉRIMÈTRE (style Arjun)",
    )
    parser.add_argument(
        "--param-fuzz-wordlist",
        dest="param_fuzz_wordlist",
        type=str,
        default=None,
        help="Wordlist de noms de paramètres (défaut : wordlists/params.txt)",
    )
    parser.add_argument(
        "--param-fuzz-max-urls",
        dest="param_fuzz_max_urls",
        type=int,
        default=20,
        help="Nombre maximum d'URL à fuzzer en paramètres (défaut : 20)",
    )
    parser.add_argument(
        "--param-fuzz-batch",
        dest="param_fuzz_batch",
        type=int,
        default=40,
        help="Taille de lot de paramètres par requête pour --param-fuzz (défaut : 40)",
    )
    parser.add_argument(
        "--param-fuzz-workers",
        dest="param_fuzz_workers",
        type=int,
        default=5,
        help="URL fuzzées en parallèle pour --param-fuzz (défaut : 5)",
    )

    # --- Validation de vivacité (liveness) ---
    parser.add_argument(
        "--threads",
        type=int,
        default=10,
        help="Number of concurrent validation workers (default: 10)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Delay in seconds between requests per worker (rate limiting)",
    )
    parser.add_argument(
        "--user-agent",
        type=str,
        default=validation.DEFAULT_USER_AGENT,
        help="Custom User-Agent header for validation/discovery requests",
    )
    parser.add_argument(
        "--no-verify-tls",
        action="store_true",
        help="Disable TLS certificate verification during validation",
    )
    parser.add_argument(
        "--no-calibrate",
        action="store_true",
        help="Disable soft-404 calibration (by default, catch-all 200s are filtered out)",
    )
    parser.add_argument(
        "--async",
        dest="async_mode",
        action="store_true",
        help="Use the asynchronous (aiohttp) validation backend for large scans",
    )
    parser.add_argument(
        "--async-concurrency",
        type=int,
        default=None,
        help="Max concurrent requests for the async backend (défaut : 200 en --hq, "
             "100 sinon). Une valeur explicite l'emporte.",
    )

    # --- Crawler / passage à l'échelle ---
    parser.add_argument(
        "--crawl",
        action="store_true",
        help="Crawl each base URL (bounded, same-origin) to discover linked URLs",
    )
    parser.add_argument(
        "--crawl-depth",
        type=int,
        default=2,
        help="Max crawl depth (default: 2)",
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=100,
        help="Max pages to fetch while crawling (default: 100)",
    )
    parser.add_argument(
        "--sitemap-max",
        dest="sitemap_max",
        type=int,
        default=5000,
        help="Plafond d'URL de sitemap PAR HÔTE (0 = illimité ; défaut 5000, "
             "aligné sur Wayback/Common Crawl). Évite qu'un site doorway inonde le scan.",
    )
    parser.add_argument(
        "--discover-workers",
        dest="discover_workers",
        type=int,
        default=24,
        help="Seeds traités EN PARALLÈLE pendant la découverte (robots/sitemap/JS/"
             "crawl). Défaut 24. C'est le levier n°1 de vitesse sur un gros lot de "
             "seeds. Plafonné à 64 côté pipeline pour ne pas saturer.",
    )
    parser.add_argument(
        "--hq",
        dest="hq",
        action="store_true",
        help="Mode TRÈS HAUTE QUALITÉ, rapide : énumère les hôtes (DNS brute + "
             "crt.sh), teste UNIQUEMENT les chemins sensibles (.env/.git/.ssh/"
             "actuator/config/backups…) + les endpoints JS sur chaque hôte, et ne "
             "garde que ceux qui sont VIVANTS (real_hit). Coupe sitemap, Wayback, "
             "Common Crawl, crawl et param-fuzz. Sortie : scores-hq.txt seulement.",
    )
    parser.add_argument(
        "--sensitive",
        dest="sensitive",
        action="store_true",
        help="Mode « chemins sensibles uniquement » : variante allégée de --hq. "
             "Sonde UNIQUEMENT les ~42 chemins secrets de wordlists/sensitive.txt "
             "(.env/.git/.aws/.ssh/config/dumps/actuator…) sur chaque host fourni, "
             "SANS découverte (robots/JS) ni énumération d'hôtes (crt.sh/brute DNS). "
             "Garde la validation + la vérification de contenu UHQ. Le plus rapide "
             "pour « mes propres sites laissent-ils fuiter des identifiants ? ».",
    )
    parser.add_argument(
        "--no-uhq",
        dest="uhq",
        action="store_false",
        default=True,
        help="Mode HQ : désactiver la vérification de contenu (UHQ). Par défaut, "
             "HQ vérifie que chaque exposition CONTIENT bien la signature attendue "
             "(.env=clé=valeur, .git/config=[core]…) et ne garde que les confirmées "
             "dans scores-uhq.txt.",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Skip URLs already present in the existing output file (.txt/.ndjson)",
    )
    parser.add_argument(
        "--rank-sites",
        action="store_true",
        help="Rank sites by exposure likelihood (SMTP/keys) from live indicator paths (needs --validate)",
    )

    # --- Interface web locale ---
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Launch the local web interface instead of running from the CLI",
    )
    parser.add_argument(
        "--serve-host",
        type=str,
        default="127.0.0.1",
        help="Host for the web interface (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--serve-port",
        type=int,
        default=8711,
        help="Port for the web interface (default: 8711)",
    )

    return parser.parse_args()


def load_config(config_path: str) -> Dict[str, Any]:
    """Load a broad YAML/JSON config (paths, patterns, keys, extensions)."""
    path = Path(config_path)
    content = path.read_text(encoding="utf-8")
    if path.suffix in (".yaml", ".yml"):
        import yaml

        return yaml.safe_load(content) or {}
    return json.loads(content)


def read_urls(input_path: str) -> List[str]:
    """Read URLs from input file, supporting comments and blank lines."""
    urls = []
    with open(input_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            urls.append(line)
    return urls


def load_patterns_config(config_path: str) -> List[str]:
    """Load custom patterns from YAML or JSON config file."""
    path = Path(config_path)
    if not path.exists():
        return []

    content = path.read_text(encoding="utf-8")
    if path.suffix in [".yaml", ".yml"]:
        import yaml

        data = yaml.safe_load(content)
        return data.get("patterns", [])
    elif path.suffix == ".json":
        data = json.loads(content)
        return data.get("patterns", [])
    return []


def ensure_scheme(u: str, default: str = "https") -> str:
    """Préfixe `https://` à un domaine/chemin nu (ex. « exemple.com/.env »).
    Laisse intacte une URL qui a déjà un schéma. Sans ça, requests refuse de
    requêter l'URL et TOUT le scan ressort en « error »."""
    u = (u or "").strip()
    if not u or "://" in u or u.startswith("//"):
        return u if "://" in u else (f"{default}:{u}" if u.startswith("//") else u)
    return f"{default}://{u}"


def generate_path_variations(
    urls: List[str], depth: int = DEFAULT_DEPTH, paths: List[str] = None
) -> List[str]:
    """Generate path variations for each URL.

    `depth` > 1 ajoute des variantes de pagination/version (/page/N, /vN).
    C'est du bruit spéculatif, désactivé par défaut (depth=1)."""
    if paths is None:
        paths = DEFAULT_PATHS

    variations = []
    for url in urls:
        base = url.rstrip("/")
        for path in paths:
            path = path.lstrip("/")
            variations.append(f"{base}/{path}")
            if depth > 1:
                for i in range(1, depth + 1):
                    variations.append(f"{base}/{path}/v{i}")
                    variations.append(f"{base}/{path}/page/{i}")
    return variations


def generate_key_variations(
    urls: List[str], keys: List[str] = None
) -> List[str]:
    """Generate URLs with exposed API keys."""
    if keys is None:
        keys = ["STRIPE", "AWS", "OPENAI", "GITHUB", "SMTP"]

    variations = []
    for url in urls:
        base = url.rstrip("/")
        for key in keys:
            variations.append(f"{base}?{key.lower()}_key=KEY_{key.upper()}")
            variations.append(f"{base}?{key.lower()}=KEY_{key.upper()}")
            variations.append(f"{base}?key=KEY_{key.upper()}")
            variations.append(f"{base}?api_key=KEY_{key.upper()}")
            variations.append(f"{base}?apikey=KEY_{key.upper()}")
            variations.append(f"{base}?token=KEY_{key.upper()}")
            variations.append(f"{base}?access_token=KEY_{key.upper()}")
            variations.append(f"{base}?auth=KEY_{key.upper()}")
            variations.append(f"{base}?secret=KEY_{key.upper()}")
            variations.append(f"{base}?credential=KEY_{key.upper()}")
    return variations


def generate_pattern_variations(
    urls: List[str], patterns: List[str] = None
) -> List[str]:
    """Generate URLs with common patterns."""
    if patterns is None:
        patterns = DEFAULT_PATTERNS

    variations = []
    for url in urls:
        base = url.rstrip("/")
        for pattern in patterns:
            variations.append(f"{base}{pattern}")
    return variations


def generate_smtp_variations(urls: List[str]) -> List[str]:
    """Generate SMTP-related URLs."""
    smtp_paths = [
        "/smtp",
        "/smtp/send",
        "/smtp/batch",
        "/smtp/templates",
        "/smtp/logs",
        "/smtp/stats",
        "/smtp/health",
        "/smtp/inbox",
        "/smtp/outbox",
        "/smtp/drafts",
    ]

    variations = []
    for url in urls:
        base = url.rstrip("/")
        for path in smtp_paths:
            variations.append(f"{base}{path}")
            variations.append(f"{base}{path}?method=smtp")
            variations.append(f"{base}{path}?port=587")
            variations.append(f"{base}{path}?port=465")
            variations.append(f"{base}{path}?tls=true")
            variations.append(f"{base}{path}?ssl=true")
    return variations


def generate_api_key_variations(urls: List[str]) -> List[str]:
    """Generate URLs with API key variations."""
    variations = []
    for url in urls:
        base = url.rstrip("/")
        variations.append(f"{base}?key=API_KEY")
        variations.append(f"{base}?api_key=API_KEY")
        variations.append(f"{base}?apikey=API_KEY")
        variations.append(f"{base}?token=API_KEY")
        variations.append(f"{base}?access_token=API_KEY")
        variations.append(f"{base}?auth=API_KEY")
        variations.append(f"{base}?secret=API_KEY")
        variations.append(f"{base}?credential=API_KEY")
        variations.append(f"{base}?apikey=API_KEY")
        variations.append(f"{base}?key=API_KEY")
        variations.append(f"{base}?X-API-Key=API_KEY")
        variations.append(f"{base}?X-Api-Key=API_KEY")
        variations.append(f"{base}?X-Apikey=API_KEY")
        variations.append(f"{base}?X-Access-Token=API_KEY")
        variations.append(f"{base}?Authorization=Bearer API_KEY")
        variations.append(f"{base}?Authorization=API_KEY")
    return variations


def generate_extension_variations(
    urls: List[str], extensions_list: List[str] = None
) -> List[str]:
    """Generate URLs with common file extensions."""
    if extensions_list is None:
        extensions_list = DEFAULT_EXTENSIONS

    variations = []
    for url in urls:
        base = url.rstrip("/")
        # On n'accole l'extension qu'à un CHEMIN (…/fichier -> …/fichier.ext),
        # jamais à l'hôte nu (sinon « https://domaine.csv », un hôte bidon).
        has_path = urlparse(base).path not in ("", "/")
        for ext in extensions_list:
            if has_path:
                variations.append(f"{base}{ext}")
            variations.append(f"{base}?ext={ext}")
            variations.append(f"{base}?format={ext.lstrip('.')}")
    return variations


def calculate_criticality(url: str) -> int:
    """Calculate a coarse priority score (0–100) from the URL shape alone."""
    score = 0
    url_lower = url.lower()

    # Path-based scoring
    for path_type, weight in CRITICALITY_WEIGHTS["path"].items():
        if path_type in url_lower:
            score += weight

    # Key-based scoring
    for key_type, weight in CRITICALITY_WEIGHTS["key"].items():
        if key_type in url_lower:
            score += weight

    # Exposure-based scoring
    for exposure_type, weight in CRITICALITY_WEIGHTS["exposure"].items():
        if exposure_type in url_lower:
            score += weight

    # Extension-based scoring
    for ext_type, weight in CRITICALITY_WEIGHTS["extension"].items():
        if ext_type in url_lower:
            score += weight

    # Cap at 100
    return min(score, 100)


def deduplicate_urls(urls: List[str]) -> List[str]:
    """Intelligently deduplicate URLs."""
    seen = set()
    deduped = []
    for url in urls:
        # Normalize URL (strip trailing slashes, sort query params)
        parsed = urlparse(url)
        query = "&".join(sorted(parsed.query.split("&"))) if parsed.query else ""
        normalized = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{query}"
        if normalized not in seen:
            seen.add(normalized)
            deduped.append(url)
    return deduped


def generate_all_variations(
    urls: List[str],
    paths: bool = False,
    keys: bool = False,
    patterns: bool = False,
    smtp: bool = False,
    depth: int = DEFAULT_DEPTH,
    api_key: bool = False,
    extended: bool = False,
    extensions: bool = False,
    custom_paths: List[str] = None,
    custom_keys: List[str] = None,
    custom_patterns: List[str] = None,
    custom_extensions: List[str] = None,
    patterns_config: str = None,
) -> List[str]:
    """Generate all URL variations based on options."""
    all_variations: Set[str] = set()

    if paths or extended:
        path_variations = generate_path_variations(
            urls, depth=depth, paths=custom_paths
        )
        all_variations.update(path_variations)

    if keys or extended:
        key_variations = generate_key_variations(urls, keys=custom_keys)
        all_variations.update(key_variations)

    if patterns or extended:
        pats = custom_patterns
        if pats is None and patterns_config:
            pats = load_patterns_config(patterns_config)
        # pats laissé à None -> generate_pattern_variations applique DEFAULT_PATTERNS.
        pattern_variations = generate_pattern_variations(urls, patterns=pats)
        all_variations.update(pattern_variations)

    if smtp or extended:
        smtp_variations = generate_smtp_variations(urls)
        all_variations.update(smtp_variations)

    if api_key or extended:
        api_key_variations = generate_api_key_variations(urls)
        all_variations.update(api_key_variations)

    if extensions or extended:
        ext_variations = generate_extension_variations(
            urls, extensions_list=custom_extensions
        )
        all_variations.update(ext_variations)

    return sorted(list(all_variations))


def filter_variations(
    variations: List[str], types: List[str] = None
) -> List[str]:
    """Filter variations by type (api, smtp, admin, key-exposed, etc.)."""
    if not types:
        return variations

    filtered = []
    for url in variations:
        url_lower = url.lower()
        if any(t in url_lower for t in types):
            filtered.append(url)
    return filtered


def export_to_txt(variations: List[str], output_path: str) -> None:
    """Export variations to a simple .txt file."""
    with open(output_path, "w", encoding="utf-8") as f:
        for url in variations:
            f.write(f"{url}\n")


def _classify(url: str) -> str:
    """Infer a coarse type label for a URL."""
    if "/api" in url or "/v1" in url or "/v2" in url:
        return "api"
    elif "/smtp" in url:
        return "smtp"
    elif "/graphql" in url:
        return "graphql"
    elif "/sitemap" in url:
        return "sitemap"
    elif "/robots" in url:
        return "robots"
    elif any(ext in url for ext in [".json", ".xml", ".csv"]):
        return "extension"
    elif any(key in url for key in ["key=", "token=", "auth="]):
        return "key-exposed"
    return "base"


def _result_for(results: Dict[str, Any], url: str) -> Dict[str, Any]:
    """Safe lookup of a validation result for a URL."""
    return (results or {}).get(url, {}) or {}


def export_to_tsv(
    variations: List[str], output_path: str, results: Dict[str, Any] = None
) -> None:
    """Export variations to a TSV file with metadata."""
    with open(output_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, delimiter="\t")
        writer.writerow(["URL", "Type", "Criticality", "Status", "Final URL"])
        for url in variations:
            r = _result_for(results, url)
            writer.writerow(
                [
                    url,
                    _classify(url),
                    calculate_criticality(url),
                    r.get("status_code") or r.get("status") or "N/A",
                    r.get("final_url") or "",
                ]
            )


def _json_entry(url: str, results: Dict[str, Any]) -> Dict[str, Any]:
    r = _result_for(results, url)
    entry = {"url": url, "criticality": calculate_criticality(url)}
    if r:
        entry["status_code"] = r.get("status_code")
        entry["valid"] = r.get("valid")
        if r.get("redirected"):
            entry["final_url"] = r.get("final_url")
        # Signaux HQ/UHQ quand le pipeline les a produits (modes --hq / --sensitive) :
        # real_hit (anti catch-all) et surtout confirmed + exposure_kind (la vérif de
        # CONTENU). Sans ça, le CLI jetait le verdict UHQ et on ne pouvait pas filtrer
        # les expositions CONFIRMÉES (grep '"confirmed": true') dans la sortie.
        if "real_hit" in r:
            entry["real_hit"] = r.get("real_hit")
        if "confirmed" in r:
            entry["confirmed"] = r.get("confirmed")
            entry["exposure_kind"] = r.get("exposure_kind", "")
    return entry


def export_to_json(
    variations: List[str], output_path: str, results: Dict[str, Any] = None
) -> None:
    """Export variations to a JSON file."""
    data = [_json_entry(url, results) for url in variations]
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def export_to_ndjson(
    variations: List[str], output_path: str, results: Dict[str, Any] = None
) -> None:
    """Export variations to an NDJSON file."""
    with open(output_path, "w", encoding="utf-8") as f:
        for url in variations:
            f.write(json.dumps(_json_entry(url, results)) + "\n")


def export_to_html(
    variations: List[str], output_path: str, results: Dict[str, Any] = None
) -> None:
    """Export variations to an HTML report of the generated URL list."""
    template = Template(
        """
<!DOCTYPE html>
<html>
<head>
    <title>URL Generation Report</title>
    <style>
        body { font-family: sans-serif; margin: 2rem; }
        h1 { color: #333; }
        table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
        th, td { padding: 0.5rem; border: 1px solid #ddd; text-align: left; }
        th { background-color: #f5f5f5; }
        .critical { color: #d9534f; font-weight: bold; }
        .high { color: #f0ad4e; }
        .medium { color: #5bc0de; }
        .low { color: #5cb85c; }
        .summary { margin-bottom: 2rem; }
        .summary div { margin: 0.5rem 0; }
    </style>
</head>
<body>
    <h1>URL Generation Report</h1>
    <div class="summary">
        <div>Total URLs: {{ total }}</div>
        <div>Average Criticality: {{ avg_criticality }}</div>
        <div>Validation: {{ validation_status }}</div>
    </div>
    <table>
        <thead>
            <tr>
                <th>URL</th>
                <th>Criticality</th>
                <th>Status</th>
                <th>Final URL</th>
            </tr>
        </thead>
        <tbody>
            {% for item in items %}
            <tr class="{% if item.criticality >= 70 %}critical{% elif item.criticality >= 50 %}high{% elif item.criticality >= 30 %}medium{% else %}low{% endif %}">
                <td>{{ item.url }}</td>
                <td>{{ item.criticality }}</td>
                <td>{{ item.status }}</td>
                <td>{{ item.final_url }}</td>
            </tr>
            {% endfor %}
        </tbody>
    </table>
</body>
</html>
"""
    )

    validated = bool(results)
    items = []
    for url in variations:
        r = _result_for(results, url)
        items.append(
            {
                "url": url,
                "criticality": calculate_criticality(url),
                "status": r.get("status_code") or r.get("status") or "N/A",
                "final_url": r.get("final_url") if r.get("redirected") else "",
            }
        )

    html = template.render(
        total=len(items),
        avg_criticality=int(
            sum(it["criticality"] for it in items) / len(items)
        )
        if items
        else 0,
        validation_status="Enabled" if validated else "Disabled",
        items=items,
    )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)


def _domains_from_urls(urls: List[str]) -> List[str]:
    """Unique netlocs from a list of URLs, order preserved."""
    domains = []
    for u in urls:
        netloc = urlparse(u).netloc
        if netloc and netloc not in domains:
            domains.append(netloc)
    return domains


# Suffixes publics multi-niveaux courants (sous-ensemble de la Public Suffix
# List). Sert à déduire le vrai eTLD+1 : ``exemple.co.uk`` -> ``exemple.co.uk``
# (et non ``co.uk``), pour amorcer crt.sh sur le bon domaine au lieu d'interroger
# tout le suffixe. Pour une couverture PSL complète, installez ``tldextract`` :
# il est alors utilisé automatiquement (en mode hors-ligne, snapshot embarqué).
_MULTI_LABEL_SUFFIXES = frozenset({
    # Royaume-Uni
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk",
    "ac.uk", "gov.uk", "mod.uk", "nhs.uk", "police.uk", "nic.uk",
    # Australie
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    # Japon
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ad.jp", "ed.jp", "gr.jp",
    "lg.jp",
    # Brésil
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    # Inde
    "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "gov.in",
    "ac.in", "edu.in", "res.in",
    # France (DOM/suffixes publics)
    "gouv.fr", "com.fr", "asso.fr", "nom.fr", "prd.fr", "tm.fr",
    # Nouvelle-Zélande
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "geek.nz", "school.nz",
    # Afrique du Sud
    "co.za", "net.za", "org.za", "gov.za", "ac.za", "web.za",
    # Corée du Sud
    "co.kr", "ne.kr", "or.kr", "go.kr", "re.kr", "pe.kr", "ac.kr", "hs.kr",
    # Chine
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    # Israël
    "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il", "k12.il",
    # Indonésie
    "co.id", "or.id", "ac.id", "go.id", "web.id", "net.id",
    # Thaïlande
    "co.th", "in.th", "ac.th", "go.th", "or.th", "net.th",
    # Turquie
    "com.tr", "gov.tr", "org.tr", "net.tr", "edu.tr", "bel.tr",
    # Autres « com.<cc> » / « gob.<cc> » répandus
    "com.mx", "gob.mx", "com.ar", "gob.ar", "com.sg", "com.hk", "com.tw",
    "com.my", "com.ph", "com.co", "com.pl", "com.ua", "com.ru", "com.sa",
    "com.eg", "com.ng", "com.pk", "com.bd", "com.vn", "com.ve", "com.pe",
    "gob.pe", "com.ec", "com.uy", "com.do", "com.gt", "gob.cl", "co.ke",
})

try:  # pragma: no cover - dépend de l'environnement
    import tldextract as _tldextract
    # suffix_list_urls=() : aucun appel réseau, on se limite au snapshot embarqué.
    _TLD_EXTRACT = _tldextract.TLDExtract(suffix_list_urls=())
except Exception:  # pragma: no cover
    _TLD_EXTRACT = None


def _registrable(netloc: str) -> str:
    """Domaine enregistrable (eTLD+1), sans userinfo ni port.

    Gère les suffixes publics multi-niveaux : ``sub.exemple.co.uk`` ->
    ``exemple.co.uk`` (et non ``co.uk``), pour amorcer crt.sh sur le bon
    domaine. ``tldextract`` est utilisé s'il est installé (couverture PSL
    complète, hors-ligne) ; sinon une liste intégrée des suffixes multi-niveaux
    courants sert de repli, avec en dernier recours les deux derniers labels.
    """
    host = (netloc or "").split("@")[-1].split(":")[0]
    host = host.strip().strip("[]").strip(".").lower()
    if not host:
        return ""
    labels = host.split(".")
    # Adresse IPv4 littérale : elle est son propre « domaine ».
    if len(labels) == 4 and all(p.isdigit() for p in labels):
        return host
    if len(labels) < 2:
        return host
    # 1) tldextract (PSL complète) si disponible.
    if _TLD_EXTRACT is not None:
        try:
            ext = _TLD_EXTRACT(host)
            if ext.domain and ext.suffix:
                return f"{ext.domain}.{ext.suffix}"
        except Exception:  # pragma: no cover
            pass
    # 2) Repli : suffixes multi-niveaux courants intégrés (du plus long au plus
    #    court ; première correspondance = suffixe le plus spécifique).
    for i in range(len(labels)):
        if ".".join(labels[i:]) in _MULTI_LABEL_SUFFIXES:
            return ".".join(labels[i - 1:]) if i >= 1 else host
    # 3) Défaut : deux derniers labels.
    return ".".join(labels[-2:])


# --- Progression : modèle commun terminal + web ----------------------------
# Jalons de pourcentage par étape. La découverte passive est rapide, la
# validation est le gros du temps -> plus large bande, interpolée avec
# (count/total) pour une barre qui bouge vraiment. Source unique de vérité :
# le terminal (render_terminal_bar) ET le web (via /status.percent) l'utilisent.
_STAGE_PCT = {
    "start": 2, "seeds": 3, "katana": 5, "katana_missing": 5,
    "discover": 10, "extract_js": 15, "crawl": 20, "discover_done": 22,
    "archives": 24, "common_crawl": 26, "wayback": 30, "crtsh": 34,
    "dns_brute": 40, "dns_brute_done": 46,
    "param_fuzz": 50, "param_fuzz_done": 56, "generated": 58,
    "validating": 60, "verification": 93, "correlate": 95, "done": 100,
}
_STAGE_LABEL = {
    "start": "démarrage…", "seeds": "seeds", "katana": "katana…",
    "katana_missing": "katana absent (ignoré)",
    "discover": "robots/sitemap…", "extract_js": "extraction JS…",
    "crawl": "crawl en cours…", "discover_done": "découverte",
    "archives": "archives…", "common_crawl": "Common Crawl…",
    "wayback": "Wayback…", "crtsh": "crt.sh… (peut être long)",
    "dns_brute": "brute DNS des sous-domaines…", "dns_brute_done": "brute DNS",
    "param_fuzz": "fuzzing des paramètres…", "param_fuzz_done": "fuzzing params",
    "generated": "génération", "validating": "validation en cours",
    "verification": "vérification du contenu (UHQ)…",
    "correlate": "corrélation…", "done": "terminé",
}
_VALIDATE_BAND = (60, 92)  # bande réservée à la validation (interpolée count/total)


def stage_progress(stage, count=0, total=None):
    """(stage, count, total) -> (percent:int 0-100, label:str)."""
    pct = _STAGE_PCT.get(stage, 0)
    label = _STAGE_LABEL.get(stage, stage or "")
    if stage == "validating" and total:
        lo, hi = _VALIDATE_BAND
        frac = max(0.0, min(1.0, (count or 0) / total))
        pct = int(lo + (hi - lo) * frac)
        label = "validation %d/%d" % (count or 0, total)
    elif stage == "verification" and total:
        frac = max(0.0, min(1.0, (count or 0) / total))
        pct = int(92 + (95 - 92) * frac)
        label = "vérification UHQ %d/%d" % (count or 0, total)
    return max(0, min(100, pct)), label


_LAST_BAR_PCT = {"v": -1}


def render_terminal_bar(stage, count=0, total=None, width=28, stream=None):
    """Barre de progression sur une seule ligne (stderr). Rafraîchit via '\\r'
    dans un terminal ; une ligne par palier dans un fichier de log. Appeler avec
    stage='done' pour terminer la ligne."""
    stream = stream or sys.stderr
    pct, label = stage_progress(stage, count, total)
    done = (stage == "done")
    if not done and pct == _LAST_BAR_PCT["v"]:
        return  # rien de neuf : on n'inonde pas la sortie
    _LAST_BAR_PCT["v"] = -1 if done else pct
    try:
        tty = stream.isatty()
    except Exception:
        tty = False
    try:
        if tty:
            filled = int(width * pct / 100)
            bar = "#" * filled + "-" * (width - filled)
            stream.write("\r[%s] %3d%%  %-34.34s%s" % (
                bar, pct, label, "\n" if done else ""))
        else:
            stream.write("[%3d%%] %s\n" % (pct, label))
        stream.flush()
    except Exception:
        pass


def build_url_list(settings: Dict[str, Any], progress=None, prov_map=None,
                   cert_links_out=None, scope_out=None) -> List[str]:
    """Construit la liste d'URL agrégée (seeds + katana + passif + variantes).

    `settings` est un dict (voir _settings_from_args pour les clés). `progress`,
    s'il est fourni, est appelé progress(stage: str, count: int) à chaque étape.
    `prov_map`, s'il est fourni, est une carte de provenance (voir module
    ``provenance``) remplie au passage : chaque URL y est étiquetée par sa
    source (seed, crawl, wayback, crtsh…). N'altère pas la liste renvoyée.
    `cert_links_out`, s'il est fourni (liste), reçoit les groupes d'hôtes
    couverts par un même certificat (crt.sh) -> signal de corrélation.
    `scope_out`, s'il est fourni (set), reçoit les apex des cibles DÉCLARÉES
    par l'opérateur (seeds + fichier + listes classées), capturés AVANT toute
    découverte -> c'est le périmètre autorisé pour la validation active.
    Pas de validation ni d'écriture de fichier ici.
    """
    def note(stage, count, total=None):
        if progress:
            progress(stage, count, total)

    def add(urls_list, source):
        """Ajoute à `discovered` et étiquette la provenance (si demandée)."""
        discovered.extend(urls_list)
        if prov_map is not None:
            provenance.tag_many(prov_map, urls_list, source)

    g = settings.get
    custom_paths = g("paths_list")
    custom_keys = g("keys_list")
    custom_patterns = g("patterns_list")
    custom_extensions = None
    if g("config"):
        cfg = load_config(g("config"))
        custom_paths = custom_paths or cfg.get("paths")
        custom_keys = custom_keys or cfg.get("keys")
        custom_patterns = custom_patterns or cfg.get("patterns")
        custom_extensions = cfg.get("extensions")
    if g("wordlist"):
        custom_paths = discovery.load_wordlist(g("wordlist"))

    ua = g("user_agent") or validation.DEFAULT_USER_AGENT

    # --- Seeds : URL directes + fichier + listes classées ---
    urls = list(g("seed_urls") or [])
    if g("input_file"):
        urls += read_urls(g("input_file"))
    # Listes classées : fichier local fourni et/ou téléchargement auto.
    fetch_dir = g("fetch_dir") or "lists"
    list_top = g("list_top") or 0

    # Tranco : fichier local et/ou téléchargement frictionless de la dernière liste.
    tranco_path = g("tranco")
    if g("fetch_tranco"):
        try:
            tranco_path = str(sources.fetch_tranco(fetch_dir, user_agent=ua))
            note("fetch_tranco", 0)
        except Exception:
            note("fetch_tranco_failed", 0)
            tranco_path = g("tranco")  # repli éventuel sur un fichier déjà fourni
    if tranco_path:
        try:
            urls += sources.load_tranco(tranco_path, top_n=g("tranco_top") or 0)
        except (OSError, ValueError, KeyError):
            note("tranco_unreadable", 0)

    # DomCop / Majestic / Umbrella : fichier local fourni et/ou téléchargement auto.
    for name in ("domcop", "majestic", "umbrella"):
        loader, fetcher = sources.RANKED_SOURCES[name]
        local = g(name)
        if g("fetch_" + name) and fetcher is not None:
            try:
                local = str(fetcher(fetch_dir, user_agent=ua))
                note("fetch_" + name, 0)
            except Exception:
                note("fetch_" + name + "_failed", 0)
                local = g(name)  # repli éventuel sur un fichier déjà fourni
        if local:
            try:
                urls += loader(local, top_n=list_top)
            except (OSError, ValueError, KeyError):
                note(name + "_unreadable", 0)

    # Normalise TOUT seed en URL avec schéma (domaine nu -> https://domaine).
    # Les listes (Tranco, DomCop…) le font déjà ; les seeds collés, lus d'un
    # fichier ou issus d'archives peuvent être nus -> sinon 100 % d'« error ».
    seen, seeds = set(), []
    for u in urls:
        u = ensure_scheme(u)
        if u and u not in seen:
            seen.add(u)
            seeds.append(u)
    urls = seeds
    note("seeds", len(urls))
    if not urls:
        return []
    if prov_map is not None:
        provenance.tag_many(prov_map, urls, "seed")
    # Périmètre autorisé = apex des cibles déclarées, AVANT la découverte.
    if scope_out is not None:
        for s in urls:
            apex = _registrable(urlparse(s).netloc)
            if apex:
                scope_out.add(apex)

    discovered: List[str] = []

    if g("katana"):
        if katana.available(g("katana_bin") or "katana"):
            add(katana.run(
                urls, depth=g("katana_depth") or 2,
                concurrency=g("threads") or 10, binary=g("katana_bin") or "katana",
            ), "katana")
            note("katana", len(discovered))
        else:
            note("katana_missing", 0)

    if g("discover") or g("extract_js") or g("crawl"):
        # robots/sitemap, extraction JS et crawl visent les SEEDS (cibles
        # autorisées) et sont des appels réseau indépendants et lents (crawl
        # jusqu'à max_pages, sitemaps récursifs...). On les parallélise PAR SEED
        # via un pool borné (discover_workers, déf. 5) : chaque tâche fait ses
        # fetchs, la fusion (ajout + provenance) reste sur le thread principal
        # dans l'ordre des seeds -> sortie identique au mode série. Les fetchers
        # échouent silencieusement (listes vides), donc la concurrence ne change
        # pas la sémantique.
        want_disc, want_js, want_crawl = g("discover"), g("extract_js"), g("crawl")
        crawl_depth, max_pages = g("crawl_depth") or 2, g("max_pages") or 100
        # Plafond d'URL de sitemap PAR HÔTE (0 = illimité). Évite qu'un site
        # doorway dont le sitemap liste des millions de pages n'inonde le scan.
        # Défaut aligné sur Wayback/Common Crawl/crt.sh (5000).
        sm_cap = g("sitemap_max")
        sm_cap = 5000 if sm_cap is None else int(sm_cap)

        def _discover_one(base: str) -> Dict[str, Any]:
            # Chaque phase est isolée : une seule seed qui provoque une erreur
            # inattendue (URL malformée dans une page, hôte qui casse le parseur,
            # etc.) ne doit JAMAIS faire planter tout le scan via _ex.map. On
            # récupère au mieux, on note l'erreur, on continue.
            res: Dict[str, Any] = {"robots": [], "sitemap": [], "js": [], "crawl": []}
            if want_disc:
                try:
                    paths, sitemaps = discovery.fetch_robots_paths(base, user_agent=ua)
                    res["robots"] = paths
                    sm_urls: List[str] = []
                    # sm_cap < 0 : mode HQ — on garde les chemins de robots.txt
                    # mais on NE récupère PAS le contenu du sitemap (bruit massif).
                    _smaps = [] if sm_cap < 0 else (
                        list(sitemaps) + [base.rstrip("/") + "/sitemap.xml"])
                    # Budget partagé entre les sitemaps d'une même seed : on
                    # arrête dès que le plafond du hôte est atteint.
                    for sm in _smaps:
                        if sm_cap and len(sm_urls) >= sm_cap:
                            break
                        remaining = (sm_cap - len(sm_urls)) if sm_cap else 0
                        sm_urls.extend(discovery.fetch_sitemap_urls(
                            sm, user_agent=ua, max_urls=remaining))
                    res["sitemap"] = sm_urls[:sm_cap] if sm_cap else sm_urls
                except Exception as e:  # noqa: BLE001 - best effort par seed
                    _log_error("discover/robots+sitemap", base, e)
            if want_js:
                try:
                    res["js"] = discovery.extract_js_endpoints(base, user_agent=ua)
                except Exception as e:  # noqa: BLE001
                    _log_error("discover/js", base, e)
            if want_crawl:
                try:
                    res["crawl"] = discovery.crawl(
                        base, max_depth=crawl_depth, max_pages=max_pages,
                        user_agent=ua)
                except Exception as e:  # noqa: BLE001
                    _log_error("discover/crawl", base, e)
            return res

        seeds_in = list(urls)
        # Parallélisme de la découverte par seed : levier n°1 de vitesse sur un
        # gros lot. Défaut 24, plafonné à 64 (au-delà on sature sockets/CPU sans
        # gagner), et jamais plus que le nombre de seeds.
        _dw = int(g("discover_workers") or 24)
        workers = max(1, min(len(seeds_in), _dw, 64))
        note("discover", len(discovered))
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=workers) as _ex:
            discover_results = list(_ex.map(_discover_one, seeds_in))
        for res in discover_results:
            if want_disc:
                note("discover", len(discovered))
                add(res["robots"], "robots")
                add(res["sitemap"], "sitemap")
            if want_js:
                note("extract_js", len(discovered))
                add(res["js"], "js")
            if want_crawl:
                note("crawl", len(discovered))
                add(res["crawl"], "crawl")
        note("discover_done", len(discovered))

    if g("common_crawl") or g("wayback") or g("crt_sh"):
        domains = ([g("cc_domain")] if g("cc_domain")
                   else _domains_from_urls(urls))
        want_cc, want_wb, want_crt = g("common_crawl"), g("wayback"), g("crt_sh")
        # crt.sh est dédupliqué par apex (registrable). On fige AVANT le lancement
        # quels domaines le portent, pour un résultat identique au mode série.
        crt_seen: Set[str] = set()
        crt_base: Dict[str, Any] = {}
        for domain in domains:
            base = _registrable(domain) if want_crt else None
            if base and base not in crt_seen:
                crt_seen.add(base)
                crt_base[domain] = base
            else:
                crt_base[domain] = None

        # crt.sh / Wayback / Common Crawl sont lents (plusieurs dizaines de
        # secondes par domaine) mais indépendants et 100 % passifs (lecture
        # d'index publics). On les parallélise PAR DOMAINE via un pool BORNÉ
        # (politesse envers ces services publics ; réglable via archive_workers,
        # déf. 5). Les fetchers échouent silencieusement (listes vides), donc la
        # concurrence ne change pas la sémantique. La fusion (ajout + provenance)
        # reste sur le thread principal, dans l'ordre des domaines -> résultat
        # identique au mode série.
        def _archive_one(domain: str) -> Dict[str, Any]:
            cc = (discovery.fetch_common_crawl_urls(
                      domain, date=g("cc_date") or "latest", user_agent=ua)
                  if want_cc else None)
            wb = (discovery.fetch_wayback_records(domain, user_agent=ua)
                  if want_wb else None)
            crt = (discovery.fetch_crtsh(crt_base[domain], user_agent=ua)
                   if crt_base.get(domain) else None)
            return {"cc": cc, "wb": wb, "crt": crt}

        workers = max(1, min(len(domains), int(g("archive_workers") or 5)))
        note("archives", len(discovered))
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=workers) as _ex:
            archive_results = list(_ex.map(_archive_one, domains))
        for res in archive_results:
            if res["cc"] is not None:
                note("common_crawl", len(discovered))
                add(res["cc"], "commoncrawl")
            if res["wb"] is not None:
                note("wayback", len(discovered))
                # Variante AVEC dates : « première vue » ET « dernière vue ».
                records = res["wb"]
                discovered.extend(u for u, _, _ in records)
                if prov_map is not None:
                    for u, first_ts, last_ts in records:
                        provenance.tag(prov_map, u, "wayback",
                                       first_seen=first_ts or None,
                                       last_seen=last_ts or None)
            if res["crt"] is not None:
                note("crtsh", len(discovered))
                crt_hosts, crt_groups = res["crt"]
                add(crt_hosts, "crtsh")
                if cert_links_out is not None:
                    cert_links_out.extend(crt_groups)
        note("archives", len(discovered))

    variations = generate_all_variations(
        urls,
        paths=g("paths"), keys=g("keys"), patterns=g("patterns"),
        smtp=g("smtp"), depth=g("depth") or DEFAULT_DEPTH, api_key=g("api_key"),
        extended=g("extended"), extensions=g("extensions"),
        custom_paths=custom_paths, custom_keys=custom_keys,
        custom_patterns=custom_patterns, custom_extensions=custom_extensions,
        patterns_config=g("patterns_config"),
    )
    if prov_map is not None:
        # Les variantes fabriquées sont « devinées » : on les étiquette avant la
        # fusion (une URL peut aussi être découverte/seed -> sources cumulées).
        provenance.tag_many(prov_map, variations, "generated")

    variations = sorted(set(variations) | set(discovered) | set(urls))
    if g("filter_type"):
        variations = filter_variations(variations, g("filter_type"))
    if g("deduplicate"):
        variations = deduplicate_urls(variations)
    note("generated", len(variations))
    return variations


def run_pipeline(settings: Dict[str, Any], progress=None) -> Dict[str, Any]:
    """Pipeline complet réutilisable (CLI + web) : liste -> validation -> ranking.

    Renvoie {"urls", "results", "sites", "provenance", "inventaire", "clusters"}.
    - provenance : {url -> {sources, first_seen, last_seen}} (d'où vient l'URL) ;
    - inventaire : totaux par état (live/known/dead) et par niveau de provenance ;
    - clusters   : regroupement des domaines par organisation probable.
    """
    pmap = provenance.new_map()
    cert_links: List[Any] = []
    scope_apexes: Set[str] = set()
    urls = build_url_list(settings, progress=progress, prov_map=pmap,
                          cert_links_out=cert_links, scope_out=scope_apexes)
    # Apex explicitement autorisés en plus (engagement élargi déclaré par l'opérateur).
    for extra in (settings.get("scope_extra") or []):
        ap = _registrable(urlparse(ensure_scheme(extra)).netloc)
        if ap:
            scope_apexes.add(ap)

    # --- Scan actif 1/2 : brute-force DNS des sous-domaines (opt-in) ----------
    # STRICTEMENT limité aux apex DÉCLARÉS (scope_apexes) : on ne brute jamais un
    # hôte tiers ramené par la découverte. Résolution DNS seule (pas de HTTP) ;
    # les hôtes qui résolvent sont des sous-domaines des apex autorisés, donc
    # ils restent dans le périmètre et sont validés normalement ensuite.
    if settings.get("dns_brute") and scope_apexes:
        _dw = settings.get("dns_brute_wordlist") or str(
            Path(__file__).resolve().parent / "wordlists" / "subdomains.txt")
        try:
            _labels = discovery.load_wordlist(_dw)
        except OSError:
            _labels = []
        if _labels:
            if progress:
                progress("dns_brute", len(scope_apexes))
            _hits = activescan.dns_bruteforce(
                sorted(scope_apexes), _labels,
                workers=settings.get("dns_brute_workers", 32),
                timeout=settings.get("dns_brute_timeout", 3.0),
            )
            _seen = set(urls)
            _new = [u for u in _hits if u not in _seen]
            urls.extend(_new)
            provenance.tag_many(pmap, _new, "dns_brute")
            if progress:
                progress("dns_brute_done", len(_new))

    # La validation ACTIVE (requêtes HTTP vers les cibles) reste cadrée sur le
    # périmètre autorisé : les hôtes tiers ramenés par la découverte sont
    # inventoriés passivement (listés, corrélés, datés) mais PAS sondés.
    scope_enforce = bool(settings.get("scope_enforce", True)) and bool(scope_apexes)
    in_scope = (
        {u for u in urls if _registrable(urlparse(u).netloc) in scope_apexes}
        if scope_enforce else set(urls)
    )

    # --- Scan actif 2/2 : fuzzing de paramètres réfléchis (opt-in) ------------
    # Ne fuzze QUE des URL EN PÉRIMÈTRE (mêmes cibles autorisées que la
    # validation). Les candidats url?param=<marqueur> trouvés rejoignent le
    # périmètre et sont validés avec le reste.
    if settings.get("param_fuzz"):
        _pf_targets = sorted(in_scope) if scope_enforce else list(urls)
        if _pf_targets:
            _pw = settings.get("param_fuzz_wordlist") or str(
                Path(__file__).resolve().parent / "wordlists" / "params.txt")
            try:
                _params = discovery.load_wordlist(_pw)
            except OSError:
                _params = []
            if _params:
                if progress:
                    progress("param_fuzz", min(
                        len(_pf_targets),
                        settings.get("param_fuzz_max_urls", 20)))
                _pf_hits = activescan.param_fuzz(
                    _pf_targets, _params,
                    max_urls=settings.get("param_fuzz_max_urls", 20),
                    batch=settings.get("param_fuzz_batch", 40),
                    workers=settings.get("param_fuzz_workers", 5),
                    timeout=settings.get("validate_timeout", 8),
                    user_agent=settings.get("user_agent") or validation.DEFAULT_USER_AGENT,
                    verify_tls=settings.get("verify_tls", True),
                )
                _seen = set(urls)
                _new = [u for u in _pf_hits if u not in _seen]
                urls.extend(_new)
                if scope_enforce:
                    in_scope |= set(_new)
                provenance.tag_many(pmap, _new, "param_fuzz")
                if progress:
                    progress("param_fuzz_done", len(_new))

    results = None
    if settings.get("validate") and urls:
        targets = sorted(in_scope) if scope_enforce else urls
        if settings.get("hq"):
            # Mode HQ : on ne valide QUE les expositions FORTES (is_high_value :
            # fichier/dépôt/dump/clé/config/actuator/source map…), pas les simples
            # mots de surface (/admin, /login, /debug, /metrics dans un chemin de
            # contenu) ni les .js nus. Des pages banales ne finiront jamais dans
            # scores-hq.txt : inutile de les sonder. D'où la rapidité ET la
            # qualité. On restreint aussi la liste globale à ce set focalisé, pour
            # que tout l'aval (lignes, sites, scan.json) reste petit.
            targets = [u for u in targets if clearkey_feed.is_high_value(u)]
            urls = sorted(set(targets))
            in_scope = set(targets)
        total_t = len(targets)
        if progress:
            progress("validating", 0, total_t)
        calibrate = settings.get("calibrate", True)
        ua_v = settings.get("user_agent") or validation.DEFAULT_USER_AGENT
        # Progression diffusée au fil des URL validées (barre qui bouge). On ne
        # notifie qu'à chaque ~1 % pour ne pas marteler l'UI / le terminal.
        _step = max(1, total_t // 100)

        def _vprog(done_n):
            if progress and (done_n % _step == 0 or done_n == total_t):
                progress("validating", done_n, total_t)

        if settings.get("async_mode") and validation.async_available():
            results = validation.validate_urls_async(
                targets, timeout=settings.get("validate_timeout", 5),
                concurrency=settings.get("async_concurrency", 100),
                user_agent=ua_v,
                verify_tls=settings.get("verify_tls", True),
                calibrate=calibrate,
                on_progress=_vprog,
            )
        else:
            results = {}
            _done = 0
            for _r in validation.validate_urls_iter(
                targets, timeout=settings.get("validate_timeout", 5),
                threads=settings.get("threads", 10),
                delay=settings.get("delay", 0.0),
                user_agent=ua_v,
                verify_tls=settings.get("verify_tls", True),
                calibrate=calibrate,
            ):
                results[_r["url"]] = _r
                _done += 1
                _vprog(_done)
    sites = ranking.site_scores(results) if (results and settings.get("rank", True)) else []

    # --- UHQ : vérification de CONTENU (tier ultra haute qualité) -------------
    # En mode HQ, on ne se contente pas de « vivant + chemin sensible » : on
    # RÉCUPÈRE le corps des candidates fortes et on exige une signature propre au
    # type (.env = CLÉ=valeur, .git/config = [core], actuator/env = JSON Spring,
    # docker-compose = services:, dump = INSERT INTO…). Une page HTML / un
    # soft-200 est rejeté. Seules les URL « confirmées » sont de l'UHQ. Rapide :
    # ne porte que sur les quelques dizaines de candidates HQ vivantes.
    if settings.get("hq") and settings.get("uhq", True) and results:
        # Ceinture de sécurité : la vérif de contenu est la toute dernière étape
        # avant l'écriture des fichiers. Une erreur inattendue ici (URL malformée,
        # bug d'un vérificateur…) ne doit JAMAIS faire perdre TOUT le scan. On
        # récupère au mieux, on note l'erreur, et le scan se termine quand même.
        try:
            _cand = [u for u in urls
                     if clearkey_feed.is_high_value(u)
                     and (results.get(u, {}).get("real_hit")
                          or results.get(u, {}).get("valid"))]
            if _cand:
                if progress:
                    progress("verification", 0, len(_cand))
                _vdone = {"n": 0}

                def _vp(done_n):
                    _vdone["n"] = done_n
                    if progress:
                        progress("verification", done_n, len(_cand))

                _conf = verify.verify_many(
                    _cand,
                    timeout=settings.get("validate_timeout", 6),
                    workers=min(10, settings.get("threads", 10) or 10),
                    user_agent=settings.get("user_agent") or verify.DEFAULT_USER_AGENT,
                    verify_tls=settings.get("verify_tls", True),
                    on_progress=_vp,
                )
                for _u, _c in _conf.items():
                    if _u in results:
                        results[_u]["confirmed"] = bool(_c.get("confirmed"))
                        results[_u]["exposure_kind"] = _c.get("kind", "")
        except Exception as _e:
            _log_error("vérification (UHQ)", "candidates", _e)

    # --- Flux clearkey : liste réduite, diverse, « risque d'abord » -----------
    # Construit sur les cibles AUTORISÉES (clearkey sonde activement), donc cadré
    # sur le périmètre comme la validation. 100 % passif ici (tri de chaînes).
    if settings.get("hq"):
        # Mode HQ : on ne produit pas de flux à sonder — la sortie est
        # scores-hq.txt (expositions DÉJÀ vivantes), pas une liste pour clearkey.
        feed_info = {"feed": [], "stats": {}}
    else:
        feed_src = sorted(in_scope) if scope_enforce else list(urls)
        feed_info = clearkey_feed.build_feed(
            feed_src,
            reps_per_template=settings.get("feed_reps_per_template",
                                           clearkey_feed.DEFAULT_REPS_PER_TEMPLATE),
            misc_per_host=settings.get("feed_misc_per_host",
                                       clearkey_feed.DEFAULT_MISC_PER_HOST),
            host_cap=settings.get("feed_host_cap", clearkey_feed.DEFAULT_HOST_CAP),
            keep_assets=settings.get("feed_keep_assets", clearkey_feed.DEFAULT_KEEP_ASSETS),
        )

    scope_info = {
        "apexes": sorted(scope_apexes),
        "enforce": scope_enforce,
        "cibles": len(in_scope) if scope_enforce else len(urls),
        "hors": (len(urls) - len(in_scope)) if scope_enforce else 0,
    }

    # --- Inventaire + corrélation (provenance) -------------------------------
    inventaire = provenance.summarize(urls, results, pmap)
    clusters = []
    if settings.get("correlate", True) and urls:
        if progress:
            progress("correlate", len(urls))
        clusters = provenance.correlate(
            provenance.hosts_from_urls(urls),
            registrable=_registrable,
            resolve=settings.get("correlate_dns", True),
            cert_links=cert_links,
            use_asn=settings.get("correlate_asn", True),
        )
    return {
        "urls": urls, "results": results, "sites": sites,
        "provenance": pmap, "inventaire": inventaire, "clusters": clusters,
        "scope": scope_info,
        "feed": feed_info["feed"], "feed_stats": feed_info["stats"],
    }


def _settings_from_args(args) -> Dict[str, Any]:
    """Construit le dict de settings du pipeline depuis les arguments CLI."""
    if getattr(args, "auto", False):
        # Profil « tout » : active toutes les sources + génération + validation,
        # pour n'avoir rien à cocher (pendant pour la veille planifiée).
        args.katana = args.discover = args.extract_js = True
        # Crawl profond HTML retiré : clearkey (scanner en aval) re-crawle chaque
        # hôte lui-même, donc crawler ici est redondant et ralentit tout.
        args.crawl = False
        args.common_crawl = args.wayback = args.crt_sh = True
        args.paths = args.smtp = args.extensions = args.api_key = True
        args.validate = args.rank_sites = True
        # Scan actif ciblé activé d'office : reste strictement cadré sur le
        # périmètre (apex déclarés pour le DNS, URL en périmètre pour les params).
        args.dns_brute = args.param_fuzz = True
        _wl = Path(__file__).resolve().parent / "wordlists"
        if not args.wordlist:
            _mw = _wl / "paths-medium.txt"
            if _mw.exists():
                args.wordlist = str(_mw)
        if not args.dns_brute_wordlist:
            _sub = _wl / "subdomains.txt"
            if _sub.exists():
                args.dns_brute_wordlist = str(_sub)
        if not args.param_fuzz_wordlist:
            _par = _wl / "params.txt"
            if _par.exists():
                args.param_fuzz_wordlist = str(_par)
    if getattr(args, "sensitive", False):
        # Mode « chemins sensibles uniquement » : variante allégée de HQ. On pose
        # le drapeau hq AVANT le bloc hq (pour hériter : valider le fort + vérif
        # UHQ + sortie scores-hq/uhq), et on impose la wordlist sensitive.txt ici
        # pour que le bloc hq ne mette PAS paths-medium à la place. Les sources
        # (découverte/énumération) seront coupées juste après le bloc hq.
        args.hq = True
        _swl = Path(__file__).resolve().parent / "wordlists" / "sensitive.txt"
        if not args.wordlist and _swl.exists():
            args.wordlist = str(_swl)
    if getattr(args, "hq", False):
        # Mode TRÈS HAUTE QUALITÉ, rapide. On ne cherche QUE ce qui peut finir
        # dans scores-hq.txt : des chemins sensibles VIVANTS. Donc :
        #  - on énumère les hôtes (DNS brute + crt.sh), peu coûteux ;
        #  - on génère la wordlist sécurité (.env/.git/.ssh/actuator/config…) ;
        #  - on extrait les endpoints JS (peuvent porter des clés) ;
        #  - robots.txt gardé (chemins révélés), mais SITEMAP coupé (sitemap_max
        #    = -1), car c'est la source de bruit massif ;
        #  - Wayback / Common Crawl / crawl profond / katana / param-fuzz COUPÉS
        #    (lents et ne produisent pas d'expositions vivantes nouvelles).
        # Le pipeline ne validera ensuite QUE les URL « à risque » (voir
        # run_pipeline), d'où la rapidité, et ne sortira que scores-hq.txt.
        args.discover = True
        args.extract_js = True
        args.katana = False
        args.crawl = False
        args.common_crawl = False
        args.wayback = False
        args.crt_sh = True
        args.dns_brute = True
        args.param_fuzz = False
        args.paths = args.smtp = args.extensions = args.api_key = True
        args.extended = True
        args.validate = args.rank_sites = True
        args.sitemap_max = -1  # robots oui, contenu du sitemap non
        _wl = Path(__file__).resolve().parent / "wordlists"
        if not args.wordlist:
            _mw = _wl / "paths-medium.txt"
            if _mw.exists():
                args.wordlist = str(_mw)
        if not args.dns_brute_wordlist:
            _sub = _wl / "subdomains.txt"
            if _sub.exists():
                args.dns_brute_wordlist = str(_sub)
    if getattr(args, "sensitive", False):
        # On annule les sources que le bloc hq venait d'activer : ni découverte
        # (robots/sitemap/JS), ni énumération d'hôtes (crt.sh/brute DNS), ni
        # génération SMTP/extensions/clés/extended. On ne garde QUE les chemins
        # (paths, wordlist sensitive.txt) + validation + UHQ.
        args.discover = args.extract_js = args.crt_sh = args.dns_brute = False
        args.katana = args.crawl = args.common_crawl = args.wayback = False
        args.param_fuzz = False
        args.smtp = args.extensions = args.api_key = False
        args.extended = False
    # Concurrence async : défaut 200 en HQ (gros volumes), 100 sinon. Une valeur
    # explicite passée en CLI (--async-concurrency N) l'emporte toujours.
    _ac = getattr(args, "async_concurrency", None)
    if _ac is None:
        _ac = 200 if getattr(args, "hq", False) else 100
    return {
        "input_file": args.input,
        "tranco": args.tranco, "tranco_top": args.tranco_top,
        "fetch_tranco": args.fetch_tranco,
        "domcop": args.domcop, "majestic": args.majestic, "umbrella": args.umbrella,
        "fetch_domcop": args.fetch_domcop, "fetch_majestic": args.fetch_majestic,
        "fetch_umbrella": args.fetch_umbrella, "fetch_dir": args.fetch_dir,
        "list_top": args.list_top, "crt_sh": args.crt_sh,
        "config": args.config, "wordlist": args.wordlist,
        "paths_list": args.paths_list, "keys_list": args.keys_list,
        "patterns_list": args.patterns_list, "patterns_config": args.patterns_config,
        "katana": args.katana, "katana_bin": args.katana_bin,
        "katana_depth": args.katana_depth,
        "discover": args.discover, "extract_js": args.extract_js,
        "crawl": args.crawl, "crawl_depth": args.crawl_depth, "max_pages": args.max_pages,
        "sitemap_max": getattr(args, "sitemap_max", 5000),
        "hq": getattr(args, "hq", False),
        "uhq": getattr(args, "uhq", True),
        "common_crawl": args.common_crawl, "wayback": args.wayback,
        "cc_domain": args.cc_domain, "cc_date": args.cc_date,
        "paths": args.paths, "keys": args.keys, "patterns": args.patterns,
        "smtp": args.smtp, "api_key": args.api_key, "extensions": args.extensions,
        "extended": args.extended, "depth": args.depth,
        "filter_type": args.filter_type, "deduplicate": args.deduplicate,
        "validate": args.validate, "validate_timeout": args.validate_timeout,
        "threads": args.threads, "delay": args.delay,
        "user_agent": args.user_agent, "verify_tls": not args.no_verify_tls,
        "calibrate": not args.no_calibrate,
        "async_mode": args.async_mode, "async_concurrency": _ac,
        "discover_workers": getattr(args, "discover_workers", 24),
        "rank": args.rank_sites,
        # Scan actif ciblé (activé d'office par --auto / profil Complet). Toujours
        # cadré sur le périmètre : apex déclarés pour le DNS, URL en périmètre pour les params.
        "dns_brute": args.dns_brute,
        "dns_brute_wordlist": args.dns_brute_wordlist,
        "dns_brute_workers": args.dns_brute_workers,
        "param_fuzz": args.param_fuzz,
        "param_fuzz_wordlist": args.param_fuzz_wordlist,
        "param_fuzz_max_urls": args.param_fuzz_max_urls,
        "param_fuzz_batch": args.param_fuzz_batch,
        "param_fuzz_workers": args.param_fuzz_workers,
    }


def _print_ranking(sites: List[Dict[str, Any]], top: int = 15) -> None:
    print("\nSites par probabilité d'exposition (SMTP/clés) :", file=sys.stderr)
    if not sites:
        print("  (activez --validate pour classer les sites)", file=sys.stderr)
        return
    for s in sites[:top]:
        hits = (" — " + ", ".join(s["hits"])) if s["hits"] else ""
        print(f"  [{s['score']:>3}] {s['domain']}  ({s['live']}/{s['total']} live){hits}",
              file=sys.stderr)


def main() -> None:
    """Main entry point."""
    args = parse_args()

    if args.serve:
        import webapp
        webapp.serve(host=args.serve_host, port=args.serve_port)
        return

    if not args.output:
        print("erreur : -o/--output requis (ou utilisez --serve pour l'interface web)",
              file=sys.stderr)
        return

    settings = _settings_from_args(args)
    output_path = Path(args.output)

    # Chemin streaming NDJSON (threads) : on garde reprise + écriture au fil de l'eau.
    if args.validate and output_path.suffix == ".ndjson" and not args.async_mode:
        variations = build_url_list(settings)
        if args.resume and output_path.exists():
            done = _load_done_urls(output_path)
            variations = [u for u in variations if u not in done]
        results = _validate_stream_ndjson(variations, args)
        sites = ranking.site_scores(results) if args.rank_sites else []
        live = sum(1 for r in results.values() if r.get("valid"))
        print(f"Generated {len(variations)} URLs to {args.output} | {live} live")
        if args.rank_sites:
            _print_ranking(sites)
        return

    # Reprise pour les sorties non-streaming
    if args.resume and output_path.exists() and output_path.suffix in (".txt", ".ndjson"):
        done = _load_done_urls(output_path)
        settings["_resume_done"] = done

    out = run_pipeline(settings)
    variations = out["urls"]
    if settings.get("_resume_done"):
        variations = [u for u in variations if u not in settings["_resume_done"]]
    results = out["results"]

    if output_path.suffix == ".tsv":
        export_to_tsv(variations, args.output, results=results)
    elif output_path.suffix == ".json":
        export_to_json(variations, args.output, results=results)
    elif output_path.suffix == ".ndjson":
        export_to_ndjson(variations, args.output, results=results)
    elif output_path.suffix == ".html":
        export_to_html(variations, args.output, results=results)
    else:
        export_to_txt(variations, args.output)

    msg = f"Generated {len(variations)} URLs to {args.output}"
    if results:
        live = sum(1 for r in results.values() if r.get("valid"))
        msg += f" | {live} live"
    print(msg)
    if args.rank_sites:
        _print_ranking(out["sites"])


def _load_done_urls(output_path: Path) -> set:
    """Lit les URL déjà traitées dans une sortie .txt / .ndjson (pour --resume)."""
    done = set()
    try:
        with open(output_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                if output_path.suffix == ".ndjson":
                    try:
                        done.add(json.loads(line).get("url"))
                    except ValueError:
                        continue
                else:
                    done.add(line)
    except OSError:
        pass
    done.discard(None)
    return done


def _validate_stream_ndjson(variations: List[str], args) -> Dict[str, Any]:
    """Valide en flux et écrit chaque résultat NDJSON dès qu'il est prêt."""
    results: Dict[str, Any] = {}
    mode = "a" if (args.resume and Path(args.output).exists()) else "w"
    with open(args.output, mode, encoding="utf-8") as f:
        for res in validation.validate_urls_iter(
            variations,
            timeout=args.validate_timeout,
            threads=args.threads,
            delay=args.delay,
            user_agent=args.user_agent,
            verify_tls=not args.no_verify_tls,
            calibrate=not args.no_calibrate,
        ):
            results[res["url"]] = res
            f.write(json.dumps(_json_entry(res["url"], results)) + "\n")
            f.flush()
    return results


if __name__ == "__main__":
    main()
