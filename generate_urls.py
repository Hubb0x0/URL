#!/usr/bin/env python3
"""
generate_urls.py - CLI tool to generate URL variations from inputs.

Supports parsing .txt files, generating paths, keys, patterns, and extensions,
and exporting results to .txt, TSV, JSON, NDJSON, or HTML files.
"""

import argparse
import csv
import json
from pathlib import Path
from typing import List, Set, Dict, Any
from urllib.parse import urlparse

import requests
from jinja2 import Template

import detection
import discovery
import validation
import verification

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

DEFAULT_DEPTH = 2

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
        required=True,
        help="Input file containing URLs (one per line, supports comments with #)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=str,
        required=True,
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
        help="YAML/JSON config: paths, patterns, keys, extensions, secret_patterns, secret_weights",
    )

    # --- Validation / scan de secrets ---
    parser.add_argument(
        "--scan-secrets",
        action="store_true",
        help="During validation, scan response bodies for exposed secrets (implies --validate)",
    )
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
        "--entropy",
        action="store_true",
        help="Also flag high-entropy strings (catches secrets with no known format)",
    )
    parser.add_argument(
        "--min-confidence",
        type=str,
        choices=["low", "medium", "high"],
        default="low",
        help="Minimum confidence for reported secrets (default: low)",
    )
    parser.add_argument(
        "--verify-secrets",
        action="store_true",
        help="Verify found secrets against provider identity APIs (sends the secret; authorized assets only)",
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
        default=100,
        help="Max concurrent requests for the async backend (default: 100)",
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
        "--resume",
        action="store_true",
        help="Skip URLs already present in the existing output file (.txt/.ndjson)",
    )

    return parser.parse_args()


def load_config(config_path: str) -> Dict[str, Any]:
    """Load a broad YAML/JSON config (paths, patterns, keys, secret_patterns, ...)."""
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


def generate_path_variations(
    urls: List[str], depth: int = DEFAULT_DEPTH, paths: List[str] = None
) -> List[str]:
    """Generate path variations for each URL."""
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
        for ext in extensions_list:
            variations.append(f"{base}{ext}")
            variations.append(f"{base}?ext={ext}")
            variations.append(f"{base}?format={ext.lstrip('.')}")
    return variations


def calculate_criticality(url: str, secrets: List[Dict[str, Any]] = None) -> int:
    """Calculate criticality score (0–100) for a URL.

    If `secrets` (confirmed live findings) are provided, they dominate the score.
    """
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

    # Confirmed secrets dominate (from active validation scan).
    if secrets:
        score += detection.secret_score(secrets)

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
        pattern_variations = generate_pattern_variations(
            urls, patterns=custom_patterns or load_patterns_config(patterns_config)
        )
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


def _clean_secrets(secrets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Strip internal keys (e.g. _raw) so a raw secret is never exported."""
    return [
        {k: v for k, v in s.items() if not k.startswith("_")}
        for s in (secrets or [])
    ]


def export_to_tsv(
    variations: List[str], output_path: str, results: Dict[str, Any] = None
) -> None:
    """Export variations to a TSV file with metadata."""
    with open(output_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, delimiter="\t")
        writer.writerow(
            ["URL", "Type", "Criticality", "Status", "Secrets", "Source"]
        )
        for url in variations:
            r = _result_for(results, url)
            secrets = r.get("secrets", [])
            writer.writerow(
                [
                    url,
                    _classify(url),
                    calculate_criticality(url, secrets),
                    r.get("status_code") or r.get("status") or "N/A",
                    len(secrets),
                    "generate_urls",
                ]
            )


def _json_entry(url: str, results: Dict[str, Any]) -> Dict[str, Any]:
    r = _result_for(results, url)
    secrets = r.get("secrets", [])
    entry = {"url": url, "criticality": calculate_criticality(url, secrets)}
    if r:
        entry["status_code"] = r.get("status_code")
        entry["valid"] = r.get("valid")
        if r.get("redirected"):
            entry["final_url"] = r.get("final_url")
        entry["secrets"] = _clean_secrets(secrets)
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
    """Export variations to an HTML report (with validation/secret findings)."""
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
        .secret { color: #d9534f; font-family: monospace; }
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
        <div>URLs with exposed secrets: {{ secret_count }}</div>
    </div>
    <table>
        <thead>
            <tr>
                <th>URL</th>
                <th>Criticality</th>
                <th>Status</th>
                <th>Secrets</th>
            </tr>
        </thead>
        <tbody>
            {% for item in items %}
            <tr class="{% if item.criticality >= 70 %}critical{% elif item.criticality >= 50 %}high{% elif item.criticality >= 30 %}medium{% else %}low{% endif %}">
                <td>{{ item.url }}</td>
                <td>{{ item.criticality }}</td>
                <td>{{ item.status }}</td>
                <td class="secret">
                    {%- for s in item.secrets -%}
                    {{ s.type }} ({{ s.sample }}{% if s.verified %}, {{ s.verified }}{% endif %}){% if not loop.last %}, {% endif %}
                    {%- endfor -%}
                </td>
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
        secrets = r.get("secrets", [])
        items.append(
            {
                "url": url,
                "criticality": calculate_criticality(url, secrets),
                "status": r.get("status_code") or r.get("status") or "N/A",
                "secrets": _clean_secrets(secrets),
            }
        )

    secret_count = sum(1 for it in items if it["secrets"])
    html = template.render(
        total=len(items),
        avg_criticality=int(
            sum(it["criticality"] for it in items) / len(items)
        )
        if items
        else 0,
        validation_status="Enabled" if validated else "Disabled",
        secret_count=secret_count,
        items=items,
    )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)


def _domains_for_discovery(args, urls: List[str]) -> List[str]:
    """Domains to query against archive indexes (explicit --cc-domain or seeds)."""
    if args.cc_domain:
        return [args.cc_domain]
    domains = []
    for u in urls:
        netloc = urlparse(u).netloc
        if netloc and netloc not in domains:
            domains.append(netloc)
    return domains


def main() -> None:
    """Main entry point."""
    args = parse_args()

    # Optional external config (paths / patterns / keys / extensions / secrets).
    custom_paths = args.paths_list
    custom_keys = args.keys_list
    custom_patterns = args.patterns_list
    custom_extensions = None
    if args.config:
        cfg = load_config(args.config)
        custom_paths = custom_paths or cfg.get("paths")
        custom_keys = custom_keys or cfg.get("keys")
        custom_patterns = custom_patterns or cfg.get("patterns")
        custom_extensions = cfg.get("extensions")
        if cfg.get("secret_patterns"):
            detection.add_patterns(
                cfg.get("secret_patterns"), cfg.get("secret_weights")
            )

    # Wordlist overrides path sources.
    if args.wordlist:
        custom_paths = discovery.load_wordlist(args.wordlist)

    # Read input URLs
    urls = read_urls(args.input)

    # --- Découverte réelle (robots, sitemap, JS, archives) ---
    discovered: List[str] = []
    ua = args.user_agent
    if args.discover or args.extract_js or args.crawl:
        for base in list(urls):
            if args.discover:
                paths, sitemaps = discovery.fetch_robots_paths(base, user_agent=ua)
                discovered.extend(paths)
                for sm in sitemaps:
                    discovered.extend(
                        discovery.fetch_sitemap_urls(sm, user_agent=ua)
                    )
                discovered.extend(
                    discovery.fetch_sitemap_urls(
                        base.rstrip("/") + "/sitemap.xml", user_agent=ua
                    )
                )
            if args.extract_js:
                discovered.extend(discovery.extract_js_endpoints(base, user_agent=ua))
            if args.crawl:
                discovered.extend(
                    discovery.crawl(
                        base,
                        max_depth=args.crawl_depth,
                        max_pages=args.max_pages,
                        user_agent=ua,
                    )
                )

    if args.common_crawl or args.wayback:
        for domain in _domains_for_discovery(args, urls):
            if args.common_crawl:
                discovered.extend(
                    discovery.fetch_common_crawl_urls(
                        domain, date=args.cc_date, user_agent=ua
                    )
                )
            if args.wayback:
                discovered.extend(
                    discovery.fetch_wayback_urls(domain, user_agent=ua)
                )

    # Generate variations from the seed URLs.
    variations = generate_all_variations(
        urls,
        paths=args.paths,
        keys=args.keys,
        patterns=args.patterns,
        smtp=args.smtp,
        depth=args.depth,
        api_key=args.api_key,
        extended=args.extended,
        extensions=args.extensions,
        custom_paths=custom_paths,
        custom_keys=custom_keys,
        custom_patterns=custom_patterns,
        custom_extensions=custom_extensions,
        patterns_config=args.patterns_config,
    )

    # Merge discovered real URLs in as-is.
    if discovered:
        variations = sorted(set(variations) | set(discovered))

    # Apply filtering
    if args.filter_type:
        variations = filter_variations(variations, args.filter_type)

    # Apply deduplication
    if args.deduplicate:
        variations = deduplicate_urls(variations)

    output_path = Path(args.output)

    # --- Reprise : ignore les URL déjà présentes dans la sortie existante ---
    if args.resume and output_path.exists() and output_path.suffix in (".txt", ".ndjson"):
        done = _load_done_urls(output_path)
        if done:
            variations = [u for u in variations if u not in done]

    # --- Validation active / scan de secrets ---
    results = None
    do_validate = args.validate or args.scan_secrets
    # Le secret brut n'est récupéré que si l'on vérifie (jamais exporté).
    include_raw = args.scan_secrets and args.verify_secrets

    # Cas streaming : NDJSON + backend threads -> on écrit au fil de l'eau.
    streamed = False
    if do_validate and output_path.suffix == ".ndjson" and not args.async_mode:
        results = _validate_stream_ndjson(variations, args, include_raw)
        streamed = True
    elif do_validate and args.async_mode:
        if validation.async_available():
            results = validation.validate_urls_async(
                variations,
                timeout=args.validate_timeout,
                concurrency=args.async_concurrency,
                user_agent=args.user_agent,
                scan_secrets=args.scan_secrets,
                verify_tls=not args.no_verify_tls,
                entropy=args.entropy,
                min_confidence=args.min_confidence,
                include_raw=include_raw,
            )
        else:
            print("aiohttp absent : bascule sur le backend threads.")
            args.async_mode = False
    if do_validate and results is None:
        results = validation.validate_urls(
            variations,
            timeout=args.validate_timeout,
            threads=args.threads,
            delay=args.delay,
            user_agent=args.user_agent,
            scan_secrets=args.scan_secrets,
            verify_tls=not args.no_verify_tls,
            entropy=args.entropy,
            min_confidence=args.min_confidence,
            include_raw=include_raw,
        )

    # --- Vérification des secrets (lecture seule, autorisée explicitement) ---
    verified_valid = 0
    if results and args.verify_secrets:
        for r in results.values():
            if r.get("secrets"):
                verified_valid += verification.verify_findings(
                    r["secrets"], timeout=args.validate_timeout
                )

    # Export results (sauf si déjà streamé en NDJSON)
    if not streamed:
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
    if results and args.scan_secrets:
        n_secrets = sum(1 for r in results.values() if r.get("secrets"))
        msg += f" | {n_secrets} URL(s) with exposed secrets"
        if args.verify_secrets:
            msg += f" | {verified_valid} verified live"
    print(msg)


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


def _validate_stream_ndjson(
    variations: List[str], args, include_raw: bool
) -> Dict[str, Any]:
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
            scan_secrets=args.scan_secrets,
            verify_tls=not args.no_verify_tls,
            entropy=args.entropy,
            min_confidence=args.min_confidence,
            include_raw=include_raw,
        ):
            results[res["url"]] = res
            if args.verify_secrets and res.get("secrets"):
                verification.verify_findings(
                    res["secrets"], timeout=args.validate_timeout
                )
            entry = _json_entry(res["url"], results)
            f.write(json.dumps(entry) + "\n")
            f.flush()
    return results


if __name__ == "__main__":
    main()
