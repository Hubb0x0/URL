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

    return parser.parse_args()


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


def calculate_criticality(url: str) -> int:
    """Calculate criticality score (0–100) for a URL."""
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


def validate_url(url: str, timeout: int = 5) -> Dict[str, Any]:
    """Perform active HTTP validation on a URL."""
    result = {
        "url": url,
        "status": "pending",
        "status_code": None,
        "elapsed_ms": None,
        "valid": False,
    }
    try:
        response = requests.get(url, timeout=timeout)
        result["status"] = "success"
        result["status_code"] = response.status_code
        result["elapsed_ms"] = int(response.elapsed.total_seconds() * 1000)
        result["valid"] = response.status_code < 400
    except requests.exceptions.RequestException as e:
        result["status"] = "error"
        result["error"] = str(e)
    return result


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


def fetch_common_crawl_urls(
    domain: str, date: str = "latest"
) -> List[str]:
    """Fetch discovered URLs from Common Crawl Index API."""
    if date == "latest":
        # Fetch latest snapshot
        try:
            resp = requests.get(
                "https://index.commoncrawl.org/collinfo.json"
            )
            snapshots = resp.json()
            date = snapshots[0]["id"]
        except Exception:
            date = "2023-20"

    api_url = f"https://index.commoncrawl.org/CC-MAIN-{date}-index?url={domain}*&output=json"
    urls = []
    try:
        resp = requests.get(api_url)
        for line in resp.text.strip().split("\n"):
            if line:
                data = json.loads(line)
                url = data.get("url", "")
                if url:
                    urls.append(url)
    except Exception:
        pass
    return urls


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
        ext_variations = generate_extension_variations(urls)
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


def export_to_tsv(variations: List[str], output_path: str) -> None:
    """Export variations to a TSV file with metadata."""
    with open(output_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, delimiter="\t")
        writer.writerow(["URL", "Type", "Source"])
        for url in variations:
            url_type = "base"
            if "/api" in url or "/v1" in url or "/v2" in url:
                url_type = "api"
            elif "/smtp" in url:
                url_type = "smtp"
            elif "/graphql" in url:
                url_type = "graphql"
            elif "/sitemap" in url:
                url_type = "sitemap"
            elif "/robots" in url:
                url_type = "robots"
            elif any(ext in url for ext in [".json", ".xml", ".csv"]):
                url_type = "extension"
            elif any(key in url for key in ["key=", "token=", "auth="]):
                url_type = "key-exposed"
            writer.writerow([url, url_type, "generate_urls"])


def export_to_json(variations: List[str], output_path: str) -> None:
    """Export variations to a JSON file."""
    data = [
        {
            "url": url,
            "criticality": calculate_criticality(url),
        }
        for url in variations
    ]
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def export_to_ndjson(variations: List[str], output_path: str) -> None:
    """Export variations to an NDJSON file."""
    with open(output_path, "w", encoding="utf-8") as f:
        for url in variations:
            f.write(
                json.dumps(
                    {
                        "url": url,
                        "criticality": calculate_criticality(url),
                    }
                )
                + "\n"
            )


def export_to_html(
    variations: List[str], output_path: str, validate: bool = False
) -> None:
    """Export variations to an HTML report."""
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
        .critical { color: #d9534f; }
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
        <div>Validation Status: {{ validation_status }}</div>
    </div>
    <table>
        <thead>
            <tr>
                <th>URL</th>
                <th>Criticality</th>
                <th>Status</th>
            </tr>
        </thead>
        <tbody>
            {% for item in items %}
            <tr class="{% if item.criticality >= 70 %}critical{% elif item.criticality >= 50 %}high{% elif item.criticality >= 30 %}medium{% else %}low{% endif %}">
                <td>{{ item.url }}</td>
                <td>{{ item.criticality }}</td>
                <td>{{ item.status or 'N/A' }}</td>
            </tr>
            {% endfor %}
        </tbody>
    </table>
</body>
</html>
"""
    )

    items = [
        {
            "url": url,
            "criticality": calculate_criticality(url),
            "status": "OK",
        }
        for url in variations
    ]

    if validate:
        for item in items:
            result = validate_url(item["url"])
            item["status"] = result["status"]

    html = template.render(
        total=len(items),
        avg_criticality=int(
            sum(item["criticality"] for item in items) / len(items)
        )
        if items
        else 0,
        validation_status="Enabled" if validate else "Disabled",
        items=items,
    )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)


def main() -> None:
    """Main entry point."""
    args = parse_args()

    # Read input URLs
    urls = read_urls(args.input)

    # Optionally fetch from Common Crawl
    if args.common_crawl and args.cc_domain:
        cc_urls = fetch_common_crawl_urls(
            args.cc_domain, date=args.cc_date
        )
        urls.extend(cc_urls)

    # Generate variations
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
        custom_paths=args.paths_list,
        custom_keys=args.keys_list,
        custom_patterns=args.patterns_list,
        patterns_config=args.patterns_config,
    )

    # Apply filtering
    if args.filter_type:
        variations = filter_variations(variations, args.filter_type)

    # Apply deduplication
    if args.deduplicate:
        variations = deduplicate_urls(variations)

    # Export results
    output_path = Path(args.output)
    if output_path.suffix == ".tsv":
        export_to_tsv(variations, args.output)
    elif output_path.suffix == ".json":
        export_to_json(variations, args.output)
    elif output_path.suffix == ".ndjson":
        export_to_ndjson(variations, args.output)
    elif output_path.suffix == ".html":
        export_to_html(
            variations, args.output, validate=args.validate
        )
    else:
        export_to_txt(variations, args.output)

    print(f"Generated {len(variations)} URLs to {args.output}")


if __name__ == "__main__":
    main()
