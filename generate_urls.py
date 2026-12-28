#!/usr/bin/env python3
"""
generate_urls.py - CLI tool to generate URL variations from inputs.

Supports parsing .txt files, generating paths, keys, patterns, and extensions,
and exporting results to .txt or TSV files.
"""

import argparse
import csv
import os
import sys
from pathlib import Path
from typing import List, Set, Tuple

from generators import from_paths, from_keys, from_patterns, extensions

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
        help="Output file path (.txt or .tsv)",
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


def generate_all_variations(
    urls: List[str],
    paths: bool = False,
    keys: bool = False,
    patterns: bool = False,
    smtp: bool = False,
    depth: int = DEFAULT_DEPTH,
    api_key: bool = False,
    extended: bool = False,
    custom_paths: List[str] = None,
    custom_keys: List[str] = None,
    custom_patterns: List[str] = None,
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
            urls, patterns=custom_patterns
        )
        all_variations.update(pattern_variations)

    if smtp or extended:
        smtp_variations = generate_smtp_variations(urls)
        all_variations.update(smtp_variations)

    if api_key or extended:
        api_key_variations = generate_api_key_variations(urls)
        all_variations.update(api_key_variations)

    ext_variations = generate_extension_variations(urls)
    all_variations.update(ext_variations)

    return sorted(list(all_variations))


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


def main() -> None:
    """Main entry point."""
    args = parse_args()

    # Read input URLs
    urls = read_urls(args.input)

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
        custom_paths=args.paths_list,
        custom_keys=args.keys_list,
        custom_patterns=args.patterns_list,
    )

    # Export results
    output_path = Path(args.output)
    if output_path.suffix == ".tsv":
        export_to_tsv(variations, args.output)
    else:
        export_to_txt(variations, args.output)

    print(f"Generated {len(variations)} URLs to {args.output}")


if __name__ == "__main__":
    main()
