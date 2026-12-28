"""
enrichment.py - Enrich URLs with criticality scores and source metadata.

Supports dynamic scoring based on path, keys, exposure, and extensions.
"""

from typing import List, Dict, Any
from urllib.parse import urlparse


def calculate_enriched_criticality(url: str) -> int:
    """Calculate enriched criticality score (0–100) for a URL."""
    score = 0
    url_lower = url.lower()
    parsed = urlparse(url)

    # Base criticality from path and query parameters
    if "/admin" in url_lower:
        score += 20
    if "/api" in url_lower or "/v1" in url_lower or "/v2" in url_lower:
        score += 15
    if "/auth" in url_lower or "/login" in url_lower:
        score += 12
    if "/graphql" in url_lower:
        score += 10
    if "/smtp" in url_lower:
        score += 8

    # Query parameter-based scoring
    if any(key in parsed.query for key in ["key", "token", "auth", "secret"]):
        score += 10

    # Extension-based scoring
    if any(ext in url_lower for ext in [".json", ".yaml", ".yml"]):
        score += 5

    # Cap at 100
    return min(score, 100)


def tag_source_metadata(url: str) -> str:
    """Tag a URL with its likely source (Tranco, Common Crawl, Katana, etc.)."""
    url_lower = url.lower()

    if "tranco" in url_lower or any(
        domain in url_lower for domain in ["google.com", "amazon.com", "facebook.com"]
    ):
        return "tranco"
    elif "commoncrawl" in url_lower or "common-crawl" in url_lower:
        return "commoncrawl"
    elif "katana" in url_lower:
        return "katana"
    elif "/api" in url_lower or "/v1" in url_lower or "/v2" in url_lower:
        return "api"
    elif "/smtp" in url_lower:
        return "smtp"
    elif "/admin" in url_lower:
        return "admin"
    elif any(ext in url_lower for ext in [".json", ".xml", ".yaml"]):
        return "extension"
    elif any(key in url_lower for key in ["key=", "token=", "auth="]):
        return "key-exposed"
    else:
        return "base"


def enrich_urls(urls: List[str]) -> List[Dict[str, Any]]:
    """Enrich a list of URLs with criticality and source metadata."""
    enriched = []
    for url in urls:
        enriched.append(
            {
                "url": url,
                "criticality": calculate_enriched_criticality(url),
                "source": tag_source_metadata(url),
            }
        )
    return enriched
