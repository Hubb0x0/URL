"""
from_tranco.py - Fetch and filter Tranco Top 1M lists.

Supports region and category filtering, and rank-based selection.
"""

import requests
from typing import List, Optional


def fetch_tranco_list(
    region: Optional[List[str]] = None,
    category: Optional[List[str]] = None,
    rank_max: int = 100000,
) -> List[str]:
    """Fetch Tranco domains, optionally filtered by region and category."""
    # Fetch the latest Tranco list
    try:
        resp = requests.get("https://tranco-list.eu/api/v1/lists/latest")
        list_id = resp.json().get("id")
    except Exception:
        list_id = "3VX9Q"

    # Fetch domains for the list
    try:
        resp = requests.get(f"https://tranco-list.eu/api/v1/lists/{list_id}/domains?rank_max={rank_max}")
        domains = [item["domain"] for item in resp.json()]
    except Exception:
        domains = []

    # Apply region and category filters if provided
    if region or category:
        domains = filter_tranco_by_region_category(domains, region, category)

    return [f"https://{domain}" for domain in domains]


def filter_tranco_by_region_category(
    domains: List[str],
    regions: Optional[List[str]] = None,
    categories: Optional[List[str]] = None,
) -> List[str]:
    """Filter Tranco domains by region and category."""
    filtered = domains

    # Region filtering (example: US, EU, FR)
    if regions:
        region_domains = []
        for region in regions:
            try:
                resp = requests.get(f"https://tranco-list.eu/api/v1/lists/latest?region={region}")
                region_list = [item["domain"] for item in resp.json()]
                region_domains.extend(region_list)
            except Exception:
                pass
        region_set = set(region_domains)
        filtered = [d for d in filtered if d in region_set]

    # Category filtering (example: ecommerce, social, finance)
    if categories:
        category_domains = []
        for cat in categories:
            try:
                resp = requests.get(f"https://tranco-list.eu/api/v1/lists/latest?category={cat}")
                cat_list = [item["domain"] for item in resp.json()]
                category_domains.extend(cat_list)
            except Exception:
                pass
        category_set = set(category_domains)
        filtered = [d for d in filtered if d in category_set]

    return filtered
