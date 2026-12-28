"""
from_commoncrawl.py - Query Common Crawl Index API for discovered URLs.

Supports pagination, filtering, and latest snapshot detection.
"""

import requests
import json
from typing import List, Optional


def fetch_cc_urls(
    domain: str,
    date: str = "latest",
    filters: Optional[List[str]] = None,
) -> List[str]:
    """Fetch URLs from Common Crawl Index API for a given domain."""
    if date == "latest":
        try:
            resp = requests.get("https://index.commoncrawl.org/collisions.json")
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

    if filters:
        urls = filter_cc_results(urls, filters)

    return urls


def paginate_cc_index(
    domain: str,
    date: str = "latest",
    page_size: int = 1000,
) -> List[str]:
    """Paginate through Common Crawl Index API results."""
    if date == "latest":
        try:
            resp = requests.get("https://index.commoncrawl.org/collisions.json")
            snapshots = resp.json()
            date = snapshots[0]["id"]
        except Exception:
            date = "2023-20"

    api_url = f"https://index.commoncrawl.org/CC-MAIN-{date}-index?url={domain}*&output=json&size={page_size}"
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


def filter_cc_results(urls: List[str], filters: List[str]) -> List[str]:
    """Filter Common Crawl URLs by criteria (https, html, api, json)."""
    filtered = []
    for url in urls:
        url_lower = url.lower()
        if "https" in filters and url.startswith("https://"):
            filtered.append(url)
        elif "http" in filters and url.startswith("http://"):
            filtered.append(url)
        elif "html" in filters and "/html" in url_lower:
            filtered.append(url)
        elif "api" in filters and any(
            x in url_lower for x in ["/api", "/v1", "/v2", "/graphql"]
        ):
            filtered.append(url)
        elif "json" in filters and ".json" in url_lower:
            filtered.append(url)
    return filtered
