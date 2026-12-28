"""
validation.py - Validation HTTP concurrente des URL générées.

Remplace la validation séquentielle naïve : pool de threads, User-Agent
configurable, timeout, limitation de débit (delay par requête), et scan
optionnel du corps des réponses pour détecter des secrets exposés.
"""

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Any

import requests

from detection import scan_text

DEFAULT_USER_AGENT = "url-generator/1.0 (+security-recon)"
# Taille max de corps scanné (évite de télécharger des Mo pour rien).
_MAX_BODY_BYTES = 1_000_000


def validate_url(
    url: str,
    timeout: int = 5,
    user_agent: str = DEFAULT_USER_AGENT,
    scan_secrets: bool = False,
    verify_tls: bool = True,
) -> Dict[str, Any]:
    """Valide une URL et, si demandé, scanne la réponse pour des secrets."""
    result: Dict[str, Any] = {
        "url": url,
        "status": "pending",
        "status_code": None,
        "elapsed_ms": None,
        "valid": False,
        "secrets": [],
    }
    headers = {"User-Agent": user_agent} if user_agent else {}
    try:
        response = requests.get(
            url,
            timeout=timeout,
            headers=headers,
            verify=verify_tls,
            allow_redirects=True,
        )
        result["status"] = "success"
        result["status_code"] = response.status_code
        result["elapsed_ms"] = int(response.elapsed.total_seconds() * 1000)
        result["valid"] = response.status_code < 400
        if scan_secrets:
            body = response.text[:_MAX_BODY_BYTES] if response.text else ""
            result["secrets"] = scan_text(body)
    except requests.exceptions.RequestException as e:
        result["status"] = "error"
        result["error"] = str(e)
    return result


def validate_urls(
    urls: List[str],
    timeout: int = 5,
    threads: int = 10,
    delay: float = 0.0,
    user_agent: str = DEFAULT_USER_AGENT,
    scan_secrets: bool = False,
    verify_tls: bool = True,
) -> Dict[str, Dict[str, Any]]:
    """
    Valide une liste d'URL en concurrence.

    Renvoie un dict {url -> résultat}. `delay` (secondes) est appliqué par
    worker avant chaque requête, ce qui lisse le débit.
    """
    results: Dict[str, Dict[str, Any]] = {}

    def worker(u: str) -> Dict[str, Any]:
        if delay > 0:
            time.sleep(delay)
        return validate_url(u, timeout, user_agent, scan_secrets, verify_tls)

    threads = max(1, threads)
    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(worker, u): u for u in urls}
        for future in as_completed(futures):
            res = future.result()
            results[res["url"]] = res
    return results
