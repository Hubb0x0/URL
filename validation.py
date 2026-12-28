"""
validation.py - Validation HTTP des URL générées.

- requests.Session par thread + pooling de connexions + retry/backoff
- scan du corps ET des en-têtes ET de la chaîne de redirection
- backend concurrent par threads (défaut) ou asynchrone (aiohttp, optionnel)

La vérification des secrets (verification.py) est appliquée séparément par
l'appelant, afin de rester indépendante du backend.
"""

import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Any

import requests
from requests.adapters import HTTPAdapter

try:
    from urllib3.util.retry import Retry
except ImportError:  # pragma: no cover
    Retry = None

from detection import scan_text

DEFAULT_USER_AGENT = "url-generator/1.0 (+security-recon)"
_MAX_BODY_BYTES = 1_000_000

_local = threading.local()


def _session(pool: int = 10, retries: int = 2) -> requests.Session:
    """Session par thread, avec pooling et retry/backoff."""
    sess = getattr(_local, "session", None)
    if sess is None:
        sess = requests.Session()
        kwargs = dict(pool_connections=pool, pool_maxsize=pool)
        if Retry is not None:
            kwargs["max_retries"] = Retry(
                total=retries,
                backoff_factor=0.3,
                status_forcelist=[429, 500, 502, 503, 504],
                allowed_methods=["GET"],
            )
        adapter = HTTPAdapter(**kwargs)
        sess.mount("http://", adapter)
        sess.mount("https://", adapter)
        _local.session = sess
    return sess


def _headers_text(headers) -> str:
    return "\n".join(f"{k}: {v}" for k, v in headers.items())


def validate_url(
    url: str,
    timeout: int = 5,
    user_agent: str = DEFAULT_USER_AGENT,
    scan_secrets: bool = False,
    verify_tls: bool = True,
    entropy: bool = False,
    min_confidence: str = "low",
    include_raw: bool = False,
    pool: int = 10,
    retries: int = 2,
) -> Dict[str, Any]:
    """Valide une URL ; scanne corps + en-têtes + redirections pour des secrets."""
    result: Dict[str, Any] = {
        "url": url,
        "status": "pending",
        "status_code": None,
        "elapsed_ms": None,
        "valid": False,
        "final_url": None,
        "redirected": False,
        "secrets": [],
    }
    headers = {"User-Agent": user_agent} if user_agent else {}
    try:
        resp = _session(pool, retries).get(
            url, timeout=timeout, headers=headers, verify=verify_tls, allow_redirects=True
        )
        result["status"] = "success"
        result["status_code"] = resp.status_code
        result["elapsed_ms"] = int(resp.elapsed.total_seconds() * 1000)
        result["valid"] = resp.status_code < 400
        result["final_url"] = resp.url
        result["redirected"] = len(resp.history) > 0
        if scan_secrets:
            parts = [_headers_text(resp.headers)]
            for h in resp.history:
                parts.append(_headers_text(h.headers))
            if resp.text:
                parts.append(resp.text[:_MAX_BODY_BYTES])
            result["secrets"] = scan_text(
                "\n".join(parts),
                entropy=entropy,
                min_confidence=min_confidence,
                include_raw=include_raw,
            )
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
    entropy: bool = False,
    min_confidence: str = "low",
    include_raw: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """Validation concurrente par threads. Renvoie {url -> résultat}."""
    import time

    results: Dict[str, Dict[str, Any]] = {}
    threads = max(1, threads)

    def worker(u: str) -> Dict[str, Any]:
        if delay > 0:
            time.sleep(delay)
        return validate_url(
            u, timeout, user_agent, scan_secrets, verify_tls,
            entropy, min_confidence, include_raw, pool=threads,
        )

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(worker, u): u for u in urls}
        for future in as_completed(futures):
            res = future.result()
            results[res["url"]] = res
    return results


def validate_urls_iter(
    urls: List[str],
    timeout: int = 5,
    threads: int = 10,
    delay: float = 0.0,
    user_agent: str = DEFAULT_USER_AGENT,
    scan_secrets: bool = False,
    verify_tls: bool = True,
    entropy: bool = False,
    min_confidence: str = "low",
    include_raw: bool = False,
):
    """Comme validate_urls mais yield chaque résultat dès qu'il est prêt (streaming)."""
    import time

    threads = max(1, threads)

    def worker(u: str) -> Dict[str, Any]:
        if delay > 0:
            time.sleep(delay)
        return validate_url(
            u, timeout, user_agent, scan_secrets, verify_tls,
            entropy, min_confidence, include_raw, pool=threads,
        )

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(worker, u): u for u in urls}
        for future in as_completed(futures):
            yield future.result()


def async_available() -> bool:
    try:
        import aiohttp  # noqa: F401
        return True
    except ImportError:
        return False


def validate_urls_async(
    urls: List[str],
    timeout: int = 5,
    concurrency: int = 100,
    user_agent: str = DEFAULT_USER_AGENT,
    scan_secrets: bool = False,
    verify_tls: bool = True,
    entropy: bool = False,
    min_confidence: str = "low",
    include_raw: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """Validation asynchrone (aiohttp) : passe à l'échelle de milliers d'URL."""
    import asyncio
    import aiohttp

    results: Dict[str, Dict[str, Any]] = {}

    async def fetch(session, sem, url):
        result = {
            "url": url, "status": "pending", "status_code": None,
            "elapsed_ms": None, "valid": False, "final_url": None,
            "redirected": False, "secrets": [],
        }
        async with sem:
            try:
                async with session.get(
                    url, timeout=aiohttp.ClientTimeout(total=timeout),
                    ssl=verify_tls, allow_redirects=True,
                ) as resp:
                    body = (await resp.text(errors="ignore"))[:_MAX_BODY_BYTES]
                    result["status"] = "success"
                    result["status_code"] = resp.status
                    result["valid"] = resp.status < 400
                    result["final_url"] = str(resp.url)
                    result["redirected"] = len(resp.history) > 0
                    if scan_secrets:
                        parts = [_headers_text(resp.headers)]
                        for h in resp.history:
                            parts.append(_headers_text(h.headers))
                        parts.append(body)
                        result["secrets"] = scan_text(
                            "\n".join(parts), entropy=entropy,
                            min_confidence=min_confidence, include_raw=include_raw,
                        )
            except Exception as e:  # réseau/timeout/décodage
                result["status"] = "error"
                result["error"] = str(e)
        return result

    async def run():
        sem = asyncio.Semaphore(concurrency)
        headers = {"User-Agent": user_agent} if user_agent else {}
        async with aiohttp.ClientSession(headers=headers) as session:
            tasks = [fetch(session, sem, u) for u in urls]
            for coro in asyncio.as_completed(tasks):
                res = await coro
                results[res["url"]] = res

    asyncio.run(run())
    return results
