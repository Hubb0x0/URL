"""
validation.py - Vérification de vivacité (liveness) des URL générées.

But : filtrer/annoter la liste produite par le générateur. La DÉTECTION de
secrets n'est PAS ici : c'est le rôle de clearkey. On garde un check HTTP
concurrent, robuste et rapide.

Fiabilité (anti faux positifs) :
- calibration « soft-404 » par domaine : on sonde un chemin bidon au hasard pour
  capturer la réponse PAR DÉFAUT du site (code + taille + type). Un chemin n'est
  un « vrai hit » (real_hit) que si sa réponse DIFFÈRE nettement de cette
  référence — ce qui tue les 200 des sites catch-all / SPA.
- signal de type de contenu : une réponse non-HTML là où le défaut est de l'HTML
  est un fort indice de fichier réel (un vrai .env est text/plain, pas text/html).

- requests.Session par thread + pooling + retry/backoff
- backends : threads (défaut), streaming (générateur), ou async (aiohttp optionnel)
"""

import threading
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Any, Optional
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter

try:
    from urllib3.util.retry import Retry
except ImportError:  # pragma: no cover
    Retry = None

DEFAULT_USER_AGENT = "url-generator/1.0 (+recon)"
_MAX_BODY_BYTES = 2_000_000

_local = threading.local()

# Cache des réponses « par défaut » (soft-404) par origine : origin -> meta|None.
_baselines: Dict[str, Optional[Dict[str, Any]]] = {}
_bl_lock = threading.Lock()


def clear_baselines() -> None:
    """Vide le cache des baselines (à appeler au début d'un nouveau run)."""
    with _bl_lock:
        _baselines.clear()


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
                allowed_methods=["GET", "HEAD"],
            )
        adapter = HTTPAdapter(**kwargs)
        sess.mount("http://", adapter)
        sess.mount("https://", adapter)
        _local.session = sess
    return sess


def _origin(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def _ctype(headers) -> str:
    return (headers.get("Content-Type") or "").split(";")[0].strip().lower()


def _is_html(ctype: str) -> bool:
    return "html" in ctype


def _meta(status: int, body_len: int, ctype: str) -> Dict[str, Any]:
    return {"status": status, "length": body_len, "ctype": ctype}


def _differs(meta: Dict[str, Any], baseline: Optional[Dict[str, Any]]) -> bool:
    """Un hit est-il « vrai » (distinct de la réponse par défaut du site) ?"""
    if meta["status"] >= 400:
        return False
    if baseline is None:
        # Pas de calibration : on retombe sur le comportement simple.
        return meta["status"] < 400
    if meta["status"] != baseline["status"]:
        return True
    # HTML par défaut mais réponse non-HTML (ou l'inverse) => contenu distinct.
    if _is_html(baseline["ctype"]) != _is_html(meta["ctype"]):
        return True
    b = baseline["length"]
    if abs(meta["length"] - b) > max(512, int(0.25 * b)):
        return True
    return False


def _get_baseline(origin, timeout, user_agent, verify_tls, pool) -> Optional[Dict[str, Any]]:
    """Calibre (une fois par origine) la réponse par défaut via un chemin bidon."""
    with _bl_lock:
        if origin in _baselines:
            return _baselines[origin]
    base = None
    try:
        rnd = f"{origin}/{uuid.uuid4().hex}-calib.html"
        headers = {"User-Agent": user_agent} if user_agent else {}
        resp = _session(pool).get(
            rnd, timeout=timeout, headers=headers, verify=verify_tls, allow_redirects=True
        )
        base = _meta(resp.status_code, len(resp.content or b""), _ctype(resp.headers))
    except requests.exceptions.RequestException:
        base = None
    with _bl_lock:
        _baselines[origin] = base
    return base


def validate_url(
    url: str,
    timeout: int = 5,
    user_agent: str = DEFAULT_USER_AGENT,
    verify_tls: bool = True,
    method: str = "GET",
    pool: int = 10,
    retries: int = 2,
    baseline: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Vérifie qu'une URL répond ; renvoie statut, type, URL finale, real_hit."""
    result: Dict[str, Any] = {
        "url": url,
        "status": "pending",
        "status_code": None,
        "elapsed_ms": None,
        "valid": False,
        "real_hit": False,
        "content_type": None,
        "final_url": None,
        "redirected": False,
    }
    headers = {"User-Agent": user_agent} if user_agent else {}
    try:
        resp = _session(pool, retries).request(
            method, url, timeout=timeout, headers=headers,
            verify=verify_tls, allow_redirects=True,
        )
        ctype = _ctype(resp.headers)
        meta = _meta(resp.status_code, len(resp.content or b""), ctype)
        result["status"] = "success"
        result["status_code"] = resp.status_code
        result["elapsed_ms"] = int(resp.elapsed.total_seconds() * 1000)
        result["valid"] = resp.status_code < 400
        result["content_type"] = ctype
        result["final_url"] = resp.url
        result["redirected"] = len(resp.history) > 0
        result["real_hit"] = _differs(meta, baseline)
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
    verify_tls: bool = True,
    calibrate: bool = True,
) -> Dict[str, Dict[str, Any]]:
    """Validation concurrente par threads. Renvoie {url -> résultat}."""
    return {r["url"]: r for r in validate_urls_iter(
        urls, timeout=timeout, threads=threads, delay=delay,
        user_agent=user_agent, verify_tls=verify_tls, calibrate=calibrate,
    )}


def validate_urls_iter(
    urls: List[str],
    timeout: int = 5,
    threads: int = 10,
    delay: float = 0.0,
    user_agent: str = DEFAULT_USER_AGENT,
    verify_tls: bool = True,
    calibrate: bool = True,
):
    """Comme validate_urls mais yield chaque résultat dès qu'il est prêt (streaming)."""
    import time

    threads = max(1, threads)
    clear_baselines()

    def worker(u: str) -> Dict[str, Any]:
        if delay > 0:
            time.sleep(delay)
        base = (_get_baseline(_origin(u), timeout, user_agent, verify_tls, threads)
                if calibrate else None)
        return validate_url(u, timeout, user_agent, verify_tls, pool=threads, baseline=base)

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
    verify_tls: bool = True,
    calibrate: bool = True,
    on_progress=None,
) -> Dict[str, Dict[str, Any]]:
    """Validation asynchrone (aiohttp) : passe à l'échelle de milliers d'URL."""
    import asyncio
    import aiohttp

    clear_baselines()
    results: Dict[str, Dict[str, Any]] = {}

    # Calibration des origines uniques en amont (threads), peu nombreuses.
    if calibrate:
        origins = sorted({_origin(u) for u in urls})
        if origins:
            with ThreadPoolExecutor(max_workers=min(len(origins), 20)) as ex:
                list(ex.map(
                    lambda o: _get_baseline(o, timeout, user_agent, verify_tls, 10),
                    origins,
                ))

    async def fetch(session, sem, url):
        result = {
            "url": url, "status": "pending", "status_code": None,
            "elapsed_ms": None, "valid": False, "real_hit": False,
            "content_type": None, "final_url": None, "redirected": False,
        }
        async with sem:
            try:
                async with session.get(
                    url, timeout=aiohttp.ClientTimeout(total=timeout),
                    ssl=verify_tls, allow_redirects=True,
                ) as resp:
                    body = await resp.read()
                    ctype = _ctype(resp.headers)
                    meta = _meta(resp.status, len(body[:_MAX_BODY_BYTES]), ctype)
                    result["status"] = "success"
                    result["status_code"] = resp.status
                    result["valid"] = resp.status < 400
                    result["content_type"] = ctype
                    result["final_url"] = str(resp.url)
                    result["redirected"] = len(resp.history) > 0
                    with _bl_lock:
                        base = _baselines.get(_origin(url)) if calibrate else None
                    result["real_hit"] = _differs(meta, base)
            except Exception as e:
                result["status"] = "error"
                result["error"] = str(e)
        return result

    async def run():
        sem = asyncio.Semaphore(concurrency)
        headers = {"User-Agent": user_agent} if user_agent else {}
        async with aiohttp.ClientSession(headers=headers) as session:
            tasks = [fetch(session, sem, u) for u in urls]
            done = 0
            for coro in asyncio.as_completed(tasks):
                res = await coro
                results[res["url"]] = res
                done += 1
                if on_progress:
                    try:
                        on_progress(done)
                    except Exception:
                        pass

    asyncio.run(run())
    return results
