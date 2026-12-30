"""
activescan.py - Capacites de scan ACTIF, strictement cadrees sur le perimetre.

Deux fonctions, toutes deux limitees aux cibles AUTORISEES par l'appelant :

  - dns_bruteforce : pour chaque apex AUTORISE (les apex declares comme cibles,
    cf. ``scope_apexes`` du pipeline), teste des labels de sous-domaines issus
    d'une wordlist par resolution DNS, et ne garde que ceux qui RESOLVENT.
    Renvoie des URL ``https://<label>.<apex>``. Un label qui ne resout pas est
    jete : aucune requete HTTP n'est faite ici, seulement du DNS.

  - param_fuzz : pour un petit lot d'URL DEJA EN PERIMETRE, decouvre les
    parametres de requete REFLECHIS (style Arjun, par dichotomie) et renvoie des
    URL ``url?param=<marqueur>`` pour les parametres dont la valeur injectee se
    retrouve dans la reponse.

Regles de surete (identiques au reste de l'outil) :
  - l'appelant ne passe ICI que des cibles autorisees (apex declares / URL deja
    filtrees sur le perimetre) ; ce module ne va jamais chercher de cible ailleurs ;
  - le reseau echoue en silence (listes vides, jamais d'exception qui remonte) :
    l'outil reste utilisable hors ligne ;
  - tout est borne (nombre de workers, d'URL fuzzees, taille de lot) pour rester
    poli avec les cibles.

Les fonctions reseau sont injectables (``resolve_func`` / ``fetch_func``) : les
tests passent des doublures et ne touchent jamais le reseau.
"""

import socket
import string
import secrets
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional, Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

DEFAULT_USER_AGENT = "url-generator/1.0 (+security-recon)"


def _dedupe(seq: Sequence[str]) -> List[str]:
    """Unique en preservant l'ordre (les wordlists sont triees par frequence)."""
    seen = set()
    out: List[str] = []
    for item in seq:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


# --- 1. Brute-force DNS de sous-domaines ---------------------------------
def _default_resolver(timeout: float) -> Callable[[str], Optional[str]]:
    """Resolveur DNS par defaut : gethostbyname, echec -> None.

    ``socket.setdefaulttimeout`` est global au process ; on le pose puis on le
    restaure, exactement comme ``provenance.correlate``.
    """
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)

    def _resolve(host: str) -> Optional[str]:
        try:
            return socket.gethostbyname(host)
        except Exception:
            return None

    _resolve._old_timeout = old  # type: ignore[attr-defined]
    return _resolve


def dns_bruteforce(
    apexes: Sequence[str],
    labels: Sequence[str],
    *,
    workers: int = 32,
    timeout: float = 3.0,
    resolve_func: Optional[Callable[[str], Optional[str]]] = None,
) -> List[str]:
    """Teste ``<label>.<apex>`` pour chaque couple et garde ceux qui RESOLVENT.

    ``apexes`` DOIT etre l'ensemble des apex autorises (declares) : ce module ne
    brute que ces apex-la. ``resolve_func(host) -> ip|None`` est injectable pour
    les tests ; par defaut, resolution DNS reelle (``gethostbyname``). Renvoie
    des URL ``https://<host>`` uniques et triees. Resolution parallele bornee ;
    aucune requete HTTP.
    """
    apexes = _dedupe([a.strip().lower().rstrip(".") for a in apexes if a and a.strip()])
    labels = _dedupe([l.strip().lower().strip(".") for l in labels if l and l.strip()])
    if not apexes or not labels:
        return []

    candidates = [f"{label}.{apex}" for apex in apexes for label in labels]

    owns_resolver = resolve_func is None
    resolve = resolve_func or _default_resolver(timeout)
    found: List[str] = []
    try:
        pool_size = max(1, min(len(candidates), int(workers)))
        with ThreadPoolExecutor(max_workers=pool_size) as ex:
            for host, ip in zip(candidates, ex.map(resolve, candidates)):
                if ip:
                    found.append(f"https://{host}")
    finally:
        if owns_resolver:
            socket.setdefaulttimeout(getattr(resolve, "_old_timeout", None))
    return sorted(set(found))


# --- 2. Fuzzing de parametres reflechis (style Arjun) --------------------
def _marker() -> str:
    """Marqueur aleatoire improbable dans une page (collision negligeable)."""
    alphabet = string.ascii_lowercase + string.digits
    return "zq" + "".join(secrets.choice(alphabet) for _ in range(8))


def _with_params(url: str, params: Dict[str, str]) -> str:
    """Ajoute/ecrase des parametres de requete en preservant l'URL existante."""
    parts = urlsplit(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q.update(params)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment))


def _default_fetcher(
    timeout: float, user_agent: str, verify_tls: bool
) -> Callable[[str], Optional[str]]:
    """Fetcher par defaut : GET -> texte, echec silencieux -> None."""
    import requests

    headers = {"User-Agent": user_agent} if user_agent else {}

    def _fetch(full_url: str) -> Optional[str]:
        try:
            resp = requests.get(
                full_url, timeout=timeout, headers=headers, verify=verify_tls
            )
            return resp.text or ""
        except requests.exceptions.RequestException:
            return None

    return _fetch


def _reflecting_in_group(
    url: str,
    group: List[str],
    marker: str,
    fetch: Callable[[str], Optional[str]],
) -> List[str]:
    """Dichotomie : renvoie les parametres de ``group`` dont le marqueur se reflete.

    Un seul GET par noeud de l'arbre : si le marqueur n'apparait pas pour tout le
    groupe, aucun de ses parametres ne reflete (coupe la branche).
    """
    if not group:
        return []
    body = fetch(_with_params(url, {p: marker for p in group}))
    if not body or marker not in body:
        return []
    if len(group) == 1:
        return [group[0]]
    mid = len(group) // 2
    return (
        _reflecting_in_group(url, group[:mid], marker, fetch)
        + _reflecting_in_group(url, group[mid:], marker, fetch)
    )


def param_fuzz(
    urls: Sequence[str],
    params: Sequence[str],
    *,
    max_urls: int = 20,
    batch: int = 40,
    workers: int = 5,
    marker: Optional[str] = None,
    timeout: float = 8.0,
    user_agent: str = DEFAULT_USER_AGENT,
    verify_tls: bool = True,
    fetch_func: Optional[Callable[[str], Optional[str]]] = None,
) -> List[str]:
    """Decouvre les parametres reflechis sur un petit lot d'URL EN PERIMETRE.

    ``urls`` DOIT deja etre filtre sur le perimetre autorise par l'appelant.
    Pour chaque URL (au plus ``max_urls``), les ``params`` sont sondes par lots
    de ``batch`` ; un lot dont le marqueur se reflete est raffine par dichotomie.
    Renvoie des URL ``url?param=<marqueur>`` uniques et triees pour chaque
    parametre reflechi. ``fetch_func(full_url) -> texte|None`` est injectable
    (tests) ; par defaut GET reel, echec silencieux. Borne et poli.
    """
    urls = _dedupe([u for u in urls if u])[: max(0, int(max_urls))]
    params = _dedupe([p.strip() for p in params if p and p.strip()])
    if not urls or not params:
        return []

    mark = marker or _marker()
    batch = max(1, int(batch))
    fetch = fetch_func or _default_fetcher(timeout, user_agent, verify_tls)
    chunks = [params[i : i + batch] for i in range(0, len(params), batch)]

    def _fuzz_one(url: str) -> List[str]:
        hits: List[str] = []
        for chunk in chunks:
            for param in _reflecting_in_group(url, list(chunk), mark, fetch):
                hits.append(_with_params(url, {param: mark}))
        return hits

    out: List[str] = []
    pool_size = max(1, min(len(urls), int(workers)))
    with ThreadPoolExecutor(max_workers=pool_size) as ex:
        for hits in ex.map(_fuzz_one, urls):
            out.extend(hits)
    return sorted(set(out))
