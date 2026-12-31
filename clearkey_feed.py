"""
clearkey_feed.py — sélection d'un flux d'URL « haute qualité » pour clearkey.

À partir de la liste brute (souvent énorme et bruyante) issue de la découverte,
on produit une liste RÉDUITE, DIVERSE et PRIORISÉE « risque d'abord », pensée
pour clearkey. Pas plus de pages — plus de diversité :

  1. canonicalisation + déduplication : formes identiques (ordre des paramètres,
     port par défaut, fragment, `//`, `/../`, trackers) fusionnées ;
  2. collapse par TEMPLATE : /x-p-284425, /x-p-284426… -> une seule signature,
     on garde N représentants, pas tout le catalogue ;
  3. endpoints À RISQUE par hôte toujours gardés et triés en tête
     (/.env, /.git/config, *.js.map, manifests, /api, /login, /admin, sitemaps…) —
     c'est là que fuient les vraies clés serveur (SMTP, bases), pas sur une fiche
     produit ;
  4. budget par hôte, largeur avant profondeur : chaque hôte/sous-domaine est
     représenté, puis plafond -> plus d'hôtes, moins de pages chacun.

100 % passif : ne fait que trier/filtrer des chaînes de caractères, aucune
requête réseau. C'est ce flux qu'on remet à clearkey (lui seul sonde).
"""
from __future__ import annotations

import posixpath
import re
from typing import Dict, List, Any, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

import ranking

# --- Réglages par défaut (modifiables via settings) --------------------------
DEFAULT_REPS_PER_TEMPLATE = 3     # représentants gardés par modèle d'URL
DEFAULT_MISC_PER_HOST = 15        # pages « diverses » par hôte (hors risque)
DEFAULT_HOST_CAP = 40             # plafond total par hôte (le risque n'est jamais coupé)
DEFAULT_KEEP_ASSETS = False       # garder images/polices/css ? (non par défaut)

# Paramètres de tracking à retirer (on GARDE les autres : ?id=, ?file=, ?path=…
# sont précieux pour la recon).
TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "utm_id", "utm_name", "utm_reader", "utm_place", "utm_pubreferrer",
    "gclid", "gclsrc", "dclid", "fbclid", "msclkid", "mc_cid", "mc_eid",
    "yclid", "_ga", "_gl", "ref", "ref_src", "ref_url", "referrer",
    "igshid", "spm", "scm", "vero_id", "vero_conv", "s_cid", "_hsenc",
    "_hsmi", "hsctatracking", "oly_anon_id", "oly_enc_id", "piwik_campaign",
    "pk_campaign", "pk_kwd", "trk", "trkcampaign", "sr_share", "cmpid",
}

# Extensions « déchet » (images/polices/média/css) : jetées sauf si --keep-assets.
# On GARDE toujours .js / .map / .json / .xml / .txt / .pdf (valeur recon).
JUNK_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".webm", ".ogg", ".mp3", ".wav", ".avi", ".mov", ".m4a", ".flv",
    ".css",
}

# Jetons de surface applicative, en plus des INDICATORS de ranking.py. Poids =
# priorité de tri « risque d'abord » (ils s'additionnent aux INDICATORS).
EXTRA_RISK = [
    (".js.map", 22), (".css.map", 12),
    ("/graphql", 16), ("/api", 10), ("/v1/", 6), ("/v2/", 6), ("/rest/", 6),
    ("/login", 8), ("/signin", 8), ("/auth", 8), ("/oauth", 8), ("/sso", 8),
    ("/admin", 10), ("/wp-admin", 12), ("/dashboard", 6), ("/console", 6),
    ("/.well-known/", 8), ("robots.txt", 5), ("sitemap", 8),
    ("manifest.json", 15), ("asset-manifest", 15), ("/.vite/", 12),
    ("/graphiql", 14), ("/swagger", 12), ("/openapi", 12), ("/.git/", 30),
]

# INDICATORS de ranking.py, en minuscules (sous-chaîne -> poids).
_INDICATORS = [(sub.lower(), int(w)) for (sub, w, _label) in ranking.INDICATORS]

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEXISH_RE = re.compile(r"^[0-9a-f]{8,}$", re.I)
_LONGNUM_RE = re.compile(r"\d{3,}")


def _strip_default_port(netloc: str) -> str:
    """Retire :80 / :443 selon le schéma implicite ; minuscule l'hôte."""
    host = netloc
    userinfo = ""
    if "@" in host:
        userinfo, host = host.rsplit("@", 1)
        userinfo += "@"
    # IPv6 littéral : [::1]:443
    if host.startswith("["):
        return userinfo + host  # on laisse les IPv6 tels quels (rare en recon web)
    if ":" in host:
        h, _, port = host.rpartition(":")
        if port in ("80", "443"):
            host = h
    host = host.rstrip(".").lower()
    return userinfo + host


def canonicalize(url: str) -> Optional[str]:
    """Forme canonique d'une URL http(s), ou None si inexploitable.

    Fusionne les doublons déguisés : schéma/hôte en minuscule, port par défaut
    retiré, fragment supprimé, `/../` et `//` résolus, paramètres de tracking
    retirés puis triés. On NE touche PAS aux paramètres utiles (id, file, path…).
    """
    if not url or not isinstance(url, str):
        return None
    url = url.strip()
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return None  # jette mailto:, javascript:, data:, ftp:…
    if not parts.netloc:
        return None
    netloc = _strip_default_port(parts.netloc)
    if not netloc:
        return None

    # Chemin : résolution des segments . / .. et des // , trailing slash préservé.
    path = parts.path or "/"
    had_trailing = len(path) > 1 and path.endswith("/")
    norm = posixpath.normpath(path)
    if norm == ".":
        norm = "/"
    norm = "/" + norm.lstrip("/")  # chemin absolu ; // de tête réduit à /
    if had_trailing and not norm.endswith("/"):
        norm += "/"

    # Query : retrait des trackers + tri stable.
    pairs = [(k, v) for (k, v) in parse_qsl(parts.query, keep_blank_values=True)
             if k.lower() not in TRACKING_PARAMS]
    query = urlencode(sorted(pairs))

    # Fragment supprimé.
    return urlunsplit((scheme, netloc, norm, query, ""))


def _ext(path: str) -> str:
    base = path.rsplit("/", 1)[-1].lower()
    dot = base.rfind(".")
    return base[dot:] if dot > 0 else ""


def is_junk_asset(url: str) -> bool:
    """Image / police / média / css nue -> déchet (hors .map, gardé ailleurs)."""
    path = urlsplit(url).path.lower()
    if path.endswith(".map"):
        return False
    return _ext(path) in JUNK_EXT


def risk_rank(url: str) -> int:
    """Score de risque/intérêt (0 = page banale). >0 = endpoint à garder en tête."""
    lo = url.lower()
    score = 0
    for sub, w in _INDICATORS:
        if sub in lo:
            score += w
    for sub, w in EXTRA_RISK:
        if sub in lo:
            score += w
    path = urlsplit(url).path.lower()
    if path.endswith(".js") and not path.endswith(".min.js"):
        score += 3  # un .js vaut d'être regardé (endpoints/clés), priorité légère
    return score


def is_risk(url: str) -> bool:
    return risk_rank(url) > 0


# Jetons « faibles » : surface applicative (pages/endpoints de navigation) qui,
# comme SOUS-CHAÎNE, matchent aussi des URL de CONTENU banales — p.ex. « /admin »
# dans /reference/cast/admin, « /secrets » dans /blog/tag/secrets, « /debug »
# dans /guides/debugging, « /metrics » dans https://metrics.exemple.com. Ce ne
# sont PAS des fichiers exposés : exclus du critère « très haute qualité ».
_WEAK_TOKENS = {
    "/debug", "/admin", "/wp-admin", "/login", "/signin", "/auth", "/oauth",
    "/sso", "/dashboard", "/console", "/secrets", "/credentials", "/api",
    "/metrics", "/graphql", "/graphiql", "/v1/", "/v2/", "/rest/",
    "/.well-known/", "robots.txt", "sitemap", "/wp-json",
}


def is_high_value(url: str) -> bool:
    """TRÈS HAUTE QUALITÉ : l'URL désigne une EXPOSITION FORTE (fichier sensible,
    dépôt VCS, dump, clé, config, actuator, source map…), pas seulement un mot de
    surface présent dans un chemin de contenu. On exige au moins un indicateur
    NON faible ; les .js nus (bruit : tout site en a) ne comptent pas, mais les
    source maps .js.map (indicateur fort) oui."""
    lo = url.lower()
    for sub, _w in _INDICATORS:
        if sub not in _WEAK_TOKENS and sub in lo:
            return True
    for sub, _w in EXTRA_RISK:
        if sub not in _WEAK_TOKENS and sub in lo:
            return True
    return False


def _templatize_segment(seg: str) -> str:
    """Remplace un segment variable par '*' (id, hash, uuid, slug produit long)."""
    if not seg:
        return seg
    if seg.isdigit() or _UUID_RE.match(seg) or _HEXISH_RE.match(seg):
        return "*"
    if _LONGNUM_RE.search(seg):      # widget-p-284425, item_902233…
        return "*"
    if len(seg) > 24:                 # slug très long -> probablement un item
        return "*"
    return seg.lower()


def template_signature(url: str) -> str:
    """Signature de modèle : hôte | chemin « gabarit » | clés de paramètres triées.

    /cat/widget-p-284425 et /cat/widget-p-284426 -> même signature, donc on ne
    garde que quelques représentants au lieu de tout le catalogue.
    """
    p = urlsplit(url)
    segs = [_templatize_segment(s) for s in p.path.split("/")]
    tpath = "/".join(segs) or "/"
    keys = sorted({k.lower() for k, _ in parse_qsl(p.query, keep_blank_values=True)})
    return f"{p.netloc.lower()}|{tpath}|{','.join(keys)}"


def _host(url: str) -> str:
    return urlsplit(url).netloc.lower()


def _rep_sort_key(url: str) -> Tuple[int, int, str]:
    """Représentant « le plus propre » d'un modèle : chemin court, peu de params."""
    p = urlsplit(url)
    return (len(p.path), p.query.count("&") + (1 if p.query else 0), url)


def build_feed(
    urls: List[str],
    reps_per_template: int = DEFAULT_REPS_PER_TEMPLATE,
    misc_per_host: int = DEFAULT_MISC_PER_HOST,
    host_cap: int = DEFAULT_HOST_CAP,
    keep_assets: bool = DEFAULT_KEEP_ASSETS,
) -> Dict[str, Any]:
    """Construit le flux clearkey. Renvoie {"feed": [...], "stats": {...}}.

    - feed : URL sélectionnées, triées « risque d'abord » puis diversité d'hôtes ;
    - stats : total_in, uniques, retenues, hotes, risque, modeles, collapses…
    """
    reps_per_template = max(1, int(reps_per_template))
    misc_per_host = max(0, int(misc_per_host))
    host_cap = max(1, int(host_cap))

    # 1) canonicalisation + dédup (en gardant l'ordre de 1ʳᵉ apparition).
    seen = set()
    canon: List[str] = []
    for u in urls:
        c = canonicalize(u)
        if not c or c in seen:
            continue
        if not keep_assets and is_junk_asset(c) and not is_risk(c):
            continue  # déchet jeté — mais un asset « à risque » serait gardé
        seen.add(c)
        canon.append(c)

    # 2) regroupement par hôte.
    by_host: Dict[str, List[str]] = {}
    for c in canon:
        by_host.setdefault(_host(c), []).append(c)

    risk_all: List[str] = []
    misc_by_host: Dict[str, List[str]] = {}
    n_templates = 0
    n_collapsed = 0

    for host, group in by_host.items():
        risk = [u for u in group if is_risk(u)]
        rest = [u for u in group if not is_risk(u)]
        risk_all.extend(risk)

        # 3) collapse par template sur le « reste ».
        templates: Dict[str, List[str]] = {}
        for u in rest:
            templates.setdefault(template_signature(u), []).append(u)
        n_templates += len(templates)
        reps: List[str] = []
        for sig, members in templates.items():
            members.sort(key=_rep_sort_key)
            kept = members[:reps_per_template]
            n_collapsed += len(members) - len(kept)
            reps.append(kept)  # liste par template, pour un remplissage round-robin

        # 4) budget par hôte : round-robin entre modèles pour maximiser la diversité.
        misc: List[str] = []
        i = 0
        while len(misc) < misc_per_host and any(i < len(r) for r in reps):
            for r in reps:
                if i < len(r):
                    misc.append(r[i])
                    if len(misc) >= misc_per_host:
                        break
            i += 1
        # plafond total de l'hôte : on ne coupe jamais le risque.
        room = max(0, host_cap - len(risk))
        misc_by_host[host] = misc[:room]

    # tri final : risque d'abord (score décroissant), puis diversité d'hôtes.
    risk_sorted = sorted(set(risk_all), key=lambda u: (-risk_rank(u), _host(u), u))

    misc_round: List[str] = []
    lists = [misc_by_host[h] for h in sorted(misc_by_host)]
    i = 0
    while any(i < len(l) for l in lists):
        for l in lists:
            if i < len(l):
                misc_round.append(l[i])
        i += 1

    feed = risk_sorted + misc_round
    stats = {
        "total_in": len(urls),
        "uniques": len(canon),
        "retenues": len(feed),
        "hotes": len(by_host),
        "risque": len(risk_sorted),
        "divers": len(misc_round),
        "modeles": n_templates,
        "collapses": n_collapsed,  # URL retirées par collapse de template
        "budgets": {
            "reps_per_template": reps_per_template,
            "misc_per_host": misc_per_host,
            "host_cap": host_cap,
            "keep_assets": bool(keep_assets),
        },
    }
    return {"feed": feed, "stats": stats}


def select_feed(urls: List[str], **kw) -> List[str]:
    """Raccourci : ne renvoie que la liste d'URL du flux clearkey."""
    return build_feed(urls, **kw)["feed"]
