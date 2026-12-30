"""
provenance.py - Couche de provenance / fiabilité / inventaire (ASM).

Trois objectifs, une seule brique : étiqueter chaque URL par sa/ses SOURCE(S).

  1. Exhaustivité  : distinguer ce qui est accessible MAINTENANT de ce qui
     n'est connu que par une archive (historique) ou simplement deviné.
  2. Corrélation   : regrouper les domaines qui appartiennent probablement à
     la même organisation (même apex, même hébergement/IP).
  3. Provenance    : savoir si l'info vient d'une observation récente, d'une
     source publique (Certificate Transparency) ou d'une archive.

De la ou des sources d'une URL on déduit :
  - un NIVEAU de provenance  : observed > public > archive > guessed ;
  - un ÉTAT (exhaustivité)   : live / known / dead (une fois la validation connue) ;
  - un score de FIABILITÉ    : 0.0 .. 1.0.

Aucun appel réseau ici, sauf la résolution DNS passive de :func:`correlate`
(résolution de noms uniquement, jamais de requête vers les cibles).
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

# --- Source -> niveau de provenance --------------------------------------
# observed : vu de nos propres yeux maintenant (seed, crawl, robots, sitemap,
#            endpoints JS, katana).
# public   : attesté par un registre public (Certificate Transparency / crt.sh).
# archive  : vu seulement dans une archive (Wayback, Common Crawl) -> historique.
# guessed  : fabriqué par le générateur (deviné), sans attestation externe.
SOURCE_TIER: Dict[str, str] = {
    "seed": "observed",
    "robots": "observed",
    "sitemap": "observed",
    "js": "observed",
    "crawl": "observed",
    "katana": "observed",
    # Scan actif (cadre sur le perimetre) : un hote qui RESOUT maintenant et un
    # parametre qui SE REFLETE maintenant sont des observations recentes reelles.
    "dns_brute": "observed",
    "param_fuzz": "observed",
    "crtsh": "public",
    "wayback": "archive",
    "commoncrawl": "archive",
    "generated": "guessed",
}

TIER_ORDER = {"observed": 3, "public": 2, "archive": 1, "guessed": 0}

TIER_LABEL = {
    "observed": "observation récente",
    "public": "source publique (CT)",
    "archive": "archive",
    "guessed": "deviné",
}

STATE_LABEL = {
    "live": "accessible maintenant",
    "known": "connu / historique",
    "dead": "deviné, sans réponse",
}


# --- Carte de provenance {url -> fiche} ----------------------------------
def new_map() -> Dict[str, Dict[str, Any]]:
    return {}


def tag(
    pmap: Dict[str, Dict[str, Any]],
    url: str,
    source: str,
    first_seen: Optional[str] = None,
    last_seen: Optional[str] = None,
) -> None:
    """Étiquette ``url`` avec ``source`` ; met à jour les dates vues (archives)."""
    rec = pmap.get(url)
    if rec is None:
        rec = {"sources": [], "first_seen": None, "last_seen": None}
        pmap[url] = rec
    if source not in rec["sources"]:
        rec["sources"].append(source)
    if first_seen:
        if rec["first_seen"] is None or first_seen < rec["first_seen"]:
            rec["first_seen"] = first_seen
    if last_seen:
        if rec["last_seen"] is None or last_seen > rec["last_seen"]:
            rec["last_seen"] = last_seen


def tag_many(pmap: Dict[str, Dict[str, Any]], urls: Iterable[str], source: str) -> None:
    for u in urls:
        tag(pmap, u, source)


# --- Déductions -----------------------------------------------------------
def best_tier(sources: Iterable[str]) -> str:
    """Niveau de provenance le plus fiable parmi les sources d'une URL."""
    best = "guessed"
    for s in sources:
        t = SOURCE_TIER.get(s, "guessed")
        if TIER_ORDER[t] > TIER_ORDER[best]:
            best = t
    return best


def state_of(record: Optional[Dict[str, Any]], result: Optional[Dict[str, Any]]) -> str:
    """Exhaustivité : live / known / dead.

    - live  : a répondu (< 400) lors de la validation -> accessible maintenant.
    - known : pas vivant ici, mais attesté par une source réelle (archive, CT,
              robots/sitemap/JS/crawl) -> connu / historique.
    - dead  : pas vivant et seulement deviné -> aucune trace externe.
    """
    if result and result.get("valid"):
        return "live"
    srcs = record.get("sources", []) if record else []
    if any(s != "generated" for s in srcs):
        return "known"
    return "dead"


def reliability(record: Optional[Dict[str, Any]], result: Optional[Dict[str, Any]]) -> float:
    """Score de fiabilité 0..1 : l'observation directe prime sur l'archive."""
    if result and result.get("real_hit"):
        return 1.0
    if result and result.get("valid"):
        return 0.75
    tier = best_tier(record.get("sources", []) if record else [])
    return {"public": 0.5, "observed": 0.45, "archive": 0.3, "guessed": 0.1}.get(tier, 0.1)


def enrich(
    url: str,
    pmap: Optional[Dict[str, Dict[str, Any]]],
    result: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Métadonnées de provenance d'une URL, prêtes pour l'affichage/export."""
    rec = pmap.get(url) if pmap else None
    srcs = rec.get("sources", []) if rec else []
    tier = best_tier(srcs) if srcs else ("observed" if (result and result.get("valid")) else "guessed")
    return {
        "sources": list(srcs),
        "provenance": tier,
        "state": state_of(rec, result),
        "first_seen": rec.get("first_seen") if rec else None,
        "last_seen": rec.get("last_seen") if rec else None,
        "reliability": round(reliability(rec, result), 2),
    }


def summarize(
    urls: Iterable[str],
    results: Optional[Dict[str, Dict[str, Any]]],
    pmap: Optional[Dict[str, Dict[str, Any]]],
) -> Dict[str, Dict[str, int]]:
    """Totaux d'inventaire : répartition par état et par niveau de provenance."""
    etats = {"live": 0, "known": 0, "dead": 0}
    niveaux = {"observed": 0, "public": 0, "archive": 0, "guessed": 0}
    for u in urls:
        rec = pmap.get(u) if pmap else None
        res = (results or {}).get(u)
        etats[state_of(rec, res)] += 1
        srcs = rec.get("sources", []) if rec else []
        niveaux[best_tier(srcs) if srcs else "guessed"] += 1
    return {"etats": etats, "provenance": niveaux}


# --- Corrélation (même organisation) -------------------------------------
def asn_lookup(ips: Iterable[str], timeout: float = 5.0) -> Dict[str, Dict[str, str]]:
    """Résout l'ASN (numéro de système autonome) de chaque IP via Team Cymru.

    Une seule connexion whois groupée (whois.cymru.com:43, mode ``begin/end``
    verbeux) renvoie, par IP : ASN, préfixe BGP, pays, nom de l'AS. L'ASN dit
    sur QUEL RÉSEAU est hébergé un domaine — deux domaines sur un même petit AS
    sont souvent la même organisation. C'est passif (aucune requête vers les
    cibles). Échec silencieux (dict vide) si le service est injoignable.
    """
    uniq = [ip for ip in dict.fromkeys(ips) if ip]
    if not uniq:
        return {}
    import socket
    out: Dict[str, Dict[str, str]] = {}
    try:
        s = socket.create_connection(("whois.cymru.com", 43), timeout=timeout)
        s.settimeout(timeout)
        query = "begin\nverbose\n" + "\n".join(uniq) + "\nend\n"
        s.sendall(query.encode())
        chunks = []
        while True:
            try:
                data = s.recv(8192)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
        s.close()
    except Exception:
        return {}
    text = b"".join(chunks).decode(errors="ignore")
    for line in text.splitlines():
        if "|" not in line or line.lower().startswith("bulk"):
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 7 and parts[1] and parts[0].isdigit():
            asn, ip, prefix, cc, registry, alloc, name = parts[:7]
            out[ip] = {"asn": asn, "name": name, "prefix": prefix, "cc": cc}
    return out


class _UnionFind:
    """Union-find minimal pour fusionner des apex liés par plusieurs signaux."""
    def __init__(self, items: Iterable[str]) -> None:
        self.parent = {x: x for x in items}

    def find(self, x: str) -> str:
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:  # compression de chemin
            self.parent[x], x = root, self.parent[x]
        return root

    def union(self, a: str, b: str) -> None:
        if a in self.parent and b in self.parent:
            ra, rb = self.find(a), self.find(b)
            if ra != rb:
                self.parent[ra] = rb


def correlate(
    hosts: Iterable[str],
    registrable: Callable[[str], str],
    resolve: bool = True,
    cert_links: Optional[Iterable[Iterable[str]]] = None,
    use_asn: bool = True,
    asn_merge_cap: int = 6,
    max_resolve: int = 200,
    dns_timeout: float = 2.0,
) -> List[Dict[str, Any]]:
    """Regroupe des hôtes en organisations probables (plusieurs signaux).

    Signaux fusionnés par union-find, du plus fort au plus faible :
      1. **certificat partagé** : un même certificat couvrant ``a.com`` et
         ``b.net`` les lie (``cert_links`` = listes d'hôtes d'un même cert) ;
      2. **même IP** : deux apex distincts résolvant vers la même IP ;
      3. **même ASN** : deux apex sur le même réseau — fusionné seulement si
         l'ASN ne couvre pas plus de ``asn_merge_cap`` apex (garde-fou contre
         les hébergeurs mutualisés type AWS/Cloudflare qui fusionneraient tout).

    ``registrable`` est injecté (generate_urls._registrable) pour éviter un
    import circulaire. Résolution DNS + whois ASN passives (aucune requête vers
    les cibles) et dégradent proprement hors ligne. WHOIS d'enregistrement
    volontairement écarté (souvent masqué/RGPD, peu fiable).
    """
    apex_hosts: Dict[str, set] = defaultdict(set)
    for h in hosts:
        apex = registrable(h)
        if apex:
            apex_hosts[apex].add(h)
    # Les hôtes des certificats peuvent amener des apex nouveaux (hors scan).
    cert_groups_apex: List[set] = []
    for grp in (cert_links or []):
        apexes_in = {registrable(h) for h in grp}
        apexes_in = {a for a in apexes_in if a}
        if len(apexes_in) > 1:
            cert_groups_apex.append(apexes_in)
            for a in apexes_in:
                apex_hosts.setdefault(a, set())
    apexes = sorted(apex_hosts)
    if not apexes:
        return []

    # Résolution DNS (IP par apex) EN PARALLÈLE : chaque gethostbyname est une
    # I/O réseau indépendante ; les enchaîner en série coûtait jusqu'à
    # max_resolve × dns_timeout (ex. 200 × 2 s = ~6-7 min bloquées). Un pool
    # borné les résout d'un coup. Reste 100 % passif (DNS public). L'ordre de
    # résolution n'influe pas sur les clusters (ip_of est une simple table).
    ip_of: Dict[str, Optional[str]] = {}
    if resolve:
        import socket
        from concurrent.futures import ThreadPoolExecutor
        todo = apexes[:max_resolve]
        old = socket.getdefaulttimeout()
        socket.setdefaulttimeout(dns_timeout)

        def _resolve_one(apex: str):
            try:
                return apex, socket.gethostbyname(apex)
            except Exception:
                return apex, None

        try:
            if todo:
                with ThreadPoolExecutor(max_workers=min(len(todo), 32)) as ex:
                    for apex, ip in ex.map(_resolve_one, todo):
                        ip_of[apex] = ip
        finally:
            socket.setdefaulttimeout(old)

    # ASN par IP (une requête groupée).
    asn_of_ip = asn_lookup([ip for ip in ip_of.values() if ip]) if (resolve and use_asn) else {}
    asn_of_apex: Dict[str, Optional[str]] = {}
    asn_name: Dict[str, str] = {}
    for apex in apexes:
        ip = ip_of.get(apex)
        info = asn_of_ip.get(ip) if ip else None
        if info:
            asn_of_apex[apex] = info["asn"]
            asn_name[info["asn"]] = info.get("name", "")

    # --- Fusion par union-find ---
    uf = _UnionFind(apexes)
    # 1. certificat partagé
    for grp in cert_groups_apex:
        grp = list(grp)
        for other in grp[1:]:
            uf.union(grp[0], other)
    # 2. même IP
    ip_group: Dict[str, List[str]] = defaultdict(list)
    for apex in apexes:
        ip = ip_of.get(apex)
        if ip:
            ip_group[ip].append(apex)
    for ip, group in ip_group.items():
        for other in group[1:]:
            uf.union(group[0], other)
    # 3. même ASN (avec garde-fou anti-hébergeur mutualisé)
    asn_group: Dict[str, List[str]] = defaultdict(list)
    for apex, asn in asn_of_apex.items():
        if asn:
            asn_group[asn].append(apex)
    for asn, group in asn_group.items():
        if len(group) <= asn_merge_cap:
            for other in group[1:]:
                uf.union(group[0], other)

    # --- Construction des clusters ---
    by_root: Dict[str, List[str]] = defaultdict(list)
    for apex in apexes:
        by_root[uf.find(apex)].append(apex)

    def _link_type(members: List[str]) -> tuple:
        # Pourquoi ces apex sont-ils ensemble ? (du plus fort au plus faible)
        mset = set(members)
        for grp in cert_groups_apex:
            if len(grp & mset) > 1:
                return "cert", "certificat partagé"
        ips = {ip_of.get(a) for a in members if ip_of.get(a)}
        for ip in ips:
            if sum(1 for a in members if ip_of.get(a) == ip) > 1:
                return "ip", ip
        asns = {asn_of_apex.get(a) for a in members if asn_of_apex.get(a)}
        for asn in asns:
            if sum(1 for a in members if asn_of_apex.get(a) == asn) > 1:
                label = asn_name.get(asn, "")
                return "asn", f"AS{asn}" + (f" {label}" if label else "")
        return "apex", members[0]

    clusters: List[Dict[str, Any]] = []
    for members in by_root.values():
        members = sorted(members)
        lien, preuve = _link_type(members) if len(members) > 1 else ("apex", members[0])
        asns = sorted({f"AS{asn_of_apex[a]}" + (f" {asn_name.get(asn_of_apex[a],'')}" if asn_name.get(asn_of_apex[a]) else "")
                       for a in members if asn_of_apex.get(a)})
        ips = sorted({ip_of[a] for a in members if ip_of.get(a)})
        c: Dict[str, Any] = {
            "lien": lien,
            "preuve": preuve,
            "domaines": members,
            "nb_hotes": sum(len(apex_hosts[a]) for a in members),
            "ips": ips,
            "asn": "; ".join(asns),
        }
        if len(members) == 1:
            c["sous_domaines"] = sorted(apex_hosts[members[0]])[:50]
        clusters.append(c)

    clusters.sort(key=lambda c: (len(c["domaines"]) > 1, c["nb_hotes"]), reverse=True)
    return clusters


def hosts_from_urls(urls: Iterable[str]) -> List[str]:
    """Hôtes (netloc) distincts d'une liste d'URL."""
    from urllib.parse import urlparse
    seen: Dict[str, None] = {}
    for u in urls:
        netloc = urlparse(u).netloc
        if netloc and netloc not in seen:
            seen[netloc] = None
    return list(seen)
