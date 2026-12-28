"""
sources.py - Listes de domaines classées, utilisées comme seeds.

Chaque source renvoie une liste d'URL ``https://domaine`` dans l'ordre du
classement, éventuellement tronquée aux ``top_n`` premiers rangs.

Deux manières d'obtenir une liste :
  - fichier local déjà téléchargé  -> ``load_*(path, top_n)``
  - téléchargement automatique      -> ``fetch_*(dest_dir)`` (renvoie le chemin)

Les formats ``.csv``, ``.csv.gz`` et ``.csv.zip`` sont lus de façon
transparente (pour un zip, le premier ``.csv`` de l'archive est utilisé).

Sources gérées :
  - Tranco            https://tranco-list.eu/                         (rang,domaine)
  - DomCop Top 10M    https://www.domcop.com/top-10-million-domains   (Open PageRank ; attribution requise)
  - Majestic Million  https://majestic.com/reports/majestic-million
  - Cisco Umbrella 1M  (zip public S3 ; ⚠ fraîcheur à vérifier, peu mis à jour ces dernières années)
"""
from __future__ import annotations

import csv
import gzip
import io
import zipfile
from pathlib import Path
from typing import List

import requests

DEFAULT_USER_AGENT = "url-generator/1.0 (+security-recon)"

# URLs de téléchargement officielles (gratuites).
# Tranco : URL permanente de la dernière liste (zip « rang,domaine », sans en-tête).
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
DOMCOP_URL = "https://www.domcop.com/files/top/top10milliondomains.csv.zip"
MAJESTIC_URL = "https://downloads.majestic.com/majestic_million.csv"
UMBRELLA_URL = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"

# Attribution à conserver pour DomCop (adossé à l'Open PageRank).
DOMCOP_ATTRIBUTION = (
    "Données DomCop Top 10M, adossées à l'Open PageRank "
    "(https://www.domcop.com/openpagerank/) — attribution requise."
)


def _open_text(path) -> io.TextIOBase:
    """Ouvre un .csv / .csv.gz / .csv.zip en mode texte, de façon transparente."""
    name = str(path).lower()
    if name.endswith(".zip"):
        zf = zipfile.ZipFile(path)
        names = zf.namelist()
        inner = next((n for n in names if n.lower().endswith(".csv")),
                     names[0] if names else None)
        if inner is None:
            raise ValueError(f"archive zip vide : {path}")
        return io.TextIOWrapper(zf.open(inner), encoding="utf-8", errors="ignore")
    if name.endswith(".gz"):
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="ignore")
    return open(path, "r", encoding="utf-8", errors="ignore")


def _clean_domain(value: str) -> str:
    """Isole le hôte : enlève guillemets, schéma et chemin éventuels, met en minuscules."""
    value = (value or "").strip().strip('"').strip().lower()
    if "//" in value:
        value = value.split("//", 1)[1]
    return value.split("/", 1)[0].strip()


def load_ranked_list(path, domain_col: int, has_header: bool,
                     top_n: int = 0) -> List[str]:
    """Lit une liste classée et renvoie des URL ``https://`` dans l'ordre.

    ``domain_col`` : index (0-based) de la colonne contenant le domaine.
    ``has_header`` : ignore la première ligne si vrai.
    ``top_n`` > 0  : limite aux N premiers rangs retenus.
    """
    urls: List[str] = []
    with _open_text(path) as fh:
        reader = csv.reader(fh)
        if has_header:
            next(reader, None)
        for row in reader:
            if top_n and len(urls) >= top_n:
                break
            if not row:
                continue
            raw = row[domain_col] if len(row) > domain_col else row[-1]
            domain = _clean_domain(raw)
            if domain and not domain.startswith("#"):
                urls.append(f"https://{domain}")
    return urls


def load_tranco(path, top_n: int = 0) -> List[str]:
    """Tranco : CSV « rang,domaine », sans en-tête."""
    return load_ranked_list(path, domain_col=1, has_header=False, top_n=top_n)


def load_domcop(path, top_n: int = 0) -> List[str]:
    """DomCop Top 10M : CSV « Rank,Domain,Open Page Rank », avec en-tête."""
    return load_ranked_list(path, domain_col=1, has_header=True, top_n=top_n)


def load_majestic(path, top_n: int = 0) -> List[str]:
    """Majestic Million : CSV « GlobalRank,TldRank,Domain,… », avec en-tête."""
    return load_ranked_list(path, domain_col=2, has_header=True, top_n=top_n)


def load_umbrella(path, top_n: int = 0) -> List[str]:
    """Cisco Umbrella 1M : CSV « rang,domaine » sans en-tête (dans un .zip)."""
    return load_ranked_list(path, domain_col=1, has_header=False, top_n=top_n)


def _download(url: str, dest: Path, timeout: int = 180,
              user_agent: str = DEFAULT_USER_AGENT) -> Path:
    """Télécharge ``url`` vers ``dest`` (streaming). Renvoie le chemin écrit."""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    headers = {"User-Agent": user_agent} if user_agent else {}
    with requests.get(url, stream=True, timeout=timeout, headers=headers) as resp:
        resp.raise_for_status()
        with open(dest, "wb") as out:
            for chunk in resp.iter_content(chunk_size=1 << 16):
                if chunk:
                    out.write(chunk)
    return dest


def fetch_tranco(dest_dir="lists", timeout: int = 180,
                 user_agent: str = DEFAULT_USER_AGENT) -> Path:
    """Télécharge la dernière liste Tranco top-1M (zip « rang,domaine »).

    Utilise l'URL permanente officielle : toujours la liste la plus récente,
    aucun fichier à gérer. Écrit dans ``dest_dir``.
    """
    return _download(TRANCO_URL, Path(dest_dir) / "tranco-top-1m.csv.zip",
                     timeout=timeout, user_agent=user_agent)


def fetch_domcop(dest_dir="lists", timeout: int = 180,
                 user_agent: str = DEFAULT_USER_AGENT) -> Path:
    """Télécharge le DomCop Top 10M (zip) dans ``dest_dir``."""
    return _download(DOMCOP_URL, Path(dest_dir) / "domcop-top10m.csv.zip",
                     timeout=timeout, user_agent=user_agent)


def fetch_majestic(dest_dir="lists", timeout: int = 180,
                   user_agent: str = DEFAULT_USER_AGENT) -> Path:
    """Télécharge le Majestic Million (CSV) dans ``dest_dir``."""
    return _download(MAJESTIC_URL, Path(dest_dir) / "majestic_million.csv",
                     timeout=timeout, user_agent=user_agent)


def fetch_umbrella(dest_dir="lists", timeout: int = 180,
                   user_agent: str = DEFAULT_USER_AGENT) -> Path:
    """Télécharge le Cisco Umbrella 1M (zip) dans ``dest_dir``.

    ⚠ Cisco met peu/plus à jour cette liste ces dernières années : vérifiez la
    fraîcheur du fichier avant de vous appuyer dessus.
    """
    return _download(UMBRELLA_URL, Path(dest_dir) / "umbrella-top-1m.csv.zip",
                     timeout=timeout, user_agent=user_agent)


# Table source -> (loader, fetcher) pour un câblage générique côté pipeline.
RANKED_SOURCES = {
    "tranco": (load_tranco, fetch_tranco),
    "domcop": (load_domcop, fetch_domcop),
    "majestic": (load_majestic, fetch_majestic),
    "umbrella": (load_umbrella, fetch_umbrella),
}
