"""
katana.py - Orchestration du crawler externe katana (ProjectDiscovery).

URL ne réimplémente pas le crawl profond : il délègue à `katana` (binaire Go)
pour aller chercher les URL « poussées » (chemins spécifiques, JS, etc.), puis
récupère et agrège sa sortie.

katana doit être installé et dans le PATH :
    go install github.com/projectdiscovery/katana/cmd/katana@latest
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from typing import List


def available(binary: str = "katana") -> bool:
    """katana est-il installé et trouvable dans le PATH ?"""
    return shutil.which(binary) is not None


def run(
    seeds: List[str],
    depth: int = 2,
    concurrency: int = 10,
    timeout: int = 600,
    crawl_js: bool = True,
    known_files: bool = True,
    binary: str = "katana",
    extra_args: List[str] = None,
) -> List[str]:
    """
    Lance katana sur `seeds` et renvoie les URL découvertes (dédupliquées).

    Les seeds sont passées via un fichier (-list). Lève RuntimeError si katana
    est absent. En cas d'échec/timeout, renvoie ce qui a été capturé (ou []).
    """
    if not seeds:
        return []
    if not available(binary):
        raise RuntimeError(
            f"'{binary}' introuvable dans le PATH. "
            "Installez-le : go install github.com/projectdiscovery/katana/cmd/katana@latest"
        )

    with tempfile.NamedTemporaryFile(
        "w", suffix=".txt", delete=False, encoding="utf-8"
    ) as fh:
        fh.write("\n".join(seeds) + "\n")
        seed_path = fh.name

    cmd = [
        binary,
        "-list", seed_path,
        "-silent",
        "-d", str(depth),
        "-c", str(concurrency),
    ]
    if crawl_js:
        cmd.append("-jc")           # crawl des endpoints dans le JS
    if known_files:
        cmd += ["-kf", "robotstxt,sitemapxml"]
    if extra_args:
        cmd += list(extra_args)

    urls: List[str] = []
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = proc.stdout or ""
    except subprocess.TimeoutExpired as e:
        out = (e.stdout.decode() if isinstance(e.stdout, bytes) else e.stdout) or ""
    finally:
        import os
        try:
            os.unlink(seed_path)
        except OSError:
            pass

    seen = set()
    for line in out.splitlines():
        u = line.strip()
        if u and u.startswith(("http://", "https://")) and u not in seen:
            seen.add(u)
            urls.append(u)
    return urls
