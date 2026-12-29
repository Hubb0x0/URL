#!/usr/bin/env python3
"""integrations.py - Orchestration des outils ProjectDiscovery (si présents).

On NE réimplémente PAS l'énumération de sous-domaines, le probing ou la
détection : on délègue aux outils éprouvés quand ils sont installés, et on
dégrade proprement (retour vide + raison) quand ils manquent. Aucun n'est
requis : URL-sentinel fonctionne sans, avec moins de couverture.

  - subfinder : sous-domaines PASSIFS (zéro contact avec la cible)
  - dnsx      : résolution DNS
  - httpx     : probing HTTP rapide et poli
  - nuclei    : détection par templates (CVE, expositions, mauvaises config)
  - katana    : crawl (déjà orchestré par katana.py du projet d'origine)
"""
from __future__ import annotations

import json
import shutil
import subprocess
from typing import Dict, List, Optional


def available(binary: str) -> bool:
    return shutil.which(binary) is not None


def tools_status() -> Dict[str, bool]:
    return {t: available(t) for t in ("subfinder", "dnsx", "httpx", "nuclei", "katana")}


def _run_lines(cmd: List[str], stdin: Optional[str] = None,
               timeout: int = 300) -> List[str]:
    """Lance une commande, renvoie ses lignes stdout non vides (jamais d'exception)."""
    try:
        proc = subprocess.run(
            cmd, input=stdin, capture_output=True, text=True,
            timeout=timeout, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return []
    return [ln for ln in (proc.stdout or "").splitlines() if ln.strip()]


def run_subfinder(domain: str, timeout: int = 180) -> List[str]:
    """Sous-domaines passifs d'un domaine (vide si subfinder absent)."""
    if not available("subfinder"):
        return []
    lines = _run_lines(["subfinder", "-silent", "-d", domain], timeout=timeout)
    return sorted({ln.strip().lower() for ln in lines if ln.strip()})


def run_httpx(urls: List[str], timeout: int = 180,
              rate_limit: int = 50) -> List[Dict]:
    """Probe HTTP via httpx ; renvoie [{url,status_code,title,...}] (vide si absent)."""
    if not available("httpx") or not urls:
        return []
    cmd = ["httpx", "-silent", "-json", "-rate-limit", str(rate_limit),
           "-status-code", "-title", "-no-color"]
    out = []
    for ln in _run_lines(cmd, stdin="\n".join(urls), timeout=timeout):
        try:
            out.append(json.loads(ln))
        except json.JSONDecodeError:
            continue
    return out


def run_nuclei(urls: List[str], timeout: int = 600, rate_limit: int = 50,
               severity: str = "low,medium,high,critical") -> List[Dict]:
    """Détection nuclei sur une liste d'URL ; renvoie les findings (vide si absent).

    On borne le rythme (-rate-limit) : politesse + pas de ban.
    """
    if not available("nuclei") or not urls:
        return []
    cmd = ["nuclei", "-silent", "-jsonl", "-rate-limit", str(rate_limit),
           "-severity", severity, "-no-color"]
    out = []
    for ln in _run_lines(cmd, stdin="\n".join(urls), timeout=timeout):
        try:
            ev = json.loads(ln)
        except json.JSONDecodeError:
            continue
        info = ev.get("info", {})
        out.append({
            "url": ev.get("matched-at") or ev.get("host") or "",
            "template": ev.get("template-id", ""),
            "name": info.get("name", ""),
            "severity": info.get("severity", "unknown"),
        })
    return out
