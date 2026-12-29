#!/usr/bin/env python3
"""sentinel.py - Veille de surface d'attaque (ASM) sur cibles AUTORISÉES.

Chaîne : cibles -> (découverte passive : crt.sh + subfinder) -> veille légère
(snapshots + diff, budget, rate-limit) -> (nuclei si installé) -> rapport.

Exemple :
    python sentinel.py -t sites.txt --auto
    python sentinel.py -t sites.txt --discover --nuclei --rate 1.0

⚠ N'utilisez cet outil que sur des cibles que vous possédez ou êtes autorisé
à tester. La découverte est passive (zéro contact) ; le probing est actif.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Set
from urllib.parse import urlsplit

import monitor
import report as report_mod
import integrations

try:
    import discovery          # crt.sh passif (du projet d'origine)
    import generate_urls as gen
except Exception:             # pragma: no cover
    discovery = None
    gen = None

MAX_DISCOVERED_PER_DOMAIN = 300   # garde-fou : on n'ajoute pas l'infini


def _norm(line: str) -> str:
    line = line.strip()
    if not line or line.startswith("#"):
        return ""
    if "://" not in line:
        line = "https://" + line
    s = urlsplit(line)
    return f"{s.scheme}://{s.netloc}" if s.netloc else ""


def load_targets(path: str) -> List[str]:
    out, seen = [], set()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        o = _norm(line)
        if o and o not in seen:
            seen.add(o)
            out.append(o)
    return out


def _domain(origin: str) -> str:
    host = urlsplit(origin).netloc.split("@")[-1].split(":")[0]
    if gen is not None:
        try:
            return gen._registrable(host)
        except Exception:
            pass
    return host


def discover(targets: List[str], user_agent: str, use_subfinder: bool = True) -> List[str]:
    """Étend la liste par sources PASSIVES (aucun contact avec les cibles)."""
    origins: Set[str] = set(targets)
    domains = sorted({_domain(t) for t in targets})
    for dom in domains:
        found: Set[str] = set()
        # crt.sh (Certificate Transparency) — passif
        if discovery is not None:
            try:
                for h in discovery.fetch_crtsh_hosts(dom, user_agent=user_agent):
                    found.add(_norm(h))
            except Exception:
                pass
        # subfinder — passif, seulement s'il est installé
        if use_subfinder:
            for sub in integrations.run_subfinder(dom):
                found.add(_norm(sub))
        found.discard("")
        for o in list(found)[:MAX_DISCOVERED_PER_DOMAIN]:
            origins.add(o)
    return sorted(origins)


def load_paths(path: str) -> List[str]:
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Veille de surface d'attaque (snapshots + diff) sur cibles autorisées.")
    p.add_argument("-t", "--targets", required=True,
                   help="Fichier de cibles (une URL/domaine par ligne, # = commentaire).")
    p.add_argument("--paths", default="wordlists/sensitive.txt",
                   help="Liste de chemins à sonder (défaut : wordlists/sensitive.txt).")
    p.add_argument("--db", default="state/sentinel.db", help="Base d'instantanés SQLite.")
    p.add_argument("--report", default="reports/veille.html", help="Chemin du rapport HTML.")
    p.add_argument("--discover", action="store_true",
                   help="Étend les cibles via sources passives (crt.sh + subfinder).")
    p.add_argument("--nuclei", action="store_true",
                   help="Lance nuclei sur les hôtes vivants (si installé).")
    p.add_argument("--auto", action="store_true",
                   help="Profil complet : --discover + --nuclei + budget large.")
    p.add_argument("--rate", type=float, default=1.0,
                   help="Délai minimal entre requêtes d'un même hôte, en s (défaut 1.0).")
    p.add_argument("--timeout", type=int, default=10, help="Timeout HTTP par requête (s).")
    p.add_argument("--budget-requests", type=int, default=2000)
    p.add_argument("--budget-seconds", type=float, default=300.0)
    p.add_argument("--budget-mb", type=float, default=50.0)
    p.add_argument("--user-agent", default=monitor.DEFAULT_USER_AGENT)
    p.add_argument("--no-open", action="store_true", help="N'ouvre pas le rapport.")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.auto:
        args.discover = True
        args.nuclei = True
        args.budget_requests = max(args.budget_requests, 8000)
        args.budget_seconds = max(args.budget_seconds, 900.0)

    targets = load_targets(args.targets)
    if not targets:
        print("Aucune cible valide dans", args.targets, file=sys.stderr)
        return 2
    paths = load_paths(args.paths)

    print(f"[*] {len(targets)} cible(s) chargée(s).", file=sys.stderr)
    if args.discover:
        print("[*] Découverte passive (crt.sh + subfinder)…", file=sys.stderr)
        targets = discover(targets, args.user_agent)
        print(f"[*] {len(targets)} cible(s) après découverte.", file=sys.stderr)

    store = monitor.SnapshotStore(args.db)
    budget = monitor.Budget(
        max_requests=args.budget_requests,
        max_seconds=args.budget_seconds,
        max_bytes=int(args.budget_mb * 1024 * 1024),
    )

    def prog(origin, n):
        if n % 25 == 0:
            print(f"    … {n} sondes ({origin})", file=sys.stderr)

    print(f"[*] Veille : {len(targets)} cibles × {len(paths)} chemins "
          f"(rate {args.rate}s/hôte, budget {args.budget_requests} req)…", file=sys.stderr)
    result = monitor.run_monitor(
        targets, paths, store, budget=budget, rate=args.rate,
        timeout=args.timeout, user_agent=args.user_agent, progress=prog)

    # nuclei sur les hôtes vivants (bornés par son propre rate-limit).
    nuclei_findings = []
    if args.nuclei:
        live = sorted({monitor._origin(u) for u, f in result["findings"].items()
                       if f["status"] and 200 <= f["status"] < 500})
        if integrations.available("nuclei") and live:
            print(f"[*] nuclei sur {len(live)} hôte(s) vivant(s)…", file=sys.stderr)
            nuclei_findings = integrations.run_nuclei(live, rate_limit=int(50))
        elif not integrations.available("nuclei"):
            print("[!] nuclei non installé — étape ignorée.", file=sys.stderr)

    path = report_mod.write_report(result, len(targets), args.report)

    ch = result["changes"]
    print(f"\n[=] Passage #{result['run_id']} terminé "
          f"({'1er passage' if result['first_run'] else 'comparé au précédent'}).",
          file=sys.stderr)
    print(f"[=] {len(ch)} changement(s)"
          + (f", {len(nuclei_findings)} finding(s) nuclei" if args.nuclei else "")
          + f". Budget : {result['budget']}.", file=sys.stderr)
    if result["stopped"]:
        print(f"[!] Arrêté par le budget : {result['stopped']}", file=sys.stderr)
    for c in ch[:10]:
        print(f"    {c.kind:8} [{c.criticality:>3}] {c.url}  ({c.detail})", file=sys.stderr)
    print(f"[=] Rapport : {path}", file=sys.stderr)

    if not args.no_open:
        try:
            import webbrowser
            webbrowser.open(Path(path).resolve().as_uri())
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
