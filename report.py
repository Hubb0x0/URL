#!/usr/bin/env python3
"""report.py - Rapport de veille lisible (le « produit »).

On ne dump pas une liste d'URL : on présente, en priorité, CE QUI A CHANGÉ et
pourquoi c'est grave, en langage clair. Sortie HTML autonome (hors-ligne).
"""
from __future__ import annotations

import html
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

# monitor.Change est un dataclass ; on n'importe pas pour éviter un cycle,
# on lit juste .kind/.url/.detail/.criticality.

_KIND = {
    "exposed": ("🔴", "Nouvellement exposé", "#ff5c5c"),
    "new":     ("🟠", "Nouveau", "#ffb84d"),
    "status":  ("🔵", "Statut changé", "#5c9bff"),
    "content": ("🟣", "Contenu modifié", "#c08cff"),
    "gone":    ("⚪", "Disparu", "#8a8f98"),
}


def _sev_word(c: int) -> str:
    if c >= 85:
        return "critique"
    if c >= 60:
        return "élevée"
    if c >= 35:
        return "moyenne"
    return "faible"


def render_report(result: dict, targets: int) -> str:
    """Construit le HTML du rapport à partir du dict renvoyé par run_monitor."""
    changes: List = result.get("changes", [])
    when = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")
    budget = result.get("budget", {})
    first = result.get("first_run")
    stopped = result.get("stopped")

    exposed = [c for c in changes if c.kind in ("exposed", "new") and c.criticality >= 60]
    headline = (
        "Première veille : référence enregistrée, comparaison dès le prochain passage."
        if first else
        (f"{len(exposed)} exposition(s) à risque depuis le dernier passage."
         if exposed else
         (f"{len(changes)} changement(s) détecté(s)." if changes
          else "Aucun changement depuis le dernier passage."))
    )

    rows = []
    for c in changes:
        emoji, label, color = _KIND.get(c.kind, ("•", c.kind, "#8a8f98"))
        rows.append(
            f"<tr>"
            f"<td style='white-space:nowrap'>{emoji} {label}</td>"
            f"<td class='u'>{html.escape(c.url)}</td>"
            f"<td>{html.escape(c.detail)}</td>"
            f"<td><span class='sev' style='border-color:{color};color:{color}'>"
            f"{c.criticality} · {_sev_word(c.criticality)}</span></td>"
            f"</tr>"
        )
    body = "\n".join(rows) or (
        "<tr><td colspan='4' class='empty'>Rien à signaler.</td></tr>")

    stop_note = (f"<p class='warn'>⚠ Passage arrêté par le budget : {html.escape(stopped)}. "
                 f"Augmentez le budget ou réduisez la liste.</p>" if stopped else "")

    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>URL-sentinel — veille {when}</title>
<style>
:root{{--bg:#0f1115;--panel:#171a21;--line:#262b36;--txt:#e6e9ef;--sub:#8a8f98;--acc:#5c9bff}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--txt);font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif}}
.wrap{{max-width:1000px;margin:0 auto;padding:28px 20px}}
h1{{margin:0 0 2px;font-size:22px}}
.sub{{color:var(--sub);font-size:13px}}
.headline{{margin:18px 0;padding:14px 16px;background:var(--panel);border:1px solid var(--line);
  border-left:4px solid var(--acc);border-radius:10px;font-size:17px;font-weight:600}}
table{{width:100%;border-collapse:collapse;margin-top:10px;background:var(--panel);
  border:1px solid var(--line);border-radius:10px;overflow:hidden}}
th,td{{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);font-size:13px}}
th{{color:var(--sub);font-weight:600;background:#12151b}}
td.u{{font-family:ui-monospace,Consolas,monospace;word-break:break-all;color:#cfe}}
.sev{{border:1px solid;border-radius:6px;padding:1px 7px;font-size:12px;white-space:nowrap}}
.empty{{color:var(--sub);text-align:center;padding:20px}}
.warn{{color:#ffb84d;margin-top:14px}}
.meta{{color:var(--sub);font-size:12px;margin-top:18px}}
</style></head><body><div class="wrap">
<h1>URL-sentinel — veille</h1>
<div class="sub">{when} · {targets} cible(s) · passage #{result.get('run_id','?')}</div>
<div class="headline">{html.escape(headline)}</div>
{stop_note}
<table><thead><tr><th>Type</th><th>URL</th><th>Détail</th><th>Sévérité</th></tr></thead>
<tbody>
{body}
</tbody></table>
<p class="meta">Budget consommé : {budget.get('requests','?')} requêtes ·
{round(budget.get('bytes',0)/1024,1)} Ko · {budget.get('seconds','?')} s.
Veille passive/active bornée — cibles autorisées uniquement.</p>
</div></body></html>"""


def write_report(result: dict, targets: int, path: str = "reports/veille.html") -> str:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(render_report(result, targets), encoding="utf-8")
    return path
