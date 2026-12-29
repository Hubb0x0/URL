#!/usr/bin/env python3
"""monitor.py - Moteur de veille (ASM) : probing léger, snapshots, diff.

Principe (voir README, section « Veille ») : on NE re-scanne PAS tout. À
chaque passage on sonde un petit jeu de chemins à valeur sur des cibles
*autorisées*, on enregistre un instantané compact (statut + empreinte), et on
compare au passage précédent pour ne remonter que les CHANGEMENTS.

Garde-fous intégrés — c'est ce qui rend une veille quotidienne faisable :
  - Budget : plafond dur de requêtes / octets / secondes par passage.
  - RateLimiter : délai minimal PAR hôte (politesse, pas de ban).
  - Probing léger : GET avec en-tête Range (premiers Ko) → on ne télécharge
    jamais les pages entières ; on hashe une tranche pour détecter un change.
  - Calibration soft-404 : un « vrai hit » ne compte que s'il diffère de la
    réponse bidon de référence du domaine (tue les catch-all).
"""
from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlsplit

import requests

DEFAULT_USER_AGENT = "URL-sentinel/1.0 (+authorized-monitoring)"
DEFAULT_RANGE_BYTES = 16384  # on ne lit que les premiers Ko pour l'empreinte


# --------------------------------------------------------------------------
# Budget : un passage ne peut JAMAIS exploser (mur « temps/débit »).
# --------------------------------------------------------------------------
class BudgetExceeded(Exception):
    """Levée quand un plafond du budget est atteint ; le passage s'arrête net."""


@dataclass
class Budget:
    max_requests: int = 2000
    max_seconds: float = 300.0
    max_bytes: int = 50 * 1024 * 1024
    _req: int = 0
    _bytes: int = 0
    _start: float = field(default_factory=time.monotonic)

    def charge_request(self) -> None:
        self._req += 1
        self._check()

    def add_bytes(self, n: int) -> None:
        self._bytes += max(0, n)
        self._check()

    def _check(self) -> None:
        if self._req > self.max_requests:
            raise BudgetExceeded(f"max_requests atteint ({self.max_requests})")
        if self._bytes > self.max_bytes:
            raise BudgetExceeded(f"max_bytes atteint ({self.max_bytes})")
        if time.monotonic() - self._start > self.max_seconds:
            raise BudgetExceeded(f"max_seconds atteint ({self.max_seconds:.0f}s)")

    def stats(self) -> Dict[str, float]:
        return {
            "requests": self._req,
            "bytes": self._bytes,
            "seconds": round(time.monotonic() - self._start, 1),
        }


# --------------------------------------------------------------------------
# RateLimiter : délai minimal par hôte (mur « ban »).
# --------------------------------------------------------------------------
class RateLimiter:
    def __init__(self, per_host_delay: float = 1.0):
        self.delay = max(0.0, per_host_delay)
        self._last: Dict[str, float] = {}
        self._lock = threading.Lock()

    def wait(self, host: str) -> None:
        if self.delay <= 0:
            return
        with self._lock:
            now = time.monotonic()
            due = self._last.get(host, 0.0) + self.delay
            if due > now:
                time.sleep(due - now)
                now = time.monotonic()
            self._last[host] = now


# --------------------------------------------------------------------------
# Probe : résultat d'une sonde légère.
# --------------------------------------------------------------------------
@dataclass
class Probe:
    url: str
    status: Optional[int] = None
    ctype: str = ""
    length: Optional[int] = None
    content_hash: str = ""
    real_hit: bool = False
    criticality: int = 0
    error: str = ""


def _host(url: str) -> str:
    return urlsplit(url).netloc


def _origin(url: str) -> str:
    s = urlsplit(url)
    return f"{s.scheme}://{s.netloc}" if s.scheme else f"https://{s.netloc}"


def _join(base: str, path: str) -> str:
    return base.rstrip("/") + "/" + path.lstrip("/")


def _session(user_agent: str) -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": user_agent, "Accept": "*/*"})
    return s


# Mots-clés -> criticité (0..100). Approché mais suffisant pour prioriser.
_CRIT = [
    (("/.env", "credentials", "id_rsa", ".ssh", "secret", ".pem", ".key",
      "aws", ".git/config", ".git-credentials"), 90),
    ((".sql", "dump", "backup", ".bak", ".old", "~", ".tar", ".zip"), 70),
    ((".git", ".svn", ".hg", "config", "settings", ".yml", ".yaml", ".ini"), 55),
    (("admin", "phpinfo", "server-status", "actuator", "debug", ".log"), 40),
]


def criticality_for(url: str) -> int:
    low = url.lower()
    for kws, score in _CRIT:
        if any(k in low for k in kws):
            return score
    return 10


def probe_url(url: str, session: requests.Session, budget: Budget,
              timeout: int = 10, range_bytes: int = DEFAULT_RANGE_BYTES) -> Probe:
    """Sonde légère : un seul GET borné (en-tête Range), empreinte d'une tranche."""
    p = Probe(url=url)
    budget.charge_request()
    try:
        r = session.get(url, timeout=timeout, stream=True, allow_redirects=True,
                        headers={"Range": f"bytes=0-{range_bytes - 1}"})
        p.status = r.status_code
        p.ctype = r.headers.get("Content-Type", "").split(";")[0].strip().lower()
        body = b""
        for chunk in r.iter_content(4096):
            body += chunk
            if len(body) >= range_bytes:
                break
        body = body[:range_bytes]
        r.close()
        p.length = len(body)
        p.content_hash = hashlib.sha256(body).hexdigest()[:16]
        budget.add_bytes(len(body))
    except requests.RequestException as e:
        p.error = type(e).__name__
    return p


def _is_real_hit(p: Probe, baseline: Optional[Probe]) -> bool:
    """Vrai hit = répond 200 ET diffère nettement de la référence bidon (404)."""
    if p.status != 200:
        return False
    if baseline is None or baseline.status != 200:
        return True  # pas de catch-all : un 200 est significatif
    if p.ctype != baseline.ctype:
        return True
    if p.content_hash and p.content_hash != baseline.content_hash:
        return abs((p.length or 0) - (baseline.length or 0)) > 64
    return False


def _baseline(origin: str, session: requests.Session, budget: Budget,
              timeout: int, range_bytes: int) -> Probe:
    bogus = _join(origin, uuid.uuid4().hex + "-sentinel-404")
    return probe_url(bogus, session, budget, timeout, range_bytes)


# --------------------------------------------------------------------------
# Instantanés (SQLite).
# --------------------------------------------------------------------------
_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at TEXT, finished_at TEXT, targets INTEGER, changes INTEGER);
CREATE TABLE IF NOT EXISTS findings(
  run_id INTEGER, url TEXT, host TEXT, status INTEGER, ctype TEXT,
  length INTEGER, content_hash TEXT, real_hit INTEGER, criticality INTEGER,
  PRIMARY KEY(run_id, url));
"""


class SnapshotStore:
    def __init__(self, path: str = "state/sentinel.db"):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        # timeout + busy_timeout : si un autre passage tient le verrou, on
        # attend au lieu de bloquer indéfiniment. WAL : lecteurs concurrents.
        self.db = sqlite3.connect(path, timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA busy_timeout=30000")
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            pass
        self.db.executescript(_SCHEMA)

    def start_run(self, targets: int) -> int:
        cur = self.db.execute(
            "INSERT INTO runs(started_at, targets) VALUES(?, ?)",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), targets))
        self.db.commit()
        return cur.lastrowid

    def record(self, run_id: int, p: Probe) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO findings(run_id, url, host, status, ctype, "
            "length, content_hash, real_hit, criticality) VALUES(?,?,?,?,?,?,?,?,?)",
            (run_id, p.url, _host(p.url), p.status, p.ctype, p.length,
             p.content_hash, int(p.real_hit), p.criticality))

    def finish_run(self, run_id: int, changes: int) -> None:
        self.db.execute(
            "UPDATE runs SET finished_at=?, changes=? WHERE id=?",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), changes, run_id))
        self.db.commit()

    def last_run_before(self, run_id: int) -> Optional[int]:
        row = self.db.execute(
            "SELECT id FROM runs WHERE id<? AND finished_at IS NOT NULL "
            "ORDER BY id DESC LIMIT 1", (run_id,)).fetchone()
        return row["id"] if row else None

    def findings(self, run_id: Optional[int]) -> Dict[str, dict]:
        if run_id is None:
            return {}
        rows = self.db.execute(
            "SELECT url, status, ctype, length, content_hash, real_hit, criticality "
            "FROM findings WHERE run_id=?", (run_id,)).fetchall()
        return {r["url"]: dict(r) for r in rows}


# --------------------------------------------------------------------------
# Diff : ce qui a changé entre deux passages.
# --------------------------------------------------------------------------
@dataclass
class Change:
    kind: str       # exposed | new | status | content | gone
    url: str
    detail: str
    criticality: int


_KIND_ORDER = {"exposed": 0, "new": 1, "status": 2, "content": 3, "gone": 4}


def diff_runs(prev: Dict[str, dict], curr: Dict[str, dict]) -> List[Change]:
    out: List[Change] = []
    for url, c in curr.items():
        p = prev.get(url)
        hit = bool(c["real_hit"])
        if p is None:
            if hit:
                out.append(Change("new", url, f"nouveau (statut {c['status']})",
                                  c["criticality"]))
            continue
        if hit and not p["real_hit"]:
            out.append(Change("exposed", url, "nouvellement exposé",
                              max(c["criticality"], 1)))
        elif c["status"] != p["status"]:
            out.append(Change("status", url, f"{p['status']} → {c['status']}",
                              c["criticality"] if hit else 0))
        elif hit and c["content_hash"] != p["content_hash"]:
            out.append(Change("content", url, "contenu modifié", c["criticality"]))
    for url, p in prev.items():
        if url not in curr and p["real_hit"]:
            out.append(Change("gone", url, "a disparu", p["criticality"]))
    out.sort(key=lambda x: (_KIND_ORDER.get(x.kind, 9), -x.criticality))
    return out


# --------------------------------------------------------------------------
# Orchestration d'un passage.
# --------------------------------------------------------------------------
def run_monitor(targets: List[str], paths: List[str], store: SnapshotStore,
                budget: Optional[Budget] = None, rate: float = 1.0,
                timeout: int = 10, user_agent: str = DEFAULT_USER_AGENT,
                range_bytes: int = DEFAULT_RANGE_BYTES, progress=None) -> dict:
    """Un passage de veille : sonde cibles × chemins, enregistre, diffe."""
    budget = budget or Budget()
    rl = RateLimiter(rate)
    session = _session(user_agent)
    run_id = store.start_run(len(targets))
    baselines: Dict[str, Probe] = {}
    stopped: Optional[str] = None
    probed = 0
    try:
        for base in targets:
            origin = _origin(base)
            if origin not in baselines:
                rl.wait(_host(origin))
                baselines[origin] = _baseline(origin, session, budget, timeout, range_bytes)
            for path in paths:
                url = _join(base, path)
                rl.wait(_host(url))
                p = probe_url(url, session, budget, timeout, range_bytes)
                p.real_hit = _is_real_hit(p, baselines[origin])
                p.criticality = criticality_for(url) if p.real_hit else 0
                store.record(run_id, p)
                probed += 1
                if progress:
                    progress(origin, probed)
    except BudgetExceeded as e:
        stopped = str(e)
    prev_id = store.last_run_before(run_id)
    curr = store.findings(run_id)
    prev = store.findings(prev_id)
    changes = diff_runs(prev, curr)
    store.finish_run(run_id, len(changes))
    return {
        "run_id": run_id, "prev_id": prev_id, "changes": changes,
        "findings": curr, "budget": budget.stats(), "stopped": stopped,
        "first_run": prev_id is None,
    }
