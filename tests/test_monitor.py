"""Tests du moteur de veille — entièrement hors-réseau (sondes mockées)."""
import time

import pytest

import monitor
import report as report_mod
import integrations


# --- Budget --------------------------------------------------------------
def test_budget_requests():
    b = monitor.Budget(max_requests=2)
    b.charge_request()
    b.charge_request()
    with pytest.raises(monitor.BudgetExceeded):
        b.charge_request()


def test_budget_bytes():
    b = monitor.Budget(max_bytes=100)
    b.add_bytes(60)
    with pytest.raises(monitor.BudgetExceeded):
        b.add_bytes(60)


# --- RateLimiter ---------------------------------------------------------
def test_rate_limiter_enforces_delay():
    rl = monitor.RateLimiter(per_host_delay=0.05)
    t0 = time.monotonic()
    rl.wait("h")            # immédiat
    rl.wait("h")            # doit attendre ~0.05s
    assert time.monotonic() - t0 >= 0.045
    # hôte différent : pas d'attente héritée
    t1 = time.monotonic()
    rl.wait("autre")
    assert time.monotonic() - t1 < 0.04


# --- criticité -----------------------------------------------------------
def test_criticality_ranking():
    assert monitor.criticality_for("http://x/.env") >= 85
    assert monitor.criticality_for("http://x/backup.sql") >= 60
    assert monitor.criticality_for("http://x/page.html") <= 15


# --- real_hit (calibration) ---------------------------------------------
def test_real_hit_vs_baseline():
    base = monitor.Probe("b", status=200, ctype="text/html", length=20, content_hash="a")
    catchall = monitor.Probe("c", status=200, ctype="text/html", length=20, content_hash="a")
    real = monitor.Probe("r", status=200, ctype="text/plain", length=50, content_hash="z")
    assert monitor._is_real_hit(catchall, base) is False   # identique à la baseline
    assert monitor._is_real_hit(real, base) is True        # type/contenu différents
    base404 = monitor.Probe("b", status=404)
    assert monitor._is_real_hit(monitor.Probe("x", status=200), base404) is True


# --- diff ----------------------------------------------------------------
def _f(status, hit, crit=90, h="h"):
    return {"status": status, "ctype": "", "length": 1, "content_hash": h,
            "real_hit": hit, "criticality": crit}


def test_diff_detects_exposed_new_gone():
    prev = {
        "http://a/.env": _f(404, 0),
        "http://a/old": _f(200, 1, 50),
    }
    curr = {
        "http://a/.env": _f(200, 1),          # exposé (404->200, hit)
        "http://a/new": _f(200, 1, 70),       # nouveau
    }
    changes = monitor.diff_runs(prev, curr)
    kinds = {(c.kind, c.url) for c in changes}
    assert ("exposed", "http://a/.env") in kinds
    assert ("new", "http://a/new") in kinds
    assert ("gone", "http://a/old") in kinds
    # exposed passe en premier (tri par gravité)
    assert changes[0].kind == "exposed"


def test_diff_content_change():
    prev = {"http://a/f": _f(200, 1, 70, h="h1")}
    curr = {"http://a/f": _f(200, 1, 70, h="h2")}
    changes = monitor.diff_runs(prev, curr)
    assert [c.kind for c in changes] == ["content"]


# --- SnapshotStore -------------------------------------------------------
def test_store_roundtrip(tmp_path):
    store = monitor.SnapshotStore(str(tmp_path / "s.db"))
    rid = store.start_run(1)
    store.record(rid, monitor.Probe("http://a/.env", status=200, ctype="text/plain",
                                    length=10, content_hash="h", real_hit=True, criticality=90))
    store.finish_run(rid, 0)
    got = store.findings(rid)
    assert got["http://a/.env"]["real_hit"] == 1
    assert store.last_run_before(rid) is None
    rid2 = store.start_run(1)
    store.finish_run(rid2, 0)
    assert store.last_run_before(rid2) == rid


# --- run_monitor end-to-end (probe mockée) -------------------------------
def _install_fake_probe(monkeypatch, state):
    def fake(url, session, budget, timeout=10, range_bytes=0):
        budget.charge_request()
        p = monitor.Probe(url=url)
        if "catchall" in url:                       # catch-all : tout en 200 html
            p.status, p.ctype, p.length, p.content_hash = 200, "text/html", 20, "same"
        elif url.endswith("/.env") and "real" in url:
            if state["env_live"]:
                p.status, p.ctype, p.length, p.content_hash = 200, "text/plain", 50, "envhash"
            else:
                p.status, p.ctype, p.length, p.content_hash = 404, "text/html", 10, "n404"
        else:                                       # baseline bidon + autres -> 404
            p.status, p.ctype, p.length, p.content_hash = 404, "text/html", 10, "n404"
        return p
    monkeypatch.setattr(monitor, "probe_url", fake)


def test_run_monitor_detects_newly_exposed(monkeypatch, tmp_path):
    state = {"env_live": False}
    _install_fake_probe(monkeypatch, state)
    store = monitor.SnapshotStore(str(tmp_path / "s.db"))
    targets = ["http://catchall.test", "http://real.test"]
    paths = [".env"]

    # Passage 1 : rien d'exposé (le .env réel est encore 404).
    r1 = monitor.run_monitor(targets, paths, store, rate=0)
    assert r1["first_run"] is True
    assert all(c.kind != "exposed" for c in r1["changes"])
    # le catch-all n'est jamais un vrai hit
    assert r1["findings"]["http://catchall.test/.env"]["real_hit"] == 0

    # Passage 2 : le .env réel apparaît -> doit être signalé « exposed ».
    state["env_live"] = True
    r2 = monitor.run_monitor(targets, paths, store, rate=0)
    exposed = [c for c in r2["changes"] if c.kind == "exposed"]
    assert len(exposed) == 1
    assert exposed[0].url == "http://real.test/.env"
    assert exposed[0].criticality >= 85
    # le catch-all n'a toujours pas bougé
    assert all("catchall" not in c.url for c in r2["changes"])


def test_budget_stops_run(monkeypatch, tmp_path):
    state = {"env_live": True}
    _install_fake_probe(monkeypatch, state)
    store = monitor.SnapshotStore(str(tmp_path / "s.db"))
    # budget minuscule : le passage doit s'arrêter proprement, pas planter
    budget = monitor.Budget(max_requests=1)
    r = monitor.run_monitor(["http://real.test"], [".env", "admin"], store,
                            budget=budget, rate=0)
    assert r["stopped"] is not None


# --- report --------------------------------------------------------------
def test_report_html(tmp_path):
    result = {"run_id": 1, "first_run": False, "stopped": None,
              "budget": {"requests": 3, "bytes": 100, "seconds": 0.2},
              "changes": [monitor.Change("exposed", "http://a/.env", "nouvellement exposé", 90)]}
    html = report_mod.render_report(result, targets=1)
    assert "URL-sentinel" in html and ".env" in html and "exposé" in html
    out = report_mod.write_report(result, 1, str(tmp_path / "r.html"))
    assert (tmp_path / "r.html").exists()


# --- integrations (outils absents) ---------------------------------------
def test_integrations_absent(monkeypatch):
    monkeypatch.setattr(integrations.shutil, "which", lambda b: None)
    assert integrations.available("nuclei") is False
    assert integrations.run_subfinder("exemple.com") == []
    assert integrations.run_nuclei(["http://a"]) == []
    assert integrations.tools_status()["httpx"] is False
