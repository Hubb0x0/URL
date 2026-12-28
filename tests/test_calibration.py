"""Tests de non-régression pour la calibration soft-404 (hors réseau).

Couvre la fonctionnalité clé : un vrai hit (real_hit) n'est retenu que si la
réponse DIFFÈRE de la réponse par défaut du site, ce qui élimine les faux 200
des sites catch-all / SPA. La session HTTP est mockée (aucun réseau).
"""
from __future__ import annotations

from datetime import timedelta
from urllib.parse import urlparse

import pytest

import validation
import ranking


# --- _differs : logique pure ------------------------------------------------------

def test_differs_no_baseline_falls_back_to_valid():
    assert validation._differs({"status": 200, "length": 100, "ctype": "text/html"}, None) is True
    assert validation._differs({"status": 404, "length": 100, "ctype": "text/html"}, None) is False


def test_differs_same_as_baseline_is_not_a_hit():
    base = {"status": 200, "length": 1000, "ctype": "text/html"}
    # Même code, même famille de type, taille quasi identique => pas un vrai hit.
    assert validation._differs({"status": 200, "length": 1010, "ctype": "text/html"}, base) is False


def test_differs_on_status_length_or_ctype():
    base = {"status": 200, "length": 1000, "ctype": "text/html"}
    # Taille très différente
    assert validation._differs({"status": 200, "length": 9000, "ctype": "text/html"}, base) is True
    # Type non-HTML là où le défaut est HTML (signal fort pour un vrai .env)
    assert validation._differs({"status": 200, "length": 1000, "ctype": "text/plain"}, base) is True
    # Statut valide différent du défaut (défaut 404, mais la page répond 200)
    base_404 = {"status": 404, "length": 50, "ctype": "text/html"}
    assert validation._differs({"status": 200, "length": 1200, "ctype": "text/html"}, base_404) is True


def test_differs_error_status_never_hit():
    base = {"status": 404, "length": 50, "ctype": "text/html"}
    assert validation._differs({"status": 500, "length": 50, "ctype": "text/html"}, base) is False


# --- Session HTTP mockée ----------------------------------------------------------

class _FakeResp:
    def __init__(self, status, body, ctype, url):
        self.status_code = status
        self.content = body.encode() if isinstance(body, str) else body
        self.text = body if isinstance(body, str) else body.decode("utf-8", "ignore")
        self.headers = {"Content-Type": ctype}
        self.url = url
        self.history = []
        self.elapsed = timedelta(0)


def _route(url):
    """catch-all : 200 HTML pour tout. real : vrai .env en text/plain, 404 sinon."""
    p = urlparse(url)
    if p.netloc == "catch":
        return _FakeResp(200, "<html><body>app SPA</body></html>", "text/html", url)
    if p.netloc == "real":
        if p.path == "/.env":
            return _FakeResp(200, "MAIL_HOST=smtp.example.com\nMAIL_PASSWORD=s3cr3t\n",
                             "text/plain", url)
        if p.path in ("", "/"):
            return _FakeResp(200, "<html>home</html>", "text/html", url)
        return _FakeResp(404, "<html>not found</html>", "text/html", url)
    raise AssertionError("origine inattendue: " + url)


class _FakeSession:
    def get(self, url, **kw):
        return _route(url)

    def request(self, method, url, **kw):
        return _route(url)


@pytest.fixture
def fake_http(monkeypatch):
    monkeypatch.setattr(validation, "_session", lambda *a, **k: _FakeSession())
    validation.clear_baselines()
    yield
    validation.clear_baselines()


def test_calibration_filters_catchall(fake_http):
    urls = ["http://catch/.env", "http://real/.env"]
    res = validation.validate_urls(urls, threads=2, calibrate=True)
    # Site catch-all : /.env renvoie le défaut HTML => PAS un vrai hit.
    assert res["http://catch/.env"]["valid"] is True
    assert res["http://catch/.env"]["real_hit"] is False
    # Vrai .env (text/plain, distinct du défaut 404) => vrai hit.
    assert res["http://real/.env"]["real_hit"] is True
    assert res["http://real/.env"]["content_type"] == "text/plain"


def test_no_calibration_keeps_false_positive(fake_http):
    # Sans calibration, l'ancien comportement (status < 400) laisse passer le catch-all.
    res = validation.validate_urls(["http://catch/.env"], threads=1, calibrate=False)
    assert res["http://catch/.env"]["real_hit"] is True


def test_ranking_uses_real_hit(fake_http):
    urls = ["http://catch/", "http://catch/.env", "http://real/", "http://real/.env"]
    res = validation.validate_urls(urls, threads=3, calibrate=True)
    scores = {s["domain"]: s for s in ranking.site_scores(res)}
    # Le catch-all n'inflationne plus le score ; le vrai .env le fait monter.
    assert scores["catch"]["score"] == 0
    assert scores["real"]["score"] >= 40
    assert ".env exposé" in scores["real"]["hits"]
