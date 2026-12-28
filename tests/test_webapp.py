"""Tests du durcissement de l'interface web (ignorés si Flask absent)."""
from __future__ import annotations

import pytest

pytest.importorskip("flask")
pytest.importorskip("jinja2")

import webapp  # noqa: E402


def _client(port=8711):
    return webapp.create_app(host="127.0.0.1", port=port).test_client()


def test_rejects_foreign_host():
    c = _client()
    resp = c.get("/", headers={"Host": "evil.example"})
    assert resp.status_code == 403


def test_rejects_foreign_origin():
    c = _client()
    resp = c.post(
        "/run",
        headers={"Host": "localhost:8711", "Origin": "http://evil.example",
                 "Content-Type": "application/json"},
        json={"seeds": "https://a.com"},
    )
    assert resp.status_code == 403


def test_allows_local_host():
    c = _client()
    resp = c.get("/", headers={"Host": "localhost:8711"})
    assert resp.status_code == 200
    assert resp.headers.get("Content-Security-Policy")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"


def test_run_requires_json_content_type():
    c = _client()
    resp = c.post("/run", headers={"Host": "localhost:8711"}, data="seeds=x")
    assert resp.status_code == 400


def test_run_requires_a_seed():
    c = _client()
    resp = c.post("/run", headers={"Host": "localhost:8711",
                                   "Content-Type": "application/json"}, json={})
    assert resp.status_code == 400


def test_prune_jobs_caps_finished():
    webapp._JOBS.clear()
    for i in range(webapp._MAX_JOBS + 5):
        webapp._JOBS[f"j{i}"] = {"done": True}
    webapp._prune_jobs()
    assert len(webapp._JOBS) <= webapp._MAX_JOBS
    webapp._JOBS.clear()
