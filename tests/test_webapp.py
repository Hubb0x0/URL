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


def test_download_rejects_unknown_name():
    c = _client()
    webapp._JOBS.clear()
    webapp._JOBS["t1"] = {"done": True, "saved_dir": "results/whatever"}
    resp = c.get("/download/t1/secrets.env", headers={"Host": "localhost:8711"})
    assert resp.status_code == 404
    webapp._JOBS.clear()


def test_download_unknown_job():
    c = _client()
    webapp._JOBS.clear()
    resp = c.get("/download/nope/urls.txt", headers={"Host": "localhost:8711"})
    assert resp.status_code == 404


def test_download_streams_saved_file(tmp_path):
    c = _client()
    (tmp_path / "urls.txt").write_text("https://a.com\nhttps://b.com\n", encoding="utf-8")
    webapp._JOBS.clear()
    webapp._JOBS["t2"] = {"done": True, "saved_dir": str(tmp_path)}
    resp = c.get("/download/t2/urls.txt", headers={"Host": "localhost:8711"})
    assert resp.status_code == 200
    assert b"https://a.com" in resp.data
    assert "attachment" in resp.headers.get("Content-Disposition", "")
    webapp._JOBS.clear()


def test_status_returns_preview_fields():
    c = _client()
    webapp._JOBS.clear()
    webapp._JOBS["t3"] = {"done": True, "rows": [{"url": "https://a.com"}],
                          "rows_total": 22070, "rows_truncated": True}
    resp = c.get("/status/t3", headers={"Host": "localhost:8711"})
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["rows_total"] == 22070
    assert body["rows_truncated"] is True
    assert len(body["rows"]) == 1  # aperçu, pas les 22070 lignes
    webapp._JOBS.clear()
