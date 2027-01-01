"""Tests du tier UHQ (verify.py) — en particulier la garantie « ne lève jamais »,
qui protège la fin du scan (la vérif de contenu est la dernière étape avant
l'écriture des fichiers : une exception ici ferait tout perdre)."""

from urllib3.exceptions import LocationParseError

import verify


def test_classify_known_kinds():
    assert verify.classify("http://s.test/.env")[0] == "env"
    assert verify.classify("http://s.test/.env.local")[0] == "env"
    assert verify.classify("http://s.test/.git/config")[0] == "git_config"
    assert verify.classify("http://s.test/actuator/env")[0] == "actuator_env"
    assert verify.classify("http://s.test/app.js.map")[0] == "source_map"
    assert verify.classify("http://s.test/db.sql")[0] == "sql_dump"
    assert verify.classify("http://s.test/index.html") is None


def test_classify_malformed_url_never_raises():
    # Contrat : classify ne lève JAMAIS, quelle que soit l'URL. urlsplit peut
    # lever ValueError (ex. IPv6 non fermé "[bad") -> avalé, renvoie None.
    for u in ("http://[bad/.env", "not a url at all", "http://h:99999/.env",
              "", "://", "http://", "ht!tp://x\x00/.env"):
        verify.classify(u)  # ne doit pas lever
    assert verify.classify("http://[bad/.env") is None  # urlsplit a levé -> None


def test_verify_exposure_never_raises_on_locationparseerror(monkeypatch):
    # Reproduit le crash « aucune URL » : requests/urllib3 lève une
    # LocationParseError BRUTE (pas une RequestException) sur un hôte malformé.
    def boom(*a, **k):
        raise LocationParseError("cdn...%3C")

    monkeypatch.setattr(verify.requests, "get", boom)
    r = verify.verify_exposure("http://cdn...%3C/.env")
    assert r["confirmed"] is False
    assert r["kind"] == "env"
    assert "erreur" in r["reason"]


def test_verify_exposure_unknown_type_does_no_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("ne doit pas toucher le réseau pour un type inconnu")

    monkeypatch.setattr(verify.requests, "get", boom)
    r = verify.verify_exposure("http://s.test/index.html")
    assert r["confirmed"] is False
    assert r["kind"] == ""


def test_verify_many_with_malformed_batch_does_not_raise(monkeypatch):
    def boom(*a, **k):
        raise LocationParseError("x")

    monkeypatch.setattr(verify.requests, "get", boom)
    res = verify.verify_many(["http://x/.env", "http://y/.git/config"])
    assert len(res) == 2
    assert all(v["confirmed"] is False for v in res.values())


def test_signature_verifiers():
    assert verify._env("A=1\nB=2\n", b"", "", 200) is True
    assert verify._env("rien\n", b"", "", 200) is False
    assert verify._sql("INSERT INTO users VALUES(1)", b"", "", 200) is True
    assert verify._git_config("[core]\nrepositoryformatversion = 0\n", b"", "", 200) is True
    assert verify._key("-----BEGIN RSA PRIVATE KEY-----\n", b"", "", 200) is True
    assert verify._compose("services:\n  web:\n    image: nginx\n", b"", "", 200) is True


def test_html_page_is_rejected(monkeypatch):
    # Un /.env qui renvoie une page HTML (soft-200) ne doit PAS être confirmé.
    class _Resp:
        status_code = 200
        headers = {"Content-Type": "text/html"}

        def iter_content(self, n):
            yield b"<!doctype html><html><body>oops</body></html>"

        def close(self):
            pass

    monkeypatch.setattr(verify.requests, "get", lambda *a, **k: _Resp())
    r = verify.verify_exposure("http://s.test/.env")
    assert r["confirmed"] is False
    assert r["reason"] == "page HTML"


def test_real_env_is_confirmed(monkeypatch):
    class _Resp:
        status_code = 200
        headers = {"Content-Type": "text/plain"}

        def iter_content(self, n):
            yield b"APP_KEY=base64:abc\nDB_PASSWORD=secret\nDB_HOST=localhost\n"

        def close(self):
            pass

    monkeypatch.setattr(verify.requests, "get", lambda *a, **k: _Resp())
    r = verify.verify_exposure("http://s.test/.env")
    assert r["confirmed"] is True
    assert r["kind"] == "env"
