"""Tests de non-régression pour le dépôt URL (hors réseau)."""
from __future__ import annotations

import gzip
import io
import zipfile

import pytest

import sources
import ranking
import discovery
import generate_urls as gen
import provenance
import activescan


# --- sources.py : listes classées -------------------------------------------------

def test_load_tranco(tmp_path):
    f = tmp_path / "tranco.csv"
    f.write_text("1,google.com\n2,youtube.com\n3,facebook.com\n", encoding="utf-8")
    assert sources.load_tranco(f) == [
        "https://google.com", "https://youtube.com", "https://facebook.com"]


def test_load_tranco_top_n(tmp_path):
    f = tmp_path / "tranco.csv"
    f.write_text("1,a.com\n2,b.com\n3,c.com\n", encoding="utf-8")
    assert sources.load_tranco(f, top_n=2) == ["https://a.com", "https://b.com"]


def test_load_domcop_header_and_column(tmp_path):
    f = tmp_path / "domcop.csv"
    f.write_text('"Rank","Domain","Open Page Rank"\n'
                 '"1","google.com","10.00"\n'
                 '"2","facebook.com","9.99"\n', encoding="utf-8")
    assert sources.load_domcop(f) == ["https://google.com", "https://facebook.com"]


def test_load_majestic_third_column(tmp_path):
    f = tmp_path / "majestic.csv"
    f.write_text("GlobalRank,TldRank,Domain,TLD,RefSubNets,RefIPs\n"
                 "1,1,google.com,com,1,1\n"
                 "2,1,facebook.com,com,1,1\n", encoding="utf-8")
    assert sources.load_majestic(f) == ["https://google.com", "https://facebook.com"]


def test_load_umbrella_from_zip(tmp_path):
    z = tmp_path / "umbrella.csv.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("top-1m.csv", "1,google.com\n2,netflix.com\n")
    assert sources.load_umbrella(z) == ["https://google.com", "https://netflix.com"]


def test_load_ranked_from_gz(tmp_path):
    g = tmp_path / "list.csv.gz"
    with gzip.open(g, "wt", encoding="utf-8") as fh:
        fh.write("1,a.com\n2,b.com\n")
    assert sources.load_tranco(g) == ["https://a.com", "https://b.com"]


def test_clean_domain_strips_scheme_and_path():
    assert sources._clean_domain("HTTPS://Example.com/path") == "example.com"
    assert sources._clean_domain('"example.org"') == "example.org"


def test_fetch_tranco_url_and_destination(monkeypatch, tmp_path):
    captured = {}

    def fake_download(url, dest, **kw):
        captured["url"] = url
        captured["dest"] = str(dest)
        return dest

    monkeypatch.setattr(sources, "_download", fake_download)
    out = sources.fetch_tranco(dest_dir=tmp_path)
    assert captured["url"] == "https://tranco-list.eu/top-1m.csv.zip"
    assert str(out).endswith("tranco-top-1m.csv.zip")


def test_tranco_now_has_fetcher():
    loader, fetcher = sources.RANKED_SOURCES["tranco"]
    assert loader is sources.load_tranco
    assert fetcher is sources.fetch_tranco


def test_discovery_load_tranco_delegates(tmp_path):
    f = tmp_path / "t.csv"
    f.write_text("1,example.com\n", encoding="utf-8")
    assert discovery.load_tranco(f) == ["https://example.com"]


# --- generate_urls.py : génération -------------------------------------------------

def test_patterns_default_no_crash_regression():
    """Régression : --patterns sans config ne doit plus lever TypeError et doit
    appliquer DEFAULT_PATTERNS."""
    out = gen.generate_all_variations(["https://exemple.fr"], patterns=True)
    assert out, "les patterns par défaut devraient produire des URL"
    assert "https://exemple.fr/graphql" in out
    assert "https://exemple.fr/robots.txt" in out


def test_patterns_custom_config(tmp_path):
    cfg = tmp_path / "p.yaml"
    pytest.importorskip("yaml")
    cfg.write_text("patterns:\n  - /only\n", encoding="utf-8")
    out = gen.generate_all_variations(
        ["https://x.fr"], patterns=True, patterns_config=str(cfg))
    assert out == ["https://x.fr/only"]


def test_deduplicate_urls_normalizes_query_order():
    urls = [
        "https://a.com/x?b=2&a=1",
        "https://a.com/x?a=1&b=2",  # même ressource, ordre de query différent
        "https://a.com/y",
    ]
    assert gen.deduplicate_urls(urls) == [
        "https://a.com/x?b=2&a=1", "https://a.com/y"]


def test_calculate_criticality_bounded():
    low = gen.calculate_criticality("https://a.com/")
    high = gen.calculate_criticality("https://a.com/admin?secret=KEY_AWS")
    assert 0 <= low <= high <= 100


def test_registrable():
    assert gen._registrable("api.exemple.com:443") == "exemple.com"
    assert gen._registrable("user@host.exemple.com") == "exemple.com"
    assert gen._registrable("localhost") == "localhost"


def test_registrable_multi_level_suffixes():
    # Le vrai bug : un suffixe public multi-niveaux ne doit pas être pris pour
    # le domaine enregistrable (sinon crt.sh est interrogé sur tout le suffixe).
    assert gen._registrable("sub.exemple.co.uk") == "exemple.co.uk"
    assert gen._registrable("truc.com.au:8443") == "truc.com.au"
    assert gen._registrable("www.site.gouv.fr") == "site.gouv.fr"
    assert gen._registrable("a.b.c.exemple.co.jp") == "exemple.co.jp"
    assert gen._registrable("exemple.co.uk") == "exemple.co.uk"
    # Le suffixe simple reste un suffixe simple.
    assert gen._registrable("deep.sub.exemple.com") == "exemple.com"
    # Adresse IPv4 littérale : son propre « domaine », pas « 1.1 ».
    assert gen._registrable("192.168.1.1") == "192.168.1.1"


# --- provenance.py : corrélation (résolution DNS parallèle) ------------------------

def test_correlate_resolves_all_apexes_in_parallel(monkeypatch):
    # La résolution DNS est parallélisée : on vérifie que TOUS les apex sont
    # résolus (aucun oublié par la concurrence) et que deux apex partageant une
    # IP sont regroupés dans un même cluster, sans toucher le réseau.
    import socket as _socket
    ip_table = {"a.com": "203.0.113.9", "b.net": "203.0.113.9", "c.org": "198.51.100.4"}
    seen = []

    def fake_gethostbyname(host):
        seen.append(host)
        return ip_table[host]

    monkeypatch.setattr(_socket, "gethostbyname", fake_gethostbyname)
    hosts = ["a.com", "b.net", "c.org"]
    clusters = provenance.correlate(hosts, registrable=gen._registrable,
                                    resolve=True, use_asn=False)
    assert sorted(seen) == ["a.com", "b.net", "c.org"]  # tous résolus
    # a.com et b.net (même IP) doivent finir ensemble.
    groups = [set(c["domaines"]) for c in clusters]
    assert any({"a.com", "b.net"} <= g for g in groups)


def test_correlate_no_resolve_skips_dns(monkeypatch):
    import socket as _socket

    def boom(host):  # ne doit jamais être appelé quand resolve=False
        raise AssertionError("DNS appelé alors que resolve=False")

    monkeypatch.setattr(_socket, "gethostbyname", boom)
    clusters = provenance.correlate(["a.com", "b.net"], registrable=gen._registrable,
                                    resolve=False, use_asn=False)
    assert isinstance(clusters, list)


def test_build_url_list_parallel_discover_merges_all_seeds(monkeypatch):
    # La découverte/crawl est parallélisée par seed : on vérifie que chaque seed
    # est traité (appel unique), que TOUTES les URL découvertes sont fusionnées
    # (rien perdu par la concurrence) et que les provenances sont correctes.
    calls = {"robots": [], "js": [], "crawl": []}

    def fake_robots(base, user_agent=None, **k):
        calls["robots"].append(base)
        host = base.rstrip("/")
        return [host + "/secret-" + host[-5:]], []  # (chemins, sitemaps)

    def fake_sitemap(url, user_agent=None, **k):
        return []  # pas de sitemap ici

    def fake_js(base, user_agent=None, **k):
        calls["js"].append(base)
        return [base.rstrip("/") + "/api/js-" + base[-5:]]

    def fake_crawl(base, user_agent=None, **k):
        calls["crawl"].append(base)
        return [base.rstrip("/") + "/page-" + base[-5:]]

    monkeypatch.setattr(discovery, "fetch_robots_paths", fake_robots)
    monkeypatch.setattr(discovery, "fetch_sitemap_urls", fake_sitemap)
    monkeypatch.setattr(discovery, "extract_js_endpoints", fake_js)
    monkeypatch.setattr(discovery, "crawl", fake_crawl)

    pmap = provenance.new_map()
    settings = {
        "seed_urls": ["https://aaa.com", "https://bbb.net"],
        "discover": True, "extract_js": True, "crawl": True,
        "paths": False, "keys": False, "patterns": False, "smtp": False,
        "api_key": False, "extensions": False, "validate": False,
        "deduplicate": True,
    }
    out = gen.build_url_list(settings, prov_map=pmap)

    # Chaque seed traité exactement une fois par source (aucun doublon/oubli).
    assert sorted(calls["robots"]) == ["https://aaa.com", "https://bbb.net"]
    assert sorted(calls["crawl"]) == ["https://aaa.com", "https://bbb.net"]
    # Les découvertes des DEUX seeds sont présentes dans la sortie fusionnée.
    assert "https://aaa.com/page-a.com" in out
    assert "https://bbb.net/page-b.net" in out
    assert "https://aaa.com/api/js-a.com" in out
    assert "https://bbb.net/api/js-b.net" in out
    # Provenance correcte sur une URL de crawl.
    assert "crawl" in pmap["https://aaa.com/page-a.com"]["sources"]


# --- ranking.py : score d'exposition -----------------------------------------------

def test_site_scores_only_counts_live():
    results = {
        "https://a.com/.env": {"valid": True},
        "https://a.com/admin": {"valid": True},
        "https://b.com/.git/config": {"valid": False},  # pas vivant -> ignoré
    }
    sites = ranking.site_scores(results)
    by_dom = {s["domain"]: s for s in sites}
    assert by_dom["a.com"]["score"] > 0
    assert ".env exposé" in by_dom["a.com"]["hits"]
    assert by_dom["b.com"]["score"] == 0
    # trié par score décroissant
    assert sites[0]["domain"] == "a.com"


def test_site_scores_capped_and_deduped():
    results = {f"https://a.com/.env{i}": {"valid": True} for i in range(10)}
    results["https://a.com/.env"] = {"valid": True}
    sites = ranking.site_scores(results)
    s = sites[0]
    assert s["score"] <= 100
    assert s["hits"] == sorted(set(s["hits"]))  # pas de doublon


# --- discovery.py : crt.sh (parsing, hors réseau) ----------------------------------

class _FakeResp:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status_code = status

    def json(self):
        import json
        return json.loads(self._payload)


def test_crtsh_parsing(monkeypatch):
    payload = (
        '[{"name_value": "a.exemple.com\\n*.exemple.com"},'
        ' {"name_value": "b.exemple.com"},'
        ' {"name_value": "autre-domaine.com"}]'
    )
    monkeypatch.setattr(discovery.requests, "get",
                        lambda *a, **k: _FakeResp(payload))
    hosts = discovery.fetch_crtsh_hosts("exemple.com")
    assert hosts == ["https://a.exemple.com", "https://b.exemple.com"]
    # wildcard ignoré, domaine hors scope ignoré
    assert "https://*.exemple.com" not in hosts
    assert all("autre-domaine.com" not in h for h in hosts)


def test_crtsh_network_error_returns_empty(monkeypatch):
    def boom(*a, **k):
        raise discovery.requests.exceptions.RequestException("down")
    monkeypatch.setattr(discovery.requests, "get", boom)
    assert discovery.fetch_crtsh_hosts("exemple.com") == []


# --- Correctifs scan « liste de domaines » (schéma, extensions, pagination) ---
def test_ensure_scheme():
    assert gen.ensure_scheme("exemple.com") == "https://exemple.com"
    assert gen.ensure_scheme("exemple.com/.env") == "https://exemple.com/.env"
    assert gen.ensure_scheme("http://x.com") == "http://x.com"
    assert gen.ensure_scheme("https://x.com/a") == "https://x.com/a"
    assert gen.ensure_scheme("") == ""


def test_build_url_list_normalise_le_schema():
    out = gen.build_url_list({"seed_urls": ["exemple.com"], "paths": True})
    assert out, "doit produire des URLs"
    assert all("://" in u for u in out), "toute URL doit avoir un schéma"
    assert any(u.startswith("https://exemple.com/") for u in out)


def test_extension_jamais_collee_a_l_hote():
    out = gen.generate_extension_variations(["https://exemple.com"])
    assert "https://exemple.com.csv" not in out  # plus d'hôte bidon
    out2 = gen.generate_extension_variations(["https://exemple.com/config"])
    assert "https://exemple.com/config.csv" in out2  # extension sur un chemin: OK


def test_pas_de_pagination_par_defaut():
    out = gen.generate_path_variations(["https://a.com"], paths=[".env"])
    assert out == ["https://a.com/.env"]
    assert not any("/page/" in u or "/v1" in u for u in out)
    deep = gen.generate_path_variations(["https://a.com"], depth=2, paths=[".env"])
    assert any("/page/1" in u for u in deep)


# --- activescan.py : scan actif cadré sur le périmètre ----------------------

def test_dns_bruteforce_keeps_only_resolving_hosts():
    # Résolveur injecté : seuls www et api "résolvent" ; dev est rejeté.
    resolved = {"www.example.com": "1.2.3.4", "api.example.com": "1.2.3.5"}

    def fake_resolve(host):
        return resolved.get(host)

    out = activescan.dns_bruteforce(
        ["example.com"], ["www", "api", "dev"], resolve_func=fake_resolve)
    assert out == ["https://api.example.com", "https://www.example.com"]


def test_dns_bruteforce_only_brutes_given_apexes():
    # Le module ne fabrique de candidats QUE pour les apex reçus (= autorisés).
    seen = []

    def fake_resolve(host):
        seen.append(host)
        return None  # rien ne résout : sortie vide

    out = activescan.dns_bruteforce(
        ["example.com"], ["www", "mail"], resolve_func=fake_resolve)
    assert out == []
    assert sorted(seen) == ["mail.example.com", "www.example.com"]
    # Aucun hôte d'un autre apex n'a été testé.
    assert all(h.endswith(".example.com") for h in seen)


def test_dns_bruteforce_empty_inputs_return_empty():
    assert activescan.dns_bruteforce([], ["www"], resolve_func=lambda h: "1.1.1.1") == []
    assert activescan.dns_bruteforce(["x.com"], [], resolve_func=lambda h: "1.1.1.1") == []


def test_param_fuzz_finds_only_reflected_params():
    # La doublure renvoie une page qui "reflète" le marqueur UNIQUEMENT quand le
    # paramètre "q" est présent ; dichotomie sur tout un lot.
    def fake_fetch(full_url):
        # full_url contient q=<marqueur> -> on renvoie le marqueur dans la page.
        from urllib.parse import urlsplit, parse_qs
        qs = parse_qs(urlsplit(full_url).query)
        vals = qs.get("q")
        if vals:
            return "<html>echo " + vals[0] + "</html>"
        return "<html>rien</html>"

    params = ["a", "b", "q", "c", "d", "e"]
    out = activescan.param_fuzz(
        ["https://example.com/search"], params, batch=3, marker="zqMARKER",
        fetch_func=fake_fetch)
    assert out == ["https://example.com/search?q=zqMARKER"]


def test_param_fuzz_respects_max_urls():
    fuzzed = []

    def fake_fetch(full_url):
        from urllib.parse import urlsplit
        fuzzed.append(urlsplit(full_url).path)
        return "rien"  # aucun reflet

    urls = ["https://example.com/a", "https://example.com/b", "https://example.com/c"]
    activescan.param_fuzz(urls, ["x"], max_urls=2, fetch_func=fake_fetch)
    # Seuls les 2 premiers chemins ont été sondés (max_urls respecté).
    assert set(fuzzed) == {"/a", "/b"}


def test_param_fuzz_preserves_existing_query():
    def fake_fetch(full_url):
        from urllib.parse import urlsplit, parse_qs
        qs = parse_qs(urlsplit(full_url).query)
        return "echo " + qs["token"][0] if "token" in qs else "rien"

    out = activescan.param_fuzz(
        ["https://example.com/p?lang=fr"], ["token"], marker="zqM", fetch_func=fake_fetch)
    assert len(out) == 1
    assert "lang=fr" in out[0] and "token=zqM" in out[0]


def test_run_pipeline_dns_brute_confined_to_scope(monkeypatch):
    # Le brute DNS ne reçoit QUE les apex déclarés (périmètre), et son résultat
    # rejoint les URL avec la provenance "dns_brute".
    captured = {}

    def fake_brute(apexes, labels, **k):
        captured["apexes"] = list(apexes)
        return ["https://admin.example.com"]

    monkeypatch.setattr(activescan, "dns_bruteforce", fake_brute)
    # Pas de réseau : pas de wordlist chargée via disque -> on injecte des labels.
    monkeypatch.setattr(gen.discovery, "load_wordlist", lambda p: ["admin"])

    settings = {
        "seed_urls": ["https://example.com"],
        "paths": False, "keys": False, "patterns": False, "smtp": False,
        "api_key": False, "extensions": False, "validate": False,
        "correlate": False, "rank": False,
        "dns_brute": True, "dns_brute_wordlist": "whatever",
    }
    out = gen.run_pipeline(settings)
    assert captured["apexes"] == ["example.com"]
    assert "https://admin.example.com" in out["urls"]
    assert "dns_brute" in out["provenance"]["https://admin.example.com"]["sources"]
    # L'hôte bruté est un sous-domaine de l'apex autorisé -> dans le périmètre.
    assert out["scope"]["enforce"] is True


def test_run_pipeline_param_fuzz_confined_to_in_scope(monkeypatch):
    # Le fuzzing ne reçoit que des URL EN PÉRIMÈTRE et ses candidats sont tagués.
    captured = {}

    def fake_fuzz(urls, params, **k):
        captured["urls"] = list(urls)
        return ["https://example.com/?q=zqM"]

    monkeypatch.setattr(activescan, "param_fuzz", fake_fuzz)
    monkeypatch.setattr(gen.discovery, "load_wordlist", lambda p: ["q"])

    settings = {
        "seed_urls": ["https://example.com"],
        "paths": False, "keys": False, "patterns": False, "smtp": False,
        "api_key": False, "extensions": False, "validate": False,
        "correlate": False, "rank": False,
        "param_fuzz": True, "param_fuzz_wordlist": "whatever",
    }
    out = gen.run_pipeline(settings)
    # Toutes les cibles passées au fuzzer sont dans le périmètre déclaré.
    assert all("example.com" in u for u in captured["urls"])
    assert "https://example.com/?q=zqM" in out["urls"]
    assert "param_fuzz" in out["provenance"]["https://example.com/?q=zqM"]["sources"]
