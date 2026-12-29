"""Tests du sélecteur de flux clearkey (clearkey_feed.py)."""
import clearkey_feed as cf


# --- canonicalisation --------------------------------------------------------
def test_canonicalize_sorts_params_and_drops_tracking_and_fragment():
    a = cf.canonicalize("http://a.com/x?b=2&utm_source=nl&a=1#frag")
    b = cf.canonicalize("http://a.com/x?a=1&b=2")
    assert a == b == "http://a.com/x?a=1&b=2"


def test_canonicalize_keeps_useful_params():
    # id/file/path sont précieux en recon : on NE les retire pas.
    assert cf.canonicalize("https://a.com/p?id=42") == "https://a.com/p?id=42"


def test_canonicalize_default_port_and_case_and_slashes():
    assert cf.canonicalize("HTTPS://A.com:443//a/./b/../c") == "https://a.com/a/c"


def test_canonicalize_preserves_trailing_slash():
    assert cf.canonicalize("http://a.com/dir/") == "http://a.com/dir/"


def test_canonicalize_rejects_non_http():
    assert cf.canonicalize("mailto:x@a.com") is None
    assert cf.canonicalize("javascript:alert(1)") is None


# --- déchet / risque ---------------------------------------------------------
def test_junk_assets():
    assert cf.is_junk_asset("http://a.com/logo.png")
    assert cf.is_junk_asset("http://a.com/style.css")
    assert not cf.is_junk_asset("http://a.com/app.js")
    assert not cf.is_junk_asset("http://a.com/app.js.map")  # .map gardé


def test_risk_rank_flags_sensitive_endpoints():
    for u in ["http://a.com/.env", "http://a.com/.git/config",
              "http://a.com/app.js.map", "http://a.com/api/users",
              "http://a.com/login", "http://a.com/sitemap.xml"]:
        assert cf.is_risk(u), u
    assert not cf.is_risk("http://a.com/cat/widget-284400")  # fiche produit


# --- signature de template ---------------------------------------------------
def test_template_signature_collapses_catalog():
    s1 = cf.template_signature("http://a.com/cat/widget-p-284425")
    s2 = cf.template_signature("http://a.com/cat/widget-p-284426")
    assert s1 == s2
    # un chemin différent ne collapse pas
    assert cf.template_signature("http://a.com/about") != s1


# --- build_feed : collapse, budget, risque en tête ---------------------------
def test_feed_collapses_templates_to_reps():
    urls = [f"http://a.com/cat/widget-p-{284400 + i}" for i in range(10)]
    out = cf.build_feed(urls, reps_per_template=3, misc_per_host=50, host_cap=50)
    assert len(out["feed"]) == 3
    assert out["stats"]["collapses"] == 7


def test_feed_puts_risk_first_and_keeps_all_risk():
    urls = [f"http://a.com/cat/w-p-{i}" for i in range(50)]
    urls += ["http://a.com/.env", "http://a.com/.git/config", "http://a.com/api/v1/users"]
    feed = cf.select_feed(urls, reps_per_template=2, misc_per_host=3, host_cap=10)
    # les 3 endpoints à risque sont tous présents et en tête
    risk = {"http://a.com/.env", "http://a.com/.git/config", "http://a.com/api/v1/users"}
    assert risk.issubset(set(feed))
    assert set(feed[:3]) == risk
    # .env (poids le plus fort) passe avant /api
    assert feed.index("http://a.com/.env") < feed.index("http://a.com/api/v1/users")


def test_feed_more_hosts_fewer_pages_each():
    urls = []
    for h in ("a.com", "b.com", "c.com"):
        urls += [f"http://{h}/cat/item-{i}00" for i in range(20)]  # 1 template / hôte
    out = cf.build_feed(urls, reps_per_template=10, misc_per_host=2, host_cap=40)
    # chaque hôte plafonné à 2 pages -> 3 hôtes * 2 = 6, pas 60
    assert len(out["feed"]) == 6
    assert out["stats"]["hotes"] == 3


def test_feed_drops_junk_unless_kept():
    urls = ["http://a.com/logo.png", "http://a.com/app.js", "http://a.com/page"]
    assert "http://a.com/logo.png" not in cf.select_feed(urls)
    assert "http://a.com/logo.png" in cf.select_feed(urls, keep_assets=True)


def test_feed_dedups_canonical_equivalents():
    urls = ["http://a.com/x?a=1&b=2", "http://a.com/x?b=2&a=1", "http://a.com/x?a=1&b=2#z"]
    assert cf.select_feed(urls) == ["http://a.com/x?a=1&b=2"]
