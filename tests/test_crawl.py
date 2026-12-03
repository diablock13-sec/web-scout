import json

import httpx
import pytest

from web_scout import crawl as crawl_module
from web_scout.client import USER_AGENT, Fetcher
from web_scout.crawl import (
    MAX_DEPTH_LIMIT,
    MAX_LINKS_PER_PAGE,
    MAX_PAGES_LIMIT,
    CrawlReport,
    Page,
    _absolute,
    _decode,
    crawl,
    extract_links,
    format_crawl_json,
    format_crawl_text,
)
from web_scout.scope import ScopeError

BASE = "http://127.0.0.1:3000"
HTML = {"content-type": "text/html; charset=utf-8"}


class Site:
    """Situs palsu: peta 'path?query' ke (status, header, isi). Mencatat permintaan."""

    def __init__(self, pages):
        self.pages = pages
        self.requests: list[tuple[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        target = request.url.raw_path.decode()
        self.requests.append((request.headers["host"], target))
        status, headers, body = self.pages.get(target, (404, HTML, "tidak ada"))
        return httpx.Response(status, headers=headers, content=body.encode())

    def paths(self):
        return [p for _, p in self.requests if p != "/robots.txt"]


def page(*links):
    body = "<html>" + "".join(f'<a href="{x}">x</a>' for x in links) + "</html>"
    return 200, HTML, body


def fetcher(handler):
    return Fetcher(
        transport=httpx.MockTransport(handler),
        min_interval=0,
        sleep=lambda seconds: None,
        resolver=lambda host: ["127.0.0.1"],
    )


def run(handler, start=BASE + "/", **kwargs):
    with fetcher(handler) as f:
        return crawl(f, start, **kwargs)


# ---- ekstraksi link ----


def test_extract_links_takes_anchor_area_iframe_frame_only():
    html = (
        '<a href="/a">1</a><area href="/b"><iframe src="/c"></iframe><frame src="/d">'
        '<img src="/e.png"><script src="/f.js"></script><link href="/g.css">'
    )
    assert extract_links(html) == ["/a", "/b", "/c", "/d"]


def test_extract_links_ignores_empty_and_caps_count():
    html = '<a href="">x</a><a href="  ">y</a>' + '<a href="/p">z</a>' * 600
    assert len(extract_links(html)) == MAX_LINKS_PER_PAGE


def test_extract_links_survives_garbage():
    assert "/ok" in extract_links('<a href="/ok"><<<>>><a href=')


# ---- normalisasi dan penolakan link ----


@pytest.mark.parametrize(
    "href",
    [
        "javascript:alert(1)",
        "mailto:a@b.c",
        "tel:123",
        "data:text/html,x",
        "http://127.0.0.1@evil.example/",
        "http://user:pw@127.0.0.1:3000/",
        "/a\\b",
        "/a b",
        "/caf\u00e9",
        "http://[::1",
        "/a\tb",
    ],
)
def test_absolute_rejects_suspicious_links(href):
    assert _absolute(BASE + "/", href) is None


@pytest.mark.parametrize(
    ("href", "expected"),
    [
        ("/x", BASE + "/x"),
        ("x?y=1#frag", BASE + "/dir/x?y=1"),
        ("../up", BASE + "/up"),
        ("//127.0.0.1:3000/z", BASE + "/z"),
        ("#top", BASE + "/dir/page"),
        ("HTTP://127.0.0.1:3000/A", BASE + "/A"),
        ("http://LOCALHOST:3000/", "http://localhost:3000/"),
        ("http://127.0.0.1:3000", BASE + "/"),
    ],
)
def test_absolute_resolves_and_strips_fragment(href, expected):
    assert _absolute(BASE + "/dir/page", href) == expected


def test_decode_uses_declared_charset_and_falls_back():
    assert _decode("caf\u00e9".encode("latin-1"), "text/html; charset=iso-8859-1") == "caf\u00e9"
    assert _decode(b"abc", "text/html; charset=nope") == "abc"


# ---- perilaku crawl ----


def test_crawl_follows_same_origin_only():
    site = Site(
        {
            "/": page(
                "/a",
                "http://evil.example/x",
                "http://127.0.0.1:9999/y",
                "https://127.0.0.1:3000/z",
                "mailto:a@b.c",
            ),
            "/a": page(),
        }
    )
    report = run(site)
    assert site.paths() == ["/", "/a"]
    assert {host for host, _ in site.requests} == {"127.0.0.1:3000"}
    assert report.outside_count == 3
    assert "http://evil.example:80" in report.outside_examples
    assert report.skipped["link tidak valid atau bukan http(s)"] == 1


def test_crawl_respects_depth_limit():
    site = Site(
        {
            "/": page("/1"),
            "/1": page("/2"),
            "/2": page("/3"),
            "/3": page("/4"),
        }
    )
    report = run(site, max_depth=2)
    assert site.paths() == ["/", "/1", "/2"]
    assert [p.depth for p in report.pages] == [0, 1, 2]


def test_crawl_depth_zero_fetches_only_start():
    site = Site({"/": page("/a"), "/a": page()})
    run(site, max_depth=0)
    assert site.paths() == ["/"]


def test_crawl_respects_page_limit():
    links = [f"/{n}" for n in range(10)]
    site = Site({"/": page(*links), **{link: page() for link in links}})
    report = run(site, max_pages=3)
    assert len(report.pages) == 3
    assert len(site.paths()) == 3
    assert report.limit_hit is True


def test_crawl_visits_each_page_once():
    site = Site({"/": page("/a", "/a#x", "/a/../a"), "/a": page("/", "/a")})
    run(site)
    assert site.paths() == ["/", "/a"]


def test_crawl_clamps_limits():
    big = run(Site({"/": page()}), max_depth=99, max_pages=10_000)
    assert (big.max_depth, big.max_pages) == (MAX_DEPTH_LIMIT, MAX_PAGES_LIMIT)
    small = run(Site({"/": page()}), max_depth=-3, max_pages=0)
    assert (small.max_depth, small.max_pages) == (0, 1)


def test_crawl_skips_static_files_without_requesting_them():
    site = Site({"/": page("/logo.png", "/app.JS", "/page"), "/page": page()})
    report = run(site)
    assert site.paths() == ["/", "/page"]
    assert report.skipped["berkas statis"] == 2


def test_crawl_caps_query_variants_per_path():
    links = [f"/p?a={n}" for n in range(1, 10)]
    site = Site({"/": page(*links), **{link: page() for link in links}})
    report = run(site)
    assert len([p for p in site.paths() if p.startswith("/p")]) == 3
    assert report.skipped["terlalu banyak varian query"] == 6


def test_crawl_does_not_parse_non_html():
    site = Site(
        {
            "/": page("/data"),
            "/data": (200, {"content-type": "application/json"}, '<a href="/hidden">x</a>'),
        }
    )
    report = run(site)
    assert "/hidden" not in site.paths()
    data = report.pages[-1]
    assert data.content_type == "application/json"
    assert data.internal_links == 0


def test_crawl_parses_truncated_body(monkeypatch):
    monkeypatch.setattr(crawl_module, "PAGE_BYTES", 40)
    body = '<a href="/a">x</a>' + "y" * 100 + '<a href="/late">z</a>'
    site = Site({"/": (200, HTML, body), "/a": page(), "/late": page()})
    run(site)
    assert site.paths() == ["/", "/a"]


def test_crawl_follows_redirect_inside_origin():
    site = Site(
        {
            "/": (302, {"location": "/home"}, ""),
            "/home": page("/a"),
            "/a": page(),
        }
    )
    report = run(site)
    assert report.pages[0].url.endswith("/home")
    assert site.paths().count("/home") == 1


def test_crawl_drops_redirect_to_other_origin():
    requests = []

    def handler(request):
        requests.append((request.headers["host"], request.url.raw_path.decode()))
        if request.url.path == "/robots.txt" and request.headers["host"] != "127.0.0.1:9999":
            return httpx.Response(404, headers=HTML, content=b"")
        if request.headers["host"] == "127.0.0.1:9999":
            return httpx.Response(200, headers=HTML, content=b'<a href="/trap">x</a>')
        return httpx.Response(302, headers={"location": "http://127.0.0.1:9999/"})

    report = run(handler)
    assert "asal lain" in report.pages[0].error
    assert all(path != "/trap" for _, path in requests)
    # Fetcher sudah mengikuti redirect itu: batasan ini tertulis di laporan.
    assert ("127.0.0.1:9999", "/") in requests


def test_crawl_records_fetch_error_and_continues():
    def handler(request):
        path = request.url.path
        if path == "/bad":
            raise httpx.ConnectError("x")
        body = b'<a href="/bad">b</a><a href="/ok">o</a>' if path == "/" else b""
        return httpx.Response(200, headers=HTML, content=body)

    report = run(handler)
    by_url = {p.url: p for p in report.pages}
    bad = by_url[BASE + "/bad"]
    assert bad.status is None
    assert bad.error
    assert by_url[BASE + "/ok"].status == 200


def test_crawl_rejects_start_outside_scope():
    with pytest.raises(ScopeError):
        run(Site({}), start="http://example.com/")


# ---- robots.txt ----


def test_robots_disallow_is_respected():
    site = Site(
        {
            "/robots.txt": (200, {"content-type": "text/plain"}, "User-agent: *\nDisallow: /private\n"),
            "/": page("/private/x", "/public"),
            "/public": page(),
        }
    )
    report = run(site)
    assert site.paths() == ["/", "/public"]
    assert report.skipped["ditolak robots.txt"] == 1
    assert "dibaca" in report.robots


def test_robots_rule_for_our_user_agent_blocks_everything():
    token = USER_AGENT.split("/")[0].strip()
    site = Site(
        {
            "/robots.txt": (200, {"content-type": "text/plain"}, f"User-agent: {token}\nDisallow: /\n"),
            "/": page("/a"),
        }
    )
    report = run(site)
    assert site.paths() == []
    assert report.pages == []
    assert report.skipped["ditolak robots.txt"] == 1


def test_missing_robots_means_no_restrictions():
    site = Site({"/": page("/a"), "/a": page()})
    report = run(site)
    assert site.paths() == ["/", "/a"]
    assert "tidak ada" in report.robots


def test_robots_redirect_to_other_origin_stops_crawl():
    requests = []

    def handler(request):
        requests.append((request.headers["host"], request.url.raw_path.decode()))
        if request.headers["host"] == "127.0.0.1:9999":
            return httpx.Response(
                200, headers={"content-type": "text/plain"}, content=b"User-agent: *\nDisallow:\n"
            )
        return httpx.Response(302, headers={"location": "http://127.0.0.1:9999/robots.txt"})

    report = run(handler)
    assert report.pages == []
    assert "asal lain" in report.robots
    assert all(host == "127.0.0.1:9999" or path == "/robots.txt" for host, path in requests)


def test_robots_server_error_stops_crawl():
    site = Site({"/robots.txt": (500, HTML, "x"), "/": page("/a")})
    report = run(site)
    assert site.paths() == []
    assert report.pages == []
    assert "dihentikan" in report.robots


def test_robots_unreachable_stops_crawl():
    def boom(request):
        raise httpx.ConnectError("x")

    report = run(boom)
    assert report.pages == []
    assert "tidak bisa dibaca" in report.robots


# ---- laporan ----


def test_text_report_states_limitations_and_hides_control_characters():
    report = CrawlReport(
        BASE + "/\x1b[31m", 2, 30, "dibaca\x1b", pages=[Page(BASE + "/", 0, 200, "text/html", 2)]
    )
    text = format_crawl_text(report)
    assert "\x1b" not in text
    assert "Batasan:" in text
    assert "JavaScript" in text


def test_json_report_is_valid_and_complete():
    site = Site({"/": page("/a"), "/a": page()})
    data = json.loads(format_crawl_json(run(site)))
    assert data["start"] == BASE + "/"
    assert [p["depth"] for p in data["pages"]] == [0, 1]
    assert data["limitations"]
