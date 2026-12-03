"""Pemindaian situs terhadap server HTTP sungguhan di loopback."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar

import pytest

from web_scout.cli import format_site_json, format_site_text
from web_scout.client import Fetcher
from web_scout.headers import Finding
from web_scout.sitescan import MAX_CORS_PAGES, group_findings, scan_site

SECRET = "s3cr3t-nilai-cookie"
PAGES = {
    "/": '<a href="/a">a</a><a href="/b">b</a>',
    "/a": '<a href="/">home</a>',
    "/b": "<p>daun</p>",
}


class Handler(BaseHTTPRequestHandler):
    origins: ClassVar[list[str]] = []

    def do_GET(self):
        origin = self.headers.get("Origin")
        if origin:
            Handler.origins.append(origin)
        body = PAGES.get(self.path)
        if body is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if self.path == "/":
            self.send_header("Set-Cookie", f"sid={SECRET}; Path=/")
        if self.path == "/a":
            self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    Handler.origins = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def scan(server):
    with Fetcher(min_interval=0) as fetcher:
        return scan_site(fetcher, server + "/", max_depth=3, max_pages=20)


def make(id_, url, severity="sedang"):
    return Finding(
        id=id_,
        title="judul",
        severity=severity,
        confidence="tinggi",
        url=url,
        evidence="bukti",
        advice="saran",
    )


def test_group_findings_merges_by_id_and_orders_by_severity():
    groups = group_findings(
        [
            make("a", "http://x/1"),
            make("b", "http://x/1", "tinggi"),
            make("a", "http://x/2"),
            make("a", "http://x/2"),
        ]
    )
    assert [g.finding.id for g in groups] == ["b", "a"]
    assert groups[1].urls == ["http://x/1", "http://x/2"]


def test_scan_checks_every_html_page_and_merges_findings(server):
    site = scan(server)
    assert site.pages_checked == 3
    ids = [g.finding.id for g in site.groups]
    assert ids
    assert len(ids) == len(set(ids))
    assert max(len(g.urls) for g in site.groups) == 3


def test_scan_cors_probes_are_bounded(server):
    site = scan(server)
    assert 1 <= site.cors_pages <= MAX_CORS_PAGES
    assert Handler.origins


def test_reports_never_contain_cookie_value(server):
    site = scan(server)
    text = format_site_text(site)
    as_json = format_site_json(site)
    assert SECRET not in text
    assert SECRET not in as_json
    assert json.loads(as_json)["pages_checked"] == 3
