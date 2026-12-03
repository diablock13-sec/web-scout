"""Crawler terhadap server HTTP sungguhan di loopback. MockTransport tidak membuka
socket, jadi hanya ini yang membuktikan jalur jaringan nyata (termasuk redirect)."""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar

import pytest

from web_scout.client import Fetcher
from web_scout.crawl import crawl

PAGES = {
    "/": '<a href="/a">a</a><a href="/old">old</a><a href="http://example.com/x">out</a>',
    "/a": '<a href="/b?x=1">b</a><a href="/">home</a>',
    "/b": "<p>daun</p>",
}


class Handler(BaseHTTPRequestHandler):
    seen: ClassVar[list[str]] = []

    def do_GET(self):
        Handler.seen.append(self.path)
        if self.path == "/old":
            self.send_response(302)
            self.send_header("Location", "/a")
            self.end_headers()
            return
        body = PAGES.get(self.path.split("?")[0])
        if body is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    Handler.seen = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def test_crawl_real_server_follows_links_and_redirects(server):
    with Fetcher(min_interval=0) as fetcher:
        report = crawl(fetcher, server + "/", max_depth=3, max_pages=20)
    urls = sorted(p.url.removeprefix(server) for p in report.pages)
    assert urls == ["/", "/a", "/b?x=1"]
    assert all(p.status == 200 for p in report.pages)
    assert report.outside_count == 1
    assert "/robots.txt" in Handler.seen
    assert Handler.seen.count("/a") == 2  # sekali langsung, sekali lewat redirect /old
    assert not any(path.startswith("http") for path in Handler.seen)


def test_crawl_real_server_respects_page_limit(server):
    with Fetcher(min_interval=0) as fetcher:
        report = crawl(fetcher, server + "/", max_depth=3, max_pages=2)
    assert len(report.pages) == 2
    assert report.limit_hit is True
