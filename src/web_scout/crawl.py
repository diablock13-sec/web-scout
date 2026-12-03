"""Crawler: ikuti link di satu asal (skema, host, port) saja.

Semua permintaan lewat Fetcher, jadi pagar lingkup, batas kecepatan, dan batas ukuran
berlaku di sini juga. Yang tidak dilakukan tercantum di laporan: tidak menjalankan
JavaScript, tidak mengikuti <form>, <base>, meta refresh, atau sitemap.xml.
"""

import contextlib
import json
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

from web_scout.client import USER_AGENT, Fetcher, FetchError, Response
from web_scout.scope import ScopeError, check_target

MAX_DEPTH_LIMIT = 5
MAX_PAGES_LIMIT = 200
PAGE_BYTES = 1_048_576
ROBOTS_BYTES = 524_288
MAX_LINKS_PER_PAGE = 500
MAX_VARIANTS_PER_PATH = 3
MAX_OUTSIDE_EXAMPLES = 10

HTML_TYPES = frozenset({"text/html", "application/xhtml+xml"})
LINK_ATTRS = {"a": "href", "area": "href", "iframe": "src", "frame": "src"}
STATIC_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".css", ".js", ".mjs", ".map", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".pdf", ".zip", ".gz", ".tar", ".7z", ".mp3", ".mp4", ".webm", ".avi",
)  # fmt: skip
LIMITATIONS = (
    (
        "Tidak menjalankan JavaScript: halaman yang dibentuk JavaScript (SPA seperti "
        "Juice Shop) hanya terlihat sebagai kerangka."
    ),
    (
        "Hanya link di <a>, <area>, <iframe>, dan <frame>. <form>, <base>, meta refresh, "
        "dan sitemap.xml tidak diikuti."
    ),
    (
        "Halaman di balik login atau yang butuh cookie tidak terjangkau: tidak ada sesi "
        "yang dibawa antar permintaan."
    ),
    "Berkas statis (gambar, CSS, JS, font, arsip) dilewati tanpa diminta.",
    (
        "Redirect ke asal lain dicatat sebagai galat dan isinya tidak diurai, tetapi "
        "permintaan ke tujuan redirect sudah terjadi karena Fetcher mengikutinya."
    ),
)

Origin = tuple[str, str, int]


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        wanted = LINK_ATTRS.get(tag)
        if wanted is None or len(self.links) >= MAX_LINKS_PER_PAGE:
            return
        for name, value in attrs:
            if name == wanted and value and value.strip():
                self.links.append(value.strip())
                return


def extract_links(html: str) -> list[str]:
    parser = _LinkParser()
    with contextlib.suppress(Exception):  # html.parser pada masukan tak tepercaya
        parser.feed(html)
        parser.close()
    return parser.links


def _origin(url: str) -> Origin | None:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return parts.scheme, parts.hostname.lower(), port


def _absolute(base: str, href: str) -> str | None:
    """URL mutlak tanpa fragmen, atau None kalau bukan http(s) atau mencurigakan."""
    if not href.isascii() or not href.isprintable() or " " in href or "\\" in href:
        return None
    try:
        parts = urlsplit(urljoin(base, href))
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if "@" in parts.netloc:  # userinfo: jebakan klasik 127.0.0.1@evil.example
        return None
    return urlunsplit(
        (parts.scheme, parts.netloc.lower(), parts.path or "/", parts.query, "")
    )


def _key(url: str) -> tuple[str, str, str]:
    parts = urlsplit(url)
    return parts.netloc.lower(), parts.path or "/", parts.query


def _is_static(url: str) -> bool:
    return urlsplit(url).path.lower().endswith(STATIC_EXTENSIONS)


def _decode(body: bytes, content_type: str) -> str:
    charset = "utf-8"
    for part in content_type.split(";")[1:]:
        name, _, value = part.strip().partition("=")
        if name.lower() == "charset" and value:
            charset = value.strip("\"' ").lower()
    try:
        return body.decode(charset, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class Page:
    url: str
    depth: int
    status: int | None
    content_type: str
    internal_links: int
    error: str | None = None


@dataclass
class CrawlReport:
    start: str
    max_depth: int
    max_pages: int
    robots: str
    pages: list[Page] = field(default_factory=list)
    skipped: dict[str, int] = field(default_factory=dict)
    outside_count: int = 0
    outside_examples: list[str] = field(default_factory=list)
    limit_hit: bool = False
    limitations: list[str] = field(default_factory=lambda: list(LIMITATIONS))


def _load_robots(fetcher: Fetcher, start: str) -> tuple[RobotFileParser | None, str]:
    """(parser, keterangan). Parser None berarti jangan crawl sama sekali."""
    parts = urlsplit(start)
    robots_url = f"{parts.scheme}://{parts.netloc}/robots.txt"
    try:
        response = fetcher.get(robots_url, max_body=ROBOTS_BYTES)
    except (FetchError, ScopeError) as e:
        return None, f"tidak bisa dibaca ({e}); crawl dihentikan"
    if _origin(response.url) != _origin(start):
        return None, "dialihkan ke asal lain; crawl dihentikan"
    parser = RobotFileParser()
    if response.status == 200:
        text = _decode(response.body, response.headers.get("content-type", ""))
        parser.parse(text.splitlines())
        note = "dibaca"
        if response.truncated:
            note += " (dipotong, sisanya diabaikan)"
        return parser, note
    if 400 <= response.status < 500:
        parser.parse([])
        return parser, f"tidak ada (status {response.status}); tidak ada pembatasan"
    return None, f"status {response.status}; crawl dihentikan"


def crawl(
    fetcher: Fetcher,
    start_url: str,
    *,
    max_depth: int = 2,
    max_pages: int = 30,
    on_page: Callable[[Response], None] | None = None,
) -> CrawlReport:
    """Telusuri link satu asal secara melebar (BFS). URL awal di luar lingkup melempar
    ScopeError; kegagalan satu halaman dicatat di laporan dan crawl berlanjut."""
    depth_cap = min(max(max_depth, 0), MAX_DEPTH_LIMIT)
    page_cap = min(max(max_pages, 1), MAX_PAGES_LIMIT)
    start = check_target(start_url, fetcher.scope).url
    origin = _origin(start)
    if origin is None:
        raise ScopeError("URL awal harus http atau https")

    robots, note = _load_robots(fetcher, start)
    report = CrawlReport(start, depth_cap, page_cap, note)
    if robots is None:
        return report

    skipped: Counter[str] = Counter()
    variants: Counter[str] = Counter()
    outside: set[str] = set()
    seen = {_key(start)}
    recorded = set()
    queue: deque[tuple[str, int]] = deque([(start, 0)])

    while queue:
        if len(report.pages) >= page_cap:
            report.limit_hit = True
            break
        url, depth = queue.popleft()
        if not robots.can_fetch(USER_AGENT, url):
            skipped["ditolak robots.txt"] += 1
            continue
        try:
            response = fetcher.get(url, max_body=PAGE_BYTES)
        except ScopeError:
            skipped["ditolak pagar lingkup"] += 1
            continue
        except FetchError as e:
            report.pages.append(Page(url, depth, None, "", 0, str(e)))
            continue

        content_type = response.headers.get("content-type", "")
        kind = content_type.split(";")[0].strip().lower()
        final = response.url
        if _origin(final) != origin:
            error = "redirect ke asal lain tidak diikuti"
            report.pages.append(Page(url, depth, response.status, kind, 0, error))
            continue
        seen.add(_key(final))
        if _key(final) in recorded:
            # halaman yang sama sudah dicatat lewat jalur lain (misal redirect)
            skipped["duplikat setelah redirect"] += 1
            continue
        recorded.add(_key(final))

        internal = 0
        if kind in HTML_TYPES:
            for href in extract_links(_decode(response.body, content_type)):
                absolute = _absolute(final, href)
                found = _origin(absolute) if absolute else None
                if absolute is None or found is None:
                    skipped["link tidak valid atau bukan http(s)"] += 1
                    continue
                if found != origin:
                    report.outside_count += 1
                    if len(outside) < MAX_OUTSIDE_EXAMPLES:
                        outside.add(f"{found[0]}://{found[1]}:{found[2]}")
                    continue
                internal += 1
                if depth >= depth_cap:
                    continue
                key = _key(absolute)
                if key in seen:
                    continue
                if _is_static(absolute):
                    seen.add(key)
                    skipped["berkas statis"] += 1
                    continue
                path = urlsplit(absolute).path
                if variants[path] >= MAX_VARIANTS_PER_PATH:
                    skipped["terlalu banyak varian query"] += 1
                    continue
                variants[path] += 1
                seen.add(key)
                queue.append((absolute, depth + 1))
        report.pages.append(Page(final, depth, response.status, kind, internal))
        if on_page is not None and response.status == 200 and kind in HTML_TYPES:
            on_page(response)

    report.skipped = dict(skipped)
    report.outside_examples = sorted(outside)
    return report


def _safe(text: str) -> str:
    """Ganti karakter yang tidak bisa dicetak: isi laporan berasal dari target."""
    return "".join(ch if ch.isprintable() else "?" for ch in text)


def format_crawl_text(report: CrawlReport) -> str:
    lines = [
        f"web-scout crawl: {_safe(report.start)}",
        f"batas: kedalaman {report.max_depth}, halaman {report.max_pages}",
        f"robots.txt: {_safe(report.robots)}",
        "",
        f"Halaman: {len(report.pages)}",
    ]
    for page in report.pages:
        status = "---" if page.status is None else str(page.status)
        kind = _safe(page.content_type) or "-"
        if page.error:
            tail = f"  GALAT: {_safe(page.error)}"
        else:
            tail = f"  ({page.internal_links} link internal)"
        lines.append(f"  [{page.depth}] {status} {kind:<24} {_safe(page.url)}{tail}")
    if report.limit_hit:
        lines.append(f"  Batas {report.max_pages} halaman tercapai, hasil tidak lengkap.")
    if report.skipped:
        lines += ["", "Dilewati:"]
        lines += [f"  {_safe(k)}: {n}" for k, n in sorted(report.skipped.items())]
    if report.outside_count:
        lines += ["", f"Link ke asal lain (tidak diikuti): {report.outside_count}"]
        lines += [f"  {_safe(ex)}" for ex in report.outside_examples]
    lines += ["", "Batasan:"]
    lines += [f"  - {item}" for item in report.limitations]
    return "\n".join(lines)


def format_crawl_json(report: CrawlReport) -> str:
    return json.dumps(asdict(report), indent=2, ensure_ascii=True)
