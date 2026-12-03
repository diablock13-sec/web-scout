"""Pemindaian situs: crawl, lalu periksa tiap halaman HTML yang berhasil diambil.

Tidak ada jalur jaringan baru: semua permintaan lewat Fetcher yang sama dengan crawler,
jadi pagar lingkup, batas kecepatan, dan batas ukuran berlaku. Temuan yang sama di banyak
halaman digabung per id supaya laporan tidak berulang.
"""

from dataclasses import dataclass, field

from web_scout.client import Fetcher, FetchError, Response
from web_scout.cookies import check_cookies
from web_scout.cors import run_probes
from web_scout.crawl import CrawlReport, crawl
from web_scout.headers import Finding, check_headers
from web_scout.scope import ScopeError

MAX_CORS_PAGES = 5
SEVERITY_ORDER = {"tinggi": 0, "sedang": 1, "rendah": 2}


@dataclass
class Group:
    finding: Finding  # contoh pertama; id, judul, dan saran sama di semua halaman
    urls: list[str]


@dataclass
class SiteReport:
    crawl_report: CrawlReport
    groups: list[Group]
    pages_checked: int
    cors_pages: int
    skipped: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def group_findings(findings: list[Finding]) -> list[Group]:
    groups: dict[str, Group] = {}
    for f in findings:
        group = groups.get(f.id)
        if group is None:
            groups[f.id] = Group(f, [f.url])
        elif f.url not in group.urls:
            group.urls.append(f.url)
    return sorted(
        groups.values(), key=lambda g: (SEVERITY_ORDER[g.finding.severity], g.finding.id)
    )


def scan_site(
    fetcher: Fetcher, start_url: str, *, max_depth: int = 2, max_pages: int = 30
) -> SiteReport:
    """Crawl lalu periksa header dan cookie tiap halaman HTML 200. CORS hanya di halaman
    awal dan halaman yang menjawab dengan Access-Control-Allow-Origin, paling banyak
    MAX_CORS_PAGES halaman (tiap pemeriksaan CORS mengirim beberapa permintaan)."""
    collected: list[Finding] = []
    skipped: list[str] = []
    notes: list[str] = []
    checked = 0
    cors_pages = 0

    def on_page(response: Response) -> None:
        nonlocal checked, cors_pages
        headers = check_headers(response)
        cookies = check_cookies(response)
        collected.extend(headers.findings)
        collected.extend(cookies.findings)
        skipped.extend(headers.skipped)
        skipped.extend(cookies.skipped)
        first = checked == 0
        checked += 1
        if cors_pages >= MAX_CORS_PAGES:
            return
        if not first and "access-control-allow-origin" not in response.headers:
            return
        cors_pages += 1
        try:
            cors = run_probes(fetcher, response.url)
        except (FetchError, ScopeError):
            notes.append("CORS gagal diperiksa di satu halaman (galat jaringan atau lingkup).")
            return
        collected.extend(cors.findings)
        skipped.extend(cors.skipped)

    report = crawl(fetcher, start_url, max_depth=max_depth, max_pages=max_pages, on_page=on_page)
    return SiteReport(
        report,
        group_findings(collected),
        checked,
        cors_pages,
        list(dict.fromkeys(skipped)),
        notes,
    )
