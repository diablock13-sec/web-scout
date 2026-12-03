"""Antarmuka baris perintah web-scout. Akses HTTP lewat Fetcher; pemindai port lewat
check_target dan check_connectable (hanya loopback)."""

import argparse
import json
import sys
from collections.abc import Callable
from dataclasses import asdict
from importlib import metadata

from web_scout.client import Fetcher, FetchError, Response
from web_scout.cookies import CookieReport, check_cookies
from web_scout.cors import CorsReport, run_probes
from web_scout.crawl import MAX_DEPTH_LIMIT, MAX_PAGES_LIMIT
from web_scout.headers import Finding, HeaderReport, check_headers
from web_scout.ports import (
    DEFAULT_CONCURRENCY,
    DEFAULT_PORTS,
    DEFAULT_TIMEOUT,
    MAX_CONCURRENCY,
    PortReport,
    PortSpecError,
    parse_ports,
    run_scan,
)
from web_scout.report import render_html, risk_score
from web_scout.scope import (
    Scope,
    ScopeError,
    build_scope,
    check_connectable,
    check_target,
)
from web_scout.sitescan import MAX_CORS_PAGES, SiteReport, scan_site

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2
SEVERITY_ORDER = {"tinggi": 0, "sedang": 1, "rendah": 2}
SHOWN_MAX = 100

FetcherFactory = Callable[[Scope], Fetcher]


def _safe(value: str) -> str:
    """Teks dari server dicetak tanpa karakter kendali dan dengan panjang terbatas."""
    text = "".join(ch if ch.isprintable() else "?" for ch in value)
    return text if len(text) <= SHOWN_MAX else text[:SHOWN_MAX] + "..."


def _finding_lines(findings: list[Finding], none_message: str) -> list[str]:
    if not findings:
        return ["", none_message]
    ordered = sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.id))
    lines = ["", f"{len(ordered)} temuan:"]
    for f in ordered:
        lines += [
            "",
            f"[{f.severity.upper()}] {f.title}  (keyakinan: {f.confidence})",
            f"  bukti : {f.evidence}",
            f"  saran : {f.advice}",
        ]
    return lines


def _skipped_lines(skipped: list[str]) -> list[str]:
    if not skipped:
        return []
    return ["", "Tidak diperiksa:", *[f"  - {reason}" for reason in skipped]]


def format_text(response: Response, report: HeaderReport) -> str:
    lines = [f"Target  : {response.url}  (status {response.status})"]
    if response.history:
        hops = [*response.history, response.url]
        lines.append("Redirect: " + " -> ".join(hops))
    lines += _finding_lines(report.findings, "Tidak ada temuan pada header yang diperiksa.")
    lines += _skipped_lines(report.skipped)
    lines += [
        "",
        "Catatan: laporan ini hanya menilai header respons, bukan keamanan aplikasi.",
    ]
    return "\n".join(lines)


def format_json(response: Response, report: HeaderReport) -> str:
    return json.dumps(
        {
            "url": response.url,
            "status": response.status,
            "redirects": list(response.history),
            "findings": [asdict(f) for f in report.findings],
            "skipped": report.skipped,
        },
        ensure_ascii=False,
        indent=2,
    )


def format_cors_text(report: CorsReport) -> str:
    lines = [f"Target  : {report.results[0].response.url}", "", "Permintaan uji:"]
    for r in report.results:
        shown = f"Origin: {_safe(r.origin)}" if r.origin is not None else "tanpa Origin"
        acao = _safe(r.response.headers.get("access-control-allow-origin", "(tidak ada)"))
        lines.append(f"  {r.label:<9} {shown:<34} -> {r.response.status}  ACAO: {acao}")
    lines += _finding_lines(report.findings, "Tidak ada temuan CORS pada permintaan yang diuji.")
    lines += _skipped_lines(report.skipped)
    lines += ["", "Catatan: hanya GET sederhana yang diuji, bukan seluruh perilaku CORS."]
    return "\n".join(lines)


def format_cors_json(report: CorsReport) -> str:
    return json.dumps(
        {
            "url": report.results[0].response.url,
            "requests": [
                {
                    "label": r.label,
                    "origin": r.origin,
                    "status": r.response.status,
                    "access_control_allow_origin": r.response.headers.get(
                        "access-control-allow-origin"
                    ),
                }
                for r in report.results
            ],
            "findings": [asdict(f) for f in report.findings],
            "skipped": report.skipped,
        },
        ensure_ascii=False,
        indent=2,
    )


def format_cookies_text(response: Response, report: CookieReport) -> str:
    lines = [
        f"Target  : {response.url}  (status {response.status})",
        f"Cookie  : {report.cookies_seen} header Set-Cookie dibaca",
    ]
    if response.history:
        lines.append("Redirect: " + " -> ".join([*response.history, response.url]))
    lines += _finding_lines(report.findings, "Tidak ada temuan pada cookie yang diperiksa.")
    lines += _skipped_lines(report.skipped)
    lines += ["", "Catatan: nilai cookie tidak pernah ditampilkan, hanya nama dan atribut."]
    return "\n".join(lines)


def format_cookies_json(response: Response, report: CookieReport) -> str:
    return json.dumps(
        {
            "url": response.url,
            "status": response.status,
            "redirects": list(response.history),
            "cookies_seen": report.cookies_seen,
            "findings": [asdict(f) for f in report.findings],
            "skipped": report.skipped,
        },
        ensure_ascii=False,
        indent=2,
    )


def cmd_headers(
    url: str,
    *,
    allow: list[str],
    i_own_this: bool,
    as_json: bool,
    make_fetcher: FetcherFactory,
) -> int:
    try:
        scope = build_scope(allow, i_own_this=i_own_this)
        with make_fetcher(scope) as fetcher:
            response = fetcher.get(url)
    except (ScopeError, FetchError) as e:
        print(f"web-scout: {e}", file=sys.stderr)
        return EXIT_ERROR

    report = check_headers(response)
    print(format_json(response, report) if as_json else format_text(response, report))
    return EXIT_FINDINGS if report.findings else EXIT_OK


def cmd_cors(
    url: str,
    *,
    allow: list[str],
    i_own_this: bool,
    as_json: bool,
    make_fetcher: FetcherFactory,
) -> int:
    try:
        scope = build_scope(allow, i_own_this=i_own_this)
        with make_fetcher(scope) as fetcher:
            report = run_probes(fetcher, url)
    except (ScopeError, FetchError) as e:
        print(f"web-scout: {e}", file=sys.stderr)
        return EXIT_ERROR

    print(format_cors_json(report) if as_json else format_cors_text(report))
    return EXIT_FINDINGS if report.findings else EXIT_OK


def cmd_cookies(
    url: str,
    *,
    allow: list[str],
    i_own_this: bool,
    as_json: bool,
    make_fetcher: FetcherFactory,
) -> int:
    try:
        scope = build_scope(allow, i_own_this=i_own_this)
        with make_fetcher(scope) as fetcher:
            response = fetcher.get(url)
    except (ScopeError, FetchError) as e:
        print(f"web-scout: {e}", file=sys.stderr)
        return EXIT_ERROR

    report = check_cookies(response)
    print(
        format_cookies_json(response, report)
        if as_json
        else format_cookies_text(response, report)
    )
    return EXIT_FINDINGS if report.findings else EXIT_OK


MAX_URLS_SHOWN = 5


def _group_dict(group) -> dict:
    data = asdict(group.finding)
    data.pop("url")
    data["urls"] = group.urls
    return data


def format_site_text(site: SiteReport) -> str:
    c = site.crawl_report
    failed = [p for p in c.pages if p.error]
    lines = [
        f"Awal    : {_safe(c.start)}",
        f"Halaman : {len(c.pages)} dicatat, {site.pages_checked} diperiksa, {len(failed)} gagal",
        f"robots  : {_safe(c.robots)}",
    ]
    if c.limit_hit:
        lines.append("Batas jumlah halaman tercapai: situs mungkin lebih besar dari yang dipindai.")
    if site.cors_pages:
        lines.append(f"CORS    : diperiksa di {site.cors_pages} halaman (maksimum {MAX_CORS_PAGES})")
    if c.skipped:
        detail = ", ".join(f"{_safe(k)} {v}" for k, v in sorted(c.skipped.items()))
        lines.append(f"Dilewati: {detail}")
    if site.groups:
        lines += [
            "",
            f"{len(site.groups)} temuan unik (skor risiko heuristik: {risk_score(site.groups)}):",
        ]
        for g in site.groups:
            f = g.finding
            shown = ", ".join(_safe(u) for u in g.urls[:MAX_URLS_SHOWN])
            more = len(g.urls) - MAX_URLS_SHOWN
            suffix = f" (+{more} lagi)" if more > 0 else ""
            lines += [
                "",
                f"[{f.severity.upper()}] {f.title}  (keyakinan: {f.confidence}, {len(g.urls)} halaman)",
                f"  bukti  : {f.evidence}",
                f"  saran  : {f.advice}",
                f"  halaman: {shown}{suffix}",
            ]
    else:
        lines += ["", "Tidak ada temuan pada halaman yang diperiksa."]
    if failed:
        lines += ["", f"PERINGATAN: {len(failed)} halaman gagal diambil; hasil tidak lengkap."]
    if site.pages_checked == 0:
        lines += ["", "PERINGATAN: tidak ada halaman HTML yang berhasil diperiksa."]
    if site.notes:
        lines += ["", *site.notes]
    lines += _skipped_lines(site.skipped)
    lines += ["", "Keterbatasan crawler:", *[f"  - {x}" for x in c.limitations]]
    return "\n".join(lines)


def format_site_json(site: SiteReport) -> str:
    return json.dumps(
        {
            "start": site.crawl_report.start,
            "pages_checked": site.pages_checked,
            "cors_pages": site.cors_pages,
            "risk_score": risk_score(site.groups),
            "findings": [_group_dict(g) for g in site.groups],
            "skipped": site.skipped,
            "notes": site.notes,
            "crawl": asdict(site.crawl_report),
        },
        ensure_ascii=False,
        indent=2,
    )


def cmd_crawl(
    url: str,
    *,
    allow: list[str],
    i_own_this: bool,
    as_json: bool,
    max_depth: int,
    max_pages: int,
    make_fetcher: FetcherFactory,
    html_path: str | None = None,
) -> int:
    try:
        scope = build_scope(allow, i_own_this=i_own_this)
        with make_fetcher(scope) as fetcher:
            site = scan_site(fetcher, url, max_depth=max_depth, max_pages=max_pages)
    except (ScopeError, FetchError) as e:
        print(f"web-scout: {e}", file=sys.stderr)
        return EXIT_ERROR

    print(format_site_json(site) if as_json else format_site_text(site))
    if html_path:
        try:
            with open(html_path, "x", encoding="utf-8") as fh:
                fh.write(render_html(site))
        except OSError as e:
            print(f"web-scout: tidak bisa menulis laporan HTML: {e.strerror}", file=sys.stderr)
            return EXIT_ERROR
        print(f"laporan HTML: {_safe(html_path)}", file=sys.stderr)
    if site.groups:
        return EXIT_FINDINGS
    failed = any(p.error for p in site.crawl_report.pages)
    return EXIT_ERROR if failed or site.pages_checked == 0 else EXIT_OK


def format_ports_text(report: PortReport) -> str:
    states = [r.state for r in report.results]
    summary = ", ".join(f"{states.count(s)} {s}" for s in ("open", "closed", "filtered", "error"))
    lines = [
        f"Target  : {_safe(report.host)}  (alamat {_safe(report.address)})",
        f"Dipindai: {len(report.results)} port ({summary})",
    ]
    opened = [r for r in report.results if r.state == "open"]
    if opened:
        lines += ["", "Port terbuka:"]
        for r in opened:
            banner = f"  {_safe(r.banner)}" if r.banner else ""
            lines.append(f"  {r.port:>5}/tcp{banner}")
    else:
        lines += ["", "Tidak ada port terbuka pada port yang dipindai."]
    if "error" in states:
        lines += ["", f"{states.count('error')} port gagal diperiksa (galat jaringan, detail tidak ditampilkan)."]
    lines += _skipped_lines(report.skipped)
    lines += ["", "Catatan: port terbuka adalah informasi, bukan temuan; kode keluar 0 kecuali galat."]
    return "\n".join(lines)


def format_ports_json(report: PortReport) -> str:
    return json.dumps(asdict(report), indent=2)


def cmd_ports(
    url: str,
    *,
    ports: str | None,
    concurrency: int,
    timeout: float,
    as_json: bool,
) -> int:
    try:
        target = check_target(url)  # lingkup bawaan: hanya loopback
        port_list = parse_ports(ports) if ports else sorted({*DEFAULT_PORTS, target.port})
        addresses = check_connectable(target)
    except (ScopeError, PortSpecError) as e:
        print(f"web-scout: {e}", file=sys.stderr)
        return EXIT_ERROR

    report = run_scan(
        target.host, addresses[0], port_list, concurrency=concurrency, timeout=timeout
    )
    if len(addresses) > 1:
        report.skipped.append(
            f"{target.host} punya {len(addresses)} alamat; hanya {addresses[0]} yang dipindai"
        )
    print(format_ports_json(report) if as_json else format_ports_text(report))
    return EXIT_OK


def _target_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="contoh: http://127.0.0.1:3000/")
    parser.add_argument(
        "--allow",
        action="append",
        metavar="HOST",
        help="izinkan host selain loopback (ulangi untuk beberapa), wajib dengan --i-own-this",
    )
    parser.add_argument(
        "--i-own-this",
        action="store_true",
        help="konfirmasi bahwa kamu pemilik target atau punya izin tertulis",
    )
    parser.add_argument("--json", action="store_true", help="keluaran JSON")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="web-scout",
        description="Pemindai keamanan dasar untuk target milik sendiri.",
        epilog="Kode keluar: 0 tidak ada temuan, 1 ada temuan, 2 galat.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {metadata.version('web-scout')}",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    _target_options(sub.add_parser("headers", help="periksa header keamanan sebuah URL"))
    _target_options(
        sub.add_parser("cors", help="periksa konfigurasi CORS (mengirim 4 permintaan GET)")
    )
    _target_options(
        sub.add_parser("cookies", help="periksa flag cookie (Secure, HttpOnly, SameSite)")
    )
    crawl_parser = sub.add_parser(
        "crawl",
        help="telusuri link satu situs, periksa header, cookie, dan CORS tiap halaman HTML",
    )
    _target_options(crawl_parser)
    crawl_parser.add_argument(
        "--max-depth",
        type=int,
        default=2,
        help=f"kedalaman link dari URL awal (bawaan 2, maksimum {MAX_DEPTH_LIMIT})",
    )
    crawl_parser.add_argument(
        "--max-pages",
        type=int,
        default=30,
        help=f"jumlah halaman maksimum (bawaan 30, maksimum {MAX_PAGES_LIMIT})",
    )
    crawl_parser.add_argument(
        "--html",
        metavar="BERKAS",
        help="tulis laporan HTML ke BERKAS (ditolak kalau berkas sudah ada)",
    )
    ports_parser = sub.add_parser(
        "ports",
        help="pindai port TCP (hanya loopback); port terbuka bukan temuan, kode keluar 0 kecuali galat",
    )
    ports_parser.add_argument(
        "url", help="contoh: http://127.0.0.1:3000/ (port dalam URL ikut dipindai)"
    )
    ports_parser.add_argument(
        "--ports",
        metavar="DAFTAR",
        help="contoh: 80,443,8000-8010 (bawaan: 21 port umum ditambah port dalam URL)",
    )
    ports_parser.add_argument(
        "--concurrency",
        type=int,
        default=DEFAULT_CONCURRENCY,
        help=f"koneksi bersamaan (bawaan {DEFAULT_CONCURRENCY}, maksimum {MAX_CONCURRENCY})",
    )
    ports_parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"detik per koneksi (bawaan {DEFAULT_TIMEOUT})",
    )
    ports_parser.add_argument("--json", action="store_true", help="keluaran JSON")
    return parser


def main(argv: list[str] | None = None, *, make_fetcher: FetcherFactory = Fetcher) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "ports":
        return cmd_ports(
            args.url,
            ports=args.ports,
            concurrency=args.concurrency,
            timeout=args.timeout,
            as_json=args.json,
        )
    if args.command == "crawl":
        return cmd_crawl(
            args.url,
            allow=args.allow or [],
            i_own_this=args.i_own_this,
            as_json=args.json,
            max_depth=args.max_depth,
            max_pages=args.max_pages,
            html_path=args.html,
            make_fetcher=make_fetcher,
        )
    run = {"headers": cmd_headers, "cors": cmd_cors, "cookies": cmd_cookies}[args.command]
    return run(
        args.url,
        allow=args.allow or [],
        i_own_this=args.i_own_this,
        as_json=args.json,
        make_fetcher=make_fetcher,
    )
