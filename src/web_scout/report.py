"""Laporan HTML dan skor risiko untuk hasil `crawl`.

Semua teks dari server (URL, nama cookie, bukti) dianggap tidak tepercaya: karakter kendali
diganti, panjang dibatasi, lalu di-escape. Halaman tidak memuat skrip, tautan, atau sumber
luar. Skor risiko adalah heuristik untuk membandingkan dua pindaian situs yang sama.
"""

import html

from web_scout.sitescan import MAX_CORS_PAGES, SiteReport

SEVERITY_WEIGHT = {"tinggi": 10, "sedang": 5, "rendah": 1}
CONFIDENCE_FACTOR = {"tinggi": 1.0, "sedang": 0.6, "rendah": 0.3}
MAX_TEXT = 300
MAX_URLS = 50

CSS = (
    "body{font:15px/1.5 system-ui,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem;"
    "color:#1b1b1b;background:#fff}"
    "table{border-collapse:collapse}td,th{border:1px solid #bbb;padding:.25rem .6rem;text-align:left}"
    ".finding{border-left:5px solid #888;padding:.1rem 1rem;margin:1rem 0;background:#f6f6f6}"
    ".sev-tinggi{border-color:#b00020}.sev-sedang{border-color:#d97706}.sev-rendah{border-color:#2563eb}"
    ".badge{font-size:.75rem;padding:.1rem .4rem;border-radius:.25rem;background:#ddd}"
    ".warn{background:#fff3cd;padding:.5rem 1rem;border:1px solid #d97706}"
    "code{word-break:break-all}"
)


def risk_score(groups) -> float:
    """Jumlah bobot keparahan x faktor keyakinan per temuan unik. Heuristik, bukan ukuran."""
    total = sum(
        SEVERITY_WEIGHT[g.finding.severity] * CONFIDENCE_FACTOR[g.finding.confidence]
        for g in groups
    )
    return round(total, 1)


def _text(value: object) -> str:
    raw = "".join(ch if ch.isprintable() else "?" for ch in str(value))
    if len(raw) > MAX_TEXT:
        raw = raw[:MAX_TEXT] + "..."
    return html.escape(raw, quote=True)


def render_html(site: SiteReport) -> str:
    c = site.crawl_report
    failed = [p for p in c.pages if p.error]
    score = risk_score(site.groups)
    out: list[str] = []
    add = out.append

    add("<!doctype html>")
    add('<html lang="id">')
    add("<head>")
    add('<meta charset="utf-8">')
    add(
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
    )
    add('<meta name="viewport" content="width=device-width, initial-scale=1">')
    add("<title>web-scout: laporan pemindaian</title>")
    add(f"<style>{CSS}</style>")
    add("</head>")
    add("<body>")
    add("<h1>web-scout: laporan pemindaian</h1>")
    add(
        "<p>Pemindai keamanan dasar untuk target milik sendiri. Laporan ini memuat URL "
        "target; simpan dengan hati-hati kalau targetnya bukan lab.</p>"
    )

    add("<h2>Ringkasan</h2>")
    add("<table>")
    rows = [
        ("Awal", c.start),
        ("Halaman dicatat", len(c.pages)),
        ("Halaman diperiksa", site.pages_checked),
        ("Halaman gagal", len(failed)),
        ("robots.txt", c.robots),
        ("CORS diperiksa di", f"{site.cors_pages} halaman (maksimum {MAX_CORS_PAGES})"),
        ("Temuan unik", len(site.groups)),
        ("Skor risiko (heuristik)", score),
    ]
    for label, value in rows:
        add(f"<tr><th>{_text(label)}</th><td>{_text(value)}</td></tr>")
    add("</table>")
    add(
        "<p>Skor = jumlah (bobot keparahan x faktor keyakinan) per temuan unik: tinggi 10, "
        "sedang 5, rendah 1; keyakinan tinggi 1,0, sedang 0,6, rendah 0,3. Angka ini tebakan "
        "yang disepakati, bukan hasil pengukuran. Berguna hanya untuk membandingkan dua "
        "pindaian situs yang sama. Skor 0 bukan bukti situs aman.</p>"
    )

    if c.limit_hit:
        add('<p class="warn">Batas jumlah halaman tercapai: situs mungkin lebih besar dari yang dipindai.</p>')
    if failed:
        add(f'<p class="warn">{len(failed)} halaman gagal diambil; hasil tidak lengkap.</p>')
    if site.pages_checked == 0:
        add('<p class="warn">Tidak ada halaman HTML yang berhasil diperiksa.</p>')

    add("<h2>Temuan</h2>")
    if not site.groups:
        add("<p>Tidak ada temuan pada halaman yang diperiksa.</p>")
    for g in site.groups:
        f = g.finding
        shown = g.urls[:MAX_URLS]
        more = len(g.urls) - len(shown)
        add(f'<section class="finding sev-{_text(f.severity)}">')
        add(f'<h3><span class="badge">{_text(f.severity.upper())}</span> {_text(f.title)}</h3>')
        add(f"<p>Keyakinan: {_text(f.confidence)}. Halaman terdampak: {len(g.urls)}.</p>")
        add(f"<p><strong>Bukti:</strong> <code>{_text(f.evidence)}</code></p>")
        add(f"<p><strong>Saran:</strong> {_text(f.advice)}</p>")
        add("<ul>")
        for url in shown:
            add(f"<li><code>{_text(url)}</code></li>")
        if more > 0:
            add(f"<li>(+{more} lagi)</li>")
        add("</ul>")
        add("</section>")

    if site.skipped or site.notes:
        add("<h2>Tidak diperiksa</h2>")
        add("<ul>")
        for item in [*site.skipped, *site.notes]:
            add(f"<li>{_text(item)}</li>")
        add("</ul>")

    add("<h2>Keterbatasan crawler</h2>")
    add("<ul>")
    for item in c.limitations:
        add(f"<li>{_text(item)}</li>")
    add("</ul>")
    add("</body>")
    add("</html>")
    return "\n".join(out) + "\n"
