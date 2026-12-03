"""Laporan HTML: skor risiko dan keamanan keluaran."""

from web_scout.crawl import CrawlReport
from web_scout.headers import Finding
from web_scout.report import render_html, risk_score
from web_scout.sitescan import Group, SiteReport


def finding(severity="sedang", confidence="tinggi", evidence="bukti", url="http://x/1"):
    return Finding(
        id="id1",
        title="judul",
        severity=severity,
        confidence=confidence,
        url=url,
        evidence=evidence,
        advice="saran",
    )


def site_with(groups, start="http://127.0.0.1:3000/"):
    return SiteReport(CrawlReport(start, 2, 30, "dibaca"), groups, 1, 1)


def test_risk_score_empty_is_zero():
    assert risk_score([]) == 0.0


def test_risk_score_uses_severity_and_confidence():
    groups = [
        Group(finding("tinggi", "tinggi"), ["u"]),
        Group(finding("sedang", "tinggi"), ["u"]),
        Group(finding("tinggi", "sedang"), ["u"]),
    ]
    assert risk_score(groups) == 21.0  # 10 + 5 + 6


def test_html_escapes_everything_from_the_server():
    evil = "<script>alert(1)</script>"
    html_text = render_html(
        site_with(
            [Group(finding(evidence=evil, url="http://x/" + evil), ["http://x/" + evil])],
            start="http://127.0.0.1/" + evil,
        )
    )
    assert "<script>" not in html_text
    assert "&lt;script&gt;" in html_text


def test_html_has_no_links_and_replaces_control_characters():
    html_text = render_html(site_with([Group(finding(evidence="a\x1b[31mb"), ["http://x/1"])]))
    assert "<a " not in html_text
    assert "href=" not in html_text
    assert "\x1b" not in html_text


def test_html_declares_restrictive_csp_and_score_note():
    html_text = render_html(site_with([]))
    assert "default-src 'none'" in html_text
    assert "heuristik" in html_text
    assert "Tidak ada temuan" in html_text
