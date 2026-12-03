# Changelog

Format mengikuti [Keep a Changelog](https://keepachangelog.com/), versi mengikuti
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Ditambahkan

- `crawl --html BERKAS`: laporan HTML satu halaman, semua teks dari server di-escape, tanpa
  skrip dan tautan, tidak menimpa berkas yang sudah ada.
- Skor risiko heuristik (bobot keparahan x faktor keyakinan) di keluaran teks, JSON
  (`risk_score`), dan HTML.

### Diubah

- README: menjelaskan bahwa timeout berlaku per operasi, bukan total per respons.

## [0.1.0] - 2026-12-03

Rilis pertama.

### Ditambahkan

- Pagar lingkup: bawaan hanya loopback; host lain butuh `--allow HOST` dan `--i-own-this`.
  Gagal tertutup, termasuk pemeriksaan hasil DNS dan tujuan redirect.
- `Fetcher`: satu-satunya pintu jaringan HTTP, dengan jeda antar permintaan, batas ukuran
  respons, dan pemeriksaan ulang lingkup pada tiap redirect.
- `headers`: `Content-Security-Policy`, `Strict-Transport-Security`,
  `X-Content-Type-Options`, perlindungan framing, dengan tingkat keparahan, keyakinan,
  bukti, dan saran.
- `cors`: wildcard, origin yang dipantulkan, `null`, origin mirip, `Vary: Origin`.
- `cookies`: `Secure`, `HttpOnly`, `SameSite`, awalan cookie; nilai cookie tidak pernah
  ditampilkan.
- `ports`: TCP connect asinkron, hanya loopback, batas koneksi bersamaan, banner disaring.
- `crawl`: telusuri link satu asal, hormati `robots.txt`, batas kedalaman dan jumlah
  halaman; periksa header dan cookie tiap halaman HTML, CORS di halaman awal dan halaman
  ber-`Access-Control-Allow-Origin` (maksimum 5); temuan sama digabung per id.
- Keluaran teks dan `--json`; kode keluar 0 (bersih), 1 (ada temuan), 2 (galat).
- `scripts/lab-up.sh`: menyalakan Juice Shop hanya di loopback dan membuktikan port tidak
  terjangkau dari jaringan.
- CI GitHub Actions: ruff dan pytest di Python 3.11 dan 3.13.

### Diperbaiki

- Crawler tidak lagi mencatat halaman yang sama dua kali ketika dicapai lewat redirect.

### Belum ada

- Laporan HTML dan skor risiko total.
- Perbandingan dengan OWASP ZAP.
- Pengukuran false positive pada data nyata.
