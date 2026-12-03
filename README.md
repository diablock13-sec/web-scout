# web-scout

Pemindai keamanan web dasar untuk **target milik sendiri**. Memeriksa header keamanan,
konfigurasi CORS, flag cookie, port TCP di loopback, dan menelusuri link satu situs untuk
menjalankan pemeriksaan yang sama di tiap halaman. Ditulis dengan Python 3.11 atau lebih
baru, satu dependensi (`httpx`).

Status: `v0.1.0`, proyek belajar yang dibuat dengan standar alat nyata. Baca bagian
Keterbatasan sebelum memakainya.

## Hanya untuk milik sendiri

Jangan memindai server atau situs orang lain tanpa izin tertulis. Itu ilegal di banyak
negara. Alat ini sengaja dibatasi:

- Bawaannya hanya menyentuh loopback (`127.0.0.0/8`, `::1`, `localhost`).
- Host lain harus disebut eksplisit dengan `--allow HOST` dan dikonfirmasi dengan
  `--i-own-this`. Tidak ada wildcard.
- Pemeriksaan gagal tertutup: target yang tidak bisa dibuktikan masuk lingkup ditolak.
- Pemindai port (`ports`) hanya untuk loopback dan tidak punya `--allow`.

`--allow` ditolak tanpa `--i-own-this`, dan `--i-own-this` ditolak tanpa `--allow`, jadi
tidak ada jalan ke host non-loopback tanpa keduanya. Tetapi alat ini tidak bisa memeriksa
kepemilikan: flag itu konfirmasi darimu, bukan bukti. Tanggung jawab ada padamu.

## Pasang

```bash
git clone https://github.com/diablock13-sec/web-scout.git
cd web-scout
uv sync
uv run web-scout --version
```

Butuh [uv](https://docs.astral.sh/uv/) dan Python 3.11 atau lebih baru.

## Lab uji

Uji hanya ke lab milikmu. `scripts/lab-up.sh` menyalakan OWASP Juice Shop (image dikunci
dengan digest) hanya di `127.0.0.1:3000`, lalu membuktikan portnya tidak terjangkau dari
jaringan. Kalau pembuktian gagal, kontainer dihentikan.

```bash
sh scripts/lab-up.sh
```

Butuh `sudo docker`, `curl`, `ss`, dan `hostname -I`.

## Pemakaian

```bash
uv run web-scout headers http://127.0.0.1:3000/    # header keamanan satu URL
uv run web-scout cors    http://127.0.0.1:3000/    # CORS (mengirim 4 permintaan GET)
uv run web-scout cookies http://127.0.0.1:3000/    # flag cookie dari satu respons
uv run web-scout crawl   http://127.0.0.1:3000/ --max-depth 2 --max-pages 30
uv run web-scout crawl   http://127.0.0.1:3000/ --html laporan.html   # tidak menimpa berkas lama
uv run web-scout ports   http://127.0.0.1:3000/ --ports 80,443,3000-3010
```

Opsi bersama untuk `headers`, `cors`, `cookies`, dan `crawl`: `--allow HOST`,
`--i-own-this`, `--json`. Opsi `crawl`: `--max-depth` (bawaan 2, maksimum 5) dan
`--max-pages` (bawaan 30, maksimum 200). Opsi `ports`: `--ports`, `--concurrency`,
`--timeout`, `--json`.

### Kode keluar

| Kode | Arti |
|------|------|
| 0 | tidak ada temuan |
| 1 | ada temuan |
| 2 | galat (target ditolak, jaringan gagal, atau crawl tidak tuntas) |

Untuk `crawl`, kode 2 juga berlaku kalau ada halaman yang gagal diambil dan tidak ada
temuan, atau tidak ada satu pun halaman HTML yang berhasil diperiksa. Hasil sebagian tetap
dicetak dengan peringatan. Untuk `ports`, port terbuka adalah informasi dan bukan temuan,
jadi kode keluar 0 kecuali galat.

## Contoh

Keluaran `crawl` terhadap Juice Shop di lab (dipotong):

```text
Awal    : http://127.0.0.1:3000/
Halaman : 1 dicatat, 1 diperiksa, 0 gagal
robots  : dibaca
CORS    : diperiksa di 1 halaman (maksimum 5)

2 temuan unik:

[SEDANG] Content-Security-Policy tidak ada  (keyakinan: tinggi, 1 halaman)
  bukti  : (header tidak ada)
  halaman: http://127.0.0.1:3000/

[RENDAH] CORS mengizinkan semua origin (*)  (keyakinan: sedang, 1 halaman)
  bukti  : Origin: (tanpa Origin) -> Access-Control-Allow-Origin: *; ...
  halaman: http://127.0.0.1:3000/
```

Tiap temuan membawa tingkat keparahan, tingkat keyakinan, bukti, dan saran perbaikan.
Temuan yang sama di banyak halaman digabung menjadi satu entri dengan daftar halamannya.

## Laporan HTML dan skor risiko

`crawl --html BERKAS` menulis laporan HTML satu halaman. Berkas yang sudah ada tidak
ditimpa (perintah gagal dengan kode 2). Semua teks dari server di-escape, karakter kendali
diganti `?`, dan halaman tidak memuat skrip, tautan, atau sumber luar (CSP
`default-src 'none'`). Laporan memuat URL target, jadi simpan dengan hati-hati kalau
targetnya bukan lab.

Keluaran teks dan JSON juga memuat skor risiko. Skor = jumlah (bobot keparahan x faktor
keyakinan) per temuan unik: tinggi 10, sedang 5, rendah 1; keyakinan tinggi 1,0, sedang
0,6, rendah 0,3. Bobot itu tebakan, bukan hasil pengukuran, jadi skor hanya berguna untuk
membandingkan dua pindaian situs yang sama. Skor 0 bukan bukti situs aman.

## Apa yang diperiksa

- **Header**: `Content-Security-Policy`, `Strict-Transport-Security` (hanya untuk respons
  HTTPS), `X-Content-Type-Options`, perlindungan framing.
- **CORS**: wildcard, origin yang dipantulkan balik, origin `null`, origin mirip, dan
  `Vary: Origin`. Uji origin mirip dilewati kalau host berupa alamat IP.
- **Cookie**: `Secure`, `HttpOnly`, `SameSite`, awalan cookie. Nilai cookie tidak pernah
  ditampilkan, hanya nama dan atribut.
- **Port**: koneksi TCP connect asinkron dengan batas koneksi bersamaan dan banner yang
  disaring.
- **Crawl**: mengikuti link di satu asal (skema, host, port) saja, menghormati
  `robots.txt`, dengan batas kedalaman dan jumlah halaman. Pemeriksaan CORS di crawl
  hanya dijalankan di halaman awal dan halaman yang menjawab dengan
  `Access-Control-Allow-Origin`, paling banyak 5 halaman, supaya jumlah permintaan
  tidak membengkak.

Semua permintaan HTTP lewat satu pintu (`Fetcher`) yang memeriksa lingkup untuk setiap URL,
termasuk tujuan redirect, dan menerapkan jeda antar permintaan serta batas ukuran respons.

## Keterbatasan

- Tidak menjalankan JavaScript. Aplikasi satu halaman seperti Juice Shop hanya terlihat
  sebagai kerangka, jadi hasil `crawl` di sana hanya satu halaman.
- Hanya link di `<a>`, `<area>`, `<iframe>`, dan `<frame>`. `<form>`, `<base>`,
  meta refresh, dan `sitemap.xml` tidak diikuti.
- Tidak membawa sesi: halaman di balik login tidak terjangkau, dan cookie yang diatur
  lewat JavaScript atau setelah login tidak terlihat.
- Berkas statis (gambar, CSS, JS, font, arsip) dilewati tanpa diminta.
- Redirect ke asal lain dicatat sebagai galat dan isinya tidak diurai, tetapi permintaan
  ke tujuan redirect sudah terjadi karena `Fetcher` mengikutinya.
- CORS hanya diuji dengan permintaan GET sederhana. Preflight (`OPTIONS`) tidak diuji.
- Timeout berlaku per operasi (HTTP: 5 detik connect, 10 detik lainnya), bukan total per
  respons. Server yang meneteskan byte pelan-pelan bisa menahan satu permintaan lebih lama
  dari 10 detik. Ukuran respons dibatasi, waktu totalnya tidak.
- Tidak mencari kerentanan aplikasi (injeksi, XSS, kontrol akses). Alat ini memeriksa
  konfigurasi, bukan logika aplikasi.
- Hasil bersih tidak membuktikan situs aman. Absennya temuan hanya berarti pemeriksaan
  yang ada tidak menemukan apa pun.

## Belum ada

- Demo GIF.
- Perbandingan dengan OWASP ZAP pada Juice Shop atau DVWA: belum dijalankan, jadi belum ada
  klaim tentang apa yang terlewat dibanding ZAP.
- Pengukuran false positive pada data nyata: baru diuji pada lab dan server uji.
- Pemasangan dengan `uv tool install` atau `pipx` belum diuji di mesin bersih.

## Kapan sebaiknya tidak dipakai

Untuk audit sungguhan atau target produksi, pakai alat yang matang seperti OWASP ZAP,
yang juga menguji kerentanan aplikasi dan menjalankan JavaScript. web-scout cocok untuk
pemeriksaan cepat konfigurasi dasar di lingkungan sendiri dan untuk belajar.

## Privasi

Keluaran memuat URL target dan nama cookie. Nilai cookie tidak dicetak. Simpan laporan
dengan hati-hati kalau targetnya bukan lab.

## Pengembangan

```bash
uv run pytest -q
uv run ruff check .
```

CI menjalankan keduanya di Python 3.11 dan 3.13. Lihat `LICENSE` untuk lisensi.
