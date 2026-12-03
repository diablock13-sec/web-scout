# Kebijakan Keamanan

## Versi yang didukung

Hanya rilis terbaru di seri `0.1.x`. Ini proyek pribadi, jadi perbaikan dikerjakan
sebisanya dan tanpa jaminan waktu.

## Melaporkan kerentanan

Kirim email ke diablock13@gmail.com dengan subjek `web-scout: keamanan`. Jangan membuka
issue publik yang memuat detail kerentanan sebelum diperbaiki.

Sertakan versi (`web-scout --version`), langkah untuk mengulang, dan dampaknya.

## Yang dianggap kerentanan

- Pagar lingkup bisa dilewati: alat menyentuh host di luar loopback tanpa `--allow` dan
  `--i-own-this`, termasuk lewat redirect atau hasil DNS.
- Nilai cookie, header otorisasi, atau data sensitif lain muncul di keluaran atau log.
- Teks dari server yang tidak dibersihkan sehingga bisa memanipulasi terminal.
- Respons server yang membuat alat berjalan tanpa batas atau memakai memori berlebihan.

## Di luar cakupan

- Temuan yang dilaporkan alat terhadap situs lain. Itu urusan pemilik situs tersebut.
- Penggunaan alat terhadap target tanpa izin. Alat ini hanya untuk milik sendiri atau
  target dengan izin tertulis.
