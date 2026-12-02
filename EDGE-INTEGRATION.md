# Di depan app — apa yang perlu Anda siapkan

Paket `nimbus-bank` hanya hop terakhir. Dua lapis di depannya milik Anda. Bagian ini
menjelaskan **bentuk** integrasinya saja, bukan konfigurasi device.

## Titik sambung

App mendengarkan di `0.0.0.0:3000` (`PORT` bisa diubah), HTTP polos. Dia tidak
berasumsi apa pun soal TLS, hostname, atau alamat klien:

- **Tidak memakai `X-Forwarded-For`** — `grep -c "x-forwarded" server.js` = 0.
  Semua request datang dari alamat device WAF Anda. Butuh IP asli di log?
  aktifkan XFF di device dan parsing-nya di app (belum ada, kalau perlu bilang).
- **Redirect relatif** — `Location: /login`, bukan URL absolut. Jadi tidak ada
  `app_base_url` yang harus disamakan dengan hostname publik, dan tidak ada
  redirect loop saat Host berbeda dari origin asli.
- **Cookie `SameSite=Lax`, `HttpOnly`, tanpa `Secure`.** Karena app di belakang
  terminator TLS, cookie tetap jalan lewat HTTPS. Kalau Anda menambah `Secure`
  di edge, itu keputusan device, bukan app.
- **Host header diabaikan.** Diuji dengan `Host: bank.lab.local` + `X-Forwarded-Proto:
  https` → 200, cookie terbit normal. Jadi reverse proxy dengan hostname apa pun aman.

## Alur yang disarankan

```
klien → XC (edge, TLS terminate) → BIG-IP VE (ASM/Advanced WAF) → app :3000
```

Kalau Anda hanya ingin satu lapis dulu, **BIG-IP lebih dulu**: di situlah virtual
patching dan signature staging bekerja, dan di situ juga pembelajaran (learning)
butuh trafik nyata. XC menyusul untuk service policy (kasus payment negatif) dan
bot/API protection.

## Yang bisa dipakai sebagai pembanding sekarang

`waf-stub.js` — signature engine sengaja bodoh (substring, tanpa normalisasi).
Bukan kontrol keamanan; alat latihan supaya Anda tahu seperti apa "diblokir" dan
"lolos" sebelum device asli masuk.

```bash
PORT=3000 node server.js &
WAF_PORT=3001 UPSTREAM_PORT=3000 node waf-stub.js &
./test-waf-stub.sh http://127.0.0.1:3001 http://127.0.0.1:3000
```

Hasil nyata di host ini (**16/16 lulus**, 19/19 dengan `POLICY=on`):

| Request | Lewat stub |
|---|---|
| halaman, login sah, cari "Amazon", transfer +500 | 200 (tidak ada kolateral) |
| tautologi `' OR '1'='1' --` | 403 · `x-waf-stub: 200002001` |
| UNION `… UNION SELECT … --` | 403 · `200002002` |
| **PHP2Shell stage-1** (`PHP_SESSION_UPLOAD_PROGRESS`) | **403 · `200002901`** — tapi `GET /php/probe` biasa tetap 200 |
| evasion `'/**/UnIoN/**/SeLeCt/**/…/**/WhErE/**/''/**/LiKe/**/'` | **200 — lolos, 6 kredensial terkirim** |
| payment negatif `{"amount":-10000}` | **200 — lolos, tidak terlihat** |

Baris keempat itu inti latihannya: dengan normalisasi yang buruk, stub bahkan
memblokir evasion versi asli (karena mengandung `--`), lalu **membiarkan varian
yang sama** lewat begitu komentarnya diganti `/**/`. Policy BIG-IP/XC yang benar
harus menangkap keduanya. Baris kelima menunjukkan serangan yang **tidak mungkin**
ditangkap signature mana pun — hanya service policy.

Baris PHP2Shell menunjukkan mitigasi tepi yang paling murah: signature menempel
pada **field** request, bukan URL, jadi halaman PHP-nya tetap bisa diakses user
sah sementara bentuk request exploit-nya ditolak sebelum menyentuh engine.

## Yang tidak saya sediakan (dan tidak seharusnya)

- AS3 declaration / Terraform XC: Anda bilang device-nya urusan Anda, dan
  konfigurasi yang saya tulis tanpa device untuk mengujinya hanya tebakan.
- Lisensi BIG-IP VE: menempel ke registration key akun F5 Anda.
- Sertifikat TLS: terbitkan di edge.

Kalau nanti Anda mau, saya bisa tulis AS3 + Terraform-nya sebagai draf — tapi
statusnya akan jelas "belum diuji", bukan "siap pakai".
