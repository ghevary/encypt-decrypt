# Enkripsi & Dekripsi Video

Web GUI untuk mengenkripsi dan mendekripsi video langsung di browser (tanpa upload ke server).

- **Algoritma 1:** Stream cipher dengan keystream LCG, `C = P XOR K`, `X(n+1) = (a*X(n) + c) mod 2^32`
- **Algoritma 2 (gabungan):** Stream cipher LCG, lalu DES mode CBC (DES ditulis manual, sesuai FIPS 46-3)

## Cara pakai
Buka `web/index.html` di browser, pilih video, isi kunci, pilih algoritma, lalu klik Enkripsi atau Dekripsi.
Saat dekripsi, algoritma dibaca otomatis dari header file.

## Format file terenkripsi
`KVID(4) | MODE(1) | KEYCHECK(4) | IV(8) | UKURAN_ASLI(8) | CIPHERTEXT`
