# Enkripsi & Dekripsi Video

Enkripsi dan dekripsi video dengan dua algoritma. Tersedia dalam dua versi yang saling kompatibel (format file sama).

- **Algoritma 1:** Stream cipher dengan keystream LCG, `C = P XOR K`, `X(n+1) = (a*X(n) + c) mod 2^32`
- **Algoritma 2 (gabungan):** Stream cipher LCG, lalu DES mode CBC

## Versi Python (`python/kripto_video.py`)
CLI dan GUI Tkinter. DES memakai pycryptodome, rantai CBC ditulis manual.

```
pip install pycryptodome numpy
python python/kripto_video.py                       # buka GUI
python python/kripto_video.py enkripsi video.mp4 video.enc --kunci RAHASIA --mode gabungan
python python/kripto_video.py dekripsi video.enc hasil.mp4 --kunci RAHASIA
```

## Versi Web (`web/index.html`)
Buka file-nya di browser. Semua proses berjalan di browser, video tidak diunggah ke mana pun. DES ditulis manual dalam JavaScript (tanpa library) dan lolos test vector resmi DES.

## Format file terenkripsi
`KVID(4) | MODE(1) | KEYCHECK(4) | IV(8) | UKURAN_ASLI(8) | CIPHERTEXT`

Saat dekripsi, algoritma dibaca otomatis dari header file.
