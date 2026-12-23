# Enkripsi & Dekripsi Video

Enkripsi dan dekripsi video dengan stream cipher dan block cipher. Tersedia dalam dua versi yang saling kompatibel (format file sama).

```
Enkripsi: Video awal -> Stream Cipher -> Ciphertext -> Block Cipher -> Ciphertext Final
Dekripsi: Ciphertext Final -> Block Cipher -> Plaintext -> Stream Cipher -> Plaintext Final
```

- **Stream cipher:** keystream LCG, `C = P XOR K`, `X(n+1) = (a*X(n) + c) mod 2^32`
- **Block cipher:** DES mode CBC

## Versi Python (`python/kripto_video.py`)
CLI dan GUI Tkinter. DES memakai pycryptodome, rantai CBC ditulis manual.

```
pip install pycryptodome numpy
python python/kripto_video.py                       # buka GUI
python python/kripto_video.py enkripsi video.mp4 video.enc --kunci RAHASIA
python python/kripto_video.py dekripsi video.enc hasil.mp4 --kunci RAHASIA
```

## Versi Web (`web/index.html`)
Buka file-nya di browser. Semua proses berjalan di browser, video tidak diunggah ke mana pun. DES ditulis manual dalam JavaScript (tanpa library) dan lolos test vector resmi DES.

## Format file terenkripsi
`KVID(4) | MODE(1) | KEYCHECK(4) | IV(8) | UKURAN_ASLI(8) | CIPHERTEXT`

Byte MODE selalu 2 (stream + block).
