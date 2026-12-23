# Enkripsi & Dekripsi Video

Enkripsi dan dekripsi video dengan stream cipher dan block cipher. Tampilan berupa halaman web, ditambah perintah terminal (Python) dengan format file yang sama.

```
Enkripsi: Video awal -> Stream Cipher -> Ciphertext -> Block Cipher -> Ciphertext Final
Dekripsi: Ciphertext Final -> Block Cipher -> Plaintext -> Stream Cipher -> Plaintext Final
```

- **Stream cipher:** keystream LCG, `C = P XOR K`, `X(n+1) = (a*X(n) + c) mod 2^32`
- **Block cipher:** DES mode CBC

## Cara menjalankan
1. Clone repo (atau `git pull` kalau sudah pernah clone):
   ```
   git clone https://github.com/ghevary/encypt-decrypt
   ```
2. Buka folder `encypt-decrypt/web`, lalu klik dua kali `index.html` (Chrome atau Edge).
3. Pilih video, isi kunci, klik **Enkripsi**, lalu **Simpan hasil**.
4. Untuk dekripsi, pilih file hasil enkripsi, isi kunci yang sama, klik **Dekripsi**, lalu **Simpan hasil**.

Tidak perlu install apa pun. Semua proses berjalan di browser, video tidak diunggah ke mana pun.

## Lewat terminal (opsional)
```
pip install pycryptodome numpy
python python/kripto_video.py                       # buka tampilan web
python python/kripto_video.py enkripsi video.mp4 video.enc --kunci RAHASIA
python python/kripto_video.py dekripsi video.enc hasil.mp4 --kunci RAHASIA
```

## Format file terenkripsi
`KVID(4) | MODE(1) | KEYCHECK(4) | IV(8) | UKURAN_ASLI(8) | CIPHERTEXT`

Byte MODE selalu 2 (stream + block).
