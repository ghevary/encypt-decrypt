"""
Enkripsi & Dekripsi Video
=========================
Algoritma 1 : Stream Cipher dengan keystream dari Linear Congruential Generator (LCG)
Algoritma 2 : Gabungan (Super Enkripsi) -> Stream Cipher LCG  lalu  DES mode CBC

Alur Algoritma 2:
  Enkripsi : Plain --(XOR keystream LCG)--> C1 --(DES-CBC)--> Cipher
  Dekripsi : Cipher --(DES-CBC dekripsi)--> C1 --(XOR keystream LCG)--> Plain

Video diperlakukan sebagai deretan byte, sehingga format apa pun (.mp4, .avi, .mkv) bisa diproses.
Format file hasil sama dengan versi web (web/index.html), jadi keduanya saling kompatibel.

Pemakaian (CLI):
  python kripto_video.py enkripsi  input.mp4  output.enc  --kunci RAHASIA --mode gabungan
  python kripto_video.py dekripsi  output.enc hasil.mp4   --kunci RAHASIA
  python kripto_video.py                     (tanpa argumen -> buka GUI)

Butuh: pip install pycryptodome numpy
"""

import argparse
import hashlib
import os
import struct
import sys
import time

import numpy as np
from Crypto.Cipher import DES

# ---------------------------------------------------------------------------
# Format file hasil enkripsi:
#   MAGIC(4) | MODE(1) | KEYCHECK(4) | IV(8) | UKURAN_ASLI(8) | CIPHERTEXT
# ---------------------------------------------------------------------------
MAGIC = b"KVID"
MODE_STREAM = 1
MODE_GABUNGAN = 2
NAMA_MODE = {MODE_STREAM: "Stream Cipher LCG", MODE_GABUNGAN: "Gabungan LCG + DES-CBC"}

# Parameter LCG (Numerical Recipes):  X(n+1) = (a * X(n) + c) mod m
LCG_A = 1664525
LCG_C = 1013904223
LCG_M = 2 ** 32
MASK32 = np.uint64(0xFFFFFFFF)


# ---------------------------------------------------------------------------
# Turunan kunci dari password
# ---------------------------------------------------------------------------
def turunkan_kunci(password: str):
    """Dari satu password dihasilkan: seed LCG (32 bit), kunci DES (8 byte), dan nilai cek kunci."""
    h = hashlib.sha256(password.encode("utf-8")).digest()
    seed = struct.unpack(">I", h[0:4])[0]
    kunci_des = h[4:12]
    cek = hashlib.sha256(b"cek" + password.encode("utf-8")).digest()[:4]
    return seed, kunci_des, cek


# ---------------------------------------------------------------------------
# ALGORITMA 1 : Stream Cipher LCG
# ---------------------------------------------------------------------------
def lcg_keystream(seed: int, n: int) -> np.ndarray:
    """
    Membangkitkan n byte keystream dari LCG.
    Byte kunci ke-i = 8 bit teratas dari X(i)  (bit atas LCG lebih acak daripada bit bawah).

    Supaya cepat untuk video berukuran MB, deret LCG dihitung dengan teknik "lompatan":
    jika X(i+L) = A_L * X(i) + C_L (mod m), maka satu blok sepanjang L bisa digandakan sekaligus.
    Hasilnya identik dengan menghitung X(1), X(2), ... satu per satu.
    """
    if n == 0:
        return np.zeros(0, dtype=np.uint8)
    state = np.empty(n, dtype=np.uint64)
    state[0] = (LCG_A * seed + LCG_C) % LCG_M          # X(1)
    L = 1
    A_L, C_L = LCG_A, LCG_C                              # koefisien lompatan sejauh L
    while L < n:
        k = min(L, n - L)
        state[L:L + k] = (np.uint64(A_L) * state[:k] + np.uint64(C_L)) & MASK32
        # gabungkan dua lompatan L menjadi lompatan 2L
        A_L, C_L = (A_L * A_L) % LCG_M, (A_L * C_L + C_L) % LCG_M
        L += k
    return (state >> np.uint64(24)).astype(np.uint8)


def lcg_keystream_manual(seed: int, n: int) -> bytes:
    """Versi lambat (satu per satu), hanya untuk membuktikan versi cepat benar."""
    x, out = seed, bytearray()
    for _ in range(n):
        x = (LCG_A * x + LCG_C) % LCG_M
        out.append(x >> 24)
    return bytes(out)


def stream_cipher(data: bytes, seed: int) -> bytes:
    """C = P XOR K  (enkripsi)  dan  P = C XOR K  (dekripsi) -> fungsi yang sama."""
    p = np.frombuffer(data, dtype=np.uint8)
    return (p ^ lcg_keystream(seed, len(p))).tobytes()


# ---------------------------------------------------------------------------
# DES mode CBC (rantai CBC ditulis manual, DES dipakai sebagai fungsi blok 64 bit)
# ---------------------------------------------------------------------------
BLOK = 8  # ukuran blok DES = 64 bit


def pad_pkcs7(data: bytes) -> bytes:
    n = BLOK - (len(data) % BLOK)
    return data + bytes([n]) * n


def unpad_pkcs7(data: bytes) -> bytes:
    n = data[-1]
    if n < 1 or n > BLOK or data[-n:] != bytes([n]) * n:
        raise ValueError("Padding tidak valid (kunci salah atau file rusak).")
    return data[:-n]


def des_cbc_enkripsi(data: bytes, kunci: bytes, iv: bytes) -> bytes:
    """
    C(i) = E_K( P(i) XOR C(i-1) ),  dengan C(0) = IV
    Enkripsi CBC bersifat berantai, jadi blok diproses berurutan.
    """
    des = DES.new(kunci, DES.MODE_ECB)
    p = pad_pkcs7(data)
    blok_p = np.frombuffer(p, dtype=">u8")           # tiap blok 8 byte sebagai bilangan 64 bit
    hasil = np.empty_like(blok_p)
    sebelum = int.from_bytes(iv, "big")
    enc = des.encrypt
    for i, b in enumerate(blok_p.tolist()):
        c = int.from_bytes(enc((b ^ sebelum).to_bytes(8, "big")), "big")
        hasil[i] = c
        sebelum = c
    return hasil.tobytes()


def des_cbc_dekripsi(data: bytes, kunci: bytes, iv: bytes) -> bytes:
    """
    P(i) = D_K( C(i) ) XOR C(i-1)
    Dekripsi CBC bisa paralel: semua blok didekripsi dulu, lalu di-XOR dengan blok cipher sebelumnya.
    """
    if len(data) % BLOK != 0:
        raise ValueError("Panjang ciphertext bukan kelipatan 8 byte.")
    des = DES.new(kunci, DES.MODE_ECB)
    d = np.frombuffer(des.decrypt(data), dtype=np.uint8)
    c = np.frombuffer(data, dtype=np.uint8)
    sebelum = np.concatenate([np.frombuffer(iv, dtype=np.uint8), c[:-BLOK]])
    return unpad_pkcs7((d ^ sebelum).tobytes())


# ---------------------------------------------------------------------------
# ALGORITMA 2 : Gabungan (Super Enkripsi)
# ---------------------------------------------------------------------------
def gabungan_enkripsi(data: bytes, seed: int, kunci_des: bytes, iv: bytes) -> bytes:
    c1 = stream_cipher(data, seed)                  # tahap 1: stream cipher LCG
    return des_cbc_enkripsi(c1, kunci_des, iv)      # tahap 2: DES-CBC


def gabungan_dekripsi(data: bytes, seed: int, kunci_des: bytes, iv: bytes) -> bytes:
    c1 = des_cbc_dekripsi(data, kunci_des, iv)      # urutan dibalik: DES-CBC dulu
    return stream_cipher(c1, seed)                  # lalu stream cipher LCG


# ---------------------------------------------------------------------------
# Fungsi file
# ---------------------------------------------------------------------------
def enkripsi_file(masuk: str, keluar: str, password: str, mode: int = MODE_GABUNGAN, log=print):
    seed, kunci_des, cek = turunkan_kunci(password)
    with open(masuk, "rb") as f:
        data = f.read()
    iv = os.urandom(8)
    t = time.perf_counter()
    if mode == MODE_STREAM:
        cipher = stream_cipher(data, seed)
    else:
        cipher = gabungan_enkripsi(data, seed, kunci_des, iv)
    dt = time.perf_counter() - t
    with open(keluar, "wb") as f:
        f.write(MAGIC + bytes([mode]) + cek + iv + struct.pack(">Q", len(data)) + cipher)
    log(f"[ENKRIPSI] {NAMA_MODE[mode]} | {len(data)/1e6:.2f} MB | {dt:.2f} detik -> {keluar}")
    return dt


def dekripsi_file(masuk: str, keluar: str, password: str, log=print):
    seed, kunci_des, cek = turunkan_kunci(password)
    with open(masuk, "rb") as f:
        isi = f.read()
    if isi[:4] != MAGIC:
        raise ValueError("Bukan file hasil enkripsi program ini.")
    mode, cek_file, iv = isi[4], isi[5:9], isi[9:17]
    ukuran = struct.unpack(">Q", isi[17:25])[0]
    cipher = isi[25:]
    if cek_file != cek:
        raise ValueError("Kunci salah.")
    t = time.perf_counter()
    if mode == MODE_STREAM:
        plain = stream_cipher(cipher, seed)
    else:
        plain = gabungan_dekripsi(cipher, seed, kunci_des, iv)
    dt = time.perf_counter() - t
    if len(plain) != ukuran:
        raise ValueError("Ukuran hasil tidak cocok, file rusak.")
    with open(keluar, "wb") as f:
        f.write(plain)
    log(f"[DEKRIPSI] {NAMA_MODE[mode]} | {len(plain)/1e6:.2f} MB | {dt:.2f} detik -> {keluar}")
    return dt


# ---------------------------------------------------------------------------
# GUI sederhana (Tkinter)
# ---------------------------------------------------------------------------
def jalankan_gui():
    import threading
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    root = tk.Tk()
    root.title("Enkripsi & Dekripsi Video - LCG + DES-CBC")
    root.geometry("560x380")

    v_in, v_out, v_key = tk.StringVar(), tk.StringVar(), tk.StringVar()
    v_mode = tk.IntVar(value=MODE_GABUNGAN)

    def pilih_in():
        p = filedialog.askopenfilename(filetypes=[("Video / Terenkripsi", "*.mp4 *.avi *.mkv *.mov *.enc"), ("Semua", "*.*")])
        if p:
            v_in.set(p)
            v_out.set(p[:-4] + "_dekripsi.mp4" if p.endswith(".enc") else p + ".enc")

    def pilih_out():
        p = filedialog.asksaveasfilename()
        if p:
            v_out.set(p)

    def log(msg):
        txt.insert("end", msg + "\n")
        txt.see("end")

    def proses(aksi):
        if not v_in.get() or not v_out.get() or not v_key.get():
            messagebox.showwarning("Lengkapi", "Isi file input, output, dan kunci.")
            return

        def kerja():
            try:
                log(f"Memproses {os.path.basename(v_in.get())} ...")
                if aksi == "enc":
                    enkripsi_file(v_in.get(), v_out.get(), v_key.get(), v_mode.get(), log)
                else:
                    dekripsi_file(v_in.get(), v_out.get(), v_key.get(), log)
            except Exception as e:
                log(f"GAGAL: {e}")
        threading.Thread(target=kerja, daemon=True).start()

    f = ttk.Frame(root, padding=12)
    f.pack(fill="both", expand=True)
    ttk.Label(f, text="File input").grid(row=0, column=0, sticky="w")
    ttk.Entry(f, textvariable=v_in, width=50).grid(row=0, column=1)
    ttk.Button(f, text="Pilih", command=pilih_in).grid(row=0, column=2)
    ttk.Label(f, text="File output").grid(row=1, column=0, sticky="w")
    ttk.Entry(f, textvariable=v_out, width=50).grid(row=1, column=1)
    ttk.Button(f, text="Pilih", command=pilih_out).grid(row=1, column=2)
    ttk.Label(f, text="Kunci").grid(row=2, column=0, sticky="w")
    ttk.Entry(f, textvariable=v_key, width=50, show="*").grid(row=2, column=1, sticky="w")
    ttk.Label(f, text="Algoritma").grid(row=3, column=0, sticky="w")
    ttk.Radiobutton(f, text="1. Stream Cipher LCG", variable=v_mode, value=MODE_STREAM).grid(row=3, column=1, sticky="w")
    ttk.Radiobutton(f, text="2. Gabungan LCG + DES-CBC", variable=v_mode, value=MODE_GABUNGAN).grid(row=4, column=1, sticky="w")
    bf = ttk.Frame(f)
    bf.grid(row=5, column=0, columnspan=3, pady=8)
    ttk.Button(bf, text="Enkripsi", command=lambda: proses("enc")).pack(side="left", padx=6)
    ttk.Button(bf, text="Dekripsi", command=lambda: proses("dec")).pack(side="left", padx=6)
    txt = tk.Text(f, height=8, width=68)
    txt.grid(row=6, column=0, columnspan=3)
    log("Mode dekripsi terdeteksi otomatis dari header file .enc")
    root.mainloop()


# ---------------------------------------------------------------------------
def main():
    if len(sys.argv) == 1:
        jalankan_gui()
        return
    ap = argparse.ArgumentParser(description="Enkripsi/dekripsi video: Stream Cipher LCG & Gabungan LCG + DES-CBC")
    ap.add_argument("aksi", choices=["enkripsi", "dekripsi"])
    ap.add_argument("masuk")
    ap.add_argument("keluar")
    ap.add_argument("--kunci", required=True)
    ap.add_argument("--mode", choices=["stream", "gabungan"], default="gabungan",
                    help="hanya untuk enkripsi; saat dekripsi mode dibaca dari header")
    a = ap.parse_args()
    try:
        if a.aksi == "enkripsi":
            enkripsi_file(a.masuk, a.keluar, a.kunci, MODE_STREAM if a.mode == "stream" else MODE_GABUNGAN)
        else:
            dekripsi_file(a.masuk, a.keluar, a.kunci)
    except ValueError as e:
        print("GAGAL:", e)
        sys.exit(1)


if __name__ == "__main__":
    main()
