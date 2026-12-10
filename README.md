# HURRICANE VPN

<p align="center"><img src="logo.png" width="180" alt="HURRICANE VPN logo"></p>

VPN pribadi bertenaga **Rust**, gratis selamanya karena servernya milik kamu sendiri.
Ekstensi untuk **Chrome, Edge, Brave, Opera, Vivaldi** (folder `extension-chromium`)
dan **Firefox** (folder `extension-firefox`).

## Cara kerja

```
Browser + Ekstensi HURRICANE
        │  (SOCKS5, 127.0.0.1:1080)
        ▼
hurricane-vpn (Rust core, mode CLIENT, di komputermu)
        │  (login user/password, domain tidak di-resolve lokal = tidak bocor DNS)
        ▼
hurricane-vpn (Rust core, mode SERVER, di VPS kamu)
        │
        ▼
Internet  ← IP yang terlihat adalah IP server kamu
```

## Kenapa harus punya server sendiri?

VPN yang sesungguhnya butuh komputer server di internet yang meneruskan
trafikmu. Tidak ada yang bisa memberi server kencang gratis selamanya tanpa
membayar bandwidth-nya — layanan "VPN gratis" biasanya membayarnya dengan
iklan, batas kecepatan, atau menjual data penggunanya.

HURRICANE membalik modelnya: **kamu yang punya servernya**, jadi gratis
selamanya dan tidak ada pihak ketiga yang melihat trafikmu. Server bisa
berupa VPS murah, atau tier gratis seperti Oracle Cloud Always Free.
Satu binary Rust yang sama dipakai untuk client dan server.

> Catatan jujur: ekstensi browser hanya bisa mengarahkan trafik *browser*
> (ini berlaku untuk semua ekstensi "VPN" di browser mana pun). Untuk
> mengarahkan seluruh trafik komputer, gunakan VPN sistem seperti WireGuard.

## 1. Siapkan server (sekali saja)

Di VPS Linux kamu:

```bash
# salin binary hurricane-vpn ke server, lalu jalankan:
./hurricane-vpn --listen 0.0.0.0:1080 --auth jack:passwordkuat --key kuncipribadi
```

Buka port 1080 di firewall VPS. Selesai — itu server HURRICANE kamu.

## 2. Jalankan core di komputermu

Windows (klik dua kali `start-client.bat`, edit dulu alamat servernya) atau manual:

```
hurricane-vpn.exe --upstream ALAMAT_SERVER:1080 --upstream-user jack --upstream-pass passwordkuat --key kuncipribadi
```

Linux/macOS:

```bash
./hurricane-vpn --upstream ALAMAT_SERVER:1080 --upstream-user jack --upstream-pass passwordkuat --key kuncipribadi
```

## 3. Pasang ekstensi

**Chrome / Edge / Brave / Opera / Vivaldi**
1. Buka `chrome://extensions` (Brave: `brave://extensions`, Opera: `opera://extensions`)
2. Aktifkan **Developer mode**
3. **Load unpacked** → pilih folder `extension-chromium`
4. Klik ikon HURRICANE VPN → **CONNECT**

**Firefox**
1. Buka `about:debugging#/runtime/this-firefox`
2. **Load Temporary Add-on** → pilih file `manifest.json` di folder `extension-firefox`
3. Klik ikon HURRICANE VPN → **CONNECT**

## Build dari source

Butuh Rust (https://rustup.rs), lalu:

```bash
cargo build --release
# hasil: target/release/hurricane-vpn  (Windows: hurricane-vpn.exe)
```

Tidak punya komputer untuk build Windows? Push folder ini ke GitHub —
workflow `.github/workflows/build.yml` akan membangun binary
Windows/Linux/macOS secara gratis di tab **Actions**.

## Keamanan

- Selalu pakai `--auth` di server, password yang kuat dan unik.
- Trafik browser ke situs HTTPS tetap terenkripsi ujung-ke-ujung seperti biasa.
- Sejak v0.2.0, koneksi client→server terenkripsi penuh dengan
  XChaCha20-Poly1305 bila `--key` dipasang sama di kedua ujung
  (kunci sesi diturunkan dari password + salt acak per koneksi).
  Tanpa `--key`, koneksi berjalan tanpa enkripsi (mode kompatibilitas).
