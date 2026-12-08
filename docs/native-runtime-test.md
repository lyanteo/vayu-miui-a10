# Pengujian userspace native pada vayu

Program Android 10 ARM32/ARM64 dapat dijalankan sebagai proses tersendiri pada
kernel HP saat ini. Pengujian ini memakai executable kontrol dan exception,
linker/libc donor raphael Android 10, libc++ VNDK 30 vayu dan kandidat bridge
unwind. Android pada HP tidak diganti.

## Hasil awal yang terukur

Lingkungan perangkat melaporkan Android 16 / API 36, dukungan `armeabi-v7a` dan
`arm64-v8a`, serta `/proc/sys/kernel/osrelease` berisi `4.19.404R`.

Input berasal dari [run unwind 47895009180](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47895009180).
[Run bundle 47895696867](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47895696867)
mengemas 18 file dengan pemeriksaan ABI dan checksum menjadi 2.747.042 byte.
SHA-256 bundle: `2af94f83e49cc03d93d0fe806e0c630ea22ea0e58b9351595cd9ea6970114b62`.
ZIP ROM, image partisi dan inventaris native lengkap tetap di runner GitHub.

| Tes | ARM32 | ARM64 |
| --- | --- | --- |
| Kontrol linker/libc Android 10 | Lolos | Lolos |
| Catch exception langsung dari library lain | Lolos | Lolos |
| 100 destructor dan resume unwind, lalu backtrace | SIGABRT saat cleanup/resume | Lolos; backtrace dua frame |

ARM32 menunjukkan tahap gagal yang sama dengan QEMU: catch langsung berhasil,
kemudian abort setelah masuk cleanup dan `_Unwind_Resume`. Hasil ini menunjukkan
kegagalan kandidat terjadi juga pada hardware, sehingga belum dapat dianggap
sebagai masalah emulasi saja.

[Run 47896608619](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47896608619)
kemudian menyamakan opsi kompilasi source ARM32 dengan `-fexceptions` Android.
Hasil QEMU tetap gagal pada tahap cleanup/resume, sementara ARM64 tetap lolos.
Bundle yang diuji native pada tabel berasal dari run 47895009180. Pada tahap
tersebut penelusuran dilanjutkan untuk memeriksa jalur
resume EHABI dan trampoline `__cxa_end_cleanup` libc++.

Percobaan awal yang masih menjalankan Node dengan preload Termux mengubah
lingkungan eksekusi ARM32 dan gagal mencari library. Percobaan itu tidak dipakai
sebagai hasil kompatibilitas. Pengujian yang dicatat pada tabel berjalan dari
Node tanpa preload dan kedua executable kontrol sudah lolos.

## Hasil kandidat perbaikan terbaru

Kandidat dari [run unwind 47902098330](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47902098330)
telah diuji native memakai [bundle 47902387116](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47902387116).
Ukuran bundle 2.749.378 byte; SHA-256
`3bbf5015e6dea03e546c072d8398d0e8c2d9bec4bb1ea9e605452613671df2ae`.
Laporan `native-execution.json` mencatat exit nol untuk kontrol dan tes unwind
pada kedua ABI: 100 destructor, cleanup bertingkat, exception dalam destructor,
rethrow dan backtrace. Backtrace menghasilkan tiga frame ARM32 dan dua ARM64.
Hasil awal ARM32 di atas dipertahankan sebagai riwayat dan telah digantikan oleh
hasil kandidat yang diperbaiki ini. Peringatan pemuatan library system Android
16 tetap menunjukkan bahwa seluruh namespace belum diisolasi.

## Menjalankan kembali bundle yang sama

Bundle namespace [`47920142659`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47920142659)
juga telah diverifikasi (52 file, 4.340.424 byte, SHA-256
`d2835c82b3f97783440c8fd23adc46b2ddd085053c2af60036b28d14a673abef`).
Seluruh delapan tes native lolos, termasuk exception dan Parcel di namespace
terisolasi pada kedua ABI. [Rincian dan batas hasil](namespace-runtime.md).

Pengulangan dengan [bundle Binder 47912100987](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47912100987)
juga meloloskan kontrol/unwind kedua ABI serta 16 transaksi Parcel lokal per ABI,
status input rusak/tidak dikenal dan weak reference. Sebanyak 42 file dan SHA-256
bundle `bc68f41913602a3f6f663285aca9a7b8d6c5985e4e897435087a94a5343ce3a7`
(3.726.014 byte) telah diverifikasi sebelum eksekusi. [Rincian Binder](binder-runtime.md).

## Bundle patched libc++ dan namespace terbaru

Run [`47976240956`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47976240956)
memverifikasi bundle 52 file, 4.369.484 byte, SHA-256
`14da7c3c3d62f422e8763940024b08cf1762d650f7959689f40c44f25094feeb`.
Bundle memuat salinan diagnostik libc++ VNDK 30 dengan `DT_NEEDED`
`libvayu_unwind_compat.so`; source asli tetap tidak berubah. QEMU menerima
patched ELF dan seluruh kontrol namespace kedua ABI lulus, termasuk kontrol
negatif path, provider logging terpisah, exception/cleanup dan Parcel lokal.

Bundle yang sama kemudian dijalankan pada HP tanpa `LD_PRELOAD`: kontrol,
unwind, Binder/Parcel lokal dan namespace lulus untuk ARM32 serta ARM64 (8/8
tes). Hasil ini memvalidasi kandidat userspace terisolasi pada harness yang
diuji, bukan namespace ROM lengkap, Binder driver IPC, HAL atau boot.
`native-execution.json` mencatat `fullRomNamespaceValidated: false`,
`binderDriverIpcTested: false`, `installedInRom: false` dan
`deviceBootTested: false`.

Setelah bundle dan seluruh file cocok dengan checksum serta versi ROM:

```sh
ulimit -c 0
LD_PRELOAD= node scripts/test-native-runtime.mjs /path/ke/native-runtime
```

Skrip memeriksa versi ROM, ABI, checksum dan berkas reguler sebelum menjalankan
linker donor. Hasil dan log disimpan dalam direktori diagnostik yang sama.
Preload Termux harus dinonaktifkan sejak Node mulai berjalan, bukan hanya pada
environment proses anak.

Kernel menyediakan syscall untuk program userspace ini. Hasil tes tidak
membuktikan kecocokan kernel/config untuk boot ROM Android 10. Linker donor juga
mengeluarkan peringatan ketika libc mencoba memuat `libnetd_client.so` dari system
Android 16 saat ini; namespace seluruh runtime belum diisolasi atau divalidasi.
Binder-driver IPC, HAL, kebijakan SELinux pada perangkat, boot dan hardware belum
diuji. Tidak ada partisi HP yang ditulis, diformat atau diflash.
