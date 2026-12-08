# System donor dan runtime vendor privat

`system-assembly.yml` menyiapkan salinan image Android 10 donor dengan library
VNDK30 serta provider patched dari bundle 47976240956. Semua file ditempatkan
di `/system/lib/vayu-vendor-runtime` dan `/system/lib64/vayu-vendor-runtime`.
Library bionic inti dan program diagnostik tidak dimasukkan sebagai provider.
Patch libc++ harus mempunyai provenance pelestarian data/BSS dan kontrol
namespace kedua ABI yang sudah lolos.

Image donor direkonstruksi dari ZIP checksum-verified di runner, diperbesar
untuk menampung file baru, dan shared blocks dipisahkan bila tersedia. File baru
memakai UID/GID/mode/label dari template library donor yang dicatat. Init,
libc++/liblog framework, build.prop dan ld.config.29 asli harus tetap identik.
Hasil filesystem diperiksa dengan e2fsck; cache ZIP tidak berubah.

Konfigurasi tambahan `ld.config.30.txt` mengarahkan lookup vendor ke direktori
runtime privat. Bagian konfigurasi framework tetap sama dengan source donor.
Pemilihan konfigurasi oleh linker dan namespace ROM lengkap belum diuji;
penempatan nyata file bukan bukti bahwa seluruh proses memilih provider yang
benar. Referensi mountpoint, fstab dan init RC disimpan untuk assembly berikutnya.

Output system.img hanya berada di artifact komponen GitHub, terpisah dari
laporan. Image ini masih memerlukan integrasi SELinux, VINTF/HAL, AVB dan partisi
lain. Tidak ada program ROM dijalankan atau partisi HP ditulis. Status paket,
flash dan device boot tetap false. Tes lokal setelah builder ini: **64/64 lolos**.
