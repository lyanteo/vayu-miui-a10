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

Run [48008314146](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48008314146)
telah selesai sukses: **586 provider** terpasang dan diperiksa pada image
4.429.185.024 byte dengan SHA-256
`9fcf7c5e5423f0fe7405f3d791e8af05bf02d782e0cf315c103589c5b23c548f`.
Framework yang dilindungi tetap identik, `e2fsck` lolos dan cache sumber utuh.
SHA-256 konfigurasi tambahan adalah
`f9d691be00b3b949e608fdc989af16f603a6ffe383d5da819d2219ee6334dda2`.

Root donor memuat `/product -> /system/product` dan
`/product_services -> /system/product_services`; tidak ada direktori root
`system_ext`. Fstab vayu masih meminta logical product/system_ext tersendiri.
Penyesuaian mount dan isi partisi tersebut wajib diselesaikan sebelum susunan
akhir dianggap benar. Hasil placement tidak membuktikan pemilihan konfigurasi
linker, init, mount, namespace, VINTF atau boot.
