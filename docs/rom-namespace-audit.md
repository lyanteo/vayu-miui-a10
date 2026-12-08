# Audit pemilihan konfigurasi linker ROM

Workflow [`rom-namespace-audit.yml`](../.github/workflows/rom-namespace-audit.yml)
disiapkan untuk image system run
[`48008314146`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48008314146),
commit `bee48ad6f54bf93cb0e08035e0a5eb7dc7e59712`. Artifact input adalah
`vayu-a10-system-component-not-flashable`, dengan identitas image dan setiap
provider diperiksa ulang terhadap `system-manifest.json`. API Actions memeriksa
asal workflow, commit dan hasil run sebelum image dibaca. Cache vendor stock dan
runtime source dipakai setelah checksum diverifikasi. Tidak ada dispatch dari
task ini; pengujian linker di runner masih menunggu workflow tersebut dijalankan.

Pemeriksaan lokal atas laporan kecil run tersebut menemukan 586 provider
(293 per ABI), tanpa warning sintaks config. SHA-256 `ld.config.30.txt` cocok
dengan laporan assembly:
`f9d691be00b3b949e608fdc989af16f603a6ffe383d5da819d2219ee6334dda2`.
Ini pemeriksaan teks dan manifest; pemilihan konfigurasi oleh proses belum
terbukti lewat pemeriksaan lokal ini.

Config memasukkan `/system/${LIB}/vayu-vendor-runtime` paling awal pada
namespace `default`, `system` dan `vndk` dalam bagian `[vendor]`. Namespace
`system` dan `vndk` pada bagian itu tetap `isolated = false`. Bagian `[system]`
tidak mendapat jalur privat: namespace `sphal` dan `vndk` framework tetap
menggunakan direktori vendor dan `/system/${LIB}/vndk-sp-29`, dengan allowlist
donor. Pemilihan file bernama `.30` tidak mengganti literal `-29` tersebut.
Library LL-NDK seperti EGL, GLES, nativewindow, sync, freetype dan mediandk juga
tidak berada di antara provider privat; dependensinya harus ditelusuri ke
provider donor yang benar. Keberadaan 586 file bukan bukti isolasi seluruh ROM.

[`rom-namespace-audit.mjs`](../scripts/rom-namespace-audit.mjs) membandingkan
config image dengan transformasi builder yang tepat dan mempertahankan hash
file framework terlindungi. Referensi bionic AOSP `android-10.0.0_r47` diunduh
dengan SHA-256 yang dipatok untuk mengaudit urutan pemilihan: config APEX,
config arsitektur, config berdasarkan `ro.vndk.version`/`ro.vndk.lite`, lalu
`ld.config.txt`. Aturan `dir.*` memakai kecocokan pertama dari path executable,
bukan kecocokan prefix terpanjang. Referensi AOSP ini tidak mengklaim sebagai
source build Xiaomi yang identik.

Audit closure membaca ELF image nyata dan memilih satu provider berdasarkan
ABI, urutan search path, allowlist link, path yang diizinkan, SONAME yang sudah
termuat dan dependensi transitif. Search path diisolasi hanya mengizinkan child
langsung; permitted path mengizinkan descendant. Pencarian satu edge tidak
melompati dua link namespace. Setiap provider privat serta ELF vendor stock
diaudit dari kondisi pemuatan baru. Laporan menghitung edge hilang, provider
yang dipilih berbeda, dan dependensi library system donor yang beralih ke
runtime privat. Ini model pemilihan path/nama; resolusi simbol, versi simbol,
relokasi, IFUNC, global symbol scope, ASAN dan urutan proses nyata belum
disimulasikan. Tidak ada union simbol yang dipakai untuk menyatakan lulus.

Tes runtime yang disiapkan memakai linker dari `/system/bin/linker{,64}` pada
image tersebut, bukan linker yang dibangun ulang atau namespace yang dibuat
manual. Identitas bionic/linker dibandingkan dengan input harness lama;
perbedaan bootstrap/APEX dilaporkan, tidak disembunyikan. Hanya probe C/C++
diagnostik baru yang dijalankan dari `/system/bin` dan `/vendor/bin`, dengan
`dlopen` libc++, liblog dan bridge unwind transitif. Probe mencatat `dladdr`,
identitas `malloc` bersama, daftar DSO dan penolakan file kontrol di luar
namespace. Probe framework juga harus menolak libc++ privat melalui absolute
path. Tidak ada pemanggilan transport logging, Binder, HAL atau service.

Setiap ABI memakai QEMU statis dalam chroot privat dengan UID/GID 65534,
namespace network/PID/mount terpisah dan tanpa device node. `/proc` milik
namespace PID runner itu saja dipasang privat agar `realpath_fd` pada linker
memeriksa target symlink yang sebenarnya; tidak ada mount dari HP.
APEX runtime flattened diproyeksikan sebagai salinan file bila tersedia;
aktivasi APEX oleh init tidak diuji. Properti VNDK 30 diberikan melalui fixture
area properti bionic yang hanya ada dalam chroot runner dan dicocokkan dengan
`/vendor/build.prop` stock. Tidak ada property service, `LD_LIBRARY_PATH` atau
override `LD_CONFIG_FILE`. Trace syscall harus menunjukkan `open` config yang
berhasil; `errno` dari kegagalan tidak dihitung sebagai descriptor.

Empat probe positif disertai sepuluh kontrol negatif: jalur privat digeser,
aturan `/vendor/bin` dialihkan ke bagian system, properti diganti ke 29, config
30 dihilangkan, dan libc++ diganti dengan versi stock tanpa patch. Mutasi hanya
menyentuh salinan chroot dan dipulihkan. Kontrol negatif harus mencapai
assertion provider yang jelas atau penolakan simbol unwind yang diharapkan;
crash, timeout atau kegagalan startup lain tidak dianggap lulus. Keberhasilan
kontrol negatif bergantung pada baseline kedua role untuk ABI tersebut.

Output kecil `vayu-a10-rom-namespace-audit-reports` berisi JSON, ringkasan dan
cuplikan log berbatas. Image, inventaris closure lengkap dan trace besar tetap
di runner. Jika compiler, proyeksi bionic/APEX atau isolasi runner menghalangi
eksekusi, laporan static/source yang sudah selesai tetap tersimpan dan runtime
tetap belum tervalidasi. Kegagalan ini membuat job tidak lulus. Pemeriksaan
ulang hash image dan cache dilakukan sesudah diagnostik.

`configSelectionAndSubsetExecutionValidated` hanya dapat menjadi true sesudah
keempat probe dan kesepuluh kontrol negatif lolos. Ini tetap subset dua role
proses; namespace SP-HAL/media/framework lengkap, Binder driver IPC, VINTF,
SELinux, hardware dan boot belum tervalidasi. `fullRomNamespaceValidated`,
`namespaceValidated`, `readyToPackage`, `readyToFlash` dan `deviceBootTested`
selalu false pada laporan task ini. Tidak ada init, updater, kernel ROM, atau
operasi partisi HP yang dijalankan.

Audit teks kecil dapat diulang secara lokal tanpa image:

```sh
node scripts/rom-namespace-audit.mjs --config-only /path/ld.config.30.txt
node --test tests/*.test.mjs
```
