# Namespace runtime yang masih perlu dibuktikan

Tes Binder/Parcel native memakai satu `LD_LIBRARY_PATH` yang memuat runtime
terpilih. Tes tersebut meloloskan objek dan transaksi lokal, tetapi belum
menguji konfigurasi linker port. Warning `libnetd_client.so` menunjukkan fallback
pencarian library ke Android 16 pada HP.

## Konfigurasi donor yang sudah diperiksa

Source konfigurasi berasal dari inventaris native run `47853570265`, disalin
juga ke laporan dependency run `47858948335`:
`configuration/native/donor-system/etc/ld.config.29.txt`.

- Bagian `[vendor]` memakai namespace default terisolasi dengan search path
  `/odm/${LIB}` dan `/vendor/${LIB}`. Link ke `system` hanya mengizinkan daftar
  LL-NDK, termasuk `libc`, `libdl`, `libm` dan `liblog`.
- Namespace `vndk` pada bagian tersebut mencari direktori vendor `vndk`/
  `vndk-sp`, kemudian `/system/${LIB}/vndk-sp-29` dan `vndk-29`. Konfigurasi itu
  belum menyediakan direktori VNDK 30 yang dipakai oleh kandidat.
- Pada proses framework, namespace `sphal`/`vndk` mempunyai daftar link terbatas.
  Keberadaan file HAL baru tidak otomatis membuatnya terlihat melalui link
  tersebut. Daftar donor memuat interface grafis sampai mapper 3.0, sedangkan
  vendor vayu juga meminta versi Android 11.
- Bridge media kini berada di `/vendor/lib/vndk/`, sama dengan target
  `libstagefright_omx.so`. Pemasangan tersebut belum membuktikan library akan
  dipilih oleh namespace proses codec yang sebenarnya.

Binary linker donor ARM32 dan ARM64 dalam bundle `47912100987` tidak mengandung
string `LD_CONFIG_FILE`. Source bionic Android 10 membatasi override itu pada
build debugging/testing melalui `USE_LD_CONFIG_FILE`; environment tersebut
belum merupakan cara terverifikasi untuk mengganti konfigurasi linker stock.

## Kontrol yang telah menemukan pencampuran runtime

Run harness awal
[`47916723726`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47916723726)
gagal sebelum membuat namespace. Saat liblog donor dimuat dari path terpisah,
dependensi `libc++.so` tetap dipilih dari VNDK 30 di `LD_LIBRARY_PATH` umum.
ARM32 gagal pada `_Unwind_Resume`; ARM64 pada `_Unwind_RaiseException`.
Ini menunjukkan bahwa pemisahan path liblog saja belum mempertahankan runtime
framework.

Perbaikan mengumpulkan seluruh dependensi `DT_NEEDED` logging dari image donor
yang dibuka read-only setelah checksum ROM cocok. File tersebut memakai cache
terpisah `.framework-input/` dan subdirektori `framework/` dalam bundle.
Namespace vendor mendapat salinan libc++/liblog vayu, sementara libc/libdl/libm
donor hanya dihubungkan melalui allowlist. Ulangi kontrol sebelum menyatakan
harness lolos; hasil ini tidak mengubah `namespaceValidated` ROM lengkap.

## Hasil harness yang sudah diverifikasi

Run [`47917530401`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47917530401)
sudah memisahkan dependensi framework, tetapi ARM32 berhenti setelah cleanup
dan ARM64 gagal memuat Binder karena `ld-android.so` tidak masuk allowlist link.
Harness shared library kemudian memakai `-funwind-tables -fno-inline` seperti
tes executable yang telah lolos; pesan hasil/backtrace ditambahkan. Link ke
namespace induk mengizinkan `ld-android.so` milik linker donor, tanpa menyalin
file kandidat Android 11.

Run [`47920142659`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47920142659)
dari commit `2deaa256771311eaa7bff2db36e6751357373446` lolos QEMU kedua ABI.
Bundle 52 file, 4.340.424 byte, SHA-256
`d2835c82b3f97783440c8fd23adc46b2ddd085053c2af60036b28d14a673abef`
telah diperiksa beserta checksum tiap file, ABI dan path arsip sebelum eksekusi
native pada Android 16/API 36, kernel `4.19.404R`.

Delapan tes native exit 0: kontrol, unwind, Binder dan namespace untuk ARM32/ARM64.
Di namespace terisolasi, library framework di luar search path ditolak dengan
alasan akses namespace; liblog donor dan vayu memiliki alamat/path berbeda;
`malloc` tetap berasal dari bionic donor bersama; simbol Binder tidak bocor ke
lookup framework. Exception, 100 destructor, cleanup bertingkat, nested exception,
rethrow dan backtrace lolos; 16 transaksi Parcel lokal, status input rusak/kode
tidak dikenal serta weak-reference lifetime juga lolos per ABI.

Laporan lokal berada di temporary directory OpenCode:
`vayu-native-47920142659/native-runtime/native-execution.json`, dengan log
`lib-namespace-test.txt` dan `lib64-namespace-test.txt`. Hasil ini membuktikan
pemisahan yang diuji pada harness. Proses induk tetap mengeluarkan warning
percobaan pemuatan `libnetd_client.so` dari sistem HP; isolasi seluruh proses
dan konfigurasi namespace ROM belum terbukti. Tidak ada IPC antarproses atau
registrasi layanan yang diuji. `fullRomNamespaceValidated`, `namespaceValidated`
ROM dan `readyToPackage` tetap false.

## Jalur pengujian berikutnya

1. Pertahankan runtime framework Android 10 dan buat harness yang memakai API
   linker Android 10 untuk membuat namespace terisolasi khusus runtime vendor.
   API private dapat diakses melalui `libdl_android.so`; ABI wrapper dan simbol
   loader harus diverifikasi dari ELF donor yang sebenarnya sebelum digunakan.
2. Muat kandidat dengan `android_dlopen_ext` dan
   `ANDROID_DLEXT_USE_NAMESPACE`, hanya menghubungkan bionic donor yang
   diperlukan. Catat asal library dan bandingkan simbol/handle untuk membuktikan
   `liblog`/`libbinder` kandidat tidak mengganti runtime framework.
3. Sertakan kontrol negatif: library di luar direktori/allowlist harus ditolak.
   Keberhasilan pemuatan saja belum membuktikan isolasi.
4. Jalankan tes exception dan Parcel melalui library uji di namespace itu.
   Lingkungan QEMU dapat memeriksa linker dan exception; Parcel membutuhkan
   driver yang tidak tersedia di runner saat ini.
5. Setelah itu susun konfigurasi ROM aktual untuk vendor, SP-HAL dan media,
   periksa semua link/allowlist serta HAL yang menggunakannya. Harness tersebut
   tetap tidak menggantikan pemeriksaan VINTF, SELinux, boot atau hardware.

Tidak ada konfigurasi linker sistem HP yang diubah. `namespaceValidated` dan
`readyToPackage` tetap `false`.

Pada run patched C++ [`47971385467`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47971385467),
relokasi ELF sudah diterima linker dan ARM64 menyelesaikan seluruh harness.
ARM32 kembali gagal pada cleanup/resume setelah catch langsung, sehingga bundle
tidak diterbitkan. Harness unwind berikutnya akan menautkan DSO uji itu sendiri
ke bridge unwind yang checksum-nya telah diverifikasi, sementara `namespace-test`
tetap memuat `libc++.so` dan memeriksa dependensi bridge secara transitive. Ini
memisahkan lookup `_Unwind_Resume` milik DSO uji dari scope global tanpa
menyatakan namespace ROM lengkap tervalidasi.

Run [`47976240956`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47976240956)
kemudian lulus QEMU pada ARM32/ARM64 setelah DSO harness unwind menautkan
bridge secara eksplisit. Bundle 52 file diverifikasi checksum sebelum tes
native. Delapan tes native lulus: kontrol, unwind, Binder/Parcel lokal dan
namespace pada kedua ABI. Ini membuktikan konfigurasi harness terisolasi yang
diuji, tetapi tidak membuktikan konfigurasi linker ROM lengkap, IPC antarproses,
registrasi service, VINTF, SELinux, HAL atau boot.
