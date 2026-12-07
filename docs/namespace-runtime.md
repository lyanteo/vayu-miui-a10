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
