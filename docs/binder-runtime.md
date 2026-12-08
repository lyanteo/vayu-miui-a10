# Binder NDK vayu dengan runtime Android 10

## Hasil terverifikasi

[Run 47909060809](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47909060809)
mengeksekusi `libbinder_ndk.so` asli dari vayu Android 11 memakai linker/libc
donor raphael Android 10, kandidat unwind run 47902098330 dan library terpilih
VNDK 30. Laporan `binder-execution.json` dan kedua log emulasi telah dibaca.

| Pemeriksaan | ARM32 | ARM64 |
| --- | --- | --- |
| Pembuatan objek Binder lokal | Lolos | Lolos |
| Eksekusi `AIBinder_markVintfStability` | Lolos | Lolos |
| User data, referensi kuat dan destructor | Lolos | Lolos |
| Exit program | 0 | 0 |
| Transaksi Parcel lokal di QEMU | Terhalang driver runner | Terhalang driver runner |
| Transaksi Parcel lokal native, 16 per ABI | Lolos | Lolos |
| Input rusak dan transaksi tidak dikenal, native | Lolos | Lolos |
| Lifetime weak reference, native | Lolos | Lolos |
| IPC Binder melalui driver kernel | Belum diuji | Belum diuji |

SHA-256 library Binder NDK asli:

- ARM32: `226d303392fbbe92812af19b3f7bfd05d8d0b1e55b1cd4c5e969acc3bfaaffe7`.
- ARM64: `0cc7a65ba916d9c8b474bfbcdb4ccaaad36fbfdbb87e925c35d95e98d247f9b7`.

Fungsi stabilitas yang dieksekusi berasal dari library asli, bukan stub kosong.
Hasil ini memvalidasi jalur objek lokal yang diuji. Hasil ini belum memvalidasi
negosiasi stabilitas dengan framework Android 10 atau protokol antarproses.

## Input dan pemuatan library

Pengumpulan mencatat dependensi transitif `DT_NEEDED`, ABI, SONAME, asal dan
checksum tiap file. Runtime mempertahankan `libc`, `libm` dan `libdl` donor.
Input tambahan meliputi library Binder/logging vayu, VNDK 30,
`libandroid_runtime_lazy.so`, `libvndksupport.so`, `libcgrouprc.so` dan
`libdl_android.so` bootstrap. Daftar ini adalah model lookup input; library
khusus yang disediakan linker sendiri, misalnya `ld-android.so`, tidak boleh
dianggap dimuat dari file kandidat hanya karena tercantum dalam model tersebut.
[Run 47909947487](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47909947487)
mencatat objek yang benar-benar dimuat melalui `dl_iterate_phdr`: bionic donor,
bridge unwind dan library terpilih termuat pada kedua ABI; file `ld-android.so`
kandidat tidak terlihat sebagai objek yang dimuat. Program lalu abort saat
mencoba membuka `/dev/vndbinder`, yang tidak tersedia pada runner. Ini belum
merupakan hasil kompatibilitas transaksi Parcel.

Cache sumber tidak diubah. Linker donor disalin ke direktori sementara,
dibandingkan checksum-nya dan diberi izin eksekusi pada salinannya. Cara ini
mengatasi kegagalan `chmod` pada file cache milik root di run sebelumnya.

## Hasil Parcel native

[Bundle run 47912100987](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47912100987)
dari commit `99befde2b169e557d0008631a342e3b8934d4c45` memuat 42 file.
Ukuran arsip 3.726.014 byte; SHA-256
`bc68f41913602a3f6f663285aca9a7b8d6c5985e4e897435087a94a5343ce3a7`.
Checksum bundle dan seluruh file, jenis/path anggota arsip serta ABI diperiksa
sebelum eksekusi. ROM dan image besar tetap di runner.

Pada HP Android 16/API 36, kernel `4.19.404R`, kedua ABI exit 0 untuk kontrol,
unwind dan Binder. Binder memeriksa 16 transaksi lokal dengan integer 32/64 bit
dan boolean, input kurang lengkap, kode tidak dikenal dan masa hidup weak
reference. `native-execution.json` serta kedua log telah dibaca. Hasil lokal
tersimpan di temporary directory OpenCode pada
`vayu-native-47912100987/native-runtime/`.

Tes Parcel mencapai jalur yang sebelumnya abort ketika runner tidak memiliki
`/dev/vndbinder`. Ini belum memvalidasi transaksi driver antarproses. Tidak ada
layanan sistem yang didaftarkan atau dihubungi oleh program uji.

Daftar `dl_iterate_phdr` mencatat bionic donor dan library bundle pada kedua ABI.
Linker donor mengeluarkan peringatan saat libc mencoba `dlopen` terhadap
`/system/lib[64]/libnetd_client.so` Android 16. Library tersebut tidak terlihat
dalam daftar objek termuat pada awal program; percobaan pemuatannya tetap
menunjukkan fallback ke sistem HP. Source bionic Android 10
[`NetdClient.cpp`](https://android.googlesource.com/platform/bionic/+/android-10.0.0_r1/libc/bionic/NetdClient.cpp)
memang melakukan pemuatan opsional ini. Binary linker donor tidak memuat
`LD_CONFIG_FILE`; konfigurasi namespace tidak dapat diasumsikan terganti hanya
dengan environment tersebut. Tes ini belum merupakan runtime yang terisolasi.

## Pengujian berikutnya

Bundle [`47920142659`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47920142659)
kemudian meloloskan kontrol/Binder dan 16 Parcel lokal pada kedua ABI di dalam
namespace terisolasi. Framework tetap memakai liblog/libc++ donor, vendor memakai
provider vayu/VNDK 30, sementara bionic donor dibagi melalui allowlist. Kontrol
negatif akses path dan kebocoran simbol lolos. [Bukti dan batas harness](namespace-runtime.md)
memisahkan hasil tersebut dari namespace ROM lengkap dan IPC driver yang belum diuji.

Namespace vendor lengkap, layanan AIDL/HAL, VINTF, SELinux, boot dan hardware
masih perlu diuji. Library belum dipasang pada image ROM atau partisi HP.
Audit [47980308288](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47980308288)
kemudian menghasilkan nol gap simbol pada 1.890 akar dalam skenario runtime
patched hipotetis. Itu belum membuktikan IPC driver atau penempatan runtime ROM;
[batas audit](runtime-followup.md) tetap berlaku.
