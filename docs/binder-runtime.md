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

## Pengujian berikutnya

Tes diperluas untuk memeriksa 16 transaksi Parcel dalam satu proses dengan
nilai integer 32/64 bit dan boolean, penanganan input kurang lengkap serta
kode transaksi tidak dikenal, dan masa hidup weak reference. Tes tersebut
tetap dipisahkan dari IPC melalui driver dan layanan antarproses.

Inspeksi HP saat ini menemukan character device `/dev/binder`, `/dev/vndbinder`
dan `/dev/hwbinder` dengan akses baca/tulis tersedia. Opsi workflow
`include_binder` menyiapkan bundle native kecil untuk tes lokal tanpa
mendaftarkan atau menghubungi layanan sistem. Ketersediaan node perangkat
belum membuktikan izin ioctl atau keberhasilan tes; hasil native perlu dibaca.

Namespace vendor lengkap, layanan AIDL/HAL, VINTF, SELinux, boot dan hardware
masih perlu diuji. Library belum dipasang pada image ROM atau partisi HP.
Angka gap inventaris lama belum dihitung ulang dengan seluruh kandidat ini.
