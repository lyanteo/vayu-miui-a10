# Hambatan VINTF dan HAL Android 11

Tes Binder lokal tidak mengubah protokol HAL yang dipakai framework. Konfigurasi
ROM yang sudah dikumpulkan menunjukkan tiga perbedaan konkret berikut.

| Layanan | Vendor vayu Android 11 | Matrix donor Android 10 level 4 |
| --- | --- | --- |
| Power | AIDL `android.hardware.power.IPower/default` | HIDL `android.hardware.power@1.0-3::IPower/default` |
| Lights | AIDL `android.hardware.light.ILights/default` | HIDL `android.hardware.light@2.0::ILight/default` |
| Vibrator | AIDL `android.hardware.vibrator.IVibrator/default` | HIDL `android.hardware.vibrator@1.0-3::IVibrator/default` |

Sumber vendor adalah fragmen `power.xml`, `android.hardware.lights-qti.xml`
dan `vendor.qti.hardware.vibrator.service.xml`. Source donor adalah
`compatibility_matrix.4.xml`. Berkas berasal dari native run `47853570265`
dan tersedia juga dalam laporan dependency run `47858948335`.

Matrix donor menandai entri tersebut opsional. Itu bukan bukti bahwa framework
MIUI Android 10 akan menemukan atau menggunakan implementasi AIDL Android 11;
bahkan nama interface lights berbeda (`ILight` versus `ILights`). Manifest vayu
utama juga menetapkan target FCM dan kernel level 5, sedangkan donor hanya
menyediakan matrix hingga level 4.

Source AOSP Android 10
[`HalFormat.h`](https://android.googlesource.com/platform/system/libvintf/+/android-10.0.0_r1/include/vintf/HalFormat.h)
hanya mendefinisikan format `hidl` dan `native`. Binary MIUI donor yang
sebenarnya kini telah diuji pada run berikut; penambahan deklarasi `aidl` tidak
menyediakan implementasi parser atau klien framework.

## Eksekusi parser asli donor

Run awal `47922051085` berhenti saat linking harness karena header NDK terbaru
memakai namespace ABI `std::__ndk1`, sedangkan library platform donor memakai
`std::__1`. Run [`47923272873`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47923272873)
memakai header libc++ Android 10 pada revisi
`ac104f5121944a74aa012b04a3c3085e5ecc8bbf`. Simbol static API
`VintfObject::CheckCompatibility` dicocokkan antara import executable dan export
library asli. Sebanyak 22 file dependensi donor diperiksa checksum/ABI/SONAME.

Pada masing-masing ABI, 60 XML diuji dengan linker/libc donor melalui QEMU.
Kontrol HIDL dan keempat kombinasi root/type diterima; XML rusak dan format
tidak valid ditolak. Sebanyak 52 fixture diterima dan delapan ditolak:
dua kontrol negatif, probe AIDL versi metadata 1.0, tiga fragmen AIDL asli
vayu, serta manifest dan compatibility matrix utama vayu (keduanya metadata 2.0).
Seluruh XML donor asli diterima. Kedua ABI memberikan hasil yang sama.

API diberi dokumen kedua dengan root/type yang sama sehingga berhenti pada
`ALREADY_EXISTS` (-17) setelah parser menerima XML, atau `BAD_VALUE` (-22) jika
parser menolaknya. Semua kontrol tersebut telah dieksekusi, dan jalur berhenti
sebelum pembacaan konfigurasi sistem. Nilai itu bukan hasil kompatibilitas VINTF
atau uji layanan. XML vendor tidak diubah dan tidak ada nomor versi diturunkan.

SHA-256 `libvintf.so` asli: ARM32
`c26113ba94cf1ed7b34ca585fc1b8356d43925cfc27cc265c010cf0eebc7785f`,
ARM64 `45cb63d4c84fd48224b9f224d400c82703578563db2f1153f839533bd31298b8`.
Laporan `vintf-parser.json` dan log fixture tersimpan dalam laporan kecil lokal
`vayu-reports-47923272873/`. Backport parser tetap harus disertai implementasi
klien HAL/adaptor dan pemeriksaan matrix penuh.

Run [`47925195621`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47925195621)
menambah dua probe kosong metadata 2.0, sehingga total 62 fixture per ABI.
Keduanya ditolak, sementara probe AIDL dengan metadata 1.0 juga ditolak.
Dengan demikian hambatan metadata 2.0 dan format AIDL terukur terpisah tanpa
mengubah deklarasi stock. Semua kontrol tetap lolos.

## Pekerjaan implementasi yang tersisa

1. Pertahankan hasil parser asli donor sebagai kontrol saat menyiapkan backport.
   Metadata 2.0 dan AIDL perlu ditangani oleh implementasi yang sesungguhnya;
   hasil parser tetap dipisahkan dari uji layanan.
2. Pilih implementasi: backport klien AIDL dan dukungan VINTF yang diperlukan
   ke framework Android 10, atau implementasikan adapter HIDL yang benar-benar
   menerjemahkan metode, status dan lifetime ke HAL vayu. Masing-masing metode
   harus diperiksa terhadap source interface dan implementasi HAL asli.
3. Verifikasi IPC antarproses serta izin SELinux bagi implementasi tersebut di
   lingkungan percobaan yang terisolasi. Tes Parcel satu proses tidak mencakup
   servicemanager/hwservicemanager, stabilitas lintas framework, atau registrasi
   layanan.
4. Periksa seluruh manifest/matrix, inheritance HIDL, versi grafis/audio/kamera,
   target kernel dan kebutuhan framework vendor; tiga layanan di tabel bukan
   daftar lengkap kompatibilitas hardware.

Belum ada adapter HAL, backport framework, perubahan versi deklarasi maupun
registrasi layanan pada HP yang dilakukan. `frameworkHalTested`,
`deviceBootTested` dan `readyToPackage` tetap `false`.
