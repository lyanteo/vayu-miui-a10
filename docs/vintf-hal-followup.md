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
hanya mendefinisikan format `hidl` dan `native`. Dukungan parser pada binary
MIUI donor yang sebenarnya belum diuji; jangan menganggap penambahan deklarasi
`aidl` ke XML dapat menyediakan dukungan parser atau klien framework tersebut.

## Pekerjaan implementasi yang tersisa

1. Uji parser `libvintf` donor yang sebenarnya terhadap input kontrol donor dan
   fragmen vendor AIDL di runner. Catat versi/source dan dependensi library;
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
