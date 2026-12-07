# Hasil awal port MIUI Android 10 ke vayu

Catatan ini merekam investigasi awal. Status terbaru, hasil overlay grafis yang sudah diterapkan pada salinan vendor, serta sumber laporan terkini ada di [rancangan assembly](assembly-plan.md).

Inspeksi [run 47796766442](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47796766442) berhasil membaca vendor kedua ROM dan menyimpan empat cache: dua ZIP ROM serta dua image vendor. Hasil ini mendukung analisis lanjutan; belum membuktikan ROM bisa boot di vayu.

## Temuan dari berkas asli

| Komponen | Donor raphael Android 10 | Dasar vayu Android 11 |
| --- | --- | --- |
| ROM | V12.0.6.0.QFKMIXM | V12.0.6.0.RJUMIXM |
| Platform vendor | msmnile | msmnile |
| VNDK | 29 | 30 |
| First API level | 28 | 30 |
| Target FCM pada manifest utama | 3 | 5 |
| Audio / audio effects HIDL | 5.0 | 6.0 |
| Graphics composer HIDL | 2.3 | 2.4 |
| Graphics mapper HIDL | 2.1 | 3.0 dan 4.0 |
| Graphics allocator HIDL | 2.0 | 3.0 dan 4.0 |
| Keymaster HIDL | 4.0 | 4.1 |
| Wi-Fi HIDL, termasuk fragmen manifest | 1.3 | 1.4 |

Sumber: `build.prop`, `default.prop`, serta manifest vendor utama dan fragmennya dalam artifact `vayu-a10-vendor-reports`. Nomor HAL yang lebih baru tidak dengan sendirinya membuktikan seluruh versi antarmuka lama tidak tersedia; pewarisan antarmuka dan implementasi runtime masih perlu diperiksa.

Platform yang sama membuat raphael masuk akal sebagai donor kandidat. Perbedaan VNDK, FCM, audio, grafis, dan keymaster menunjukkan bahwa memasangkan system donor dengan vendor vayu tanpa adaptasi belum dapat dinyatakan kompatibel. Properti versi dan manifest tidak mengubah ABI library atau implementasi layanan hardware.

## Hasil pemeriksaan native dan framework

[Run 47820846419](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47820846419) berhasil memeriksa 1.911 ELF vendor vayu dan 2.257 library ELF system/APEX donor. Semuanya dibaca dari cache terverifikasi.

Angka keseluruhan 750 berkas ditandai, 43 dependensi berdasarkan pasangan ABI/nama, dan 949 nama simbol mencakup DSP Hexagon. Setelah fokus pada ARM/ARM64 Android, tersisa 1.887 ELF, 734 berkas ditandai, 40 dependensi berdasarkan pasangan ABI/nama tidak terlihat dalam inventory gabungan, dan 911 nama simbol kuat belum terlihat dalam export pool. Ini kandidat investigasi, bukan jumlah bug boot yang telah dibuktikan.

Temuan yang perlu ditangani sebelum memilih patch:

- Manifest framework donor mendeklarasikan vendor-ndk 29. Matrix framework yang tersimpan mencakup FCM legacy dan 1–4; vendor vayu menyatakan target FCM 5. Pemeriksaan VINTF penuh belum dijalankan.
- `hwcomposer.msmnile.so` dan service composer vayu bergantung pada `android.hardware.graphics.composer@2.4.so`; donor tidak menyediakan library tersebut dalam inventory. Mapper 4.0 dan `libgralloctypes.so` juga perlu penyedia yang sesuai.
- Implementasi audio vayu memakai `android.hardware.audio@6.0.so` dan `android.hardware.audio.common@6.0.so`. Donor memakai audio 5.0.
- Service power, lights, dan vibrator vayu memakai interface AIDL NDK Android 11. Di antara simbol yang belum terlihat adalah `AIBinder_markVintfStability`.
- Ada import tambahan `libutils`/`libhidlbase`, misalnya `android::sp_report_stack_pointer()` dan `return_status::onValueRetrieval()`. Menyediakan satu file HAL baru belum menyelesaikan rantai ini.

## Susunan vendor yang sedang dievaluasi

Salah satu jalur adalah **vendor hybrid**: memakai vendor donor Android 10 sebagai dasar lalu mengadaptasi komponen hardware vayu beserta seluruh dependensinya. Kandidat komponen vayu meliputi kamera/sensor, fingerprint, audio routing, display/touch, radio, dan konfigurasi init. Asal setiap komponen harus diputuskan berdasarkan dependensi, antarmuka kernel, firmware, dan hasil uji perangkat.

Jalur lain mempertahankan lebih banyak vendor vayu sambil menyediakan library kompatibilitas yang diperlukan. Library Android 11 tersebut tidak otomatis dapat berjalan pada framework Android 10; pemeriksaan namespace, Bionic/LL-NDK, VINTF, dan SELinux masih diperlukan. Belum dipilih salah satu susunan akhir dan belum ada library yang ditimpa.

## Hasil pemetaan penyedia vayu

[Run 47827997941](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47827997941) berhasil memeriksa system, system_ext, product dan APEX dari ZIP vayu yang sudah dicache. Seluruh 40 kebutuhan library berdasarkan pasangan ABI/nama memiliki calon penyedia. Dari 1.283 kebutuhan simbol berdasarkan pasangan ABI/nama, 1.278 memiliki calon penyedia. Ada 102 ELF calon penyedia, termasuk beberapa varian library inti system dan VNDK; semua ini masih kandidat, bukan daftar file yang aman ditimpa.

Lima kebutuhan yang belum terlihat adalah `__memset_chk`, `__strcat_chk`, dan `__strcpy_chk` pada ARM32, serta `android::GraphicBuffer::lock(unsigned int, void**)` pada ARM32 dan ARM64. Temuan ini perlu dibedakan antara keterbatasan inventaris, simbol versi, dan kebutuhan penyesuaian nyata.

Inventaris lanjutan dengan versi simbol dan konfigurasi asli telah dibuat melalui [native run 47828402953](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47828402953) dan [provider run 47828532711](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47828532711). Keduanya berhasil. Indeks lengkap diproses di GitHub agar tidak memerlukan unduhan puluhan MB ke HP.

## Pekerjaan berikutnya

1. Periksa rantai dependensi calon penyedia terhadap donor Android 10 memakai inventaris lengkap. Pemeriksa mencatat versi simbol, dependensi lanjutan dan kandidat override; namespace dan urutan pemuatan belum disimulasikan.
2. Tentukan komponen Android 10 dan vayu yang bisa dipadukan, serta shim atau perubahan source yang memang diperlukan. Cocokkan HAL, VINTF, SELinux, dan namespace linker sebelum mengemas image.
3. Siapkan image eksperimen setelah dependensi awal terpetakan. Kernel/DTBO, konfigurasi hardware, dan firmware harus sesuai vayu. Uji boot pada perangkat dengan jalur pemulihan tersedia, lalu gunakan log boot dan log layanan untuk memperbaiki kegagalan nyata.

Review lanjutan yang memakai pembaca ARM IFUNC yang diperbaiki tersedia pada [run 47858948335](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47858948335). Dalam penyaringan optimistis, 120 kebutuhan simbol menurut ABI/nama/versi belum terpenuhi; dua kebutuhan tanpa penyedia sumber vayu adalah overload GraphicBuffer lama pada ARM32/ARM64. Skenario VNDK 30 masih menyisakan 54 kebutuhan. Kandidat bridge overload grafis disiapkan secara terpisah, belum diterapkan ke vendor.

[Pemeriksaan SELinux 47869958870](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47869958870) berhasil mengompilasi pasangan donor asli. Vendor vayu mewajibkan mapping 30.0 yang tidak tersedia pada platform donor. Ini hambatan assembly kebijakan yang perlu ditangani sebelum image percobaan. Rincian boot, partisi dan keputusan paket ada pada [rancangan assembly](assembly-plan.md).

Belum ada susunan vendor akhir atau ZIP port yang siap diflash. Cache yang sudah terisi memungkinkan analisis berikutnya memakai bahan di GitHub tanpa pengguna mengunduh kedua ROM ke HP.

## Catatan unduhan

Run pertama melewati batas waktu saat mengunduh vayu; run kedua berhasil. Pengunduh kemudian disesuaikan agar memakai koneksi paralel dan dapat melanjutkan percobaan pada runner yang sama. Cache donor juga disimpan sebelum langkah vayu dimulai. Cache ZIP yang ada tetap dipakai; perubahan skrip dapat membuat cache ekstraksi versi baru.
