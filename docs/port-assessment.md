# Hasil awal port MIUI Android 10 ke vayu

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

## Pekerjaan berikutnya

1. Periksa dependensi ELF library dan layanan vendor vayu, khususnya grafis, audio, kamera, fingerprint, radio, serta keymaster, terhadap library yang tersedia pada Android 10.
2. Periksa VINTF dan library di **system donor**. Laporan awal ini hanya memeriksa vendor; pemeriksaan kecocokan framework belum dilakukan.
3. Berdasarkan hasil tersebut, tentukan komponen vayu yang dipertahankan, komponen Android 10 yang bisa diadaptasi, dan shim atau perubahan source yang memang diperlukan. Kernel/DTBO, konfigurasi hardware, dan firmware harus sesuai vayu.
4. Siapkan image eksperimen setelah dependensi awal terpetakan. Uji boot pada perangkat dengan jalur pemulihan tersedia, lalu gunakan log boot dan log layanan untuk memperbaiki kegagalan nyata.

Belum ada patch vendor yang dipilih atau ZIP port yang siap diflash. Cache yang sudah terisi memungkinkan analisis berikutnya memakai bahan di GitHub tanpa pengguna mengunduh kedua ROM ke HP.

## Catatan unduhan

Run pertama melewati batas waktu saat mengunduh vayu; run kedua berhasil. Pengunduh kemudian disesuaikan agar memakai koneksi paralel dan dapat melanjutkan percobaan pada runner yang sama. Cache donor juga disimpan sebelum langkah vayu dimulai. Cache ZIP yang ada tetap dipakai; perubahan skrip dapat membuat cache ekstraksi versi baru.
