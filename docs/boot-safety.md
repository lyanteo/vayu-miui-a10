# Jalur boot, recovery dan batas keselamatan

Belum ada image port, ramdisk adaptasi atau jalur boot aman yang tervalidasi.
Izin membaca/menulis berkas HP tidak dipakai sebagai alasan untuk mencoba
flash, format, erase, menulis partisi, mengganti recovery atau boot sementara.
Sistem utama tidak disentuh. Semua pembacaan image besar dilakukan di Actions.

## Temuan stock dan risiko boot sementara

Layout run [47853590041](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47853590041)
memuat `fstab.qcom` dalam ramdisk boot vayu, SHA-256
`fc0bcdf3d5b3dca5a9c89aea73782e4b0093ce7ccf4b6235ebcc0b49e08ad12f`.

| Entri | Implikasi untuk percobaan tanpa perubahan sistem utama |
| --- | --- |
| system, system_ext, product, vendor, odm | Logical partition dengan first-stage mount dan AVB; image pada SD tidak otomatis menggantikan sumber ini |
| `/metadata` | First-stage, `check` dan `formattable`, mount tidak `ro` |
| `/data` | F2FS, enkripsi file/metadata, `check`, `formattable`, quota dan checkpoint; kompatibilitas vold donor belum dibuktikan |
| `/mnt/vendor/persist`, `/cache` | Mount tidak `ro`; dapat ditulis saat OS berjalan |
| `/storage/sdcard1` | Volume `voldmanaged`, bukan root/system first-stage |

`check` dapat memperbaiki filesystem dan `formattable` menyediakan jalur format
jika kondisi tertentu terpenuhi; temuan ini bukan laporan bahwa format pernah
terjadi. Bahkan boot image yang hanya dimuat sementara dapat menjalankan init,
vold atau layanan yang menulis penyimpanan internal. Tidak ada boot sementara
yang dicoba. Fstab hanyalah satu input: init RC, layanan, SELinux, driver dan
bootloader juga harus ditelaah sebelum keselamatan dapat diklaim.

## Status pilihan

| Pilihan | Status saat ini |
| --- | --- |
| Recovery pengguna | Dilaporkan tidak mendukung Android 10. Build, checksum, kemampuan updater, partisi dinamis dan perilaku mount belum tervalidasi |
| Recovery lain | Belum dipilih atau dijalankan; mengganti recovery bukan langkah yang dilakukan di sesi ini |
| SD card | Dapat menyimpan berkas, tetapi tidak ada bukti bootloader vayu dapat boot OS penuh dari SD atau ramdisk port dapat menggunakannya |
| Dual boot | Belum ada chainloader/boot manager dan isolasi data, metadata, persist serta logical partitions |
| Boot sementara | Belum dilakukan; bukan jaminan no-write dan belum memenuhi gate keselamatan |

Tidak perlu menyalakan ulang HP atau mengubah mode bootloader untuk audit ini.
Kemampuan fastboot boot/chainload tidak dapat disimpulkan dari properti Android
atau daftar mount. Mengganti versi XML/properti maupun menonaktifkan AVB tidak
membuktikan kompatibilitas boot, HAL, enkripsi atau keamanan data.

## Pengaman pembuat paket

`scripts/recovery-package.mjs` sekarang harus menerima **port plan lengkap**,
bukan hanya ukuran partisi. Sebelum menulis output ZIP, ia menuntut:

- `readyToPackage: true` pada project plan yang didukung hasil verifikasi;
- recovery teridentifikasi dan tervalidasi untuk Android 10/dynamic partitions,
  dengan build, checksum image dan referensi laporan;
- checksum recovery yang sama pada assembly manifest;
- gate dependensi, namespace, SELinux termasuk neverallow, VINTF, boot dan
  kompatibilitas recovery pada assembly manifest.

Ini adalah pengaman kelengkapan/provenance, **bukan verifier keaslian laporan**
atau izin menjalankan installer. Flag tidak boleh diubah hanya untuk melewati
gate. Tes synthetic berisi bukti palsu yang hanya digunakan dalam unit test;
tes terpisah memastikan project plan aktual tetap ditolak meskipun assembly
mengklaim semua gate lulus. Membuat ZIP di runner juga tidak sama dengan izin
memasangnya. `installationAuthorized` tetap false.

## Audit lanjutan di Actions

Workflow layout diperluas dengan `scripts/boot-path-audit.mjs`: checksum ZIP
asli diperiksa, fstab dicocokkan ke hash inventaris ramdisk, metadata AVB dibaca
dengan source AOSP avbtool yang dipin revisi/checksum, dan hash payload stock
boot/DTBO yang tersedia dicocokkan secara independen. Key identifier chain
dicocokkan jika target `vbmeta_system` tersedia. Input besar sementara tidak
diunggah dalam laporan dan cache ZIP harus tidak berubah.

Pemeriksaan ini tidak memverifikasi signature/trust bootloader, rollback state
perangkat, seluruh hash logical partitions, recovery, candidate ramdisk atau
boot port. Run baru harus selesai dan laporannya dibaca sebelum hasil dianggap
tersedia. `safeBootPathValidated`, `readyToPackage` dan `deviceBootTested` tetap
false.
