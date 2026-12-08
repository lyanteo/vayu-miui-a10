# Kandidat tanpa enkripsi dan SELinux permissive

Pengguna memilih `/data` tanpa enkripsi dan SELinux permissive untuk kandidat
eksperimen. Pilihan itu tercatat di `port-plan.json`; sistem HP yang sedang
berjalan tidak diubah. Semua persiapan image/ramdisk dilakukan di GitHub Actions.

`experimental-profile.yml` memakai ZIP stock dan image vendor cache yang sudah
diverifikasi serta laporan layout 47996562939. Skrip menyiapkan:

- ramdisk CPIO gzip kandidat dengan flag enkripsi dihapus dari fstab, sambil
  mempertahankan isi init dan metadata UID/GID/mode/timestamp tiap entri;
- overlay teks fstab vendor dengan flag `fileencryption`, `metadata_encryption`,
  `keydirectory`, `forceencrypt`, `forcefdeorfbe`, `encryptable` dan mount option
  `inlinecrypt` dihapus bila tersedia;
- cmdline kandidat yang meminta `androidboot.selinux=permissive`;
- provenance checksum, laporan risiko mount tersisa dan inspeksi statis init
  ramdisk vayu serta `/system/bin/init` Android 10 donor.

Run profil menghasilkan input assembly terpisah. Run boot lanjutan 48000222985
telah menggabungkannya menjadi [boot image diagnostik](boot-candidate.md),
tanpa AVB yang siap. Belum ada image vendor gabungan atau ZIP ROM baru. Flag logical/first-stage/AVB tidak
diubah oleh profil ini. Entri data/metadata bertanda `formattable` tetap dilaporkan
sebagai risiko boot, bukan izin memformat HP.

Run [47998854348](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47998854348)
pada commit `1a2fc3833dac583075c1e5e589bd2dfad964640e` selesai sukses dan
laporan detail sudah dibaca. Seluruh **56/56 tes** pada run lolos. Ramdisk gzip
kandidat berukuran 826.466 byte, SHA-256
`199fc915e93ce70168fb7f2c6ac60582f5c88be1c3c37c4a9bf9900c3613da72`.
Sebelas entri selain fstab memiliki hash/mode identik dengan inventaris stock;
UID/GID/timestamp dan metadata CPIO tetap dipertahankan.

Fstab ramdisk dan overlay `/vendor/etc/fstab.qcom` sama-sama memiliki SHA-256
`dd863280d5efc5ede94abda7d7af1589aef39e83fa1e30b69b218282ff7143ca`.
Enam entri mount berubah total: `/data` dan dua entri SD pada setiap fstab.
Parser tidak menemukan entri enkripsi tersisa pada kedua teks kandidat.
Cache kedua ZIP dan image vendor stock tetap tidak berubah. Mode/label source
vendor dicatat untuk pemasangan overlay berikutnya; image vendor belum dipatch.

Artifact laporan teks/JSON dan artifact kandidat biner sekarang dipisahkan dalam
workflow agar unduhan laporan berikutnya tidak membawa CPIO. Ramdisk biner
tersedia di GitHub untuk assembly, tidak diperlukan pada HP untuk review.

Penghapusan flag tidak mengubah data terenkripsi menjadi plaintext. Tidak ada
key, isi `/data` atau `/metadata` HP yang dibaca. Kompatibilitas memakai userdata
lama tidak diklaim; format, erase dan penulisan partisi tetap dilarang.

Permissive juga belum terbukti hanya karena ada argumen cmdline. Source AOSP
Android 10 [`init/selinux.cpp`](https://android.googlesource.com/platform/system/core/+/refs/tags/android-10.0.0_r1/init/selinux.cpp)
dan Android 11 [`init/selinux.cpp`](https://android.googlesource.com/platform/system/core/+/refs/tags/android-11.0.0_r1/init/selinux.cpp)
memakai `ALLOW_PERMISSIVE_SELINUX`; [`init/Android.bp`](https://android.googlesource.com/platform/system/core/+/refs/tags/android-11.0.0_r1/init/Android.bp)
menonaktifkannya secara default pada build produksi dan mengaktifkannya untuk
build debuggable. Itu referensi source, belum bukti opsi build binary MIUI.
Inspeksi string/simbol stock tidak boleh dianggap tes eksekusi atau jaminan
bahwa kernel dan init kandidat menerima permissive.

Pada binary asli donor `/system/bin/init` berukuran 771.760 byte, SHA-256
`9b3598d47639fdbb37277036450a0be9f715ae0071863c1a32714adc6751a069`, string
`androidboot.selinux`, `permissive` dan `selinux_setup` ditemukan bersama import
`security_getenforce`/`security_setenforce`. Init ramdisk vayu hanya menunjukkan
`selinux_setup`, tanpa marker permissive atau import dynamic tersebut. Temuan
ini tidak membuktikan opsi cmdline dijalankan; tidak ada init yang dieksekusi.

Tes lokal menghasilkan ulang laporan dynamic partitions, fstab dan parser AVB
run 47996562939 dari laporan kecil. Transformasi fstab ramdisk yang sama
menghilangkan flag enkripsi pada `/data` dan dua entri SD; tidak ada sisa entri
enkripsi pada teks kandidat tersebut. Ini pemeriksaan teks, bukan hasil boot.

Permissive saat runtime tidak menghilangkan 16 kegagalan neverallow pada
kandidat policy sebelumnya. Hasil tersebut tetap disimpan. Kebijakan yang dapat
dimuat, mapping/label, VINTF/HAL, namespace, Binder IPC, AVB serta recovery masih
harus ditangani. `readyToPackage`, `safeBootPathValidated`,
`permissiveBootValidated`, `unencryptedDataBootValidated` dan `deviceBootTested`
tetap false.
