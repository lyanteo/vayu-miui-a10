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

Output masih berupa input assembly terpisah. Belum ada boot image lengkap,
image vendor hasil patch atau ZIP ROM baru. Flag logical/first-stage/AVB tidak
diubah oleh profil ini. Entri data/metadata bertanda `formattable` tetap dilaporkan
sebagai risiko boot, bukan izin memformat HP.

Penghapusan flag tidak mengubah data terenkripsi menjadi plaintext. Tidak ada
key, isi `/data` atau `/metadata` HP yang dibaca. Kompatibilitas memakai userdata
lama tidak diklaim; format, erase dan penulisan partisi tetap dilarang.

Permissive juga belum terbukti hanya karena ada argumen cmdline. Source AOSP
Android 11 [`init/selinux.cpp`](https://android.googlesource.com/platform/system/core/+/refs/tags/android-11.0.0_r1/init/selinux.cpp)
memakai `ALLOW_PERMISSIVE_SELINUX`; [`init/Android.bp`](https://android.googlesource.com/platform/system/core/+/refs/tags/android-11.0.0_r1/init/Android.bp)
menonaktifkannya secara default pada build produksi dan mengaktifkannya untuk
build debuggable. Itu referensi source, belum bukti opsi build binary MIUI.
Inspeksi string/simbol stock tidak boleh dianggap tes eksekusi atau jaminan
bahwa kernel dan init kandidat menerima permissive.

Permissive saat runtime tidak menghilangkan 16 kegagalan neverallow pada
kandidat policy sebelumnya. Hasil tersebut tetap disimpan. Kebijakan yang dapat
dimuat, mapping/label, VINTF/HAL, namespace, Binder IPC, AVB serta recovery masih
harus ditangani. `readyToPackage`, `safeBootPathValidated`,
`permissiveBootValidated`, `unencryptedDataBootValidated` dan `deviceBootTested`
tetap false.
