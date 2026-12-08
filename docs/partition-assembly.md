# Assembly kandidat partisi dengan isi donor Android 10

Status: **builder siap ditinjau/dijalankan di GitHub Actions; image hasil tahap
ini belum berhasil dibangun**. Run pertama `48015185504` gagal pada perbandingan
copy product; catatan diagnostik ada di bawah. Builder menghasilkan kandidat parsial dengan blocker
eksplisit. Ia belum menghasilkan susunan akhir lima logical partition, super,
ZIP installer, atau bukti boot. Status job Actions sukses juga dapat berarti
persiapan parsial selesai sementara gate ROM tetap tertutup.

Implementasi berada di [`assemble-partitions.mjs`](../scripts/assemble-partitions.mjs),
[`assemble-partitions.test.mjs`](../tests/assemble-partitions.test.mjs), dan
[`partition-assembly.yml`](../.github/workflows/partition-assembly.yml).
Builder system/vendor/boot, plan bersama dan installer tidak diubah oleh task ini.

## Sumber yang dipatok

| Komponen | Run | Byte | SHA-256 |
| --- | --- | ---: | --- |
| System donor + 586 provider privat | 48008314146 | 4.429.185.024 | `9fcf7c5e5423f0fe7405f3d791e8af05bf02d782e0cf315c103589c5b23c548f` |
| Vendor gabungan | 48009325230 | 1.610.612.736 | `848d81cf77f18d83e68bcab7ba9e48473c1ecf3d3943ff65c54cf23892cedba7` |
| Boot diagnostik, hanya dibaca | 48000222985 | 134.217.728 | `b9d93709445c8b39bb86267973c388e435239f96151952c669484a2dc0776b00` |

SHA-256 byte laporan sumber juga dipatok. Run, hash/ukuran image, identitas kedua
ROM dan gate false harus sama dengan `port-plan.json`. System sudah membawa
provenance ZIP donor terverifikasi; builder ini tidak perlu merekonstruksi donor
lagi. Cache ZIP vayu direstore dengan `actions/cache/restore`, diperiksa MD5 dan
SHA-256 yang sama dengan run vendor/boot, lalu hanya dibaca untuk ODM dan kontrol
system_ext. Tidak ada cache hasil modifikasi disimpan.

Artifact historis yang sudah kedaluwarsa atau cache yang hilang menyebabkan
workflow gagal. Builder tidak memilih run lain atau mengambil image stock lain
secara diam-diam. Pergantian sumber memerlukan review serta pin baru.

## Perilaku first-stage yang didukung referensi

Empat file AOSP Android 11 dipatok ke commit
[`6072de17cd812daf238092695f26a552d3122f8c`](https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/).
Builder mengambilnya di runner dan memeriksa SHA-256 sebelum memakai modelnya:

| File | SHA-256 |
| --- | --- |
| [`init/first_stage_mount.cpp`](https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/init/first_stage_mount.cpp) | `242f5d5138b3a5cc66cd637990610208bedc7a85269f8bd97df0a38637b37bc9` |
| [`init/switch_root.cpp`](https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/init/switch_root.cpp) | `ccb59f87ecb6f06abdb2a4a0f620cadc79bb19d2f033919c5d9699da32bd92ce` |
| [`fs_mgr/fs_mgr.cpp`](https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/fs_mgr/fs_mgr.cpp) | `7432ee9f9510452a655570a699b1326c1e53caaed1d8ed73a31dfda41e2d9b57` |
| [`fs_mgr/fs_mgr_fstab.cpp`](https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/fs_mgr/fs_mgr_fstab.cpp) | `b9f125c286641c8e3bb029f1857e200f4761cb395181cf9842c934735d2d3748` |

`ReadFirstStageFstab` lebih dahulu mencoba fstab device tree; fallback membaca
fstab default dan menyaring `first_stage_mount`. Karena pemilihan DT/ramdisk pada
binary Xiaomi belum dibuktikan di sini, fstab kandidat yang dibaca tidak boleh
dianggap sudah terbukti menjadi fstab yang benar-benar dipilih saat boot.

`TrySwitchSystemAsRoot` memount partisi yang mountpoint-nya `/system`, lalu
`SwitchRoot("/system")` menjadikan root image donor sebagai `/`. Loop berikutnya
memproses system_ext, product, vendor dan odm di root tersebut. Jadi direktori
mountpoint yang relevan berasal dari **root image system**, bukan dari dugaan
bahwa seluruh image system akan terlihat sebagai `/system/system`.

Wrapper `__mount` melakukan `lstat`, mencoba `unlink` bila target symlink, lalu
`mkdir`; error kedua operasi ini tidak diperiksa. Pada root read-only, symlink
`/product -> /system/product` dapat tetap ada dan syscall mount dapat mengikuti
targetnya. Karena itu keberadaan symlink saja bukan bukti mount pasti gagal.
Namun image product kosong akan menutupi isi donor pada target yang sama.
Tidak adanya `/system_ext` juga tidak boleh ditutup dengan asumsi `mkdir` saat
boot dapat menulis ke root read-only.

Hash init ramdisk (`8d1953f2…53ee6f`) dan fstab kandidat (`dd863280…7143ca`)
diperiksa dari boot diagnostik yang dipatok; fstab vendor harus identik byte demi
byte. Kesetaraan alur mount binary Xiaomi dengan source AOSP tetap **belum
terbukti**. Tidak ada init, mount Android, atau boot yang dieksekusi.

## Isi dan mountpoint kandidat

| Partisi/path | Tindakan builder | Batas |
| --- | --- | --- |
| `system` | Salinan independen komponen donor; `/product` menjadi direktori dan `/system/product` menjadi symlink `/product` setelah salinan product lolos verifikasi | Canonical path product berubah; validasi namespace/path consumer harus memakai layout baru ini |
| `product` | Image ext4 baru yang diisi **seluruh subtree donor `/system/product`**, dengan isi subtree menjadi root image | Tidak mengambil product Android 11 atau menciptakan image kosong |
| `/product_services`, `/system/product_services` | Alias root dan isi embedded donor dipertahankan | Tidak otomatis dipindahkan atau dinamai system_ext |
| `vendor` | Salinan independen vendor gabungan; inspeksi read-only dan hash akhir wajib tetap identik | Tidak mengubah overlay, fstab, policy atau AVB |
| `odm` | Rekonstruksi stock vayu dari ZIP terverifikasi, kemudian salinan independen lengkap tanpa perubahan | Kandidat isi hardware, belum persetujuan kompatibilitas framework Android 10 |
| `system_ext` | Stock Android 11 hanya direkonstruksi sebagai kontrol yang ditolak untuk output port | Tidak ada image system_ext kandidat yang dibuat |

Inventaris `/odm` donor dibaca sebelum tertutup mount stock. Jika donor memiliki
isi di bawah mountpoint itu, laporan menambahkan blocker rekonsiliasi; builder
tidak menggabungkan atau menghapus file donor. Semua isi ODM hardware stock,
termasuk konfigurasi, label, metadata dan opaque AVB tail, dipertahankan sebagai
satu image utuh. Laporan mencatat nama/hash konfigurasi serta properti versi yang
benar-benar ditemukan. Penggantian nomor versi tidak dilakukan.

Source root donor yang telah diamati memiliki `/product -> /system/product`,
`/product_services -> /system/product_services`, `/odm` direktori dan tidak
memiliki root `system_ext`. `product_services` adalah nama/path input donor;
kemiripan historis fungsinya tidak membuktikan isi dan konsumen path-nya cocok
sebagai system_ext. Mountpoint baru saja juga tidak menyediakan isi partisi.
Sumber Android 10 system_ext yang ditinjau atau rancangan first-stage lain masih
diperlukan. Builder ini tidak mengubah boot/fstab untuk menghilangkan kewajiban
partisi tersebut.

## Pelestarian file dan kontrol runner

CLI menolak Android, eksekusi lokal, self-hosted runner, repository lain dan UID
nonroot sebelum membuat direktori output. Semua image hanya dibuat/dimodifikasi
pada GitHub-hosted Linux runner. Source image hasil unduhan tidak dimount untuk
ditulis; system/vendor disalin dan diverifikasi hash serta perbedaan inode lebih
dahulu. Mount offline menggunakan `noexec,nodev,nosuid,noatime,nodiratime`;
inspeksi read-only memakai `noload`. Program dari image tidak dijalankan.

Product baru memakai daftar fitur ext4 eksplisit yang merupakan subset fitur
donor, blok 4096 dan inode 256; default fitur ext4 host baru tidak dipakai begitu
saja. `cp --archive --preserve=all --no-dereference` menyalin isi dari mount donor
read-only. Inventaris sebelum/sesudah membandingkan byte/hash, target symlink,
mode, UID/GID, seluruh xattrs termasuk capability/SELinux, jumlah link dan graph
hardlink. Hardlink yang melewati batas subtree product menyebabkan penolakan.
Tidak ada symlink Android yang diikuti ke filesystem host.

`debugfs` membaca dan memulihkan field mentah `atime`, `mtime`, `ctime`, `crtime`,
termasuk extra epoch/nanodetik, untuk setiap inode product. Direktori mountpoint
baru memakai metadata root subtree product; alias legacy memakai metadata
symlink donor. Timestamp root dan direktori `/system` yang disentuh juga
dipulihkan. Sesudah unmount dan `e2fsck -f -n`, seluruh metadata serta timestamp
dibaca ulang dari image. File framework yang dilindungi, 586 provider privat,
ld.config.30 dan isi product_services diperiksa kembali.

Pemeriksaan hash source ZIP/image/laporan diulang dalam cleanup, termasuk saat
assembly gagal. Kegagalan unmount/integritas menolak output; laporan sukses
dihapus bila pemeriksaan akhir itu gagal. Byte vendor dan stock ODM harus tetap
identik; AVB product/system yang diubah belum diperbarui. Tidak ada signing,
installer, init/updater, perubahan SELinux aktif, format/erase/reboot atau akses
partisi HP dalam alur ini.

## Alokasi dan artifact

Alokasi terukur memakai `super=9.126.805.504`, cadangan metadata `4.194.304` dan
batas group `9.122.611.200` byte. System/vendor awal berjumlah `6.039.797.760`
byte. Builder menambahkan ukuran product hasil nyata dan ODM, membulatkan tiap
alokasi secara konservatif ke 1 MiB, lalu melaporkan sisa kapasitas. Ketika
system_ext belum ada, `finalAllocationFeasible=null` dan
`finalPartitionAllocationValidated=false`; angka slack bukan bukti kelengkapan
atau metadata liblp valid. Tidak ada operasi dynamic-partition updater dibuat.

Kontrak AVB: `partition-assembly.json` dalam artifact laporan dan
`partition-manifest.json` dalam artifact komponen memiliki byte JSON identik.
Array `images` berisi `{name, bytes, sha256, partitionSizeBytes, avbReserveBytes,
partitionSizeFinalized, avbReady}` plus provenance. `partitionSizeBytes` dan
`avbReserveBytes` bernilai `null`, `partitionSizeFinalized=false`: alokasi yang
dibulatkan 1 MiB hanya perhitungan kapasitas, bukan reserve AVB atau ukuran
partisi final. Mode AVB lengkap harus menolak input ini karena system_ext belum
ada. Task AVB boleh membaca kontrak setelah parent mematok SHA-256 laporan hasil
Actions nyata; tidak ada hash output yang ditebak sebelum run.

Artifact dipisahkan:

- `vayu-a10-partition-assembly-reports`: JSON/ringkasan, pin source dan laporan
  e2fsck kecil. Ini artifact untuk ditinjau di HP.
- `vayu-a10-partition-assembly-inventories`: inventaris filesystem lengkap gzip;
  tetap di GitHub, terpisah dari laporan kecil.
- `vayu-a10-partition-components-not-flashable`: kandidat system/vendor/product/
  odm yang lolos pemeriksaan builder, beserta manifest. Hanya diunggah jika job
  berhasil; seluruh image besar tetap di GitHub.

Semua gate ROM lengkap, first-stage teruji, namespace, Binder IPC, VINTF/HAL,
SELinux/neverallow, AVB, permissive, data tanpa enkripsi, recovery, package, flash
dan device boot tetap false. Pekerjaan namespace/SELinux/VINTF/AVB ditangani
task lain; laporan ini tidak menggantikan hasilnya.

Tes lokal awal: `node --test tests/*.test.mjs` menghasilkan 156 lulus, satu tes
integrasi AVB bertool khusus dilewati, nol gagal. Validator juga menerima tiga
laporan kecil run sumber aktual tanpa membuka/mengunduh image. Verifikasi image
dan filesystem nyata masih harus dijalankan di Actions setelah review parent.

## Kegagalan copy run 48015185504 dan koreksi yang ditambahkan

Run pertama gagal **sebelum penerimaan copy** pada path
`priv-app/ims/lib/arm64/libimscamera_jni.so`. `source-integrity.json` mengonfirmasi
semua tujuh input ZIP/image/laporan tetap identik dan cleanup mount berhasil.
Laporan error lama belum menyimpan field yang berbeda; penyebab symlink mode
non-0777 masih hipotesis sampai inventaris aktual run berikutnya membuktikannya.

Builder kini menyimpan inventaris hasil copy ke artifact evidence **sebelum**
perbandingan. Laporan kecil `product-copied-immediate-differences.json` mencatat
total mismatch dan paling banyak 24 entri, masing-masing dengan field berbeda
dan snapshot `type/mode/uid/gid/links/xattrs/target/bytes/sha256`. Nilai field besar
dibatasi 1024 byte dan diberi preview, ukuran serta checksum; seluruh nilai asli
tetap berada di inventaris lengkap pada GitHub. Target symlink tidak diikuti.

Linux tidak menyediakan chmod pada symlink. Jika dan hanya jika perbandingan
inventaris aktual menunjukkan **hanya mode symlink** yang berbeda, builder
menyiapkan `set_inode_field <inode> mode` lewat debugfs pada image independen yang
sudah di-unmount. Nilai raw mode menyertakan type `S_IFLNK` serta seluruh bit
izin donor; bukan memaksa 0777. Semua field lain termasuk owner, capability,
xattrs, target, byte/hash dan graph hardlink harus tepat sebelum koreksi itu
diizinkan. Drift lain tetap menyebabkan kegagalan dengan laporan field lengkap;
capability/xattrs tidak diabaikan atau ditulis ulang tanpa diagnosis.

Sesudah koreksi mode dan pemulihan raw timestamp, filesystem diperiksa, dimount
ulang read-only, dan inventaris persisted disimpan sebelum `compareTrees`
asli memeriksa **semua field** termasuk mode dan raw times. Symlink alias legacy
yang dibuat dalam salinan system menjalani kontrol mode yang sama. Memilih
rencana koreksi bukan bukti koreksi berhasil; `verificationPending` pada laporan
koreksi harus dibaca bersama hasil perbandingan persisted/job.

### Hasil aktual retry 48017428758

Run [48017428758](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48017428758)
berhasil menyiapkan empat kandidat di runner. `product-copied-immediate` berisi
874 node dan tepat dua perbedaan mode: symlink
`priv-app/ims/lib/arm64/libimscamera_jni.so` serta
`priv-app/ims/lib/arm64/libimsmedia_jni.so` masing-masing `0644` pada donor dan
`0777` sesudah `cp`. Target, UID/GID, link count dan seluruh xattr sama. Builder
memulihkan raw mode symlink menjadi `0xa1a4` pada image independen yang sudah
di-unmount. Sesudah `e2fsck` dan mount read-only, seluruh 874 node lolos compare
isi, metadata, graph hardlink dan empat field timestamp mentah: mismatch `0`.
Ketujuh input/cache tetap hash-identik dan cleanup mount lolos.

Image terukur pada laporan run tersebut:

| Image | Byte | SHA-256 |
| --- | ---: | --- |
| system | 4.429.185.024 | `7a0a6e23cdd4d8dab9c09daa4320e8eae71fa824f55f329e4d7fb4865c538377` |
| vendor | 1.610.612.736 | `848d81cf77f18d83e68bcab7ba9e48473c1ecf3d3943ff65c54cf23892cedba7` |
| product | 1.215.299.584 | `163c5e8bbe4da92048fa838fc615efefc7e6f14676d623c3dff4981ea123aa9e` |
| odm | 1.179.648 | `53ecb435c6d5894312577ff4ebfa073c94ada4230cefe189ed85a999a70a7924` |

Laporan kecil `partition-assembly.json` (28.399 byte) ber-SHA-256
`45ec0e49016b02d9da1b02875d903b5ebf08ccfb5f475c14f29ee0b79fd78c84`;
`source-integrity.json` (2.045 byte) ber-SHA-256
`d93693c129cc2c90e720f188042f41a3ed6b6ee730bdbbe3482d129730ae00e0`.
Alokasi konservatif empat image adalah 7.257.194.496 byte dengan slack
1.865.416.704 byte, tetapi image kelima belum ada sehingga kapasitas/liblp final
belum dapat disahkan.

Laporan nyata mengoreksi asumsi lama: `/system/product_services` tidak ada pada
donor—0 node, 0 file regular dan 0 byte; alias root `/product_services` tetap
menunjuk target yang hilang. Maka subtree itu tidak dapat menjadi sumber
system_ext, dan workflow baru default-nya hanya memvalidasi empat laporan kecil
serta menghasilkan keputusan `blocked-no-real-product-services-payload` tanpa
mengunduh image. Tidak ada placeholder atau subtree Android 11 yang disalin.
ODM stock vayu tetap dipertahankan seluruhnya, tetapi inventaris `/odm` donor
memiliki 11 node (10 symlink, 0 file regular) yang tertutup oleh mount stock;
rekonsiliasi eksplisit tetap diperlukan. Pemisahan product mengubah canonical
path menjadi `/product`; audit namespace dan SELinux harus menggunakan layout
akhir. Kesetaraan first-stage Xiaomi, pemilihan DT/ramdisk, kompatibilitas ODM,
system_ext, AVB reserve dan lima-image allocation belum tervalidasi.

Opsi relokasi 586 provider VNDK/patched runtime dari system donor ke system_ext
baru hanya merupakan kandidat arah kerja, bukan hasil run ini. Report system lama
tidak memuat inventaris inode/xattr/hardlink/raw timestamp lengkap untuk salin
ulang. Copy harus membaca ulang metadata filesystem penuh di runner, menguji
mount dan alias satu kali, mempertahankan lookup Q serta memvalidasi namespace
dan SELinux pada path final sebelum candidate dapat diterima.
