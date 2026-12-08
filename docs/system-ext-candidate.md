# Sumber Android 10 untuk kandidat system_ext

Status: **sumber product_services terpilih terbukti tidak ada; kandidat dari
subtree ini diblokir**. Laporan kecil partition run `48017428758` telah dibaca:
topology asli dan final sama-sama memberi `/system/product_services: missing`,
dengan nol node/file/byte. Symlink `/product_services` masih ada tetapi targetnya
hilang. Ini mengoreksi dugaan awal bahwa subtree tersebut masih berisi muatan
embedded. Tidak ada hash output yang ditebak dan tidak ada image system_ext
yang dibuat dari path kosong itu.
[`system-ext-candidate.yml`](../.github/workflows/system-ext-candidate.yml) dan
[`system-ext-candidate.mjs`](../scripts/system-ext-candidate.mjs) menelusuri isi
donor `/system/product_services`, lalu dapat menyiapkan container fisik
`system_ext` bermuatan isi Android 10 tersebut. Nama partisi tidak memberikan
semantik framework Android 11; kompatibilitas tetap false.

Empat file assembly partisi sebelumnya tidak diubah oleh task lanjutan ini.
Parent tetap satu-satunya publisher/dispatcher. Mode persiapan membutuhkan hasil
partition nyata yang ditinjau **dan** subtree donor bermuatan file nyata.
Run `48017428758` tidak memenuhi syarat kedua; keberhasilan assembly empat image
tidak menyediakan sumber system_ext yang hilang.

## Kesimpulan consumer dari source yang benar-benar dibaca

Source AOSP Q mengandung lookup **tersendiri** untuk product_services. Tidak
adanya RC/path reference dalam 82 file konfigurasi laporan system lama bukan
bukti subtree ini tidak mempunyai konsumen.

| Konsumen Q | Lookup yang dibaca | Implikasi untuk alias |
| --- | --- | --- |
| `Environment` | `PRODUCT_SERVICES_ROOT`, fallback `/product_services` | Root yang diekspor init tetap perlu diaudit; alias lama dipertahankan |
| `PackageManagerService` | `app`, `priv-app` dan `overlay` product_services; app/priv-app serta klasifikasi lokasi memakai `getCanonicalFile/Path` | Alias menyediakan lookup, tetapi canonical path berubah menjadi `/system_ext`; klasifikasi izin/lokasi masih memerlukan validasi runtime Xiaomi |
| `SystemConfig` | `etc/sysconfig` dan `etc/permissions` lewat `getProductServicesDirectory()`, dengan `ALLOW_ALL` | File donor tidak boleh dibuang berdasarkan tidak adanya init RC |
| `init` | `ParseConfig("/product_services/etc/init")`, dengan late-import bila gagal | Satu alias ke isi yang sudah dimount dapat menjaga pathname yang dicari |
| property loader | `/product_services/build.prop`, sesudah `/product/build.prop` dalam load map Q | Isi/urutan properti dipertahankan; tidak membuat `ro.system_ext.*` palsu atau menjalankan init |
| linker | `dir.<section>` dikanonisasi bila dapat dibaca, kemudian dibandingkan dengan realpath executable; search paths dikanonisasi, sedangkan permitted paths sengaja tetap literal (Q `linker_config.cpp:566–577`) | Rule `/system` saja belum tentu mencakup executable yang berpindah canonical prefix ke `/system_ext`; alias search directory dapat menjaga direct-child lookup, sementara literal permitted prefix lama dapat menolak descendant setelah relokasi |
| `libselinux` | Daftar context reader Q menggunakan path platform/product/vendor/ODM, tanpa discovery otomatis context system_ext; `restorecon` meresolusikan realpath direktori induk | Xattrs yang identik tidak membuktikan regex path/policy akan memberi label atau izin yang sama setelah relokasi |

Referensi adalah AOSP Q, bukan klaim bahwa build Xiaomi identik. Runner juga
membaca hash dan marker string pada init, linker/libselinux serta DEX dalam
framework/services JAR yang benar-benar tersedia. JAR yang stripped atau linker
symlink dilaporkan sebagai input terbatas; string yang ditemukan tidak dianggap
bukti alur kontrol dijalankan.

## Pin source nyata

File source di bawah sudah diambil dan checksum byte-nya dicocokkan saat
pengembangan. Runner wajib mengambil ulang dan memeriksa hash yang sama.
Seluruh revisi adalah commit immutable dari tag Android 10 r47.

| Repository/revisi | File | SHA-256 |
| --- | --- | --- |
| `platform/frameworks/base` `dff3deab5d25f8bbfd49abfb423043c9be47b7db` | `core/java/android/os/Environment.java` | `a82c4e4fce117dce2f78c7caae0035ede3466e481d79d2c79d056bc977154b82` |
| sama | `services/core/java/com/android/server/pm/PackageManagerService.java` | `9a63d14bd83b1bb4a4f26456eb07c27798a3a74e3bee37e505cb3dd7f1596dea` |
| sama | `core/java/com/android/server/SystemConfig.java` | `1ac60abd906f003bfa96963c27dbbd1b4dcb0829f71f3b4cfbe7a8301eb1f933` |
| `platform/system/core` `5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7` | `init/init.cpp` | `6b63a57a736a6f586fbc990fc978b4e5156eddafeb2e7f73765cc9d4a9c264f8` |
| sama | `init/property_service.cpp` | `76faf8a43782208858638eca7cfaa82f53af452ea5206484c0ae4300c6e0672d` |
| `platform/external/selinux` `c4d3d93c335fbcd34b589b008ee27e5a2a590a43` | `libselinux/src/android/android_platform.c` | `bda1186c9ae85c00b062ac995eeda5c9addbe11d04d6f4a099da43d6eee6288f` |
| sama | `libselinux/src/android/android.c` | `223e4d4f5b0b485f349451d8a9f7230fced3ee7550dc60716e4b00e7617b4943` |
| `platform/bionic` `290c0cb5044b643e5d6cbcb1a5b275541ca3a89e` | `linker/linker_config.cpp` | `5ddb1b321b8a21e90f818922ac0dcfd7a8738f53ff937ba87faa9fab76787941` |
| sama | `linker/linker.cpp` | `d08cf923e13a0937d6218c1ba52287d9989df083401f9ba938ee87203d1fbcc5` |

URL source dibentuk sebagai
`https://android.googlesource.com/<repository>/+/<commit>/<file>?format=TEXT`.
Laporan kecil menyimpan excerpt bernomor baris yang dibatasi; source lengkap
gzip hanya masuk artifact evidence di GitHub.

## Input dan keputusan isi

Mode default `review-selected-partition` hanya mengambil empat laporan kecil
dari run **48017428758**, tanpa mengunduh atau membuka image:

| Laporan nyata | SHA-256 byte asli |
| --- | --- |
| `partition-assembly.json` (28.399 byte) | `45ec0e49016b02d9da1b02875d903b5ebf08ccfb5f475c14f29ee0b79fd78c84` |
| `source-integrity.json` | `d93693c129cc2c90e720f188042f41a3ed6b6ee730bdbbe3482d129730ae00e0` |
| `product-copied-immediate-differences.json` | `ad1ddf7fec95257aad7e74239666cec11438c50efebf6625a7e600410ba2c0ce` |
| `product-persisted-checked-differences.json` | `311d3e174355527c80624f15be613dc660ba7bbad4d869b206955f681736bd1c` |

Validator memeriksa hash dan provenance source, tujuh input yang tetap identik,
tidak adanya subtree dalam topology asli/final serta summary nol node. Ia juga
memeriksa bukti fix mode secara terpisah: hanya dua symlink IMS berubah
`0644 -> 0777` saat copy, seluruh field lain pada snapshot sama, dan pemeriksaan
persisted 874 node mempunyai nol mismatch dengan `compareTimes=true`. Ini bukti
pelestarian filesystem offline; seluruh gate boot tetap false.

Keputusan konkret adalah `blocked-no-real-product-services-payload`. Tidak ada
subset file Android 10 yang bisa diambil dari subtree yang tidak ada. Memilih
file dari `/system` atau `/product` untuk mengisi system_ext harus disertai
rancangan relokasi dan konsumen yang memang memerlukannya; menyalin ulang file
tanpa kebutuhan itu tidak menyelesaikan mount maupun semantik framework. Jalur
lain memerlukan keputusan first-stage yang sesuai layout Q dengan bukti DT/
ramdisk/binary Xiaomi. Task ini tidak mengubah boot atau menghapus entri fstab.

Mode opsional `inspect-donor` memakai system run **48008314146** saja, dengan
pin laporan `5d42aa6c8ae4b86fbd8910a9d3d1126bcaa4bd4a89433a23beabbbca8bb40171`
dan image 4.429.185.024 byte SHA-256
`9fcf7c5e5423f0fe7405f3d791e8af05bf02d782e0cf315c103589c5b23c548f`.
Tidak ada image donor baru dibangun atau image komponen dimodifikasi dalam mode
ini. Mount source read-only/noload/noexec menjaga cache dan tidak menjalankan ROM.

Runner menginventarisasi **semua** node di subtree product_services: hash/ukuran
regular file, symlink target, mode, UID/GID, xattrs, graph hardlink dan field
timestamp ext4 mentah. Laporan mengelompokkan app, overlay, executable, library,
properti, init, permissions/sysconfig dan SELinux berdasarkan file nyata, bukan
nama direktori saja. Referensi konfigurasi root/system/etc serta subtree dibaca
ulang dari image; batas laporan lama tidak digunakan sebagai daftar lengkap.

Jika subtree kosong atau hanya mengandung file nol byte, keputusan menjadi
`no-populated-transport-candidate`. Tidak ada image placeholder dibuat. Laporan
menyatakan tidak ada subset Android 10 yang ditetapkan oleh sumber itu; sumber
lain yang ditinjau atau keputusan layout first-stage baru masih diperlukan.
Hardlink melintasi batas subtree, node khusus atau label yang hilang juga menolak
persiapan. Jika ada isi nyata yang dapat disalin utuh, keputusan provisional
mempertahankan **seluruh subtree**: tanpa bukti runtime, memilih subset app/izin/
library berdasarkan kemiripan nama berisiko menghilangkan konsumen yang belum
teruji. Tidak ada product/system_ext atau framework Android 11 disalin.

## Mode persiapan setelah partition berhasil

`prepare-from-partitions` adalah branch provisional yang tetap ditutup untuk
sumber terpilih yang telah terbukti hilang. Ia menuntut `partition_run` dan
`partition_report_sha256` hasil nyata yang sudah ditinjau parent. Laporan
`partition-assembly.json` dan manifest komponen harus identik byte demi byte,
hash harus cocok, identitas source harus sama dengan pin komponen, dan empat
image system/vendor/product/ODM harus mempunyai ukuran/hash terukur. Metadata
product dan pelestarian product_services pada report parent wajib sudah lolos.
Tidak ada default run/hash output partition yang dikarang.

Salinan system dibuat independen. Seluruh subtree donor dipasang pada root
image ext4 `system_ext` baru dengan fitur ext4 eksplisit subset donor. Isi byte,
mode, owner, semua xattrs termasuk capability/SELinux, hardlink dan timestamp
mentah atime/mtime/ctime/crtime+extra wajib cocok setelah unmount/e2fsck/remount.
Mode symlink non-0777 hanya dikoreksi offline pada inode jika seluruh field
lain sudah tepat; koreksi tidak melonggarkan perbandingan persisted.

Sesudah copy lolos, system kandidat mendapat:

```text
/system_ext                       direktori root nyata, mount satu image
/system/product_services          -> /system_ext
/product_services                 -> /system/product_services (alias lama)
```

Direktori embedded lama baru dihapus setelah copy terverifikasi. Tidak ada
mount tambahan pada kedua path legacy; underlying mountpoint system_ext wajib
kosong agar mount tidak menyembunyikan salinan isi lain. Alias mempertahankan
metadata template symlink donor. Root mountpoint memakai metadata root subtree;
timestamp inode parent serta alias dipulihkan dan dibaca ulang. Init, properti,
SELinux policy/context file, linker config dan 586 provider privat tidak dipatch;
hash file framework/runtime yang dilindungi diperiksa kembali.

System final dimount read-only sebagai proyeksi root, lalu system_ext/product/
vendor/ODM dipasang offline pada mountpoint masing-masing di runner. Program
Python **host**, yang sudah mengimpor modul sebelum chroot, memeriksa lookup
path legacy dan canonical path lewat VFS host yang benar-benar memuat image
kandidat. Ia menghitung hash file dan keberadaan direktori tanpa device/proc
mount dan tanpa mengeksekusi binary Android. Ini bukti filesystem/alias host,
bukan eksekusi PackageManager, property service, init atau linker Android.

Lookup setiap file melalui kedua alias dibandingkan dengan source. Perbedaan
termasuk target symlink eksternal yang belum tersedia pada source dilaporkan
sebagai blocker, bukan ditandai lolos. Model lokal routing linker memakai config
donor yang benar-benar dibaca dan canonical path hasil probe. Scope model hanya
pemilihan section serta default namespace path accessibility; property/config
selection, dependency/symbol closure dan eksekusi ditangani task namespace.
Model mempertahankan permitted paths persis literal setelah ekspansi parameter,
sesuai source Q; hanya search paths yang diresolusikan lewat canonical path hasil
probe. Tes descendant memastikan alias direktori tidak secara keliru membuat
permitted prefix lama mengizinkan canonical prefix yang baru.
Versi VNDK untuk config bernomor mengikuti namanya; config tanpa nomor mempunyai
asumsi Q 29 yang ditulis eksplisit.

SELinux tetap blocker terpisah: label inode disalin persis, tetapi Q restorecon
bisa melihat `/system_ext/...` setelah canonicalization, sehingga regex label
path lama belum terbukti cocok. Menaruh file context di system_ext tidak membuat
reader Q menemukannya. Task ini tidak membangun/mengubah policy, neverallow atau
mapping. Hasil namespace/policy yang memakai layout lama tidak otomatis berlaku
untuk kandidat yang canonical path-nya sudah berubah.

## Output, alokasi dan batas

- `vayu-a10-system-ext-candidate-reports`: laporan kecil `system-ext-candidate.json`,
  ringkasan, diff terbatas dan hasil filesystem/source-integrity.
- `vayu-a10-system-ext-candidate-evidence`: inventory lengkap, probe path lengkap,
  konfigurasi sumber dan source referensi gzip; tetap di GitHub.
- `vayu-a10-system-ext-components-not-flashable`: hanya jika kandidat dibangun
  dan job lolos; berisi **system.img pengganti** dan **system_ext.img** serta
  `system-ext-manifest.json`. Product/vendor/ODM tetap berasal dari report parent.

Laporan dan `system-ext-manifest.json` identik byte. Entri image memuat
`{name,bytes,sha256,partitionSizeBytes:null,avbReserveBytes:null,
partitionSizeFinalized:false,avbReady:false}`. Alokasi dihitung ulang dari system
pengganti, system_ext baru serta tiga image parent lain, dengan batas group
9.122.611.200 byte/cadangan metadata 4 MiB dan rounding konservatif 1 MiB.
Lima ukuran yang terukur dapat memberikan batas kapasitas numerik; metadata
liblp, reserve AVB dan alokasi akhir tetap belum tervalidasi.

`systemExtCandidateBuilt=true`, bila nanti didukung hasil runner, hanya berarti
container provisional bermuatan donor dan alias selesai diperiksa. `compatible`,
equivalence product_services/system_ext, first-stage teruji, namespace, policy/
neverallow, VINTF/HAL, Binder IPC, AVB, ROM lengkap, package, flash dan device boot
tetap false. Candidate tidak mempunyai installer. Semua source/image/hash
diperiksa ulang dalam cleanup, termasuk saat gagal. Tidak ada init/boot/updater,
driver atau partisi HP diakses oleh task ini.

Enam tes task lokal awal lolos; tes tambahan memeriksa keputusan absence dengan
laporan yang dipatok dan penolakan false preserved-source/mode-only claims.
Sembilan source pin teks nyata juga cocok. Laporan partition aktual membuktikan
absence dan repair metadata, sementara task ini belum menjalankan probe image
baru atau consumer Android. Validator keputusan juga telah menerima empat
laporan kecil aktual yang dipatok dari `48017428758`, menghasilkan absence,
mode repair terbukti dan seluruh gate kesiapan false tanpa membuka image.
Delapan tes khusus task ini lolos, termasuk koreksi literal permitted paths.
Suite gabungan saat handoff revisi: **230 tes, 229 lulus, satu integrasi AVB dengan
tool khusus runner dilewati, nol gagal**. Angka ini mencakup task lain yang sudah
ada di workspace; ia bukan hasil boot atau pemeriksaan image baru.
