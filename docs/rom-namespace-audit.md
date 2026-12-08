# Audit pemilihan konfigurasi linker ROM

Run terbaru [48046733908](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48046733908)
pada `825c674c3e5d810229f67c9d80b40584ae2af103` selesai **failure karena properti
boot aktual belum diketahui**. Host prerequisite serta seluruh 18 observasi
fixture hipotetis kini lolos: baseline framework/vendor pada dua ABI, kontrol
config/path/section/properti dan libc++ stock. Kedua skenario
`hypothetical-vndk30` dan `hypothetical-sku-absent` memakai linker donor nyata
dalam chroot terisolasi; actual file-derived tidak dieksekusi sebagai absence.
Laporan SHA-256 `a3a1a080eb49ac06e5021ce294eb5c4af860c27eda003dcb1b180c1dbc314359`.
Input/cache tetap utuh. Bukti ini memakai system sebelum relokasi dan vendor
stock, sehingga tidak memvalidasi layout provisional lima image atau ROM penuh.

Workflow [`rom-namespace-audit.yml`](../.github/workflows/rom-namespace-audit.yml)
disiapkan untuk image system run
[`48008314146`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48008314146),
commit `bee48ad6f54bf93cb0e08035e0a5eb7dc7e59712`. Artifact input adalah
`vayu-a10-system-component-not-flashable`, dengan identitas image dan setiap
provider diperiksa ulang terhadap `system-manifest.json`. API Actions memeriksa
asal workflow, commit dan hasil run sebelum image dibaca. Cache vendor stock dan
runtime source dipakai setelah checksum diverifikasi. Parent menangani publish
dan dispatch.

Run [`48012662439`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48012662439),
commit `38f264a`, berhenti sebelum konfigurasi/ELF/probe diperiksa. Versi awal
audit hanya mencari `ro.vndk.version` dalam `/vendor/build.prop`; file itu hanya
memberi `ro.vendor.build.version.sdk=30`. Ketiadaan properti VNDK pada satu file
tersebut tidak membuktikan versi VNDK efektif berbeda dari 30. Kesalahan dan
tahap kegagalan ini tetap disimpan dalam `previousBlocker` pada report baru.

Run [`48016451372`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48016451372),
commit `d931ffe`, kemudian berhenti pada `/odm/etc/build.prop`. Resolver lama
menganggap semua 40-hop-limit sebagai cycle dan tidak menyimpan rantai, sehingga
laporan lama tidak menetapkan apakah itu cycle nyata atau rantai yang panjang.
Workflow juga belum menyediakan image ODM terpisah. Root system dari run
`48008314146` mempunyai `/odm` sebagai direktori; itu hanya mountpoint donor,
bukan bukti isi stock ODM vayu sudah diproyeksikan.

Revisi resolver membedakan status `resolved`, `missing-entry`, `not-directory`,
`missing-projection`, `symlink-cycle` dan `symlink-limit`. Cycle berarti state
path lengkap benar-benar berulang. Symlink yang sama boleh dilalui ulang bila
suffix mengecil; itu dapat selesai normal. Tepat 40 hop dapat selesai, sedangkan
hop ke-41 tetap ditolak terpisah dari cycle. `RomResolutionError` membawa kode
dan bukti terstruktur, dan penolakan cycle nyata tidak dinonaktifkan.

Rantai bukti menyimpan paling banyak 48 event logical path: proyeksi yang dipilih,
target symlink beserta SHA-256 teks target, hasil rewrite dan terminal failure.
Jumlah event serta flag truncation tetap ada. Physical host path dan objek stat
tidak masuk bukti publik. Resolver tidak pernah membaca target absolut Android
dari root HP atau host runner.

Workflow kini merestore cache ZIP vayu yang sudah dipilih, memeriksa MD5
`eccd7da42b35f027c314b508d4675e31` dan SHA-256
`f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339`
dari provenance run vendor `48009325230`, lalu hanya merekonstruksi
`odm.transfer.list` + `odm.new.dat.br` di runner. Image ODM dimount read-only
untuk proyeksi `/odm`; ia tidak dipatch atau dianggap kompatibel dengan framework.
Hash transfer, image, source ZIP dan setiap file properti dicatat. Hash input
system, cache vendor, ZIP dan ODM diperiksa ulang dalam cleanup, termasuk saat
provenance gagal. Tidak ada ZIP besar atau image baru yang diunduh ke HP.

`unprojectedOdmLayout` merekam chain metadata sebelum ODM diproyeksikan agar
masalah run lama dapat direplay pada sumber tetap yang sama. Misalnya cycle
`/odm/etc -> /vendor/odm/etc` dan `/vendor/odm -> /odm` dapat terjadi pada gabungan
placeholder donor/vendor tanpa mount ODM; ini contoh regresi unit, bukan klaim
bahwa target persis tersebut sudah diamati pada run lama. `pathResolutionAudit`
kemudian menyimpan hasil dengan proyeksi yang disediakan. Bukti tanpa proyeksi
selalu `metadataOnly=true` dan `acceptedAsInput=false`.

Jika cache ZIP gagal diverifikasi, rekonstruksi/mount ODM gagal, atau proyeksi
lain tidak tersedia, resolver menandainya sebagai `missing-projection` dan
menyimpan chain view yang belum diproyeksikan hanya sebagai metadata. Isi donor
atau file host tidak menggantikan input itu. `qPropertyProvenance` mempertahankan
assignment yang sudah terbaca tetapi menambahkan `property-path-resolution-blocked`;
`fileReplayComplete` tetap false. Proyeksi hilang atau cycle tidak dapat
diselesaikan dengan asumsi SKU; closure dan QEMU skenario terkait dihentikan
dengan laporan parsial, gate false dan exit gagal. Cycle/hop-limit pada path
properti yang diperlukan juga tetap membuat provenance tidak lengkap. Perbaikan
ini dijalankan pada image nyata pada run 48029486907; dua import dinamis masih
menghalangi replay.

## Hasil run nyata 48029486907

Run [48029486907](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48029486907)
memverifikasi system image dari assembly `48008314146`, cache vendor vayu dan
ZIP vayu terpilih. ODM stock direkonstruksi secara read-only di runner dengan
SHA-256 image `53ecb435…a70a7924` (1.179.648 byte); hash sumber/transfer/cache
serta system image diperiksa ulang. `/odm/etc/build.prop` sekarang benar-benar
terbaca dari proyeksi ODM dan tercatat 2.950 byte. Ini menyelesaikan kesalahan
proyeksi pada percobaan audit, bukan memvalidasi ODM untuk framework Q.

Pada model **tanpa** mount ODM, laporan baru mereproduksi cycle metadata dua
symlink (`/odm/etc -> /vendor/odm/etc`, `/vendor/odm -> /odm`). Sesudah mount
ODM nyata, kedua path `/odm/etc/build.prop` dan `/vendor/odm` terselesaikan.
Karena laporan lama tidak merekam chain, ini tidak membuktikan persis kondisi
runtime yang menghasilkan error lama `48016451372`.

File-derived property replay tetap incomplete: import vendor baris 573
`/vendor/build_${ro.boot.product.hardware.sku}.prop` dan import ODM baris 70
`/odm/etc/build_${ro.boot.product.hardware.sku}.prop` memerlukan nilai boot SKU
yang tidak tersedia dalam file replay ini. `ro.vndk.version=30` dari
`/vendor/default.prop:4` dan versi policy vendor 30.0 berhasil dibaca, tetapi
belum membuktikan pemilihan properti saat init berjalan. Tidak ada konfigurasi
linker dipilih, closure atau QEMU dijalankan: kedua skenario berhenti fail-closed,
`configSelectionAndSubsetExecutionValidated=false`, seluruh gate ROM tetap false.
Workflow gagal pada blocker dua import tersebut; hasil Actions hijau pada tahap
tes/penyiapan saja tidak membuka gate.

## Revisi cabang boot SKU sesudah run 48029486907

Source Q `init/util.cpp` kini dipatok ke SHA-256
`3f8043b6ba6ba401b2d0e377505e8b3a95329f86a6cac419e8491ba22c3b9fe6`.
`expand_props` memakai `GetProperty(name, "")` pada area properti yang sudah
diinisialisasi. Ia tidak membaca map default yang sedang digabungkan. Untuk
properti yang memang tidak ada atau nilainya kosong, ekspansi tanpa default
nonkosong gagal; `LoadProperties` mencatat error lalu melanjutkan baris berikut
tanpa membuka file import. Ketiadaan nilai dalam input audit tidak membuktikan
bahwa properti itu tidak ada saat boot.

Model membedakan `unknown`, `absent` dan `value` (termasuk string kosong).
`unknown` tetap memiliki nilai null dan hasil ekspansi yang belum diketahui;
ia tidak diganti string kosong, tidak membentuk `build_.prop`, dan tidak
mengambil nilai dari properti aktif HP atau map defaults. `${name:-default}`
juga belum dapat diputuskan bila state nama masih unknown. Semantik `$$`,
trailing `$`, `${name}`, default kosong/nonkosong serta sintaks legacy `$name`
yang mengonsumsi sisa string ditangani mengikuti referensi Q.

Report schema 3 menambahkan `importDecisions` berisi source path/resolved/hash,
baris, urutan, ekspresi mentah, referensi state, hasil ekspansi, target dan
action/error. Dua import SKU asli tetap masuk `unresolved` pada replay utama.
Nilai `effective` dari map yang belum lengkap ditandai
`effectiveValuesArePartialOrConditional=true`; itu hanya assignment yang sudah
terbaca, bukan bukti nilai efektif sesudah semua import boot. File-derived
tidak mendapat selection, closure atau probe selama replay ini incomplete.

Jika SKU adalah salah satu state unknown, audit membuat cabang terpisah
`hypothetical-sku-absent`, dengan asumsi eksplisit bahwa properti itu belum ada
sebelum defaults. Kedua import menghasilkan error Q
`property-absent-without-default` dan action
`q-expansion-error-import-not-opened`; error dipertahankan dalam laporan.
`conditionalReplayComplete` dapat true untuk cabang ini, tetapi
`fileReplayComplete` tetap false karena asumsi itu hipotetis. Cabang ini bukan
penetapan SKU aktual sebagai absent.

Input workflow opsional `hypothetical_boot_sku` menambah satu cabang
`hypothetical-sku-value`. Nilai harus token filename aman sepanjang 1–64 karakter;
slash, traversal, substitusi properti dan kontrol ditolak. Tidak ada SKU yang
ditebak otomatis dari nama file. Cabang ini benar-benar membuka file import
vendor/ODM yang sesuai dari proyeksi image, menyimpan hash serta perubahan nilai
menurut urutan Q. Missing file/proyeksi, cycle atau properti boot unknown lain
tetap membuat cabang itu incomplete dan tidak eligible untuk probe. Nilai yang
dipasok selalu hipotetis; audit ini belum memiliki jalur input bukti boot SKU
aktual yang tervalidasi.

`hypothetical-vndk30` memakai replay cabang absent yang selesai di bawah asumsi,
kemudian menyisipkan VNDK30/lite=false hanya dalam fixture kontrol privat.
Cabang SKU memakai provider/config hasil modelnya sendiri, termasuk VNDK29
bila file import nyata menimpanya. Fixture branch menyertakan state SKU
hipotetis: nilai hanya ditulis bila state `value`, dan tidak disisipkan untuk
state `absent`. Probe mencatat value/presence SKU; verifier harus mencocokkannya
dengan asumsi yang dicatat. Ini observasi fixture, bukan observasi SKU boot HP.

Hanya cabang yang `diagnosticEligible` berdasarkan replay kondisional lengkap
yang boleh melanjutkan closure/probe. Pada kasus dua import unknown tersebut,
cabang absent dan fixture kontrol VNDK30 dapat diuji sementara file-derived
tetap blocked. Input atau error lain tidak dibuang untuk membuka jalur ini.
`hypotheticalDiagnosticsCompleted` memerlukan seluruh skenario hipotetis yang
diminta eligible dan lolos; `eligibleHypotheticalDiagnosticsCompleted` hanya
merangkum subset eligible. `diagnosticsCompleted` tetap false dan job tetap
exit gagal jika provenance file-derived belum lengkap, walaupun seluruh
diagnostik hipotetis lolos. Seluruh gate ROM tetap false. Revisi cabang ini sudah
mencapai closure dan percobaan peluncuran probe pada run 48041634171 di bawah;
linker ROM belum berhasil dijalankan. Parent menangani publish dan dispatch.

## Hasil run nyata 48041634171 dan perbaikan resolusi tool host

Run [48041634171](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48041634171),
commit `c0e74cb`, gagal. Laporan kecil memperlihatkan 586 provider terverifikasi
dan 9.642 catatan closure pada dua konteks **hipotetis**: `hypothetical-vndk30`
serta `hypothetical-sku-absent`. Model memilih config30 untuk keduanya. Closure
probe sempit mempunyai nol missing edge, tetapi model stock vendor masih
mempunyai empat missing edge per ABI; seluruh closure bukan bukti relokasi atau
runtime namespace. Hash system image, cache vendor, ZIP dan ODM tetap identik.

Ke-18 percobaan probe (delapan baseline dan sepuluh kontrol negatif) semuanya
exit 127. Setiap cuplikan log berbunyi:

```text
unshare: failed to execute chroot: No such file or directory
```

`executeProbe` sebelumnya memanggil `unshare` dan `chroot` dengan nama tanpa
path absolut, tetapi environment child menetapkan `PATH=/usr/bin:/bin`.
`chroot` Ubuntu biasanya berada di `/usr/sbin/chroot`, sehingga tidak ditemukan.
Ini kegagalan launcher host sebelum chroot, QEMU dan linker donor tercapai;
tidak ada hasil namespace aktual dari run ini. Kontrol negatif tidak lulus
dari error startup tersebut. `file-derived` tetap tidak mempunyai selection,
closure atau probe karena SKU aktual `unknown`; replay utama dan semua gate ROM
tetap false. Laporan historis tidak diubah menjadi sukses.

Perbaikan source sekarang memilih tool hanya dari path absolut pada direktori
system `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`; compiler NDK memakai path absolut
dari SDK yang tersedia. Ia menyimpan path yang dicoba, path terpilih, target
canonical symlink, ukuran, SHA-256, identitas ELF x86_64 dan baris versi tool.
File harus regular, executable dan ELF host yang benar; script pengganti,
ABI salah, identitas versi salah, exit/signal/timeout pemeriksaan atau opsi
launcher yang hilang menghasilkan blocker terstruktur yang menyebut tool serta
path tepat. Tool salah pada kandidat yang ditemukan langsung ditolak, tanpa
diam-diam memilih kandidat lain. `unshare --help` harus menyediakan seluruh
opsi isolasi yang dipakai; `chroot --help` harus menyediakan `--userspec`.
Mount/umount, readelf/strings, unzip, kedua QEMU statis dan compiler juga diperiksa.

Workflow menjalankan `--host-prerequisites-only` setelah instalasi dependency,
**sebelum** artifact image besar diunduh atau cache ROM direstore. Hasil kecil
`host-prerequisites.json` dan summary tetap diunggah pada kegagalan. Pemeriksaan
ini hanya membaca executable host dan menjalankan permintaan versi/help;
tidak membaca image atau meluncurkan namespace/probe. Audit utama memeriksanya
ulang sebelum membaca image agar provenance tool sesuai invocation tersebut.
`hostPrerequisites` juga masuk laporan utama. Prasyarat yang lolos tidak
membuktikan kemampuan isolasi runner atau hasil linker.

Guard source murni mewajibkan `GITHUB_ACTIONS=true`, repository tepat
`lyanteo/vayu-miui-a10`, `RUNNER_ENVIRONMENT=github-hosted`, `RUNNER_OS=Linux`,
platform Linux x86_64, UID 0 dan `GITHUB_RUN_ID` berupa string digit nonkosong.
Kedua blok `sudo env` meneruskan seluruh variabel konteks tersebut secara
eksplisit. Guard berjalan sebelum pemeriksaan tool atau pembuatan laporan;
writer kegagalan CLI memakai guard yang sama sebelum membuat direktori/error
report. Konteks Android, self-hosted, repository lain, nonroot, arsitektur salah
atau run ID malformed ditolak tanpa membuat output. Tes memakai context serta
writer dalam memori; tidak ada tool host, image atau probe yang dipanggil.

Perintah probe memakai path canonical absolut `unshare` dan `chroot`, serta
environment tetap `PATH=/usr/bin:/bin:/usr/sbin:/sbin`. Flag tetap persis
`--mount --propagation private --net --pid --fork --kill-child --mount-proc=...`
dan `--userspec=65534:65534`; tidak ada penurunan isolasi, negative control atau
assertion runtime. Setiap hasil mencatat path host launcher; fixture mencatat
path compiler/QEMU dan hash QEMU. Metadata isolasi adalah setting yang diminta,
bukan bukti sukses bila proses gagal sebelum linker. Error linker/runtime yang
sebenarnya tetap terlihat dan tetap gagal menurut assertion sebelumnya.

Tes Node menggunakan fixture host sepenuhnya dalam memori, termasuk kondisi
`PATH=/usr/bin:/bin` dengan chroot hanya di `/usr/sbin`, tool hilang/salah,
script/ABI/permission salah, opsi isolasi hilang dan pemeriksaan tool gagal.
Command builder diperiksa tanpa menjalankannya. Tidak ada script chroot palsu
atau probe/driver/init ROM lokal yang dipakai sebagai hasil runtime.
Perbaikan resolusi tool ini belum dijalankan pada Actions; parent mereview hasil
source serta hash final sebelum satu run baru. SKU aktual tetap unknown,
state absent/value tetap hipotetis, dan seluruh gate aktual tetap false.

Validasi source lokal sesudah revisi guard: suite fokus namespace **39/39 pass**.
Suite penuh dijalankan sekali: **308 tes, 302 pass, dua fail, empat skip**.
Kedua failure berada pada task lain: assertion `result.passed` lights di
`tests/hal-light-adapter-contract.test.mjs:190` mendapat false alih-alih true,
dan jumlah source pin SELinux di `tests/selinux-system-ext-backport.test.mjs:24`
mendapat 18 alih-alih 20. Seluruh tes namespace lulus; file task lain tidak
diubah atau tes diulang oleh pemilik namespace. Angka ini tidak menggantikan
hasil runner namespace.

Petunjuk laporan teks historis run `47858948335` menunjukkan
`base-vendor/default.prop:4` berisi `ro.vndk.version=30`, dengan SHA-256 file
`24f811a275a010379eead8f50e996d16da21db50254cd93432707f9ed56e80d6`.
`donor-vendor/default.prop:4` berisi 29. Ini petunjuk untuk pemeriksaan runner,
bukan nilai yang dipaksakan ke fixture sebagai pengganti pembacaan image.
Audit revisi wajib membaca dan menghash ulang file image yang menjadi input.

Pemeriksaan lokal atas laporan kecil run tersebut menemukan 586 provider
(293 per ABI), tanpa warning sintaks config. SHA-256 `ld.config.30.txt` cocok
dengan laporan assembly:
`f9d691be00b3b949e608fdc989af16f603a6ffe383d5da819d2219ee6334dda2`.
Ini pemeriksaan teks dan manifest; pemilihan konfigurasi oleh proses belum
terbukti lewat pemeriksaan lokal ini.

Config memasukkan `/system/${LIB}/vayu-vendor-runtime` paling awal pada
namespace `default`, `system` dan `vndk` dalam bagian `[vendor]`. Namespace
`system` dan `vndk` pada bagian itu tetap `isolated = false`. Bagian `[system]`
tidak mendapat jalur privat: namespace `sphal` dan `vndk` framework tetap
menggunakan direktori vendor dan `/system/${LIB}/vndk-sp-29`, dengan allowlist
donor. Pemilihan file bernama `.30` tidak mengganti literal `-29` tersebut.
Library LL-NDK seperti EGL, GLES, nativewindow, sync, freetype dan mediandk juga
tidak berada di antara provider privat; dependensinya harus ditelusuri ke
provider donor yang benar. Keberadaan 586 file bukan bukti isolasi seluruh ROM.

[`rom-namespace-audit.mjs`](../scripts/rom-namespace-audit.mjs) membandingkan
config image dengan transformasi builder yang tepat dan mempertahankan hash
file framework terlindungi. Referensi bionic AOSP `android-10.0.0_r47` diunduh
dengan SHA-256 yang dipatok untuk mengaudit urutan pemilihan: config APEX,
config arsitektur, config berdasarkan `ro.vndk.version`/`ro.vndk.lite`, lalu
`ld.config.txt`. Aturan `dir.*` memakai kecocokan pertama dari path executable,
bukan kecocokan prefix terpanjang. Referensi AOSP ini tidak mengklaim sebagai
source build Xiaomi yang identik.

Source init Q `property_service.cpp` dan `init.cpp` juga dipatok dengan SHA-256.
Urutan replay file yang dipakai adalah:

1. `/system/etc/prop.default`; jika gagal dibaca, coba `/prop.default`, kemudian
   `/default.prop`. File kosong yang dapat dibaca tetap menghentikan fallback.
2. `/system/build.prop`.
3. `/vendor/default.prop`.
4. `/vendor/build.prop`.
5. `/odm/etc/build.prop` untuk vendor API Q ke atas; vendor lama memakai
   `/odm/default.prop` lalu `/odm/build.prop`. Branch ditentukan dari file
   `/vendor/etc/selinux/plat_sepolicy_vers.txt`, bukan dari properti SDK.
6. `/product/build.prop`, lalu `/product_services/build.prop`.
7. `/factory/factory.prop`, dengan filter `ro.*`.

Q menggabungkan assignment ke map sebelum menulis property area. Assignment
belakangan dapat menimpa `ro.*` dalam map; aturan write-once baru berlaku
terhadap properti yang sudah diinisialisasi. Audit mencatat setiap assignment
relevan, nomor baris, urutan, path requested/resolved, symlink, hash file dan
nilai yang ditimpa. Fallback yang tidak dipilih, file yang hilang, serta
`vendor/prop.default` dan path lain yang tidak otomatis dibaca Q juga dicatat.
Alias root donor untuk product/product_services diikuti dalam model image;
tidak ada fallback pembacaan ke filesystem HP atau host runner.

Import statis ditelusuri dengan filter dan urutan inline yang sama. Import
dinamis dengan properti boot unknown, branch ODM yang belum diketahui, atau
import hilang menghasilkan blocker provenance. Nilai `${ro.boot.*}` tidak ditebak
dari map yang sedang dibangun, karena `expand_props` init membaca properti
yang sudah diinisialisasi sebelumnya. Fixture dari replay yang belum lengkap
tidak dieksekusi sebagai skenario file-derived lengkap. Debug ramdisk tidak
disediakan pada audit ini; override debug tidak diasumsikan aktif.

`propertyProvenance` membuktikan isi file dan hasil replay menurut referensi
source Q untuk proyeksi input yang disediakan. Ia tidak membuktikan alur kontrol
init Xiaomi, penerimaan assignment oleh SELinux/property contexts, properti
yang mungkin sudah ada, atau susunan mount akhir. Hash dan path string dalam
binary init donor dicatat sebagai bukti tambahan; string bukan bukti urutan
eksekusi. Init donor tetap tidak dijalankan.

Audit closure membaca ELF image nyata dan memilih satu provider berdasarkan
ABI, urutan search path, allowlist link, path yang diizinkan, SONAME yang sudah
termuat dan dependensi transitif. Search path diisolasi hanya mengizinkan child
langsung; permitted path mengizinkan descendant. Pencarian satu edge tidak
melompati dua link namespace. Setiap provider privat serta ELF vendor stock
diaudit dari kondisi pemuatan baru. Laporan menghitung edge hilang, provider
yang dipilih berbeda, dan dependensi library system donor yang beralih ke
runtime privat. Ini model pemilihan path/nama; resolusi simbol, versi simbol,
relokasi, IFUNC, global symbol scope, ASAN dan urutan proses nyata belum
disimulasikan. Tidak ada union simbol yang dipakai untuk menyatakan lulus.

Tes runtime yang disiapkan memakai linker dari `/system/bin/linker{,64}` pada
image tersebut, bukan linker yang dibangun ulang atau namespace yang dibuat
manual. Identitas bionic/linker dibandingkan dengan input harness lama;
perbedaan bootstrap/APEX dilaporkan, tidak disembunyikan. Hanya probe C/C++
diagnostik baru yang dijalankan dari `/system/bin` dan `/vendor/bin`, dengan
`dlopen` libc++, liblog dan bridge unwind transitif. Probe mencatat `dladdr`,
identitas `malloc` bersama, daftar DSO dan penolakan file kontrol di luar
namespace. Probe framework juga harus menolak libc++ privat melalui absolute
path. Tidak ada pemanggilan transport logging, Binder, HAL atau service.

Setiap ABI memakai QEMU statis dalam chroot privat dengan UID/GID 65534,
namespace network/PID/mount terpisah dan tanpa device node. `/proc` milik
namespace PID runner itu saja dipasang privat agar `realpath_fd` pada linker
memeriksa target symlink yang sebenarnya; tidak ada mount dari HP.
APEX runtime flattened diproyeksikan sebagai salinan file bila tersedia;
aktivasi APEX oleh init tidak diuji. Tidak ada property service,
`LD_LIBRARY_PATH` atau override `LD_CONFIG_FILE`. Trace syscall harus
menunjukkan `open` config yang berhasil; `errno` dari kegagalan tidak dihitung
sebagai descriptor. Probe juga mencatat nilai dan status hadir/tidak hadir
`ro.vndk.version`, `ro.vndk.lite` serta `ro.build.version.sdk`.

Report schema 3 memisahkan objek `scenarios`:

- `file-derived` menyalin nilai yang benar-benar ditemukan oleh replay file
  tanpa default VNDK30, default SDK29 atau penyisipan `ro.vndk.lite=false`.
  Model mencari config sesuai nilai itu, arsitektur, flag lite dan file yang
  ada. Jika hasilnya 29, probe memakai config/provider 29 yang dimodelkan dan
  melaporkan config30 tidak dipilih. Canary mengubah salinan config30 yang tidak
  dipilih dan harus mempertahankan hasil probe. Jika pembacaan
  `/vendor/default.prop` serta seluruh replay mendukung 30, fixture skenario
  ini memakai 30 dengan provenance tersebut.
- `hypothetical-vndk30` secara eksplisit menyisipkan VNDK30 dan lite=false
  hanya ke property-area fixture terpisah. Perbedaan terhadap nilai file
  dicatat dalam `hypotheticalChanges`, termasuk ketika nilai VNDK sama. Skenario
  ini selalu hipotetis dan tidak mengubah file image atau assembler.
- `hypothetical-sku-absent` dan opsi `hypothetical-sku-value` memakai replay
  kondisional di bawah asumsi SKU masing-masing. Keduanya tetap hipotetis dan
  tidak dapat mengubah kelengkapan replay utama.

Skenario eligible memakai property-area fixture hasil rekonstruksi untuk menjalankan
linker asli. `propertyAreaIsFixture=true`, `stockPropertyAreaVerified=false`
dan `bootPropertySelectionValidated=false` selalu tercatat. Path config dan
provider yang diharapkan dipasok eksplisit dari model skenario; probe vendor
tidak selalu dipaksa mengharapkan libc++ privat. Hasil runtime kedua skenario
dan seluruh log memakai identitas skenario masing-masing.

Skenario `hypothetical-vndk30` memiliki empat probe dan sepuluh kontrol negatif: jalur privat digeser,
aturan `/vendor/bin` dialihkan ke bagian system, properti diganti ke 29, config
30 dihilangkan, dan libc++ diganti dengan versi stock tanpa patch. Mutasi hanya
menyentuh salinan chroot dan dipulihkan. Kontrol negatif harus mencapai
assertion provider yang jelas atau penolakan simbol unwind yang diharapkan;
crash, timeout atau kegagalan startup lain tidak dianggap lulus. Keberhasilan
kontrol negatif bergantung pada baseline kedua role untuk ABI tersebut.

Output kecil `vayu-a10-rom-namespace-audit-reports` berisi JSON, ringkasan dan
cuplikan log berbatas. Image, inventaris closure lengkap dan trace besar tetap
di runner. Jika compiler, proyeksi bionic/APEX atau isolasi runner menghalangi
eksekusi, laporan static/source yang sudah selesai tetap tersimpan dan runtime
tetap belum tervalidasi. Kegagalan ini membuat job tidak lulus. Pemeriksaan
ulang hash image dan cache dilakukan sesudah diagnostik.

`fixtureBaselinePassed`, `fixtureControlsPassed` dan `fixtureDiagnosticsPassed`
hanya merangkum assertion fixture pada skenario tersebut. `diagnosticsCompleted`
dapat true jika replay utama lengkap dan seluruh skenario selesai dengan kontrol yang diwajibkan;
job berhasil tidak menyatakan bahwa ROM kompatibel atau boot. Inventaris closure
lengkap ditulis bertahap di runner agar dua skenario tidak memerlukan satu string
JSON besar dalam memori.

`configSelectionAndSubsetExecutionValidated`, `actualInitPropertySelectionValidated`,
`fullRomNamespaceValidated`, `namespaceValidated`, `readyToPackage`,
`readyToFlash` dan `deviceBootTested` tetap false, walaupun seluruh fixture lolos.
Namespace SP-HAL/media/framework lengkap, Binder driver IPC, VINTF, SELinux,
hardware dan boot belum tervalidasi. Tidak ada init, updater, kernel ROM, atau
operasi partisi HP yang dijalankan. Tidak ada overlay properti pada image yang
diterapkan oleh task ini; kebutuhan overlay harus direview terpisah setelah
provenance hasil runner dibaca.

Audit teks kecil dapat diulang secara lokal tanpa image:

```sh
node scripts/rom-namespace-audit.mjs --config-only /path/ld.config.30.txt
node --test tests/*.test.mjs
```
