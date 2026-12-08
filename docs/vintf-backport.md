# Investigasi backport parser VINTF Android 11

Status: **run 48041621348 memverifikasi subset parser pada kedua ABI; integrasi
framework/ROM penuh tetap belum terbukti**. Seluruh 71 fixture per ABI dan lima
kontrol pencocokan AIDL lolos, termasuk identitas tiga fragmen AIDL stock vayu.
Workflow [`vintf-backport.yml`](../.github/workflows/vintf-backport.yml) membangun
source AOSP R asli untuk API 29 dan menguji pemakaiannya dengan dependency donor
Android 10. Seluruh pemeriksaan ELF asli dan build dilakukan di GitHub Actions.
Tidak ada commit atau dispatch dalam task ini.

Kontrol tetap hasil run
[`47925195621`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47925195621):
62 fixture per ABI; parser donor menolak metadata 2.0 serta tiga fragmen AIDL
vayu. Temuan lama dan perbedaan klien HAL dijelaskan di
[`vintf-hal-followup.md`](vintf-hal-followup.md). Hasil tersebut tidak diganti
oleh harapan kelulusan backport.

## Hasil run pertama dan perbaikan header

Run [`48010439368`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48010439368)
memverifikasi provenance sembilan checkout source serta dependency donor.
Harness parser donor asli menjalankan 71 fixture pada masing-masing ABI:
53 diterima dan 18 ditolak. Seluruh 62 ekspektasi historis cocok, dan ketiga
fragmen AIDL stock tetap ditolak. Probe tambahan matrix AIDL metadata 1.0
diterima oleh parser donor; harness donor ini hanya membuktikan penerimaan XML,
tanpa membuktikan format/identitas AIDL dalam model donor.

Library R lengkap dan subset parser pada kedua ABI berhenti saat kompilasi
`parse_string.cpp`. Pinned libc++ Q menyertakan
`support/xlocale/__posix_l_fallback.h` dari `support/android/locale_bionic.h`.
Fallback itu mendefinisikan ulang `isalnum_l`, `isalpha_l` dan fungsi POSIX
locale lain yang sudah menjadi inline di `ctype.h` NDK
`30.0.16248370` / Clang 21. Tidak ada ELF library backport atau eksekusi
fixture backport yang dihasilkan; `parserBackportVerified` tetap `false`.

Revisi builder mematok NDK **`30.0.16248370`** dan menambahkan define
`_LIBCPP_SUPPORT_XLOCALE_POSIX_L_FALLBACK_H=1` untuk melewati hanya fallback
POSIX lama tersebut. Deklarasi/inline berasal dari sysroot API 29 dan provider
runtime tetap libc donor. Source/header AOSP tidak diubah, namespace `std::__1`
tetap dipakai, dan tidak ada implementasi fungsi pengganti. Builder menolak
NDK dengan revisi berbeda, termasuk direktori yang salah label, sehingga
perubahan NDK terbaru di runner tidak terpilih otomatis.

Kontrol `locale-header-control` baru pada setiap ABI mewajibkan deklarasi
seluruh 33 fungsi yang sebelumnya disediakan fallback itu. Ia juga menguji
stringstream dan facet locale `std::__1`, klasifikasi narrow/wide, case mapping,
collation, transform string dan format tahun dengan linker/libc/libc++ donor
melalui QEMU. Audit dependency dan keberhasilan eksekusi kontrol ini menjadi
syarat tambahan `parserBackportVerified`; kegagalan menyimpan log sebelum
percobaan library R. Pada saat laporan awal ditulis, kontrol dan build setelah
perbaikan locale tersebut masih menunggu Actions; retry berikutnya membuktikan
kontrol locale dan kompilasi library penuh, tetapi menemukan penghalang HIDL
yang dijelaskan di bawah.

Retry [`48017407292`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48017407292)
mengonfirmasi setup exact NDK bekerja, kontrol locale benar pada kedua ABI, dan
library penuh R berhasil dikompilasi/link. Kontrol donor 71/71 tetap dieksekusi
pada masing-masing ABI. Namun subset parser masih **belum terbentuk** dan tidak
menjalankan fixture maupun kontrol model AIDL: compile `HalManifest.cpp:254`
memanggil `FqInstance::getFqName()`, yang belum ada pada header HIDL Q.
Audit library penuh menemukan dua import tanpa provider donor pada kedua ABI:
`FqInstance::getFqName() const` dan
`FqInstance::setTo(const FQName&, const std::string&)`. Header/ELF donor Q
tidak menyediakan keduanya. Karena itu `parserBackportVerified` tetap `false`;
berhasilnya full build saja bukan bukti drop-in atau parser backport. Laporan
juga mencatat 57 export donor yang tidak ada pada full ELF ARM32 dan 44 pada
ARM64, termasuk API static `VintfObject::CheckCompatibility` asli yang tidak
tersedia sebagai pengganti R. Helper dua metode di bawah hanya menangani
penghalang `FqInstance`, bukan perbedaan export/API `VintfObject`.

Perbaikan yang disiapkan setelah retry memakai header HIDL R untuk **kedua**
build VINTF dan menambah `libvintf_fqinstance_backport.so`, dibangun dari
`FqInstance.cpp` R asli yang tidak diubah. Version script membatasi export
provider ini tepat pada dua metode baru; implementasi lain dalam translation
unit R dilokalkan dan tidak diekspor. Pemakai eksternal metode Q yang lama tetap
terhubung ke `libhidl-gen-utils.so` donor. Tidak ada provider donor yang
disamarkan atau gap yang diabaikan. Audit ELF memasukkan provider dan seluruh
closure transitif asli donor serta menolak ABI, SONAME, export tambahan, simbol
versi atau import NDK yang salah.

Sebelum build parser, kontrol Q/R terpisah mengompilasi pembuat/penghancur objek
dengan header Q yang dipatok dan membaca/mengubah objek yang sama dengan header
R serta helper tersebut. Kontrol membandingkan `sizeof`/`alignof` `FQName` dan
`FqInstance`, menguji Q-create/R-get, R-set/Q-read, salinan round-trip dan
penolakan pasangan interface/instance yang tidak valid pada runtime donor
melalui QEMU. Marker, enam hasil, ABI, semua import dan dependency closure harus
lolos pada kedua ABI. Kontrol ini menguji kompatibilitas data dan metode yang
dibutuhkan oleh backport; ia tidak membuktikan keseluruhan API HIDL atau ABI
framework. Source headers R/Q menunjukkan penambahan dua deklarasi/metode
tersebut tanpa mengubah field data `FqInstance`; hash sumber baru dicatat di
builder. Run `48029521627` kemudian membuktikan kontrol dan build parser tersebut
lolos, dengan blocker RuntimeInfo yang terpisah berikut ini.

## RuntimeInfo: hasil aktual dan pembatasan source parser

Run [48029521627](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48029521627)
mengompilasi helper, library penuh dan parser pada kedua ABI. Kontrol locale dan
layout/perilaku FqInstance lulus, kontrol donor menjalankan 71/71 fixture per ABI,
tetapi closure parser/harness memiliki delapan import RuntimeInfo tanpa provider:
`osName`, `nodeName`, `osRelease`, `osVersion`, `hardwareId`,
`kernelSepolicyVersion`, `cpuInfo`, `kernelConfigs`. Fixture parser tetap 0/71,
dan kontrol model AIDL tidak dijalankan.

Seluruh delapan panggilan berada dalam satu formatter diagnostik
`dump(const RuntimeInfo&, bool)` pada source `parse_string.cpp` R yang dipin.
Subset parser memang mengecualikan implementasi RuntimeInfo, tetapi source
string tersebut sebelumnya masih menyertakan formatter yang memanggilnya.
Perbaikan membuat salinan translation unit khusus parser dan menghapus tepat
712 byte fungsi formatter tersebut. Seluruh byte prefix/suffix, parser string,
dump manifest, konversi FQName dan AIDL tetap sama. Build penuh memakai source
asli; checkout upstream tidak diubah. Tidak ada method RuntimeInfo di-stub.

Tiga checksum wajib: input `parse_string.cpp` 16.595 byte SHA-256
`5fddf6c3318fd89c1bbe8286fc390fc554cde6650c8025632012c92194562ab1`, fungsi yang
dihapus SHA-256 `b966b04322629b7b00ac596ed7082e4c8386a0588772f7e0a7768008f44f3770`,
dan hasil 15.883 byte SHA-256
`54449fa683a8e17647cdd3d71a81f9fcaff01e2fcc313c889e2365545be2e0e7`.
Perubahan source, body, batas fungsi atau output menggagalkan proyeksi. Parent
memeriksa langsung source kecil dari commit terpilih dan ketiga hash tersebut.

Link kini memakai `--no-undefined` tanpa allowance lama `--allow-shlib-undefined`.
Audit dependency transitif tetap wajib dan terpisah dari hasil link. Parser
**dan** harness harus memiliki inventory import/export lengkap tanpa referensi
RuntimeInfo sebelum fixture boleh dijalankan. Gate baru memerlukan proyeksi
source pinned serta kontrol dependency/layout/QEMU kedua ABI. Run
[48041621348](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48041621348)
pada commit `c0e74cb0019bc5a769514e787f1ba769be391eaa` memenuhi syarat tersebut:
71/71 fixture per ABI sesuai ekspektasi, lima kontrol model AIDL lolos,
identitas tiga fragmen stock cocok, dan closure library penuh/parser/harness
tidak memiliki gap. `parserBackportVerified=true` hanya untuk subset ini.

Laporan `vintf-backport.json` memiliki SHA-256
`50ae29fc732506d008dbf2cbcc1a5cba083bf8f74e3a5c4394023fbdf05ec853`.
Parser ARM32 SHA-256
`a9285f20ed0c0dba410f17668fdca8443a6ec54fe9851c0c0e4e0a51e9fea53b`;
ARM64 `4df3fa8489d3fdecae1eb65a0da9815d65accb2edac636fe8e9ad3d91f0c718a`.
API statis Q yang hilang dan 57/44 export donor tetap menjadi blocker untuk
mengganti library framework. Full library dibangun dan audit dependensinya
lolos, tetapi tidak diuji sebagai pengganti donor atau dipasang ke ROM.
VINTF ROM lengkap, FCM 5 dan HAL tetap belum tervalidasi.

## Implementasi yang disiapkan

[`build-vintf-backport.mjs`](../scripts/build-vintf-backport.mjs) menyiapkan dua
build terpisah untuk ARM32 dan ARM64:

1. `libvintf_backport_full.so` mencoba seluruh 22 source dalam build Android R
   `libvintf`, termasuk `VintfObject` dan `RuntimeInfo-target`. Compile/link yang
   gagal tetap menghasilkan log penghalang. Jika ELF terbentuk, laporan mencatat
   seluruh gap import transitif serta export donor yang hilang.
2. `libvintf_backport_parser.so` memakai 17 source parser/model R yang sama tanpa
   `VintfObject`, `RuntimeInfo`, `RuntimeInfo-target`, `PropertyFetcher` dan
   `KernelConfigParser`, serta formatter RuntimeInfo dengan proyeksi tepat di
   atas. Ini library parser diagnostik terpisah. Tidak ada stub
   yang mengganti kelima source tersebut; keduanya memakai SONAME tersendiri.

Kedua build memakai header libc++ Android 10 dengan ABI `std::__1`, header NDK
yang dipatok di atas untuk API 29 dengan konfigurasi locale tersebut, header
HIDL R terpin, provider dua metode HIDL R yang diaudit, dan library donor asli
dari `.vintf-input` / `.compat-input`. Header
logging/libbase Q didahulukan agar cocok dengan ABI dependency donor. Header
R `result.h`, `expected.h`, `format.h` dan fmt disediakan sebagai dependency
kompilasi tambahan bagi percobaan library lengkap. Header HIDL R dipakai oleh
parser/full sources dan helper terbatas tadi; library helper tetap bergantung
pada provider HIDL donor untuk metode Q yang sudah ada. Tidak ada library Android
11 dipilih secara oportunistis untuk menutupi gap donor.

Harness [`vintf-backport.cpp`](../tests/vintf-backport.cpp) memanggil converter XML
dan objek `HalManifest` / `CompatibilityMatrix` dari header R asli. Ia melaporkan
format dan identitas package/interface/instance dari model yang berhasil diparse.
Lima kontrol model juga menguji bahwa kebutuhan AIDL yang wajib hanya cocok
dengan interface dan instance AIDL yang benar; instance/interface berbeda,
layanan yang hilang dan deklarasi HIDL tidak memenuhinya. Ini pasangan matrix
sintetis, bukan pemeriksaan kompatibilitas manifest/matrix ROM lengkap.

## Provenance source

Semua commit dan tree diselesaikan dari Gitiles secara read-only. Workflow
fetch commit tepat, memeriksa commit/tree, status checkout bersih, dan anchor
SHA-256 yang disimpan di `SOURCES` dalam builder. Checkout AOSP tetap utuh;
salinan parser `parse_string.cpp` diproyeksikan secara eksplisit sebagaimana
dicatat di atas. Tag merupakan keterangan provenance; build menggunakan commit berikut.

| Repository AOSP | Tag | Commit |
| --- | --- | --- |
| `platform/system/libvintf` | `android-11.0.0_r1` | `051c48ed6675fcc009bec5ae1d41108dbb4cf332` |
| `platform/system/core` | `android-10.0.0_r1` | `5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7` |
| `platform/system/core` | `android-11.0.0_r1` | `6072de17cd812daf238092695f26a552d3122f8c` |
| `platform/system/tools/hidl` | `android-10.0.0_r1` | `ddca27c5a2c9d82638f7b228af8cba126992712a` |
| `platform/system/tools/hidl` | `android-11.0.0_r1` | `79de50713acfb1a76609a2edd1bf147a88ebcb2d` |
| `platform/external/tinyxml2` | `android-10.0.0_r1` | `4eb67394a8dc6169d7af7546ce5880b80c544084` |
| `platform/external/selinux` | `android-10.0.0_r1` | `c4d3d93c335fbcd34b589b008ee27e5a2a590a43` |
| `platform/external/libcxx` | `android-10.0.0_r1` | `ac104f5121944a74aa012b04a3c3085e5ecc8bbf` |
| `platform/external/fmtlib` | `android-11.0.0_r1` | `a46ac709e714389344613e6df54e60d7656a2804` |

Anchor penting pada commit libvintf di atas:

| File | SHA-256 |
| --- | --- |
| `parse_xml.cpp` | `4449393135087528fa2d199e9f9f1f659195a269c2693ce36ee2dbc0fba81fbd` |
| `parse_string.cpp` | `5fddf6c3318fd89c1bbe8286fc390fc554cde6650c8025632012c92194562ab1` |
| `include/vintf/constants.h` | `d716b1c852f87e017db779a5a55742818a944c7077e4bc28980e03b7ad183369` |
| `VintfObject.cpp` | `1338adba710bc9c19b6f50b8746c838d534471c0770c45ace74c8fa66dc3f00a` |

Anchor dependency lainnya, tree setiap checkout, versi compiler/NDK dan checksum
source harness lokal tercatat dalam builder dan artifact laporan. Revisi ini
juga mencatat SHA-256 compiler serta header sysroot ctype/wctype/locale/xlocale,
string/wchar/time dan `android/ndk-version.h`. SHA-256 ELF baru hanya dapat
tersedia sesudah Actions membangun berkas sebenarnya.

Dua anchor konfigurasi locale dari commit libc++ Q yang sama:

| File | SHA-256 |
| --- | --- |
| `include/support/android/locale_bionic.h` | `cb911bbce0d3680fa32b73e9cb421aa31c7d0e9dc365735bb1010a0a668d5975` |
| `include/support/xlocale/__posix_l_fallback.h` | `9467cf0a2605bcec2d0db50b0580821ff8f35346fb36c7ec9aed11524192f481` |

Anchor tambahan helper HIDL, terpin ke commit Q/R pada tabel source:

| File | SHA-256 |
| --- | --- |
| Q `utils/FqInstance.cpp` | `119fde9550d6fe063a1370364738d8fa82606cfb4666a3f614885aa3e1a1c849` |
| Q `utils/include/hidl-util/FQName.h` | `b22f4299914d75939bab182dec58baed1281b8f1f47d297cb9fb2bbc9aa685e1` |
| R `utils/FqInstance.cpp` | `b45297dc966ac8f68bae792e5427081682cc315e2a3a288e2f5119bda054016f` |
| R `utils/include/hidl-util/FQName.h` | `d5dc9f3833bf313514b5fce901d85d5d33df744408258c79af256adad2a14027` |
| R `utils/Android.bp` | `b3b27511552e1e5c44aaf08af4e32a249d56697d7fbe6e184671c9fc95808d25` |

Revisi NDK diambil dari laporan run nyata dan dikonfirmasi pada
[`repository2-1.xml`](https://dl.google.com/android/repository/repository2-1.xml)
Google. Metadata SDK menyebut `ndk;30.0.16248370`, archive Linux
`android-ndk-r30-linux.zip`, ukuran 738.633.529 byte dan SHA-1
`5107f898313790e449e87eee2183d9a20602dee9`. Workflow memasangnya melalui
SDK Manager. Angka archive tersebut adalah checksum metadata resmi, bukan
klaim bahwa archive NDK diunduh atau diverifikasi pada HP.

## Kontrol dan arti hasil

Workflow mengambil `vayu-a10-native-reports` dari input `native_run`, default
`47853570265`, dan mewajibkan 62 fixture historis serta ketiga fragmen stock
power/lights/vibrator. Stock XML disalin sebagai bytes dengan checksum, tanpa
mengubah metadata, format atau deklarasi versi. Harness donor asli
`tests/vintf-parser.cpp` dibangun ulang dan dipakai sebagai kontrol pada linker,
libc dan libc++ donor yang sama dengan backport.

Sembilan fixture tambahan menghasilkan total 71 per ABI: metadata 3.0 sebagai
kontrol negatif, AIDL sah pada metadata 1.0/2.0 untuk manifest dan matrix,
`fqname` AIDL, serta nama yang hilang dan instance duplikat. Hasil donor atas
probe tambahan dicatat sebagai observasi; perbandingan baseline tetap memakai
62 fixture historis. Probe lama `<version>1</version>` dipertahankan: parser R
mengurai nilai `<version>` sebagai `major.minor` sebelum mengabaikannya untuk
AIDL. Dukungan AIDL R yang diuji adalah skema AIDL tanpa versi, bukan dukungan
skema AIDL berversi dari Android yang lebih baru.

`parserBackportVerified` hanya dapat benar jika kedua ABI memenuhi seluruh
kontrol donor, ekspektasi penerimaan/penolakan backport, identitas ketiga AIDL
stock, lima kontrol model, kontrol header locale, kontrol Q/R FqInstance,
validasi export helper dan pemeriksaan dependency helper serta seluruh closure
parser/harness/kontrol. Marker
hilang, duplikat, rusak, crash atau timeout tidak dianggap sebagai penolakan XML
yang sah. Pemeriksa simbol memakai `symbolParser: 2`, ELF ABI dan versi simbol,
serta satu provider donor per SONAME dalam closure transitif. Pemeriksaan ini
tetap merupakan kondisi perlu; QEMU harus berhasil memuat dan menjalankan
harness dengan `LD_BIND_NOW=1`.

Kegagalan library lengkap tidak disembunyikan oleh keberhasilan subset. Job
boleh berhasil dengan status `parser-subset-verified-full-integration-required`
ketika hanya sasaran subset lolos; laporan `fullBuild` dan `fullDependencies`
tetap harus dibaca. Hasil run pertama dan batas perbaikan yang belum diuji
dicatat di atas.

## Penghalang konkret dan kelanjutan

Source R mempunyai `kMetaVersion{2, 0}`, `HalFormat::AIDL`, identitas AIDL dan
pemeriksaan format yang nyata. Namun source R juga mengganti API static donor
`VintfObject::CheckCompatibility` dengan API instance `checkCompatibility`.
Mengganti file donor secara langsung belum mempertahankan ABI framework MIUI.
Builder mencatat apakah export static asli tersedia dan export donor mana yang
hilang, tanpa membuat wrapper ABI yang belum diimplementasikan.

`VintfObject` R memakai `FqInstance::getFqName()` dan overload
`setTo(const FQName&, const std::string&)`; kedua metode tidak ada pada header
Q yang dipin. Apakah MIUI donor menyediakan backport export tersebut akan
ditentukan dari ELF asli di Actions. Jika tidak tersedia, import tersebut
menjadi penghalang nyata bagi library lengkap. `android-base/result.h` juga
tidak ada pada source Q; header R dan fmt di atas disediakan untuk menguji
kompilasi, dengan gap runtime tetap diperiksa. Tidak ada implementasi palsu
metadata HIDL, filesystem atau layanan untuk memaksa keberhasilan.

Setelah pengulangan Actions tersedia, pekerjaan berikutnya adalah memeriksa
kontrol layout/perilaku dan sisa penghalang compile/link nyata, merancang integrasi parser R yang mempertahankan
ABI/API pemakai Q, lalu memeriksa seluruh manifest/matrix, FCM 5 dan inheritance
HIDL. Klien/adaptor HAL power/lights/vibrator, Binder IPC, namespace ROM,
SELinux dan boot tetap memerlukan implementasi dan validasi tersendiri.

## Artifact dan batas operasi

`vayu-a10-vintf-backport-reports` berisi JSON provenance/gate, log compile/link,
command build, XML fixture serta hasil QEMU. `vayu-a10-vintf-backport-binaries`
berisi ELF diagnostik terpisah, termasuk kontrol locale, beserta
`diagnostic-only.json`; artifact kedua
bukan bundle pemasangan ROM. Unduh hanya laporan kecil ke HP untuk review.

`fullLibraryDropInReady`, `fullVintfCompatibilityValidated`, `frameworkHalTested`,
`installedInRom`, `readyToPackage`, `deviceBootTested` dan `phonePartitionsWritten`
selalu `false` dalam task ini. Pilihan kandidat tanpa enkripsi dan SELinux
permissive tetap milik alur assembly offline terpisah. Task ini tidak menyentuh
userdata, SELinux berjalan, image ROM atau partisi HP, dan tidak menyediakan
perintah init/updater/boot/reboot/format/erase.
