# Investigasi backport parser VINTF Android 11

Status: **run pertama terhenti pada konflik header locale; revisi konfigurasi
header siap ditinjau dan menunggu pengulangan Actions**.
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
percobaan library R. Keberhasilan kontrol baru maupun build backport setelah
perbaikan ini **belum dibuktikan oleh Actions**.

## Implementasi yang disiapkan

[`build-vintf-backport.mjs`](../scripts/build-vintf-backport.mjs) menyiapkan dua
build terpisah untuk ARM32 dan ARM64:

1. `libvintf_backport_full.so` mencoba seluruh 22 source dalam build Android R
   `libvintf`, termasuk `VintfObject` dan `RuntimeInfo-target`. Compile/link yang
   gagal tetap menghasilkan log penghalang. Jika ELF terbentuk, laporan mencatat
   seluruh gap import transitif serta export donor yang hilang.
2. `libvintf_backport_parser.so` memakai 17 source parser/model R yang sama tanpa
   `VintfObject`, `RuntimeInfo`, `RuntimeInfo-target`, `PropertyFetcher` dan
   `KernelConfigParser`. Ini library parser diagnostik terpisah. Tidak ada stub
   yang mengganti kelima source tersebut; keduanya memakai SONAME tersendiri.

Kedua build memakai header libc++ Android 10 dengan ABI `std::__1`, header NDK
yang dipatok di atas untuk API 29 dengan konfigurasi locale tersebut, dan library
donor asli dari `.vintf-input` / `.compat-input`. Header
logging/libbase Q didahulukan agar cocok dengan ABI dependency donor. Header
R `result.h`, `expected.h`, `format.h` dan fmt disediakan sebagai dependency
kompilasi tambahan bagi percobaan library lengkap. HIDL helper header Q dipakai
oleh subset; percobaan lengkap menggunakan header R. Tidak ada library Android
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
SHA-256 yang disimpan di `SOURCES` dalam builder. Tidak ada patch pada source
AOSP. Tag merupakan keterangan provenance; build menggunakan commit berikut.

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
stock, lima kontrol model, kontrol header locale, dan pemeriksaan dependency
parser/harness/kontrol locale. Marker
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

Setelah pengulangan Actions tersedia, pekerjaan berikutnya adalah menyelesaikan
penghalang compile/link nyata yang tersisa, merancang integrasi parser R yang mempertahankan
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
