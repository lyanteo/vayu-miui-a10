# Jalur source first-stage R menuju init donor Q

Status: **kontrak argumen AOSP cocok; pemilihan fstab, mount first-stage Xiaomi,
dan prasyarat next-stage belum terbukti**. Kajian ini menambah dokumen saja.
Tidak ada analyzer, workflow, init, DT, fstab atau image kandidat yang diubah;
tidak ada publish/dispatch atau eksekusi executable ROM.

Rancangan yang dinilai mempertahankan kernel, DTB dan `/init` ramdisk stock
vayu Android 11, lalu menjalankan `/system/bin/init` donor raphael Android 10.
Kesamaan nama argumen hanya satu bagian kontrak. Source R juga memindahkan
pekerjaan `/apex` ke second stage dan menyediakan fallback mount partisi yang
tidak ada pada source Q. Karena itu, memakai first stage R dan next-stage Q
tidak otomatis menggabungkan seluruh perilaku kedua versi.

## Batas evidence dan sumber aktual

Input ROM tetap `V12.0.6.0.RJUMIXM` vayu dan `V12.0.6.0.QFKMIXM` raphael.
Laporan kecil berikut dibaca dan SHA-256 **byte file lokalnya** dihitung ulang.
Nama artifact/report membedakan hasil stock, kandidat, dan kajian host.

| Evidence | Run | File; byte | SHA-256 laporan |
| --- | --- | --- | --- |
| Stock layout/fstab | [47996562939](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47996562939) | `boot-path.json`; 28.228 | `32dff4e8edda1b21fd3edaa8c78836e152b063b414f9fd58d1560f5f8ac58c91` |
| Boot diagnostik | [48000222985](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48000222985) | `boot-candidate.json`; 4.971 | `4a780168acb42efcbc9cde6c2cddab08ff59a5b67b2a8f1c073d25a5a5410ae9` |
| Analisis init terakhir yang selesai | [48017418867](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48017418867) | `init-permissive.json`; 460.655 | `ce5055ac72fc37f941aeb5899947aac77389e40d7ce8be93928a5d4685f4baab` |
| Retry analyzer gagal | [48061364808](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48061364808) | `error.txt`; 725 | `827d1a769471706fd0acc8d45c692ecc780c9caa5eff2f4ff9426dbde81c68e5` |
| Pemisahan product dan stock ODM | [48017428758](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48017428758) | `partition-assembly.json`; 28.399 | `45ec0e49016b02d9da1b02875d903b5ebf08ccfb5f475c14f29ee0b79fd78c84` |
| Relokasi runtime provisional | [48037592728](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48037592728) | `system-ext-runtime-relocation.json`; 28.976 | `aa8387f0881237d77eb8802d4a229d7e8f9d262f65cc55986ad6aa6d81be153a` |
| Chain alias ODM terproyeksi/tanpa proyeksi | [48029486907](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48029486907) | `rom-namespace-audit.json`; 84.695 | `8a5c735351f01249a9b5f936e011635d39506961f6647d7aae7f0f2a8c4afdfc` |

Retry `48061364808` berhenti pada `firstStageHandoffCandidate`, ketika `hex()`
menerima target instruksi `undefined`. Error itu tidak membuktikan tidak adanya
target pada binary, dan tidak menyediakan hasil analisis baru. Perbaikan analyzer
dimiliki worker lain; dokumen ini memakai snapshot selesai `48017418867`.

Identitas payload yang relevan sudah terikat laporan:

| Payload | SHA-256 |
| --- | --- |
| Kernel stock vayu | `37103ae32cb310cf16144bdaea5a2dada5f0647a5bea784dfdd5990d246b8c08` |
| DTB boot stock vayu | `97a1c43fec98eebfe31f13add8ea03b1ca3cf86b0b150cafe4f50ce7d55f4238` |
| Ramdisk vayu `/init`, 1.778.624 byte | `8d1953f2c6c1d7b8c671dff8472395f40d0b054673003a39abbd9c58da53ee6f` |
| Donor `/system/bin/init`, 771.760 byte | `9b3598d47639fdbb37277036450a0be9f715ae0071863c1a32714adc6751a069` |
| Fstab ramdisk stock | `fc0bcdf3d5b3dca5a9c89aea73782e4b0093ce7ccf4b6235ebcc0b49e08ad12f` |
| Fstab ramdisk kandidat dan overlay vendor | `dd863280d5efc5ede94abda7d7af1589aef39e83fa1e30b69b218282ff7143ca` |

Hash DTB tersebut membuktikan pelestarian byte boot, bukan identitas DT final
sesudah pemilihan/overlay bootloader. Kajian ini tidak membaca DTB/DTBO atau
partisi HP. Header boot mencatat `androidboot.hardware=qcom`; header tersebut
bukan rekaman lengkap `/proc/cmdline` yang akan diterima init saat port boot.

## Referensi source tetap

Semua referensi di bawah berasal dari `platform/system/core` pada dua revisi
yang sudah digunakan proyek:

- Q: [`5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7`](https://android.googlesource.com/platform/system/core/+/5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7/).
- R: [`6072de17cd812daf238092695f26a552d3122f8c`](https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/).

File diambil melalui Gitiles `?format=TEXT`, didekode sebagai UTF-8, dan dihash.
Respons dibatasi 2 MiB, source terdekode 1 MiB per file. Delapan referensi yang
sudah memiliki pin file dalam proyek cocok persis; checksum file tambahan di
bawah adalah hasil pengukuran pada commit yang sama, bukan pin historis baru
yang sudah dijalankan oleh workflow. Source AOSP belum terbukti merupakan source
build binary MIUI terpilih.

| ID | File pada revisi tersebut | SHA-256 byte source |
| --- | --- | --- |
| Q-main | [init/main.cpp][q-main] | `6213d3a0d941e0e584025a65d04f796586eccd49392e8ae321ca56585d2d687d` |
| Q-first | [init/first_stage_init.cpp][q-first] | `6431c82fd0aa5bdec517b9872a368ce0b93c76ceca3471c4ac1716be2815e4ff` |
| Q-selinux | [init/selinux.cpp][q-selinux] | `d43ef97f27a60d3249da52d302163f069a4c6d09b24ecbaba4e4689ce48d15f0` |
| Q-init | [init/init.cpp][q-init] | `6b63a57a736a6f586fbc990fc978b4e5156eddafeb2e7f73765cc9d4a9c264f8` |
| Q-ns | [init/mount_namespace.cpp][q-ns] | `8bbc7633fb38a328172366e0a9327cc266588434b90ed18c77f313341d80e1e6` |
| Q-props | [init/property_service.cpp][q-props] | `76faf8a43782208858638eca7cfaa82f53af452ea5206484c0ae4300c6e0672d` |
| Q-fsmgr | [fs_mgr/fs_mgr.cpp][q-fsmgr] | `e6427e1f0be7357a2b5909159c2084ee24e376b80cc4a7b6711a09cdcdbbc727` |
| R-main | [init/main.cpp][r-main] | `7a78f2cda82fdc0293654b4c47521307428d68e4d4761a51868c361cd4aa2502` |
| R-first | [init/first_stage_init.cpp][r-first] | `ec2f56c1c0a89630adc33a094604b9d33850b11d03e9ade48af89197ce71877e` |
| R-first-h | [init/first_stage_init.h][r-first-h] | `c88e598407c1159094dc7059327c56b84a9e1409560ec529a264899fb7012901` |
| R-mount | [init/first_stage_mount.cpp][r-mount] | `242f5d5138b3a5cc66cd637990610208bedc7a85269f8bd97df0a38637b37bc9` |
| R-switch | [init/switch_root.cpp][r-switch] | `ccb59f87ecb6f06abdb2a4a0f620cadc79bb19d2f033919c5d9699da32bd92ce` |
| R-fsmgr | [fs_mgr/fs_mgr.cpp][r-fsmgr] | `7432ee9f9510452a655570a699b1326c1e53caaed1d8ed73a31dfda41e2d9b57` |
| R-fstab | [fs_mgr/fs_mgr_fstab.cpp][r-fstab] | `b9f125c286641c8e3bb029f1857e200f4761cb395181cf9842c934735d2d3748` |
| R-config | [fs_mgr/fs_mgr_boot_config.cpp][r-config] | `8aa204884101de7b63bb553e4d1453934ffa66087e26f14c38b950ea528603a0` |
| R-init | [init/init.cpp][r-init] | `da8e5d17f075cddae4adb32b0ace7effb478a49eb6a97aaa0cf1a7b2d921aca4` |
| R-selinux | [init/selinux.cpp][r-selinux] | `cd3a29557e746aec1bd6cdcb48bb28fb1899d1cae412b6ee7915dd0590096b60` |

Salinan teks kecil serta manifest pengukuran disimpan di temporary yang diizinkan:
`/data/data/com.termux/files/usr/tmp/opencode/vayu-first-stage-source-20261208/`.
Manifest `references.json` juga mencatat tiga file pendukung yang diambil pada
commit tetap tersebut. Tidak ada image atau full native inventory di sana.

## Kontrak argumen dan pekerjaan yang melintasi exec

Q-first baris 218–240 dan R-first baris 302–327 sama-sama mensyaratkan
`DoFirstStageMount()` selesai sebelum handoff ini:

```cpp
const char* path = "/system/bin/init";
const char* args[] = {path, "selinux_setup", nullptr};
execv(path, const_cast<char**>(args));
```

Pada source, next executable menerima `argc=2`, `argv[0]="/system/bin/init"`,
`argv[1]="selinux_setup"`, dan terminator `argv[2]=NULL`. `execv` mempertahankan
environment, root dan mount namespace proses; ini bukan mekanisme membawa
objek C++ fstab atau state internal first-stage ke executable donor.

Q-main dan R-main baris 56–77 memeriksa basename `ueventd` lebih dahulu, lalu
`argc > 1` dan tiga string `subcontext`, `selinux_setup`, `second_stage`.
`selinux_setup` memanggil `SetupSelinux(argv)`; `second_stage` memanggil
`SecondStageMain(argc, argv)`. Tanpa kecocokan tersebut, source jatuh ke
`FirstStageMain`. Argumen hilang atau berbeda karenanya tidak boleh dianggap
variasi yang setara.

Q-selinux baris 519–544 melakukan setup logging, `SelinuxInitialize()`,
restorecon `/system/bin/init`, lalu `execv` executable yang sama dengan
`{path, "second_stage", NULL}`. R-selinux baris 672–704 memakai bentuk argumen
yang sama. Pemuatan policy dan restorecon yang berhasil tetap prasyarat;
permintaan permissive tidak menghapusnya.

Observasi binary pada laporan `48017418867` lebih sempit:

- First-stage vayu menyimpan pasangan pointer kandidat di `0x265908`, NULL di
  `0x26590c`, menyiapkan `x1=x29-0x30` dan `x0=x19` pada `0x265934/0x265938`,
  lalu `BL 0x3387c8` di `0x26593c`. Identitas callee, no-clobber array,
  reachability dari entry/mount dan hubungan ke syscall `execve` belum terbukti.
- Donor memuat kandidat `argv[1]` di `0x240a8`, melakukan compare di `0x240cc`,
  branch ke `0x24174`, lalu `BL 0x72690` di `0x24178`. Laporan tetap menandai
  exact dispatch sebagai unresolved. Kesamaan bentuk dengan Q-main belum
  mengidentifikasi seluruh fungsi atau semua jalur masuk binary MIUI.

Kajian source ini tidak menaikkan empat proof pada laporan init: handoff,
dispatch donor, dataflow cmdline ke enforcement, serta penerimaan kernel/policy.

### Perbedaan prasyarat Q/R yang harus diperiksa

| Prasyarat | Perilaku source yang terverifikasi | Kewajiban pada kandidat campuran |
| --- | --- | --- |
| `/apex` menjadi mountpoint | Q-first:161–163 membuat tmpfs; Q-init:697–699 memanggil `SetupMountNamespaces`; Q-ns:90–101 membuat `/` shared lalu `/apex` private. R-first tidak membuat tmpfs `/apex`; R-init:642–652 dan 749–750 memindahkannya ke second stage R, bersama `/linkerconfig`. | Tentukan apakah binary first-stage Xiaomi menambah mount itu, apakah donor MIUI menambah setup sendiri, dan kapan bootstrap runtime tersedia. Direktori `/apex` biasa atau proyeksi host runtime tidak membuktikan prasyarat mount terpenuhi. Gabungan source R-first + Q-next tidak menyediakan tmpfs tersebut melalui dua lokasi AOSP ini. |
| Fallback partisi yang belum dimount | R-selinux:604–669 memiliki `MountMissingSystemPartitions()` untuk `system_ext` dan `product`; dipanggil pada baris 682 sebelum policy. Fungsi itu membaca fstab dan mount yang ada serta membuat entri tambahan bila sesuai. Q-selinux `SetupSelinux` tidak memanggil fallback ini. | Tidak boleh mengandalkan fallback R jika executable sesudah first-stage adalah donor Q. Buktikan first stage telah memasang partisi yang dibutuhkan, atau rancang adaptasi source terpisah yang direview. |
| Timing environment | Q-first:234–236 menulis `INIT_STARTED_AT` dalam milidetik; Q-init:655 dan 669 membaca lalu menghapus key itu. R-first:318–319 memakai `FIRST_STAGE_STARTED_AT` (R-first-h:24) dengan hitungan waktu nanodetik. | Inventaris key yang benar-benar ditulis/dibaca binary. Nama dan unit berbeda. Jangan mengganti nama tanpa konversi unit; jangan menyimpulkan crash atau blocker fatal hanya dari `getenv` key Q yang mungkin tidak ada. |
| Pemulihan mount lewat `mount_all` | Q-fsmgr:1098–1105 melewati entri `first_stage_mount` nonformattable; R-fsmgr:1348–1355 memiliki perilaku sama. Lima entri logical kandidat tidak memakai `formattable`/`nofail`. | Tidak ada dasar source untuk berasumsi donor akan memperbaiki mount logical first-stage yang hilang melalui `mount_all` biasa. |
| Penemuan file di system_ext | Q-props:876–900 memuat system/vendor/ODM/product/product_services, tanpa default path system_ext. Q-init:127–147 mencari RC di system/product/product_services/ODM/vendor, tanpa system_ext. | Mount `system_ext` tidak otomatis membuat property, RC atau policy/context-nya ditemukan Q. Relokasi saat ini hanya membawa provider privat; loader SELinux/namespace tetap kewajiban terpisah. |

Tidak ada klaim bahwa MIUI memakai setiap detail AOSP tersebut. Temuan `/apex`
adalah ketidaklengkapan kontrak **pada gabungan source yang dipin**, sekaligus
target audit binary baru yang konkret; belum merupakan observasi kegagalan boot.

## Pemilihan fstab DT dan ramdisk

R-mount:159–172 menjalankan `ReadFstabFromDt` lebih dahulu. Jika berhasil,
hasilnya langsung dipakai; file ramdisk tidak digabung sebagai pelengkap pada
jalur ini. Jika gagal, `ReadDefaultFstab` dicoba dan hasilnya disaring agar
hanya entri `first_stage_mount` tersisa. Ini berbeda dari memakai
`ReadDefaultFstab` secara langsung: R-fstab:767–792 sendiri mencoba DT lagi,
lalu menambahkan isi file default. Kedua entry point harus dibedakan.

Aturan source DT yang menentukan hasil tersebut:

1. R-fstab:52, 298–305 dan 861–876 memakai
   `/proc/device-tree/firmware/android` sebagai default Android DT directory,
   dengan override cmdline `androidboot.android_dt_dir`. Nilai `compatible`
   directory itu harus `android,firmware`.
2. R-fstab:308–320 mensyaratkan `fstab/compatible=android,fstab`. Status node
   fstab yang tidak ada, `ok`, atau `okay` diterima. Status lain menolak jalur DT.
3. R-fstab:323–402 memeriksa status tiap child, membaca `dev`, `type`,
   `mnt_flags`, `fsmgr_flags`, serta `mnt_point` opsional. Tanpa `mnt_point`,
   source membentuk `/<nama-child>`. Child disabled dilewati; properti wajib
   hilang membuat hasil gagal. Hasil diurutkan leksikografis berdasarkan mountpoint.
4. R-fstab:702–729 memparse hasil menjadi fstab. Jalur DT sukses tidak melewati
   filter `first_stage_mount` pada R-mount:163–167. Kehadiran kata
   `first_stage_mount` dalam file ramdisk tidak membuktikan daftar DT yang dipilih.

Source fallback normal-boot, R-fstab:405–423 dan 773–783, menguji key boot
`fstab_suffix`, lalu `hardware`, lalu `hardware.platform`. Untuk setiap suffix,
urutan path adalah `/odm/etc/fstab.<suffix>`, `/vendor/etc/fstab.<suffix>`,
`/fstab.<suffix>`, dipilih dengan `access(F_OK)`. R-config:93–115 memberi
precedence nilai key dari DT, properti `ro.boot.*` yang sudah ada, lalu cmdline.
Jika `/system/bin/recovery` terlihat, `ReadDefaultFstab` memilih
`/etc/recovery.fstab` sebagai file default.

Pemilihan itu terjadi sebelum logical vendor/ODM dimount. Berkas pada image
vendor yang baru akan dipasang tidak boleh diproyeksikan seolah sudah terlihat
saat lookup pertama. Ramdisk awal, cabang `androidboot.force_normal_boot=1`
dan perpindahan ke `/first_stage_ramdisk` juga harus dibedakan. Header
`androidboot.hardware=qcom` mendukung satu skenario fallback `/fstab.qcom`;
ia tidak membuktikan bahwa override DT/suffix atau argumen bootloader lain absen.

R-mount:493 memanggil `SkipMountingPartitions` lagi sesudah switch-root.
R-fstab:739–762 membaca path source yang tepat,
`/system/system_ext/etc/init/config/skip_mount.cfg`, dan menghapus entri dengan
mountpoint yang cocok pada isi file. File yang tidak ada adalah sukses tanpa
perubahan. Audit perlu membedakan keberadaan/isi/visibility file ini dan varian
build `NO_SKIP_MOUNT` pada bagian parser; tidak boleh menganggap mount
`system_ext` pasti dicoba hanya karena fstab memuatnya.

Laporan yang ada membuktikan file ramdisk stock/kandidat dan lima entri logical,
tetapi belum menginventarisasi DT final atau membuktikan entry point tersebut
pada init Xiaomi. `ramdiskVendorFstabsIdentical=true` mengikat byte dua file;
ia tidak menentukan file mana yang terpilih.

## Urutan mount dan arti alias

Pada R-mount:474–524, `/metadata` diproses lebih dahulu bila ada, sebelum
`CreateLogicalPartitions`. Source juga memiliki cabang snapshot yang dapat
memerlukan userdata (baris 325–358). Ini alasan tambahan agar eksperimen
tidak menjalankan first-stage asli untuk mengamati mount.

Sesudah logical setup, `TrySwitchSystemAsRoot` (R-mount:449–469) mencari entri
yang mountpoint-nya **`/system`**, memount image tersebut, lalu
`SwitchRoot("/system")`. Root filesystem donor menjadi `/`, sedangkan direktori
`system` di dalam image menjadi `/system`. R-switch:72–95 memindahkan mount
yang telah ada ke root baru dan melakukan `chroot`; ia bukan pemetaan tambahan
seluruh image menjadi `/system/system`.

Loop berikutnya melewati entri `/system` yang telah dimount, lalu memproses
sisanya dalam urutan fstab efektif. Dengan file kandidat yang terlapor, urutan
logical sesudah switch adalah system_ext, product, vendor, ODM. DT dapat
memberi urutan berbeda karena sorting; urutan file ramdisk tidak boleh dipakai
untuk menggantikannya. R-mount:511–520 mengembalikan kegagalan untuk mount
yang gagal tanpa `nofail` atau `formattable`.

R-fsmgr:757–791 melakukan `lstat(target)`, mencoba `unlink` jika target symlink,
kemudian `mkdir(target,0755)`, tanpa memeriksa hasil dua operasi terakhir sebelum
syscall mount. Root system yang read-only tidak menyediakan jaminan bahwa
symlink dapat diganti atau directory yang tidak ada dapat dibuat. Symlink yang
tetap ada dapat diikuti oleh lookup mount; jangan menyatakan semua symlink
mountpoint pasti gagal, atau bahwa keberadaannya pasti aman.

| Layout terukur | Makna dan kewajiban |
| --- | --- |
| Donor `/product -> /system/product` | Product kosong yang dimount pada target tersebut dapat menutupi payload donor. Run `48017428758` menyalin 874 node product, membuat `/product` directory dan membalik legacy alias menjadi `/system/product -> /product`. Kedua ujung tidak boleh dibuat symlink menuju satu sama lain. |
| Donor `/product_services -> /system/product_services`, target tidak ada | Run partisi mengukur 0 node/file/byte pada target. Nama ini tidak menyediakan payload system_ext dan tidak boleh diperlakukan sebagai pengganti otomatis. |
| Donor root `/system_ext` tidak ada | Run relokasi `48037592728` membuat directory mountpoint nyata pada salinan system dan image system_ext berisi 586 provider. Hasil itu menyelesaikan konstruksi offline opsi tersebut, belum pemilihan/mount first-stage. Opsi tetap `optionSelected=false`. |
| `/system/lib{,64}/vayu-vendor-runtime -> /system_ext/lib{,64}/vayu-vendor-runtime` | Run relokasi memverifikasi 586 host lookup dengan nol mismatch, satu mount system_ext, tanpa copy kedua yang dimount. Alias ini bergantung pada mount system_ext sebelum konsumennya; lookup host tidak memvalidasi urutan Android, linker, restorecon atau SELinux. |
| Donor `/odm` berisi 11 node, 10 symlink, 0 regular file | Mount stock ODM menutupi seluruh subtree itu. Symlink tetap merupakan perilaku path yang harus direkonsiliasi, walaupun tidak ada byte regular file donor yang tertutup. Laporan kecil partisi tidak memuat semua sepuluh pasangan link; jangan menciptakan daftar target dari dugaan. |

Ada dua pasangan alias ODM yang **benar-benar tercatat** pada run namespace
`48029486907`, dengan system sebelum relokasi dan vendor stock:

```text
Tanpa proyeksi mount ODM:
/odm/etc/build.prop
  -> /vendor/odm/etc/build.prop   (/odm/etc -> /vendor/odm/etc)
  -> /odm/etc/build.prop          (/vendor/odm -> /odm)
  -> repeated-resolution-state

Dengan proyeksi stock ODM pada /odm:
/odm/etc/build.prop -> file ODM, 0 link
/vendor/odm -> /odm -> mount ODM
```

Chain pertama adalah diagnostik metadata tanpa proyeksi, berlabel
`acceptedAsInput=false`; ia bukan bukti cycle saat boot dengan ODM terpasang.
Chain kedua membuktikan hasil resolver pada proyeksi host itu. Kedua hasil
tidak memvalidasi kompatibilitas isi ODM dengan framework Q atau layout
relokasi final. Kegagalan lama `48016451372` tidak menyimpan chain, sehingga
penyebab spesifik kegagalan lama tetap tidak terbukti oleh replay baru.

Loader Q-props:892–896 memilih `/odm/etc/build.prop` untuk versi policy vendor
setidaknya Q, atau path legacy untuk versi lebih tua. Run namespace masih
memiliki import SKU yang unresolved pada `/vendor/build.prop:573` dan
`/odm/etc/build.prop:70`. Proyeksi mount benar dan properti boot/SKU benar adalah
kewajiban terpisah; properti Android pada HP yang sedang berjalan tidak
menetapkan nilai yang akan diterima kandidat.

## Kewajiban sebelum kesetaraan first-stage dapat dinyatakan

| ID | Bukti yang harus dihasilkan | Status sekarang |
| --- | --- | --- |
| FS-1 | Identitas DT yang dianalisis: seluruh DTB/DTBO stock yang relevan, override cmdline, status node, dan batas pengetahuan pemilihan bootloader. | Byte DTB boot terikat hash; DT efektif belum diketahui. |
| FS-2 | Jalur source dan binary yang memilih DT atau fallback, daftar fstab efektif beserta ordering, filter/skip, logical dan AVB binding. | File ramdisk diketahui; pemilihan Xiaomi belum terbukti. |
| FS-3 | Relasi entry first-stage → mount yang berhasil → switch-root → handoff, termasuk failure branches, mapper/liblp dan AVB yang dipakai. | Model AOSP tersedia; kesetaraan binary dan geometri stock belum terbukti. |
| FS-4 | Array argv tepat sampai implementasi `execve`, environment/FD/root yang diwariskan, dispatch donor ke setup policy dan exec `second_stage`. | Kandidat assembly tersedia; proof analyzer terakhir tetap false. |
| FS-5 | Prasyarat lintas versi `/apex`, runtime bootstrap, mount namespace dan key/unit environment pada binary sebenarnya. | Perbedaan source sudah diidentifikasi; binary belum diperiksa untuk kewajiban tambahan ini. |
| FS-6 | Root/mountpoint final serta lookup sebelum/sesudah overmount product/ODM/system_ext; seluruh alias ODM dan consumer yang relevan. | Copy/metadata dan subset lookup host tersedia; rekonsiliasi final belum selesai. |
| FS-7 | Penemuan property/RC/policy/context Q pada path final, namespace provider dan tidak adanya ketergantungan pada fallback R yang hilang. | Backport/kajian lain belum merupakan full init/libselinux atau validasi ROM. |

Tabel ini tidak menyamakan keberhasilan kontrol host dengan mount Xiaomi,
dan tidak mengubah gate Binder, VINTF, SELinux, AVB/trust atau boot. Enam belas
kegagalan neverallow historis pada delapan allow tetap berlaku.

## Eksperimen Actions berikut yang dapat direview parent

Usulan ini **belum diimplementasikan atau didispatch**. Parent
`ses_daa467424ffeXFcSMeA6wMzrnS` tetap pemilik tunggal publish/dispatch. Audit
mount/DT sebaiknya menjadi job terpisah; perbaikan analyzer init tetap milik
worker aktif. Tidak perlu mengubah init atau mencoba boot untuk menghasilkan
bukti berikut.

1. **Autentikasi sebelum ekstraksi besar.** Wajibkan run/hash/ukuran laporan
   di atas, pasangan ROM tetap, checksum cache MD5/SHA-256 dan gate proyek false.
   Pin file source tambahan sebelum workflow dipublish. Jika artifact/cache
   tidak tersedia, gagal dengan error kecil; jangan memilih versi ROM/run lain.
   Jalankan hanya pada runner Linux GitHub-hosted untuk repository yang tepat.

2. **Inventaris DT offline.** Di runner, ekstrak boot/DTBO stock dari ZIP yang
   terverifikasi dan split boot v2 dengan parser yang sudah diaudit. Cocokkan
   kernel/DTB/init/fstab dengan pin di atas. Gunakan host libfdt/dtc dengan
   revision atau identitas paket/hash yang dicatat. Validasi header, totalsize,
   offset dan batas setiap FDT serta tabel DTBO sebelum membaca property;
   magic/string scan tidak membuktikan container/overlay valid. Simpan identitas
   setiap tree, metadata pemilihan yang benar-benar ditemukan, node Android
   compatible/fstab/status/child dan seluruh flag. Terapkan overlay hanya ketika
   relasinya didukung metadata; pilihan bootloader yang belum diketahui harus
   tetap unknown atau skenario eksplisit. Jangan menebak DT index, board ID,
   alamat block, slot, offset atau geometri.

3. **Replay source pemilihan, tanpa mount Android.** Buat kontrol host dari
   fungsi R yang dipin dengan filesystem/config/mount backend mock. Simpan
   source asli, batas ekstraksi/patch dan hash proyeksi agar kontrol tidak hanya
   mengulang model JavaScript yang sama. Uji DT valid, disabled/incompatible,
   child/property wajib hilang, DT dengan subset partisi, fallback sukses/gagal,
   precedence suffix, dan skip config. Rekam actual file yang terlihat **sebelum**
   switch-root dari ramdisk, bukan image vendor yang belum dimount. Bedakan
   fallback `/fstab.qcom` bersyarat dan argumen bootloader unknown. Kontrol harus
   menunjukkan DT sukses dengan subset tidak otomatis dilengkapi dari ramdisk.

4. **Trace kontrak Q/R dengan syscall mock.** Replay fungsi source first-stage,
   dispatch dan batas setup secara terisolasi; ganti mount/exec/reboot/policy,
   akses device serta operasi kernel dengan recorder yang tidak melakukan efek
   tersebut. Periksa argv/NULL, environment key/unit, failure-to-handoff,
   `/apex` serta fallback `MountMissingSystemPartitions`. Kontrol gabungan
   source R-first + Q-next harus mempertahankan perbedaan yang ditemukan,
   termasuk tidak adanya pembuatan tmpfs `/apex` pada dua lokasi tadi. Ini
   kontrol kontrak source, bukan eksekusi init penuh. Jangan menjalankan init,
   library atau executable ROM dengan chroot/QEMU/proot.

5. **Proyeksi kandidat dan alias.** Jika tahap kecil lulus, ambil image hanya
   di runner dan cocokkan manifest pinned. Bedakan system empat-image run
   `48017428758` dari system/system_ext provisional run `48037592728`; jangan
   mencampur hash kedua layout. Baca memakai `debugfs` read-only atau mount
   `ro,noload,noexec,nodev,nosuid,noatime,nodiratime` dalam namespace runner
   terisolasi, tanpa mengikuti link absolut Android ke root host. Ekspor sepuluh
   pasangan symlink ODM donor sebagai teks kecil, metadata mountpoint final,
   serta chain terikat image untuk `/odm/etc/build.prop`, `/vendor/odm`, kedua
   alias product, kedua alias runtime, `/apex`, dan path skip config source.
   Bandingkan sebelum/sesudah overmount. Semua 586 provider harus tetap cocok.
   Jangan merge/hapus alias atau menulis image sebagai bagian audit ini.

6. **Suplemen binary statis lewat owner init.** Minta owner memeriksa branch
   fstab DT/fallback, kegagalan mount, switch-root, setup `/apex`, timing key,
   bootstrap loader, argv dan dispatch pada binary yang hash-nya tepat. Simpan
   raw word, VA/file offset, relocation/FDE bila valid, caller/callee dan batas
   budget. Full disassembly tetap artifact runner. Xref/string, FDE grouping,
   callgraph sintaktis atau kesamaan source tidak membuka FS-2/FS-3/FS-4/FS-5.

7. **Laporan dan kontrol kegagalan.** Buat report kecil dengan pin setiap input,
   per-skenario fstab/order, chain alias, trace source, daftar obligation dan
   alasan unknown. Artifact DT/source/disassembly terperinci terpisah dan tetap
   di GitHub. Hash ulang seluruh input/cache dalam cleanup, simpan error/report
   meskipun analisis gagal, dan pastikan tidak ada source image berubah atau
   mount tersisa. Tidak ada image output/installer pada eksperimen audit ini.

Hasil yang dapat diterima dari job tersebut adalah keputusan statis bersyarat:
misalnya seluruh tree yang diperiksa memakai fallback yang sama, satu tree
memilih daftar berbeda, atau mountpoint/alias tidak memenuhi prasyarat source.
Jika DT bootloader atau jalur binary tidak dapat ditetapkan, field pemilihan
aktual dan kesetaraan Xiaomi tetap false/unknown, walaupun semua kontrol host
lulus. Job audit sukses dapat tetap melaporkan skenario yang tidak kompatibel.

`firstStageMountsValidated`, `permissiveBootValidated`, `readyToPackage`,
`readyToFlash`, dan `deviceBootTested` tetap false. Kajian ini tidak membuka
partisi/driver HP, menjalankan init/reboot, mengubah SELinux aktif, atau
mengunduh image/ROM ELF ke HP.

[q-main]: https://android.googlesource.com/platform/system/core/+/5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7/init/main.cpp
[q-first]: https://android.googlesource.com/platform/system/core/+/5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7/init/first_stage_init.cpp
[q-selinux]: https://android.googlesource.com/platform/system/core/+/5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7/init/selinux.cpp
[q-init]: https://android.googlesource.com/platform/system/core/+/5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7/init/init.cpp
[q-ns]: https://android.googlesource.com/platform/system/core/+/5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7/init/mount_namespace.cpp
[q-props]: https://android.googlesource.com/platform/system/core/+/5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7/init/property_service.cpp
[q-fsmgr]: https://android.googlesource.com/platform/system/core/+/5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7/fs_mgr/fs_mgr.cpp
[r-main]: https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/init/main.cpp
[r-first]: https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/init/first_stage_init.cpp
[r-first-h]: https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/init/first_stage_init.h
[r-mount]: https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/init/first_stage_mount.cpp
[r-switch]: https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/init/switch_root.cpp
[r-fsmgr]: https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/fs_mgr/fs_mgr.cpp
[r-fstab]: https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/fs_mgr/fs_mgr_fstab.cpp
[r-config]: https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/fs_mgr/fs_mgr_boot_config.cpp
[r-init]: https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/init/init.cpp
[r-selinux]: https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/init/selinux.cpp
