# Audit implementasi layanan dan loader SELinux

Status: **audit statis ROM selesai; adaptasi policy/layanan belum diselesaikan**.
Parent mempublish task pada commit `38f264a`; run
[48012690574](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48012690574)
gagal pada tokenizer init lama. Retry
[48016463860](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48016463860)
pada commit `d931ffe` berhenti kemudian pada guard path. Perbaikan root di bawah
telah dijalankan pada run `48029499436`; hasil audit statis aktual dijelaskan
di bawah, dengan adaptasi policy dan pemuatan tetap belum terselesaikan. Task ini hanya mengubah file
khususnya sendiri:
[`scripts/policy-service-audit.mjs`](../scripts/policy-service-audit.mjs),
[`tests/policy-service-audit.test.mjs`](../tests/policy-service-audit.test.mjs),
[`policy-service-audit.yml`](../.github/workflows/policy-service-audit.yml) dan dokumen
ini. Publish, dispatch dan perubahan plan tetap milik parent.

Riwayat [47925278802](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47925278802)
tetap **5.350 neverallow, 16 konflik pada delapan allow**. Tidak ada neverallow atau
allow dihapus, pengecualian ditambahkan, maupun domain dipermissive untuk membuat
kandidat lolos. Pilihan permissive runtime tidak menyelesaikan pemuatan policy
atau kebutuhan implementasi layanan.

## Hasil dari policy teks yang sudah tersedia

Mode lokal membaca policy teks dari run 47886464839 dan laporan kecil
47925278802. Ia tidak membaca ROM/image/binary di HP dan tidak mengompilasi atau
memuat policy. Laporan lokal berada di temporary OpenCode:
`vayu-policy-service-text-audit/policy-service-audit.json`.

Verifikasi task terakhir setelah root-path fix: **20/20 tes policy-service
lolos**. Run aktual [48029499436](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48029499436)
menyelesaikan audit hosted-static: strict controls jalan, 28 native files
diinspeksi, 501 APK manifest dibaca, cache ROM tetap utuh, dan audit tidak
menjalankan executable/init ROM. Tiga konflik registrasi, tiga konflik ashmem,
serta dua konflik capability install_recovery tetap memerlukan implementasi/
audit. Stock Q loader tidak memuat system_ext CIL dan konteks libselinux masih
perlu integrasi. Tidak ada rule dihapus dan kandidat adaptasi tidak dibuat.

Suite gabungan owner pada snapshot yang sama menghasilkan **229 pass,
0 fail, 1 skip dari 230 tes**; suite parent berikutnya tetap perlu diulang setelah
integrasi semua handoff. Skip berasal dari tes AVB yang memerlukan avbtool
checksum-pinned pada workflow terpisah. Laporan teks lokal 94.029 byte tetap mempertahankan
16/8, menandai keenam CIL system_ext yang diabaikan Q, dan melaporkan mapping
donor `30.0.cil` hilang. Tidak ada secilc/ELF/ROM besar dijalankan lokal.

Tokenizer kini mengikuti
[Android Q r47 `tokenizer.cpp`](https://raw.githubusercontent.com/aosp-mirror/platform_system_core/android-10.0.0_r47/init/tokenizer.cpp),
dipin ke commit `1dea9a052b7f214c10a77d5ed6ffd3602722a817` dan SHA-256
`628de10a21b99a8bfd51be97082d6e7cb0accd0914917dc343de630cddf4dab9`.
Ia memproses seluruh source, menerima newline dalam kutip ganda, menganggap `#`
sebagai komentar hanya di antara token, menggabungkan span quoted/unquoted, dan
menerjemahkan escape `n/r/t` **di luar** kutip. Backslash di dalam kutip tetap
literal. Continuation LF/CRLF membuang leading spasi/tab seperti upstream;
single quote bukan delimiter khusus. Newline tambahan di EOF mengikuti
`Parser::ParseData` Q.

Lokasi diagnostik memakai **baris fisik source**, termasuk newline dalam kutip
yang tidak dihitung `parse_state.line` upstream. Kutip yang benar-benar tidak
ditutup, embedded NUL, atau continuation EOF yang menyebabkan argumen tidak
didispatch tetap menghentikan audit dengan filename, baris/kolom dan fragmen
JSON-quoted yang dibatasi panjangnya. Ini kegagalan yang terlihat, bukan
melewati baris agar audit selesai.

Seluruh source init yang terkumpul pada satu partisi/ramdisk kini disimpan
**sebelum parsing** sebagai `*-init.rc.gz` dengan pemetaan path/role/hash pada
`init-source-index.jsonl`. Kegagalan parse menulis `*-parse-error.json` yang
menunjuk source tersebut. Evidence ini bertahan walaupun direktori ekstraksi
sementara dibersihkan dan job gagal. Tes mencakup input multiline valid,
komentar/escape, posisi setelah continuation, serta pelestarian source dan
diagnostik ketika input benar-benar rusak.

## Perbaikan kegagalan root debugfs pada run 48016463860

`error.txt` dan job log kecil baris 1536–1540 memperlihatkan stack
`imagePath:437 -> collectPartition:552 -> main:788`. Pada kode run itu,
baris 788 memanggil collector cache vendor dengan `physicalRoot=''`; baris 552
memakai `physicalRoot || '/'`. Jadi path yang ditolak adalah tepat **`"/"`**,
bukan nama file ROM yang belum diketahui. Regex lama
`/^\/[A-Za-z0-9_./+@=-]+$/` mewajibkan karakter tambahan setelah slash. Nilai ini
direproduksi secara lokal dari ekspresi/kode, tanpa membaca ROM. Karena donor
adalah entri pertama `roms.json`, kegagalan root pertama ini berada pada vendor
donor. Job log tidak mencetak path atau hasil audit lengkap; kesimpulan path/role
tersebut berasal dari stack dan urutan kode. Ini menunjukkan eksekusi mencapai
collector berikutnya, **bukan** bukti bahwa semua init ROM lulus parsing.

`debugfsReadRequest('list', '/')` kini menghasilkan `ls -p "/"` secara eksplisit.
Root hanya diizinkan untuk listing direktori, tetap ditolak untuk stat, dump dan
xattr layanan. Komponen path lainnya harus absolut dan kanonik: tidak ada
komponen kosong, `.`/`..`, slash berulang, karakter kontrol, whitespace, kutip,
backslash, inode shorthand atau sintaks perintah. Basename hasil `ls -p`
mempertahankan allowlist ASCII semula dengan batas 255 karakter. Guard tidak
dinonaktifkan atau diperluas agar nama berbahaya bisa lewat.

Validasi basename, quoting request debugfs, dan output host kini terpisah.
`debugfs -R` dipanggil melalui `execFileSync` dengan argv, **tanpa shell**;
kutip ganda dalam request adalah grammar debugfs, bukan shell escaping. Hanya
operasi baca `list/stat/dump/xattr` dan dua nama xattr keamanan yang tersedia.
Output dump/xattr wajib berada di direktori temporary audit yang ada, tidak
melewati symlink, parent hilang atau special file. Validasi dilakukan sebelum
menghapus output sementara lama. Traversal dan tujuan di luar work tetap ditolak.

Penolakan berikutnya mencatat `operation`, alasan, `pathPreview` maksimal 240
karakter, panjang asli, status truncation dan SHA-256. Pesan error mengutip path
dengan JSON sehingga newline/kutip tidak menyamarkan diagnostic. Collector
mencatat role, physical root, logical root dan image basename di
`partition-progress.jsonl` serta `partition-failure.json` pada kegagalan.

Source init kini disimpan **segera setelah setiap file dibaca**, sebelum listing
root legacy, parsing atau analisis binary berikutnya. `strict-controls.json`
juga disimpan sebelum ekstraksi ROM. Failure kecil berisi `error.json`,
`error.txt`, dan `summary.md` yang menunjuk evidence yang sudah tersedia;
statusnya `failed-incomplete-audit`, semua gate false, dan 5.350/16/8 ditandai
sebagai riwayat yang diharapkan, bukan hasil audit lengkap run gagal. Workflow
tetap mengunggah evidence pada failure dan membatasi artifact laporan kecil ke
empat nama file laporan yang eksplisit. Tes mencakup path root yang tepat,
penolakan traversal/injeksi, batas diagnostic, tujuan host/symlink, serta source
init yang tetap tersedia setelah analisis path gagal.

| Aturan yang berkonflik | Bukti dan adaptasi yang perlu ditelaah |
| --- | --- |
| `vpsservice -> vendor_vps_service add` | Nama layanan tetap `vendor.vpsservice`; label donor `/system/bin/vpsservice` memakai `vpsservice_exec`, sedangkan file context stock system_ext memberi `vendor_vpsservice_exec` pada path yang sama. Stock hanya membolehkan registrasi dari `vendor_vpsservice`. Setelah normalisasi **nama domain dan exec saja**, 51 permission langsung donor tercakup oleh stock; enam tambahan stock adalah `watch/watch_reads`. Ini alasan menguji migrasi domain executable nyata, bukan bukti bahwa binary/protokolnya sama. |
| `perfservice -> vendor_perf_service add` | Nama layanan tetap `vendor.perfservice`. Sebanyak 13 permission langsung identik sesudah normalisasi nama domain/exec. Donor berada di `/system/bin/perfservice`; stock melabeli `/(system_ext\|system/system_ext)/bin/perfservice` dengan `vendor_perfservice_exec`. Perlu meninjau penempatan executable, xattr, aturan path, startup dan domain `vendor_perfservice` bersama. |
| `dataservice_app -> uce_service add` | Seapp donor `user=radio seinfo=platform name=.dataservices` memilih `dataservice_app`; stock system_ext memilih `vendor_dataservice_app`. Stock hanya membolehkan domain tersebut mendaftarkan `uce`. Audit perlu menghubungkan manifest/process APK, UID, seinfo/signature, DEX/Binder dan peer CNE/DPM nyata. Perbandingan langsung masih memiliki 32 target-permission donor yang berbeda nama, termasuk `cne_service`, `dpmservice`, `dpmd*` dan `persist_dpm_prop`, dengan padanan stock berawalan `vendor_`. Angka itu belum membuktikan kekurangan akses setelah pemetaan target lengkap. |
| atribut donor `base_typeattr_543 -> ashmemd binder call` | Ekspresi coredomain donor membawa installd/vold ke relasi Binder yang dilarang stock. Perlu membuktikan jalur setiap pemanggil nyata serta kondisi akses driver; menghapus anggota atribut berdasarkan error compiler saja tidak mempertahankan fungsi. |
| `ashmemd -> ashmem_device open` | Implementasi upstream Android 10 `AshmemDeviceService::open` membuka `/dev/ashmem` dan mengembalikan FD. Android 11 melarang akses domain itu. Perlu implementasi shared memory dan klien yang cocok, bukan hanya nama domain baru atau penghapusan `open`. |
| atribut donor `base_typeattr_543 -> ashmem_device_service find` | Lookup juga menjangkau isolated_app/app_zygote/webview_zygote yang dibatasi stock. Perlu meninjau libcutils, `libashmemd_client`, jalur zygote/app, fallback dan konsumen FD. |
| `install_recovery self:capability dac_override/dac_read_search` | Domain donor memerlukan audit script dan metadata target. Stock mempunyai `vendor_install_recovery` untuk path vendor; itu bukan bukti pengganti script system donor. Jangan memetakan dua domain itu atau membuang capability sebelum kebutuhan target/helper diketahui. |
| `install_recovery self:cap_userns dac_override/dac_read_search` | Memerlukan audit ownership/UID/group dan inheritance capability yang sama; tidak ada bukti jalur namespace pengguna diperlukan. Script pemeliharaan recovery tetap tidak dieksekusi. |

Perbandingan di atas hanya menghitung permission pada **allow langsung**. Akses
melalui atribut, aturan masuk Binder/FD, constraint, file context precedence dan
kompatibilitas implementasi belum dihitung. Seluruh perbedaan disimpan untuk
ditinjau; tidak ada patch domain/label yang dibuat berdasarkan angka tersebut.

## Urutan policy load Android 10 terhadap stock vayu 30.0

Referensi dipin ke commit dan SHA-256 dalam `SOURCE_REFERENCES`; 12 source
upstream kecil sudah diambil dan hash-nya diperiksa lokal. Ini referensi perilaku
AOSP, bukan identitas source build binary MIUI.

1. First stage melakukan handoff ke `/system/bin/init selinux_setup`. Referensi
   Android 10 memanggil `LoadPolicy()` sebelum mengevaluasi dan menerapkan mode
   enforcing, lalu restorecon init dan exec `second_stage`. Permintaan permissive
   tidak melewati policy load. Alur kontrol binary MIUI tetap perlu pembuktian;
   audit init paralel menangani bagian tersebut.
2. Bila `/system/etc/selinux/plat_sepolicy.cil` tersedia, loader memilih split
   policy. Precompiled dipilih dari ODM terlebih dahulu, lalu vendor jika file
   ODM tidak tersedia. Bila hash ODM tidak cocok, referensi ini menuju compile,
   bukan mencoba ulang kandidat vendor.
3. Referensi Android 10 membandingkan hash platform dan product dengan companion
   hash precompiled. Android 11 juga membandingkan system_ext. Source Q r47 dan R
   r48 yang dicek menghasilkan SHA-256 identik dengan referensi Q/R yang sudah
   dipin: semua pasangan yang disebutnya wajib ada dan tidak kosong. Berbeda
   dengan itu, source Android 12 r1 menerima pasangan hash yang **kedua sisinya
   tidak ada**; jika hanya satu sisi ada, kosong, atau berbeda, ia menolak.
   Pembanding hash source S ini kini dipin dan dilaporkan dalam
   `optionalPairHashReferenceComparison`, dengan `comparisonOnly=true` dan
   `selectedRomUsesThisImplementation=false`. Ia tidak diam-diam mengganti model
   loader Q/R. `matches` hanya berarti dua nilai nonkosong cocok; `accepted` juga
   dapat berarti dua hash opsional sama-sama absen, dengan alasan eksplisit.
   Pemisah first-line mengikuti `std::getline` tanpa menghapus CR. Penerimaan
   precompiled oleh Q tetap tidak membuktikan system_ext cocok. Tidak ada hash
   atau file ROM diganti untuk memaksa suatu cabang.
4. Fallback Q membaca `plat_sepolicy_vers.txt` vendor. Stock vayu meminta `30.0`;
   ia menyusun platform + `mapping/30.0.cil`, product policy/mapping bila ada,
   `plat_pub_versioned.cil`, vendor, lalu ODM bila ada. Source Q **tidak
   menambahkan system_ext**. Source R menambahkan compat CIL, system_ext dan
   mapping-nya sebelum product. Kontrol host lengkap lama menyertakan system_ext,
   sehingga keberhasilannya tidak membuktikan input fallback Q sama.
5. Q upstream menjalankan secilc dengan `-N` saat boot. Audit baru memakai
   kompilasi **tanpa `-N`** untuk menjaga pemeriksaan neverallow. `donor-compat.cil`
   diagnostik juga tidak dimuat otomatis oleh kedua loader; penempatan/pemanggilan
   eksplisit masih diperlukan setelah kandidat layak.
6. Selain CIL, libselinux Q yang dipin mencari file/seapp/property/hwservice
   context dari system/product/vendor/ODM dan service context dari
   system/product/vendor. Tidak ada pencarian system_ext pada dua source Q
   tersebut. Backport loader CIL saja tidak mengaktifkan discovery label,
   registrasi layanan atau pemilihan domain aplikasi stock system_ext.

Arsip teks historis lokal tidak menyertakan hash precompiled atau
`plat_sepolicy_vers.txt`. Mode lokal menyebut `30.0` berasal dari laporan
platform, tanpa membuat file versi baru; cabang hash dalam laporan lokal bukan
prediksi boot. Workflow runner mengambil kembali file/hash tersebut dari ROM
asli.

## Pemeriksaan yang disiapkan untuk runner

Workflow manual memakai cache ZIP dan vendor lama kedua ROM, memeriksa checksum,
dan merekonstruksi partisi satu per satu. `debugfs` membuka image secara baca
saja, tanpa `-w`, mount, chroot, emulasi atau eksekusi kode ROM.

- Kontrol secilc strict: stock lengkap harus lolos; kandidat donor yang tidak
  diubah harus menghasilkan kembali **16/8** yang sama; domain kontrol baru yang
  mencoba registrasi vps harus ditolak oleh neverallow. Pilihan input Q atas
  stock R juga dikompilasi dan kegagalannya dilaporkan sebagai hasil diagnostik.
- Seluruh CIL kontrol dibandingkan ulang dengan hash file ROM asli. Konfigurasi
  init ditelusuri ke filename/baris, command, user/group/capabilities, seclabel,
  kondisi action dan import. Urutan efektif/override/property tidak diklaim
  tervalidasi.
- Executable layanan, init, libcutils, libselinux, klien ashmem dan beberapa
  pemanggil disaring statis. SHA-256, ABI, `DT_NEEDED`, simbol beserta versi,
  label/capability xattr dan metadata inode dicatat. Dependensi transitif dan
  alur kontrol binary belum divalidasi oleh audit ini.
- Manifest APK pada root app/priv-app yang dipindai dibaca dengan aapt; kandidat
  CNE/data/UCE diperdalam dengan string DEX. Package, process, sharedUserId dan
  marker dicatat tanpa menyatakan signature, assignment seapp atau implementasi
  Binder terbukti. APK gagal dibaca, symlink/special file yang dilewati dan
  kandidat executable yang tidak ditemukan tetap terlihat.
- Tiga skenario loader: stock R dengan referensi R; file stock R dengan loader
  Q; system/product donor dengan vendor/ODM vayu. Discovery context Q dilaporkan
  terpisah. Model hanya mengasumsikan file yang terinventaris dapat dibaca;
  debug-policy branch dan control flow MIUI tidak dimodelkan.

Artifact `vayu-a10-policy-service-reports` berisi laporan JSON maksimal 1 MiB dan
summary. `vayu-a10-policy-service-static-evidence` berisi source/init/readelf
terkompresi, log strict, metadata lengkap dan `full-audit.json.gz`. Tidak ada ROM,
image, APK atau native binary dalam artifact laporan/evidence. Bila detail terlalu
besar, rincian berpindah ke artifact evidence dengan penanda pada laporan kecil;
unduh laporan kecil saja ke HP.

Input default workflow: `policy_run=47886464839`,
`candidate_run=47925278802`. Publish/dispatch/rerun ditangani parent, bukan subtask. Job hijau
berarti audit/kontrol selesai, bukan delapan konflik sudah diselesaikan.

Reproduksi lokal dengan input teks yang sudah ada:

```sh
node scripts/policy-service-audit.mjs --text-only \
  --policy-root /data/data/com.termux/files/usr/tmp/opencode/vayu-policy-inputs-47886464839 \
  --platform-report /data/data/com.termux/files/usr/tmp/opencode/vayu-reports-47886464839/platform-policy.json \
  --candidate-report /data/data/com.termux/files/usr/tmp/opencode/vayu-reports-47925278802/policy-candidate.json \
  --out /data/data/com.termux/files/usr/tmp/opencode/vayu-policy-service-text-audit
```

## Rencana source sesudah laporan binary tersedia

Prioritas pertama adalah dua migrasi vps/perf: cocokkan executable dan protokol
dengan stock, tinjau semua aturan efektif masuk/keluar, lalu susun overlay
startup/xattr/context untuk **domain stock yang sudah ada**. Uji strict kandidat
dan kontrol registrasi terlarang, kemudian uji ABI/protokol tanpa menjalankan init.
Kesamaan nama/allow belum mengizinkan memasang ulang label sekarang.

UCE perlu memetakan app/process `.dataservices`, signature/seinfo/radio UID serta
layanan CNE/DPM dan path data menjadi satu rancangan. Setelah itu baru kandidat
assignment `vendor_dataservice_app` dapat dinilai bersama protokol Binder dan
hardware service. Mengubah seapp entry saja belum cukup.

Ashmem perlu source-level pengganti backend libcutils/klien yang mempertahankan
ABI Q: create/size/protect/map, seal memfd, pengiriman FD, pin/unpin dan semua raw
ashmem ioctl. Source Q mencoba ashmemd melalui `dlopen`/`dlsym`, memeriksa akses
Binder pada klien, kemudian fallback membuka device langsung jika gagal. Flag
`sys.use_memfd` juga bergantung pada level vendor dan fitur seal kernel; mengganti
property saja tidak membuktikan fallback atau seluruh konsumen cocok. Pemanggil
installd/vold dan jalur isolated/zygote harus mendapat kontrol positif/negatif
terpisah sebelum izin ashmemd bisa dinilai tidak diperlukan.

Recovery memerlukan pembacaan script nyata, kondisi startup, setiap helper serta
metadata target. Target device node, UID/group runtime dan kebutuhan pemeliharaan
recovery tidak bisa dipastikan dari image statis. Rancang ownership/helper yang
sempit bila fungsi itu dibutuhkan; jangan menjalankan script atau memindahkan
fungsi ke domain berkapabilitas luas sebagai jalan pintas.

Policy load memerlukan backport Q init **dan** seluruh pembaca context terkait,
atau policy/layout Q koheren dengan mapping vendor yang dibangun dari source.
Kedua cabang precompiled/fallback dan penempatan compat CIL harus diuji offline
secara eksplisit. Tidak ada perubahan deklarasi versi atau hash untuk menutupi
input yang hilang.

Semua gate `readyToPackage`, `readyToFlash`, `safeBootPathValidated`,
`devicePolicyLoaded`, `policyLoadValidated`, `serviceFunctionValidated` dan
`deviceBootTested` tetap false. Tidak ada partisi/SELinux HP ditulis atau boot diuji.
