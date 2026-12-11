# Investigasi migrasi domain VPS dan perf

Status: **dua migrasi executable belum terbukti; 19 kontrol strict selesai pada
run [48071517506](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48071517506)**.
Report run 261.858 byte, SHA-256
`25513386fe49ba342be9132b86bf4c4515725cf9998e8f57229a8f073e10473d`,
tetap `blocked-implementation-and-effective-obligations-review`; keempat cache
direhash dan unchanged. Scope migrasi tetap `vpsservice` →
`vendor_vpsservice` dan `perfservice` → `vendor_perfservice`, memakai policy dan
audit layanan ROM yang tetap. Tidak ada file dari pekerjaan
`selinux-system-ext-backport` atau plan bersama diubah.

Follow-up [file-entry evidence](policy-domain-file-evidence.md) menambahkan
collector statis runner untuk membedakan entry hilang, symlink, special file dan
error pembaca pada path VPS/perf/recovery yang dibatasi. Klasifikasi ini membatasi
pembacaan executable berikutnya: hanya regular file dengan ancestor directory
terverifikasi yang boleh didump. Inode dan xattr positif dipakai ulang dari
collector, tanpa stat/xattr kedua. Capability yang tidak terdaftar tetap unknown;
konvensi audit `observed=false, bytes=0, hex=''` tidak mengizinkan klaim metadata
cocok lengkap. Collector baru **belum
dijalankan pada image aktual**. Bukti file bukan proof registrasi, assignment
domain runtime, pemilihan file-context atau kebutuhan capability. Bagian kontrol
yang menyebut belum dijalankan di bawah adalah catatan source historis sebelum
hasil run 48071517506.

Review parent menambahkan pengikatan guard baru ke repository
`lyanteo/vayu-miui-a10`, run numerik dan arsitektur host x64. Preflight workflow
memeriksanya sebelum setup tool atau cache; mode lokal tetap hanya laporan teks
kecil pada direktori temporary baru yang diizinkan.

Hasil konkret: nama layanan/allow langsung tidak cukup untuk membuat overlay
label. Audit aktual tidak menemukan executable reguler atau deklarasi init VPS
di path yang diperiksanya. Dua executable perf berbeda, dan ekspansi atribut Q
menambahkan kewajiban ashmem serta pemanggil Binder/FD yang tidak tampak dalam
perbandingan allow langsung. Tidak ada domainalias, success stub, domain
permissive, pelemahan neverallow, penghapusan allow atau overlay startup/xattr/
context yang dibuat untuk mengklaim migrasi berhasil.

## Input tetap dan provenance

Semua hash berikut diperiksa **sebelum** model berjalan. Metadata API run yang
sama sudah dibaca owner; workflow memeriksa lagi ID, commit, path workflow,
repository, attempt pertama dan hasil sukses. Tidak ada input `latest` atau run
pengganti. Job hijau historis tidak berarti kandidat policy kompatibel.

| Bukti | Run / commit | SHA-256 laporan JSON asli |
| --- | --- | --- |
| Platform policy | [47886464839](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47886464839), `24b57f8c2665fc78bf00e9566184791a32232257` | `19686a28b9735a470ed2b6014d7774d0da72e384eb73cca1c247aa5f727512df` |
| Kandidat historis | [47925278802](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47925278802), `1dacfe948e5db68872c9eaf0d641b309ae83b0de` | `969b7699e2d63c98f201625e3aee2fdf207733eae7d0ab0d8157a6fd03c2dcca` |
| Audit layanan aktual | [48029499436](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48029499436), `68543c8e2512b60ffb62e72967ea197ed6df12da` | `6d6788e37bf5165245ee6b707f96e8492b0cdae9054651b0fa888ca7a9c6a938` |

[`pins.json`](../compat/policy-domain-adaptation/pins.json) juga mengikat hash
kandidat 702 pernyataan asli: `fe48adcfa9a7599e6f8ac0d1df72bf042991f522b47d9cebf663537c49f3dcf3`.
Sembilan input CIL dibandingkan dengan `policySourceChecks` audit aktual, setiap
context dibandingkan dengan manifest audit, dan tambahan mapping/vendor Q
dibatasi hash yang sudah tercatat di audit tersebut. ROM tetap raphael
`V12.0.6.0.QFKMIXM` dan vayu `V12.0.6.0.RJUMIXM`, dengan MD5/SHA-256 ZIP serta
SHA-256 vendor cache dari laporan aktual. Seluruh **5.350 neverallow, 16 konflik,
delapan allow konflik** dipertahankan.

## Hasil lokal yang terukur

Mode lokal hanya membaca CIL/context teks dan ketiga laporan kecil yang sudah
tersedia. Tidak ada ELF/ROM/image dibaca, policy dikompilasi/dimuat, atau kode
ROM dijalankan lokal. Ekspansi penuh hanya ada sementara dalam memori; file
lokal yang disimpan adalah laporan kecil.

Perbaikan guard setelah review parent merevisi freeze delapan file dalam scope
yang sama; hash/handoff awal tetap menjadi riwayat tersendiri. Invokasi tanpa `--text-only` pada HP atau runner
self-hosted berhenti pada stderr, tanpa mkdir, failure report, external tool
atau pembacaan ROM. Writer kegagalan hanya tersedia sesudah konteks host/output
diterima. Workflow menjalankan preflight sebelum apt dan restore cache.
Mode teks lokal hanya menerima **direktori baru langsung di**
`/data/data/com.termux/files/usr/tmp/opencode`, dengan prefix
`vayu-policy-domain-adaptation-`; tanpa `--out` ia membuat nama unik di sana.
Direktori/file/symlink yang sudah ada ditolak, filename dan ukuran report
dibatasi, dan rewrite hanya boleh mengenai inode report yang dibuat invocation
yang sama. Tidak boleh memakai output lokal lama untuk rerun atau path project.

Input Q lokal berisi platform plus mapping `29.0`, **tanpa** dua CIL vendor dan
lima context vendor Q. Karena itu hitungan berikut adalah cakupan platform Q
yang tersedia, bukan inventaris policy Q lengkap. Workflow mengambil tambahan
tersebut dari vendor cache asli pada runner dan menolak coverage yang masih
kurang. Stock R memakai kedelapan CIL termasuk mapping/system_ext/product dan
vendor yang dipilih run platform asli.

| Domain / facet | Tuple keluar Q / R | Tuple masuk Q / R | Q saja keluar / masuk |
| --- | --- | --- | --- |
| VPS domain | 1.695 / 3.835 | 583 / 771 | 38 / 10 |
| Perf domain | 1.635 / 3.768 | 573 / 762 | 38 / 10 |
| Masing-masing exec type | 3 / 3 | 17 / 43 | 0 / 0 |
| Masing-masing service type | 0 / 0 | 30 / 49 | 0 / 4 |

Tuple adalah peer/class/permission setelah union allow, **sebelum constraint
runtime**, dan bukan syscall yang terbukti diperlukan binary. Hanya nama
domain/exec dari subject yang sedang dibandingkan dinormalisasi untuk laporan;
nama peer lain tetap berbeda. Misalnya `dataservice_app`, `location_app` dan
`qtelephony` tidak disamakan otomatis dengan domain R berawalan `vendor_`.
Stock juga memberi 2.178/2.171 tuple keluar tambahan pada VPS/perf dalam
perbandingan lokal ini; cakupan privilege target ikut perlu review.

[`policy-domain-adaptation.mjs`](../scripts/policy-domain-adaptation.mjs)
menghitung semua allow masuk/keluar subject, exec dan service type melalui
atribut transitif, union beberapa `typeattributeset`, operator boolean,
komplemen terhadap tipe konkret, typealias dan mapping versi. `self` diproses
per tipe, bukan cross product antardomain. `allowx` ioctl dipertahankan sebagai
interval; perbandingan interval mensyaratkan base grant `ioctl` dan tetap tidak
mengklaim keputusan ioctl kernel terbukti. Dontaudit/auditallow tidak dihitung
sebagai grant.

Aturan sumber beserta form index, seluruh atribut/membership/definisi,
neverallow/neverallowx terkait, transition source/target/result/filename,
roletype, MLS/constraint yang relevan, genfs/fsuse/SID context dan deklarasi
user/role/level turut disimpan dalam evidence runner. File/service/property/
hwservice/seapp contexts terkait peer ikut ditelusuri. Constraint, level
runtime, role/UID efektif, DAC, capability dan seccomp tidak dianggap lolos
hanya karena ada allow. Construct CIL yang belum dimodelkan, referensi tidak
terselesaikan, cycle atau typebounds aktif menghentikan model; tidak dilewati.

## Bukti implementasi dan blocker

| Subject | Bukti aktual | Blocker migrasi |
| --- | --- | --- |
| VPS | Context Q menyebut `/system/bin/vpsservice` dengan `vpsservice_exec`; context R menyebut path yang sama dengan `vendor_vpsservice_exec`. Kedua service context menyebut `vendor.vpsservice`. Audit tidak mendapatkan binary reguler dari path system/product/vendor donor maupun system/system_ext/product/ODM/vendor stock, dan tidak mencatat service init VPS. | Binary, metadata/xattr, ABI, UID/group, entry point registrasi, protokol client dan alasan layanan hadir/absen belum teridentifikasi. Hasil ini bukan bukti layanan tidak digunakan. Tidak sah membuat executable/startup atau menyamakan domain tanpa implementasi. |
| Perf | Q: `/system/bin/perfservice`, 35.512 byte, SHA-256 `093fbc3595cc606eaae16d989463eff2b75dd09b0848213107c8b512fa84a015`. R: `/system_ext/bin/perfservice`, 36.712 byte, SHA-256 `983ab9655ce4fd8768132914ceaae5027e7423b0f5e80bd8a6704ddf827f46d2`. Keduanya ELF64 AArch64. | Byte berbeda; R menambahkan `libavservices_minijail.so`. Transitive dependency binding, dynamic plugin loading, descriptor/kode transaksi/urutan Parcel/callback dan reached `addService` belum terbukti. String layanan dan import Binder bukan proof protokol. |

Perf Q memiliki xattr `u:object_r:perfservice_exec:s0`, R memiliki
`u:object_r:vendor_perfservice_exec:s0`; keduanya inode reguler mode `0755`, owner
0/group 2000, tanpa byte xattr capability yang teramati. Kedua deklarasi init
berada pada baris 7 `perfservice.rc`, class `main`, user `system`, group `system
readproc`, tanpa seclabel eksplisit; command Q dan R memakai path berbeda.
Hash init Q `17150a04291df6b0310594d01448609585b60cd8d42fd4d436778ceedc187052`,
R `0c8727952279ca93fc283ab207f42de240f7893dc29ba757c5f4f89d8ab48cca`.
Urutan init/import/override efektif belum terbukti. Context R perf hanya cocok
dengan `/(system_ext|system/system_ext)/bin/perfservice`; ia tidak otomatis
melabeli binary Q di `/system/bin`.

Ada counterexample permission yang spesifik untuk kedua migrasi. Q platform
baris 6589 memberi `base_typeattr_196 -> ashmem_device:chr_file open`; definisi
atribut baris 23216 mencakup kedua domain. R platform baris 8024 melarang
`base_typeattr_305 -> ashmem_device:chr_file open`, dan definisinya baris 23545
mencakup kedua domain target. Jadi preservasi seluruh grant Q dengan hanya
mengganti domain bertabrakan dengan stock. Ini **bukan** bukti VPS/perf benar
memerlukan `open` tersebut; diperlukan reached-code/shared-memory audit untuk
memutuskan kebutuhan grant. Grant tidak dihapus berdasarkan error compiler.

Sepuluh tuple inbound Q yang berbeda per domain mencakup Binder call/transfer
dan FD dari tiga peer app di atas serta transfer ashmemd. Empat perbedaan lookup
service berasal dari ketiga peer tersebut dan `mcd`. Seluruh selisih disimpan
untuk review, bukan dijadikan blanket allow atau mekanisme rename otomatis.

## Rancangan source yang dapat dilanjutkan

Untuk VPS, prasyarat pertama adalah mengidentifikasi implementasi nyata dan
jalur startup dari sumber ROM terpilih, termasuk link bila ada. Jika artefak itu
belum ada, registrasi VPS tetap blocked. Tidak dibuat binary pengganti yang
mengembalikan sukses atau init stanza fiktif.

Untuk perf, jalur yang ditinjau selanjutnya adalah binary Q aktual dengan
semantik Binder Q yang dipertahankan. Sebelum overlay diperbolehkan, harus
ditentukan satu penempatan akhir binary, satu deklarasi init dengan UID/group
yang sudah terbukti, label persisted `vendor_perfservice_exec`, file-context
yang benar-benar dipilih pembaca Q, serta transition stock
`init + vendor_perfservice_exec -> vendor_perfservice`. Stock binary R belum
menjadi pengganti karena dependensi minijail dan protokolnya belum cocok.
Pemilihan layout `/system/bin` versus `/system_ext/bin` tidak dilakukan sekarang.

Untuk masing-masing domain, review harus menutup seluruh tuple peer masuk/
keluar, callback FD, lookup service/hwservice/property, label resource dan
interval ioctl yang dilaporkan. Jalur ashmem memerlukan proof penggunaan atau
adaptasi implementasi/client yang memelihara fungsi, sebelum kebijakan grant
dapat ditentukan. Integrasi penemuan system_ext oleh init/libselinux Q tetap
milik owner terpisah. Tidak ada edit deklarasi versi, mapping buatan atau hash
precompiled untuk memaksa penerimaan.

[`stock-contract.cil`](../compat/policy-domain-adaptation/stock-contract.cil)
memuat 19 grant yang **sudah ada** pada domain R. Parser memastikan tak ada
grant baru dan memastikan kedua `typetransition` init stock yang tepat tersedia.
File ini adalah kontrak compile diagnostik, bukan overlay migrasi. Dua file
`*-preserve-q-ashmem.cil` adalah counterexample compile tunggal yang dapat
direview; keduanya harus ditolak. Tidak ada file context, xattr atau startup
installable yang diterbitkan tanpa proof implementasi di atas.

## Kontrol native yang disiapkan, belum dijalankan

[`policy-domain-adaptation.yml`](../.github/workflows/policy-domain-adaptation.yml)
manual memakai cache ROM/vendor lama, checksum lengkap, ekstraksi satu partisi
pada satu waktu, dan `debugfs` read-only tanpa mount/chroot/eksekusi ROM. Ia
membandingkan ulang semua CIL/context yang dimodelkan, kedua init source perf,
byte ELF perf, hash output stat inode serta security xattr positif dengan audit
tetap. Perbandingan byte ELF dapat cocok ketika metadata masih incomplete;
`pinnedBinaryAndMetadataMatched` hanya true bila kedua xattr memiliki bukti positif
tervalidasi dan cocok dengan observasi audit. Entry akhir hilang, symlink, special
file dan ancestor terblokir tetap terpisah tanpa stat/dump/xattr lanjutan.
Tambahan CIL/context vendor Q diambil dan dihash dari cache di runner;
file versi vendor Q `29.0` dan R `30.0` juga dibaca dan dihash, tidak disintesis.

Sembilan belas invocation secilc memakai `-m -M true -G -c 30`, **tanpa `-N`**:

1. Stock penuh harus compile.
2. Kandidat 76 tipe/702 pernyataan dengan hash asli harus tetap gagal pada
   pasangan 16 neverallow/allow yang sama dan delapan allow unik yang sama.
3. Kontrak stock 19 grant harus compile.
4. Dua kontrol registrasi memakai domain target yang salah untuk masing-masing
   service type; expected failure wajib menunjuk allow/neverallow terkait.
5. Dua belas kontrol tambahan neverallow menguji execute init, transition
   process, entrypoint, add service, `system_server` Binder call dan callback FD
   untuk **masing-masing** domain. Semuanya harus gagal pada larangan kontrol
   yang tepat. Tidak ada aturan asli dihapus untuk membuat kontrol.
6. Dua counterexample preservasi Q `ashmem_device open` pada domain R harus
   gagal. Error generik atau reference yang tak terselesaikan tidak diterima
   sebagai negative-control pass.

Input CIL/context asli dihash lagi sesudah kontrol. Semua log dan generated
control CIL dipertahankan, termasuk ketika salah satu kontrol gagal; binary
policy sementara dihapus dan tidak dimuat. Artifact laporan dibatasi 512 KiB;
ekspansi lengkap/metadata tetap pada artifact evidence GitHub dan tidak perlu
diunduh ke HP. Jika ada `error.json`, run tetap incomplete walaupun semantic
report awal sudah tersedia.

Cache ZIP/vendor yang hendak dibaca didaftarkan **sebelum** checksum/input
inspection. Rehash semua file terdaftar dijalankan pada jalur sukses maupun
failure, sebelum cleanup temporary image; hasil `cache-integrity.json` tetap
berada pada evidence. Error inspeksi asli beserta code/message dibatasi ukuran
dan dipertahankan sebagai failure utama. `registeredInputs`,
`completeInputSetRegistered`, `allRegisteredInputsRechecked` dan hasil tiap file
membedakan file unchanged, berubah, hilang, belum terdaftar atau belum diperiksa.
`originalCachesUnchanged=true` hanya tersedia bila keempat input terdaftar dan
semuanya selesai dihash dengan nilai yang cocok. Early failure tidak mengklaim
recheck yang belum terjadi; error/current-run status tetap incomplete dan
semua gate ROM false.

Validasi owner awal: **16/16 tes fokus lolos**; replay teks lokal menghasilkan
laporan 119.737 byte, SHA-256
`9b39763c7a829a0059172db83ad5a315c4a5dc0f9d645ab618030f5fb75dffb4`.
Full suite workspace saat review awal: **393 tes, 386 pass, nol fail, tujuh
skip**. Run terakhir mengambil tambahan tes namespace yang sedang dikerjakan
owner paralel: **406 tes, 394 pass, lima fail, tujuh skip**. Kelima kegagalan ada
di `tests/relocated-namespace-audit.test.mjs` (pin fixture, `RomTree` belum
terdefinisi, dua ekspektasi SKU, serta workflow yang belum tersedia); tidak ada
file owner tersebut diubah oleh task ini. Parent perlu mengulangi suite setelah
snapshot semua owner stabil. Tidak ada strict secilc atau inspeksi ROM/image
lokal. Workflow baru belum dipublish/didispatch owner.

Koreksi guard/integrity menambah empat tes sumber: spawn CLI dengan invalid
host/fresh cwd dan instrumentasi larangan mutation/tool, fresh-output/symlink/
ukuran, penolakan output teks arbitrer/reused, serta failure-path rehash cache
dengan fixture teks kecil. **20/20 tes fokus lolos** pada koreksi ini; full suite
snapshot akhir **415 tes, 407 pass, nol fail, delapan skip**. Replay baru menulis
direktori temporary unik `vayu-policy-domain-adaptation-nVuL80` dan menghasilkan
ukuran/hash laporan yang sama seperti hasil awal. Tidak ada policy/ROM binary
yang dikompilasi atau dijalankan oleh tes tersebut.

Reproduksi teks lokal yang sama:

```sh
node scripts/policy-domain-adaptation.mjs --text-only \
  --policy-root /data/data/com.termux/files/usr/tmp/opencode/vayu-policy-inputs-47886464839 \
  --platform-report /data/data/com.termux/files/usr/tmp/opencode/vayu-reports-47886464839/platform-policy.json \
  --candidate-report /data/data/com.termux/files/usr/tmp/opencode/vayu-reports-47925278802/policy-candidate.json \
  --audit-report /data/data/com.termux/files/usr/tmp/opencode/vayu-reports-48029499436/policy-service-audit.json
```

Command mencetak direktori temporary report baru yang unik; tidak menimpa hasil
historis.

Run awal [48064488738](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48064488738)
pada commit `ae78386360b6a9e94e1d57a70e5945632681d002` gagal sebelum restore
cache/inspeksi ROM dan 19 kontrol native. Shared suite menghasilkan 402 tes:
395 pass, satu fail, enam skip. Tes output text-only menerima ENOENT karena
validasi mengakses root temporary Termux yang tidak ada di Ubuntu sebelum
menolak path output arbitrer. Log job `147470817068` SHA-256
`288ad15e316510dce7a28037d0d470d73273af28e4b12d072d0ea2229e59015a`
telah dibaca; artifact laporan tidak dibuat. Koreksi parent memvalidasi path
terlebih dahulu dan menguji root yang tidak tersedia. Batas output tetap sama;
native controls dan migrasi tetap belum terbukti.

`strictCandidateEligibility`, `assemblyEligible`, `readyToPackage`, `readyToFlash`,
`safeBootPathValidated`, `devicePolicyLoaded`, `policyLoadValidated`,
`serviceFunctionValidated`, `runtimeValidated` dan `deviceBootTested` tetap
**false**. Sukses stock contract/kontrol hanyalah hasil compile, bukan proof
migrasi executable, fungsi layanan atau boot. Tidak ada partisi, driver, init,
mode SELinux atau data HP ditulis/dijalankan/diubah.
