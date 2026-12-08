# Kandidat integritas AVB offline — DO NOT FLASH

Status: run `48029508314` membuat dan memverifikasi **hanya** subset AVB boot/DTBO
offline. Ini bukan rantai AVB ROM lengkap atau bukti trust perangkat. Parent
sesi kelanjutan satu-satunya penerbit/dispatcher. Seluruh gate trust perangkat, rollback, `avbReady`, paket, flash dan
boot tetap false. Custom signing ini hanya memeriksa integritas offline.
Bootloader perangkat yang dilaporkan locked belum memiliki kepercayaan yang
terbukti terhadap key eksperimen; tidak ada private key Xiaomi yang tersedia
atau dicari. Tidak ada bypass pada builder installer.

## Dua mode yang berbeda

[Workflow avb-candidate.yml](../.github/workflows/avb-candidate.yml) menerima
`mode=complete` atau `mode=boot-only`. Default `complete` berhenti dengan laporan
input yang hilang bila persyaratan belum lengkap. `boot-only` merupakan opsi
diagnostik eksplisit yang dapat dipilih parent untuk pekerjaan berguna saat
image logical belum lengkap.

| Mode | Input dan output |
| --- | --- |
| `boot-only` | Boot kandidat run `48000222985`, DTBO stock vayu dan laporan kontrol stock. Membuat salinan `boot.img`, `dtbo.img`, serta `vbmeta.img` dengan dua descriptor hash. Tidak membuat `vbmeta_system` atau descriptor logical |
| `complete` | Exact lima image `system/system_ext/product/vendor/odm` beserta ukuran/reserve akhir eksplisit. Membuat hashtree SHA-256 untuk kelimanya, hash boot/DTBO, `vbmeta_system` bertanda tangan child, dan `vbmeta` root yang mengikat seluruh byte key child pada rollback location 2 |

Run partisi `48017428758` menyiapkan empat image `system/vendor/product/odm`.
`product_services` donor terbukti tidak ada (0 node/file/byte), sehingga tidak
dapat menjadi sumber `system_ext`. Builder relokasi 586 provider privat kini
direview sebagai opsi provisional; run `48037592728` belum memiliki hasil saat
catatan dispatch dibuat. Field `partitionSizeBytes`,
`avbReserveBytes` masih null dan `partitionSizeFinalized=false`. Pembulatan
`allocationBytes` ke 1 MiB hanya batas kapasitas, bukan reserve AVB. Kontrak ini
**memblokir complete mode sebelum key dibuat**. Tidak ada image kosong pengganti,
hash report buatan, atau pemakaian stock system_ext Android 11 secara diam-diam.

## Provenance dan kontrak alokasi

[`build-avb-candidate.mjs`](../scripts/build-avb-candidate.mjs) mengharuskan
GitHub-hosted Linux pada `lyanteo/vayu-miui-a10`. Eksekusi lokal, Android dan
self-hosted ditolak sebelum membuat direktori input/output. Tidak memerlukan
root, mount image, init, updater, ROM executable, atau akses partisi HP.

Source AOSP avbtool sama dengan audit signature: revision
`386fb90492db3bd6bc484a579bcde5b43a2a0292`, SHA-256
`1f1fddd2764eba76dc659415406062251edcf2eb6b4e83b0f01d0224cd631281`.
Script mematok byte laporan boot `48000222985`, layout `47996562939`, dan
signature `48011532177` dengan SHA-256 yang sudah tersedia; pin lengkap ada pada
`CANDIDATE_PINS`. Pasangan ROM tetap raphael QFKMIXM/vayu RJUMIXM. Cache ZIP vayu
harus cocok MD5 dan SHA-256, lalu seluruh empat image kontrol stock dicocokkan
terhadap layout dan laporan signature. Boot kandidat juga wajib cocok ukuran,
hash, payload extent, laporan mkbootimg dan gate tertutupnya.

Untuk complete mode parent memasok `partition_run` dan
`partition_report_sha256` hasil review run nyata. Workflow membaca artifact
`vayu-a10-partition-assembly-reports` dan
`vayu-a10-partition-components-not-flashable` ke direktori input yang sama.
`partition-assembly.json` dan `partition-manifest.json` harus masing-masing
memiliki SHA-256 pin yang sama, sehingga seluruh byte kedua JSON harus identik.
Laporan memuat `schema:1`, run yang sama, source base/donor tetap,
`sourceCachesAndArtifactsUnchanged:true`, serta seluruh gate AVB/package/device
false. `images` harus tepat lima nama logical tanpa duplikat; tiap entry wajib:

| Field | Nilai wajib |
| --- | --- |
| `name` | Salah satu dari lima nama logical, tepat sekali |
| `bytes` | Integer ukuran image sumber hasil pengukuran |
| `sha256` | SHA-256 image sumber hasil review |
| `partitionSizeBytes` | Integer ukuran partisi akhir, kelipatan 4096 |
| `avbReserveBytes` | Integer `partitionSizeBytes` dikurangi extent payload yang dipertahankan |
| `partitionSizeFinalized` | `true`; memfinalkan ukuran byte, bukan kompatibilitas ROM |
| `avbReady` | `false` |

Source image harus raw ext4 4096-byte blocks, file regular independen, bebas
symlink/hardlink, dengan ukuran/hash persis entry laporan. Ukuran akhir minimal
sebesar image sumber. Jumlah lima ukuran akhir dibatasi **9.122.611.200 byte**;
4 MiB reserve metadata super tetap dipertahankan. Ukuran boot/DTBO 128/32 MiB,
kedua vbmeta 128 KiB. Ini batas byte, bukan validasi liblp atau mount final.

## Transformasi salinan dan pemeriksaan integritas

Setiap output berasal dari copy independen, bukan hardlink/cache sumber.
Footers dan metadata lama diperiksa bounds/versinya sebelum dibuang dari copy.
Untuk ext4, seluruh extent filesystem wajib termasuk payload yang dipertahankan;
tail nonzero yang tidak dikenali ditolak. Boot diagnostik memakai payload
44.720.128 byte yang sudah direview; padding sisanya harus nol. DTBO memakai
extent original yang ditunjuk footer stock. Tidak ada filesystem shrink.

Ukuran payload diperiksa terhadap `avbtool --calc_max_image_size` untuk ukuran
partisi final. Prefix payload sebelum/sesudah operasi harus SHA-256 identik.
Seluruh byte filesystem, termasuk inode, owner/mode, xattr dan timestamp,
tercakup perbandingan tersebut; image tidak dimount. `e2fsck -f -n` wajib lolos
untuk kelima output ext4. Metadata/tail AVB ditulis di luar prefix itu.

Dua key RSA2048 independen dibuat sementara di `$RUNNER_TEMP`, mode direktori
700/file private 600. Tidak ada key tetap di source, log, laporan, atau artifact.
Laporan hanya memuat SHA-256 key publik; key publik juga secara alami embedded
dalam metadata bertanda tangan. Seluruh key dan scratch file dihapus sebelum
manifest keberhasilan ditulis. Kegagalan menghapus private work membatalkan
publikasi image. Run berbeda menghasilkan key/salt berbeda; output tidak
dijanjikan reproducible antar-run dan key tidak dipertahankan untuk signing ulang.

Semua vbmeta memakai `SHA256_RSA2048`, rollback index diagnostik 0, flags **0**.
Tidak memakai `AVB_DISABLE_VERIFICATION`, `HASHTREE_DISABLED`, `--no_hashtree`,
persistent digest atau accept-zeroed-hashtree. Hashtree lengkap dibuat dengan
SHA-256 dan block 4096. **FEC tidak dibuat** pada kandidat diagnostik ini;
itu pilihan redundansi/error-correction terpisah, bukan penonaktifan verifikasi
hash/hashtree. Kesetaraan parameter/error recovery dengan stock belum divalidasi.

Root memuat hash boot/DTBO dan hashtree vendor/odm; child memuat hashtree
system/system_ext/product. Selain kedua vbmeta, footer setiap image juga
ditandatangani oleh keluarga key yang tepat. AOSP `verify_image --key` dijalankan
untuk setiap output; root dan child diverifikasi terpisah agar key root tidak
keliru dipaksakan pada child. Binding child memakai seluruh byte AVB public key,
signature kedua sisi, dan location 2, bukan fingerprint saja.

Setiap signed blob menjalani lima kontrol metadata/digest/signature/key/offset
dari adapter AOSP audit sebelumnya. Setiap payload dikorupsi pada copy lalu
harus ditolak oleh AOSP; setiap hashtree juga dikorupsi dan ditolak. Byte asli
dikembalikan, output diverifikasi ulang dan prefix dibandingkan lagi. Key root
yang salah harus ditolak. Kontrol stock mengulang dua signature vayu, exact
binding child, dua hash boot/DTBO beserta corruption controls-nya. Kontrol stock
ini tidak mengklaim seluruh hashtree stock telah dicek.

## Artifact, pengujian dan handoff

Artifact kecil `vayu-a10-avb-candidate-reports` berisi `avb-candidate.json`,
`summary.md`, `synthetic-selftest.json`, dan `synthetic-selftest-summary.md`. Artifact besar terpisah
`vayu-a10-avb-<mode>-NOT-FLASHABLE` hanya berisi image dan
`avb-candidate-manifest.json` setelah semua kontrol/cleanup lolos. Tidak ada
installer atau key. Download ke HP hanya laporan kecil.

Workflow menjalankan `node --test tests/*.test.mjs` dengan reference verifier
wajib, lalu `node scripts/build-avb-candidate.mjs self-test`. Self-test membuat
fixture kecil di hosted Linux untuk sembilan signed blobs, tujuh payload, lima
hashtree, signature/key controls dan exact chain. Fixture/keys dihapus; hasilnya
berlabel synthetic dan tidak menggantikan image ROM yang hilang.

Self-test menulis JSON dan summary berstatus `running/passed=false` sebelum
membuat workspace/key, lalu memperbaruinya setelah kegagalan/keberhasilan dan
cleanup. Kegagalan workspace, verifier, kontrol korupsi atau cleanup tetap
menghasilkan laporan dan exit gagal. Kegagalan cleanup tidak boleh menghasilkan
`passed=true`. Artifact laporan memakai `if: always()`; summary sintetis tersedia
meskipun proses belum mencapai validasi input ROM.

Laporan diagnosis dibatasi 32 KiB dan hanya memuat fase, nama image/kontrol,
expected/observed rejection code, exit status, kategori signal/error, jumlah
byte output dan template pesan AOSP yang diizinkan. Raw stdout/stderr, argv,
`Error.message`, path privat, serta data key tidak disalin. Untuk kontrol
payload/hashtree, exit **1**, pesan mismatch untuk **image yang sama**, pesan
`Error verifying descriptor.`, dan verifikasi signature positif wajib ada.
Kontrol hash, root hashtree, data hashtree, dan expected key memiliki kategori
berbeda. Exit 0, crash/signal, timeout, tool hilang, traceback, usage error,
output berlebih atau penolakan generik tidak dianggap bukti integritas negatif.
Byte yang dikorupsi selalu dipulihkan dan dibaca ulang sebelum outcome kontrol
dikembalikan; kegagalan kontrol tetap membatalkan run.

Run `48016474027` melaporkan `Corruption control did not produce an integrity
rejection`, tanpa stdout/stderr kontrol dan tanpa artifact karena reporter lama
hanya menulis sesudah sukses. Source avbtool yang dipin menunjukkan hash
payload ditolak dengan `sha256 digest of <image> does not match digest in
descriptor`. Regex lama hanya mencari `does not match descriptor`, sehingga
tidak mengenali penolakan hash yang benar. Kontrol pertama yang dijalankan
adalah payload `boot`; perbedaan template ini menjelaskan jalur kegagalan,
tetapi log lama tidak cukup untuk membuktikan teks output proses yang tidak
direkam. Classifier baru mencocokkan template AOSP lengkap beserta syarat
exit/signature/target di atas; tidak melewati kontrol untuk memaksa sukses.

### Retry boot-only `48029508314`

Retry [48029508314](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48029508314)
berhasil membangun output diagnostik boot-only dari boot candidate terpin,
DTBO stock dan cache vayu terverifikasi. Self-test sintetis menghasilkan 9
signed metadata blobs, 45 kontrol signature ditolak, 7 kontrol payload dan
5 kontrol hashtree dengan byte dipulihkan, serta salah-key ditolak; file/key
sintetis dibersihkan. Image output (`boot`, `dtbo`, `vbmeta`) dan manifest hanya
tersedia pada artifact GitHub `vayu-a10-avb-boot-only-NOT-FLASHABLE`;
tidak diunduh ke HP. Prefix payload terjaga dan sumber tidak berubah.

Mode tersebut sengaja melaporkan lima logical image hilang, tidak membangun
`vbmeta_system`/chain logical atau hashtree system. Key eksperimen tidak
dipercaya perangkat; rollback index 0 hanya diagnostik, state rollback dan
trust Xiaomi tidak diketahui. `avbReady`, `readyToPackage`, `readyToFlash`,
safe boot dan uji perangkat tetap false. Run sukses hanya menyatakan kontrol
integritas subset offline selesai; jangan gunakan untuk boot/flash.

Tes lokal pada [`avb-candidate.test.mjs`](../tests/avb-candidate.test.mjs)
memeriksa guard runner, kontrak empat image yang harus blocked, provenance,
alokasi/reserve, path confinement, footer bounds, pelestarian prefix dan penolakan
flag/key/descriptor yang salah. Tidak membuat key kandidat pada HP. Hasil nyata
boot-only tercatat pada run `48029508314`; complete chain tetap blocked sampai
lima image logical dan alokasi final tervalidasi. Seluruh shared plan, assembly,
handoff dan file worker partisi tidak
diubah oleh task ini.

Validasi persiapan: suite penuh **178/178 lolos, nol skip**, termasuk sepuluh
tes kandidat serta verifier AOSP/OpenSSL dari audit sebelumnya. Pin tiga laporan
nyata yang tersedia diterima tanpa mengunduh image. Pemeriksaan CLI AOSP
menegaskan opsi command yang dipakai tersedia. Hasil 178 tes ini berasal dari
persiapan sebelum run `48016474027`; keberhasilan generation sintetis dan
pengolahan image kandidat nyata belum tersedia. Retry tetap menunggu Actions.
Tidak ada key eksperimen baru dibuat di HP. Tes regresi tambahan memakai output
proses tiruan dan byte fixture kecil untuk wording AOSP, target/jenis mismatch,
crash/timeout, pemulihan byte, report gagal, redaksi dan cleanup tanpa generation.

Validasi perbaikan setelah kegagalan tersebut: **17/17 tes kandidat** dan suite
penuh **222/222 lolos, nol skip**, dengan verifier signature AOSP/OpenSSL wajib.
Checksum source pinned serta keempat template penolakan dan pesan signature
positif diperiksa dari source asli. YAML diuji untuk memastikan self-test tetap
memblokir job dan kedua file laporan sintetis masuk upload/step summary saat
gagal. Validasi kode ini dilanjutkan oleh retry `48029508314` yang lolos self-test
dan membangun subset boot-only di runner; bukan ROM lengkap atau flashable image.
