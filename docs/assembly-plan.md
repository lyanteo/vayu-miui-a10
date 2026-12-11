# Rancangan paket MIUI Android 10 untuk vayu

## Hasil audio/APEX dan successor aktif d9c970

Commit source `0e49173a382cba726025bef2306424e3dfadec55`; laporan audio/APEX yang benar-benar selesai:

| Run | Hasil report yang diverifikasi | Batas bukti |
| --- | --- | --- |
| [Audio 48714527205](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48714527205) | success; `audio-contract-candidates-collected-runtime-unproved`. Errors0: []. Omissions0; donor:12ELF/10text/1unresolved; base:9ELF/5text/0unresolved; unresolved observations1; input16, unchanged=true. Report1250194byte SHA-256 `050f9195265c9f451c82ed161310d18ca5a2fd3c9f6ca3699811c23929d5140f`. | Observasi statis sesuai report; pemilihan factory/config, provider transitif, namespace, IPC dan hardware belum terbukti. |
| [APEX 48715117586](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48715117586) | failure; `blocked-source-probe-incomplete`. Errors1: "Source HTTP failure: 503 (attempt 3/3)". Kontrol report0, passed0; source menyiapkan23kontrol. Projection=false, build=false, harness=false; input11, unchanged=true. Report2786byte SHA-256 `c3036aca484e0c684fbd4a4f53d5eb43bf289b34f80383f4b1de446bc1a055c6`. | Report tidak menyatakan eksekusi harness. Jumlah kontrol, projection dan build di kolom hasil mengikuti report; tidak ada klaim bahwa seluruh kontrol atau build berhasil. Mount/first-stage/ROM/boot belum terbukti. |

Kedua report/summary/completion cocok dengan assessment dan anggota ZIP kecil yang diikat digest GitHub; observer/inspection/receipt cocok pada run, workflow, commit dan attempt. Journal dua send, rekonstruksi journal sebelum recovery dan review recovery mengikat masing-masing satu dispatch. Listing GitHub lengkap yang diperiksa helper successor mengidentifikasi tepat satu run attempt1 per workflow pada commit ini. Check 2026-12-11T04:55:41.727Z: HEAD cocok dan nol run aktif.

Snapshot `vayu-reviewed-d9cace-hUCSLf`: **1302 tes / 1288 pass / 0 fail / 14 skip**, Python **14/14**; 387record/13file. Manifest `c49d7135891ea7af088049de9d8239a45d63944dddd8fc77030b27090de2f55f`; log `43d827c50c6da123d6a23055c5076f1a57e87614adfc974af6812ecbf5e5b814`. Suite tersimpan dipakai ulang sebagai bukti; tidak ada suite/dispatch baru untuk metadata ini. ROM/image/inventaris native penuh tetap GitHub.

Ashmem C2 R3: **APPROVE exact SOURCE delta only**, review `d0c5f3cd6c900596e87e40d4ed6f6393bba8ee432ef8b4be333c078d84ffc9e5`. Persetujuan dua-file first-root-failure persistence menggantikan status review C2 lama dalam fakta saat ini; full integration, production pin, hosted, native/ROM tetap **HOLD**, tanpa aktivasi. Review lama dan kegagalan historis tetap dipreservasi.

Gate paket/flash/deviceboot tetap **false**; historical neverallow **5350/16/8** belum terselesaikan. Tidak ada bukti boot/hardware. [Ledger hasil](integration-results-audio-apex-d9cace.json) mengikat bukti lengkap; stock48694509159 tidak diulang. Tidak ada operasi partisi, format/erase, reboot, driver, initROM, dekripsi data atau perubahan SELinux HP.

Integrator aktif `ses_d9c970c32ffe7zJVKwJ3OxJP2G`, evidence/source historis `ses_d9cace177ffelr9UBQyVUr4YEP`. Parent `ses_d9cace177ffelr9UBQyVUr4YEP` telah retired dan harus tetap berhenti; jangan diresume. Registry continuity menetapkan ownership aktif. Preservasi handoff parent: vayu-adoption-d9c970/preservation.json.

## Catatan historis sebelum metadata hasil ini


## Checkpoint R1 2062bfe, penerus d9cace

R1 terbit pada `2062bfe1febef07412c407bc4c6b4c363d70663d`; 26 file/386 record snapshot
`6ecDsL` lulus **1.283 tes / 1.269 pass / 0 fail / 14 skip** dan Python restore
**14/14**. Manifest SHA-256
`e582a7c8a7e92afc15bc0e07ca55d76bbcad5ebc66fe634f9feb661b5a29253a`;
log suite `1d0d3fd1593c8946bc2f01019147b61f40670d1ac9e6182bb5c2baa55964bcaf`.
Receipt, publikasi, empat dispatch tunggal attempt 1 dan penerapan lokal selesai;
snapshot/receipt immutable serta suite tidak diulang. Audio dan ashmem C2 tidak masuk R1.

| Run R1 | Hasil aktual | Batas hasil |
| --- | --- | --- |
| [Stock 48694509159](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48694509159) | Sukses offline: arsip 4.886.405.744 byte MD5/SHA-256 cocok; 91 inventory entries lengkap. Native liblp membaca dua geometry copy dan delapan metadata copy, empat kontrol korupsi lolos; source/arsip/member utuh. Report 28.246 byte SHA-256 `6bdfd403ecd1a07f0c0cf68b33b774c63b34bcc514c8f7c020e2a78aa2c1c7a1`. | Geometry arsip: metadata64KiB/2slot/block4096, raw super9.126.805.504byte. Empat komponen boot/DTBO/vbmeta cocok dengan hash OTA, tetapi selectedRecoveryOtaGeometryLinked, stockMetadataGeometryKnown, hardwareGeometryValidated dan finalPartitionAllocationValidated tetap false. Tidak ada partisi HP dibaca/ditulis. |
| [First-stage 48694513495](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48694513495) | Sukses pemeriksaan offline; CPIO/metadata, source contract, input rehash dan cleanup lolos. Report 49.141 byte SHA-256 `ab155488dff06912d558310ea475b86df62c036e017a24c4d55d2c77216ea98a`. | `candidateContractSatisfied=false`; DT/fstab/Xiaomi, tmpfs /apex, handoff, permissive/plaintext boot belum terbukti. Tidak ada koreksi kandidat, init atau mount Android dijalankan. |
| [Policy 48694518525](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48694518525) | Sukses 19 kontrol strict dan evidence enam partisi; empat cache utuh. Report 301.065 byte SHA-256 `f5ace698895c5566460bbe345ada938311f31856fa10a9a3a1411eabdfba5b61`. | Tetap `blocked-implementation-and-effective-obligations-review`. VPS belum teridentifikasi; perf Q/R/protokol, overlay migrasi dan policy load belum tervalidasi. Historical neverallow **5350/16/8** tetap unresolved. |
| [APEX 48694524136](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48694524136) | Failure `Source HTTP failure: 503`; 11 input tetap utuh. Report 2.772 byte SHA-256 `4e89d5279f4404eda2da151879ae1217b880b559f76519a9c1566a638c514022`. | Proyeksi/build/native belum berjalan; **0/23** kontrol. Source yang sama tidak diulang. Model mock tidak membuktikan perilaku mount kernel atau binary Xiaomi. |

Ledger hash/identitas: [integration-results-r1-2062bfe.json](integration-results-r1-2062bfe.json).
Audio Size mendapat PASS review sempit21/21, lalu review empat file menemukan
penolakan Fragment Size debugfs valid dan penerimaan trailing junk/newline.
Audio R1 tetap ditahan; koreksi R2 mendapat source review independen untuk
seleksi suite integrasi berikutnya. Hasil image/native baru belum ada. Ashmem root-budget R1
55/55 memperbaiki zero-budget, tetapi review baru menahan failed-root ledger dan
failed-child budget; R2 selesai73/73fokus tetapi review independen tetap HOLD: ledger kegagalan root pertama belum dipersistenkan. Pin/hosted ashmem HOLD.
APEX bounded-fetch33/33 fokus mendapat source review independen;
satu suite snapshot tepat dan review final masih wajib sebelum publikasi/dispatch. Preservasi worker
selesai sebelum penerus. GitHub 2026-12-11T04:20:49.490Z
HEAD2062bfe cocok dan nol run aktif; runstock tidak diulang.
ROM/image dan evidence native penuh tetap di GitHub. Seluruh gate paket/flash/boot
false; tidak ada operasi HP.

## Checkpoint historis sebelum R1

## Checkpoint successor d9da

HEAD `b2fad930b45b80fc51819bd6f181effc2c59bbe1` telah diverifikasi read-only dengan nol run aktif. Core enam run tidak diulang. Batch kandidat berikut masih menunggu review exact dan satu suite baru; helper belum dijalankan. Audio, stock-prerequisite, first-stage, policy dan APEX tetap bukti source/sintetis terbatas, bukan bukti native, ROM, boot atau hardware. Ashmem C2 dan generator init tidak dipilih. Gate `readyToPackage`, `readyToFlash` dan `deviceBootTested` tetap false.


Batch core terbit pada `b2fad930b45b80fc51819bd6f181effc2c59bbe1` dari snapshot
tepat `0pqgXE`: **1.196 tes / 1.185 pass / 0 fail / 11 skip**, Python restore
**14/14**, 367 record/20 file terpilih. Manifest SHA-256
`8c2032d95e15baa26e9a8b8435424e305ab9c32539ebb35bd38b77d57a8528a5`;
log suite `c91ab79a84714b2c97d3b506b1375c1ce559e43a584babc4ae0fcf534bed5b9e`.
Review pengambilalihan memisahkan sesi owner aktif dari sesi bukti historis;
source/manifest/suite tidak diubah atau diulang. Receipt, publikasi, enam dispatch
tunggal, discovery dan penerapan lokal 20 file sudah selesai.

| Run selesai pada commit core | Hasil aktual | Batas hasil |
| --- | --- | --- |
| [Stock 48671451052](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48671451052) | Failure prasyarat1196/1131pass/1fail/64skip pada tes pemeliharaan output vibrator: `hal-vibrator-adapter-contract.test.mjs:1500`. Log SHA-256 `82ae1fe78bd41d97a38766242545df15fdf25d265c55d6c3c8559997ddf6e4d4`. | Belum mengunduh arsip. Budget150menit/job240menit belum diuji pada transfer; autentikasi/inventaris/native reader tetap belum ada. Nomor inode historis pada accounting tes sedang diselidiki; assertion pelestarian file sebelumnya lolos. |
| [Power 48671458787](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48671458787) | Source/core host/generated AIDL dan compile/link kedua ABI lolos;999input utuh. Report249.389byte SHA-256 `c068421916015761781d781847dd23a292b06b8772b945b7071ac78e04e33937`. | Provider137/47, stock93/26, final138/48 dan strictstatic318/228 kewajiban ARM32/ARM64 tetap blocked. Report adalah proyeksi gagal bounded; detail7.494.633byte tetap di GitHub. Layanan/hardware tidak dijalankan. |
| [Routing 48671464978](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48671464978) | Empat teks kandidat dan20/20observasi fixture namespace sintetis lolos pada dua branch SKU/kedua ABI.13input,5fsck dan cleanup lolos. Report274.997byte SHA-256 `9963ef6bfc15f6587cb913ae86f04db459a466f2554697de9ee7324f479853f5`. | Workflow failure dan auditCompleted=false karena provider prerequisites empat branch/ABI belum selesai. Caller/rootHAL, SKU aktual, binding dan namespaceROM tetap belum terbukti; kandidat tidak dipasang ke image. |
| [VINTF Q0/reference 48671472402](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48671472402) |22unit asliQ perABI/profile dibangun;13kontrol publik dan33injected perABI/profile lolos.776input/source utuh. Report306.934byte SHA-256 `aec721869a203bafe73a8fd079a834fc0214daed882c1848d8b1f90c74fa2003`. | Baseline tetap730/711donor versus1333/1327rebuild,24/11nama hilang dan627tambahan/ABI. FlagSoong mengurangi rebuild menjadi735/727 dan tambahan29/27, tetapi nama hilang tetap24/11. Weak baseline9/1, reference9/0, donor9/0; compilerQ asli belum dipakai. Bukan drop-in atau izin patchAIDL. |
| [Audio contract 48671478644](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48671478644) | Cache donor/image dan13input utuh; failure collector karena `/default.prop` bertipe symlink. Report30.141byte SHA-256 `a262c1fee8a5ea2c7017599bfda0e44c48ceb163f91fae06872cb466e192a90f`. | Target symlink tidak tercatat, roles[]kosong; pengumpulan framework/provider/config belum lengkap. Koreksi klasifikasi properti opsional dan pelestarian partial evidence disiapkan terpisah. |
| [Init source 48671484301](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48671484301) | Sukses mengumpulkan506file/35tree,37sourceC++libinit,2proto dan143sourceaprotoc. Report2.638byte SHA-256 `17bb1b605f016448726be180d46dad1235223a2ff9218b0991cf94f7a64e6591`; manifestsource `0d21ba8945d1dba8f609b63f13a89cb8b077117f3f701417f7cc5b25a8ae95ee`. | Generator belum dibangun/dijalankan; pb.h/pb.cc belum dibuat; syntax/fullinit/policyload belum diuji. Tidak ada rebuild libselinux identik. |

Pemeriksaan GitHub10Desember23:33:58UTC mengikat HEAD tersebut dan nol run aktif.
Seluruh laporan diambil dari run yang sama dengan satu observer/run; ROM/image,
inventaris native penuh dan source tree lengkap tetap di GitHub. Ledger hasil
terbaru: [integration-results-core-b2fad93.json](integration-results-core-b2fad93.json).

First-stageR3 mendapat persetujuan source independen: F1/F2/F3 selesai,41/41fokus;
workflow memakai artifact historis gabungan dan jalur `profile/candidate/`.
Lima file policyR1/R2 juga approved source dengan42/42fokus; metadata capability
yang belum diamati tetap unknown. Hasil CPIO/image/strictcompiler baru untuk
keduanya masih memerlukan batch tepat dan runner. APEX probe merupakan kandidat
source terpisah yang belum direview/native; mock mount tidak membuktikan kernel.

Ashmem R1/R2 dan header per-variant disetujui untuk integrasi source dengan pin
produksi tetap blocked. C2 cleanup/completion tetap HOLD dan memblokir aktivasi
pin serta approval audit hosted; koreksi baru disiapkan di workcopy eksklusif.
Native47kontrol dan policy load belum terbukti. Historical neverallow
**5350/16/8** tetap unresolved. Gate paket/flash/deviceboot tetap false;
tidak ada operasi partisi, format/erase/reboot, driver, initROM, data atau SELinuxHP.

## Catatan sebelum batch core b2fad93

Batch routing/SELinux/Power/vibrator/VINTF sudah terbit pada
`e4c1b258b11a2e8cfa558125963697a3e465aba1`. Snapshot tepat `EMY6W1` memuat
356 record/31 file terpilih dan lulus **1.172 tes / 1.161 pass / 0 fail / 11 skip**,
serta Python restore **14/14**. Manifest SHA-256
`4a4988d705e3eb6909ce3dcda9abdbb3ea24308b3dbf4986b07e5640f12c162a`;
publikasi, lima dispatch tunggal dan penerapan source lokal sudah selesai.
Pemeriksaan GitHub 10 Desember 22:24 UTC mencocokkan HEAD tersebut dan nol run
aktif/antre/menunggu. Seluruh hasil berikut dibaca dari run yang sama.

| Run selesai | Hasil aktual | Batas hasil |
| --- | --- | --- |
| [SELinux projection 48621341494](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48621341494) | Sukses memproyeksikan evidence run48609271085: empat closure, 147 gap dan 5.482 detail unik, tanpa omission. JSON982.594 byte SHA-256 `508420b1cf342ea83fc391819bd28ca5a62576db1feb1ca1582096eede741eac`. | Tidak membangun ulang library. Original ARM64/ARM32 memiliki15/59 kewajiban; kontrol donor16/57. Kind/size/IFUNC/binding, init dan policy tetap belum terbukti. |
| [Power 48621350638](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48621350638) | Failure pada suite prasyarat1172/1109pass/1fail/62skip. Report SHA-256 `df859f95d07b967dac43dd7c4e6c9d6f93cb766998d52d0314a13492520364bf`. | Build/audit provider XML baru belum dimulai. |
| [Vibrator 48621361530](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48621361530) | Source/core host, compile/link Android dan generated AIDL kedua ABI serta input integrity lolos. Report54.707 byte SHA-256 `fcd55db82a2b945b56d5a2938e667a70327f878f3a6a5218409b6f6b6cb30b67`. | Failure audit metadata/provider: final143/48 kewajiban ARM32/ARM64; static267/175 dan generated270/178 terpisah. Stock29 kewajiban, nol missing named symbol. Layanan/hardware tidak dijalankan. |
| [Routing 48621368436](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48621368436) | Failure pada suite prasyarat yang sama; tidak ada artifact laporan routing. | Input scan dan fixture routing baru belum berjalan. |
| [VINTF Q0/reference 48621376076](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48621376076) | Failure pada suite prasyarat yang sama. Identitas importer terpilih lolos; report SHA-256 `f33e16e6242326d43e3060fd22522264e175f097be4666528a50f9c1f61cfcf0`. | Cache restore/build belum berjalan; Q0 dan reference-profile belum dibangun. Manifest cache absent tidak membuktikan mutasi input. |
| [Stock 48613111722](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48613111722) | Failure transfer90menit:235request,0retry,3.909.091.328byte committed dari4.886.405.744. Report12.136 byte SHA-256 `f2369774e2f2b741a3577e0e9fdf2b9791e1523c0803548f7cfb297d336c81aa`. | Arsip parsial belum autentik; inventaris/candidate/native liblp belum berjalan. Watcher putus koneksi dipertahankan; laporan dipulihkan tanpa run/watcher baru. |

Ketiga kegagalan suite berasal dari tes penolakan lokal
`tests/hal-power-adapter-collector.test.mjs:198` yang mewarisi environment hosted.
Guard produksi tetap menolak work directory palsu, tetapi tes mengharapkan pesan
penolakan runner lokal. Koreksi dibatasi isolasi environment tes; provider/guard
produksi tetap wajib. Rincian hasil terikat hash disiapkan dalam ledger terbaru.

Batch fstab/init sebelumnya `81e6964` lulus1138/1128/0/10 dan Python14/14.
Fstab48617029200 lolos7/7 kontrol parser sintetis dengan50input dan18input privat
utuh. Init48617039326 melengkapi8window/2439kata, termasuk callback dan cleanup
RET0x24210. Ledger reader berikut memuat79call/51store/20binding; pelestarian
bersyarat hanya sampai reload0x72750, bukan keseluruhan fungsi. Provider, ABI,
alias/capture/spill, first-stage, permissive dan boot belum terbukti.

Lima kandidat tambahan (ashmem, first-stage, audio, domain policy dan source init)
telah dipreservasi dan direview independen. Audio dan collector source init lolos
review source. Review khusus ashmem meminta koreksi request versi lokal dan tes
transisi pin; pin/native tetap diblokir. Review domain policy meminta pembatasan
baca legacy setelah klasifikasi symlink dan penolakan error xattr exit-zero.
Review first-stage meminta
integritas kandidat pada jalur gagal dan dependensi transitif yang lengkap.
Source Q menyiapkan namespace sebelum RC, sehingga koreksi `/apex` melalui RC
saja terlalu terlambat pada jalur pinned itu; tidak ada patch kandidat dipilih.
Semua gate paket/flash/deviceboot false; neverallow5350/16/8 belum selesai.
Tidak ada operasi HP dan ROM/image/inventaris penuh tetap di GitHub Actions.

Seleksi batch core berikut mencakup15file kandidat: tes prasyarat1, budget stock4,
audio4 dan collector source init6, ditambah metadata integrator. Budget stock
150menit/job240menit diproyeksikan dari112,501menit pada laju run lama; keberhasilan
transfer/native tetap bersyarat. Koreksi tes lolos reproduksi hosted8/8; stock50/50,
audio14tes+6probe dan init10tes+5kontrol independen. Satu suite penuh tepat dan
review metadata tetap menjadi syarat snapshot ini. Ashmem, domain policy dan
first-stage dikerjakan terpisah dan tidak termasuk batch core. Workflow terpilih:
stock, Power, routing, Q0/reference, audio-contract dan init-source; SELinux maupun
vibrator tidak dibangun ulang. Rincian bukti ada pada
[ledger 11 Desember](integration-results-20261211.json).

## Checkpoint sebelumnya

Instruksi pengguna **“jalankan semua”** dilanjutkan melalui delapan workcopy
eksklusif; 360 file live dipreservasi. Source `db8d4ab` dan metadata hasil
`1b1021aba26996f45720fcf61359501491ae936d` tetap terpisah dari draft worker. Run geometri stock
[48613111722](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48613111722) dikirim sekali pada source yang sudah direview dan
lulus suite1134/1124/0/10 serta Python14/14, memakai SHA-256 arsip observasi lama
`b791ff88f16dd3731717701728ffc54555cecd81a3b9e5c45e14c422c8b5010b`. Hasil geometri baru masih menunggu;
arsip besar tetap di runner. Permintaan awal HTTP422 tidak membentuk run dan
dipreservasi sebelum satu permintaan berisi JSON yang diterima.

Log fstab48537844553 yang kini dipulihkan mengikat marker final-pair dan diagnostic
kegagalan: harness/parser benar-benar berjalan, tiga kontrol diterima, lalu
`missing-fs-manager-column process metadata/stderr differs`.
Log521.415byte SHA-256`067e7b8e798b4d833ae23368e16e19b95184e6e9c565b92b655ef0ca95378112`.
Raw hasil fixture gagal tidak dipublikasikan. Dari source asli yang diautentikasi,
adapter `LERROR std::cerr` tidak menambahkan newline yang diwajibkan fixture;
koreksi adapter dan regression lima file lulus40/40 fokus, belum hasil native baru.
Pin/parser/harness/compilerflags/seccomp/expectedfixture dan final-pair tetap.

Follow-up init empat file menyiapkan dua window tambahan: callback
`0x752c4..0x75364` (40 kata) dan cleanup `0x24210..0x24214` (satu kata).
Enam window lama dan tujuh helper tetap dipertahankan; fokus21/21 lolos. Belum ada
41 kata aktual baru yang dikumpulkan, atau proof argv/lifetime/reachability/
dispatch/permissive yang naik. Batch 9 source file beserta metadata
sudah disetujui review independen; satu suite snapshot tepat masih wajib, lalu satu dispatch per
workflow terkait. Worker lain tetap terpisah sampai source masing-masing diterima.

Seluruh gate paket/flash/device boot tetap false; policy load dan neverallow
5350/16/8 belum selesai. Tidak ada operasi pada HP.

## Hasil SELinux yang sudah selesai dan catatan sebelumnya

Run [SELinux 48609271085](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48609271085) pada
source `db8d4ab05b393230fbdeae73fd7c840baed4c10a` telah selesai. **Kompilasi dan link libselinux selesai
untuk ARM32 dan ARM64, masing-masing varian original dan patched: 44 unit/varian,
176/176 unit, empat library.** Seluruh trace link memakai donor yang dipilih;
SONAME, DT_NEEDED dan export cocok dengan donor, serta pasangan original/patched
cocok pada kedua ABI. Koreksi include PCRE dan macro Android melewati blocker lama.

Workflow tetap **failure** dengan status `complete-q-libselinux-lane-blocked`.
Pemeriksaan provider/transitif mencatat **15 kewajiban ARM64 dan 59 ARM32 per
varian**; kontrol donor sendiri 16/57. Ini kewajiban bukti tipe/ukuran data,
IFUNC/binding dan ELF yang belum selesai, bukan hitungan kegagalan runtime atau
simbol hilang. Proyeksi kecil dibatasi 32 gap; rincian alasan ARM32 belum lengkap.
Delapan probe syntax init gagal pada `fs_avb/fs_avb.h` dan generated header
`system/core/init/subcontext.pb.h`; full init belum dibangun.

Seluruh **1.254 input tercatat utuh**, 176 object nonempty dan 176 depfile tercatat.
Report 119.462 byte SHA-256 `a840c4bedec6dc62d3d80c6e9f1863b7f86076d42ad104dc442064c62d4a86df`;
completion record mengikat manifest SHA-256 `743ab2afe87e46bc036618c5853473ea62ad1de8aca1b707fac89d89878fc763`.
Ikatan report/summary dan identitas empat library telah dicocokkan dengan manifest;
seluruh pohon output tidak diunduh atau diverifikasi ulang lokal. Artifact evidence
[16434597392](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48609271085/artifacts/16434597392)
menyimpan library dan bukti lengkap di GitHub. Unduhan HP hanya ZIP laporan kecil
145.938 byte; image/ROM dan arsip evidence penuh tidak diunduh.

Snapshot tepat `aJvYI3`: **1.134 tes / 1.124 pass / 0 fail / 10 skip**,
Python **14/14**, 349 record cocok. Source identik dengan suite tersebut; pencatatan
hasil ini hanya metadata, tanpa suite atau dispatch ulang. GitHub 2026-12-10T17:56:58.204Z
mencatat nol run aktif/antre. Fstab48537844553 tidak diulang dan sebab spesifiknya
tetap belum terverifikasi. Policy load, neverallow **5350/16/8**, VINTF/HAL dan
boot belum selesai; seluruh gate paket/flash/device boot tetap false. Tidak ada
ELF Android, init atau policy dijalankan, dan tidak ada operasi pada HP.

## Catatan historis sebelum hasil run 48609271085

Run [SELinux 48581520071](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48581520071)
pada source `5e820592bfc4e150a936ec83f268060e43283956` selesai **failure**.
Suite snapshot tepat sebelumnya **1.132 tes / 1.122 pass / 0 fail / 10 skip**,
Python14/14, 349 record tetap cocok. Prefix NDK pertama kini terlewati;
manifest output mencatat **42 object / 41 nonempty dan 42 depfile ARM64 original**,
tanpa compile-evidence varian lengkap atau library. Seluruh **1.096 input utuh**.
Report SHA-256 `b38b2a522767d2076a5daf35a8ed4fd4cb43edc9a1dbe8d0ef5d1011f0b9d8aa`.

Empat member kecil diambil melalui HTTP range, total57.761 byte, tanpa full
archive. Depfile `label_file.c` menolak include relatif PCRE asli
`pcreQ/include/../dist2/src/pcre2.h.generic`; wrapper/target ada di tree pinned.
Log `load_policy.c` terpisah mencatat `strverscmp` undeclared pada cabang
`#ifndef ANDROID`. Koreksi berikut dibatasi pada relasi wrapper/target PCRE
yang terautentikasi dan flag global Soong Q `-DANDROID` yang dibuktikan dari
revision `8fa121dc8905d109dc9461c7810c8d70449132f8`, `cc/config/global.go:27`,
SHA-256 `c035c3dc82cb0a6a61e29bea926e96525ecff75bf972c8fa36208c42c0cf4fdf`. Tidak ada
demotion implicit declaration, penggantian provider atau patch isi source pinned.
Review, satu suite snapshot baru dan satu run baru masih diperlukan.
Policy load, historical neverallow **5350/16/8**, VINTF/HAL dan seluruh gate
paket/flash/boot tetap false. Tidak ada operasi HP.

Publikasi terakhir `7bd76cd5d08799a5c10d7394ebc3c373ef6810ef` memuat 349 record;
snapshot tepat lulus **1.131 tes: 1.121 pass, nol fail, sepuluh skip**,
serta Python **14/14**. Kedua run hanya didispatch sekali:

- [SELinux 48537851879](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48537851879)
  berhasil melewati ownership staging objek pertama ARM64, lalu berhenti pada
  `Noncanonical consumed header path`. Objek compiler terbentuk tetapi nol unit
  diterima setelah pemeriksaan depfile, library belum terbentuk, 890 input utuh.
  Report SHA-256 `bc577a160b2fe78178adfdd32d1797ae910e0a98f71a8e29a0a992022f41fd8f`.
- [Fstab 48537844553](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48537844553)
  gagal di tahap audit native. Hanya notice kecil tersedia; sebab spesifik dan
  hasil parser native belum terverifikasi. Run ini tidak diulang.

Pemeriksaan GitHub 10 Desember 2026 pukul 13:05 UTC: HEAD tetap cocok dan
tidak ada run aktif/antre. Depfile aktual membuktikan prefix NDK
`toolchains/llvm/prebuilt/linux-x86_64/bin/../sysroot/`. Koreksi menerima tepat
prefix itu di root NDK pinned dengan suffix canonical; alias lain tetap ditolak,
byte provider tetap diperiksa. Fokus lokal **85 tes: 83 pass, nol fail, dua skip**.
Review/freeze dan suite snapshot baru diperlukan sebelum satu retry SELinux.
Belum ada hasil native untuk koreksi path ini. Policy load, neverallow
**5.350/16/8**, VINTF/HAL dan boot masih belum selesai; seluruh gate tetap false.

Hasil terakhir pada source `887b36010a65e5fd8d9f31732cd2e6f2c6726d89`:
snapshot 349 file/15 perubahan lulus **1.111 tes: 1.101 pass, nol fail,
sepuluh skip**, serta Python14/14. Kedua koreksi didispatch sekali dan selesai:

- [Fstab48505296367](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48505296367)
  gagal pada pengambilan source AOSP HTTP503 sebelum compiler. Header baru belum
  tervalidasi native; kegagalan ini tidak membuktikan header salah. Log SHA-256
  `48153d140a7296580cd9115d93adceffc0ce7a3bf8ce2e6461195440f40d3e90`.
- [SELinux48505305767](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48505305767)
  berhasil mempertahankan laporan kegagalan: compiler ARM64 original
  `booleans.c` exit0, tanpa signal/error/stdout/stderr, kemudian output ditolak
  karena identitas inode berubah. **Nol translation unit diterima**; library kedua
  ABI dan provider tetap false. Laporan `blocked-output-invalid-incomplete`,
  tanpa seal sukses; 889 input utuh. Report SHA-256
  `bd69ef82e44baf2474c07214c865fef13391ff502118b00e743bacedd8c6c991`.

Mekanisme penggantian inode belum dibuktikan. Follow-up perlu desain staging
compiler privat dengan verifikasi descriptor/path dan commit output eksklusif;
jangan mengadopsi inode baru tanpa bukti atau menonaktifkan guard. Fstab memerlukan
pengambilan source pinned yang tahan kegagalan HTTP sementara, lalu build ulang
yang berubah/direview. Catatan hasil ini hanya metadata; tidak mengubah source
yang lulus suite di atas. Seluruh gate ROM/perangkat tetap false.

Checkpoint pemulihan 10 Desember 2026: batch `f8aeb592e394d3085f44efb8f2e6421754099bd7`
memuat 349 file terikat hash, 1.100 tes (1.090 pass, nol fail, sepuluh skip) dan
Python restore 14/14. Suite yang tersimpan digunakan kembali sesudah hash diperiksa.
Tidak ada run lama yang didispatch ulang.

| Run baru | Hasil yang telah dibaca | Batas dan tindak lanjut |
| --- | --- | --- |
| [Fstab 48463416593](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48463416593) | Gagal compile: `android::base::ReadFileToString` tidak dideklarasikan pada helper `ReadDtFile` dalam proyeksi source. Diagnostic final-pair terverifikasi; harness belum dibangun/dijalankan. Log SHA-256 `bf56772d6807376c1efa597f23921a1868af227cad8495623f4fc6df4a5bfd02`. | Koreksi menyertakan `file.h`, `macros.h`, `off64_t.h`, `unique_fd.h` asli dari commit/tree AOSP yang sama. Parser, flags, sandbox dan fixtures tetap; build baru belum diterima. |
| [Power 48465143271](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48465143271) | Kedua ABI mencatat translation units/generated bindings dan link; report tetap `blocked-diagnostic-checks`, 998 input utuh dan cleanup lolos. Report SHA-256 `6468c0f08f791597ca043df1bfd25fa26468ef816f34562d7e678b4f9a8344a7`. | Diagnostik penuh 7.407.083 byte tetap dihilangkan; proyeksi parsial kini mencatat kegagalan ARM64 `stock-libxml2.so` tidak ditemukan. Seluruh kewajiban provider/static/stock-service tetap berlaku; layanan/hardware tidak dijalankan. |
| [Vibrator 48465150379](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48465150379) | Source/core host lolos dan input utuh; parser ELF menolak undefined symbol dengan reserved local version pada libc donor ARM32. Report SHA-256 `2fe74de283664ea1f9b6cb0c0cb0ac2ee8188c1556889ff5df73e002dbf7e3b3`. | Android compile/link belum dimulai. Belum ada bukti untuk mengubah aturan symbol version; audit aktual tetap blocked. |

Power/Vibrator memakai cache tepat yang diperiksa ulang sebelum dua dispatch
paralel; file ROM besar tidak diunduh ke HP. Putusnya watcher Power disebabkan
koneksi API; hasil diambil dari run yang sama setelah selesai.
Koreksi pelaporan SELinux empat file mempertahankan child exit/signal/stdout/stderr
sebelum kegagalan ownership, menyimpan checkpoint native dan laporan kegagalan
terpisah. Ownership yang tidak cocok tetap fatal dan tidak menghasilkan seal sukses.
Kontrol sintetis worker 15/15 tercatat; build kedua ABI/provider belum tervalidasi.
Rincian mesin dan riwayat sebelumnya ada di [ledger](integration-results-20261210.json).
VINTF masih memerlukan kontrak Q untuk static XML-vector `CheckCompatibility` dan
const `HalManifest::getInstances/getTransport`; analisis bukan implementasi provider.
Pin Q0/ashmem dan hasil neverallow 5350/16/8 tetap blocked. Seluruh gate paket,
flash, device boot dan hardware tetap false; operasi HP tidak dilakukan.

Status: **adaptasi source diperlukan; belum ada ZIP ROM siap flash**. Rencana terstruktur beserta sumber laporan disimpan di [`port-plan.json`](../port-plan.json).

Pilihan terbaru pengguna: kandidat eksperimen memakai **data tanpa enkripsi dan
SELinux permissive**. Persiapan offline dicatat dalam [profil eksperimen](experimental-profile.md);
belum ada perubahan pada data atau SELinux HP, dan hasil neverallow lama tetap berlaku.

Builder [boot image diagnostik](boot-candidate.md) berhasil mengintegrasikan
ramdisk tersebut dengan kernel/DTB stock vayu pada run 48000222985. Kernel belum
dikompilasi ulang; AVB kandidat dan perilaku boot masih belum tervalidasi.

## Hasil yang sudah diverifikasi

| Pemeriksaan | Hasil | Sumber |
| --- | --- | --- |
| Penyedia library | 40/40 pasangan ABI/nama ditemukan di vayu | [provider](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47853569989) |
| Dependensi donor + kandidat tambahan | 120 kebutuhan simbol berdasarkan ABI/nama/versi belum terpenuhi dalam penyaringan optimistis | [review](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47858948335) |
| Skenario VNDK 30 untuk vendor | 54 kebutuhan simbol masih perlu ditangani; belum ada file disalin | [review](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47858948335) |
| Boot donor | Header v1, tanpa ramdisk pada boot.img | [layout](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47853590041) |
| Boot vayu | Header v2, ramdisk gzip dengan init dan fstab.qcom | [layout](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47853590041) |
| Kebijakan SELinux asli donor | Berhasil dikompilasi dengan mapping 29.0 | [policy](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47869958870) |
| Kebijakan vendor vayu + platform donor | Mapping 30.0 yang diwajibkan vendor tidak tersedia | [policy](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47869958870) |
| Kandidat bridge GraphicBuffer | ARM32/ARM64 API 29 berhasil dibangun; tes argumen dan status pada host lolos | [build](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47874152734) |
| Overlay grafis pada salinan vendor | Empat file dipatch/disalin untuk ARM32/ARM64; metadata file dipertahankan, `e2fsck` lolos, hash cache asli tetap sama | [overlay](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47877393918) |
| Review runtime setelah overlay | 52 kebutuhan simbol dengan VNDK 30; 32 dengan kandidat tambahan liblog vayu; pilihan runtime masih simulasi | [runtime](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47881486224) |
| Bridge konstanta media ARM32 | Sepuluh nilai pointer/string dibaca dari ELF asli dan lolos eksekusi dengan linker/libc Android 10; belum dipasang ke vendor | [media](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47885726755) |
| Kebijakan SELinux lengkap vayu | Gabungan platform/vendor/system_ext/product/ODM asli berhasil dikompilasi; 55 tipe label konteks donor tidak tersedia | [platform policy](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47886464839) |
| Kandidat kebijakan donor | 76 tipe dan 702 pernyataan ditambahkan; kompilasi bersama policy vayu lolos, seluruh 55 tipe label donor tercakup | [candidate](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47894276525) |
| Eksekusi bridge unwind | Kontrol linker/libc Android 10 lolos pada kedua ABI; exception/destructor/backtrace ARM64 lolos, ARM32 masih abort setelah catch langsung lolos | [unwind](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47895009180) |
| Tes native pada HP | Android 16 dengan kernel `/proc` 4.19.404R: kontrol kedua ABI lolos, exception/destructor/backtrace ARM64 lolos; ARM32 juga abort pada cleanup/resume | [hasil native dan sumber bundle](native-runtime-test.md) |
| Penyamaan opsi kompilasi unwinder Android | `-fexceptions` sesuai build source asli; ARM32 tetap abort pada cleanup/resume dan ARM64 tetap lolos | [review opsi](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47896608619) |
| Kandidat awal resume ARM32 | Trace berhasil melewati trampoline cleanup lalu gagal pada flag metadata yang masih tersimpan; ARM64 lolos tes bertingkat dan rethrow | [resume awal](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47900846418) |
| Perbaikan lengkap resume ARM32 | Kontrol dan tes exception lolos kedua ABI: 100 destructor, cleanup bertingkat, exception dalam destructor, rethrow dan backtrace | [resume diperbaiki](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47902098330) |
| Tes native kandidat perbaikan | Kontrol dan seluruh skenario exception lolos ARM32/ARM64 pada HP; belum menguji boot atau HAL | [bundle](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47902387116), [hasil native](native-runtime-test.md) |
| Tes Binder awal | Kedua ABI berhenti pada dynamic linker sebelum masuk program: `libandroid_runtime_lazy.so` belum tersedia dalam input uji | [Binder awal](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47902387744) |
| Pengumpulan dependensi Binder | Belum mencapai tes: input transitif memerlukan `libdl_android.so` dari lokasi bootstrap/APEX, bukan direktori library biasa | [dependency collection](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47904755848) |
| Input Binder lengkap | Sebanyak 597 file runtime terverifikasi; eksekusi belum dimulai karena izin `chmod` pada linker cache milik root ditolak | [runtime preparation](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47908181371) |
| Objek Binder NDK lokal | ARM32/ARM64 lolos pembuatan objek, penandaan stabilitas VINTF dan destructor memakai linker/libc Android 10; IPC driver belum diuji | [Binder local execution](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47909060809) |
| Parcel Binder di QEMU | Program kedua ABI termuat dengan bionic donor, lalu abort karena runner tidak menyediakan `/dev/vndbinder`; transaksi belum tervalidasi | [Parcel emulator](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47909947487) |
| Parcel Binder native | Kedua ABI lolos 16 transaksi lokal, integer 32/64 bit, boolean, input rusak, kode tidak dikenal dan weak reference; kontrol/unwind juga lolos | [bundle native](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47912100987), [batas hasil Binder](binder-runtime.md) |
| Overlay MIME ARM32 pada salinan vendor | `libstagefright_omx.so` mendapat satu dependensi bridge; nilai pointer/simbol/metadata terjaga, filesystem lolos, cache asli tidak berubah | [media overlay](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47914015130) |
| Review grafis dan MIME gabungan | 1.890 ELF akar, 22 kebutuhan ABI/nama/versi tersisa (20 `LIBC_R`, dua `LIBBINDER_NDK30`), nol dependensi bernama tanpa provider; namespace masih hipotetis | [combined runtime review](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47914885796) |
| Kontrol namespace awal | Run 47916723726 menemukan libc++ framework tercampur; run 47917530401 kemudian menemukan kebutuhan tabel unwind ARM32 dan link `ld-android.so` | [kontrol donor](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47917530401), [rincian](namespace-runtime.md) |
| Harness namespace terisolasi | QEMU dan native lolos kedua ABI: kontrol negatif path, provider logging terpisah, identitas bionic donor, exception dan 16 Parcel lokal; namespace ROM lengkap belum diuji | [bundle](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47920142659), [hasil](namespace-runtime.md) |
| Parser VINTF asli donor | 60 XML per ABI; kontrol lolos, ketiga fragmen AIDL vayu dan manifest/matrix vendor utama ditolak; belum ada backport parser/HAL | [parser](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47923272873) |
| Pemeriksaan neverallow SELinux | Stock vayu lolos tanpa `-N`; kandidat gagal 16 pemeriksaan pada delapan allow tambahan, dari 5.350 neverallow yang tersedia | [policy review](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47923346501) |
| Probe metadata VINTF dan provenance policy | Metadata 2.0 kosong ditolak pada kedua ABI; delapan allow SELinux ditelusuri ke domain/atribut donor dan stock tanpa melemahkan neverallow | [metadata](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47925195621), [policy provenance](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47925278802) |
| Patch `DT_NEEDED` libc++ VNDK 30 pada salinan diagnostik | Run gagal pada kontrol namespace ARM32 setelah catch lintas-library; ARM64 lolos. Linker ARM32 melaporkan `SIGSEGV` pada fault `0x1f` saat cleanup/resume. Salinan ELF dan diagnostik dipertahankan; belum ada bundle atau file ROM yang dipatch | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47926605688) |
| Sinkronisasi metadata patch libc++ | QEMU ARM32/ARM64 timeout 60 detik; kedua kontrol negatif libc++ stock lolos. Ekspansi `.dynamic` dan `PT_LOAD` masih menimpa GOT serta mengubah BSS menjadi data metadata | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47950428318) |
| Relokasi tabel dynamic/string dan tail ELF | GOT/data termuat dan BSS dipertahankan pada kedua ABI, tetapi linker menolak alignment section header hasil relokasi sebelum libc++ dimuat. Kedua kontrol negatif lolos; bundle tidak diterbitkan | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47966613991) |
| Patch ELF dengan alignment section header | Linker menerima patched libc++ pada kedua ABI; ARM64 menyelesaikan harness namespace, tetapi ARM32 SIGSEGV lagi pada cleanup/resume setelah catch langsung. Kontrol negatif kedua ABI lolos; bundle tidak diterbitkan | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47971385467) |
| Bundle patched libc++ dan harness namespace | QEMU serta tes native pada HP lulus untuk ARM32/ARM64: kontrol, unwind, Binder/Parcel lokal dan namespace. Bundle 52 file, checksum diverifikasi; Binder driver IPC, namespace ROM lengkap, HAL dan boot tetap belum diuji | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47976240956), [hasil native](native-runtime-test.md) |
| Audit gabungan dengan runtime patched | 1.890 ELF akar, nol gap simbol dan nol dependensi bernama tanpa provider pada skenario patched libc++/Binder/logging; penempatan runtime masih hipotetis, belum diterapkan ke image | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47980308288), [batas audit](runtime-followup.md) |
| Audit stock boot/fstab/AVB | Tujuh image boot/AVB stock dibaca; delapan hash descriptor atas empat payload boot/DTBO cocok dan identifier key chain vayu cocok. Cache tetap utuh; fstab berisiko menulis data/metadata/persist/cache. Belum ada boot kandidat | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47985385968), [batas boot](boot-safety.md) |
| Audit dynamic partitions dan enkripsi fstab | 12 operasi stock, lima logical partition dengan total 6.048.342.016 byte cocok; alokasi stock muat dalam batas group port usulan. Flag enkripsi v2/inlinecrypt/wrapped key tercatat; kompatibilitas vold donor dan image akhir belum tervalidasi | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47996562939), [batas boot](boot-safety.md) |
| Kandidat tanpa enkripsi | Ramdisk CPIO dan satu overlay fstab vendor disiapkan; flag enkripsi dihapus dari enam entri mount, nol entri enkripsi tersisa pada kedua teks fstab. Metadata/11 entri ramdisk lain terjaga, cache utuh; permissive masih permintaan cmdline | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47998854348), [profil](experimental-profile.md) |
| Boot image diagnostik | boot.img 128 MiB, payload 44.720.128 byte cocok persis dengan mkbootimg AOSP; kernel/DTB stock dan alamat hardware terjaga, ramdisk tanpa enkripsi/cmdline permissive terpasang. Kedua hash AVB stock menolak kandidat; belum siap boot/flash | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48000222985), [boot](boot-candidate.md) |
| Audit kandidat recovery resmi | SHA-256/MD5 dan signature TeamWin untuk TWRP 3.6.2_11-0 cocok; 246 ELF dibaca. Updater stock ARM64 tidak memiliki PT_INTERP/DT_NEEDED teramati; nol gap statis. Recovery tidak dipatch, updater tidak dijalankan, kompatibilitas pemasangan belum tervalidasi | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48007731929), [audit](recovery-audit.md) |
| System donor dengan runtime privat | 586 provider VNDK30/patched dipasang pada salinan system donor; framework asli terjaga, e2fsck lolos dan ZIP cache utuh. Pemilihan konfigurasi namespace dan kompatibilitas ROM belum tervalidasi | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48008314146), [system](system-assembly.md) |
| Vendor gabungan dengan fstab tanpa enkripsi | Tujuh file grafis/media/fstab terpasang bersama; simbol/dependensi, owner/mode/label dan timestamp inode mentah terjaga, e2fsck lolos dan cache utuh. Image 1.610.612.736 byte; data AVB lama dipertahankan tetapi stale | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48009325230), [vendor](vendor-assembly.md) |
| ZIP komponen kandidat | Arsip tiga image berukuran 6.174.520.164 byte selesai dan hash setiap image cocok sesudah ZIP round-trip. Tidak memuat installer/enam image akhir; DO NOT FLASH, seluruh gate tetap false | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48009966565), [artifact](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48009966565/artifacts/16144648424), [batas ZIP](candidate-zip.md) |
| Audit statis init/permissive | Source/checksum init dan kernel cocok; satu call langsung security_setenforce serta satu branch PLT ditemukan, argumen nol tidak terbukti. Satu FDE nol panjang ditolak untuk grouping. Empat proof boot masih terbuka, init tidak dipatch/dijalankan | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48010356550), [init](init-permissive.md) |
| Build awal backport VINTF | Kontrol donor 71 fixture kedua ABI lolos. Library R penuh dan subset parser sama-sama berhenti saat compile karena fallback locale libc++ Q bertabrakan dengan header ctype NDK30; belum ada parser backport yang dieksekusi | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48010439368), [backport](vintf-backport.md) |
| Signature AVB stock offline | Tiga signature RSA dengan embedded key lolos, empat blob NONE tetap tanpa signature, satu ikatan seluruh byte key vayu cocok. Semua 15 kontrol korupsi signature dan dua kontrol key chain ditolak; cache utuh. Trust bootloader, AVB kandidat, rollback dan hashtree lengkap belum tervalidasi | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48011532177), [audit](avb-signature-audit.md) |
| Audit awal konfigurasi linker ROM | Berhenti sebelum probe karena properti `ro.vndk.version=30` diasumsikan berada di vendor/build.prop. Provenance/pemilihan properti aktual perlu ditelusuri; tidak ada hasil eksekusi namespace | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48012662439), [audit](rom-namespace-audit.md) |
| Audit awal layanan/policy load | Berhenti saat tokenizer audit membaca konfigurasi init. Pengumpulan binary/manifest dan pemeriksaan ulang seluruh input ROM belum selesai; 16/8 historis tetap berlaku | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48012690574), [audit](policy-service-audit.md) |
| Retry konfigurasi header VINTF | Berhenti sebelum build karena `sdkmanager` tidak berada dalam PATH runner; perbaikan header/locale belum dieksekusi | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48013824405) |
| Retry bukti instruksi init | Pengambilan source Linux terkena HTTP 429 sebelum analisis; tidak menggantikan hasil statis terakhir 48010356550 | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48013855567) |
| Assembly partisi awal | Salinan subtree product ditolak pada `priv-app/ims/lib/arm64/libimscamera_jni.so` sebelum timestamp restore karena isi/metadata berbeda. Ketujuh input/cache tetap utuh dan cleanup mount lolos; belum ada image partisi hasil yang diterima | [run](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48015185504), [partisi](partition-assembly.md) |
| Retry provenance properti namespace | Resolver lama berhenti pada `/odm/etc/build.prop` tanpa chain. Revisi source kini membedakan cycle/hop-limit dan memproyeksikan ODM dari ZIP vayu yang checksum-pinned; revisi **belum dijalankan** pada Actions, jadi properti dan konfigurasi efektif belum terbukti | [run lama](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48016451372), [audit](rom-namespace-audit.md) |
| Kandidat AVB boot-only awal | Self-test berhenti sebelum input ROM. Revisi classifier kini mencocokkan template penolakan AOSP spesifik dan selalu menulis laporan kegagalan; retry **belum dijalankan**, tidak ada image kandidat dari run lama | [run lama](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48016474027), [kandidat](avb-candidate.md) |
| Retry tokenizer audit policy | Guard image path menghentikan listing root sebelum analisis ROM. Perbaikan khusus listing root sudah direview dan menunggu hasil runner; **16 pemeriksaan neverallow dan delapan allow konflik historis tetap berlaku** | [run lama](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48016463860), [audit](policy-service-audit.md) |

## Hasil run aktual pada commit `f6d8e6f62c016aa26fd3d35a1f2ec903b3cb386d`

Ketiga workflow berikut didispatch sekali dan kini selesai. Run ini diverifikasi
dari laporan kecil di runner; tidak ada dispatch ulang.

| Run | Hasil terukur | Batas hasil |
| --- | --- | --- |
| [VINTF 48017407292](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48017407292) | NDK 30.0.16248370 dan kontrol header locale lolos pada kedua ABI; kontrol donor 71/71/ABI lolos; library R penuh berhasil dikompilasi. | Pemeriksaan dependency ke donor gagal pada dua helper `FqInstance` di tiap ABI; export donor yang hilang 57 ARM32/44 ARM64. API statis Q asli tidak tersedia. Subset parser berhenti di `HalManifest.cpp:254` karena `getFqName()` hilang; parser 0 fixture/ABI, model AIDL tidak berjalan. Helper HIDL R untuk dua simbol sudah disiapkan dalam source, belum dibangun/diuji pada runner. Bukan drop-in VINTF. |
| [Init 48017418867](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48017418867) | Source init/kernel/DTB/cmdline cocok dengan pin; satu invocation site `security_setenforce` terikat relocation dan satu dispatch PLT terpisah; bukti source Linux yang sempat terkena HTTP 429 kini checksum-verified. | Argumen lokal nol tidak terbukti; empat kewajiban proof first-stage, dispatch, callback/dataflow cmdline dan penerimaan kernel/policy tetap unresolved. Init tidak dipatch/dijalankan; permissive boot belum tervalidasi. |
| [Assembly partisi 48017428758](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48017428758) | Empat image terukur: system 4.429.185.024 byte SHA-256 `7a0a6e23…5c538377`; vendor 1.610.612.736 byte SHA-256 `848d81cf…92cedba7`; product 1.215.299.584 byte SHA-256 `163c5e8b…123aa9e`; ODM 1.179.648 byte SHA-256 `53ecb435…a70a7924`. Tujuh input/cache tetap identik. Product source/copy masing-masing 874 node; dua perbedaan langsung hanya mode symlink IMS `0644→0777`, lalu raw mode `0xa1a4` dipulihkan offline dan persisted comparison `compareTimes=true` menghasilkan 0 mismatch. | Alokasi konservatif empat image 7.257.194.496 dari batas 9.122.611.200 byte; slack 1.865.416.704 bukan alokasi final lima image. Donor `/system/product_services` tidak ada (0 node/file/byte), dan root alias lama menunjuk target hilang. ODM stock tetap dipertahankan, tetapi donor `/odm` menyimpan 11 node berupa 10 symlink dan 0 regular file; perlu rekonsiliasi. `system_ext`, DT-versus-ramdisk/first-stage Xiaomi, AVB reserve/liblp dan kompatibilitas framework ODM tetap belum tervalidasi. |

Laporan partisi yang dipatok untuk review adalah `partition-assembly.json` SHA-256
`45ec0e49016b02d9da1b02875d903b5ebf08ccfb5f475c14f29ee0b79fd78c84`; bukti
integritas tujuh input `source-integrity.json` SHA-256
`d93693c129cc2c90e720f188042f41a3ed6b6ee730bdbbe3482d129730ae00e0`.
Laporan bounded menunjukkan koreksi mode diterapkan hanya setelah seluruh field
lain cocok; compare persisted yang ketat tetap menjadi syarat penerimaan.

Run AVB `48016474027`, namespace `48016451372` dan policy `48016463860` pada
commit `d931ffe…` semuanya gagal sebelum dapat memvalidasi ROM. Source fixes untuk
AVB/namespace dan guard listing root policy sudah dijalankan pada commit
`68543c8`; hasil aktual dicatat di bawah. Hasil run gagal historis tetap berlaku
untuk commit masing-masing.

## Hasil run aktual pada commit `68543c8e2512b60ffb62e72967ea197ed6df12da`

Kelima run selesai dan laporan kecilnya telah dibaca. Tidak ada dispatch ulang.

| Run | Hasil terukur | Batas hasil |
| --- | --- | --- |
| [Namespace 48029486907](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48029486907) | ODM stock diproyeksikan dengan hash/ukuran yang sama seperti laporan partisi. `ro.vndk.version=30` dibaca dari `/vendor/default.prop:4`. | Replay berhenti pada dua import yang memerlukan `ro.boot.product.hardware.sku` di vendor/build.prop:573 dan odm/etc/build.prop:70. Closure, fixture linker dan QEMU belum dieksekusi; pemilihan konfigurasi aktual belum terbukti. |
| [Policy 48029499436](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48029499436) | Audit statis selesai: 28 native file dan 501 manifest APK dibaca, kontrol strict berjalan, ZIP/cache utuh; 5.350 neverallow dan 16 konflik/delapan allow direproduksi. | Tiga konflik registrasi layanan, tiga ashmem dan dua capability recovery masih memerlukan adaptasi implementasi/domain. Loader Q belum menyediakan penemuan policy/context system_ext yang diperlukan. Tidak ada policy atau layanan ROM dijalankan. |
| [AVB boot-only 48029508314](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48029508314) | Self-test sembilan metadata signed/45 kontrol korupsi lolos. Output diagnostik boot, dtbo dan vbmeta dibangun; kontrol payload/key, pelestarian prefix, input dan penghapusan key privat lolos. | Hanya subset boot-only dengan key eksperimen. Lima logical image dan vbmeta_system tidak ada pada chain ini; trust perangkat, rollback, AVB-ready dan boot tetap false. |
| [VINTF 48029521627](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48029521627) | Kontrol locale/layout/perilaku FqInstance Q/R serta helper dependency lolos kedua ABI. Library penuh dan parser dibangun. | Delapan method RuntimeInfo per ABI belum memiliki provider dalam parser closure; 0/71 fixture dan 0 model control dijalankan. Library penuh kehilangan 57/44 export donor dan API statis Q; belum drop-in atau bukti HAL kompatibel. |
| [Binder 48029532974](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48029532974) | Kernel diagnostik Android common 5.10 ARM64 dibangun, 34.030.080 byte, SHA-256 `a7097603c19944de0f4ec4303fac902c8dfc30c2c32ff7c7b3360b626e5a8a1b`. Log mencapai compile guest-init setelah perintah endpoint berurutan. | Compile guest-init gagal pada `uid_t` sebelum sys/types.h. `report.build=null`, sehingga hasil endpoint mandiri belum tercatat. Guest/QEMU dan IPC belum berjalan. Include-order fix sudah direview untuk satu retry; kernel ini bukan kernel stock vayu. |

Parent kelanjutan meninjau 18 file lights dan empat file relokasi runtime.
Suite workspace saat pengambilalihan: **259 tes, 258 pass, nol fail, satu skip
integrasi AVB**. Source init/VINTF/namespace yang masih dikerjakan pemilik tidak
otomatis termasuk batch publish. Workflow lights akan menguji core host serta
compile/link Android; relokasi mencoba image provisional offline dengan
perbandingan inode/xattr/hardlink/empat timestamp mentah yang ketat. Hasil
aktual kedua workflow berikut telah tersedia; opsi relokasi belum dipilih
sebagai layout ROM akhir.

Batch 28 file yang direview dipublish pada commit
`c63667a329592b33430b3c6e06a4d178f84534c7`; snapshot tepat yang dipublish lulus
259 tes (258 pass, nol fail, satu skip tool AVB). Setelah pengecekan HEAD dan
run terdahulu, tiga workflow didispatch sekali: Binder
[48037567982](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48037567982),
lights [48037580351](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48037580351)
dan relokasi mode `build-offline-candidate`
[48037592728](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48037592728).
Ketiganya sudah selesai. Lights `48037580351` gagal: 30 source pin dan core host C++ controls lulus; object
core ARM32/ARM64 berhasil dikompilasi. Wrapper/generated AIDL berhenti pada API
Binder R yang dianotasi Android 30 saat target masih 29, dan service kehilangan
include `log/log.h`. Belum ada link atau eksekusi layanan. Follow-up build
diserahkan pemilik lights dengan audit provider nyata tetap wajib.

Binder `48037567982` berhasil membangun endpoint kedua ABI dan guest-init,
lalu menjalankan kernel guest Android common 5.10. Laporan menyatakan
`guestKernelExecutionTested=true`, tetapi hasil akhir gagal `supervisor-boot`
pada kedua ABI. Serial berisi release `5.10.272-binder-ipc-diag+`, 16 round trip
per ABI serta kontrol driver negatif yang lulus; verifier lama hanya menerima
suffix tanpa `+`. Review identitas kernel dan replay log menjadi follow-up,
tanpa mengubah laporan historis menjadi sukses atau menyamakan guest dengan
kernel stock vayu. Gate Binder IPC keseluruhan tetap false.

Relokasi `48037592728` sukses dengan laporan SHA-256
`aa8387f0881237d77eb8802d4a229d7e8f9d262f65cc55986ad6aa6d81be153a`.
586 provider (293/ABI) lolos copy persisted beserta ukuran inode, owner/mode,
semua xattr, hardlink dan empat waktu mentah. Seluruh delapan input identik,
cleanup mount serta fsck lolos. Output system 4.429.185.024 byte SHA-256
`1cff58fbf6e43b4aab8315baeabd3e8a01ffe1421c6b638d2e9e272f9e86689a` dan
system_ext 185.597.952 byte SHA-256
`1e01d7c745929ea92f190f80ead9662f20a67bc0d1b03ea675c3147c280dee11`.
586 host VFS lookup cocok; 2.344 perbandingan static filename lookup memberi
nol perubahan identitas. Audit membaca 5.010 ELF yang terlihat langsung; tidak
ada provider relokasi yang memakai ORIGIN. Model tetap bersyarat config30 dan
belum mengeksekusi linker. Dengan vendor/product/ODM parent, total konservatif
lima image 7.442.792.448 dari group 9.122.611.200 byte (sisa 1.679.818.752 sebelum
reserve AVB). Ini belum geometry liblp/alokasi final. Inventaris penuh dan kedua
image tetap di GitHub. Tidak ada framework/placeholder A11 ditambahkan.

## Hasil parser dan runtime terbaru

Batch 14 file VINTF/namespace dipublish pada commit
`c0e74cb0019bc5a769514e787f1ba769be391eaa`; snapshot 267 tes, 266 pass,
nol fail dan satu skip AVB. Masing-masing workflow didispatch sekali dan hasil
aktualnya telah dibaca. Follow-up lights empat file dipublish pada
`cb74b322fd56482ee5c180d6dddb884d77ef7caa`; snapshot 273 tes, 272 pass,
nol fail dan satu skip AVB. Tidak ada run yang diulang tanpa perubahan source.

| Run | Hasil terukur | Batas hasil |
| --- | --- | --- |
| [VINTF 48041621348](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48041621348) | Subset parser lolos 71 fixture dan lima kontrol pencocokan AIDL per ABI; identitas tiga AIDL stock cocok. Kontrol locale/FqInstance serta closure library penuh, parser dan harness lolos. Proyeksi menghapus tepat formatter RuntimeInfo 712 byte, seluruh byte lain terjaga. | `parserBackportVerified=true` hanya untuk subset diagnostik. Full library masih kehilangan 57/44 export donor dan API static Q. Tidak ada penggantian library framework, pemeriksaan VINTF ROM penuh atau HAL. |
| [Namespace 48041634171](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48041634171) | 586 provider penempatan diperiksa; replay mempertahankan SKU aktual sebagai unknown. Model/closure hipotetis terpisah dibuat, termasuk branch SKU absent. Input image/cache tetap utuh. | Setiap probe hipotetis exit 127 sebelum linker: `unshare: failed to execute chroot: No such file or directory`. PATH terbatas tidak mencakup lokasi chroot Ubuntu. Properti aktual/replay lengkap, fixture runtime dan namespace ROM tetap belum terbukti. |
| [Lights 48042683461](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48042683461) | 37 source pin, kontrol core host dan penolakan availability API29 lolos. Core/wrapper/service serta tiga generated AIDL source compile kedua ABI memakai header platform API30; service link dengan bionic Q/CRT API29. | Audit selected provider masih gagal: sepuluh import LIBLOG_R per ABI, provider Q LIBDL_ANDROID tidak terpilih, serta weak memfd_create pada executable ARM64. Belum ada layanan/IPC/hardware dijalankan. Profil API30 ini diagnostik dan tidak membuktikan kompatibilitas Android 10. |

Perbaikan Binder yang direview mengikat `uname` persis ke dua file release
hasil build, mempertahankan marker `+` yang dibentuk source terpilih. Tiga file
dipublish pada `8e6e926f0a530274be52860f1b2d5db3fdc8ce8b`; snapshot 275 tes,
274 pass, nol fail dan satu skip AVB. Retry unik
[48044769525](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48044769525)
sudah sukses sebagai **Binder IPC guest diagnostik**. Laporan SHA-256
`3f256b15d7215b7b09ec4fe51917e5ceb2ca5784a73fd34b4c4c0705850514f6` beserta
serial baru telah dibaca dan verifier memberi hasil konsisten: release build/
guest cocok, 16 transaksi remote per ABI, FD dua arah, penolakan driver/input
rusak/kode tak dikenal, lifetime dan death lolos. Run gagal historis
`48037567982` tetap gagal. Driver stock vayu, servicemanager/framework Q, HAL,
namespace ROM dan boot tidak diuji oleh guest Android common 5.10 ini.

Builder reserve AVB lima image dipublish pada
`d85a2020329f762dea4c800ea932ad9ec13849d4`, snapshot 290 tes/288 pass/dua skip
tool khusus lokal. Run unik
[48045738217](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48045738217)
sudah sukses; kedua manifest sumber, sebelas input, tail/range dan fsck
sebelum/sesudah lolos, output image utuh tetap byte-identik. Kontrak berpasangan
SHA-256 `70cbde0d36c6dca37a775416c70095568272065ca4814442262dd967350bc86b`
memberi total alokasi 7.488.376.832 byte dan sisa group 1.634.234.368 byte.
Reserve numerik system/system_ext/product/vendor/ODM masing-masing 35.229.696 /
1.548.288 / 9.723.904 / 25.497.600 / 106.496 byte. Nilai vendor/ODM memisahkan
payload filesystem dari tail lama. Tidak ada image ditandatangani atau geometri
native liblp dibuktikan dalam run alokasi.

Perbaikan namespace empat file dan catatan run dipublish pada
`825c674c3e5d810229f67c9d80b40584ae2af103`; snapshot 298 tes, 296 pass,
nol fail/dua skip lokal. Namespace
[48046733908](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48046733908)
sudah failure karena SKU aktual tetap unknown, tetapi seluruh 18 observasi
fixture hipotetis lolos pada linker donor nyata: baseline kedua peran/ABI dan
kontrol negatif. Report SHA-256
`a3a1a080eb49ac06e5021ce294eb5c4af860c27eda003dcb1b180c1dbc314359`. Input/cache
utuh. Ini system sebelum relokasi dan vendor stock; actual selection, layout
lima image dan ROM penuh tetap belum terbukti.
[AVB complete 48046912665](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48046912665)
sudah sukses. Report SHA-256
`0db861cd54203095a013dbf7a3a6c952a0e4aa386f9589280bd394c508376bd0` mencatat sembilan
image, lima hashtree logical, 45 kontrol korupsi signature, penolakan payload/tree/
key, pemulihan byte dan ikatan root–child yang lolos. Seluruh tujuh prefix payload
dan dua belas input terjaga; key privat sementara dihapus. Total image
7.656.411.136 byte; artifact `16160678881` tetap di GitHub. Ini **integritas
offline kandidat**, bukan bukti kepercayaan bootloader atau ROM lengkap.
Semua gate trust/rollback/AVB-ready tetap false; native liblp, first-stage,
SELinux, VINTF/framework, HAL dan boot belum diselesaikan. Builder arsip
[sembilan image diagnostik](integrity-zip.md) menunggu source/report pin ini,
tanpa installer dan dengan seluruh blocker tertulis.

Batch 15 file VINTF Q/arsip dan catatan dipublish pada
`6061af40189d276ce26b181a248efb49257422c6`; snapshot yang tepat lulus 315 tes,
312 pass, nol fail dan tiga skip tool runner. Dua workflow didispatch sekali.
[VINTF Q 48050021883](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48050021883)
selesai failure substantif `blocked-required-donor-imports`: inventaris
`symbolParser: 2`, tiga artifact pinned, 21 source anchor dan ELF R aktual cocok.
Konsumen donor langsung 1/2 dan permintaan strong 25/45 pada ARM32/ARM64; satu
API wajib hilang per ABI, `VintfObject::CheckCompatibility(vector<XML>, error,
flags)`, dipakai oleh `libandroid_runtime.so`. Hilangnya 57/44 export keseluruhan
tetap terpisah dari subset terpakai ini. Coverage executable/weak/dlsym,
provider binding, layout/vtable dan semantik XML Q belum terbukti; tidak ada
penggantian DSO atau alias API dilakukan.
[Arsip sembilan image 48050055448](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48050055448)
sudah sukses: ZIP internal 7.656.458.907 byte, SHA-256
`77c2c7e86e9c7bb23735ec13f7447bc9c0aab0646423aecbb239b1e590688186`.
Seluruh 13 anggota (sembilan image/empat teks) cocok sesudah round-trip dan
dua belas input tetap utuh. Laporan SHA-256
`29c04e59f0694dafe83425c47566d0edeed946ecc33e89821b9f44b5b2f36260` dibaca;
[artifact 16162986682](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48050055448/artifacts/16162986682)
tetap di GitHub, kompresi luar 3.428.070.534 byte. Ini set komponen integritas
lengkap **tanpa installer**, provisional dan non-installable, bukan ROM siap flash.

Source [native liblp](logical-liblp-audit.md) tujuh file sudah direview/frozen.
Hanya native allocation/readback pada empat skenario metadata asumsi yang akan
diuji; geometri stock, pemilihan layout akhir dan readiness tetap false. Audit
membaca report/manifest kecil melalui HTTP range tanpa mengambil payload image.
Batch liblp/catatan dipublish pada `85e3dfabe086b38eba3eb4699c01f5e1299dff29`,
snapshot 330 tes/327 pass/nol fail/tiga skip. Run pertama
[48051350989](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48051350989)
gagal **sebelum native tools** karena storage tidak memenuhi HTTP Range yang
diminta. Tidak ada build, eksekusi atau alokasi liblp terverifikasi. Follow-up
memeriksa rentang absolut terikat ukuran artifact; tidak ada full-image fallback.

Fix absolute range dipublish pada `70bf155352fc98d29e24ece4a4a1483fa48ae4e1`,
snapshot 336 tes/333 pass/nol fail/tiga skip. Retry unik
[48054672050](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48054672050)
selesai gagal pada **build native**. Rentang HTTP 206 kini berhasil memvalidasi
report alokasi, manifest komponen independen dan report stock, tanpa membaca
payload logical image. Source/report tetap utuh. Kompilasi
`libcrypto_utils/android_pubkey.c` gagal karena source mengharapkan BoringSSL
sedangkan CMake memilih OpenSSL host (`rsa_st` opaque dan
`BN_bn2bin_padded` tidak tersedia). Report SHA-256
`e238834dc152c1f6757ae497dcbb72f987a3f4ff252180b2c4b9fed1771d9668` telah dibaca.
Belum ada native binary/eksekusi atau geometri asumsi yang tervalidasi; owner
liblp menangani provider source yang sesuai, bukan melewati pemeriksaan kripto.

Handoff final init, discovery SELinux, lights dan konsumen VINTF sudah cocok
dengan hash lokal dan direview untuk snapshot terpilih berikutnya. Init menambah
decoder relocation packed/RELR dan observasi kandidat tanpa menaikkan proof
dataflow/dispatch/argv. SELinux menyiapkan empat patch source Q dan kontrol
fungsi/selector dengan I/O mock; full init/libselinux serta policy tetap belum
dibangun atau dimuat. Lights menyiapkan kontrol compiler atomics default versus
ARMv8 baseline dan provider R/Q terikat hash, dengan semua audit strong/weak
tetap wajib. Suplemen VINTF akan membaca executable, weak imports, tipe/ukuran
dan verneed provider aktual; binding runtime, layout C++ dan semantik Q tetap
terpisah. Seluruh hasil runner untuk revisi ini masih menunggu; tidak ada gate
kesiapan ROM yang dibuka.

Snapshot terpilih 23 file `u5Pvcx` lulus **377 tes, 370 pass, nol fail,
tujuh skip lingkungan/tool** dan dipublish pada
`d5c602e630efff63b2f266ca232fb6f64e4d8115`. HEAD dan run workflow terdahulu
diperiksa, lalu empat dispatch unik dikonfirmasi:
[init 48061364808](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48061364808),
[SELinux source 48061377975](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48061377975),
[lights 48061397603](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48061397603),
dan [VINTF consumers 48061411154](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48061411154).
Keempat hasil masih menunggu laporan aktual; status dispatched tidak mengubah
hasil run terdahulu atau membuka gate ROM.

Keempat run tersebut kini selesai dan laporan kecilnya telah dibaca:

| Run | Hasil terukur | Batas hasil |
| --- | --- | --- |
| [Lights 48061397603](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48061397603) | 53 source pin, host core, API29 rejection, compile/link ARM32/ARM64 serta seluruh audit provider transitif, static input dan executable lolos. ARM64 API29/API30 default atomics mereproduksi weak `memfd_create` rejection; baseline IR/order/LDXR-STXR dan penghapusan CPU probe lolos tanpa pengecualian weak import. Nol gap simbol/edge pada closure final terpilih. | Layanan tidak dieksekusi. Registrasi HIDL/AIDL, IPC, ABI perilaku framework, namespace/SELinux ROM, hardware dan boot belum diuji. Report SHA-256 `f3e23eb89766d26a24d3ec5ab94ef2c72a1e6c8e8989367dfad24573696f40f7`; cross-build report `cb3651f3d2c92cb603f889c557e5dd06747c9ee0fcb120f9540cd41e071f3e8b`. |
| [SELinux source 48061377975](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48061377975) | Empat patch/lima exact function comparisons cocok; kontrol original dan patched masing-masing 12 kasus lolos dengan ASAN/UBSAN. Audit basis dan hash input cocok. | Delapan probe syntax source Android berhenti pada header platform `android-base/chrono_utils.h`, `property_service.h`, `openssl/sha.h`; bukan full init/libselinux build. Historical 5350/16/8 dan seluruh gate ROM belum selesai. Report run SHA-256 `5922c66f7411133c110e3b9315aa6b444fee3cce4c86420264368a5d86552df8`. |
| [VINTF consumers 48061411154](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48061411154) | Pin source/Q/R dan gap export lama diperiksa; 15 input tetap utuh, cleanup mount lolos. | `scandir system/bin` ditolak EACCES untuk user runner biasa; 0 tree discan dan belum ada hitungan konsumen baru. Metadata image tidak diubah. Owner memperbaiki privilege pembacaan read-only. Report SHA-256 `76ad4f34b798873e63257ef912208d81d72e6964a5213e12f964f6a29f01ca2d`. |
| [Init 48061364808](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48061364808) | Error analyzer tersimpan dalam artifact kecil. | `firstStageHandoffCandidate` mencoba memformat target instruksi yang undefined; belum menyelesaikan analisis baru. Owner memperbaiki kaitan alamat xref/decoder tanpa memalsukan target nol atau menaikkan proof. Run 48017418867 tetap bukti analisis terakhir. |

Investigasi terbatas [domain VPS/perf](policy-domain-adaptation.md) kini memiliki
source model izin efektif dan 19 kontrol strict native yang siap direview untuk
Actions. Replay teks lokal dari tiga laporan pinned mempertahankan donor vendor
sebagai belum lengkap. VPS belum memiliki executable/startup yang teridentifikasi;
binary perf Q/R berbeda beserta dependensi dan labelnya. Kedua domain donor
mewarisi grant `ashmem_device open` melalui atribut yang dilarang pada domain
target stock. Ini tidak membuktikan binary memerlukan grant tersebut. Tidak ada
domain alias, relabel, penghapusan allow atau overlay migrasi dibuat; seluruh
5350/16/8 historis tetap berlaku. Kontrol native belum dijalankan.

Batch 17 file permission VINTF/policy/catatan `93XipI` lulus **402 tes,
395 pass, nol fail, tujuh skip lokal** dan dipublish pada
`ae78386360b6a9e94e1d57a70e5945632681d002`. Dua dispatch unik telah selesai:

| Run | Hasil terukur | Batas hasil |
| --- | --- | --- |
| [VINTF permission retry 48064476892](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48064476892) | Kontrol GNU ELF pada runner lolos; suite 402 tes menghasilkan 395 pass, satu fail dan enam skip. | Tes CLI text-only policy gagal sebelum restore cache/audit ROM. Root scan dan permission fix belum teruji pada image aktual. Tidak ada artifact laporan; log job `147470778077` SHA-256 `5e18a38ffd0c984338bed313857b5bc8df8ef1508dafb596a433d47991d9201b` telah dibaca. |
| [Policy domain 48064488738](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48064488738) | Gagal pada tes CLI yang sama; 395 pass, satu fail dan enam skip dari 402 tes. | Restore ROM dan 19 kontrol native belum dijalankan. Tidak ada artifact laporan; log job `147470817068` SHA-256 `288ad15e316510dce7a28037d0d470d73273af28e4b12d072d0ea2229e59015a` telah dibaca. |

Penyebab konkret: `prepareLocalReportOutput` melakukan `lstat` pada direktori
temporary Termux sebelum menolak path output di luar direktori itu. Pada Ubuntu,
direktori tersebut tidak tersedia sehingga tes mendapat ENOENT sebelum pesan
penolakan path yang diwajibkan. Koreksi parent memindahkan validasi path sebelum
akses root dan menambah fixture root yang tidak tersedia, tanpa melonggarkan
batas output. Kedua run gagal tetap dipertahankan sebagai hasil historis;
belum ada audit ROM/native baru yang dapat menggantikannya.

Batch koreksi 18 file `TwC9RI` dipublish pada
`9ced87705ea2a0d5c3d981b1f0ef6604cb9174f8`; snapshot tepat lulus **417 tes,
411 pass, nol fail, enam skip lokal** dengan fixture laporan kecil aktual.
Fix provider BoringSSL dan namespace telah mendapat review independen. Parent
juga mengoreksi status namespace agar kegagalan verifikasi akhir tidak tetap
berlabel passed. Empat dispatch unik sudah selesai dan laporan/log aktual dibaca:
[VINTF 48071507057](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48071507057),
[policy 48071517506](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48071517506),
[liblp 48071528930](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48071528930),
dan [relocated namespace 48071539941](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48071539941).
Seluruh run berasal dari commit yang sama tersebut dan tidak didispatch ulang.

| Run | Hasil aktual | Batas hasil |
| --- | --- | --- |
| VINTF `48071507057` | Root scan mencapai donor `bin` (179 ELF), `xbin` (8 ELF) dan `sbin` (absen), lalu berhenti pada `/system/lib/bootstrap/libc.so`: `Undefined ELF symbol references version-definition index`. Semua 15 input tetap identik dan cleanup mount lolos. Report SHA-256 `844d9bb5af849665e8fbcad69847b86bd76cac659b6e696c3deabf3e28acb1e8`. | Consumer closure belum selesai. Bukti terbatas GNU version table menunjukkan `__loader_shared_globals` memakai versym reserved global **1**, yang berbeda makna dari VERDEF base **1**. Diagnosis awal bahwa baris gagal memakai VERDEF >1 dikoreksi; perbaikan harus mempertahankan impor GLOBAL/WEAK dan kandidat providernya. |
| Policy `48071517506` | Kontrol strict selesai sesuai hasil positif/negatif yang diharapkan, tanpa `-N`; kontrak stock dikompilasi, konflik kandidat historis 5350/16/8 direproduksi dan empat input cache tetap identik. Report SHA-256 `25513386fe49ba342be9132b86bf4c4515725cf9998e8f57229a8f073e10473d`. | Actions sukses tetapi report tetap `blocked-implementation-and-effective-obligations-review`; tidak ada migration candidate, overlay, adaptasi layanan atau policy load yang tervalidasi. |
| liblp `48071528930` | Sumber dan laporan/manifest utuh; build native BoringSSL berhenti pada `x86_64-gcc.c:427:51` karena `-Werror,-Warray-parameter`. Report SHA-256 `547c368c62001cbde970de3655107bd5b05230adc4743c559ffe5a1d309b930b`. | Native control belum dibangun/dijalankan; belum ada hasil allocator. Koreksi yang direview membatasi demosi error untuk warning tersebut pada kompilasi C target BoringSSL dengan Clang >=15, sambil mempertahankan warning dan error lain. Geometri stock tetap tidak diketahui. |
| Relocated namespace `48071539941` | Gagal menginisialisasi report: pembacaan `relocation.commit` seharusnya memakai field flat `relocationCommit`. Log job `147495386588` SHA-256 `237c92ec4e9f7a0d8b79b039ff152c8a6f6076e2337c6e7e48f095059feb8d50`. | Belum membaca input/image dan belum mencapai tool preflight; tidak ada report JSON. Perbaikan field serta fixture laporan kecil aktual sudah direview, tetapi hash/finalisasi baru memerlukan suite snapshot baru. |

Review read-only juga menyetujui perbaikan init target undefined: xref yang
terverifikasi atau `null` dicatat tanpa menjalankan init. Callback dataflow,
dispatch donor, first-stage reachability, cmdline proof dan gate boot tetap false.
Dokumen desain [source Q VINTF](vintf-q-source-adaptation.md),
[jalur first-stage R/Q](first-stage-source-path.md),
[adaptor power/vibrator](hal-power-vibrator-adaptation.md) dan
[audit geometri stock](stock-liblp-geometry-path.md) telah direview sebagai
dokumen rencana implementasi terpisah, bukan hasil build.
Gate paket, flash dan device boot tetap false; profil plaintext/permissive hanya
berlaku pada berkas kandidat offline.

Snapshot terpilih awal `vNrUUw` lulus **424 tes, 418 pass, nol fail, enam skip**
dengan fixture laporan kecil aktual. Snapshot ini **belum dipublish**: review
lanjutan namespace menemukan bahwa penulisan summary sebelum finalisasi dapat
meninggalkan klaim subset selesai sesudah kegagalan, write-then-throw summary
belum diretry, dan error cleanup temporary dapat melewati laporan akhir.
Koreksi serta regression sedang diselesaikan pada file namespace saja;
kelulusan suite snapshot lama tidak menggantikan review/freeze byte baru.

Snapshot core 18 file `gBD5gz` lulus **422 tes, 416 pass, nol fail, enam skip**
dan dipublish pada `343041294dfae8939e2269fcff291c3ce51e4b9b`. Seluruh record
snapshot dihash ulang sebelum publikasi; tiga koreksi namespace serta draft baru
stock/SELinux tidak disertakan. HEAD/run lama diperiksa dan tiga workflow berikut
didispatch sekali; seluruhnya selesai dan laporan kecil aktual telah dibaca.

| Run | Hasil aktual | Batas hasil |
| --- | --- | --- |
| [Init 48082060990](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48082060990) | Analyzer yang diperbaiki selesai; kandidat argv first-stage dan dispatch donor tersimpan, satu invocation relocation-bound setenforce dan satu dispatch PLT terpisah tetap tercatat. Cache asli tidak berubah. Report SHA-256 `734221083c27de7263ce13dd8efb3e78cbce259f268b64106be80697326e8d9e`. | Keempat proof handoff/dispatch/dataflow/penerimaan kernel-policy masih false. Kandidat instruksi belum membuktikan no-clobber atau reachability global. Tidak ada init/kernel dipatch atau dijalankan. |
| [VINTF 48082071939](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48082071939) | Kontrol GNU dan tahap libc yang dahulu gagal sudah dilewati; scan kemudian berhenti pada `/system/lib/rfsa/adsp/libdsp_streamer_qvrcam_receiver.so`: `Unexpected ELF ABI or file type`. Kelima belas input identik, cleanup mount lolos. Report SHA-256 `6c37d2e31a69c20ec933df9bb3266b7fe5052be45d38acc3edcf91327b35b1d1`. | Consumer audit tetap belum selesai. Path DSP bukan bukti machine/type aktual; klasifikasi ELF target ARM versus firmware harus eksplisit serta tetap mencatat coverage dan penolakan input rusak. |
| [liblp 48082084590](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48082084590) | Tahap warning array-parameter terlewati, lalu build BoringSSL gagal pada `src/crypto/x509/t_x509.c:500:18`, `-Werror,-Wunused-but-set-variable`. Laporan/manifest dan source tetap utuh, nol payload logical image dibaca. Report SHA-256 `5776b99c541c8c8266bc6d641484e0a45f3efdc37a2c307175fc60608a192ed0`. | Binary/native allocator belum dibangun/dijalankan. Koreksi compiler berikut masih harus direview dan diuji; geometri stock, alokasi final dan gate ROM tetap false. |

Koreksi namespace tiga file kini frozen dan disetujui review independen:
27/27 tes khusus dengan laporan kecil aktual lolos, termasuk finalisasi sebelum
summary, retry output blocked dan error cleanup temporary yang menghasilkan exit 1.
Suite workspace worker 450/443/0/tujuh skip mencakup draft task lain; ia tidak
menggantikan pengujian snapshot terpilih untuk publikasi namespace. Snapshot lama
`vNrUUw` tetap tidak boleh dipublish. Tidak ada policy control yang diulang.

Snapshot namespace `UAEmWB` kemudian lulus **434 tes, 428 pass, nol fail, enam
skip** dan terbit pada `71837f8e6b21f16e393125d86bf4df1337a94ed8`. Koreksi
namespace didispatch sekali, dengan satu watcher; hasil runner masih menunggu.
Run tersebut adalah [48083691800](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48083691800);
status dispatch tidak menggantikan hasil gagal historis.
Koreksi liblp berikut telah direview pada source `t_x509.c` yang hash-pinned:
hanya kompilasi C file tersebut dengan Clang >=13 mendapat demosi
`unused-but-set-variable`, warning tetap terlihat dan `-Werror` lain tetap aktif.
Tes khusus 21/21 lolos; build/link/native baru belum tervalidasi.

Pemeriksaan ulang byte laporan policy `48071517506` mengoreksi salah transkripsi
digest pada plan dan tabel: nilai sebenarnya adalah SHA-256 64 digit
`25513386fe49ba342be9132b86bf4c4515725cf9998e8f57229a8f073e10473d`.
Ini koreksi catatan, tanpa run policy baru atau perubahan hasil 5350/16/8.

| Follow-up aktual | Hasil yang dibaca | Batas hasil |
| --- | --- | --- |
| [Namespace 48083691800](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48083691800) | Host preflight dan dua belas source input lolos; berhenti pada `Unsafe confined input path` sebelum work directory, mount audit dan probe. Semua input tetap identik, lima fsck read-only lolos, cleanup tidak menyisakan mount. JSON/summary sama-sama blocked. Report SHA-256 `5ef827b43f07300ebd880c1276e56914e7bce9d739b451f8f5de7470b7561ca2`. | Validator menolak `@` yang digunakan nama HIDL, tetapi path persis yang gagal tidak disimpan oleh run ini. Koreksi scoped dan diagnostik path bounded baru menunggu review/runner; tidak ada subset linker yang diuji. |
| [liblp 48084868141](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48084868141) | Batch `dnKEwh` lulus 434/428/0/enam skip lalu terbit pada `ac3976b3ccdc846fee55abd9437a28dc328d958b`. Retry unik melewati blocker crypto lalu gagal compile `fs_mgr/liblp/utility.cpp:266:19`: `no matching function for call to find`. Source/report/manifest utuh, nol payload logical dibaca. Report SHA-256 `8b82579190ba4cc4b968a599b224fdd2b37eb7bb03a6dafb34ef74055a0ceec6`. | Dependency standard header host sedang ditinjau; belum ada native binary, allocator atau geometri tervalidasi. |

VINTF telah menyiapkan klasifikasi header machine/type yang eksplisit, hanya
mengecualikan ELF32 little-endian EM_HEXAGON EXEC/DYN dengan hitungan dan evidence
terpisah. Unknown machine/header rusak dan tabel ARM rusak tetap fatal. Header
RFSA aktual belum terbukti; all-ELF coverage dan seluruh gate ROM tetap false.
Review stock geometry meminta koreksi tiga blocker sebelum publikasi: compiler
BoringSSL yang sama, kandidat arsip ambigu/unrecognized tidak boleh coexist
dengan aggregate geometry sukses, dan kegagalan output harus menurunkan report
sukses. Draft tetap di luar batch sampai koreksi serta freeze/review selesai.

Reviewer independen menyetujui koreksi namespace HIDL dan mengonfirmasi 28/28
focused tests serta hash tiga file. Review independen scope ELF VINTF sedang
berjalan pada byte frozen; publikasi gabungan tetap menunggu review tersebut
dan suite snapshot tepat. Tidak ada init/policy yang akan diulang untuk batch ini.

Review independen VINTF menerima byte scope ELF yang sama tanpa blocker.
Snapshot gabungan sembilan file `kRh4IR` lulus **442 tes, 436 pass, nol fail,
enam skip**, lalu dipublish pada `2fad4a3b43574a4be7cefc444f327da595786fe2`.
VINTF dan namespace masing-masing didispatch sekali; dua watcher mengambil
laporan kecil saja. Hasil runner masih menunggu. Native liblp mendapat koreksi
terpisah yang direview: `<algorithm>` dipaksa hanya pada unit `utility.cpp`
yang source-nya tetap identik, untuk menyediakan deklarasi `std::find` dari
standard library host. Tes khusus 22/22 lolos; compile/link/allocator baru belum
terbukti dan seluruh kegagalan lama tetap dipertahankan.

Snapshot liblp tujuh file `OkiUZ7` lulus **443 tes, 437 pass, nol fail, enam
skip**; seluruh 228 hash source dan empat hash freeze cocok. Batch terbit pada
`d07764e87bb45977ea8423d0207dfe321aa674c8`; setelah pemeriksaan HEAD/run,
scope liblp didispatch sekali menjadi
[48089676135](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48089676135).
Hasil build/native masih menunggu satu watcher, bukan bukti allocator berhasil.

[Namespace 48088006545](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48088006545)
pada `2fad4a3b43574a4be7cefc444f327da595786fe2` selesai **failure**. Report
337.101 byte SHA-256
`844004f68dfa3842760055be3ae9a972faa2862abf296d12d522bba42ebbfaae` telah
dibaca. Validasi path kini terlewati. Kedua branch SKU hipotetis berhenti pada
closure probe vendor ARM32: root `libnetd_client.so` tidak dapat dijangkau;
closure probe framework tidak memiliki missing edge. Secara terpisah, routing
langsung framework sphal/vndk masing-masing memiliki 258 dari 293 root yang
tidak terjangkau. Ini hasil parsial ARM32, tanpa hasil ARM64 atau runtime
fixture/QEMU. Dua belas input tetap utuh, lima fsck read-only lolos dan cleanup
mount/temporary bersih. Closure penuh tetap artifact GitHub, SHA-256
`98a4b0d8ad791529426571fbc466665bc94dc6c0dd7d3bf0bdbe9e22a466a74a`.
Penyebab probe dan gap routing perlu dipisahkan oleh investigasi source;
konfigurasi/image belum diubah dan opsi relokasi tetap belum dipilih.

ID retry VINTF scope ELF adalah
[48087991382](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48087991382).
Satu watcher lama dipertahankan; hasilnya belum direview pada checkpoint ini.
Freeze stock geometry koreksi `480cde03abe93bc4a709cd8de93e07bc4e6d28006225013efbc0d43966757ef8`
diterima untuk review independen, dengan 26/26 tes khusus; belum dipublish atau
didispatch. Native build, arsip aktual dan geometri stock tetap belum terbukti.

[liblp 48089676135](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48089676135)
kini selesai gagal pada harness native `harness.cpp:337:5`: typedef C global
`LpMetadataGeometry` dipanggil sebagai `android::fs_mgr::LpMetadataGeometry`.
Report 17.976 byte SHA-256
`ec43f1be23c19fd1a69a06c833a5fc5a1400071ce3896fb00a33ea5743556736` telah
dibaca. Koreksi `<algorithm>` melewati blocker lama, tetapi binary belum selesai
dibangun dan allocator belum berjalan. Source/report/manifest utuh dan nol
payload image logical dibaca. Worker meninjau koreksi pemanggilan terhadap
header pinned; hasil gagal tetap historical, tanpa dispatch ulang yang sama.

[VINTF 48087991382](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48087991382)
kini selesai **failure**, report 49.192 byte SHA-256
`0c2f55ccc68ff2baea0d2ba620b4d2f66301a88cf9bbdba768214be666f07a1a` dibaca.
Tujuh ELF32 little-endian EM_HEXAGON DYN aktual diklasifikasikan terpisah dan
1.299 ARM table record tersimpan. Donor bin/xbin/sbin/lib selesai; lib64 berhenti
pada `libdoc_photo.so` (9.430.960 byte, SHA-256
`bf2bf4773c586843c63508218b9b72d18931837defc008bb22db480a7351f1a0`). Header
ARM64 DYN lolos, tetapi binary parser dan GNU readelf berbeda pada export.
Penyebab belum terbukti; file ARM ini tidak boleh di-skip atau cross-check
dilonggarkan. Seluruh 15 input utuh, cleanup mount lolos/nol error. Inventaris,
readelf dan bukti kegagalan lengkap tetap di GitHub. Consumer audit belum selesai.

Freeze enam file audit DT/first-stage diterima dengan manifest SHA-256
`29bf70ae3197caa3b86ec736cc78fbaa34dbc2d7476fe81fd1d1156ede10b0cc` dan
29/29 tes khusus lolos. Suite workspace 518/509/tiga fail/enam skip gagal pada
draft SELinux yang tidak dimiliki task ini; draft tersebut akan dikecualikan
dari snapshot publikasi sampai diperbaiki. Review independen DT masih berjalan;
belum ada build libfdt, pembacaan DT stock di runner atau proof pemilihan Xiaomi.

Review independen menerima tujuh byte-file stock geometry yang sama tanpa
blocker; record SHA-256
`8aaaa533da9354e2a86aeb262e11bbfaa74458ddf8f56253fbe503ad206757fe` dan
26/26 tes khusus lolos. Snapshot terpilih/hosted audit belum dijalankan; hasil
review tidak mengubah expected archive identity menjadi pengamatan aktual.
Q0 penuh tetap draft: parent meminta koreksi finalisasi output agar error
progress/summary tidak tertutup oleh baseline flags atau meninggalkan report
sukses. Tidak ada AIDL semantic patch atau build Q0 native yang telah tervalidasi.

Review DT independen juga menerima keenam byte-file frozen, record SHA-256
`a6581b5ebafc4f7a2c521f6a59a263b916151e39e7890d9740cb7fca77870a19`,
29/29 focused dan kontrol penolakan batas/truncation JavaScript lolos. Parent
menyiapkan snapshot gabungan stock/DT, tanpa draft Q0/SELinux atau koreksi
namespace/liblp/VINTF yang sedang dikerjakan. Bukti native kedua audit menunggu
Actions dan seluruh proof/gate ROM tetap false.

Snapshot gabungan 16 file stock/DT/catatan `YsIUQs` lulus **498 tes, 492 pass,
nol fail, enam skip** dengan fixture laporan/source kecil aktual. Seluruh 241
record snapshot dan 13 source file freeze cocok. Batch dipublish pada
`4d08ce1d5d1cc971e670590ae6a87c4c59548e63`, lalu audit
[stock 48092829879](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48092829879)
dan [DT 48092842374](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48092842374)
masing-masing didispatch sekali. Satu watcher per run mengambil laporan kecil
saja; hasil native/geometri/DT masih menunggu, semua gate ROM tetap false.

[DT 48092842374](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48092842374)
kini selesai **failure**, report 33.845 byte SHA-256
`4f1a3ab3437dcac74d7f5ed0a680c4f27a1b1e7cc7a51b14fb21b71a864d5a12` telah
dibaca. Cache arsip/six report dan 15 source text cocok; 21 observasi source
tercatat. Sesudah identitas dtc dan gcc berhasil, guard identitas tool menolak
`Bounded independent ordinary input required`. Path/link count yang ditolak
belum tercatat, jadi hardlink tool Ubuntu masih hipotesis diagnosis. Build
reader libfdt, kontrol native, ekstraksi boot/DTBO dan inventaris stock belum
dijalankan. Seluruh 34 input tercatat tetap identik dan cleanup temporary lolos.
Owner memeriksa koreksi khusus tool paket host, tanpa melonggarkan input ROM.

Koreksi liblp berikut frozen dan diterima review parent: deklarasi geometry
menjadi `::LpMetadataGeometry`, sesuai typedef C global header pinned. Lima
static_assert memeriksa member aggregate serta signature reader/parser/serializer
terhadap header asli di build runner. Setelah menghapus checks kompilasi dan
membalik satu qualification, seluruh byte runtime harness cocok baseline.
Manifest SHA-256 `45fccd26de233870edc4a3f18b5f599c91623997a6253a31f241fb638825dce1`,
harness `a1a1b289834daaa11768570eccff93f52c7726eef6040ccb990d4cdafe2b75e7`;
23/23 focused lolos. Build/link/allocator menunggu snapshot terpilih dan Actions.

Snapshot core liblp `Uz6L9d` lulus **499 tes, 493 pass, nol fail, enam skip**
dan dipublish pada `7de8e56cb3366a6eb15546f8ebfa02771ee55c96`. Retry unik
[48094778323](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48094778323)
kini selesai **failure pada native-controls**. Report 17.500 byte SHA-256
`ec2865661add84d872ad162daffb512ef98558f26ebb54fe37dc2efe63562779` dibaca:
compile/link berhasil, binary SHA-256
`0a8a29e1f72ce0321b9b780dc090cb5409947add3df55e4cc897fd5d451dbfd2`, lalu
kontrol tidak selesai dengan `exit null`. Penyebab timeout/signal/allocator
belum terbukti; tidak ada hasil allocator atau geometri yang diterima. Source,
report dan manifest tetap utuh, nol payload logical image dibaca. Worker core
menyelidiki bukti command kecil aktual, tanpa mengulang dispatch/watcher.

Review independen berikut sudah **approved pada byte frozen**, dengan seluruh
hash dicocokkan ulang oleh parent penerus:

| Perubahan terpilih | Bukti review lokal | Batas |
| --- | --- | --- |
| Namespace netd | Manifest `2c55ac40…98ab1c`, review `6ff58d7a…55b99`, focused 33/33 | Startup opsional memakai namespace pemanggil libc; required closure, miss default dan gap routing langsung tetap terlihat. Belum ada runtime relokasi baru. |
| Diagnostik VINTF | Manifest `60d94f3d…bd9e5`, review `44566c98…7426`, focused 35/34/0/satu GNU skip | Strict full-key equality, parser/header/version/provider tidak berubah. Empat sample per sisi dan batas 24/64 KiB hanya bukti mismatch; penyebab libdoc_photo belum terbukti. |
| Baseline Q0 penuh | Manifest owned `435815e2…e9a59`, review `371d008a…f3b4`, focused 15/15 | Seluruh 22 unit Q asli, client/API dan kontrol tetap wajib; finalisasi output fail-closed. Import parser terikat hash `305f253d…763d3d`. Belum ada build/control Android Q0 aktual. |

Snapshot tepat gabungan 17 file `6DGAGR` lulus **523 tes, 517 pass, nol fail,
enam skip**. Seluruh 248 record sumber dan 13 hash approved cocok. Batch terbit
pada `093186305049a5e0b0b369f49e9c137d76372330`; HEAD/run diperiksa sebelum
tiga dispatch unik: [VINTF 48097646131](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48097646131),
[namespace 48097663136](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48097663136),
dan [Q0 48097756829](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48097756829).
Hasil aktual belum diterima. Satu watcher per run mengambil laporan kecil saja.
Draft SELinux, DT guard, power, vibrator, init proof dan recovery dikecualikan
sampai freeze/review masing-masing selesai. Audit stock `48092829879` masih
berjalan dengan watcher tunggal yang sudah ada. Seluruh gate kesiapan tetap false.

Koreksi identitas tool DT kini frozen di `first-stage-dt-audit-identity-freeze-Ho4P13`,
manifest `aac279d2…b051f`, patch `62a48631…f09964`. Parent mencocokkan keenam
file/snapshot/log dan membaca patch. Focused **42/42**, workspace **545/539/0/enam
skip**; perubahan hanya script/test/doc. Empat tool paket memakai canonical path,
exact dpkg owner/installed amd64 serta hash/metadata stabil; `nlink=1` input
independen dan output eksklusif tetap wajib. Path/nlink kegagalan lama tetap
unproved. Review independen masih berjalan; native/libfdt/stock DT belum ada.

Tiga hasil baru pada `0931863` harus dibedakan dari persetujuan source:

- [VINTF diagnostics 48097646131](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48097646131)
  selesai failure strict. Report 52.680 byte SHA-256
  `20ec3803ad9390a4ccf812732a20406f4a15307a6d7f546958970bc2252ea13d` menyimpan
  tepat satu binary-only/GNU-only key pada dynsym 280 `DOCDET_1.0`: binary
  `GLOBAL OBJECT DEFAULT ABS`, size 0, verdef/versym 2; GNU menampilkan nama
  tanpa suffix versi sehingga parser teks memberi null. Kedua sisi 13 export.
  Tujuh Hexagon/1.299 ARM tetap tercatat, 15 input utuh dan cleanup lolos. Ini
  bukti mismatch presentasi yang kini konkret; aturan GNU independen dan koreksi
  parser masih ditelusuri, tanpa skip ARM atau pelemahan equality.
- [Q0 48097756829](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48097756829)
  selesai failure baseline sesudah **22/22 unit asli Q dibangun kedua ABI**.
  Report 98.442 byte SHA-256
  `2c008eb9d16f70088bce178dc66c1e702a01d0fe53f035a78a39558727304996` dibaca.
  API static Q asli hadir, strong closure dan locale lolos, 13 kontrol publik
  donor/rebuild per ABI lolos dengan status/error identik. Export donor 730/711
  versus rebuild 1.333/1.327: 24/11 nama donor hilang dan 627 baris tambahan per
  ABI. Dari 33 kontrol injected, 31 lolos tiap ABI; `replace-framework-manifest`
  dan `models-converters-halgroup` gagal. Seluruh 768 input dan source utuh.
  Weak gaps tetap dilaporkan; full ABI/drop-in, baseline dan VINTF ROM false.
  Owner menelusuri kegagalan kontrol/surface tanpa menghapus gate.
- Namespace `48097663136` masih menunggu watcher tunggal; belum ada klaim runtime.

Investigasi liblp `48094778323` memperoleh dua member kecil via total 8.000 byte
HTTP range. CRC/size cocok; digest seluruh artifact tidak diverifikasi dan
binary/image/inventaris tidak diunduh. Actual command `SIGABRT`, error null,
dengan fatal `utility.cpp:171 CHECK slot_number == 0 || slot_number == 1`.
Source pinned membedakan semua raw metadata copy dari dua slot pembaca A/B;
harness lama mengirim raw slot 2 ke public `ReadMetadata`. Koreksi frozen
`3fe18849…fbf1cd4` mempertahankan empat skenario dan mewajibkan round-trip
primary+backup **setiap** raw slot, public reader hanya 0/1 serta kontrol lama
byte-identik. Focused 26/26, review independen berjalan; native baru belum lolos.
Review DT identity selesai approved, record `03724e14…8994`, focused reviewer
42/42. Kedua koreksi memerlukan snapshot terpilih dan satu retry masing-masing.

Pengguna kemudian memberikan izin umum baru: **"kamu sudah  boleh menulis
partisi"**, diteruskan dari sesi sebelumnya ke sole parent
`ses_da9b218a7ffeV8dDPZoWzth8kT`. Ini menggantikan larangan umum terdahulu;
belum ada target/image transaksi yang dipilih atau partisi ditulis. Izin bukan
bukti kesiapan. Format/erase/dekripsi data, reboot dan perubahan SELinux aktif
tidak tercakup oleh pesan ini; task worker tetap offline.

Snapshot DT/liblp `Ie609b` lulus **539 tes, 533 pass, nol fail, enam skip**;
248 record dan seluruh 13 hash frozen cocok. Review liblp juga approved,
record SHA-256 `cdfe7420e808e410db3f4820fb87d654f9ecd7b627c98289dc8814949f26e8d8`.
14 file dipublish pada `2d2499ed5100a9fc521801f4b3a7241df140d963`; kedua
workflow didispatch sekali. Hasil aktual telah dibaca:

| Run | Hasil | Batas |
| --- | --- | --- |
| [liblp 48100473375](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48100473375) | Native build/control **lulus empat geometri asumsi**; semua raw primary/backup slot, public 0/1, import/export, compact readback, overflow/invalid-slot/korupsi/fallback lolos. Report 31.845 byte SHA-256 `c08742729af0aa6c03173bcb79145c305654b2c1afb8fb88abfad9fed8f7ca89`. Total lima ukuran 7.488.376.832, slack group 1.634.234.368 byte, source/report/manifest utuh, logical payload 0. | Metadata maksimum 64/256 KiB, slot 2/3, alignment 1 MiB/offset 0/block 4096 adalah asumsi. Ini belum geometri stock/hardware atau alokasi final. Binary `d4d58028bb8afd04ea5c52a3b9ba264051b25514147100f074aecefa5e721792` tetap di GitHub; semua gate ROM/flash/boot false. |
| [DT 48100685005](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48100685005) | Empat identitas tool paket lolos; unzip aktual `nlink=2`. Seluruh 36 input utuh dan cleanup lolos. Report 49.966 byte SHA-256 `7db2de7dfb7f04d191ab9f3a990d8617d53c718c61a5090fa75e9724dbbc0247`. | Reader gagal compile karena local `MAX_INPUT` bertabrakan dengan macro Linux 255, `-Werror` tetap aktif. Native/libfdt/DT belum dijalankan. Parent mengganti hanya nama definisi/pemakaian menjadi `DT_AUDIT_MAX_INPUT`, tetap 16 MiB; snapshot/build baru menunggu. |

[Namespace 48097663136](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48097663136)
sukses **subset kondisional**, report 579.433 byte SHA-256
`30f640d97ec48238c27fa9a862a322229d0a9291ce28e567bbc90e500d167578`.
Kedua branch hipotetis masing-masing lolos 14 observasi: empat baseline peran/ABI
dan sepuluh negative controls. Donor APEX libc/system netd dan pemisahan C++/
logging framework/vendor teramati benar. Semua 12 input, lima fsck serta cleanup
lolos. Setiap branch/ABI/sphal maupun vndk masih memiliki **258/293** root bergap
dan **293/293** perbedaan identitas provider relokasi. Full namespace/actual SKU
dan opsi tetap false. Follow-up baru `framework-sphal-routing` menelusuri root
HAL/caller serta candidate config eksplisit; audit subset sukses tidak diulang.

[Stock geometry 48092829879](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48092829879)
selesai failure `archive-download`, timeout sebelum autentikasi arsip/native
reader. Report 8.695 byte SHA-256
`e273c1782ae4a0ff31f4e7b4f5dd5723bd9611e71e5d1d1b252bd1906e2c0df2` dibaca.
Ukuran/MD5 masih expected, SHA-256 null, tidak ada candidate/member atau geometri
yang diamati. Flag integrity false berarti belum ada bukti pemeriksaan selesai,
bukan proof file berubah. Worker stock yang sama menyelidiki transfer bounded;
tidak ada watcher atau retry duplikat.

Freeze source power/vibrator/init proof diterima dan sedang direview independen;
belum ada native/service/hosted result. Recovery contract freeze awal **ditahan**:
review mereproduksi stale-success JSON sesudah retry output habis serta retry
yang mengikuti symlink/hardlink ke fixture luar output. Owner memperbaiki writer
dan regression sebelum freeze/review ulang. Draft ini tetap di luar publikasi.

Snapshot macro DT `mWwyGu` lulus **539 tes, 533 pass, nol fail, enam skip**,
dengan 248 hash sumber cocok; log SHA-256
`d2342fadee66d04a8cca835243806bd2179c89a32979e4c518e2943c79ac2814`.
Batch sudah terbit pada `66b7e5c54415fa0f2871668c385025e7633e2645`. Penerus
memeriksa HEAD dan seluruh 15 run terbaru yang sudah selesai sebelum mendispatch
**hanya DT sekali**, menjadi
[48108421719](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48108421719),
dengan satu watcher `sh_25685d0a0001j8pDd3jMggIO10` untuk laporan kecil saja.
Run sudah **sukses sebagai inventaris offline**. Report 143.942 byte SHA-256
`6531d9406beb9bc0f037dad6eda75e4df5ed8ac133293c9c6116c183fa6e35aa`
telah dibaca: reader libfdt dibangun, fixture valid dan empat kontrol penolakan
lolos, **5 DTB boot dan 20 entri DTBO** dibaca lengkap. Semua 69 input tercatat
(65 independen/empat tool paket) tetap identik; cleanup lolos. Inventaris properti
penuh tetap di GitHub.

Empat DTB boot pertama, bila diasumsikan disajikan tanpa overlay/mutasi pada
direktori default, memiliki teks fstab DT untuk **vendor saja** dengan sumber
`/dev/block/platform/soc/8804000.sdhci/by-name/vendor`. Ini bukan bukti pemilihan
bootloader atau penerimaan parser AOSP/Xiaomi. Source R menggunakan hasil DT
sukses tanpa menambahkan fstab ramdisk; branch fallback ramdisk awal secara
bersyarat memuat lima logical mount plus metadata. View `force_normal_boot`
ramdisk yang diukur kosong. Pemilihan DT/overlay/fstab, `NO_SKIP_MOUNT`, visibilitas
sesudah switch root dan ekuivalensi binary Xiaomi tetap unknown. Kontrak source
R-first/Q-next juga belum menyediakan tmpfs `/apex` pada dua lokasi AOSP yang
dipin. Tidak ada fungsi AOSP, init, mount Android atau image kandidat dijalankan;
seluruh gate boot tetap false.

Review freeze Power `8qSaB8` menahan persetujuan karena retry output yang habis
dapat meninggalkan JSON sukses, serta pemeriksaan ELF belum menegakkan tipe,
ukuran data yang relevan dan provider bernama pada VERNEED. Enam kontrol
strong/weak mereproduksi masalah ELF. Review record SHA-256
`877b31a72e551e603aa783fdf8f2d6eb6db25e73ea81191cf75397a6c14a1ea7`;
pemilik menerima koreksi. Vibrator juga tertahan pada pemilihan capability
amplitudo mode eksternal (mask valid 24), metadata ELF yang sama dan finalisasi
cleanup/output. Init proof tertahan pada guard workspace/temp, batas fallback
laporan dan false branch `B.AL/B.NV`. Koreksi init telah dikirim ke pemilik;
semua freeze awal tetap di luar publikasi sampai review ulang byte baru.

Decoder GNU VINTF `7GzmQY`, manifest
`e929e4f5f39fb4f8ca662d3d623e6f4409adc574f3f4fd9c628d882f699a129a`,
**ditahan review independen**. Dua belas incorrect acceptances dalam 24 kontrol
synthetic kedua ABI menunjukkan tiga koreksi wajib: kelengkapan tabel VERDEF/
VERNEED belum dibandingkan dengan raw inventory, provider GNU VERNEED dibuang,
dan baris dynsym/versym noncandidate rusak atau tidak konsisten dapat diterima.
Review record SHA-256
`b62769cdd41cd10ab5c38d861ac222c4d06be80aa92ecf3b8f736e0f62dc234d`.
Aturan offset GNU source terverifikasi dan raw export/downstream checks tetap
terjaga. Pemilik memperbaiki prefix consumer; freeze awal tidak dipublish.
Bukti aktual offset/versi `libdoc_photo.so` belum dikumpulkan dan tidak ada
klaim file nyata diterima.
Q0 diteruskan lewat worker baru setelah worker lama mencapai batas 100 balasan;
draft dipertahankan dan hasil export/kontrol gagal historis belum berubah.

Instruksi pengguna terbaru di sesi `ses_da97c395cffeQVlnI6Ehb3P5qX` kembali
**melarang flash, format, erase dan seluruh penulisan partisi HP**. Ini
menggantikan izin umum historis; seluruh kerja tetap offline dan gate
paket/flash/boot tetap false. Tidak ada partisi HP yang pernah ditulis.

## Keputusan system_ext setelah laporan partisi

Kelanjutan source saat parent `ses_da9579c27ffehqT4cmpy7k7WJH` belum memberi
hasil native baru. Review init AIzAMb meminta INIT-R4/R5 untuk retry laporan dan
diagnostik cleanup; review namespace BpwHZM meminta F1-F4 untuk output, kewajiban
provider dan sebab negative control. Keduanya tetap di luar publikasi. Freeze
Q0 pHbLPM dan Recovery eJ9nIl mendapat **source approval terbatas**, dengan
reviewer35/35 dan50/50; keduanya masih memerlukan suite snapshot tepat, dan Q0
memerlukan hasil native baru. Power vcQ4Uc, init G3vtR9, consumer Y03xtC dan stock
JZ8l0l menunggu review/snapshot tepat masing-masing. Vibrator tZd7wb ditahan
lagi pada provider conflict, penghapusan foreign output dan guard sebelum setup.
Replay fstab juga ditahan pada fixture mutation, pair readback dan urutan bukti
parser; source menyiapkan 49 skenario
dua variant; seluruh 98 observasi native belum dilakukan. SELinux draft lama
dipertahankan untuk successor karena tool worker lama tidak tersedia. Tidak ada
gate paket/flash/boot yang berubah; riwayat 5350/16/8 tetap belum terselesaikan.

Snapshot source terpilih Q0/Recovery `U69ILx` lulus **597 tes,590pass,nol fail,
7skip** dengan laporan/source kecil aktual; seluruh253records dan12frozenfile
cocok, termasuk10helperhistorical Q0. Log SHA
`32660c055a631a4b3972f76792b81e103a3d570036d6242d383c507336842e6d`.
Metadata review terbaru akan disertakan pada snapshot publikasi dengan source,
test dan workflow yang sama persis. Hasil ini belum build/control Q0 baru atau
validasi recovery/installer. Power vcQ4Uc ditahan lagi karena empat finding ELF
dan import closure; draf tersebut tidak disertakan.

Batch16files **UHKeCu** terbit pada
`7461c0def5bed28ad346be0aa59f963ae8cce6cf`; seluruhsource/test/workflow identik
dengan U69ILx yang diuji, tiga metadatafiles diperbarui. Q0 didispatch **sekali**
menjadi [48120970319](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48120970319),
dengan satu watcher laporan kecil. Hasil build/control baru belum direview;
run48097756829 tetap failure historis. Source kontrak Recovery terpublikasi,
tetapi tidak ada recovery/updater atau pemasangan yang dijalankan.

Run [Q0 48120970319](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48120970319)
kini selesai **failure baseline export**. Report151058byte SHA
`aa1d8d26038d0e29979da0171e459ad12ea832cfbb9a1d05e639abafae102c3f` dibaca.
Seluruh22unit/ABI, strongclosure dan public13donor/rebuild lolos dengan diagnostik
identik; **33/33 injected controls perABI kini lolos**. Dua source-backed harness
corrections berhasil, tetapi exactmultiset tetap730/711donor versus1333/1327rebuild,
24/11missingnames dan627additional/ABI. Seluruh771inputs/source unchanged dan
operationalchecks passed. Weak9/0donor versus9/1rebuild tetap unresolved; exact
donorABI/compiler/MIUIsource dan baseline belum terbukti. Tidak ada gate ROM naik.
InitG3vtR9 dan consumerY03xtC mendapat limitedsourceapproval; snapshot/publish/
hostedevidence mereka masih pending. StockJZ8l0l ditahan satu short-write detail
JSON; Powerworker capped perlu successor sebelum menyelesaikan empatfindingnya.

Mode default audit system_ext hanya membaca laporan kecil run `48017428758`.
Sumber calon `product_services` terbukti tidak ada, jadi tidak ada image
system_ext berisi, placeholder, atau wholesale Android 11 yang dapat dibuat dari
subtree tersebut. Opsi lain yang sedang dinilai adalah relokasi 586 provider
runtime nyata dari system donor ke partisi system_ext. Run `48037592728` telah
menghasilkan candidate provisional dengan inventory aktual dan copy persisted
ketat sebagaimana dicatat di atas. Opsi tetap belum dipilih sebagai layout akhir.
Canonical path baru memerlukan audit namespace,
SELinux serta konsumen linker terhadap layout final. Pin linker Q
`linker_config.cpp` mengharuskan search path dikanonisasi sementara permitted
path tetap literal; simulasi path harus mempertahankan perbedaan ini. AVB reserve,
image hash/ukuran hasil, dan alokasi final baru bisa dipatok sesudah build runner
yang lolos verifikasi metadata.

Angka kebutuhan simbol adalah hasil analisis inventaris, bukan jumlah kegagalan boot yang telah diuji. Pemeriksa memasukkan seluruh alternatif library dalam rantai `DT_NEEDED`; namespace dan urutan pemuatan belum disimulasikan. Versi pembaca yang baru juga menangani ARM IFUNC dan pencarian simbol global tanpa versi pada linker Android. Laporan awal sebelum perbaikan itu tidak boleh dipakai sebagai daftar patch.

Percobaan patch `DT_NEEDED` pada run 47926605688 memakai modifikasi ELF terprogram. Run 47950428318 kemudian timeout kedua ABI. Pemeriksaan salinan ELF nyata menemukan ekspansi `.dynamic` mengenai `.got` dan ekspansi mapping file mengisi BSS dengan metadata/debug. Redesign memindahkan tabel dynamic/string setelah BSS, mengosongkan BSS asli, dan menggeser tail file beserta section headers. Run 47966613991 mencapai linker tetapi ditolak karena pergeseran tail tidak menjaga alignment `e_shoff`; perbaikan alignment berikutnya diterima linker pada run 47971385467. DSO harness unwind kemudian diberi edge bridge eksplisit; run 47976240956 lulus QEMU dan native kedua ABI. Sebanyak 41 tes lokal dan pemeriksaan memori/alignment pada salinan libc++ nyata kedua ABI lolos. Provenance patch kini memuat `loadedDataPreserved` dan `zeroFillPreserved`, yang diwajibkan oleh verifier native dan runtime review. Ini tetap salinan diagnostik, bukan pemasangan ke image ROM.

## Susunan partisi

Pembacaan perangkat hanya mengambil properti hardware dan ukuran partisi. Perangkat melaporkan `vayu`, `msmnile`, partisi dinamis dan slot suffix kosong. Ukuran `super` adalah 9.126.805.504 byte; `boot` 128 MiB; `dtbo` 32 MiB; `vbmeta` dan `vbmeta_system` masing-masing 128 KiB. Ukuran ini cocok dengan susunan OTA vayu dan referensi device tree.

OTA vayu menggunakan group `qti_dynamic_partitions` untuk system, vendor, product, odm dan system_ext. Donor hanya menyediakan system dan vendor melalui updater untuk partisi fisik. Paket port perlu menghitung alokasi baru dari ukuran image akhir; rencana menyisihkan 4 MiB dari super untuk metadata. Ukuran transfer yang tertulis di OTA bukan bukti bahwa image akhir hasil modifikasi akan muat.

Run 47996562939 pada commit `36b4ee7fc6da27c877587dcae014efec6fb8e2de` memeriksa 12 operasi dalam `dynamic_partitions_op_list`: group stock 9.126.805.504 byte, dengan resize system 2.658.725.888, vendor 1.610.612.736, product 1.457.647.616, odm 1.179.648 dan system_ext 320.176.128 byte. Total stock 6.048.342.016 byte berada di bawah batas port usulan 9.122.611.200 byte. Selisih ini belum memperhitungkan image port akhir atau membuktikan alokasi metadata liblp. Tidak ada operasi updater dijalankan.

Kernel dan device tree harus berasal dari vayu. Ramdisk vayu memakai first-stage mount, partisi logical dan AVB. Donor tidak menyediakan ramdisk pada boot.img. Enkripsi data/metadata stock kini dihapus pada ramdisk kandidat dan fstab image vendor gabungan sesuai pilihan pengguna. Boot diagnostik dan vendor gabungan sudah dirakit; mount data dan permissive belum diuji. Data terenkripsi HP tidak diubah.

Firmware, modem, bootloader dan keymaster raphael tidak termasuk rencana port. Kedua updater stock memuat perintah menulis firmware; script pemasangan port perlu disusun tersendiri untuk layout vayu. Belum ada script stock yang dijalankan pada perangkat.

Recovery pengguna dilaporkan tidak mendukung Android 10; identitas build aktif belum diverifikasi. Alternatif TWRP resmi telah lolos audit image/signature dan ELF updater pada run 48007731929, tetapi belum diuji mount atau pemasangan. Recovery tidak dipatch. Jalur pemasangan diblokir sampai tersedia bukti kecocokan image, updater dan partisi dinamis port. SD card baru merupakan media penyimpanan: tidak ada chainloader, konfigurasi first-stage mount, isolasi data atau dukungan bootloader dari SD yang tervalidasi. Boot sementara juga belum aman untuk dicoba: fstab stock memuat `/data` dan `/metadata` bertanda `formattable`, serta mount persist yang dapat ditulis. Tidak ada boot sementara, perpindahan recovery atau instalasi yang dilakukan.

[Audit keselamatan boot](boot-safety.md) mencatat flag fstab, batas SD/dual boot dan pengaman builder paket. Builder kini memeriksa project gate `readyToPackage`, provenance recovery yang cocok dan gate neverallow selain validasi assembly lama. Plan aktual tetap menolak packaging walaupun assembly input mengklaim semua pemeriksaan lulus. Seluruh **47/47 tes lokal** serta tes pada run layout 47985385968 lolos setelah perubahan pengaman dan audit boot; angka ini bukan hasil boot atau recovery.

Inspeksi read-only kemampuan runner pada kernel HP `4.19.404R` menemukan `/dev/kvm` tidak tersedia, `CONFIG_VIRTUALIZATION`, `CONFIG_USER_NS` dan `CONFIG_PID_NS` nonaktif, sementara BinderFS aktif. Pemeriksaan tidak membuka driver, membuat mount, menjalankan init ROM atau menyalakan VM. Ini belum menyediakan jalur ROM native dalam container/VM yang terisolasi; runner userspace tetap hanya menguji komponen. [Perbedaan runner userspace dan boot penuh](native-runner.md).

Sesudah penambahan pemeriksa runner, seluruh **49/49 tes lokal** lolos. Parser lokal juga menghasilkan ulang isi laporan fstab/AVB run 47985385968 dari laporan teks kecil yang diunduh. Tidak ada pemeriksaan image besar di HP atau uji boot baru.

Sesudah penambahan parser dynamic partitions, **50/50 tes** lolos pada run layout 47996562939. Laporan JSON baru telah dibaca dan hasil fstab/AVB tetap sama: tujuh image, delapan hash cocok, satu chain key identifier cocok, cache utuh. Enkripsi `/data` stock memakai `aes-256-xts:aes-256-cts:v2+inlinecrypt_optimized+wrappedkey_v0` serta metadata encryption `aes-256-xts:wrappedkey_v0`, dengan key directory `/metadata/vold/metadata_encryption`. Pengguna kemudian memilih kandidat tanpa enkripsi; penghapusan flag akan diterapkan pada berkas kandidat, tanpa menganggap data terenkripsi HP dapat dibuka oleh donor Android 10.

Run 47998854348 menyelesaikan persiapan tersebut pada commit `1a2fc3833dac583075c1e5e589bd2dfad964640e`, dengan **56/56 tes** lolos. Ramdisk gzip kandidat 826.466 byte memiliki SHA-256 `199fc915e93ce70168fb7f2c6ac60582f5c88be1c3c37c4a9bf9900c3613da72`. Fstab ramdisk dan overlay vendor identik dengan SHA-256 `dd863280d5efc5ede94abda7d7af1589aef39e83fa1e30b69b218282ff7143ca`; masing-masing menghapus flag pada `/data` dan dua entri SD. Init ramdisk, sebelas entri lain serta metadata tetap terjaga. Init donor mengandung string `androidboot.selinux`/`permissive` dan mengimpor `security_getenforce`/`security_setenforce`, tetapi belum ada validasi alur kontrol atau dukungan kernel. Ini input assembly terpisah, bukan boot image bertanda permissive atau ROM yang sudah diuji.

## Adaptasi vendor yang masih diperlukan

VNDK 30 menyediakan library grafis dan audio yang tidak ada pada donor, tetapi membawa kebutuhan tambahan, terutama unwind `LIBC_R`, logging `LIBLOG_R`, dan binder NDK 30. Menyalin VNDK lengkap belum memenuhi kebutuhan tersebut. Penggantian library inti harus dibatasi pada namespace yang sesuai dan diperiksa terhadap ABI, perilaku binder serta framework Android 10.

Review lanjutan memakai empat ELF overlay asli setelah checksum bundle/file, versi ROM, dan simbol wrapper diverifikasi. Skenario stock VNDK 30 menghasilkan kembali 54 kebutuhan, overlay grafis menyisakan 52, dan penambahan kandidat liblog vayu dalam lookup menyisakan 32. Dari 32 itu, 20 berkaitan dengan unwind `LIBC_R`, dua dengan `AIBinder_markVintfStability` pada ARM32/ARM64, dan sepuluh dengan konstanta MIME pada library media ARM32. Audit gabungan run 47914885796 kemudian memakai ELF overlay media yang benar-benar dipatch: sepuluh gap MIME hilang, tersisa 22 kebutuhan dan nol dependensi bernama tanpa provider dari 1.890 akar. Kandidat unwind/Binder belum dimasukkan sebagai dependensi patch pada model itu. Library VNDK 30 dan liblog belum dipasang ke image; konfigurasi namespace dan perilaku runtime ROM belum diuji. [Rincian hasil dan langkah adaptasi](runtime-followup.md).

Audit berikutnya, run 47980308288, memverifikasi bundle runtime 47976240956, provenance pelestarian data/BSS, kedua ELF libc++ patched beserta versi simbol/urutan dependensi dan input transitif Binder/logging. Skenario tambahan menghasilkan **nol gap simbol dan nol dependensi bernama tanpa provider dari 1.890 akar**. Kontrol lama tetap 54/52/32/22 gap. Hasil nol memakai union optimistis rantai `DT_NEEDED` dan penempatan provider hipotetis; ia tidak menyimulasikan namespace atau urutan pemuatan ROM. File diagnostik nyata telah diperiksa, tetapi belum ada runtime disalin ke image port. Hasil ini menggantikan angka 22 sebagai skenario audit terbaru, tanpa menyelesaikan SELinux, VINTF/HAL, IPC driver atau boot.

`compat/graphicbuffer-lock.cpp` adalah kandidat bridge untuk pemanggilan lama `GraphicBuffer::lock(unsigned int, void**)`, yang digunakan `libalRnBRT_GL_GBWRAPPER.so` pada ARM32 dan ARM64. Bridge meneruskan argumen ke overload Android 10 dengan dua output opsional bernilai null. Workflow build memeriksa keberadaan overload pada inventory donor, menguji penerusan argumen dan status dengan mock host, serta membangun kedua ABI untuk API 29.

Run overlay berhasil menambahkan dependensi shim ke kedua wrapper pada salinan image vendor. Image ext4 stock memakai `shared_blocks`; salinannya diproses dengan `e2fsck -E unshare_blocks` sebelum dimount untuk ditulis. Wrapper mempertahankan simbol import/export dan urutan dependensi lama. Owner, izin dan label SELinux keempat file dipertahankan; image hasil patch lolos `e2fsck` dan cache stock tidak berubah. Artifact berisi bundle overlay 27.875 byte dengan SHA-256 `fc8822ebc3c4a7c259d2a5233781c8032fbbf5db53a79ff85a065098be856f55`. Image percobaan tidak disimpan sebagai ROM; namespace dan operasi grafis pada hardware belum diuji.

Overlay media terpisah pada run 47914015130 menambahkan bridge sepuluh konstanta MIME ARM32 ke `/vendor/lib/vndk/` dan menambahkan satu `DT_NEEDED` pada `libstagefright_omx.so` di direktori yang sama. Simbol/versioning dan dependensi lama tetap utuh; checksum source/bridge serta nilai pointer diperiksa. Dua file mempertahankan owner, mode dan label SELinux; `e2fsck` lolos dan hash cache vendor stock tidak berubah. Bundle berukuran 84.520 byte, SHA-256 `3585f2b9e7e31cd4d4fdb340e8f15b87c775d97bb4e29e07fbb896b7c35907fa`. Overlay grafis dan media belum dirakit bersama pada image ROM lengkap; namespace dan eksekusi codec belum diuji.

Vendor vayu meminta kebijakan SELinux 30.0; donor menyediakan platform dan mapping 29.0. Mengubah nomor versi di vendor tidak membentuk mapping atau aturan yang hilang. Adaptasi perlu menyediakan kebijakan yang cocok dengan platform Android 10 beserta domain dan label hardware vayu. Kompilasi kontrol memakai kebijakan asli donor dan berhasil; perbandingan vayu berhenti pada input wajib yang tidak tersedia. Uji ini tidak memuat kebijakan ke kernel HP.

Pemeriksaan berikutnya menggabungkan kebijakan lengkap asli vayu sebagai kontrol dan berhasil mengompilasinya dengan `secilc -m -M true -G -N -c 30`. Perbandingan terhadap berkas konteks Android 10 menemukan 55 tipe donor yang tidak dideklarasikan dalam gabungan tersebut. Run kandidat 47894276525 berhasil mengompilasi penambahan 76 tipe dan 702 pernyataan donor bersama gabungan vayu. Enam atribut donor diberi nama terpisah agar tidak bertabrakan; seluruh 55 tipe label konteks kini tercakup. Hanya aturan yang langsung melibatkan tipe tambahan disalin, sementara domain bersama memakai aturan vayu. Opsi `-N` menonaktifkan pemeriksaan neverallow, sama seperti kompilasi kontrol sebelumnya. Keberadaan tipe dan keberhasilan kompilasi belum membuktikan kecocokan izin domain bersama, label runtime atau perilaku framework; kandidat belum dipasang atau dimuat pada perangkat.

Run 47923346501 mengulangi kontrol dan kandidat tanpa `-N`. Stock vayu lolos, tetapi kandidat gagal 16 pemeriksaan `neverallow` pada delapan allow yang disalin. CIL stock mengandung 5.350 pernyataan neverallow; hasil ini membatalkan anggapan bahwa kompilasi sebelumnya sudah cukup sebagai kandidat assembly. Konflik melibatkan layanan vps/perf/UCE, ashmemd dan kapabilitas install_recovery. Aturan terlarang tidak dihapus atau dilemahkan untuk memaksa kelulusan. [Rincian](selinux-neverallow.md).

Manifest vayu memakai target FCM 5 dan beberapa layanan AIDL Android 11. Framework donor mendeklarasikan VNDK 29 dan matrix hingga FCM 4. Parser libvintf asli donor sudah dieksekusi pada run 47923272873 dan menolak ketiga fragmen AIDL serta manifest/matrix utama vayu di kedua ABI. Memilih vendor hybrid atau backport layanan harus disertai penyesuaian implementasi HAL dan pemeriksaan VINTF; mengganti deklarasi versi saja belum cukup. [Perbedaan power/lights/vibrator yang telah dibaca dari konfigurasi asli](vintf-hal-followup.md) dan [temuan namespace donor](namespace-runtime.md) merinci pekerjaan yang tersisa.

## Integrasi offline berikutnya

Parent penerus `ses_da93b3390ffeIJeZl2bRfMDBMe` memeriksa HEAD `7461c0d` dan
Actions sebelum melanjutkan: tidak ada run aktif atau antre. Q0 `48120970319`
tidak diulang. Tujuh file init G3vtR9 yang disetujui pada source akan diuji sebagai
snapshot tepat di atas baseline tersebut sebelum publikasi dan pengumpulan
bukti statis pertama. Ini belum bukti handoff init atau permissive boot.

Koreksi fstab `0f61Xp` dan framework `mwGVxw` kini frozen untuk review independen;
hasil unit/workspace mereka belum menggantikan snapshot integrasi atau hasil
native. Draft Power dan vibrator disimpan sebelum penugasan satu successor untuk
masing-masing worker yang mencapai batas sesi. Seluruh pekerjaan tersebut tetap
di luar publikasi sampai review selesai. Ashmem execution pin tetap null;
5350/16/8 historis dan semua gate paket/flash/boot tetap belum selesai.

Snapshot init **Ujn1ST** kini lulus **621 tes, 614 pass, nol fail, tujuh skip**;
seluruh 260 record source tetap identik dan tujuh file cocok dengan freeze
G3vtR9. Log SHA-256 `7ade9abc8a8746903baa9c2a172cba7be931dddea8aba96b64b254ee556d6f1a`.
Hasil ini memvalidasi source terpilih dan replay laporan kecil, belum hasil
pengumpulan ELF di runner atau proof handoff/boot. Koreksi stock z9PpZW dan
ashmem LytaHZ juga masuk review independen; ashmem tetap diblokir oleh pin null
dan helper closure yang belum disetujui.

Init terpublikasi pada `fa5186b5a3dc5023496952de6ad32ac61c9c7f24`; satu run
[48127701380](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48127701380)
selesai sukses dengan **bukti statis yang masih memblokir proof boot**. Report
330820 byte SHA `1cf00f49c654593dbc36d2c62990b5684da0691070e46f86210b9870e38c5f81`
mencatat verifikasi ulang 237 kata proyeksi, enam batas fungsi, sebelas window
tambahan, sebelas pointer dan enam binding PLT donor; tujuh source hash cocok,
kedua ZIP utuh dan cleanup lolos. Nomor execve/SVC adalah observasi raw; init,
syscall dan kernel tidak dijalankan. Window helper policy donor masih tidak
lengkap dan seluruh proof global handoff/dataflow/kernel-policy tetap false.

Fstab 0f61Xp mendapat limited exact-source approval; hasil Actions baru di bawah
menyelesaikan 98 kontrol source mock, tetapi tidak memilih DT/fstab Xiaomi atau
menjalankan mount. Pemilihan consumer Y03xtC diterbitkan dengan tujuh file Q0
historis dipertahankan; Q0 tetap berhenti pada hash consumer sebelum evaluasi
decoder. Framework mwGVxw ditahan empat blocker source. Power yOl7TK kini mendapat
persetujuan source independen untuk tepat 22 file dan tujuh dependensi baca-saja;
snapshot terpilih berikut lulus. Vibrator V6MjI1 kembali ditahan karena ledger
integritas menghilangkan `scripts/audit.mjs`. SELinux 8QTY0N ditahan tiga blocker
source. Tidak satu pun hasil ini membuktikan native ABI, HAL, SELinux, ROM atau boot.

Snapshot consumer+fstab **C4XO10** lulus **681 tes, 674 pass, nol fail, tujuh
skip**, dengan seluruh270records dan13sourcefrozen tetap identik. Log SHA
`9276488c0c955edc3332172d53af56fdfd398b1fab6aea8e95c012d84e396a4c`.
Ini masih validasi source/replay kecil sebelum hasil audit ROM dan native fstab.
Koreksi stock z9PpZW mendapat source approval independen dan kini tercakup dalam
snapshot terpilih parent di bawah; arsip OTA belum terautentikasi dan geometri
native tetap tidak diketahui.

Run [fstab 48129382363](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48129382363)
pada `cb97b5552d66584f0f3f51523113484cecf592be` selesai sukses dengan status
`completed-native-source-mocks-only-actual-selection-unknown`. Laporan kecil
481.337 byte SHA-256
`4b2a280b5bb4e8dca6377474164fbb2cea5ee303cbbfe1d447b2147ce695e5` mencatat 13
sumber pinned, tujuh proyeksi AOSP, 144 rekaman bukti, 98 kontrol, 11 skenario
dan 373 rekaman integritas; error kosong, rehash input dan cleanup lolos. Parser
dan selector AOSP berjalan pada fungsi sumber terproyeksi, tetapi filesystem,
property dan directory I/O dimock. Pemilihan DT/fstab Xiaomi, overlay, perilaku
mount, equivalence binary Xiaomi, first-stage mount loop/root switch, `/apex` dan
fallback Q tetap tidak terbukti. Tidak ada init, mount atau device yang dijalankan.

Run [consumer 48129366223](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48129366223)
pada commit yang sama gagal sebagai `blocked-incomplete-consumer-audit`.
Laporan 54.202 byte SHA-256
`caa90791d107bfbdcfb419a9eb8149f51c6294aa151a002b3fda6e4a8a29e6cb` memuat
1.299 tabel ARM yang diparse dan tujuh ELF Hexagon yang dikecualikan secara
eksplisit. Pemindaian berhenti pada
`/system/lib64/libdoc_photo.so` (ELF64 EM_AARCH64 DYN, SHA-256
`bf2bf4773c586843c63508218b9b72d18931837defc008bb22db480a7351f1a0`): strict
GNU export cross-check menemukan satu key binary-only dan satu GNU-only untuk
ABS OBJECT `DOCDET_1.0` dynsym 280. Penyebab discrepancy belum dipastikan;
tidak ada label versi GNU yang diterima dan tabel ELF tetap ditolak. Baris
`pthread_once@LIBC` terpisah juga tidak ada di inventory. Semua 15 input tidak
berubah, cleanup mount lolos dan error cleanup kosong. Audit lengkap, cakupan
seluruh ELF serta kompatibilitas konsumen tetap tidak terbukti; jangan
melonggarkan kesetaraan atau mengasumsikan penyebab. Retry menunggu diagnosis
terbatas, review source baru dan pemeriksaan Actions.

Review statis independen init menerima hanya observasi baru dari run 48127701380.
Analisis ulang 518 kata instruksi cocok dengan tujuh hash source. Relasi callback
bersyarat `0xb5250 -> 0x752c4` tercatat; destructor `0xb5240` menuju RET satu
kata, sedangkan slot alternatif `0xb5248 -> 0xb10d0` belum diperiksa. Pelestarian
argv/envp dan dispatch entry donor masih belum terbukti; helper policy memiliki
1.531 kata yang belum dikumpulkan. Prioritas adalah melengkapi reader
`0x9ba24..0x9bc5c` dan setup `0x72690..0x72bd0`, kemudian dispatch donor dan ekor
helper. Tidak ada kewajiban proof global atau gate yang naik.

Snapshot integrasi tepat **PLlF96** di atas remote HEAD
`cb97b5552d66584f0f3f51523113484cecf592be` memuat 22 file Power yOl7TK, tujuh
file stock z9PpZW, dan empat metadata proyek. Seluruh 292 rekaman remote serta
freeze/dependency hashes diverifikasi. Snapshot lulus **747 tes, 740 pass,
nol fail, tujuh skip**, log SHA-256
`3263ab968907912afa8d96a07e9b810b0c3f9e435cdd5dc9b8f109a51733730a`, lalu
dipublikasikan pada commit
[`718bc2c01432a727ccf0df4a74e1853498e625e8`](https://github.com/lyanteo/vayu-miui-a10/commit/718bc2c01432a727ccf0df4a74e1853498e625e8).
Run Power `48144083142` dan stock liblp `48144010574` dihentikan di prasyarat
suite JavaScript pada snapshot tersebut, sebelum build Power atau pengunduhan
arsip stock. Log stock menunjukkan satu kegagalan pada uji pair-output Power
`complete pair is revalidated after later initial AND retry writers without
relying on exceptions or cached booleans` (uji 247; `true !== false`); 746 uji
lainnya pass/skip. Report Power `blocked-workflow-prerequisite` dan tidak
mencatat input terverifikasi. Koreksi terisolasi pada finalisasi/pemeriksaan
pair-output Power sedang dikerjakan; jangan mengulang dua workflow ini sebelum
freeze baru, review, dan snapshot terpilih lulus. Review Power
`124fb089822b7657ae09bd81f48cc7bef96cafb8d94dea9bfe2b9712a4d2113b` dan stock
`c0f9c2699195a55d482164733f67e6e88d2d4e12f433b80f7c408101a49aff69` tetap
source-only, bukan bukti native ABI/ROM/boot. Gate paket/flash/boot tetap false;
arsip OTA stock belum terautentikasi dan geometri perangkat belum diketahui.

Snapshot gabungan vibrator V4 dan framework routing Nb0IYM `HL1xr5` lulus **937
tes, 930 pass, nol fail, tujuh skip**; 319 source records tetap cocok. Snapshot
31 file diterbitkan pada `9eb0afcf8a0721d3fb17b106e008b6bac0626793`. Dua workflow
didispatch sekali pada commit yang sama. Vibrator `48152312836` gagal sebelum
compile Android akibat strict GNU version auxiliary parser; laporan menyatakan
host core controls lulus, tetapi tidak ada ELF/provider/ABI audit tervalidasi.
Framework `48152313032` gagal di suite source pada Power test 247/401 sebelum
report atau image scan; ini bukan hasil routing. Kedua log/report kecil dicatat
di [handoff](session-handoff.md). Tidak ada retry.

Delta koreksi Power `DkfENV` lulus focused 11/11, tetapi fresh review memblokirnya
pada close/reopen gap akuisisi descriptor retained. Run Power lama `48144083142`
dan stock geometry `48144010574` tetap gagal prasyarat; native compile/archive
tidak berjalan. Init follow-up ditahan tiga temuan source dan dikembalikan ke
builder sama. SELinux B1–B3 koreksi sudah
frozen delapan file dan kini mendapat **limited source approval**: review independen
memeriksa 858 input record, 375 source/header, 50 tree, 44 C unit, tiga patch,
581 protected file, serta focused 48/48. Approval hanya untuk source; NDK/native
build, init/header probes, ROM policy load, boot dan perangkat belum diuji.
Fstab parser native lane mendapat limited source approval dengan blockers:
freeze hanya menguji satu parser path, workflow tidak mengonsumsi final-pair
verification marker sebelum append/upload, dan kesetaraan fixture mencakup
projection field saja. Source lama/preservation tetap utuh; successor eksklusif
memperbaiki ketiga hal. SELinux B1–B3 mendapat limited source approval dan
snapshot tepat `XdQnnQ` pada baseline `9eb0afc` lulus **985 tes, 974 pass, 0
fail, 11 skip** (327 source records utuh; log SHA-256
`26b019d4862ac15ee2f193f59aed83f063ff0a59d0382c5009df3e7b9ead108f`). Snapshot
belum dipublikasikan atau didispatch; NDK build dan init/header probes belum
dijalankan. Semua bukti ini tetap offline; gate paket/flash/boot false,
neverallow **5350/16/8** belum terselesaikan.

Review Power `DkfENV` diblokir temuan pin-akuisisi inode: `readLeaf` menutup FD
sebelum FD retained dibuka, baik sesudah rename maupun saat memakai pasangan
lama yang telah dikonfirmasi. Successor eksklusif menerima 22 file live yang
disimpan persis di `vayu-power-dkfenv-terminal-preserve-da8a-q7qz2C`; ia harus
menutup kedua jendela secara berkelanjutan sebelum review/snapshot baru. Run
Power dan stock lama tidak diulang.

Review consumer row-1 (`y2pfpH`) memberi limited source approval hanya untuk
integritas/replay dan strict rejection; completeness projection diblokir karena
metadata panjang/hash/truncation baris GNU dihitung setelah clipping dan cap
ordinal/string tidak disatukan ke status incomplete. Report `48129366223` tetap
tidak membuktikan sebab row 1; kandidat 280 terpisah dan `pthread_once@LIBC`
masih unresolved. Successor memperbaiki accounting/cap diagnostics pada file
consumer saja. Tidak ada scan ELF baru.

Review fstab native `U4Y12K` memberi limited approval hanya untuk satu parser
path dan fixture fields yang diproyeksikan; source freeze mendapat blockers pada
variant coverage, pemakaian marker final-pair oleh workflow, serta klaim
kesetaraan seluruh struct. Empat dari tujuh current live files berbeda dari
freeze saat diserahkan, dan disimpan sebelum successor mengambil alih. Historical
run `48129382363` tetap mocked source-function replay, bukan parser native,
Xiaomi selection, mount, atau boot.

Snapshot lokal tepat `bsExXz` memakai baseline `9eb0afc`, B1–B3 eight-file
freeze, dan metadata integrator; seluruh 327 source records cocok. Full suite
lulus **985 tes, 974 pass, 0 fail, 11 skip**, log SHA-256
`c9ccf9310175eee6838e70ef900e0ec8de7cf889c46e555ba71fa68ffdb0a223`. Snapshot
belum dipublikasikan/didispatch; tes ulang untuk snapshot metadata final masih
dibutuhkan. Build NDK/native Q belum dijalankan.

Koreksi ashmem R2/C1/H1 berikutnya frozen pada bundle 12 file `VvAVV1`
(manifest SHA-256 `c0d4d3b2a7fc9d3c41841c5c9cd42700b09f6280db0c6c0b8a70acc0e2337436`).
R2 menolak penghapusan/penggantian nama output final yang telah terlihat dan
mempertahankan entri asing; C1 membatasi ukuran setelah serialisasi serta
mencoba report, evidence, dan stderr secara terpisah; H1 mencatat seluruh closure
sebelum import dan rehash pada jalur sukses maupun gagal. Owner melaporkan fokus
74/74, satu full workspace 1.061 lulus/17 skip/0 gagal, replay dua patch yang
identik, serta 52 file historis tanpa perubahan. Review independen memberi
source-only approval (record SHA-256
`cbec7f69f9c3cd8e1ef87d2dfb42597dfed80cfb8dbdb07af1d65c314ddb95a7`), tetapi
mencatat bahwa cleanup yang menolak work-entry bernama tidak dapat sukses bila
jalur itu dicapai. Pin consumer tetap null, helper closure blocked/kosong, dan
kontrol native 0/47 dijalankan; belum ada publikasi atau dispatch.

## Batas hasil saat ini

Sembilan image kandidat telah lolos integritas AVB offline di Actions; installer
ROM lengkap belum dibuat karena init/first-stage, SELinux, VINTF/framework,
namespace, geometri stock dan recovery belum selesai. Arsip komponen tetap
tanpa installer dan tidak membuka gate kesiapan paket. Binder antarproses telah
lolos hanya di guest common 5.10; driver stock vayu dan interoperabilitas
framework/HAL belum terbukti. Tes userspace native lama juga tetap terbatas pada
harness terisolasi. Boot, kamera, audio, jaringan, sensor serta mount data tanpa
enkripsi belum diuji. Tidak ada partisi HP diflash atau ditulis dalam pekerjaan ini.

## Kelanjutan fstab native parser, 9 Desember 2026

Source freeze fstab-native tujuh berkas mendapat persetujuan independen terbatas
untuk integrasi parent saja (freeze SHA-256
`6845ba92df0e62fa165b710ac9c8001ef70ce08f5677fa07e1bc8a64480f7f4c`; review
`b37a3fb6c21a8ed7a73daca44bf22852a96b5937f91057f7ea2eafeb93be99f9`). Tujuh
berkas tersebut diintegrasikan secara lokal dan `freeze-manifest.json` diselaraskan;
belum dipublish atau didispatch. Uji fokus awal menemukan assertion test yang
mengabaikan koma serialisasi pada field JSON setelah field pertama. Assertion test
saja diperbaiki pada delta terpisah; implementasi parser, harness, dan workflow
tetap identik dengan freeze. Sesudah koreksi, uji fokus lulus **12/12** dan suite
JavaScript workspace lulus **1.097 tes (1.035 pass, 0 fail, 62 skip)**. Review
independen `ses_da8609f96ffeCaL28wE297SQYk` menyetujui delta test/manifest
untuk scope sempit saja; source freeze tetap terpisah. Hasil lokal ini bukan
build atau eksekusi native, pemilihan Xiaomi, mount, atau bukti boot. Run
`48129382363` tetap hanya replay source dengan I/O mock. Seluruh gate tetap false;
neverallow SELinux **5350/16/8** belum terselesaikan.

## Review lanjutan consumer/framework/init, 9 Desember 2026

Review read-only atas correction freeze
`vayu-consumer-row1-correction-freeze-boQGVv` (manifest SHA-256
`60e9e4edcf27456aec24a3814e532943d5035411cd5207d82d45f4b6ee2a7f2a`)
menolak integrasi: projection dapat tetap menandai audit lengkap saat baris
VERDEF/VERNEED atau header versi yang diharapkan hilang. Reviewer juga mencatat
mode file manifest `0444` tidak cocok dengan mode aktual `0400`. Freeze ini
merupakan revisi lane diagnostik VINTF consumer yang sama dengan `cS4Nt4`, bukan
perubahan framework/runtime terpisah; jangan gabungkan atau pilih file tanpa
seleksi byte-level dan review baru. Uji fokus yang dilaporkan adalah 49 lulus,
1 skip hosted-only, 0 gagal; penyebab aktual row-1 dan keluaran GNU `readelf`
nyata tetap belum dibuktikan. Tidak ada perubahan file worker, publikasi,
dispatch, native build, atau validasi ROM/device. Gate tetap false.

Review terpisah atas freeze consumer `vayu-consumer-row1-sealed-freeze-cS4Nt4`
memberi partial pass source saja, bukan integrasi: pengujian yang dijalankan
reviewer adalah **49 total / 48 pass / 0 fail / 1 skip**, bukan klaim manifest
50/49/1. Enam salinan replay di direktori freeze tidak tercantum dalam manifest,
meski byte-nya identik dengan tiga output yang tercatat. Patch replay, dependency
closure, dan invariants source diperiksa; actual row-1 cause serta ELF nyata
tetap belum terbukti. Perlu reseal/file-set lengkap dan rekonsiliasi angka test
sebelum seleksi integrasi.

Review source atas fstab successor F2q8Lm bersifat kondisional: tujuh file dan
preservation chain cocok, serta fokus 14/14 dapat direproduksi dengan metadata
shared read-only yang diperlukan. Manifest freeze successor masih memuat angka
lama **9** dan **1.080/1.018/62**, bertentangan dengan handoff 14/14; perlu
koreksi metadata dan review ulang. Payload tujuh file saja tidak mandiri untuk
tes tersebut. Ini tidak mengubah freeze fstab yang telah diintegrasikan lokal,
dan tidak menyetujui native/Xiaomi/mount/boot.

Review read-only atas freeze init follow-up
`init-handoff-proof-followup-da8a-newfreeze` juga memberi **HOLD**. Empat file,
closure helper, pin ROM, preservation, replay zero-fuzz, serta inventaris 379
entri cocok; bukti yang dicatat adalah fokus **16/16** dan suite snapshot
**1.099 total / 1.037 pass / 0 fail / 62 skip**. Blocker: `port-plan.json`
ditandai authenticated setelah validasi field terpilih saja, tanpa digest plan
yang diharapkan; sementara docs/report mengklaim autentikasi sebelum helper
import. Owner perlu mem-pin identitas plan, atau mempersempit klaim tersebut,
sebelum review source dapat menyetujui freeze. Init/policy/boot/device proofs
tetap tidak terbukti dan tidak disetujui.

Review Power descriptor-continuity freeze juga **belum memberi full freeze
approval**. Hash dan mode 36 entri seal cocok, dan perubahan dua file tampak
menutup celah descriptor yang ditinjau. Namun replay terisolasi dari tree freeze
menghasilkan **46/47**: ledger test awal gagal pada `sourceInputsUnchanged`,
meski log tersimpan melaporkan 47/47 dan hash-nya cocok. Selain itu, hash review
Power sebelumnya yang dicatat dalam freeze tidak sama dengan hash file review
aktual. Perlu rekonsiliasi replay/ledger dan review-record hash;
tidak ada native/hosted/ROM/HAL atau readiness approval.

## Pemulihan integrator, 9 Desember 2026

Pemeriksaan GitHub 06:20 UTC memberi HEAD `9eb0afc…` yang sama, 100 run terbaru
selesai, dan nol run aktif/antre/menunggu pada query status terpisah. Preservasi
896 berkas/15.598.755 byte cocok seluruh hash. Power supplement memulihkan input
`roms.json` yang hilang pada replay terisolasi; kontrol 46/47 kini dijelaskan oleh
ENOENT sebelum fixture dan replay dengan input pinned menghasilkan 47/47.
Review source/bytes terbaru masih berjalan; belum ada publikasi atau dispatch.

Fstab reseal 14/14, source correction init yang belum disegel, consumer correction
yang belum selesai, serta delta diagnostik vibrator V5 tetap ditinjau terpisah.
Delapan file SELinux B1–B3 sudah cocok dengan limited source approval terdahulu,
tetapi belum ada build NDK atau policy load baru. [Antrean kerja](work-queue.md)
mengikat langkah selanjutnya ke dependensi nyata. Semua gate paket/flash/boot
tetap false dan neverallow 5350/16/8 belum terselesaikan.

Reviewer Power yang terputus oleh rate limit sudah menyimpan replay independen
47/47 dan delapan kontrol descriptor tanpa FD tertinggal. Satu builder yang tidak
digunakan hilang dari seal supplement, sehingga integrator hanya menerima seleksi
source/dependensi persis yang lengkap. Snapshot Power+SELinux menjalani suite
penuh baru sebelum publikasi; source/runtime/boot tetap dibedakan. Review fstab
mereproduksi 14/14 untuk satu parser/proyeksi; belum ada bukti native baru.

## Publikasi Power/SELinux dan koreksi fixture Ubuntu, 9 Desember 2026

Snapshot tepat `m1XArJ` dipublikasikan sebagai commit
`f37442bbcc9a2f4fcce0660e404e3327aaeb99b3`: 16 file terpilih, 329 record
source, **987 tes / 978 pass / 0 fail / 9 skip**. Seluruh record tetap cocok;
SHA-256 log `a91b17255b36735434841bea69762e07f0c5ccd7052de7d5c6a58bab1367c0bc`.
Percobaan lokal sebelumnya `PfXyzq` gagal 176 fixture karena direktori temporary
induk Termux berizin `0500`; source yang sama lulus setelah memakai `TMPDIR`
OpenCode yang diizinkan. Riwayat kegagalan itu dipertahankan.

| Run aktual pada commit tersebut | Hasil dan batas |
| --- | --- |
| [Power 48259830204](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48259830204) | Gagal suite prasyarat; laporan `blocked-workflow-prerequisite`, build Power dan audit binding belum dimulai. |
| [Geometri stock 48259840062](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48259840062) | Gagal suite sebelum download/audit arsip; belum ada geometri stock baru. |
| [Routing framework 48259849179](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48259849179) | Gagal source-fixture suite sebelum input scan; tidak menghasilkan laporan routing. |
| [SELinux Q 48259859960](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48259859960) | Gagal tes fokus; build tidak dimulai. Suite akhir juga menolak source fixture aktual yang belum dibuat. |

Tiga suite umum masing-masing melaporkan **987 / 905 pass / 22 fail / 60 skip**.
Semua 22 kegagalan berada di tes SELinux yang mencoba membuat fixture pada path
Termux yang tidak ada di Ubuntu. Assertion Power terdahulu sudah lolos. Koreksi
memilih `LOCAL_TEMP` untuk fixture Android dan `os.tmpdir()` untuk host lain pada
tiga lokasi test saja. Source produksi, guard, compiler dan audit ELF tetap
identik. Simulasi pemilihan cabang Linux pada Android lulus **48 / 46 pass / 0
fail / 2 skip**; ini bukan eksekusi Ubuntu atau native build. Suite snapshot
terpilih baru tetap wajib sebelum publikasi/retry.

Replay vibrator V5 dari salinan checkout yang writable lulus **37/37** dengan
28 file tetap cocok; dua kegagalan reviewer lama berasal dari izin fixture.
V5 belum dipilih. Collector awal audio memiliki empat tes lulus dalam direktori
terisolasi, tetapi belum direview/dipublish/didispatch. Ia hanya menargetkan
permukaan vendor terpilih; framework donor, closure, routing dan hardware belum
tervalidasi. Catatan hash dan status historis dipertahankan dalam
[`integration-history-20261209.json`](integration-history-20261209.json).
Neverallow **5350/16/8**, gate paket/flash/boot dan larangan operasi HP tetap berlaku.

## Hasil setelah koreksi fixture dan penghematan kuota

Snapshot tepat **Z7ITMB** lulus **987 tes / 978 pass / 0 fail / 9 skip**;
330 record source tetap cocok, log SHA-256
`0f37e84ddcf7a1b65f1d037239a41f49161af8f6855dd7e3b24cc4fca182b479`.
Publikasi `04ddb6905dfd730f035c6c37d29add1558858f77` dan empat dispatch sudah
dipulihkan dari pekerjaan pending sesi lama; tidak ada dispatch duplikat.

| Run selesai | Hasil aktual dan batas |
| --- | --- |
| [Power 48263335313](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48263335313) | Source pin dan kontrol C++ host lolos. ARM32 menolak perbedaan field simbol GNU/raw row 17; ARM64 menolak alias dependensi compiler. Closure masih mempunyai kewajiban kind/size yang belum terbukti. Compile/link final dan layanan belum lolos. Input tercatat utuh. |
| [Stock 48263349776](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48263349776) | Suite hosted 987/927 pass/0 fail/60 skip. Whole-transfer deadline 45 menit tercapai: 207 request, nol retry, 3.448.242.176 byte diterima dan 3.439.329.280 committed dari 4.886.405.744 wajib. Arsip belum terautentikasi, native reader tidak berjalan, geometri unknown. |
| [Routing 48263360866](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48263360866) | Input/five fsck/cleanup lolos, tetapi serialisasi closure/inventory melebihi batas node. Nol kandidat config dan nol hasil fixture diterima; audit incomplete. |
| [SELinux Q 48263371928](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48263371928) | Fixture corrected lolos; source `q-property-service` terkena HTTP 429 pada helper lama. Empat belas input identik. Build native dan header probe belum dimulai. |

Kandidat lokal berikut menyiapkan diagnostik Power yang mempertahankan penolakan,
batas traversal routing yang sebanding dengan byte budget, pengambilan 18 source
SELinux secara berurutan dengan pin tetap, dan whole-transfer budget stock 90
menit dalam job 150 menit. Kandidat belum dipublish atau didispatch. Audio,
consumer dan init yang terputus disimpan lagi: 97 berkas/2.955.276 byte, SHA-256
manifest `c20950921ba0af9b1839f9f57eabc5aff42ecd0fb833db78266001dd669b0176`.

Pengguna melaporkan kuota HP 100 GB dalam dua hari. Tambahan subagent dan run
GitHub dihentikan untuk saat ini; kelanjutan dibatasi kerja lokal, checkpoint dan
output ringkas. Penyebab penggunaan HP belum diukur. Tidak ada gate readiness,
hasil SELinux historis atau batas operasi HP yang berubah.

## Integrasi source offline setelah `04ddb690`, 9 Desember 2026

Pemeriksaan read-only 13:55 UTC mengonfirmasi HEAD GitHub
`04ddb6905dfd730f035c6c37d29add1558858f77` dan nol run aktif, antre, menunggu
atau diminta. Empat run di HEAD itu sudah selesai; hasil dan batas pada tabel
sebelumnya tetap berlaku. Tidak ada retry atau pengunduhan ROM dari sesi ini.
Preferensi terbaru pengguna mengizinkan banyak subagent dengan tugas sempit,
handoff singkat dan bukti tersimpan; ini menggantikan pause subagent di atas.

Kandidat source-only berikut telah mendapat review dan pengujian lokal:

| Kandidat | Bukti lokal | Batas |
| --- | --- | --- |
| Koreksi core Power/stock/routing/SELinux | Snapshot `3RScc0`: 991 tes, 982 pass, 0 fail, 9 skip; 330 record tetap cocok; review delta independen pass-with-existing-lane-blockers | Strict ELF/closure tetap wajib. Mismatch Power, autentikasi arsip stock, kandidat routing dan hasil native build SELinux belum terbukti. |
| Collector permukaan vendor audio | 6/6 focused tests; review pass-with-limitations | Donor framework, closure provider/transitif, parsing/schema XML, konfigurasi efektif, service, routing, SELinux, driver dan hardware belum diuji; collector belum dijalankan pada ROM di runner. |
| Follow-up bukti init | 19/19 focused tests; review PASS_WITH_READINESS_BLOCKERS | Plan mendapat validasi field terpilih dan SHA sebelum/sesudah, bukan autentikasi seluruh plan. Tujuh helper wajib cocok sebelum import. Hosted collection dan keempat proof first-stage/dispatch/dataflow/kernel-policy masih belum terbukti. |
| Diagnostik VINTF consumer GNU | 51 tes, 50 pass, 0 fail, 1 skip; review pass-with-blockers | Multiset GNU strict tetap wajib. Projection hanya mencatat ELF tertolak; penyebab row-1 aktual, penerimaan row 280, `pthread_once`, audit hosted dan consumer coverage penuh belum dibuktikan. |

Suite integrasi audio+init pada snapshot `oO0M0H` lulus **1.012 tes / 1.003 pass /
0 fail / 9 skip**; 338 record tetap cocok dengan manifest, log SHA-256
`fc5d46b2d3eaefc88bdb1a2b085023dc6ecbbfe7f15751d0620a9127371d7833`.
Suite core `3RScc0` memiliki log SHA-256
`1fb4f6103c758e607dd48aa8203769a9d486875179d148399f2d06bf43800d49`. Snapshot
gabungan core/audio/init/consumer `vkYZ4T` lulus **1.023 tes / 1.014 pass / 0 fail /
9 skip**, 338 record tidak berubah; log SHA-256
`d26367bc868b5fbe736b9675a0f8b07dbf96e716f62a9271139677756b707512`.
Review byte lokal mencocokkan 29 file terpilih dengan live source/review serta
309 file lain dengan baseline; SHA-256 laporannya
`a9a35e045730e3ffea3e322cef7588f7b817f4175ab859c43e1d2d2de042e531`. Snapshot
ini belum dipublikasikan atau didispatch. Kelulusan tes tidak menggantikan
hosted audit Power, geometri stock, routing, SELinux, audio, init atau ELF consumer.

Perubahan hanya source/test/workflow/dokumentasi dan metadata plan. Komponen
tersebut belum dipasang ke image ROM; tidak ada ROM besar di HP atau operasi
perangkat. `readyToPackage`, `readyToFlash`, dan `deviceBootTested` tetap `false`;
5350 neverallow dan 16 kegagalan pada delapan allow SELinux tetap berlaku.

Review eligibility consumer tambahan menyetujui integrasi tiga file persis hanya
untuk source. Dua dependensi execution tetap menolak revisi ini: file live Q0
mem-pin consumer `3b444bdc7a1550211858302013a3e6efd98750e197376ec2732693c662e5b980`, sedangkan baseline terpilih masih mem-pin `305f253d…`; keduanya berbeda dari consumer baru. Closure helper ashmem belum lengkap dengan pin
consumer tetap null. Jangan menjalankan kedua importer itu atau memperbarui pin
hanya agar menerima source baru. Keduanya memerlukan seleksi dependency dan review
terpisah; review ini tidak memberi approval hosted, publikasi atau readiness.

Sembilan skip pada suite lokal mencakup tool AOSP/GNU hosted serta fixture
source/report opsional yang tidak disediakan. Tes synthetic/source yang lulus
tidak mengesahkan kontrol native atau GNU aktual yang dilewati tersebut.

Review akhir workflow audio menetapkan reporter Node TAP secara eksplisit dan
menyesuaikan ekstraksi hitungan ke footer `# tests/pass/fail/skipped`. Ini
menghilangkan ketergantungan format reporter lokal ketika output dipipakan di
Ubuntu; tidak mengubah collector atau hasil bukti ROM.

Pemeriksaan parent lama membaca file Q0 live dengan pin eksekusi
`3b444bdc7a1550211858302013a3e6efd98750e197376ec2732693c662e5b980` dan referensi
historis `305f253d…`. Pemeriksaan successor menemukan file live ini di luar seleksi:
baseline GitHub dan snapshot `k0QDgC` masih mem-pin eksekusi `305f253d…` tanpa
`consumerSelection`. Kedua konteks wajib dicatat terpisah; tidak ada pin yang
diubah atau dipilih ulang untuk menerima consumer baru.

## Finalisasi metadata oleh sesi kelanjutan, 9 Desember 2026

Pemeriksaan GitHub 14:34 UTC kembali mengonfirmasi HEAD `04ddb690` dan nol
run aktif/antre/menunggu; pemeriksaan tree 14:39 UTC mencocokkan seluruh 330 blob
baseline dengan remote. Empat hasil hosted pada tabel sebelumnya tetap berlaku.
Sebelum perubahan metadata, 56 berkas lokal disimpan dengan hash dalam
`vayu-before-final-da4ca-NBAWHt/preservation.json` di temporary OpenCode;
berkas draft di luar seleksi tetap dipertahankan.

Snapshot `k0QDgC` lulus **1.023 tes / 1.014 pass / 0 fail / 9 skip**, tetapi
belum menjelaskan perbedaan file Q0 live dan baseline terpilih. Log SHA-256
`36f5fdf69c38a1f873feb3ef66e6d613e7c00d3c87e7eaf64372df7b51de6c34`
hanya berlaku untuk snapshot tersebut. Temuan M1 pada review kontrak lama benar
untuk byte frozen yang diperiksa: file pin SHA-256 `6eef5fbe…` mem-pin `305f253d…`.
File live SHA-256 `8345e04f…` mem-pin `3b444bdc…`, dengan `305f253d…` sebagai
konteks historis terpisah. File live ini tidak dipilih atau ditimpa. Asumsi
kesamaan keduanya menghentikan persiapan `8xsbGe` sebelum manifest/suite;
direktori parsial tersebut bukan snapshot final. Koreksi metadata mencatat kedua
konteks dan tetap melarang eksekusi Q0 serta ashmem.

Snapshot final menggabungkan 29 path terpilih dan 338 record. Manifest, log suite
tepat dan review byte akhir disimpan di luar source; rujukan hasil final adalah
`vayu-final-review-da4ca.json` di temporary OpenCode. Keberadaan hasil sukses
harus dibuktikan dari receipt itu beserta hash manifest/log, bukan disimpulkan
dari suite historis atau sembilan skip. Publikasi dan dispatch tetap memerlukan
keputusan integrasi terpisah sesudah review serta pemeriksaan status GitHub.
Seluruh gate paket/flash/boot tetap false dan hasil neverallow **5350/16/8**
belum terselesaikan.

## Hasil commit `0155ac3` dan koreksi environment tes

Snapshot final `d4QTbw` dipublikasikan sebagai
`0155ac322efb47b00b7ee5d9f6996a8b547ec209`: 29 path terpilih, 338 record cocok,
**1.023 tes / 1.014 pass / 0 fail / 9 skip**. Log suite SHA-256
`8f493c6b908464fc3d8226b1ec0d6d5804e782152b872a5c960161f1f62cc2f3`.
Instruksi pengguna **“auto jangan tanya terus”** mengizinkan kelanjutan otomatis
sesudah review, suite tepat dan pemeriksaan HEAD/Actions. Ini menggantikan hold
publikasi/run dalam checkpoint lama; batas operasi HP tetap berlaku.

| Run unik, semuanya selesai failure | Hasil aktual dan batas |
| --- | --- |
| [Consumer 48334159287](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48334159287) | Suite prasyarat 1.023/962 pass/1 fail/60 skip; gagal tes negatif CLI sebelum restore/audit ROM. Tidak ada artifact laporan consumer. Log job `148410450059` SHA-256 `c20efa1b2fdd98aa95f850abd312b42d7e8b78c5ace93be42e27cb3d8223b538`. |
| [Routing 48334181802](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48334181802) | Suite prasyarat 1.023/962 pass/1 fail/60 skip; gagal pada tes yang sama sebelum input scan. Tidak ada artifact laporan routing. Log job `148410530915` SHA-256 `ccd1620f4cbf10f82ac0e0f1241e25c2be2c490c312c69b400c0c16fa3c044bf`. |
| [SELinux Q 48334170005](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48334170005) | Fokus hosted 50/48 pass/0 fail/2 skip. Source terpin dan lima perbandingan fungsi disiapkan; validasi cache berhenti dengan `Unsafe/duplicate cache provider entry`. Seluruh 435 input identik; native build, dua ABI dan ABI checks tetap false. Suite akhir 1.023/963 pass/1 fail/59 skip terkena tes negatif CLI yang sama. Report SHA-256 `d0f0caaf9869c1c9b33d2765172c0ea0f66e4bd931aa928e48cf466a3dfc4dbb`; log job `148410491748` SHA-256 `e2ca813878b3476749260cbe20f399ff398573a28d96ad5f37bc2261eee13fdb`. |

Tes negatif mewarisi environment GitHub yang sah, melewati guard, lalu mendapat
ENOENT laporan init sebelumnya. Koreksi hanya menetapkan
`GITHUB_ACTIONS: 'false'` pada environment subprocess tes, mewajibkan spawn tanpa
error, status 1 dan stdout kosong. Collector, workflow, tujuh helper/pin dan
guard produksi identik. Review independen menyetujui koreksi; fokus **19/19**
lulus memakai `TMPDIR` OpenCode. Percobaan fokus sebelumnya **19/14 pass/5 fail**
tetap disimpan: lima kegagalan `mkdtemp EACCES` berasal dari temporary induk
Termux yang tidak writable.

Pemeriksaan 15:22 UTC mengonfirmasi HEAD `0155ac3`, ketiga run selesai dan nol
run aktif/antre/menunggu. Snapshot berikut hanya memilih koreksi tes dan metadata,
dengan satu suite penuh tepat sebelum publikasi. Retry consumer/routing dipilih;
retry SELinux memerlukan koreksi manifest cache terpisah. Entri aktual yang
ditolak belum teridentifikasi, sehingga penyebab spesifik belum diklaim.
Q0/ashmem tetap diblokir, neverallow **5350/16/8** belum terselesaikan dan seluruh
gate paket/flash/boot tetap false. Tidak ada ROM/image besar diunduh atau operasi HP.

## Publikasi koreksi tes dan enam audit independen

Snapshot `9nGQfn` lulus **1.023 tes / 1.014 pass / 0 fail / 9 skip**, seluruh
338 record cocok, lalu dipublikasikan sebagai
`8a7d35d9da20498fde8a077eef9a5dc8367388b5`. Enam path terpilih hanya koreksi
tes negatif dan metadata; log SHA-256
`f7acd36ad12bc517314b2903da13880dc93cd2075c0e2505a3f5cf359c996129`.
Review source dan metadata independen menyetujui byte persis tersebut.
Instruksi pengguna untuk mempercepat dengan agen paralel mempertahankan tugas
sempit, handoff singkat, satu integrator dan unduhan laporan kecil.

Enam dispatch unik pada commit itu adalah consumer
[48338214811](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48338214811),
routing [48338226349](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48338226349),
Power [48338235315](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48338235315),
geometri stock [48338244431](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48338244431),
audio [48338253327](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48338253327)
dan init follow-up [48338263677](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48338263677).
Consumer/routing menguji ulang sesudah koreksi prasyarat; Power/stock menguji
koreksi reviewed yang belum pernah dijalankan; audio/init merupakan pengumpulan
pertama collector baru. Setiap run memiliki satu watcher; jangan dispatch ulang.

Audio `48338253327` selesai sukses sebagai
`audio-vendor-surface-collected-compatibility-unproved`: dua peran, nol error,
nol omission dan sebelas input identik. Laporan 827.573 byte SHA-256
`7e48cd2e34a3d84babb9ec9b44773bd78928b2a05f3dd015c71415e03c85ec2a` sudah
dibaca. Framework donor, closure provider/transitif, parsing/schema XML,
konfigurasi efektif, routing, layanan, hardware dan ROM tetap belum tervalidasi.
Empat laporan tambahan kini tersedia:

| Run | Hasil aktual dan batas |
| --- | --- |
| Consumer `48338214811` | Audit membaca 1.299 tabel ARM dan mengecualikan tujuh ELF Hexagon, lalu kembali menolak export GNU/raw `/system/lib64/libdoc_photo.so` (satu binary-only/satu GNU-only). Diagnostik baru tersimpan; penyebab spesifik masih ditinjau. Report SHA-256 `09113413891f5de146d602630f46f987c625dfe21e6845c3be7309768e0541c3`. Coverage penuh tetap false. |
| Routing `48338226349` | Audit masih incomplete: `JSON string exceeds bounded bytes before escaping`, nol file kandidat dan nol observasi fixture diterima. Report SHA-256 `352f27d4f01b404ba81da3769b2fb6ccd92599ae1df4569d20c8ef29ccaa9a50`. |
| Power `48338235315` | Pin/kontrol core host lolos, input tetap identik dan cleanup lolos. Strict ELF/compiler-dependency checks tetap menolak; diagnostik terstruktur aktual ditinjau terpisah. Report SHA-256 `02a21dfb6ce2f6ad9d3b7ecee055c87c214237e233b03019d93a9fc436c61503`. Compile/link final kedua ABI dan layanan belum diterima. |
| Init `48338263677` | Sukses `static-evidence-collected-global-proof-obligations-still-blocked`, nol error; tujuh helper terautentikasi sebelum import, plan hanya validasi field terpilih dan hash before/after, extraction bounded selesai dan kedua ZIP asli utuh. Report SHA-256 `49d3829b8ef871a11fb99e22a60676d470e278cb8df5db0e5fb736dd361ea344`. Init/kernel tidak dijalankan; argv/envp no-clobber, handoff, dispatch, cmdline enforcement dan kernel/policy acceptance tetap false. |

Geometri stock masih menunggu watcher yang sama. Agen terpisah menangani
kegagalan consumer/routing/Power dari laporan aktual dalam salinan baru;
kandidat tersebut tidak otomatis ikut batch SELinux berikut.

Koreksi manifest SELinux mendapat review independen dan delapan kontrol fokus
lulus. Validator menerima karakter `@` yang benar-benar dapat dihasilkan
producer VNDK/HIDL, mempertahankan pin provider dan penolakan path/duplikat/
ukuran/hash, serta menambahkan diagnostik entri yang bounded dan escaped. Entri
aktual yang ditolak run `48334170005` tetap belum diketahui. Source correction
ini menunggu suite snapshot baru dan satu retry SELinux terpisah; bukan bukti
native build, policy load atau penyelesaian neverallow **5350/16/8**.

## Kelanjutan snapshot SELinux dan bukti init

Snapshot tepat `lQIen7` lulus **1.026 tes / 1.017 pass / 0 fail / 9 skip**,
seluruh 338 record tetap cocok. Review source dan metadata independen menyetujui
byte yang sama. Snapshot dipublikasikan sebagai
`743d52039cb9e012aead059037945261a96172fe`; sesudah pemeriksaan HEAD/run, hanya
SELinux didispatch sekali menjadi
[48343005482](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48343005482).
Satu watcher mengambil laporan kecil. Geometri stock `48338244431` tetap
berjalan dengan watcher lama; tidak ada dispatch atau watcher duplikat.

Interpretasi statis independen init `48338263677` menerima enam window donor
lengkap: **2.398 kata mentah, 394 belum terdekode**, 132 target transfer langsung,
60 kecocokan PLT/GOT/RELA dan 72 target yang tidak cocok ke PLT. Kelompok 72 ini
bukan bukti provider hilang. Slot `0xb5248` terikat relocation ke `0x24214`,
thunk satu kata menuju PLT `_ZdlPv`; efek destructor dan status lifetime belum
terbukti. Tujuh helper/copy dan kedua ZIP utuh, cleanup lolos. Plan tetap hanya
validasi field terpilih/hash sebelum-sesudah. Tidak ada init/kernel/syscall
dijalankan dan seluruh proof global tetap false. Rincian ada pada
[follow-up init](init-handoff-proof-followup.md).

Handoff Power menautkan kegagalan ARM32 ke tokenisasi label GNU
`<OS specific>: 10` pada IFUNC `strcat`, dan ARM64 ke path compiler dependency
`bin/../sysroot`. Koreksi lima file lulus fokus 51/51 dan menunggu review
independen serta satu suite snapshot gabungan sebelum retry. Kewajiban
kind/size/provider yang terpisah tetap terbuka. Consumer/routing/audio memakai
tugas terpisah. Seluruh gate paket/flash/boot tetap false, neverallow
**5350/16/8** belum selesai; tidak ada operasi partisi HP atau unduhan ROM besar.

SELinux `48343005482` kini selesai **failure sebelum native build**: Gitiles
BoringSSL root pada revisi tetap `7cb5584227c12b41ba11407b98bf896cdbd3d833`
mengembalikan HTTP503 setelah reader retry terbatas yang sudah ada. Report
2.979 byte SHA-256
`fbb72df217be19ba2f8bea4b74350636f92633449d98a59e90665c6e608c9262` telah
dibaca; 14 input tercatat tetap identik. Tahap validasi cache belum tercapai,
jadi ini belum membuktikan koreksi HIDL lolos pada input aktual. Worker baru
menyiapkan pemakaian ulang evidence source pinned di runner; tidak ada retry
workflow tanpa perubahan reviewed dan suite snapshot baru.

Review Power menyetujui tepat lima file tanpa temuan; tiga kontrol independen
lulus dan fokus producer51/51/hash cocok. Byte sudah diintegrasikan lokal,
menunggu suite snapshot. Report ARM64 juga menyimpan 47 gap provider dan 26 gap
stock binding yang overlap; tipe/ukuran request belum terbukti, bukan ukuran
aktual dinyatakan salah. Koreksi tokenisasi/sysroot tidak menyelesaikan gap itu.
Pemetaan read-only memisahkan **16 OBJECT dengan ukuran request nol dan tiga
weak NOTYPE unik**, tanpa TLS. Seluruh 26 gap stock termasuk dalam 47 gap
provider. Rekaman kebutuhan bukti berikutnya tersimpan pada temporary OpenCode
`vayu-power-remaining-obligations-da47c.json`, SHA-256
`d554d7cf7fa4c1eae68137f8d1572f8dd9441f432fb40496c367e7c6a1d4095e`.
Lemma init lokal mengikat bypass `(S==1)==(R==1)` dan argumen bersyarat
`W0=(R==1)` dari sepuluh raw words, dengan R/S tetap unconstrained. Nilai nol,
reachability, lifetime dan enforcement global belum terbukti; tidak ada gate naik.

## Publikasi Power dan seleksi source berikut, 9 Desember 2026

Snapshot Power `eG8VrE` lulus **1.029 tes / 1.020 pass / 0 fail / 9 skip**;
338 record dan sebelas path terpilih tetap cocok. Review source serta metadata
menyetujui byte persis itu. Publikasi terverifikasi adalah
`56a8405fa2300749eb606575b26f544d8ec1ab60`, dengan log suite SHA-256
`624053b991ac4f35096f4bd5adf51b6d7ef9914224abb78c176bedba9170ffae`.
Retry unik [Power 48346943044](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48346943044)
masih menunggu hasil watcher yang sama; keberhasilan hosted belum diklaim.
Geometri stock `48338244431` tetap memakai watcher lama, tanpa dispatch ulang.

Review source baru menyetujui tepat **delapan file fstab** dari frozen
`R7mKp3`: tujuh source beserta embedded manifest yang tidak diubah. Scope
hanya satu proyeksi parser AOSP, jalur `proc_mounts=false`, enam fixture memori
sintetis dan satu kontrol openat ditolak. Build/native belum terbukti; dua varian,
kesetaraan Xiaomi, pemilihan fstab/DT, mount serta boot tetap belum tervalidasi.
Digest review SHA-256
`60ef9aa22327b06d335dd1f9bdaa7c0f33faf3c3413109d898022f5278037725`.

Review vibrator V5 menyetujui tepat **tiga file diagnostik**: script cross-build,
tes kontrak dan dokumen. Bukti replay tersimpan 37/37 hanya untuk 28 input yang
diautentikasi; bukan suite integrasi baru atau bukti provider native lolos.
Kondisi penolakan GNU tetap ketat. Run gagal lama `48152312836` tetap gagal;
laporan aktual SHA-256 `70e8d37646f082515214eda0f531afc4b42b9a69ed1fcd43c9638c0d4304419b`.
Penyebab record auxiliary belum diputuskan sebelum reparse hosted yang baru.
Seleksi gabungan ini menunggu satu suite penuh tepat dan review metadata;
hasil source review tidak dihitung sebagai hasil native.

Reuse source SELinux versi pertama tetap **request changes R1/R2**: ancestor
symlink harus ditolak sebelum cache miss, dan restore artifact memerlukan batas
compressed/expanded/entry/per-file serta validasi source run. Koreksi masih
terpisah dan belum dipilih. HTTP503 `48343005482` tidak menguji koreksi HIDL.
Riwayat lama yang dipindahkan dari plan dipertahankan utuh pada
[history integrasi](integration-history-20261209.json), agar plan tetap di bawah
128 KiB. Q0/ashmem tetap blocked, neverallow **5350/16/8** belum selesai, seluruh
gate paket/flash/boot false. Tidak ada operasi partisi HP atau unduhan ROM besar.

## Publikasi fstab/vibrator dan hasil runner berikutnya

Snapshot `i5uceI` terbit pada `3cbd9885475b5227a2a081406642fc1014bc31ba`: 14 path
terpilih dan 346 record cocok, **1.044 tes / 1.035 pass / 0 fail / 9 skip**.
Log suite SHA-256 `897e245854f401b3ae6f51821be694d4644e24a7bcc56cf634d7eeec67e3a656`.
Percobaan suite awal dihentikan timeout proses latar satu detik dengan log kosong;
sesudah tidak ada proses suite tersisa, bukti interupsi disimpan lalu satu suite
penuh di atas diselesaikan. Tidak ada hasil parsial dihitung sebagai lulus.

| Run unik | Hasil aktual dan batas |
| --- | --- |
| [Power 48346943044](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48346943044) | Failure `blocked-diagnostic-checks`. Source/core host 312 kontrol, kompilasi source Android dan generated binding kedua ABI lolos. Seluruh 998 input identik dan cleanup lolos. Audit keseluruhan tetap false; detail 7.407.083 byte SHA-256 `bb8a13d89c5a54022bb6810e45fcfab36dd3ca109397904faba84136834fbedd` dihapus karena batas laporan 4 MiB. Laporan kecil SHA-256 `9707b178ec114e68a97790a3154f40724bbc26a085da7c85c285d6ef8e7690bc`; blocker per ABI yang dibuang belum diketahui. Tidak ada layanan dijalankan. |
| [Fstab 48349146300](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48349146300) | Failure pada langkah audit. Log job `148464511007` 481.085 byte SHA-256 `a74ee75455d1595b3040f9718cdfcea9b08147c8d79612db68ee0c3a3c38baf6` menunjukkan prasyarat tes/tools sukses, marker pasangan laporan terverifikasi, lalu exit 1. Workflow menahan laporan/evidence dan hanya mengunggah pemberitahuan tetap. Penyebab dan tahap build/native tidak terlihat; native success tidak diklaim. |
| [Vibrator V5 48349155536](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48349155536) | Failure sebelum kompilasi Android, source/core host dan input integrity lolos. Laporan SHA-256 `f210620aff120166e644f81d944a99941465015f4bb250ae7397fbb26b4e3a8d` mengidentifikasi ARM32 `/vayu/system/lib/liblog.so`, VERNEED berukuran 80 byte: header pertama offset 0, header berikutnya 16, auxiliary pertama 32. Parser menganggap akhir record 16 dan menolak auxiliary tersebut. Ini bukti penyebab penolakan parser, belum validasi seluruh section aktual. |

Koreksi Power menyimpan fakta kegagalan bounded, diagnostik kegagalan fstab dan
parser GNU vibrator sedang disiapkan terpisah. Tidak ada retry ketiganya tanpa
source berubah, review dan suite tepat. Stock `48338244431` masih memakai
watcher lama; tidak ada watcher atau dispatch duplikat.

Review ulang menyetujui tepat **enam file source reuse SELinux**: R1/R2 selesai,
16 kontrol JS dan 14 Python tersimpan diautentikasi; empat kontrol independen
lolos. Restore membatasi 16 MiB compressed, 32 MiB expanded, 2.000 entri ekstraksi,
4 MiB/file dan lima menit. Dua batas dinyatakan tepat: ZIP64 lokal per member kecil
dapat diterima dalam cap, dan parser Python dapat mengalokasikan lebih dari 2.000
objek sebelum arsip dengan count palsu ditolak. Setiap source tetap memerlukan
pin Git/blob/SHA-256 asli; restore hosted belum diuji.

Koreksi consumer **dua file** mendapat approval source, delapan tes synthetic
independen lolos dengan 44 tes tidak dipilih. Nama display LOCAL STT_SECTION
diambil dari tabel nama section binary; nama mentah dan pemeriksaan baris lain
tetap. ELF aktual `libdoc_photo.so` belum direparse. Seleksi gabungan ini masih
menunggu suite snapshot baru dan review metadata; Q0/ashmem tetap diblokir.

Follow-up init membaca 229 raw words: W20 menangkap return transfer yang terikat
`security_getenforce`, dan word stack mula-mula diisi 1 sebelum reader. Reader
serta cleanup belum terbukti mempertahankan nilainya. Body callback `0x752c4`
dan word cleanup `0x24210` belum tersedia; substitusi `S=G` tetap bersyarat,
R akhir unconstrained. Semua proof global tetap false. Riwayat dan hash lengkap
disimpan di [history integrasi](integration-history-20261209.json).
Neverallow **5350/16/8** belum selesai; seluruh gate paket/flash/boot false.
Tidak ada operasi partisi HP, boot test atau unduhan ROM besar.


## Rekonsiliasi integrator ses_da435981fffes6h27pY1BQ0AUW

Pemeriksaan GitHub 9 Desember 2026 17:13 UTC mengonfirmasi HEAD
`3cbd9885475b5227a2a081406642fc1014bc31ba` dan nol run aktif/antre/menunggu.
Snapshot lokal `rqXI10` serta `2xlK0m` tetap bukti lokal tanpa publikasi;
`2xlK0m` lulus 1050/1041/0/9, tetapi tidak mencakup hasil stock yang baru
dipulihkan dan koreksi berikut. Suite lama tidak dipakai untuk byte baru.

| Run selesai failure | Bukti aktual | Batas |
| --- | --- | --- |
| [Stock 48338244431](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48338244431) | Arsip 4.886.405.744 byte cocok MD5 publik; SHA-256 observasi runner `b791ff88f16dd3731717701728ffc54555cecd81a3b9e5c45e14c422c8b5010b`. Report SHA-256 `879d0d4f205d67ee16481ae0995737af2daa93dc59bf411bf16f590ed457c28c`. | Gagal `EBADF: bad file descriptor, close` pada complete-gzip-tar-inventory; nol kandidat, native belum dibangun/dijalankan. Source native belum memiliki baseline integrity lengkap. OEM signature, geometry arsip/hardware dan alokasi final belum terbukti. |
| [Power 48346943044](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48346943044) | Compile source/generated binding kedua ABI terukur; 998 input utuh. Report `9707b178ec114e68a97790a3154f40724bbc26a085da7c85c285d6ef8e7690bc`. | Strict compile/provider/static/final/stock checks tetap blocked; detail 7.407.083 byte dihilangkan oleh batas report 4 MiB. Tidak ada service/hardware. |
| [Fstab 48349146300](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48349146300) | JS/tool prasyarat dan marker final-pair terlihat; log SHA-256 `a74ee75455d1595b3040f9718cdfcea9b08147c8d79612db68ee0c3a3c38baf6`. | Exit 1 tanpa sebab terlihat; hanya failure notice diunggah. Tahap native aktual belum diketahui. Koreksi reporter empat file disetujui untuk diagnostik kegagalan berikutnya. |
| [Vibrator 48349155536](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48349155536) | Provider ARM32 `/vayu/system/lib/liblog.so` ditolak pada GNU auxiliary. Report `f210620aff120166e644f81d944a99941465015f4bb250ae7397fbb26b4e3a8d`. | Header berikut pada +16 mendahului auxiliary +32; parser/provider aktual belum diterima. Build Android, service dan hardware belum berjalan. |

Source consumer SECTION dan enam file SELinux yang sudah direview dipertahankan
sebagai input frozen. Routing memiliki koreksi tiga file dengan referensi tepat
ke inventory ELF dan kontrol 50/50; batas serializer/provider tetap wajib.
Koreksi vibrator dan stock ditinjau terpisah sebelum seleksi. Satu suite penuh
pada snapshot final dan review independen wajib mendahului publikasi/dispatch.
Init tetap hanya lemma bersyarat; callback `0x752c4`, cleanup `0x24210`,
no-clobber dan proof global belum terbukti. Q0/ashmem tetap blocked, neverallow
**5350/16/8** belum selesai, dan seluruh gate paket/flash/boot false.
Tidak ada partisi, driver, init ROM, reboot, data atau SELinux HP disentuh.


Seleksi source final successor memakai koreksi consumer SECTION dua file dan
enam file SELinux yang direview, serta diagnostik fstab empat file.
Metadata consumer currentFreeze/hash kini menunjuk tepat ke source SECTION
`831920f6c5b4b688b44876106d38fc053291e592cc35f2f17ad3b6cd45be270c`;
record source/test lama dipertahankan dalam history. Pin Q0 dan ashmem tidak diubah.
Koreksi vibrator tiga file lolos review source: vn_next/vd_next menunjuk header berikut,
sedangkan seluruh header/auxiliary harus tetap memiliki rentang byte yang terpisah.
Fokus tersimpan 40 pass/satu skip dan 14 kontrol independen bukan bukti provider aktual.
Koreksi stock dua file memberi stream satu pemilik fd dan menunggu pipeline/close;
sepuluh kontrol sintetis lolos, termasuk penolakan close error. Run berikut wajib
mencocokkan SHA-256 observasi arsip sebelumnya, tanpa klaim OEM/hardware.
Koreksi Power menyimpan fakta kegagalan yang parsial dan bounded saat report melebihi
4 MiB; tahap yang tidak terekam tetap unknown. Aturan provider/ELF serta readback
tetap sama dan keberhasilan native belum ditetapkan.
Seluruh source baru masih menunggu satu suite integrasi penuh tepat dan review
metadata sebelum publikasi/dispatch; hasil native aktual belum ada pada checkpoint ini.
Gate paket/flash/boot tetap false dan neverallow 5350/16/8 tetap belum terselesaikan.


## Checkpoint koreksi parser setelah c5

HEAD terpublikasi `c5a003d60cabdc5711b944d560aaa3e296689457` mengikat snapshot 348 record, suite 1050/1041/0/9. Suite snapshot c5 tersisa `vayu-reviewed-batch-c5-2Ab6CZ` selesai **1085 tes, 1075 pass, 0 fail, 10 skip**, Python restore **14/14**; receipt autentik tersimpan terpisah. Suite itu tidak mencakup koreksi source baru di bawah.

| Run c5 selesai gagal | Hasil terukur | Batas |
| --- | --- | --- |
| [VINTF 48365909542](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48365909542) | 3227 ELF ARM diproses, 11 Hexagon dikecualikan; scan berhenti pada audio_adsp_loader.ko type ET_REL. Report SHA-256 `cdc847a5e1f227d32a52b060bace2c13f9cb282642458fdef17fc32a30b11ad3`. | Audit seluruh consumer/provider belum selesai. ET_REL diklasifikasikan exclusion non-runtime; tidak dijadikan library ARM. |
| [SELinux 48365901955](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48365901955) | Source/cache mencapai audit ELF; 861 input utuh; error version requirement auxiliary. Report SHA-256 `e256af956660aa75941de128abc6505cf93481e2c85a95c7bd572f1fae7b60c1`. | Native build belum dimulai; GNU auxiliary/header ownership diperbaiki terpisah sebelum retry. |

Koreksi ET_REL dua file disetujui source dengan script SHA-256 `ae5aa63877f0b0ec34d42e8ccf3bc602befc543fca6ec80be0ab3d9b9e90ca0e`. Koreksi GNU SELinux disetujui secara independen; penerimaan ELF aktual baru dapat ditetapkan oleh runner. Routing/fstab/vibrator/Power/stock tetap memakai koreksi frozen yang direview. Seleksi ini menunggu satu suite penuh tepat dan pemeriksaan ulang metadata sebelum publikasi/dispatch. Tidak ada retry dengan source lama.

Audio framework draft tetap tidak dipilih. Pin Q0 dan ashmem tidak diubah; keduanya blocked. Neverallow **5350 total / 16 gagal / 8 allow konflik** unresolved. Namespace ROM, liblp geometry hardware, AVB trust, first-stage, framework VINTF, HAL, Binder stock vayu, policy load dan boot tetap belum terbukti. Semua gate paket/flash/boot false; tidak ada operasi partisi, driver, init ROM, reboot, data atau SELinux HP. ROM/image besar tetap di GitHub Actions.


## Hasil commit 413ab4e dan diagnostik compiler, 10 Desember 2026

Snapshot terpublikasi `vayu-reviewed-batch-da30c-vprRNf` memuat 348 record dan lulus **1097 tes / 1087 pass / 0 fail / 10 skip**, serta Python restore **14/14**. Empat run berikut sudah selesai failure; tidak ada run lama diulang. Hasil rinci dan hash ada pada [ledger 10 Desember](integration-results-20261210.json).

| Run | Hasil terukur | Batas |
| --- | --- | --- |
| [VINTF 48439966900](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48439966900) | Audit statis 25 tree selesai, 5983 ELF ARM dibaca, 59 Hexagon dan 66 ET_REL non-runtime dikecualikan, 15 input utuh. Satu strong import hilang ARM32 dan tiga ARM64. | API Q CheckCompatibility(vector XML,error,flags) hilang kedua ABI; HalManifest::getInstances/getTransport juga hilang ARM64. Dua/empat kewajiban type/data-size terpisah. 584 omitted entries, consumer/all-ELF coverage, ABI C++, binding dan VINTF ROM tetap false. |
| [Routing 48437860535](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48437860535) | Empat teks kandidat terbentuk; input, lima fsck dan cleanup lolos. | Kewajiban provider empat branch/ABI belum selesai; nol observasi fixture. Bukti tidak menyediakan gap liblog unik untuk kontrol negatif. Kandidat tidak diterapkan ke image. |
| [Fstab 48437866555](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48437866555) | Diagnostik terverifikasi menunjukkan compile/link exit 1 sebelum native harness dibuat. | Pesan compiler tidak tersimpan di log; parser, Xiaomi selection dan mount belum diuji. Revisi empat file hanya menambahkan diagnostik compiler bounded, fokus 23/23 dan review independen lolos; build flags/harness tetap identik. |
| [SELinux 48439976531](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48439976531) | Source Q pinned disiapkan dan native build dimulai; kedua ABI belum tervalidasi. | Finalisasi gagal dan artifact hanya memuat report antara/source manifest. Diagnosis persis beserta hash log disimpan di ledger; status report antara tidak membuktikan build selesai. |

Pemeriksaan GitHub 2026-12-10T02:05:28.811Z mengonfirmasi HEAD 413ab4e dan nol run aktif/antre/menunggu. Snapshot berikut hanya memilih diagnostik fstab reviewed beserta pembaruan catatan; satu suite tepat dan satu run hosted diagnostik diperlukan. Semua gate paket/flash/boot false, neverallow **5350/16/8** unresolved; tidak ada operasi partisi, driver, init, reboot, data atau SELinux HP.
