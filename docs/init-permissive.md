# Audit statis init untuk permintaan permissive

Workflow `init-permissive-audit.yml` membaca alur kontrol init tanpa menjalankan
init, kernel, updater atau executable ROM lainnya. Run awal `48009325161` sudah
membaca source asli tetapi berhenti pada rentang FDE yang tidak diterima
analyzer, sebelum laporan analisis terbentuk. Run
[48010356550](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48010356550)
berhasil mengumpulkan bukti statis dan laporan kecilnya telah dibaca. Tidak ada
klaim bahwa permissive sudah diterima atau port dapat boot.

Retry [48013855567](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48013855567)
gagal saat mengambil referensi `linux-kconfig` karena HTTP 429. Ketahanan fetch
berikutnya mempertahankan commit/path/SHA tetap, mencoba ulang terbatas dan
memakai mirror Gitiles hanya untuk source Linux yang sama. Run
[48017418867](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48017418867)
berhasil mengumpulkan laporan analisis baru; keberhasilan itu bukan bukti
permissive boot.

Input tetap adalah donor raphael Android 10 `V12.0.6.0.QFKMIXM` dan base vayu
Android 11 `V12.0.6.0.RJUMIXM`. ZIP diperiksa MD5 serta SHA-256 terhadap laporan
layout [47996562939](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47996562939).
Identitas init harus cocok dengan profil
[47998854348](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47998854348):

| Binary source | Byte | SHA-256 |
| --- | ---: | --- |
| Ramdisk vayu `/init` | 1.778.624 | `8d1953f2c6c1d7b8c671dff8472395f40d0b054673003a39abbd9c58da53ee6f` |
| Raphael `/system/bin/init` | 771.760 | `9b3598d47639fdbb37277036450a0be9f715ae0071863c1a32714adc6751a069` |

Laporan boot [48000222985](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48000222985)
menjadi input provenance kernel/DTB stock yang dipertahankan dan cmdline
`androidboot.selinux=permissive` yang sudah diterapkan pada boot diagnostik.
Audit ini mengekstrak ulang source stock untuk dianalisis; artifact boot biner
tidak perlu diunduh. Laporan sukses tetap bukan hasil boot.

## Pemeriksaan yang diterapkan

1. Baca boot ZIP dengan `unzip -p`, CPIO gzip dengan parser, serta init donor
   dari image system hasil rekonstruksi full OTA memakai `debugfs` tanpa `-w`.
   Tidak ada mount, chroot, proot, QEMU, init ROM atau perubahan partisi HP.
2. Wajibkan ELF64 little-endian AArch64 serta mapping section/segment yang
   konsisten. Parse tabel simbol dan RELA, lalu disassemble dengan
   `llvm-objdump-18` dari Ubuntu 24.04. LLVM dipin pada major 18; revisi paket
   distro serta versi LLVM/binutils dicatat pada log/laporan. Tidak memakai pip.
3. Cocokkan stub PLT AArch64 `ADRP x16; LDR x17; ADD x16; BR x17` dengan slot
   GOT dari `R_AARCH64_JUMP_SLOT`/`GLOB_DAT`. Nama fungsi berasal dari relocation
   aktual, bukan perkiraan urutan PLT atau keberadaan string. `BL`/tail transfer
   di luar PLT dihitung sebagai invocation site; `BR x17` terminal di stub PLT
   dicatat terpisah sebagai dispatch, bukan invocation site tambahan. Hitungan
   ini jumlah lokasi statis, bukan jumlah pemanggilan yang dieksekusi.
4. Kumpulkan xref alamat string, callsite `security_getenforce`/
   `security_setenforce`, argumen register yang diketahui secara lokal, syscall
   `execve` yang nomor `x8=221` dapat dibaca secara lokal, serta konteks assembly.
   Angka register berasal dari encoding instruksi dalam byte ELF. Kenali suffix
   `CMP Wn,#1; CSET W0,EQ; BL` dan guard boolean yang tepat secara terbatas;
   ekspresi simbolik tidak dianggap bukti bahwa argumen selalu nol.
5. Kelompokkan xref hanya lewat rentang unwind FDE yang berada dalam satu section
   executable dengan alignment dan mapping file yang cocok. Rentang lain dicatat
   sebagai rejected dan tidak dipakai untuk grouping; bukti mentah disimpan
   sebelum parsing agar tersedia saat kegagalan. Catat jalur CFG
   sintaktis antara xref key/value pada rentang yang sama. Kedua sisi conditional
   branch tetap dianggap mungkin; jalur itu tidak membuktikan kondisi benar.
6. Ambil referensi source memakai commit dan SHA-256 tetap. Referensi AOSP init
   Android 10 memakai core `5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7`, first-stage
   Android 11 memakai `6072de17cd812daf238092695f26a552d3122f8c`, libselinux memakai
   `c4d3d93c335fbcd34b589b008ee27e5a2a590a43`. Kconfig/selinuxfs upstream Linux
   memakai `bebc6082da0a9f5d47a1ea2edc099bf671058bd4` (v4.14). Daftar checksum
   lengkap ada dalam skrip/laporan; ini referensi perilaku, belum source MIUI
   yang terbukti identik dengan binary/kernel stock.

Referensi kecil yang lolos checksum disimpan di cache runner
`init-permissive-source-cache/`; key cache mengikat daftar repository, commit,
path dan SHA-256. Setiap cache hit wajib dihitung ulang SHA-256 sebelum dipakai.
Cache korup diabaikan dan referensi diambil ulang; byte yang gagal checksum
tidak dapat menjadi referensi valid. Cache source ini terpisah dari cache ZIP ROM.

Setiap endpoint mendapat maksimal tiga percobaan untuk HTTP 429/5xx atau kegagalan
request jaringan. `Retry-After` dibatasi maksimal dua detik per jeda; fallback
backoff 250/500 ms. HTTP permanen seperti 404 langsung mencoba endpoint berikutnya.
Untuk dua referensi Linux, endpoint awal
`https://raw.githubusercontent.com/torvalds/linux/COMMIT/PATH` memiliki fallback
Gitiles kanonis
`https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/COMMIT/PATH?format=TEXT`.
COMMIT/PATH tetap identik, body Gitiles didekode base64, dan SHA-256 tetap wajib.
Respons HTTP sukses dengan checksum salah, base64 rusak atau ukuran berlebih
langsung menggagalkan audit; tidak diloloskan lewat mirror lain. Batas body
transfer 2 MiB dan source terdekode 1 MiB. Laporan mencatat endpoint/status
percobaan atau bahwa cache terverifikasi dipakai.

Referensi diselesaikan sebelum ekstraksi ROM besar. Seluruh referensi tetap
wajib; kegagalan jaringan tidak mengizinkan audit melewati pemeriksaan source.
Kedua URL mirror kanonis sudah diperiksa langsung sebagai teks kecil: Kconfig
4.041 byte dan selinuxfs.c 44.507 byte cocok dengan SHA-256 yang sudah dipin.

## Hasil aktual dan perbaikan hitungan

Run `48017418867` memeriksa ulang SHA-256 init vayu/donor, kernel/DTB serta
cmdline dari pin kandidat; semuanya cocok. Setiap source referensi yang dipakai
tercatat checksum-verified. Tidak ada argumen `security_setenforce(0)` yang dapat
dibuktikan dari nilai lokal. Satu lokasi invocation yang terikat relocation dan
satu dispatch PLT adalah bukti statis terpisah, bukan dua pemanggilan runtime.
Empat kewajiban tetap terbuka: handoff first-stage ke `selinux_setup`, dispatch
entry donor, callback/dataflow `/proc/cmdline` sampai argumen enforcement, serta
penerimaan oleh kernel dan policy. Init/kernel tidak dipatch atau dijalankan;
permissive boot, packaging dan device-test gate tetap false.

Pada donor, laporan run `48010356550` menunjukkan `BL` di **`0x72774`** menuju
entry PLT **`0xb2410`**. Entry itu berakhir dengan `BR x17` di **`0xb241c`**,
terikat GOT **`0xb6f18`** lewat relocation `security_setenforce`. Analyzer lama
menampilkan keduanya dalam dua elemen `setenforceCalls`. Perbaikan sekarang
melaporkan **satu invocation site dan satu PLT dispatch** secara terpisah.

Excerpt aktual memberi relasi instruksi berikut:

```
0x72750  ldr  w23, [sp, #0x20]
0x72754  cmp  w20, #1
0x72758  cset w8, eq
0x7275c  cmp  w23, #1
0x72760  cset w9, eq
0x72764  cmp  w8, w9
0x72768  b.eq 0x72788
0x7276c  cmp  w23, #1
0x72770  cset w0, eq
0x72774  bl   0xb2410
```

Bila eksekusi masuk melalui guard itu dan lanjut ke callsite, argumen adalah
`w0 = (uint32(w23) == 1) ? 1 : 0`. Untuk `w23=0` dan `w20=1`, guard mencapai
callsite dengan argumen nol. Jika kedua perbandingan terhadap satu sama,
branch melewati call. Ini cocok dengan bentuk perbandingan enforcement dalam
referensi AOSP, tetapi belum membuktikan asal `w20` dari `security_getenforce`
atau isi `[sp+0x20]` dari parser cmdline. Dependensi itu tetap false pada laporan.
Entry langsung yang melewati CMP/guard dicatat bila terlihat; entry indirect
dan reachability global belum dieliminasi.

Callback kandidat memiliki FDE **`0x752c4..0x75364`**. Excerpt menunjukkan key
`androidboot.selinux` pada **`0x752f8`**, call `std::string::compare` di
**`0x7530c`**, value `permissive` pada **`0x75334`**, compare kedua pada
**`0x75348`**, dan kedua `CBNZ` menuju **`0x75358`** bila compare tidak sama.
Instruksi **`0x75350`** membaca pointer dari `[x20+8]`, lalu **`0x75354`**
menulis `wzr` ke pointer tersebut. Penulisan nol itu belum dihubungkan ke slot
stack yang dimuat di `0x72750`. Pemasangan callback, indirect invoke, lifetime
capture, default status serta tidak adanya overwrite masih memerlukan bukti.
Sebagian instruksi antar-excerpt belum termuat dalam laporan lama; label simbol
terdekat yang panjang pada objdump bukan identitas fungsi source.

First-stage vayu menunjukkan pasangan alamat path/init dan `selinux_setup`
disimpan pada **`0x265908`**, dengan elemen NULL pada **`0x26590c`**. Excerpt
itu belum membuktikan handoff melalui execv sampai syscall `execve` yang
terlihat di **`0x350fe4`**. Donor dispatch `strcmp` di **`0x240cc`** menuju
**`0x24174`** bila cocok; instruksi target dan kaitan ke setup enforcement
tetap perlu ditelusuri.

Laporan baru menambahkan `focusedCodeRegions` dengan maksimal 4.096 instruksi
per binary: region enforcement, key/value callback, dispatch `selinux_setup`,
serta region `/proc/cmdline` yang entry-nya dipanggil dari region enforcement
bila hubungan itu terlihat. Setiap baris memuat alamat, word instruksi asli,
mnemonic dan operand tanpa label simbol terdekat. Cakupan/budget yang terpotong
ditandai `complete=false`; bukti mentah tetap ada di artifact terpisah. Callsite
enforcement diberi prioritas agar tidak hilang di balik batas 64 call pembanding
yang tidak terkait. Perbaikan ini menunggu run Actions berikutnya.

Fungsi murni `reviewReportExcerpts(report)` dapat membaca laporan lama tanpa
binary source. Pada laporan `48010356550` fungsi ini menghasilkan satu invocation
site, satu dispatch dan relasi CMP/CSET di atas. Karena excerpt lama tidak
mengandung raw word, hasilnya menyebut `rawEncodingValidated=false` dan tidak
memeriksa ulang byte init. Pada run Actions baru, verifier membandingkan
encoding aktual dengan pola yang dipahami; kedua mode tetap tidak membuka gate.

## Arti konfigurasi kernel

`CONFIG_SECURITY_SELINUX=y` dan `CONFIG_SECURITY_SELINUX_DEVELOP=y` mendukung
interface perubahan enforcement dari userspace menurut referensi upstream.
Pemanggilan `security_setenforce(0)` melalui libselinux menulis nilai `0` pada
selinuxfs `enforce`; penulisan masih memerlukan mount/interface, policy serta
izin yang benar. Audit tidak memanggil fungsi tersebut.

`CONFIG_SECURITY_SELINUX_BOOTPARAM` mengatur argumen kernel **`selinux=`** untuk
enable/disable SELinux. Opsi itu bukan gate bagi **`androidboot.selinux=`** yang
dibaca Android init. `enforcing=` adalah argumen kernel lain pada referensi
upstream. Karena itu `BOOTPARAM=n` tidak membuktikan bahwa init tak dapat meminta
permissive; `DEVELOP=y` juga tidak membuktikan bahwa init akan meminta atau
berhasil menerapkannya. Tidak ada cmdline baru yang dipatch oleh audit ini.

## Proof yang masih harus diselesaikan

Referensi AOSP menggambarkan urutan berikut:

```
vayu /init -> first-stage mount -> execv(/system/bin/init, {path, selinux_setup, NULL})
donor main argv[1] -> SetupSelinux -> policy load -> IsEnforcing
  -> StatusFromCmdline -> import_kernel_cmdline callback
  -> key==androidboot.selinux && value==permissive -> false
  -> bila kernel_enforcing berbeda: security_setenforce(false)
  -> restorecon /system/bin/init -> execv(... second_stage ...)
```

String saja tidak membuktikan urutan itu pada MIUI. Analyzer ini sengaja
konservatif: instruksi yang belum didukung menghapus fakta register; branch,
target branch, target call serta awal FDE menghapus fakta antarbasic-block;
call menghapus register caller-saved. Stack, memori mutable, semantik string C++,
lambda/callback dan return value lintas fungsi belum dimodelkan. Pembacaan
pointer numerik dari segmen writable tidak dipakai sebagai fakta konstanta.
Format relocation packed/RELR dibaca dengan decoder bounded; format rusak,
drift alamat atau data trailing nonzero tetap menjadi batas keras.
Alamat PC-relative dibedakan dari integer karena load bias PIE belum diketahui;
alamat link-time nol tidak dianggap argumen integer nol.

Bila `localX0IsZero=true` muncul, maknanya hanya instruksi yang didukung menetapkan
register argumen bernilai nol pada callsite yang terikat relocation. Itu belum
membuktikan callsite terjangkau dari argumen boot, callback benar-benar dipanggil,
policy berhasil dimuat atau fungsi berhasil mengubah kernel. Untuk binary
first-stage yang static stripped, endpoint execv mungkin belum dapat diberi nama.

Laporan mencatat empat kewajiban proof secara terpisah: handoff first-stage
dengan argv tepat, dispatch donor `selinux_setup`, aliran nilai cmdline ke argumen
enforcement, dan penerimaan kernel/policy. `permissiveControlFlowProven` tetap
false sampai reviewer melengkapi dependensi tersebut dari assembly asli dan
metode pembuktian yang dapat diperiksa. Tidak ada patch init atau kandidat
biner yang dibuat; patch harus menunggu invariant struktur dan checksum yang
dibuktikan pada binary asli.

## Review source setelah run 48017418867

Review lokal terakhir hanya menyentuh analyzer, tesnya, dokumentasi ini dan
workflow audit. Tidak ada dispatch Actions baru dan tidak ada laporan biner baru;
karena itu hasil run `48017418867` tetap menjadi snapshot evidence terakhir.

Retry analyzer `48061364808` pada commit `d5c602e630efff63b2f266ca232fb6f64e4d8115`
gagal sebelum laporan karena formatter first-stage mencoba membaca `target` dari
record instruksi `ADD`. Error tersebut dipertahankan sebagai kegagalan analyzer,
bukan hasil ROM atau boot. Perbaikan sekarang mengambil alamat marker hanya dari
xref `local-address-fact` yang terverifikasi terhadap raw word, lineage maksimal
64 instruksi dan window code lengkap. Instruksi hilang, target tidak aman, kind
yang tidak sesuai atau replay mismatch menghasilkan `null`/candidate unresolved;
fungsi `hex` tetap gagal keras untuk kesalahan internal lain.

Analyzer kini membaca relocation Android packed `APS2` dengan batas jumlah,
semantik grouped offset/info/addend dan padding nol yang dibatasi. Tabel RELR
dibuka menjadi binding relocation relatif yang juga melewati pemeriksaan alamat
file-backed, duplikasi dan rentang integer. Data packed dengan group tidak sah,
delta addend yang terpotong atau trailing byte nonzero ditolak. Hasil ini hanya
memperbaiki pembacaan sumber pada run berikutnya; ia tidak mengubah laporan lama
yang tidak memiliki raw word.

Pemeriksa callback menyimpan kandidat reader, relocation vtable, perbandingan
key/value, branch target, store nol, reload slot dan clobber yang dikenali sebagai
observasi. Ia tidak menaikkan `callbackToArgumentDataflowProven`: register dan
slot stack belum memiliki def-use/no-clobber lengkap, branch target belum dibuktikan
selalu melewati store nol, dan argumen `ReadFileToString`, wrapper parser, closure
callback, reload status serta return `security_getenforce` belum terikat tepat.
Pemeriksa donor juga hanya menyimpan kandidat `argv[1]`/`strcmp`/dispatch; exact
string argument, no-clobber dan reachability belum menjadi proof. Handoff
first-stage ke `execve` syscall, reachability dari entry aktual, callback
invocation global, policy load, penerimaan kernel dan hasil runtime tetap gate
terpisah dan false. Replay laporan lama tetap tidak dapat menaikkan
`rawEncodingValidated` atau proof dataflow.

## Artifact dan pengujian

`vayu-a10-init-permissive-reports` berisi JSON kecil (maksimal 1 MiB), summary dan
error bila ada. Context/xref serta `focusedCodeRegions` pada laporan dibatasi; disassembly lengkap, readelf,
graf call/xref dan referensi source gzip tersimpan terpisah dalam
`vayu-a10-init-permissive-static-evidence`. ZIP, image system dan source init
tetap di runner; hanya laporan kecil diperlukan pada HP. Tidak ada artifact
kandidat dan tidak ada remote commit/dispatch dilakukan oleh penambahan ini.

Tes sintetis memeriksa parsing ELF, mapping VA, relocation ke GOT/PLT, RELR,
Android packed RELA, branch signed, disassembly/FDE yang rusak, xref,
invalidasi fakta pada unknown/join/call, pemisahan SP/zero register, pemisahan
callsite/PLT, guard CMP/CSET, bounded callback candidate dan bahwa fakta argumen
lokal tidak membuka gate. Replay excerpt juga wajib membedakan teks dari
pemeriksaan raw encoding. Enam tes jaringan/cache tambahan memakai fetch dan
sleep injection untuk memeriksa retry 429/5xx, fallback mirror tepat, kegagalan
jaringan, batas percobaan, penolakan checksum/base64/ukuran dan cache korup.
**32/32 tes audit init lokal lolos** setelah review source ini.
Jalankan `node --test tests/*.test.mjs`; byte/disassembly ROM asli tetap harus
diperiksa lewat Actions.

Boot, namespace ROM, Binder driver IPC, VINTF, policy load, AVB, packaging dan
device-test tetap false. Enam belas kegagalan neverallow historis tidak berubah
karena audit statis atau rencana permissive ini. Tidak ada operasi flashing,
format, erase, reboot atau `setenforce` pada HP.
