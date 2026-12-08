# Audit statis init untuk permintaan permissive

Workflow `init-permissive-audit.yml` disiapkan untuk membaca alur kontrol init
tanpa menjalankan init, kernel, updater atau executable ROM lainnya. Implementasi
Run awal `48009325161` sudah membaca source asli tetapi berhenti pada rentang
FDE yang tidak diterima analyzer, sebelum laporan analisis terbentuk. Tidak ada klaim bahwa
permissive sudah diterima atau port dapat boot.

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
   aktual, bukan perkiraan urutan PLT atau keberadaan string.
4. Kumpulkan xref alamat string, callsite `security_getenforce`/
   `security_setenforce`, argumen register yang diketahui secara lokal, syscall
   `execve` yang nomor `x8=221` dapat dibaca secara lokal, serta konteks assembly.
   Angka register berasal dari encoding instruksi dalam byte ELF.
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
Format relocation packed/RELR yang belum didukung ditampilkan sebagai batas.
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

## Artifact dan pengujian

`vayu-a10-init-permissive-reports` berisi JSON kecil (maksimal 1 MiB), summary dan
error bila ada. Context/xref pada laporan dibatasi; disassembly lengkap, readelf,
graf call/xref dan referensi source gzip tersimpan terpisah dalam
`vayu-a10-init-permissive-static-evidence`. ZIP, image system dan source init
tetap di runner; hanya laporan kecil diperlukan pada HP. Tidak ada artifact
kandidat dan tidak ada remote commit/dispatch dilakukan oleh penambahan ini.

Tes sintetis memeriksa parsing ELF, mapping VA, relocation ke GOT/PLT, branch
signed, disassembly/FDE yang rusak, xref, invalidasi fakta pada unknown/join/call,
pemisahan SP/zero register dan bahwa fakta argumen lokal tidak membuka gate.
Jalankan `node --test tests/*.test.mjs`; byte/disassembly ROM asli tetap harus
diperiksa lewat Actions.

Boot, namespace ROM, Binder driver IPC, VINTF, policy load, AVB, packaging dan
device-test tetap false. Enam belas kegagalan neverallow historis tidak berubah
karena audit statis atau rencana permissive ini. Tidak ada operasi flashing,
format, erase, reboot atau `setenforce` pada HP.
