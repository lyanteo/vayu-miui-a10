# Runner Binder IPC antarproses

Status: **run pertama membangun kernel, lalu gagal pada compile guest-init;
perbaikan urutan include menunggu retry runner parent**. Belum ada eksekusi
guest atau hasil Binder IPC baru. Hasil Parcel lokal lama tetap tidak dihitung
sebagai IPC. Parent tunggal menerbitkan perubahan, menjalankan workflow,
membaca laporan, dan memperbarui rencana port setelah ada bukti.

## Run pertama dan perbaikan guest-init

[Run `48029532974`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48029532974)
attempt 1 pada commit `68543c8e2512b60ffb62e72967ea197ed6df12da` selesai gagal
dengan `status: blocked-diagnostic-endpoint-build`. Laporan `binder-ipc.json`,
ringkasan dan tail build sudah dibaca. Artifact laporan kecil
`16153394487` (50.727 byte) cocok dengan digest SHA-256 yang diterbitkan GitHub:
`0b0210cd001df3efd2179ad9e7fcb7ca8728724487771babed67dcde47156e05`.

Kernel Android common terpilih berhasil dibangun menjadi ARM64 Image
34.030.080 byte, SHA-256
`a7097603c19944de0f4ec4303fac902c8dfc30c2c32ff7c7b3360b626e5a8a1b`.
SHA-256 konfigurasi yang dicatat laporan:
`ec08d6342fd38bb19caa8c2e49efabda3e5dbc73c4efec9e7571fce6b582f5de`.
Ini bukti build kernel diagnostik, belum bukti bahwa kernel guest telah boot.

Tail log kemudian mencatat perintah endpoint NDK ARM32, endpoint NDK ARM64,
dan akhirnya compiler statis `aarch64-linux-gnu-gcc` untuk guest-init. Jalur
generator menjalankan perintah dan pemeriksaan endpoint berurutan sebelum
compiler guest; pencapaian tahap akhir itu mendukung bahwa kedua build
endpoint telah lewat. Namun `report.build` masih `null`: `buildEndpoints()`
melempar sebelum mengembalikan objek build gabungan, sehingga hash/impor
endpoint baru tidak tersimpan sebagai laporan terpisah. Jangan menyatakan
hasil eksekusi endpoint dari urutan log tersebut.

Kegagalan tepat ada pada pinned UAPI `linux/android/binder.h:347`:
`error: unknown type name 'uid_t'` untuk field `sender_euid`. Source guest
menyertakan header Binder sebelum `<sys/types.h>`. Perbaikannya memindahkan
`<sys/types.h>` sebelum kedua header UAPI Binder; tidak ada perubahan ioctl,
protokol, pemeriksaan negatif atau gate. Tes source khusus menegakkan urutan
ini dan sudah dibuktikan gagal pada urutan lama sebelum source diperbaiki.

Laporan tetap memiliki `results: []`, `guestKernelExecutionTested: false`,
`binderDriverIpcTested: false`, serta seluruh gate kesiapan false. Build
guest-init sesudah perbaikan, boot kernel guest dan IPC nyata harus dibuktikan
oleh retry Actions sesudah review/publikasi parent. Agen ini tidak melakukan
publish/dispatch atau menjalankan binary diagnostik di HP.

Workflow [`binder-ipc-runner.yml`](../.github/workflows/binder-ipc-runner.yml)
menjalankan [`binder-ipc-runner.mjs`](../scripts/binder-ipc-runner.mjs) hanya pada
GitHub-hosted Linux runner. Skrip menolak Android, Linux biasa dan self-hosted
runner sebelum diagnosis driver. Tes Node lokal hanya memproses fixture source;
tes itu tidak membuka Binder, menjalankan ELF ROM atau menyalakan guest.

## Input tetap dan provenance

Runtime dipatok ke run
[`47976240956`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47976240956),
artifact `vayu-a10-native-runtime-diagnostics`, arsip `native-runtime.tar.gz`:

- Ukuran: `4369484` byte; jumlah file ELF: `52`.
- SHA-256: `14da7c3c3d62f422e8763940024b08cf1762d650f7959689f40c44f25094feeb`.
- Donor: raphael Q `V12.0.6.0.QFKMIXM`; base: vayu R `V12.0.6.0.RJUMIXM`.
- Binder NDK ARM32: `226d303392fbbe92812af19b3f7bfd05d8d0b1e55b1cd4c5e969acc3bfaaffe7`.
- Binder NDK ARM64: `0cc7a65ba916d9c8b474bfbcdb4ccaaad36fbfdbb87e925c35d95e98d247f9b7`.

Verifier memeriksa hash arsip, seluruh file, sumber ROM, ELF class/machine dan
provenance patch libc++ (data/BSS, simbol dan edge bridge). Parser tar menolak
link, device node, path keluar direktori, duplikasi serta ekstensi arsip sebelum
menulis file. Library staged tetap memakai donor Q linker/libc/libdl/libm,
provider Binder/logging R, VNDK 30 dan libc++ patched yang sudah diverifikasi.
Executable tes baru ditautkan langsung ke Binder NDK terpilih, bukan Binder SDK
atau stub; impor `AIBinder_markVintfStability@LIBBINDER_NDK30` wajib ada.

Laporan memisahkan ARM32/ARM64, SHA file, SONAME, `DT_NEEDED`, versi simbol,
closure transitif dan path library yang benar-benar terlihat lewat
`dl_iterate_phdr`. `ld-android.so` dicatat sebagai provider khusus dari linker
donor, bukan file lain yang dianggap otomatis termuat. NDK builder dipatok ke
`27.2.12479018`, target API 29; checksum compiler dan kedua source tes dicatat.
Inventaris simbol lengkap dan semua input biner tetap pada runner.

Setup NDK memakai revision terpasang bila `source.properties` tepat, compiler
dan linker executable serta header Binder/CRT API 29 kedua ABI tersedia. Bila
belum lengkap, SDK Manager harus berupa executable absolut di bawah SDK root
yang sama dan menerima `--sdk_root` itu secara eksplisit; executable lain dari
PATH tidak dipakai. Pemeriksaan kelengkapan diulang sesudah install dan
menggagalkan setup bila file atau revision masih salah. Builder memakai urutan
SDK root yang sama: `ANDROID_HOME`, `ANDROID_SDK_ROOT`, lalu default runner.

Source bionic Q `linker_main.cpp` menginisialisasi `link_map` linker memakai
path internal yang tetap. Karena itu `/system/bin/linker[64]` atau nama APEX
runtime ekuivalen boleh tercatat sebagai nama diri linker bootstrap terverifikasi,
walaupun supervisor mengeksekusi `/runtime/lib[64]/linker[64]`. Path tersebut
tidak diartikan sebagai file kedua yang dimuat dari `/system`; guest tidak
memiliki tree itu. vDSO kernel dicatat terpisah. Semua DSO biasa tetap wajib
memiliki path `/runtime/lib[64]/...` sesuai ABI.

## Driver nyata tanpa driver HP atau modul host

Runner hanya memeriksa keberadaan node Binder host dengan `lstat`; node itu
tidak pernah dibuka. QEMU user-mode lama tidak menyediakan driver Binder
sendiri. Workflow ini membangun kernel Android common lalu memakai
`qemu-system-aarch64` dengan mesin `virt`, CPU `max` dan TCG. KVM tidak diperlukan.

Source kernel konkret:

- Repository: <https://android.googlesource.com/kernel/common>.
- Lini asal: `android12-5.10`.
- Commit tetap: [`30491c3dba33d744b0890e4ca5b967c36c01d575`](https://android.googlesource.com/kernel/common/+/30491c3dba33d744b0890e4ca5b967c36c01d575).
- Tree tetap: `e9e4c9b516fbe4b54b517172bb6535faea30baca`.
- SHA-256 tambahan untuk `binder.c`, `binder_alloc.c`, `binderfs.c`, kedua UAPI
  Binder, Kconfig Android dan defconfig ARM64 dipatok di `kernelPin.files` pada
  skrip. Source kecil tersebut diperiksa terhadap Gitiles saat persiapan source.

Pin seluruh source menggunakan identitas commit/tree Git SHA-1 dan pemeriksaan
objek Git; checksum SHA-256 tambahan mematok file kritis. Tidak ada klaim bahwa
SHA-256 arsip seluruh source atau image kernel prebuilt sudah diketahui.
SHA-256 image kernel dan `.config` hasil build dicatat oleh runner; run pertama
dan batas buktinya tercantum di atas.

Konfigurasi memakai Binder/binderfs built-in, ABI driver 64-bit protokol 8,
`CONFIG_COMPAT=y` untuk ARM32, initramfs, proc, devtmpfs, tmpfs dan serial PL011.
Module loading dimatikan dan `ANDROID_BINDER_DEVICES` dikosongkan; guest PID 1
membuat satu device binderfs baru dengan `BINDER_CTL_ADD`. `/dev/binder` dan
`/dev/vndbinder` adalah dua alias ke **context diagnostik yang sama**, bukan
pengujian pemisahan context system/vendor.

Guest tidak memperoleh disk, blockdev, shared folder, 9p, virtiofs, host mount,
network interface, credential atau private key. Root guest adalah CPIO dalam
RAM. Satu device CPIO yang ditulis secara eksplisit adalah console guest 5:1;
CPIO dibentuk sebagai byte, tanpa `mknod` atau mount pada host. QEMU memakai
sandbox, tanpa monitor dan dengan timeout. Tidak ada modul host dimuat.

[`binder-ipc-guest.c`](../tests/binder-ipc-guest.c) adalah PID 1 diagnostik statis,
bukan init ROM. Semua operasi mount, ioctl Binder, signal dan poweroff ada di
balik pemeriksaan PID 1 dan sentinel root guest. Guest hanya mount proc,
devtmpfs, tmpfs serta binderfs di RAM. Program ini tidak boleh dijalankan di HP.
Parent dan agen ini tidak diberi jalur untuk mencoba driver atau binary di HP.

## Pengujian dan arti bukti

Setiap ABI mendapat guest baru dan nonce acak baru. Supervisor menjalankan
broker diagnostik, server dan client sebagai proses terpisah; server/client
memakai [`binder-ipc-test.cpp`](../tests/binder-ipc-test.cpp) dan runtime yang sama.

Broker adalah implementasi context manager terbatas: ping,
descriptor, serta add/check untuk satu nama `vayu.compat.ipc/diagnostic`.
Ia membaca header Parcel R (`VNDR`/`SYST`), meneruskan handle dari driver dan
mempertahankan referensi kernel. Ia mensyaratkan metadata stabilitas VINTF `63`
yang benar-benar diserialkan server, lalu meneruskan nilai yang sama. Broker
tidak mengerjakan transaksi data, memalsukan proxy atau mengganti driver.
Ia bukan pengganti servicemanager Q/R untuk ROM.

Kontrol wajib untuk tiap ABI:

1. Device harus berupa character device, `BINDER_VERSION` harus mengembalikan
   protokol 8, dan `mmap` Binder harus berhasil.
2. Supervisor menghapus kedua alias driver sebelum menyalakan endpoint negatif.
   Endpoint harus melaporkan provider termuat, hasil `open` kedua alias berupa
   `ENOENT` dalam PID-nya sendiri, lalu awal lookup melalui Binder NDK terpilih.
   Bila lookup abort, wajib ada pesan fatal ProcessState **persis**
   `Binder driver '/dev/binder' could not be opened.  Terminating.` atau varian
   `/dev/vndbinder`. Guest mengatribusikan byte stderr itu ke PID negatif dari
   pipe yang saat itu hanya memiliki satu child penulis; broker/server/client
   belum dibuat. Parser juga memeriksa raw line di antara awal lookup dan event
   capture serta kecocokan PID. Bare `entered` + `SIGABRT`, pesan abort generik,
   sebab fatal lain, timeout, kegagalan linker, `SIGSEGV` atau proxy berhasil
   selalu ditolak. Jalur null harus kembali sesudah bukti `ENOENT`/awal lookup
   dengan event `null-after-enoent` dan exit 77. Alias kemudian dipulihkan dan
   probe driver diulang. Ini menutup temuan review P2 tentang sebab abort.
3. Server membuat objek NDK lokal, menandai VINTF dan mendaftarkannya melalui
   broker. Client harus mendapatkan `AIBinder_isRemote=true` dan ping berhasil.
4. Enam belas request/reply harus melintasi driver dengan integer 32/64 bit,
   boolean, nonce, string null/kosong/ASCII/Unicode serta FD pipe dua arah.
   Client menutup FD tulis miliknya sebelum transaksi; hanya server menulis
   payload yang diterima client. FD reply dibuat pada server dan diterima
   melalui Binder. Semua nilai dicek dalam C++ sebelum event sukses diterbitkan.
5. Setiap reply harus menyebut PID server yang dibuat supervisor serta
   `AIBinder_getCallingPid()` yang sama dengan PID client; PID server/client
   wajib berbeda. Server juga mencatat request, sehingga hasil lokal tidak
   dapat memenuhi kontrak ini.
6. Input kosong dan parsial harus ditolak; status server harus sampai ke client.
   Transaksi user 99 harus menghasilkan `STATUS_UNKNOWN_TRANSACTION`. Statistik
   server harus tetap 16 valid, dua malformed dan satu unknown.
7. Client memeriksa promosi weak remote dan destructor weak objek lokal secara
   terpisah. Sesudah semua request selesai, client menghentikan PID server guest
   yang sudah diverifikasi, menerima death callback dan memeriksa
   `STATUS_DEAD_OBJECT`/`isAlive=false`. Supervisor wajib mereap server dengan
   signal 9 dan client dengan exit 0.

Parser Node mensyaratkan seluruh bukti terstruktur, nonce, identitas proses,
urutan event, provider termuat, hasil negatif dan exit guest. String log
"Parcel passed", satu event sukses, atau sukses build tidak cukup. Kedua ABI
harus lolos sebelum `binderDriverIpcTested` bisa menjadi true dalam laporan ini.
Tes dilakukan ARM32→ARM32 dan ARM64→ARM64; IPC silang ABI belum diuji.

## Menjalankan dan membaca kegagalan

Parent menerbitkan source lalu menjalankan workflow manual di repository
`lyanteo/vayu-miui-a10`; tidak ada dispatch atau publikasi dari agen ini.
Workflow tidak menerima penggantian run/checksum agar input terpilih tidak
bergeser diam-diam. ROM besar tidak perlu diunduh lagi: hanya bundle diagnostik
yang sudah ada di Actions digunakan.

Artifact keluaran `vayu-a10-binder-ipc-reports` hanya berisi `binder-ipc.json`,
ringkasan, konfigurasi kernel, serial per ABI dan maksimum 64 KiB tail log build
jika gagal. Image kernel, initramfs, tar runtime, tree kernel dan ELF baru tidak
diunggah. Review run pertama memakai laporan kecil yang sudah diunduh parent;
tidak ada image kernel, initramfs, ELF runtime atau tree source besar dibawa ke HP.

`blocked-*` berarti prasyarat, pin, compiler, source kernel atau build tidak
tersedia. `guest-binder-driver-ipc-failed` berarti bukti guest belum lengkap;
lihat `results[].reasons` dan serial. Keduanya menggagalkan job. Workflow tetap
membuat laporan false jika download artifact atau prasyarat awal gagal.
Jika artifact run lama kedaluwarsa, parent perlu menyediakan ulang input yang
memiliki SHA-256 terpilih atau meninjau bundle pengganti dengan provenance baru;
mengganti checksum tanpa review tidak menyelesaikan gate. Jika kernel build atau
boot guest gagal, source Android common konkret di atas adalah jalur diagnosis;
node palsu, `/dev/null`, mock ioctl dan Parcel lokal tidak menjadi fallback.

Keberhasilan nanti hanya membuktikan operasi yang diuji pada **kernel guest
Android common**, dengan kedua endpoint R di atas bionic Q. Itu tidak membuktikan
driver/kernel stock vayu, interoperabilitas endpoint framework Q, servicemanager
ROM, penerimaan VINTF, namespace ROM lengkap, SELinux, HAL, boot atau hardware.
Installer, instalasi, package, flash, namespace dan boot gates selalu false.
Tidak ada partisi HP ditulis, diformat atau diflash.

Validasi source lokal mencakup penolakan `entered` + `SIGABRT` tanpa sebab fatal
driver dan fixture setup SDK yang hanya menulis file teks kecil, tanpa
menjalankan SDK Manager, compiler, ELF ROM atau guest. Tes urutan include baru
terlebih dahulu gagal pada source lama, lalu lolos sesudah `<sys/types.h>`
dipindahkan. Hasil tes akhir sesudah perbaikan ini: 17 tes Binder lolos; full
`node --test tests/*.test.mjs` mencatat 259 tes, 258 lolos, nol gagal dan satu tes AVB lama dilewati karena
tool signature eksternal tidak tersedia. Parser juga menerima
arsip fixture yang dibuat GNU tar nyata. YAML workflow berhasil diparse memakai
source `js-yaml` 4.1.1 yang arsipnya diverifikasi dengan integrity SHA-512 registry,
tanpa memasang paket. Compiler C/C++/NDK tidak tersedia lokal. Run pertama
memberi bukti build kernel dan kemajuan tahap endpoint yang dijelaskan di atas;
guest-init yang diperbaiki, boot guest serta IPC nyata masih menunggu runner.
