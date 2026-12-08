# Kelanjutan pekerjaan antar sesi

Pengguna meminta melanjutkan port MIUI Android 10 untuk vayu hingga akhir dan
membuat sesi lanjutan otomatis sebelum batas percakapan. Sesi sebelumnya berhenti
karena penyedia membatasi satu percakapan hingga 100 balasan model.

## Pekerjaan terkini

- Patch unwind ARM32 dan ARM64 dari run `47902098330` lolos QEMU dan tes
  userspace native pada HP Android 16/kernel 4.19.404R, memakai bundle
  `47902387116`. Laporan native asli tersimpan di direktori diagnostik lokal
  `vayu-native-47902098330/native-runtime/native-execution.json` di temporary
  directory OpenCode. Belum ada uji boot atau HAL.
- Binder run `47902387744` belum masuk program uji: dynamic linker tidak
  menemukan `libandroid_runtime_lazy.so` pada kedua ABI.
- Commit `99a28f28993ab0a3db13b6e90e70229b66e21a94` menambahkan pengumpulan
  transitif `DT_NEEDED` Binder dari ROM vayu asli dengan lookup yang sama seperti
  tes. Bionic tetap dari donor Android 10. ABI, SONAME, checksum dan sumber tiap
  library dicatat. Cache lama dipertahankan; key runtime berubah mengikuti skrip.
- Run `47904755848` gagal saat pengumpulan: `libdl_android.so` tidak berada pada
  direktori library biasa. Skrip diperluas untuk bootstrap/APEX dan memakai
  library private donor jika tersedia. Baca laporan run berikutnya; status
  Actions saja belum membuktikan kompatibilitas.
- Run berikutnya adalah `47908181371`, dari commit
  `95b52ed15bd23a75eb993316f21950ed9aa61024`: pengumpulan dan verifikasi 597 file
  runtime selesai, tetapi tes terhenti sebelum eksekusi karena `chmod` linker
  cache yang dimiliki root ditolak. Eksekusi diperbaiki untuk memakai salinan
  linker sementara dengan checksum yang sama, tanpa mengubah cache sumber.
- Run `47909060809` kemudian **lolos** pada kedua ABI: pembuatan objek Binder
  asli, `AIBinder_markVintfStability` dan destructor dengan linker/libc donor.
  Laporan dan log sudah dibaca. Tes sedang diperluas ke Parcel lokal, status
  transaksi gagal dan lifetime weak reference; itu tetap bukan IPC driver.
- Tes Parcel dan library yang dimuat berjalan pada run `47909947487`, dari
  commit `7d5507088c980d09cb80e33b8d9b7a16b36c916b`: kedua ABI abort saat membuka
  `/dev/vndbinder`, yang tidak tersedia pada runner. Daftar objek termuat
  mengonfirmasi bionic donor dan library terpilih; file `ld-android.so` kandidat
  tidak dimuat. Ini hambatan lingkungan pengujian, bukan bukti Parcel kompatibel.
- Inspeksi tanpa mutasi pada HP menemukan `/dev/binder`, `/dev/vndbinder` dan
  `/dev/hwbinder` sebagai character device mode 666 dengan akses baca/tulis
  tersedia. Pengguna sebelumnya mengizinkan tes native.
- Sesi lanjutan menemukan workflow yang sudah dikirim, tanpa dispatch ulang:
  `47912100987` dari commit `99befde2b169e557d0008631a342e3b8934d4c45`.
  Bundle 42 file, 3.726.014 byte, SHA-256
  `bc68f41913602a3f6f663285aca9a7b8d6c5985e4e897435087a94a5343ce3a7`
  telah diperiksa beserta setiap file dan path arsip sebelum ekstraksi.
- Eksekusi native bundle tersebut **lolos keenam tes**: kontrol, unwind dan
  Binder pada ARM32/ARM64. Binder lolos 16 Parcel round trip per ABI, integer
  32/64 bit, boolean, input rusak, kode tidak dikenal dan weak reference.
  Laporan/log telah dibaca di temporary directory OpenCode:
  `vayu-native-47912100987/native-runtime/native-execution.json`.
- Linker masih mencoba memuat `libnetd_client.so` dari Android 16 pada HP;
  library itu tidak terlihat dalam daftar objek awal Binder. Source bionic
  Android 10 mengonfirmasi pemuatan opsional dari libc. Binary linker donor
  tidak memiliki string `LD_CONFIG_FILE`, sehingga override namespace lewat
  environment itu belum tersedia. Isolasi namespace tetap belum tervalidasi.
- Workflow baru `media-overlay.yml` dan `scripts/media-overlay.mjs` menyiapkan
  pemasangan bridge MIME pada salinan vendor di runner. Target yang benar adalah
  `/vendor/lib/vndk/libstagefright_omx.so`, dengan bridge di direktori yang sama.
  Pemeriksaan mencakup checksum source/bridge, nilai pointer, simbol berversi,
  urutan dependensi, metadata dan `e2fsck`; cache stock tidak boleh berubah.
  Run `47914015130` dari commit `5f06b99697e6ab17d3664fa63ac8e0aff2410fcb`
  **lolos**. Laporan telah dibaca: dua file terpasang, `e2fsck` lolos, cache asli
  tetap sama. Bundle 84.520 byte, SHA-256
  `3585f2b9e7e31cd4d4fdb340e8f15b87c775d97bb4e29e07fbb896b7c35907fa`.
  Codec, namespace dan boot belum diuji.
- `runtime-review.yml` diperluas dengan `media_overlay_run` dan
  `media_source_run`, untuk mengaudit ELF grafis/media yang benar-benar dipatch
  bersama inventaris `symbolParser: 2`. Run `47914885796` dari commit
  `af32b5e23c96723a846252bd547eeccc70cef2b6` selesai sukses dan telah dibaca:
  skenario grafis/media + VNDK 30/liblog menyisakan 22 kebutuhan (20 `LIBC_R`,
  dua `LIBBINDER_NDK30`), nol dependensi bernama tanpa provider, 1.890 akar.
  Builder media kini memilih skenario sebelum overlay berdasarkan nama, agar tambahan
  skenario baru tidak mengubah input sepuluh gap yang diperlukan untuk build.
- Harness namespace sedang disiapkan melalui opsi `include_namespace=true`
  pada `native-runtime-bundle.yml` (juga memerlukan `include_binder=true`).
  Ia memakai private API linker yang diverifikasi dari ELF, namespace terisolasi
  dengan hanya link bionic donor, liblog donor/vayu terpisah, kontrol negatif
  akses path, exception dalam namespace dan tes Parcel lokal native.
  QEMU memeriksa linking/isolation/unwind lebih dahulu; bundle hanya diterbitkan
  setelah kontrol tersebut lolos. Hasil harness belum tersedia dan tidak akan
  mengubah status namespace ROM lengkap menjadi tervalidasi.
- Run namespace awal `47916723726`, commit
  `d301f8dce017f89acf6126e1f2f3354bfac62a4d`, gagal sebelum namespace dibuat:
  liblog donor memilih libc++ VNDK 30 dari jalur umum, lalu gagal pada unwind.
  Laporan kedua ABI telah dibaca. Perbaikan mengumpulkan dependensi transitif
  logging donor dari ROM donor checksum-verified ke cache terpisah
  `.framework-input/`, serta menyediakan subdirektori `framework/` dalam bundle.
  Isolated namespace tetap mendapat libc++/liblog vayu dan hanya menghubungkan
  bionic donor. Ini perbaikan pemisahan input, belum hasil isolasi yang lolos.
- Perbaikan tersebut sudah dikirim pada commit
  `faf3508ce502197f77d30aee2ca5bfc30825a3fa`, lalu workflow
  `native-runtime-bundle.yml` didispatch dengan `unwind_run=47902098330`,
  `include_binder=true`, `include_namespace=true`. Watcher latar sudah aktif.
  Jangan dispatch ulang; temukan run untuk commit itu dan baca hasilnya.
- Workflow tersebut ditemukan sebagai `47917530401` dan gagal. Pemisahan
  framework sudah benar; kontrol negatif path dan cleanup exception lolos,
  tetapi ARM32 berhenti sebelum backtrace cukup dan ARM64 gagal pada dependensi
  `ld-android.so`. Harness shared library kini dibangun dengan
  `-funwind-tables -fno-inline`, dan allowlist menghubungkan identitas linker
  donor `ld-android.so` tanpa menyalin kandidat file Android 11.
- Perbaikan commit `2deaa256771311eaa7bff2db36e6751357373446` diuji pada run
  `47920142659`: QEMU namespace lolos kedua ABI. Bundle 52 file,
  4.340.424 byte, SHA-256
  `d2835c82b3f97783440c8fd23adc46b2ddd085053c2af60036b28d14a673abef`
  diverifikasi per file/path/ABI, kemudian **seluruh delapan tes native lolos**.
  Namespace menolak path luar, memisahkan provider logging framework/vendor,
  membagi bionic donor dan meloloskan exception serta 16 Parcel lokal per ABI.
  Laporan/log berada di temporary directory OpenCode
  `vayu-native-47920142659/native-runtime/`. Warning percobaan `libnetd_client.so`
  sistem HP tetap terlihat pada proses induk. Namespace ROM lengkap dan IPC
  driver tetap belum tervalidasi.
- Workflow `vintf-parser.yml` sedang disiapkan untuk mengeksekusi `libvintf.so`
  asli donor dengan dependensi donor yang terpisah, melalui static API
  `VintfObject::CheckCompatibility` yang simbol/ABI-nya diperiksa dari ELF.
  Dokumen duplikat membuat pemeriksaan berhenti setelah parser (`-17` diterima,
  `-22` ditolak), sebelum pembacaan konfigurasi sistem. Kontrol HIDL, XML rusak,
  format tidak valid dan semua root/type disertakan. Konfigurasi stock tidak
  diubah. Ini belum hasil VINTF dan tidak memvalidasi layanan atau boot.
- Run VINTF awal `47922051085` gagal sebelum eksekusi akibat header NDK memakai
  ABI `std::__ndk1`. Perbaikan memakai header libc++ Android 10 dari revisi
  `ac104f5121944a74aa012b04a3c3085e5ecc8bbf`; run `47923272873` **selesai**:
  60 XML per ABI, kontrol lolos, seluruh XML donor diterima. Ketiga fragmen AIDL
  asli vayu, manifest utama dan matrix vendor metadata 2.0 ditolak pada kedua
  ABI. Laporan/log telah dibaca di `vayu-reports-47923272873/`. Ini bukti
  ketidakcocokan parser, belum backport VINTF/HAL. Probe tambahan metadata 2.0
  kosong sedang ditambahkan untuk memisahkan kegagalan metadata dari isi HAL.
- Run policy `47923346501` selesai dan laporannya telah dibaca: stock vayu lolos
  tanpa `-N`, kandidat **gagal 16 neverallow** pada delapan allow tambahan.
  Terdapat 5.350 neverallow stock. Konflik pada vps/perf/UCE, ashmemd dan
  kapabilitas install_recovery dicatat di `docs/selinux-neverallow.md`.
  `port-plan.json` kini menyatakan kandidat tidak layak assembly; kompilasi lama
  yang memakai `-N` tidak boleh dianggap validasi tersebut. Skrip sedang
  ditambah laporan asal atribut/keanggotaan untuk menyusun adaptasi yang tepat.
  Tidak ada neverallow dihapus dan tidak ada policy dimuat ke HP.
- Run `47925195621` menyelesaikan dua probe metadata tambahan: manifest kosong
  dan matrix kosong metadata 2.0 sama-sama ditolak pada kedua ABI; probe AIDL
  metadata 1.0 juga ditolak. Total 62 fixture/ABI dan seluruh kontrol lolos.
- Run `47925278802` menyelesaikan provenance 16 konflik/delapan allow SELinux.
  Aturan registrasi stock hanya mengizinkan domain `vendor_vpsservice`,
  `vendor_perfservice`, `vendor_dataservice_app`, berbeda dari domain donor.
  Konflik ashmem/install_recovery juga nyata; jangan menghapus neverallow atau
  menambah pengecualian agar kandidat tampak lolos. Dokumen policy mencatatnya.
- Commit `0f8bac326cdbe5a0d87739589ed9ba074052d689` dikirim untuk menguji
  penambahan `DT_NEEDED libvayu_unwind_compat.so` pada salinan libc++ VNDK 30.
  `native-runtime-bundle.yml` sudah didispatch dengan `unwind_run=47902098330`,
  `include_binder=true`, `include_namespace=true`, `patch_cxx_unwind=true`.
  Jangan dispatch ulang. Watcher latar aktif `sh_25278cea8001FulH033RO2Syvf`.
  Tes QEMU memuat libc++ sebelum library diagnostik dan mempunyai kontrol
  negatif libc++ stock yang wajib gagal pada simbol unwind. Source cache tetap
  utuh; ini patch file diagnostik, belum pemasangan runtime ke image.
  Semua 37 tes lokal lolos sebelum dispatch. Run `47926605688` selesai gagal:
  kontrol negatif libc++ stock kedua ABI lolos dan ARM64 lolos, tetapi ARM32
  mengalami `SIGSEGV` pada fault `0x1f` setelah catch lintas-library, saat
  cleanup/resume. Bundle patched tidak diterbitkan; laporan dan salinan ELF
  diagnostik dipertahankan di temporary OpenCode.
- Pemeriksaan lokal terhadap ELF `libc++.so` nyata menunjukkan patch awal juga
  harus menyelaraskan ukuran section `.dynamic` dengan `PT_DYNAMIC` serta lokasi
  dan ukuran `.dynstr` dengan `DT_STRTAB`/`DT_STRSZ`. `scripts/runtime-unwind-patch.mjs`
  kini melakukan sinkronisasi metadata tersebut dan test synthetic menutupinya.
  Seluruh 38 test lokal lulus. Verifikasi ARM32/ARM64 nyata masih menunggu run
  Actions baru; perbaikan ini tetap hanya salinan diagnostik.

## Kelanjutan setelah sesi ses_dad2dbb13ffexxhObOVRg8m5wO

- Run `47950428318` pada commit `9ebcd48d51e02ed3a13bef1f316e8bd7b79b740d`
  timeout QEMU 60 detik pada kedua ABI; kontrol negatif keduanya lolos.
  Laporan berada di `vayu-reports-47950428318/` pada temporary OpenCode.
- Redesign patch merelokasi seluruh tabel `.dynamic` dan `.dynstr` setelah
  BSS, memindahkan metadata akhir file/section headers dan menjaga GOT serta
  BSS asli. Commit `6e961bf0f908141bf732a908b99974009e9f5945` juga
  mempublish perubahan runtime review, failure diagnostics dan dokumentasi
  policy/VINTF yang sebelumnya masih lokal. Tes lokal saat itu 39/39 lolos.
- Run `47966613991` dari commit tersebut **gagal**, laporan sudah dibaca.
  Kedua ABI exit 20 saat memuat libc++: `invalid shdr offset/size`, masing-masing
  `608187/1080` dan `824471/1728`. Kontrol negatif libc++ stock lolos.
  Bukan timeout atau hasil eksekusi exception; linker belum menerima patched ELF.
  Bundle native tidak diterbitkan. Laporan dan salinan ELF kecil ada di
  `vayu-reports-47966613991/` pada temporary OpenCode.
- Perbaikan alignment kini menjaga `e_shoff` pada alignment 4/8 byte dengan
  mempertahankan remainder offset tail asli saat direlokasi. Test synthetic
  mencakup tail aligned dan tidak aligned serta korupsi section header.
  Seluruh **41/41 tes lokal lolos**. Salinan libc++ nyata ARM32/ARM64 lolos
  pelestarian data termuat, BSS nol dan alignment; source asli tidak berubah.
- `patchCxxUnwind()` kini memasukkan `loadedDataPreserved` dan
  `zeroFillPreserved` ke provenance. Verifier native dan runtime review
  mewajibkan keduanya. Builder menyimpan laporan patch sebelum gate QEMU,
  sehingga provenance tetap ada ketika kontrol gagal.
- Pengguna mengulangi izin **melihat partisi**, tetap hanya baca. Tidak ada
  flash, format, erase atau penulisan partisi yang diizinkan.
- Inspeksi read-only perangkat kemudian melihat `ro.product.device=vayu`,
  `/dev/block/bootdevice/by-name` beserta symlink `boot`, `dtbo`, `super`,
  `vbmeta`, logical mapper aktif dan mount `/product`, `/vendor`, `/odm`
  read-only. `/data` aktif read-write tetapi tidak disentuh; daftar partisi
  dan mount bukan bukti port atau boot kandidat.
- Run `47971385467` menerima patched ELF pada kedua ABI; ARM64 lulus harness
  namespace, ARM32 exit 1 dengan SIGSEGV pada cleanup/resume setelah catch
  langsung. Kontrol negatif C++ kedua ABI lulus. Bundle tidak diterbitkan.
  Perbaikan berikutnya membuat DSO harness unwind menautkan bridge secara
  eksplisit, sementara pemeriksaan `libc++.so` transitive tetap dilakukan oleh
  `namespace-test` sebelum DSO tersebut dibuka.
- Run `47976240956` **sukses** setelah perubahan tersebut. QEMU kedua ABI
  lulus dan bundle 52 file berukuran 4.369.484 byte dengan SHA-256
  `14da7c3c3d62f422e8763940024b08cf1762d650f7959689f40c44f25094feeb`
  diverifikasi. Tes native tanpa preload pada HP juga lulus 8/8: kontrol,
  unwind, Binder/Parcel lokal dan namespace ARM32/ARM64. `namespaceValidated`
  ROM tetap false karena ini harness terisolasi, bukan konfigurasi ROM lengkap.

## Langkah berikutnya saat sesi terdahulu (sudah digantikan catatan terbaru)

1. Jalankan ulang `node --test tests/*.test.mjs` setelah perubahan skrip.
2. Publish perubahan kode dan dokumentasi melalui sinkronisasi GitHub; jangan
   dispatch sebelum status Actions terbaru diperiksa.
3. Setelah publish, periksa job aktif dan dispatch `native-runtime-bundle.yml`
   dengan `unwind_run=47902098330`, Binder, namespace dan patch C++ aktif hanya
   jika tidak ada run aktif atau run commit yang sama.
4. Bundle patched sudah lolos; jalankan audit gabungan dengan input
   `runtime_bundle_run` serta overlay grafis/media yang sudah terverifikasi.
5. Audit gabungan `47914885796`, VINTF dan policy tetap merupakan hasil terpisah;
   jangan menganggap patch ELF menyelesaikan SELinux, VINTF, HAL, IPC driver atau boot.

## Orkestrasi lokal

Skrip sinkronisasi dan pemantauan terdahulu berada di temporary directory
OpenCode, di luar source proyek. State GitHub dan kredensial juga berada di luar
source; jangan tampilkan atau unggah kredensial. Plugin kelanjutan sesi lokal
dibatasi pada proyek ini. Saat serah terima, hentikan pekerjaan sesi lama sebelum
melanjutkan mutasi pada sesi baru. Hasil shell latar dapat masih tiba pada sesi
lama; periksa riwayatnya atau status GitHub sebelum mengulang pekerjaan.

Tidak boleh flash, format, erase atau menulis partisi HP. ROM besar dan image
tetap di GitHub runner. `readyToPackage` dan `deviceBootTested` tetap `false`.

## Kelanjutan setelah sesi ses_dacc1ff3affegfkR0ldx3FMzEE

- Status GitHub diperiksa sebelum mutasi: HEAD
  `9caa2d5d629fa0aefa4065087fdce0aa7e0ec8c1`; run terbaru 47980308288 selesai
  sukses dan 15 run terbaru semuanya selesai. Tidak ada dispatch runtime ulang.
- Laporan `vayu-reports-47980308288/runtime-scenarios.json` dan `summary.md`
  tersedia lokal. Skenario runtime patched memeriksa 1.890 akar dengan nol gap
  simbol dan nol dependensi bernama tanpa provider. Kontrol 54/52/32/22 tetap
  sama. File diagnostik terverifikasi; penempatan runtime dalam ROM hipotetis.
- Hasil tersebut dicatat pada assembly plan, runtime follow-up dan port plan.
  Angka 120/22 adalah kontrol historis, bukan blocker simbol terbaru untuk
  skenario patched. Namespace ROM penuh, IPC driver dan HAL tetap belum diuji.
- Recovery pengguna dilaporkan tidak mendukung Android 10. Identitas build belum
  diperiksa; tidak ada recovery pengganti dipilih atau dijalankan. SD card hanya
  media penyimpanan; dual boot dan boot sementara belum tervalidasi.
- Fstab stock dari layout run 47853590041 memuat enkripsi `/data`,
  `/metadata` first-stage, flag `formattable` pada keduanya, serta persist yang
  dapat ditulis. Menjalankan boot sementara bisa menyentuh partisi internal;
  jangan mencobanya dengan ramdisk stock atau kandidat yang belum diaudit.
- Kelanjutan sesi ini: audit fstab/AVB dari ZIP cache di GitHub dan gate recovery
  eksplisit pada builder paket. Semua gate packaging/boot tetap false sampai
  ada bukti; tidak ada operasi boot atau penulisan partisi yang diizinkan.
- Commit dokumentasi runtime/blocker `8dbc607103abde3bab1928f0fa0cf5c92e4b34cb`
  sudah dipublish. Pengguna kemudian mengizinkan baca/tulis HP tetapi meminta
  jangan bootloop; izin itu digunakan untuk berkas/tes userspace, bukan operasi
  partisi atau percobaan boot yang belum aman.
- Builder recovery sekarang menerima port plan lengkap dan gagal tertutup saat
  `readyToPackage` false, status assembly yang tepat dan daftar blocker kosong. Provenance recovery Android 10/partisi dinamis yang
  sama serta gate neverallow/recovery wajib ada. Tes memastikan plan aktual
  ditolak walaupun semua flag assembly diklaim true.
- Skrip `boot-path-audit.mjs` serta perluasan `layout-audit.yml` disiapkan untuk
  membaca fstab dan metadata/hash AVB stock di Actions; tidak membangun image.
  Source avbtool AOSP dipin ke commit `386fb90492db3bd6bc484a579bcde5b43a2a0292`
  dengan SHA-256 `1f1fddd2764eba76dc659415406062251edcf2eb6b4e83b0f01d0224cd631281`.
  Seluruh 47/47 tes lokal lolos. Hasil image nyata menunggu run Actions baru;
  jangan menganggap tests synthetic memvalidasi bootloader, recovery atau boot.
- Commit `100b1d5796263776dffb771c535f6f93c53f22a8` mempublish audit/gate.
  Run layout `47985385968` kemudian sukses dan `boot-path.json` telah dibaca:
  tujuh image stock, delapan descriptor hash atas empat payload boot/DTBO cocok,
  satu identifier key chain vayu cocok, cache asli tetap utuh. Bukan signature,
  rollback, candidate boot atau validasi recovery. Laporan kecil 16.597 byte di
  `vayu-reports-47985385968/`. Tidak perlu mengulang run ini.
- Pengguna menanyakan runner ROM bootable native. Inspeksi read-only kernel HP
  melalui `scripts/inspect-native-runner.mjs` menemukan `/dev/kvm` tidak ada,
  virtualisasi, PID namespace dan user namespace nonaktif. BinderFS aktif.
  Hasil lokal `vayu-native-runner-capabilities.json` di temporary OpenCode.
  Tidak ada driver dibuka, mount/module/VM/init ROM/boot/reboot dijalankan.
  `docs/native-runner.md` membedakan runner library dari boot penuh; program
  uji yang sudah lolos tidak membuktikan isolasi container atau boot ROM.
- Seluruh **49/49 tes lokal** lolos setelah skrip pemeriksa runner ditambahkan;
  laporan fstab/AVB kecil menghasilkan ulang hasil parser runner. Tidak perlu
  dispatch ulang native bundle atau layout hanya untuk angka test baru ini.

## Langkah berikutnya yang masih relevan

1. Pertahankan hasil runtime 47980308288 dan boot-path 47996562939 sebagai bukti
   dengan cakupan terbatas. Jangan ulang job yang sudah selesai tanpa perubahan
   input atau kebutuhan baru; periksa status GitHub dahulu.
2. Selesaikan adaptasi SELinux bersama implementasi layanan (16 neverallow pada
   delapan allow), serta VINTF/HAL AIDL/metadata 2.0. Jangan menghapus neverallow,
   mengganti deklarasi versi, atau menandai gate true untuk memaksa packaging.
3. Susun ramdisk/fstab/AVB port di runner setelah pilihan vendor/framework jelas.
   Boot sementara pun belum aman karena akses internal data/metadata/persist.
4. Identifikasi recovery yang cocok tanpa menjalankannya; laporan pengguna bahwa
   recovery aktif tidak mendukung Android 10 tetap blocker pemasangan.
5. Jika memperluas tes HP, gunakan hanya program userspace diagnostik yang sudah
   ditinjau. Tidak ada dukungan container/VM penuh yang tervalidasi; jangan
   menjalankan init ROM dengan device/mount host atau mengubah kernel untuk KVM.

`readyToPackage`, `safeBootPathValidated`, `deviceBootTested` dan izin instalasi
tetap false. Tidak ada port ROM siap diunduh/flash, boot image kandidat atau
jalur SD/dual boot yang telah lulus.

## Kelanjutan setelah sesi ses_dac37b31cffe0UrBQ0owfyrvu5

- HEAD GitHub `36b4ee7fc6da27c877587dcae014efec6fb8e2de` dan status Actions
  diperiksa sebelum mutasi. Run layout `47996562939` sudah selesai sukses;
  tidak ada job in-progress atau queued dan tidak dilakukan dispatch ulang.
- Watcher sesi lama sudah menyimpan laporan kecil di temporary OpenCode
  `vayu-reports-47996562939/`. `boot-path.json` dan `summary.md` telah dibaca.
  Tidak perlu mengambil ROM/image atau riwayat sesi lama untuk hasil ini.
- Parser memeriksa 12 operasi stock, lima logical partition, group stock
  9.126.805.504 byte dan total resize 6.048.342.016 byte. Alokasi stock muat
  dalam batas group port usulan 9.122.611.200 byte; image port akhir serta
  metadata liblp belum tervalidasi. Seluruh 50/50 tes pada run lolos.
- Hasil tujuh image boot/AVB, delapan hash descriptor cocok, satu chain key
  identifier cocok dan cache utuh terkonfirmasi. Risiko tulis tetap pada
  `/metadata`, `/data`, `/mnt/vendor/persist`, `/cache`; tidak ada SD first-stage.
- Flag `/data` stock memerlukan file encryption
  `aes-256-xts:aes-256-cts:v2+inlinecrypt_optimized+wrappedkey_v0`, metadata
  encryption `aes-256-xts:wrappedkey_v0` dan key directory
  `/metadata/vold/metadata_encryption`. Dukungan donor belum boleh diasumsikan.
- Seluruh gate packaging, safe boot, device boot dan izin instalasi tetap false.
  Tidak ada operasi partisi, init ROM, reboot atau percobaan boot dilakukan.
- Pengguna kemudian meminta ROM kandidat tanpa enkripsi dan SELinux permissive.
  Instruksi ini menggantikan asumsi sebelumnya bahwa enkripsi stock harus
  dipertahankan pada kandidat. Data/SELinux HP aktif tetap tidak diubah; tidak
  ada izin format atau penulisan partisi. Hasil neverallow lama tidak berubah.
- `experimental-profile.yml` dan `scripts/experimental-profile.mjs` menyiapkan
  CPIO ramdisk kandidat, overlay fstab vendor dan cmdline permissive terpisah,
  dengan checksum/provenance dan metadata ramdisk tetap terjaga. Stock init
  donor/vayu hanya dibaca untuk jejak string/simbol, tidak dieksekusi.
  Seluruh **56/56 tes lokal** lolos; 56/56 tes pada run Actions juga lolos.
  cmdline permissive saja belum membuktikan init produksi mengizinkannya.
- Commit `1a2fc3833dac583075c1e5e589bd2dfad964640e` sudah dipublish. Setelah
  memastikan tidak ada run aktif/queued atau run untuk commit sama, workflow
  `experimental-profile.yml` didispatch satu kali dengan
  `layout_run=47996562939`, menghasilkan run `47998854348`. Run ini selesai
  **sukses**; watcher `sh_2543ea8e70019UZdThZmDthGNk` sudah selesai dan laporannya
  telah dibaca di `vayu-reports-47998854348/`. Jangan dispatch ulang hasil ini.
- Ramdisk gzip kandidat 826.466 byte, SHA-256
  `199fc915e93ce70168fb7f2c6ac60582f5c88be1c3c37c4a9bf9900c3613da72`.
  Sebelas entri selain fstab identik stock; metadata CPIO tetap terjaga. Fstab
  ramdisk/overlay vendor sama-sama SHA-256
  `dd863280d5efc5ede94abda7d7af1589aef39e83fa1e30b69b218282ff7143ca`.
  Enam entri berubah total dan tidak ada entri enkripsi tersisa pada kedua teks.
  Cache ZIP/vendor tetap utuh; image vendor belum dipatch dan boot belum dirakit.
- Init donor mengandung string permissive/androidboot.selinux dan import
  security_getenforce/security_setenforce, tetapi alur kontrol serta kernel belum
  diverifikasi. Init ramdisk vayu tidak berubah dan tidak ada init dieksekusi.
  Semua gate package/safe boot/device boot tetap false.
- Artifact kandidat biner kini dipisahkan dari artifact laporan dalam workflow.
  Arsip campuran sementara hasil run pertama dihapus dari HP setelah laporan
  diekstrak; file CPIO tidak pernah diekstrak atau dijalankan di HP.
- Pengguna menanyakan boot.img/kernel, lalu meminta seluruh pekerjaan dilanjutkan
  hingga ROM siap flash tanpa berhenti. Target itu tetap aktif; jangan menandai
  siap hanya untuk memenuhi permintaan. Larangan menulis partisi/boot HP tetap
  berlaku dan bukti boot/hardware belum ada.
- `scripts/build-boot-candidate.mjs`, `boot-candidate.yml` serta tes baru merakit
  boot v2 dengan ramdisk tanpa enkripsi/cmdline permissive dan kernel/DTB stock
  vayu. Builder mempertahankan payload/alamat/header hardware, memperbarui SHA-1
  image ID dan membandingkan hasil dengan mkbootimg AOSP yang dipin checksum.
  AVB stock harus menolak kandidat berubah; signing/footer/chain port belum
  tersedia. Output diagnostik tidak boleh disebut siap flash.
- Seluruh **61/61 tes lokal** lolos. Hasil boot image nyata menunggu Actions.
  Artifact laporan dan image dipisahkan; image/kernel tidak diunduh ke HP.
- Run boot `48000222985` pada commit
  `e8d986bd0198fa9febe6ee0e275b0d2e9340f93d` selesai **sukses**; watcher
  `sh_25447f817001EciMWyHU9M1Ttx` selesai, laporan kecil dibaca. Payload
  44.720.128 byte cocok dengan AOSP mkbootimg dan boot.img 134.217.728 byte
  SHA-256 `b9d93709445c8b39bb86267973c388e435239f96151952c669484a2dc0776b00`.
  Kernel/DTB stock terjaga, tidak ada kernel baru dikompilasi. Kedua descriptor
  boot AVB stock cocok pada kontrol dan menolak kandidat. Belum ada footer/
  signature kandidat; tidak siap flash. Kernel memiliki SELINUX_DEVELOP=y,
  SELINUX_BOOTPARAM=n, tetapi init/kernel tidak dijalankan.
- Pengguna mengizinkan sesi/subagent paralel sebanyak yang diperlukan. Empat
  task diluncurkan: integrasi vendor (ses_dabb03c43ffeswbKRKpoagrxTX), backport
  VINTF (ses_dabafef7cffe71bD3fjGSUuf8x), init permissive
  (ses_dabaf812cffe7A3qdefT1Ck5uN), audit recovery
  (ses_dabad01a1ffeHRjL5xOUwIE1sA). Masing-masing hanya mengedit file baru
  khusus task; parent mengurus commit, dispatch dan port-plan untuk menghindari
  konflik. Jangan dispatch ulang run selesai. Target ROM siap flash tetap aktif.
- Parent menambahkan `assemble-system.mjs`/`system-assembly.yml` untuk penempatan
  nyata VNDK30 dan provider patched terverifikasi ke direktori runtime vendor
  privat dalam image donor, dengan framework asli tetap utuh. Konfigurasi
  ld.config.30 tambahan belum dieksekusi sebagai namespace ROM. Seluruh 64 tes
  lokal lolos; image nyata menunggu Actions. Jangan menganggap file placement
  sama dengan kompatibilitas namespace atau boot.
- Run system awal `48003938526` gagal sebelum pemrosesan image karena sudo
  menghapus environment `GITHUB_ACTIONS`. Pengaman berjalan sesuai maksud;
  workflow diperbaiki untuk meneruskan `GITHUB_ACTIONS` dan `GITHUB_RUN_ID`
   secara eksplisit. Jangan menganggap ini kegagalan library atau filesystem.

## Kelanjutan setelah sesi ses_dabcc2606ffe1IKJKlLCW9tzAA

- Sesi lama sudah idle saat pengambilalihan; keempat task paralel masih berjalan
  dan telah diberi pesan kelanjutan lewat API sesi. Tool subagent tidak dapat
  mengadopsi child milik sesi lama. Riwayat/API dipakai tanpa mengulang task.
- Status GitHub diperiksa: tidak ada run aktif/queued. Perbaikan environment
  system dipublish pada commit `2c3513f47c2ca239252b315d706aa56dac10629f`, lalu
  didispatch satu kali. Run `48006427873` gagal pada validasi identitas input
  runtime sebelum pemrosesan image. Builder kini mengecualikan bionic pada pool
  stock VNDK juga, mencatat pengecualian, dan memberi error path spesifik untuk
  identitas lain yang ditolak. Hasil image tetap belum tersedia.
- Run `48006803035` mengidentifikasi penolakan spesifik:
  `lib/android.frameworks.automotive.display@1.0.so`. Allowlist nama library
  builder belum menerima karakter `@` pada SONAME HIDL. Karakter itu kini
  diizinkan untuk satu basename `.so` terkurung; path traversal tetap ditolak.
  Fixture mencakup nama HIDL kedua ABI. Ini masalah validator builder, bukan
  bukti ketidakcocokan ELF. Tidak ada image atau partisi HP diproses oleh run itu.
- Suite lokal sesudah file paralel yang sudah ada terbaca: **99/99 lolos**.
  File task paralel belum semuanya dipublish, sehingga angka run terdahulu tetap
  mengikuti commit masing-masing.
- Dua task lanjutan khusus telah dimulai: audit kebutuhan layanan/policy
  `ses_dab8dd8f8ffeh1CstZuGG10gUe` dan audit konfigurasi namespace ROM
  `ses_dab8dd832ffesYqivKhVNXXCEY`. Parent tetap satu-satunya penerbit/dispatcher.
- Makna `SELINUX_BOOTPARAM` dikoreksi pada builder: mengatur `selinux=` kernel,
  bukan `androidboot.selinux=` yang dibaca Android init. `DEVELOP=y` dan cmdline
  belum membuktikan permissive diterapkan. Tidak perlu merakit ulang boot hanya
  untuk koreksi deskripsi; byte image run `48000222985` tetap bukti yang berlaku.
- Run system `48008314146` pada commit
  `bee48ad6f54bf93cb0e08035e0a5eb7dc7e59712` **sukses**. Laporan kecil telah
  dibaca: 586 provider, e2fsck lolos, framework/cache asli terjaga; image
  4.429.185.024 byte, SHA-256
  `9fcf7c5e5423f0fe7405f3d791e8af05bf02d782e0cf315c103589c5b23c548f`.
  Source VNDK tidak memiliki bionic yang dikecualikan (daftar aktual kosong);
  penolakan run sebelumnya dipastikan pada karakter `@`, bukan bionic.
- Audit recovery `48007731929` juga sukses: signature TeamWin dan hash image
  cocok; 246 ELF dibaca. Updater stock tidak menunjukkan PT_INTERP/DT_NEEDED,
  closure satu ELF/nol gap. Tidak ada recovery dipatch atau updater dijalankan;
  Android 10 mount dan pemasangan dynamic partitions belum tervalidasi.
- Pengguna mengulangi jangan berhenti sebelum ada ZIP ROM dan menanyakan patch
  recovery. Jawaban: recovery tidak dipatch; audit alternatif resmi dijalankan.
  Builder `candidate-zip.yml` disiapkan sebagai arsip tiga image kandidat dengan
  daftar komponen akhir yang masih hilang, tanpa installer/firmware/recovery.
  Ini tidak membuka gate installer/readyToPackage. Buat ZIP setelah vendor run
  selesai dan ukuran/hash kedua hasil assembly dipin dalam plan; baca laporannya.
- Task vendor sudah handoff siap pada empat file baru. Suite gabungan sempat
  gagal pada fixture null VINTF yang masih draft; parent menambahkan null guard
  setelah memberitahu agen, kemudian **110/110 tes lokal lolos**. Agen init
  telah menyelesaikan 15 tes spesifiknya tetapi balasan final tertahan error
  provider; kode/workflow/docs dapat diintegrasikan setelah review parent.
- Task AVB signature offline tambahan:
  `ses_dab862401ffeaLOZTLagMdhf16`; hanya verifikasi matematis dengan key embedded
  dan ikatan chain, bukan sign kandidat atau bukti key dipercayai bootloader.
- Vendor gabungan run `48009325230` pada commit
  `6885e205f2992da68fe0bb55ddb46fe58a54ddfb` **sukses** dan laporannya dibaca:
  1.610.612.736 byte, SHA-256
  `848d81cf77f18d83e68bcab7ba9e48473c1ecf3d3943ff65c54cf23892cedba7`.
  Tujuh file, owner/mode/label/timestamp mentah dan parent terjaga, e2fsck lolos,
  cache beserta enam metadata/hash sumber tetap utuh. AVB tail terjaga tetapi stale.
- Semua tiga laporan boot/system/vendor nyata sudah lolos `candidateZipPlan`
  lokal tanpa mengunduh image. Total byte input ZIP 6.174.015.488; byte logical
  system+vendor 6.039.797.760. Ini belum alokasi final lima logical partition.
- Audit init run `48009325161` gagal di `parseFrameRanges` dengan
  `Invalid unwind code range`; bukan hasil enforcement/kernel atau kegagalan boot.
  Parent kini menyimpan readelf/disassembly sebelum parsing serta mencatat FDE
  yang tidak valid untuk grouping secara terpisah. Hanya rentang sejajar yang
  seluruhnya dalam satu section executable dan mapping file sah boleh dipakai.
  Parser strict tetap menolak input invalid pada unit test; audit melaporkan
  rejected ranges dan tidak memakainya sebagai bukti. **16/16 tes init lolos**.
  Suite penuh sempat mendapat satu failure pada draft audit namespace baru;
  agen namespace sudah diberi temuan itu sebelum task dipublish.
- Pin komponen dipublish pada commit
  `de8d922c4362fc1b9adc888448ae648f6f7dc4e3`; `candidate-zip.yml` sudah
  didispatch satu kali dengan system48008314146/vendor48009325230/
  boot48000222985. Watcher latar `sh_25487f5f7001xE2Bsb5EUIHA9B` aktif.
  Jangan ulang dispatch; ambil run untuk commit itu dan baca artifact laporan.
- ZIP run `48009966565` **sukses**: ZIP internal
  `miui_vayu_android10_candidate_DO_NOT_FLASH.zip`, 6.174.520.164 byte,
  SHA-256 `e23ebdf3830a8ce22d150f7c5f28bdbd9ed95502e9d096a0b9b74c808d119498`.
  Delapan anggota tepat, semua tiga image lolos round-trip. Artifact besar tetap
  di GitHub ID `16144648424`, kompresi luar 2.791.687.973 byte, kedaluwarsa
  `2026-12-15T07:23:43Z`. Ini arsip komponen bukan installer/ROM lengkap.
- Init retry `48010356550` **sukses** pada commit
  `cd83759df7528dd4d2ce99f0c95510d8fe5b3623`; laporan dibaca. FDE vayu
  3.002 diterima/1 nol-panjang ditolak, donor 1.174 diterima. Ada satu call
  langsung setenforce dan satu branch PLT, bukan dua invocation terbukti.
  Argumen nol tidak terbukti; empat proof obligation dan seluruh gate tetap false.
  Agen init diminta memperdalam proof dari hasil nyata, tanpa patch/eksekusi init.
- VINTF awal `48010439368` selesai gagal pada commit
  `c708a79794cdb4c2736e14f3b48ee40332b1d6d2`: seluruh kontrol donor 71 fixture
  per ABI lolos, tetapi compile parser/full berhenti pada redefinition locale
  `isalnum_l`/`isalpha_l` antara libc++ Q fallback dan NDK30 ctype.h. Agen VINTF
  diminta memperbaiki berdasarkan log nyata, tanpa stub atau mengubah XML stock.
- AVB signature workflow dipublish commit
  `4bc5ad63eaf1fee4c2a4ec2da837569bf5f0b9d3` lalu didispatch sekali dengan
  layout47996562939. Watcher `sh_25492728d0019YnzKgOWQgthdX` aktif;
  jangan ulang. Task baru final partition assembly adalah
   `ses_dab6dc52dffeKp3Cv0GaATKPW4`; parent tetap sole publisher/dispatcher.

## Kelanjutan sesi ses_dab6aedbfffeDPadu4PzvVWo3W

- Kendali mutasi sudah diserahkan dari `ses_dab916a13ffepSn7fafAXyPRB4`.
  Parent sesi ini satu-satunya penerbit commit dan dispatcher. HEAD awal
  `951f151885eaeaa2ef8ca4f33d2684dea9d19cfb`; 15 run terbaru diperiksa dan
  seluruhnya selesai. Tidak ada run lama didispatch ulang.
- Laporan AVB `48011532177` telah dibaca: tiga signature embedded-key RSA,
  empat blob unsigned NONE, satu ikatan seluruh byte key vayu, 15 kontrol
  korupsi signature dan dua kontrol key chain lolos penolakan. Cache kedua ZIP
  utuh. Hasil dicatat pada plan/assembly/dokumen AVB; trust perangkat, rollback,
  hashtree lengkap dan AVB kandidat tetap belum tervalidasi.
- Handoff namespace `ses_dab8dd832ffesYqivKhVNXXCEY` diterima: enam file baru
  untuk config/ordered closure dan empat probe linker nyata + sepuluh kontrol
  negatif di private chroot QEMU runner. Handoff SELinux
  `ses_dab8dd8f8ffeh1CstZuGG10gUe` diterima: empat file audit layanan/loader,
  strict stock/control dan reproduksi 16/8. Kedua task sedang direview parent;
  hasil runner belum ada. Gate ROM tetap false.
- Agen VINTF `ses_dabafef7cffe71bD3fjGSUuf8x`, init
  `ses_dabaf812cffe7A3qdefT1Ck5uN` dan final partition
  `ses_dab6dc52dffeKp3Cv0GaATKPW4` diberi alamat parent baru untuk handoff.
  Timeout watcher lama bukan bukti agen selesai/gagal; riwayat terakhir telah
  diambil sekali tanpa mengulang task atau Actions.
- Dua file `scripts/inspect-native-runner.mjs` dan `tests/native-runner.test.mjs`
  ditelusuri sebagai pekerjaan inspeksi read-only historis yang sudah dicatat
  pada sesi `ses_dacc1ff3affegfkR0ldx3FMzEE` tetapi belum dipublish. Keduanya
  dipertahankan dan direview untuk dipublish bersama integrasi audit baru.
- Integrasi tersebut dipublish pada commit
  `38f264a61a34a52a6074302008945a9ad696ffe0`. Suite lokal saat itu 150 tes,
  149 pass/0 fail/1 skip (integrasi AVB wajib pada workflow AVB tersendiri).
- Namespace `48012662439` dan policy service `48012690574` masing-masing
  didispatch satu kali dan sudah selesai gagal; kedua watcher
  `sh_254990fe3001X94wGdHZxKKPEX` / `sh_254990fee001JZTVBkhZjfB58a` selesai.
  Laporan kecil di `vayu-reports-<run>/` sudah dibaca. Namespace berhenti pada
  asumsi lokasi properti VNDK; policy pada tokenizer init per baris fisik.
  Kedua agen pemilik diberi kegagalan aktual untuk perbaikan tanpa skip/bypass.
- VINTF header fix sudah handoff siap: lima file builder/test/harness/workflow/doc.
  NDK dipin `30.0.16248370`; fallback POSIX libc++ Q dilewati menggunakan guard
  header dan provider asli sysroot/libc donor, tanpa stub. Kontrol locale setiap
  ABI wajib compile/QEMU sebelum percobaan library; belum ada hasil retry nyata.
- Agen AVB `ses_dab862401ffeaLOZTLagMdhf16` diberi task file baru kandidat
  hash/hashtree/signature chain offline, key eksperimen sementara hanya di runner,
  tanpa AVB disable flags, image placeholder atau klaim kepercayaan OEM/perangkat.
  Private key tidak boleh dicetak, dipublish atau diunggah. Parent sole dispatcher.
- Task baru IPC Binder nyata: `ses_dab653da0ffeGjMMfBcvY6Zugt`, khusus file baru
  runner/guest diagnostik di GitHub. Parcel lokal bukan IPC; driver HP tidak boleh
  dibuka oleh task ini. Kernel guest diagnostik pun bukan bukti driver stock vayu,
  HAL atau boot. Tidak ada init ROM/updater atau partisi HP dijalankan/ditulis.
- Init fix sudah handoff siap pada tiga file task: klasifikasi satu BL dan satu
  PLT BR terpisah; verifier CMP/CSET/guard menghasilkan relasi kondisional
  `w0=(w23==1)` dengan truth table, tanpa klaim argumen konstanta nol.
  Replay laporan lama tidak memeriksa raw encoding; run baru akan menyimpan
  focused raw-word regions untuk menelusuri alias callback ke stack enforcement.
  Callback write-zero, first-stage handoff dan policy/kernel acceptance belum
  terbukti. Verifikasi agen: 157 tes, 156 pass/0 fail/1 skip; 20 tes init lolos.
- Kedua perbaikan dipublish commit `85b99d30f13a6c90b60a8eb016ccd72ccc3779cf`.
  Suite penuh parent mengonfirmasi 157/156/0/1. VINTF `48013824405` berhenti
  sebelum build: `sdkmanager` tidak di PATH (log kecil sudah disimpan).
  Init `48013855567` berhenti pada fetch linux-kconfig HTTP 429 sebelum analisis.
  Kedua watcher `sh_254a06e94001XPfDWpKikn7sRF` dan
  `sh_254a06e94002VdcUBNtXIXKn7V` selesai. Agen masing-masing diminta memperbaiki
  path SDK / ketahanan source checksum tanpa mengganti versi atau melemahkan gate.
- Partition assembly handoff siap pada empat file baru (`assemble-partitions.mjs`,
  tes, workflow, dokumen). Menyiapkan system/vendor/product/odm parsial dan
  merelokasi donor product setelah verifikasi metadata; system_ext tidak diisi
  placeholder. Full inventories tetap artifact terpisah di GitHub. Kontrak AVB
  dipertukarkan dengan agen AVB; partitionSize/reserve AVB masih null.
- Inspeksi tambahan HP hanya metadata dan properti recovery: proses UID 10277
  tidak dapat membaca partisi recovery atau log `/cache/recovery`; properti TWRP/
  OrangeFox kosong. Identitas recovery aktif belum diperoleh. Tidak mencoba su,
  membuka driver atau menulis partisi.
- Partition builder dipublish pada commit
  `176d1e815771a44a74b24e3063306679bb0ae8ae`, lalu `partition-assembly.yml`
  didispatch satu kali tanpa input tambahan. Watcher
  `sh_254a8e7450011i0Tx5LGJ3lw8Q` aktif; jangan dispatch ulang commit ini.
  Hasil raw filesystem/image belum ada saat catatan ini dibuat.
- Agen namespace/SELinux memperbaiki kegagalan pertama di file milik masing-masing.
  Petunjuk properti telah ditemukan pada laporan kecil koreksi 47858948335:
  `configuration/native/base-vendor/default.prop` memiliki `ro.vndk.version=30`,
  sedangkan donor-vendor/default.prop bernilai 29. Runner tetap wajib memeriksa
  file aktual dan urutan pemuatan properti; ini bukan alasan memalsukan fixture.
- Agen init/VINTF memperbaiki ketahanan fetch source dan lokasi SDK. Agen AVB
  sedang meninjau complete-mode yang fail-closed atas empat partisi serta
  boot-only terpisah; Binder IPC menyiapkan runner/guest diagnostik. Tidak ada
  hasil eksekusi baru untuk cabang tersebut dan belum ada dispatch dari agen.
- Policy tokenizer fix handoff diterima pada tiga file task. Parent membaca kode
  dan mengonfirmasi 16/16 tes khusus lolos. Whole-source tokenizer mengikuti Q;
  source init disimpan sebelum parsing. Model hash Q/R tetap mandatory; perilaku
  paired-optional Android 12 hanya pembanding eksplisit, bukan implementasi MIUI.
  Suite paralel terakhir 163 tes sempat gagal pada tes namespace assertion
  selectedConfigRead setelah API task itu berubah; owner namespace sudah diminta
  menyinkronkan API/test sebelum publish gabungan. Tidak ada skip untuk memaksa
  suite atau audit lolos.
- Task lanjutan system_ext diberikan kepada agen partition yang sama pada file
  BARU `system-ext-candidate.*` / `system-ext-candidate.yml`, tanpa mengedit empat
  file partition yang sedang diuji. Tugasnya menelusuri isi product_services dan
  konsumen Q, lalu menentukan sumber bermuatan nyata serta lookup/alias yang
  dapat diverifikasi; bukan otomatis mengganti nama atau image placeholder.
- Partition run `48015185504` selesai gagal pada compare product sesudah `cp`,
  sebelum restore timestamp: `priv-app/ims/lib/arm64/libimscamera_jni.so` berbeda
  isi/metadata. Tujuh source/cache tetap SHA-256 identik dan cleanup mount lolos;
  output image ditolak. Watcher `sh_254a8e7450011i0Tx5LGJ3lw8Q` selesai dan
  laporan kecil dibaca. Owner diminta memprioritaskan detail field mismatch dan
  perbaikan pelestarian metadata, tanpa melonggarkan compare. Draft task
  system_ext dipertahankan; tidak ada placeholder atau hasil alokasi final.
- Namespace fix handoff diterima pada lima file task; skema laporan kini 2.
  Property replay Q membaca vendor/default.prop dan riwayat override; fixture
  file-derived dan hypothetical-vndk30 dipisahkan dan seluruh gate ROM selalu
  false. API/test yang sempat berbeda sudah sinkron. Suite parent terbaru:
  184 tes, 183 pass/0 fail/1 AVB skip. Audit init sebenarnya tidak dijalankan.
- Empat file AVB kandidat sudah handoff/review: complete mode mewajibkan lima
  image dan ukuran/reserve final dari laporan hash-pin; kontrak parsial ditolak
  sebelum candidate key. Boot-only eksplisit menyiapkan boot/DTBO/vbmeta dengan
  key eksperimen sementara di runner, tanpa logical chain. Workflow self-test
  membuat sembilan metadata signed sintetis dan memverifikasi kontrol korupsi;
  hasil generation nyata belum tersedia. Private key tidak dipublish/diunggah.
- Gabungan namespace/policy/AVB dipublish pada commit
  `d931ffe94376ed5591c037669a2c61126773de10`. Masing-masing didispatch sekali:
  namespace `48016451372`, policy service `48016463860`, dan AVB boot-only
  `48016474027`. Jangan dispatch ulang commit tersebut.
- Namespace `48016451372` selesai gagal pada resolver `ROM symlink cycle:
  /odm/etc/build.prop`. Laporan kecil sudah dibaca; provenance/probe belum
  selesai. Owner diminta membedakan cycle nyata, batas hop dan projection ODM
  yang belum lengkap, tetap tanpa fallback ke filesystem HP/host.
- AVB `48016474027` selesai gagal pada self-test sintetis, sebelum pemrosesan
  ROM: `Corruption control did not produce an integrity rejection`. Tidak ada
  artifact laporan karena self-test hanya menyimpan hasil saat sukses. Log job
  `147306642878` (99.034 byte) dibaca; owner diminta memperbaiki kontrol dengan
  bukti dan menyimpan laporan kegagalan yang aman, tanpa mengabaikan kontrol.
- Policy service `48016463860` selesai gagal pada `Unsafe image path` saat
  `collectPartition` melakukan listing root. Laporan error dan log job
  `147306607059` (121.854 byte) telah diambil; owner diminta memperbaiki
  validasi path dengan tes serta diagnostik spesifik tanpa melemahkan guard.
  Watcher `sh_254b0d411001CPA8xGFrRylZqW` sudah selesai. Namespace watcher
  `sh_254b0d288001CgMfnP6GycXa71` dan AVB
  `sh_254b0d42200121xjZB1ZCuh03a` sudah selesai.
- Handoff init source-reference resilience diterima dan hash empat file cocok:
  retry terbatas untuk network/429/5xx, mirror kernel pada commit/path yang sama,
  checksum wajib, batas transfer/decode, dan cache kecil yang selalu dihash
  ulang. Salah checksum/base64/ukuran menghentikan pengambilan; tidak memilih
  mirror lain untuk melewati kegagalan integritas. Actual references diselesaikan
  sebelum ekstraksi ROM besar. Hasil enforcement tetap belum terbukti.
- Handoff koreksi partition diterima: inventaris copy/persisted disimpan sebelum
  compare, laporan mismatch dibatasi, serta koreksi raw mode hanya diizinkan
  bila drift aktual hanya mode symlink dan semua field/graph lain cocok. Image
  di-unmount sebelum debugfs, lalu raw times dipulihkan dan compare asli tetap
  wajib lolos sesudah remount read-only. Penyebab kegagalan lama belum terbukti.
- Perbaikan setup VINTF siap publish hanya pada workflow, SHA-256
  `b71b8093360d91ef7485c7ee148a92d01d8be6a28250da8c7cae8507753a8751`:
  exact NDK lengkap dipakai langsung; SDK Manager ditemukan melalui path absolut
  SDK yang sama. Parent memeriksa sintaks Bash; 17 fixture setup milik agen lolos.
- Suite parent sesudah review init/partition/setup: **197 tes, 196 pass, nol
  fail, satu skip integrasi AVB bertool khusus**. Hasil generation AVB aktual
  dan hasil runner retry init/VINTF/partition belum tersedia pada catatan ini.
- Sesi kelanjutan `ses_dab4de074ffezNOoSVlhtvNsXM` telah dibuat, tetapi respons
  awalnya masih mengalami retry transport provider. Parent
  `ses_dab6aedbfffeDPadu4PzvVWo3W` tetap memegang publish/dispatch; sesi kelanjutan
  diberi instruksi hanya read-only sampai serah-terima eksplisit untuk mencegah
  dua penerbit. Agen task tetap bekerja pada file miliknya saja.
- Sesi kelanjutan sudah mengirim ACK: belum membuat perubahan atau dispatch,
  akan menyampaikan satu review read-only lalu idle menunggu release parent.

## Serah-terima ke sesi ses_dab4de074ffezNOoSVlhtvNsXM

- Review read-only sesi kelanjutan sudah diterima; tidak menemukan blocker
  tambahan pada init/partition/setup VINTF. Parent mempublish 12 file terpilih
  pada commit `f6d8e6f62c016aa26fd3d35a1f2ec903b3cb386d`, tanpa menyentuh draft
  namespace, policy, AVB atau empat file baru task system_ext/Binder.
- Tiga workflow commit itu didispatch **sekali** dan ID sudah diverifikasi:
  VINTF `48017407292`, init `48017418867`, partition `48017428758`.
  Semuanya masih berjalan pada pemeriksaan terakhir. Watcher latar parent lama:
  VINTF `sh_254b66c1c001S1qFsruFA3q4Q0`, init
  `sh_254b66de1001pp1O9d6HI4IfkU`, partition
  `sh_254b66de2001vq5bSt2cQX2Y3G`. Jangan dispatch atau membuat watcher duplikat;
  notifikasi yang kembali ke parent lama diteruskan ke sesi kelanjutan.
- Namespace owner `ses_dab8dd832ffesYqivKhVNXXCEY` sedang memperbaiki resolver
  failure `48016451372`; AVB owner `ses_dab862401ffeaLOZTLagMdhf16` sedang
  memperbaiki corruption self-test serta evidence failure `48016474027`;
  policy owner `ses_dab8dd8f8ffeh1CstZuGG10gUe` sedang memperbaiki path guard
  failure `48016463860`. Parent menemukan guard regex tidak menerima tepat `/`;
  owner diminta mengonfirmasi root pemanggil dan memberi tes spesifik, tetap
  menolak traversal/quote/control. Ketiga task belum handoff perbaikannya.
- Partition owner `ses_dab6dc52dffeKp3Cv0GaATKPW4` membekukan empat file fix yang
  sudah dipublish dan melanjutkan empat file BARU system-ext-candidate. Sumber
  dan konsumen Q harus dipatok serta lookup/alias dibuktikan; tidak ada placeholder
  atau wholesale framework A11. Draft referensi teks berada di temporary
  `vayu-system-ext-reference/`, bukan image ROM di HP.
- Binder IPC owner `ses_dab653da0ffeGjMMfBcvY6Zugt` tetap menyiapkan task guest/
  runner diagnostik pada file baru. Tidak membuka driver HP atau menjalankan
  init ROM. Hasil kernel guest nantinya harus dibedakan dari kernel stock vayu.
- Setelah catatan ini dipublish, parent lama mengirim release eksplisit kepada
  `ses_dab4de074ffezNOoSVlhtvNsXM` sebagai satu-satunya penerbit/dispatcher baru.
  Parent lama kemudian hanya meneruskan notifikasi; seluruh mutasi/dispatch
  berikutnya milik sesi baru. Lanjutkan otomatis menuju ZIP ROM lengkap,
  mempertahankan semua batas HP dan gate false sampai ada bukti yang diperlukan.
- Prioritas terbaru pengguna yang diteruskan sesi baru: kerjakan secepat mungkin
  dengan akurasi dan peluang boot tertinggi; biaya besar dan paralel sebanyak
  yang berguna diizinkan. Prioritaskan dependency/critical path yang nyata,
  pertahankan satu penerbit, jangan mengulang run aktif atau menganggap gate
  selesai dari hasil yang belum mendukungnya. Batas operasi HP tetap berlaku.
