# Rancangan paket MIUI Android 10 untuk vayu

Status: **adaptasi source diperlukan; belum ada ZIP ROM siap flash**. Rencana terstruktur beserta sumber laporan disimpan di [`port-plan.json`](../port-plan.json).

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

Angka kebutuhan simbol adalah hasil analisis inventaris, bukan jumlah kegagalan boot yang telah diuji. Pemeriksa memasukkan seluruh alternatif library dalam rantai `DT_NEEDED`; namespace dan urutan pemuatan belum disimulasikan. Versi pembaca yang baru juga menangani ARM IFUNC dan pencarian simbol global tanpa versi pada linker Android. Laporan awal sebelum perbaikan itu tidak boleh dipakai sebagai daftar patch.

## Susunan partisi

Pembacaan perangkat hanya mengambil properti hardware dan ukuran partisi. Perangkat melaporkan `vayu`, `msmnile`, partisi dinamis dan slot suffix kosong. Ukuran `super` adalah 9.126.805.504 byte; `boot` 128 MiB; `dtbo` 32 MiB; `vbmeta` dan `vbmeta_system` masing-masing 128 KiB. Ukuran ini cocok dengan susunan OTA vayu dan referensi device tree.

OTA vayu menggunakan group `qti_dynamic_partitions` untuk system, vendor, product, odm dan system_ext. Donor hanya menyediakan system dan vendor melalui updater untuk partisi fisik. Paket port perlu menghitung alokasi baru dari ukuran image akhir; rencana menyisihkan 4 MiB dari super untuk metadata. Ukuran transfer yang tertulis di OTA bukan bukti bahwa image akhir hasil modifikasi akan muat.

Kernel dan device tree harus berasal dari vayu. Ramdisk vayu memakai first-stage mount, partisi logical dan AVB. Donor tidak menyediakan ramdisk pada boot.img. Fstab juga mencantumkan enkripsi data dan metadata khusus vayu; kecocokannya dengan vold Android 10 belum dibuktikan. Belum ada ramdisk yang dimodifikasi.

Firmware, modem, bootloader dan keymaster raphael tidak termasuk rencana port. Kedua updater stock memuat perintah menulis firmware; script pemasangan port perlu disusun tersendiri untuk layout vayu. Belum ada script stock yang dijalankan pada perangkat.

## Adaptasi vendor yang masih diperlukan

VNDK 30 menyediakan library grafis dan audio yang tidak ada pada donor, tetapi membawa kebutuhan tambahan, terutama unwind `LIBC_R`, logging `LIBLOG_R`, dan binder NDK 30. Menyalin VNDK lengkap belum memenuhi kebutuhan tersebut. Penggantian library inti harus dibatasi pada namespace yang sesuai dan diperiksa terhadap ABI, perilaku binder serta framework Android 10.

Review lanjutan memakai empat ELF overlay asli setelah checksum bundle/file, versi ROM, dan simbol wrapper diverifikasi. Skenario stock VNDK 30 menghasilkan kembali 54 kebutuhan, overlay grafis menyisakan 52, dan penambahan kandidat liblog vayu dalam lookup menyisakan 32. Dari 32 itu, 20 berkaitan dengan unwind `LIBC_R`, dua dengan `AIBinder_markVintfStability` pada ARM32/ARM64, dan sepuluh dengan konstanta MIME pada library media ARM32. Audit gabungan run 47914885796 kemudian memakai ELF overlay media yang benar-benar dipatch: sepuluh gap MIME hilang, tersisa 22 kebutuhan dan nol dependensi bernama tanpa provider dari 1.890 akar. Kandidat unwind/Binder belum dimasukkan sebagai dependensi patch pada model itu. Library VNDK 30 dan liblog belum dipasang ke image; konfigurasi namespace dan perilaku runtime ROM belum diuji. [Rincian hasil dan langkah adaptasi](runtime-followup.md).

`compat/graphicbuffer-lock.cpp` adalah kandidat bridge untuk pemanggilan lama `GraphicBuffer::lock(unsigned int, void**)`, yang digunakan `libalRnBRT_GL_GBWRAPPER.so` pada ARM32 dan ARM64. Bridge meneruskan argumen ke overload Android 10 dengan dua output opsional bernilai null. Workflow build memeriksa keberadaan overload pada inventory donor, menguji penerusan argumen dan status dengan mock host, serta membangun kedua ABI untuk API 29.

Run overlay berhasil menambahkan dependensi shim ke kedua wrapper pada salinan image vendor. Image ext4 stock memakai `shared_blocks`; salinannya diproses dengan `e2fsck -E unshare_blocks` sebelum dimount untuk ditulis. Wrapper mempertahankan simbol import/export dan urutan dependensi lama. Owner, izin dan label SELinux keempat file dipertahankan; image hasil patch lolos `e2fsck` dan cache stock tidak berubah. Artifact berisi bundle overlay 27.875 byte dengan SHA-256 `fc8822ebc3c4a7c259d2a5233781c8032fbbf5db53a79ff85a065098be856f55`. Image percobaan tidak disimpan sebagai ROM; namespace dan operasi grafis pada hardware belum diuji.

Overlay media terpisah pada run 47914015130 menambahkan bridge sepuluh konstanta MIME ARM32 ke `/vendor/lib/vndk/` dan menambahkan satu `DT_NEEDED` pada `libstagefright_omx.so` di direktori yang sama. Simbol/versioning dan dependensi lama tetap utuh; checksum source/bridge serta nilai pointer diperiksa. Dua file mempertahankan owner, mode dan label SELinux; `e2fsck` lolos dan hash cache vendor stock tidak berubah. Bundle berukuran 84.520 byte, SHA-256 `3585f2b9e7e31cd4d4fdb340e8f15b87c775d97bb4e29e07fbb896b7c35907fa`. Overlay grafis dan media belum dirakit bersama pada image ROM lengkap; namespace dan eksekusi codec belum diuji.

Vendor vayu meminta kebijakan SELinux 30.0; donor menyediakan platform dan mapping 29.0. Mengubah nomor versi di vendor tidak membentuk mapping atau aturan yang hilang. Adaptasi perlu menyediakan kebijakan yang cocok dengan platform Android 10 beserta domain dan label hardware vayu. Kompilasi kontrol memakai kebijakan asli donor dan berhasil; perbandingan vayu berhenti pada input wajib yang tidak tersedia. Uji ini tidak memuat kebijakan ke kernel HP.

Pemeriksaan berikutnya menggabungkan kebijakan lengkap asli vayu sebagai kontrol dan berhasil mengompilasinya dengan `secilc -m -M true -G -N -c 30`. Perbandingan terhadap berkas konteks Android 10 menemukan 55 tipe donor yang tidak dideklarasikan dalam gabungan tersebut. Run kandidat 47894276525 berhasil mengompilasi penambahan 76 tipe dan 702 pernyataan donor bersama gabungan vayu. Enam atribut donor diberi nama terpisah agar tidak bertabrakan; seluruh 55 tipe label konteks kini tercakup. Hanya aturan yang langsung melibatkan tipe tambahan disalin, sementara domain bersama memakai aturan vayu. Opsi `-N` menonaktifkan pemeriksaan neverallow, sama seperti kompilasi kontrol sebelumnya. Keberadaan tipe dan keberhasilan kompilasi belum membuktikan kecocokan izin domain bersama, label runtime atau perilaku framework; kandidat belum dipasang atau dimuat pada perangkat.

Manifest vayu memakai target FCM 5 dan beberapa layanan AIDL Android 11. Framework donor mendeklarasikan VNDK 29 dan matrix hingga FCM 4. Memilih vendor hybrid atau backport layanan harus disertai penyesuaian implementasi HAL dan pemeriksaan VINTF; mengganti deklarasi versi saja belum cukup. [Perbedaan power/lights/vibrator yang telah dibaca dari konfigurasi asli](vintf-hal-followup.md) dan [temuan namespace donor](namespace-runtime.md) merinci pekerjaan yang tersisa.

## Batas hasil saat ini

Image port dan installer belum dibuat karena susunan vendor, kebijakan SELinux dan jalur boot belum selesai. Hasil yang tersedia mencakup laporan terverifikasi, bridge grafis dan overlay pada salinan vendor, bridge media yang lolos eksekusi serta kandidat kebijakan yang berhasil dikompilasi. Tes userspace native sudah dijalankan sebagai proses Termux pada HP. Kandidat unwind terbaru dan transaksi Parcel Binder lokal lolos kedua ABI. Linker masih mencoba memuat `libnetd_client.so` sistem HP; namespace lengkap belum terisolasi. Hasil ini belum menguji IPC antarproses, boot atau HAL. Keberhasilan boot, kamera, audio, jaringan, sensor serta enkripsi data memerlukan pengujian perangkat lebih lanjut setelah image percobaan layak dibuat. Tidak ada partisi HP yang diflash selama pekerjaan ini.
