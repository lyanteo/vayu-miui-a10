# Hasil runtime setelah overlay grafis

[Run 47881486224](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47881486224)
berhasil menjalankan 23 tes skrip serta membaca inventaris native/provider yang
sudah diperbaiki. Empat ELF dari bundle overlay asli diperiksa terhadap checksum
file/bundle, ABI, versi ROM dan simbol wrapper stock sebelum digunakan.

| Skenario lookup | ELF akar yang diperiksa | Kebutuhan simbol menurut ABI/nama/versi | Dependensi bernama tanpa penyedia |
| --- | ---: | ---: | ---: |
| Vendor stock + VNDK 30 | 1887 | 54 | 0 |
| Overlay grafis + VNDK 30 | 1889 | 52 | 0 |
| Overlay grafis + VNDK 30 + liblog vayu | 1889 | 32 | 0 |
| Overlay grafis + media + VNDK 30 + liblog vayu | 1890 | 22 | 0 |
| Overlay grafis + media + patched libc++/Binder/logging | 1890 | 0 | 0 |

Dua akar tambahan adalah bridge grafis ARM32/ARM64. Keberhasilan job berarti
pemeriksaan selesai; setiap skenario masih memiliki kebutuhan yang belum
terpenuhi. Inventaris memasukkan seluruh alternatif dependensi `DT_NEEDED` dan
belum mensimulasikan namespace atau urutan pemuatan Android.

## Kebutuhan tersisa pada skenario liblog

| Kelompok | Jumlah | Adaptasi yang perlu dibuktikan |
| --- | ---: | --- |
| Unwind `LIBC_R` | 20 | Penyedia unwinder yang cocok dengan ARM EHABI/AArch64, ABI exception dan pengikatan versi simbol Android 10 |
| `AIBinder_markVintfStability` / `LIBBINDER_NDK30` | 2 | Implementasi Binder yang sesuai layanan AIDL vayu dan framework Android 10 |
| Konstanta MIME media ARM32 | 10 | Ekspor data dan nilai string yang cocok dengan library media stock |

Skenario liblog menggunakan `/vayu/system/lib/liblog.so` dan pasangan `lib64`
sebagai kandidat yang diprioritaskan. Dependensi transitif keduanya ikut masuk
ke pemeriksaan. Dua puluh kebutuhan `LIBLOG_R` tidak muncul lagi dalam skenario
ini. Ini belum membuktikan namespace, protokol logging atau ABI privat cocok.
File liblog dan VNDK 30 belum disalin ke image.

## Audit runtime patched

[Run 47980308288](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47980308288)
selesai sukses dan laporan lengkap skenarionya telah dibaca. Bundle runtime
47976240956 diperiksa checksum bundle/file, ABI, provenance data/BSS, simbol
berversi dan urutan `DT_NEEDED` kedua libc++. Dependensi transitif pilihan
Binder/logging ikut dihitung. Skenario tambahan memeriksa 1.890 ELF akar dengan
**nol akar bergap simbol, nol kebutuhan ABI/nama/versi yang hilang, dan nol edge
dependensi bernama tanpa provider**. Empat kontrol tetap menghasilkan 54, 52,
32 dan 22 gap.

Libc++ dan bridge yang diperiksa adalah file diagnostik yang benar-benar telah
dipatch dan diuji dalam harness. Penempatan provider dalam model ROM tetap
hipotetis. Union alternatif `DT_NEEDED` memberi batas optimistis, bukan simulasi
namespace/load order. Tidak ada runtime dipasang ke image; hasil ini tidak
memvalidasi protokol logging, ABI privat, Binder IPC driver, HAL atau boot.

## Eksekusi bridge media

[Run 47885726755](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47885726755)
membaca sepuluh konstanta MIME dari `libstagefright.so` ARM32 asli vayu.
Ukuran simbol, relokasi relatif dan nilai string diperiksa sebelum bridge data
dibangun. Eksekusi dengan linker/libc Android 10 berhasil, termasuk pemeriksaan
pointer setelah relokasi. SHA-256 bridge adalah
`f331872b62ae8cdeb4d5c7bf96638dd2e46ca52f53cd9df851d8c0d4ba036d10`.
Pada run tersebut bridge belum ditautkan ke library vendor. Run
[`47914015130`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47914015130)
kemudian memasang bridge dan satu `DT_NEEDED` tambahan pada
`/vendor/lib/vndk/libstagefright_omx.so` di salinan image. Impor/ekspor beserta
versi simbol dan urutan dependensi lama tetap sama; pointer/string bridge cocok
dengan source terverifikasi. Owner, mode dan label SELinux terjaga, `e2fsck`
lolos dan hash cache stock tidak berubah. Bundle dua file berukuran 84.520 byte,
SHA-256 `3585f2b9e7e31cd4d4fdb340e8f15b87c775d97bb4e29e07fbb896b7c35907fa`.
Belum ada image ROM lengkap, uji codec atau namespace media. Audit gabungan
[`47914885796`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47914885796)
telah dibaca: kedua bundle grafis/media lolos pemeriksaan checksum, versi ROM
dan simbol/versioning. Sepuluh gap MIME hilang dalam model; tersisa 22 kebutuhan
(20 `LIBC_R`, dua `LIBBINDER_NDK30`) dan nol dependensi bernama tanpa provider.
Kandidat unwind/Binder belum ditambahkan sebagai patch inventaris atau namespace
aktual pada audit itu. Angka 32 dipertahankan sebagai kontrol sebelum overlay
media. [Temuan konfigurasi namespace donor](namespace-runtime.md).

## Urutan kelanjutan

Tes QEMU pada run 47895009180 dan [pengujian userspace native](native-runtime-test.md)
sama-sama menemukan kegagalan cleanup/resume ARM32, meskipun catch exception
langsung dan kontrol Android 10 lolos. ARM64 lolos exception, 100 destructor dan
backtrace pada kedua lingkungan. [Run 47896608619](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47896608619)
menyamakan opsi `-fexceptions` dengan build source Android, tetapi ARM32 masih
abort pada tahap yang sama. Perbedaan opsi tersebut tidak menjelaskan seluruh
kegagalan; jalur resume EHABI dan trampoline cleanup libc++ perlu ditelusuri
sebelum kandidat dipakai untuk tes Binder atau dipasang ke image.

[Run 47902098330](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47902098330)
kemudian lolos pada kedua ABI setelah jalur resume dan perhitungan ulang flag
metadata ARM32 diperbaiki. Tes diperluas ke cleanup bertingkat, nested exception
dan rethrow. [Rincian source patch dan hash kandidat](unwind-bridge.md).
Tes native kandidat terbaru memakai bundle run 47902387116 juga lolos pada
kedua ABI; [rincian hasil native](native-runtime-test.md). Binder awal pada run
47902387744 belum masuk program karena `libandroid_runtime_lazy.so` tidak ada
dalam input uji. Setelah dependensi transitif dan salinan linker dilengkapi,
run 47909060809 lolos tes objek Binder lokal pada kedua ABI. Bundle native
47912100987 kemudian lolos 16 transaksi Parcel lokal per ABI, input rusak,
transaksi tidak dikenal dan weak reference. Fallback pemuatan library sistem HP
  masih terlihat; konfigurasi namespace ROM, IPC driver dan kecocokan framework/HAL tetap belum
  diuji. Harness namespace run 47920142659 kemudian lolos QEMU/native kedua ABI,
  termasuk pemisahan provider framework/vendor dan Parcel lokal. Itu belum
  merupakan konfigurasi ROM lengkap. [Rincian Binder](binder-runtime.md) dan
  [namespace](namespace-runtime.md).
Kelulusan harness tersebut belum memasang file ke image. Audit 47980308288
kemudian menambahkan skenario runtime patched dengan nol gap sebagaimana
dijelaskan di atas.

1. Pertahankan kandidat unwind yang telah lolos kedua ABI beserta checksum dan
   pengikatan versi simbolnya; uji pemakaian dalam namespace yang sebenarnya.
2. Tentukan backport Binder atau implementasi HAL yang kompatibel. Mengganti
   `AIBinder_markVintfStability` dengan fungsi kosong belum membuktikan perilaku
   layanan benar.
3. Bridge MIME sudah dipasang pada salinan library vendor. Audit gabungan perlu
   menghitung kembali dependensi dengan ELF hasil patch, lalu periksa namespace
   media yang sebenarnya.
4. Susun dan periksa namespace vendor untuk runtime yang dipilih; framework tetap
   memakai runtime Android 10. Terapkan kandidat hanya setelah dependensinya
   dipastikan dalam namespace tersebut.
5. Selesaikan mapping/kebijakan SELinux, VINTF/HAL dan jalur boot vayu sebelum
   merakit image port serta installer.

Status paket tetap `readyToPackage: false`. Belum ada ZIP ROM atau uji boot pada
perangkat. Larangan menulis partisi HP tetap berlaku.
