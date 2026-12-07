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
  tersedia. Pengguna sebelumnya mengizinkan tes native. Workflow bundle sedang
  diperluas dengan opsi `include_binder` untuk menguji transaksi lokal secara
  native, tanpa mendaftarkan atau menghubungi layanan sistem dan tanpa partisi.

## Langkah berikutnya

1. Baca `AGENTS.md`, `port-plan.json` dan `docs/assembly-plan.md`.
2. Ambil laporan kecil run Binder yang sudah dimulai. Jangan mendispatch ulang
   run yang masih berjalan. Jika ekstraksi/transitive lookup gagal, perbaiki
   berdasarkan laporan dan lanjutkan pengujian di runner.
3. Hasil native unwind dan lifecycle Binder sudah tersinkron ke rencana
   assembly. Catat hasil Parcel setelah laporannya dibaca. Jangan menurunkan
   gap inventaris sebelum audit ulang.
4. Lanjutkan investigasi Binder, namespace, VINTF/SELinux dan boot berdasarkan
   bukti; jangan menganggap penggantian deklarasi versi sebagai implementasi.

## Orkestrasi lokal

Skrip sinkronisasi dan pemantauan terdahulu berada di temporary directory
OpenCode, di luar source proyek. State GitHub dan kredensial juga berada di luar
source; jangan tampilkan atau unggah kredensial. Plugin kelanjutan sesi lokal
dibatasi pada proyek ini. Saat serah terima, hentikan pekerjaan sesi lama sebelum
melanjutkan mutasi pada sesi baru. Hasil shell latar dapat masih tiba pada sesi
lama; periksa riwayatnya atau status GitHub sebelum mengulang pekerjaan.

Tidak boleh flash, format, erase atau menulis partisi HP. ROM besar dan image
tetap di GitHub runner. `readyToPackage` dan `deviceBootTested` tetap `false`.
