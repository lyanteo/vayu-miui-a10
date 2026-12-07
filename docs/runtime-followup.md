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

## Urutan kelanjutan

1. Pilih penyedia unwinder dari source yang dapat dibangun untuk Android 10;
   periksa pengikatan versi simbol dan perilaku exception pada kedua ABI.
2. Tentukan backport Binder atau implementasi HAL yang kompatibel. Mengganti
   `AIBinder_markVintfStability` dengan fungsi kosong belum membuktikan perilaku
   layanan benar.
3. Verifikasi nilai dan tata letak ekspor konstanta MIME dari ELF sumber sebelum
   menyiapkan bridge data.
4. Susun dan periksa namespace vendor untuk runtime yang dipilih; framework tetap
   memakai runtime Android 10. Terapkan kandidat hanya setelah dependensinya
   dipastikan dalam namespace tersebut.
5. Selesaikan mapping/kebijakan SELinux, VINTF/HAL dan jalur boot vayu sebelum
   merakit image port serta installer.

Status paket tetap `readyToPackage: false`. Belum ada ZIP ROM atau uji boot pada
perangkat. Larangan menulis partisi HP tetap berlaku.
