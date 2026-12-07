# Kandidat unwind untuk runtime vendor Android 11 pada Android 10

Kandidat ARM32 dibangun dari Android `external/libunwind_llvm` pada revisi
`b015df41c165ab31a0a63ff1319ef14dd7d52e7a`. ARM64 memakai archive NDK yang
dicatat beserta hash dalam laporan. Keduanya mengekspor antarmuka unwind dengan
versi `LIBC_R` dan diuji memakai linker/libc donor Android 10 serta libc++ VNDK 30
asli vayu.

## Kegagalan cleanup ARM32

Run 47895009180 dan 47896608619 berhasil melakukan catch exception langsung,
tetapi abort ketika cleanup melanjutkan `_Unwind_Resume`. Percobaan native pada
vayu juga gagal pada tahap tersebut. Metadata ARM EHABI libc++ stock menandai
`__cxa_end_cleanup` sebagai `cantunwind` pada offset `0x33a84`.

Source Android memulihkan register melalui `unw_step()`, lalu memeriksa apakah
alamat tujuan memiliki informasi unwind. Pada jalur resume, alamat sementara
itu bisa berada dalam trampoline `__cxa_end_cleanup`. Ketiadaan informasi di
trampoline menghasilkan `UNW_STEP_END`, walaupun register pemanggil sudah
dipulihkan. Pemanggil gagal sebelum `unwind_phase2` sempat mengganti PC sementara
dengan alamat landing pad yang disimpan, sebagaimana jalur resume EHABI 7.4.6.

Patch [android-arm-unwind-resume.patch](../compat/android-arm-unwind-resume.patch)
mengizinkan kelanjutan khusus ketika state adalah `_US_UNWIND_FRAME_RESUME`,
langkah menghasilkan `UNW_STEP_END`, dan stack pointer sudah bergerak naik.
Langkah gagal, stack pointer yang tidak berubah/bergerak turun, serta jalur
search dan cleanup biasa tetap menghasilkan kegagalan. Patch diterapkan dengan
`git apply --check` pada revisi source yang dikunci; hash patch disimpan dalam
laporan build. Saat PC diganti, ketersediaan metadata dihitung ulang; penanda
metadata hilang dari alamat trampoline tidak boleh tertinggal pada alamat
landing pad yang valid. Lookup alamat baru yang gagal tetap menandai metadata
hilang.

Run 47900846418 menguji bagian pertama patch. Trace sudah berhasil melewati
trampoline dan kembali ke frame cleanup, tetapi gagal pada langkah berikutnya
karena penanda metadata hilang masih tersimpan. Penambahan perhitungan ulang
penanda itu diuji pada kandidat berikutnya.

## Pengujian kandidat

Tes runtime mencakup catch lintas library, seratus destructor, cleanup dengan
kedalaman nol hingga delapan, exception baru yang ditangkap di destructor saat
exception lain sedang dipropagasikan, rethrow, serta backtrace minimal dua
frame. Exit nol dan penanda seluruh skenario wajib ada agar build dianggap
lolos. Eksekusi kontrol linker/libc harus lolos pada kedua ABI.

Hasil pengujian dicatat dalam rencana assembly setelah laporan runner dibaca.
Keberhasilan tes ini belum memvalidasi namespace vendor lengkap, Binder IPC,
HAL atau boot ROM. Kandidat tidak dipasang pada partisi HP.
