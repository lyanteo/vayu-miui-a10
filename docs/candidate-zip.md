# Arsip ZIP kandidat ROM

Pengguna meminta pekerjaan diteruskan hingga ada ZIP ROM. Builder
`build-candidate-zip.mjs` menyiapkan arsip kandidat berisi image boot, system dan
vendor hasil assembly nyata, beserta manifest sumber dan daftar blocker. Image
dan ZIP besar tetap di runner GitHub; HP hanya menerima laporan kecil.

Arsip bernama `miui_vayu_android10_candidate_DO_NOT_FLASH.zip`. Ini tahap
penggabungan komponen, **belum ZIP installer recovery**: product, odm, system_ext,
dtbo, vbmeta dan vbmeta_system akhir belum disertakan. Menggunakan isi Android 11
stock untuk menutup kekurangan tersebut belum dianggap kompatibel dengan
framework Android 10. Recovery tidak dipatch atau dimasukkan.

Builder mewajibkan run, versi ROM, ukuran dan SHA-256 yang sudah dicatat pada
plan setelah laporan assembly dibaca. Semua image dicek sebelum diarsipkan dan
setelah didekode ulang dari ZIP. Daftar anggota ZIP harus tepat: tiga image,
tiga laporan sumber, README dan manifest. Tidak ada update-binary, updater-script,
transfer list, firmware, atau operasi partisi di dalamnya. Ia tidak membuka
gate builder installer `recovery-package.mjs`.

`candidate-zip.yml` baru dapat didispatch setelah system dan vendor assembly
berhasil serta hasilnya ditinjau dan dipin pada plan. Gate `readyToPackage`,
`readyToFlash`, `deviceBootTested`, penerimaan AVB, policy, namespace, VINTF,
permissive dan mount data tetap false. Keberadaan ekstensi ZIP tidak membuktikan
ROM lengkap, dapat dipasang, atau dapat boot. Belum ada hasil ZIP sampai run
Actions selesai dan laporan/anggotanya diverifikasi.
