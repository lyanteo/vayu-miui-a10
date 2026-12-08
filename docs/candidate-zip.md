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
ROM lengkap, dapat dipasang, atau dapat boot.

Run [48009966565](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48009966565)
telah selesai sukses dan laporan kecil/daftar delapan anggotanya dibaca.

[Artifact ZIP kandidat — DO NOT FLASH](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48009966565/artifacts/16144648424)
tersedia sampai 15 Desember 2026 pukul 07:23:43 UTC. Artifact luar berukuran
2.791.687.973 byte; berisi ZIP internal 6.174.520.164 byte beserta sidecar hash.
SHA-256 ZIP internal adalah
`e23ebdf3830a8ce22d150f7c5f28bdbd9ed95502e9d096a0b9b74c808d119498`.
Semua tiga image lolos verifikasi ukuran/hash sebelum dan sesudah ZIP round-trip.
Tidak ada image/ZIP besar yang diunduh ke HP selama pembuatan.
