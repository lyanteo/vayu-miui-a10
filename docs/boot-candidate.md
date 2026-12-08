# Perakitan boot image diagnostik

Kernel dan DTB kandidat awal berasal dari boot stock vayu yang checksum-nya
sudah diaudit. Tidak ada kernel raphael dipakai dan belum ada kompilasi kernel
baru dari source. `boot-candidate.yml` merakit header v2, kernel, ramdisk tanpa
enkripsi, second-stage payload bila ada, recovery DTBO bila ada, serta DTB.
Alamat hardware, board dan deklarasi versi/header stock dipertahankan.

Builder memperbarui ukuran/offset, cmdline dan SHA-1 image ID boot. Hasilnya
dibandingkan byte demi byte dengan source AOSP `mkbootimg.py` yang dipin pada
revisi `5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7`, SHA-256
`4d87cfb5482efcd556008cfe563ae442a934acb7ef0df082d422307f26a120b7`.
Image diagnostik dipad dengan nol hingga ukuran partisi boot vayu.

Footer AVB stock tidak dapat dipertahankan setelah ramdisk/cmdline berubah.
Builder memeriksa hash stock sebagai kontrol dan mewajibkan descriptor stock
menolak byte kandidat. Output diagnostik sengaja belum bertanda tangan dan
belum memiliki footer/chain AVB yang cocok; ini pekerjaan signing/integrasi
yang masih harus diselesaikan, bukan image siap dipasang.

`boot.img`, kernel stock dan DTB tetap di artifact kandidat GitHub. Laporan
JSON/Markdown memakai artifact terpisah agar bisa diperiksa tanpa mengunduh
image ke HP. Tidak ada kernel/init yang dieksekusi, boot sementara atau partisi
HP yang ditulis. Penemuan CONFIG/string permissive tidak dianggap uji boot.

Seluruh **61/61 tes lokal** lolos setelah builder ditambahkan. Pemeriksaan byte
image nyata selesai pada run
[48000222985](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48000222985),
commit `e8d986bd0198fa9febe6ee0e275b0d2e9340f93d`, dengan 61/61 tes runner lolos.
Payload 44.720.128 byte cocok dengan mkbootimg AOSP. `boot.img` 134.217.728 byte
memiliki SHA-256
`b9d93709445c8b39bb86267973c388e435239f96151952c669484a2dc0776b00`.

Kernel stock 41.887.760 byte, SHA-256
`37103ae32cb310cf16144bdaea5a2dada5f0647a5bea784dfdd5990d246b8c08`,
dan DTB 1.995.189 byte, SHA-256
`97a1c43fec98eebfe31f13add8ea03b1ca3cf86b0b150cafe4f50ce7d55f4238`,
identik stock. Konfigurasi kernel tertanam mengandung `CONFIG_SECURITY_SELINUX=y`
serta `CONFIG_SECURITY_SELINUX_DEVELOP=y`, sementara
`CONFIG_SECURITY_SELINUX_BOOTPARAM` tidak diaktifkan. Ini memungkinkan jalur
pengaturan enforcement oleh userspace secara konfigurasi; penerimaan permissive
oleh init dan hasil runtime tetap belum dibuktikan. Kedua descriptor hash boot
stock cocok pada kontrol dan menolak kandidat sebagaimana diharapkan.
