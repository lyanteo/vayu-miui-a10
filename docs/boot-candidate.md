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
image nyata dan perbandingan dengan mkbootimg tetap menunggu run Actions.
