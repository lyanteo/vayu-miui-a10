# Arsip diagnostik sembilan image integritas

Builder `build-integrity-zip.mjs` menyiapkan ZIP tanpa installer hanya sesudah
workflow AVB complete berhasil dan report/manifest berpasangan cocok dengan
hash yang direview. Input run, commit dan SHA-256 wajib eksplisit; hasil boot-only
ditolak. Source image dan ZIP besar hanya diproses di GitHub Actions.

Sembilan image adalah boot, dtbo, system, system_ext, product, vendor, odm,
vbmeta dan vbmeta_system. ZIP juga menyimpan manifest AVB, manifest arsip,
README `DO NOT FLASH` dan daftar SHA-256. Tidak ada firmware, recovery,
updater, installer atau key privat. Semua image harus memiliki signature,
hashtree/hash dan kontrol korupsi yang tercatat lolos pada run sumber.

Python ZIP64 menyimpan byte tanpa kompresi dalam arsip internal dengan timestamp
tetap. Setiap anggota dibaca kembali dan dibandingkan ukuran serta SHA-256;
semua sembilan source image dan tiga metadata sumber dihash ulang sebelum ZIP
diterima. Kegagalan membatalkan artifact ZIP dan menghasilkan laporan kecil.
Kompresi luar artifact GitHub tidak mengubah hash ZIP internal yang dilaporkan.

`integrityComponentSetComplete=true` hanya menyatakan set sembilan image AVB
hadir. Opsi relokasi tetap provisional dan `completeRomAssembled=false`.
`installable`, `readyToPackage`, `readyToFlash`, device trust/rollback, native
geometry, namespace, HAL, SELinux dan boot tetap false. Manifest arsip membawa
blocker aktual dari port plan. Arsip ini tidak menggantikan pekerjaan adaptasi
ROM atau membuktikan jalur instalasi yang benar.

Node tests lokal hanya menguji validator/source kecil. Tes ZIP64 aktual memakai
fixture byte sintetis kecil dan diwajibkan di workflow GitHub. Tidak ada kode
ROM, driver HP atau operasi partisi dijalankan.

Run [48050055448](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48050055448)
pada commit `6061af40189d276ce26b181a248efb49257422c6` **sukses**. ZIP internal
`miui_vayu_android10_nine_images_DO_NOT_FLASH.zip` berukuran 7.656.458.907 byte,
SHA-256 `77c2c7e86e9c7bb23735ec13f7447bc9c0aab0646423aecbb239b1e590688186`.
Seluruh 13 anggota dan dua belas input cocok dalam pemeriksaan akhir. Report
SHA-256 `29c04e59f0694dafe83425c47566d0edeed946ecc33e89821b9f44b5b2f36260`.

[Artifact 16162986682](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48050055448/artifacts/16162986682)
menyimpan ZIP di GitHub dengan kompresi luar 3.428.070.534 byte. HP hanya
mengunduh laporan kecil 4.981 byte. Source AVB tetap run `48046912665`, commit
`825c674c3e5d810229f67c9d80b40584ae2af103`, hash laporan
`0db861cd54203095a013dbf7a3a6c952a0e4aa386f9589280bd394c508376bd0`.
Semua gate instalasi, ROM dan boot di atas tetap false.
