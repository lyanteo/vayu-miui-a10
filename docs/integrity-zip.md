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
