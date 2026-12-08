# Audit kandidat recovery resmi vayu

Status: **image/signature resmi dan source referensi diperiksa; kompatibilitas recovery
dan pemasangan belum tervalidasi**. Recovery yang sedang terpasang pada HP masih
belum diketahui build/hash-nya. Kandidat di bawah adalah alternatif untuk diteliti,
bukan identifikasi recovery aktif atau rekomendasi untuk memasangnya sekarang.

## Identitas kandidat

[Daftar resmi vayu](https://dl.twrp.me/vayu/) memuat
[TWRP 3.6.2_11-0 vayu](https://dl.twrp.me/vayu/twrp-3.6.2_11-0-vayu.img.html)
sebesar 128 MiB, tanggal publikasi 4 Juni 2022 pukul 23:09:12 UTC. Suffix `_11`
menunjukkan lini source **Android 11**, bukan recovery Android 10. Recovery tidak
harus memakai OS Android 10 untuk menginstal ROM Android 10; kecocokan mount,
format filesystem, updater, dynamic partitions, dan data tetap perlu diperiksa
untuk kombinasi file yang benar-benar digunakan.

Metadata kecil dari halaman resmi diperiksa pada 8 Desember 2026:

| Item | Nilai yang dipin |
| --- | --- |
| File | `twrp-3.6.2_11-0-vayu.img` |
| Ukuran | `134217728` byte; juga dikonfirmasi lewat HTTP HEAD tanpa isi image |
| SHA-256 resmi | `63f1d0887f190c17276c07ecbf55160991aca103dbf78dfbd472913b2982d04a` |
| MD5 resmi | `1250952a49b1481c3999155d7a1eb5e6` |
| SHA-256 detached signature, 566 byte | `37159f77555a69a0f7328a125842e54df904556ffca284bdb6460478b64dcc69` |
| SHA-256 public key TeamWin, 3075 byte | `078362f72f87a2ed496e24014a738bdeb5f77eebdd147cf500c6cd20b345abca` |
| Fingerprint primary key TeamWin | `95707D42307C9D41D09BF7091D8597D7891A43DF` |

SHA-256/MD5 isi image sudah cocok dengan pin pada run
[48007731929](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48007731929),
dan signature TeamWin atas image berhasil diverifikasi di runner. Hash signature
dan public key juga cocok. Fingerprint/key dipin dari situs resmi melalui
HTTPS; signature PGP ini juga tidak membuktikan bahwa bootloader perangkat
mempercayai AVB recovery tersebut.

## Fastbootd, GUI image flashing, dan ZIP updater

[Halaman perangkat resmi](https://twrp.me/xiaomi/xiaomipocox3pro.html) menyatakan
partisi pembentuk `super` pada stock ROM tidak dapat dimodifikasi lewat fasilitas
partisi TWRP, backup/restore memakai seluruh `super`, dan flashing partisi dinamis
individual memerlukan fastbootd. Ini tidak cukup untuk menyimpulkan kemampuan
updater yang dibawa ZIP.

Audit memakai dua revisi source yang sudah tersedia sebelum publikasi image:

- [Device tree `5c406d54af60a62c15f183e6cd18c182def3b021`](https://github.com/TeamWin/android_device_xiaomi_vayu/tree/5c406d54af60a62c15f183e6cd18c182def3b021).
  `device.mk` mengaktifkan dynamic partitions. `BoardConfig.mk` menetapkan header
  boot v2, recovery 128 MiB, dan `super` 9.126.805.504 byte dengan lima logical
  partition: system, vendor, product, odm, system_ext.
- [Recovery core `03989a88a646f623d6cd16cdb0b31faccd84f907`](https://github.com/TeamWin/android_bootable_recovery/tree/03989a88a646f623d6cd16cdb0b31faccd84f907).
  `variables.h` menyebut `3.6.2_11`. Audit memverifikasi SHA-256 setiap file source
  yang dibaca. Revisi ini adalah referensi bertanggal; belum ada attestation
  bahwa seluruh image resmi dibangun dari revisi persis ini.

Temuan pada source referensi:

| Jalur | Perilaku yang terlihat |
| --- | --- |
| `partitionmanager.cpp`, `Prepare_Super_Volume` | Logical volume disiapkan read-only; backup individual dan wipe dinonaktifkan. |
| `twrpinstall/twinstall.cpp` | ZIP dengan `META-INF/com/google/android/update-binary` mengekstrak executable paket, kemudian menjalankannya lewat `execve`. |
| `twrpinstall/installcommand.cpp`, `Android.mk` | Updater menerima recovery API 3, descriptor pipe status, dan path ZIP. Nomor API ini berbeda dari versi Android recovery. |
| `updater/dynamic_partitions.cpp` | Source updater mendaftarkan `update_dynamic_partitions`, `map_partition`, dan `unmap_partition`. |
| `updater/updater_runtime_dynamic_partitions.cpp` | Memakai liblp/device mapper; mapping baru meminta `force_writable=true`, dan perubahan metadata menulis `super` lewat `UpdatePartitionTable`. |
| `updater/blockimg.cpp` | Menyediakan decoder stream Brotli untuk payload `.new.dat.br` dan menerima transfer-list versi 3–4, termasuk versi 4 yang dibuat builder paket. |

Source updater referensi tersebut tidak membuktikan bahwa executable Xiaomi di
ZIP stock memiliki implementasi identik. Mapping aktif, mount yang masih sibuk,
akses device mapper, slot suffix, format metadata liblp, dan runtime recovery
tetap dapat memengaruhi hasil. Tidak ada operasi source ini dijalankan.

Fstab referensi memuat kelima logical partition ext4 dengan `ro`, `logical`,
dan `first_stage_mount`. `/metadata` bertanda `check,formattable`; `/data` f2fs
bertanda `check,formattable` dengan FBE v2, inlinecrypt/wrapped key, dan metadata
encryption. `twrp.flags` juga memuat data/metadata serta persist/cache. Keberadaan
entry tersebut bukan hasil mount atau bukti recovery aman untuk diboot tanpa
menulis penyimpanan internal. Preferensi ROM tanpa enkripsi/permissive tetap
berlaku pada kandidat offline; audit ini tidak mengubah recovery resmi ataupun
data/SELinux HP.

## Pemeriksaan yang disiapkan di Actions

[Workflow recovery-audit](../.github/workflows/recovery-audit.yml) menjalankan
[script audit](../scripts/recovery-audit.mjs). Input `inspect_image=true`
menggunakan runner GitHub-hosted Linux; guard menolak mode image di HP, lokal,
atau self-hosted runner. Input `false` hanya membaca metadata/source kecil dan
tidak memerlukan ROM cache. Run `48007731929` selesai sukses dan laporan kecilnya
telah ditinjau; image besar tidak diunduh ke HP.

Pada mode image, script akan:

1. Membaca halaman download resmi, memilih link image/digest/signature dari
   halaman tersebut, lalu memeriksa pin ukuran, SHA-256, dan MD5. Key dan signature
   diverifikasi melalui hash pin; GPG memverifikasi signature image memakai
   keyring sementara terpisah dan primary fingerprint yang dipin.
2. Membaca boot header dan CPIO di memori. Tidak ada ekstraksi device node, mount,
   atau penelusuran symlink Android ke filesystem host. Fstab, `twrp.flags`,
   properti versi/build, serta konfigurasi linker dicatat dari ramdisk image asli.
   Kecocokan fstab dengan source referensi dilaporkan sebagai hash.
3. Membaca `update-binary`, script stock, dan `dynamic_partitions_op_list` dari
   cache ROM vayu `V12.0.6.0.RJUMIXM` dengan MD5
   `eccd7da42b35f027c314b508d4675e31`. Script tidak menjalankan updater atau script
   stock. Cache ROM dan image recovery di-hash ulang untuk memastikan input utuh.
4. Menginspeksi ELF melalui `readelf`: ABI, `PT_INTERP`, `DT_NEEDED`, dan strong
   import/export beserta versi memakai parser simbol 2. Closure mengikuti seluruh
   provider transitif recovery, melaporkan interpreter hilang, edge dependency
   hilang, provider ambigu, dan gap simbol. Export library yang tidak terjangkau
   tidak dapat menutup gap. Model tetap union optimistis; namespace/search order,
   `dlopen`, syscall/driver, dan perilaku updater tidak diuji.
5. Memisahkan laporan kecil `vayu-a10-recovery-audit-reports` dari inventory penuh
   `vayu-a10-recovery-audit-details-runner-only`. Inventory lengkap tetap di
   Actions. Image resmi dan executable hasil baca tidak diupload sebagai artifact;
   file sementara dihapus setelah audit, sehingga tidak membuat mirror image
   TeamWin.

Hasil lokal saat penambahan audit: metadata dan seluruh source pin cocok, semua
14 observasi source lolos, serta **99/99 tes repository** lolos termasuk 10 tes
audit recovery. Tes menggunakan fixture kecil; bukan image recovery atau hasil
eksekusi updater nyata. Jumlah tes dapat bertambah saat pekerjaan paralel lain
diintegrasikan.

Hasil image nyata run `48007731929`: 246 ELF ramdisk diperiksa; updater stock
ARM64 berukuran 2.358.200 byte memiliki SHA-256
`791bc2108417397730ca8fa8d1e5d5ae6f89d6797366cab469d6db03042725d9`.
Tidak ada PT_INTERP atau DT_NEEDED teramati, sehingga model closure hanya satu
ELF dan menghasilkan nol gap. String fungsi dynamic partitions/Brotli ditemukan,
tetapi sebagian string fungsi dasar installer tidak teramati. Keberadaan atau
ketiadaan string tidak membuktikan registrasi fungsi. Updater dan recovery tidak
dijalankan; recovery tidak dipatch. Input cache dan image resmi tetap utuh.

## Gate dan bukti yang masih diperlukan

Audit selalu menghasilkan `recoveryValidated=false`, `android10Validated=false`,
`dynamicPartitionUpdaterValidated=false`, `installationAuthorized=false`,
`readyToPackage=false`, dan `deviceBootTested=false`, termasuk jika tidak ada
gap simbol. Identitas kandidat alternatif tidak mengubah
`activeRecoveryIdentified=false`.

[Builder paket](../scripts/recovery-package.mjs) masih membutuhkan recovery
berstatus `validated-android10-dynamic-partitions`, build ID dan hash image yang
cocok dengan assembly, laporan validasi, serta gate native/policy/VINTF/boot dan
project yang lengkap. Laporan statis ini belum memenuhi gate tersebut. Parent
harus membaca laporan Actions sebelum memperbarui plan bersama; keberhasilan job
tidak sama dengan kompatibilitas recovery atau ROM.

Belum ada updater atau recovery init dieksekusi, fake block-device harness dibuat,
reboot/boot test, flashing, format, atau penulisan partisi HP. Persiapan ini tidak
memberikan otorisasi pemasangan.
