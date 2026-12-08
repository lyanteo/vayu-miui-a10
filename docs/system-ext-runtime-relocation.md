# Opsi relokasi runtime privat ke system_ext

Status: **run 48037592728 membangun candidate offline provisional; kompatibilitas belum terbukti**.
Ini opsi terpisah untuk menilai relokasi 586 provider nyata, 293 per ABI, dari
`/system/lib{,64}/vayu-vendor-runtime` ke
`/system_ext/lib{,64}/vayu-vendor-runtime`. Framework tetap donor Android 10.
Belum ada keputusan memakai opsi ini atau bukti boot. Hash image hasil sudah
diukur pada run berikut.

## Hasil run 48037592728

Run pada commit `c63667a329592b33430b3c6e06a4d178f84534c7` selesai sukses.
586 provider lolos copy persisted, seluruh field inode/xattr/hardlink/empat
timestamp mentah cocok, framework/linker config tetap sama, seluruh delapan
input identik dan cleanup/fsck lolos. Report SHA-256
`aa8387f0881237d77eb8802d4a229d7e8f9d262f65cc55986ad6aa6d81be153a`.
System 4.429.185.024 byte SHA-256
`1cff58fbf6e43b4aab8315baeabd3e8a01ffe1421c6b638d2e9e272f9e86689a`,
system_ext 185.597.952 byte SHA-256
`1e01d7c745929ea92f190f80ead9662f20a67bc0d1b03ea675c3147c280dee11`.

586 host lookup cocok; 2.344 static direct-name comparisons menunjukkan nol
perubahan identitas dengan search canonical dan permitted literal. Audit membaca
5.010 ELF yang terlihat langsung; provider relokasi tidak memiliki ORIGIN path.
Dengan tiga image parent, alokasi konservatif lima image 7.442.792.448 byte,
sisa group 1.679.818.752 sebelum reserve AVB. Geometry liblp dan alokasi final
tetap belum tervalidasi. Image/inventaris penuh tetap di GitHub; hanya laporan
kecil ditinjau di HP.

Sebagian blocker di report diwarisi dari empat-image parent (misalnya absennya
mountpoint lama); hasil build baru mencatat mountpoint nyata serta payload
system_ext. Blocker namespace/runtime, SELinux/restorecon, first-stage Xiaomi,
AVB/liblp, VINTF/HAL dan boot tetap berlaku. `optionSelected=false` dan seluruh
gate kesiapan tetap false.

Hanya empat file baru milik opsi ini yang diperlukan:
`scripts/system-ext-runtime-relocation.mjs`,
`tests/system-ext-runtime-relocation.test.mjs`,
`.github/workflows/system-ext-runtime-relocation.yml`, dan dokumen ini.
Builder `system-ext-candidate` sebelumnya tetap terpisah.

## Input yang dipatok

Laporan `partition-assembly.json` harus berasal dari run **48017428758** dan
memiliki SHA-256
`45ec0e49016b02d9da1b02875d903b5ebf08ccfb5f475c14f29ee0b79fd78c84`.
Mode build juga memerlukan `partition-manifest.json` dengan byte persis sama.
Empat input image harus cocok dengan ukuran dan hash berikut:

| Image | Byte | SHA-256 |
| --- | ---: | --- |
| system | 4429185024 | `7a0a6e23cdd4d8dab9c09daa4320e8eae71fa824f55f329e4d7fb4865c538377` |
| vendor | 1610612736 | `848d81cf77f18d83e68bcab7ba9e48473c1ecf3d3943ff65c54cf23892cedba7` |
| product | 1215299584 | `163c5e8bbe4da92048fa838fc615efefc7e6f14676d623c3dff4981ea123aa9e` |
| odm | 1179648 | `53ecb435c6d5894312577ff4ebfa073c94ada4230cefe189ed85a999a70a7924` |

Daftar 586 provider harus berasal dari `system-assembly.json` run
**48008314146**, SHA-256
`5d42aa6c8ae4b86fbd8910a9d3d1126bcaa4bd4a89433a23beabbbca8bb40171`.
Provenance tetap mengikat bundle **47976240956**, SHA-256
`14da7c3c3d62f422e8763940024b08cf1762d650f7959689f40c44f25094feeb`.
Mode build memeriksa byte arsip bundle, manifest dan setiap provider patched
yang dipakai, beserta provenance libc++ data/BSS dan bridge unwind kedua ABI.
Metadata template dalam laporan assembly tidak dipakai sebagai inventory inode.

## Dua mode

Workflow hanya memakai GitHub-hosted Ubuntu. Default `static-plan` membaca
laporan kecil dan referensi source yang checksum-pinned. Mode ini memvalidasi
provenance dan menulis rencana dengan gate tertutup; tidak mengunduh atau membuka
image. Ia belum memeriksa manifest komponen, inode atau isi bundle.

Mode `build-offline-candidate` dapat dipilih parent setelah review. Workflow
mengambil empat image dan bundle di GitHub, tanpa restore/save cache ROM.
Builder menolak cache sumber warisan pada job tersebut agar tidak mengklaim
integritas cache yang tidak diperiksa. Seluruh image input dan laporan/bundle
yang dipakai dihash ulang sesudah pekerjaan, termasuk saat gagal.

Builder dijaga sebelum membuat file: Linux, root, `GITHUB_ACTIONS=true`,
`RUNNER_ENVIRONMENT=github-hosted`, repository dan workspace yang tepat.
Tes lokal hanya memakai fixture metadata/parser dan memverifikasi penolakan CLI.
Tidak ada image ROM besar, mount, init ROM atau driver yang diperiksa pada HP.

## Syarat copy dan layout

1. Input diperiksa `e2fsck -f -n`; system input dimount `ro,noload`, `noatime`,
   `nodev,nosuid,noexec`. Seluruh inode system diinventarisasi dari filesystem
   aktual: tipe, inode, ukuran, mode, UID/GID, link count, semua xattr hex tanpa
   filter namespace, target symlink, serta hash/ukuran regular file. `debugfs`
   membaca bit mentah `atime`, `mtime`, `ctime`, `crtime`, masing-masing seconds
   dan extra. Xattr `security.capability` dan `security.selinux` ikut dibandingkan.
2. Dua subtree harus masing-masing berisi satu direktori dan 293 regular file
   langsung, dengan hash/ABI/SONAME/DT_NEEDED yang cocok. Symlink, special node,
   direktori tambahan, raw time tidak lengkap, atau hardlink yang keluar dari
   salah satu subtree menghentikan build. Hardlink internal harus tetap identik
   sebagai graf setelah copy.
3. `system_ext.img` ext4 nyata dibuat dengan fitur subset donor. Isinya hanya
   586 file tersebut, dua direktori runtime dan tiga direktori struktur (`/`,
   `lib`, `lib64`). Metadata tiga direktori struktur memakai template inode
   aktual root dan direktori library donor; tidak ada `build.prop`, framework,
   file context, init RC atau library Android 11 tambahan yang diciptakan.
4. Sesudah copy, semua field diperiksa; empat raw time dipulihkan saat image
   tidak dimount. Sesudah fsck, image dimount ulang read-only dan dibandingkan
   ketat, termasuk ukuran inode direktori runtime dan graf hardlink. Perbedaan
   yang tidak dapat dipertahankan menghasilkan blocker tanpa artifact komponen.
5. Hanya sesudah kedua copy persisted lolos, system dibuat sebagai salinan file
   independen yang hash awalnya cocok. Dua subtree pada salinan itu dihapus dan
   diganti symlink menuju `/system_ext/lib{,64}/vayu-vendor-runtime`. Direktori
   root `/system_ext` nyata dibuat kosong sebagai mountpoint. Metadata alias dan
   struktur dicatat dan diverifikasi; label yang disalin belum membuktikan
   kecocokan kebijakan SELinux pada canonical path baru.
6. Inventory system akhir dibandingkan penuh dengan input untuk semua inode di
   luar perubahan tersebut. Isi, owner, mode, seluruh xattr dan empat raw time
   harus sama. Inode di luar subtree tetap bernomor sama. Link count root naik
   satu; direktori `system/lib` dan `system/lib64` turun satu. Ukuran fisik tiga
   direktori parent tersebut dapat berubah karena entry baru; ukuran seluruh
   inode lain diperiksa ketat. Mountpoint tidak boleh menyembunyikan copy kedua.
7. Proyeksi host akhir harus tepat lima mount ext4 read-only: system sebagai
   root image, system_ext, product, vendor, ODM. system_ext dimount sekali;
   legacy runtime path hanya symlink. Input product/vendor/ODM tetap byte-identik.
   Fstab lima logical mount/AVB tetap diperiksa dari input vendor yang dipatok.
8. Fsck akhir, cleanup mount dan hash ulang semua input harus lolos sebelum
   laporan sukses/manifest dan artifact komponen memenuhi syarat upload.
   Hash output hanya diukur sesudah build nyata. Ukuran partisi final dan AVB
   reserve tetap `null`; batas kapasitas lima image bukan validasi liblp/AVB.

## Lookup dan audit konsumen

Host Python dimuat sebelum `chroot` dan hanya melakukan stat, realpath, pembacaan
ELF header dan hashing; executable Android tidak dijalankan. Semua 586 lookup
legacy harus mempertahankan byte, ukuran dan ABI, dengan canonical path tepat
berubah dari `/system/...` ke `/system_ext/...` dan basename tetap sama.

`ld.config.30.txt` aktual harus cocok dengan hash assembly. Parser konfigurasi
yang ada dipakai untuk bagian `[vendor]`, dengan asumsi VNDK 30 dinyatakan
terbuka. Model mengikuti source bionic revision
`290c0cb5044b643e5d6cbcb1a5b275541ca3a89e`, `linker/linker_config.cpp` SHA-256
`5ddb1b321b8a21e90f818922ac0dcfd7a8738f53ff937ba87faa9fab76787941`:
**search path dikanonisasi, permitted path tetap literal**. Model membandingkan
ordered filename lookup setiap provider/ABI pada seluruh namespace `[vendor]`
sebelum/sesudah. Nama file harus cocok sebagai child langsung search directory;
SONAME atau descendant lain tidak dapat menggantikannya. Hasil tidak mengklaim
eksekusi linker, namespace lengkap, links, loaded state atau symbol closure.

Seluruh ELF regular yang terlihat langsung pada proyeksi
system/product/vendor/ODM dibaca memakai host readelf.
Urutan semua `DT_NEEDED`, `RUNPATH`, `RPATH`, SONAME dan ABI disimpan dalam
evidence; path absolut dan `$ORIGIN` dicatat. Semua regular file juga discan
untuk string prefix runtime privat dan `/system_ext/`, mencakup konfigurasi,
script dan DEX yang terlihat langsung. Isi arsip/APEX tidak dibongkar rekursif;
byte arsip tetap dipertahankan oleh inventory/hash system atau hash input
product/vendor/ODM. String bukan bukti control flow dan tidak mencakup path yang
dihitung saat runtime. Dynamic metadata 586 provider diperiksa ulang setelah
relokasi; file konsumen lain tetap identik lewat inventory/hash. Perubahan
canonical `$ORIGIN` tetap perlu review walaupun byte ELF sama.

## Gate yang tetap tertutup

Stock Q property loader tidak otomatis membaca properti system_ext. Pemilihan
fstab DT versus ramdisk dan implementasi first-stage Xiaomi belum terbukti.
File context system_ext, restorecon dan SELinux nyata, namespace linker, AVB,
Binder IPC, VINTF/HAL dan boot belum tervalidasi. Kandidat policy historis masih
gagal 16 neverallow pada delapan allow; permissive tidak membuatnya lolos.
Tidak ada declaration versi, property loader, fstab atau policy yang diubah
untuk melewati gate. ODM stock tetap memerlukan rekonsiliasi terpisah.

Report kecil, inventory lengkap terkompresi dan image komponen memakai tiga
artifact terpisah. Hanya report kecil yang perlu ditinjau di HP. Kegagalan
integritas/copy/cleanup menghasilkan `blocked-no-component-artifact`, dengan
`candidate_built=false` dan tanpa upload image. Tidak ada workflow yang
dipublish atau didispatch oleh pekerjaan persiapan ini.
