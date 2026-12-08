# Assembly vendor gabungan offline

Builder [`assemble-vendor.mjs`](../scripts/assemble-vendor.mjs) dan workflow
[`vendor-assembly.yml`](../.github/workflows/vendor-assembly.yml) disiapkan untuk
menghasilkan **satu `vendor.img` nyata** pada salinan independen cache stock vayu.
Run [48009325230](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48009325230)
telah selesai sukses dan laporan kecilnya dibaca. Image 1.610.612.736 byte memiliki
SHA-256 `848d81cf77f18d83e68bcab7ba9e48473c1ecf3d3943ff65c54cf23892cedba7`.
Tujuh file terpasang, empat file diganti pada inode lama dan tiga bridge baru
ditambahkan; e2fsck dan pemeriksaan metadata/timestamp mentah semuanya lolos.
Cache vendor beserta metadata sumber tetap identik. Image besar hanya di Actions.

Input dipatok pada hasil yang sudah ditinjau:

| Input | Run | Artifact |
| --- | --- | --- |
| Empat file grafis ARM32/ARM64 | [47877393918](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47877393918) | `vayu-a10-vendor-graphics-overlay` |
| Dua file media ARM32 | [47914015130](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47914015130) | `vayu-a10-vendor-media-overlay` |
| Fstab vendor tanpa enkripsi | [47998854348](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47998854348) | `vayu-a10-experimental-profile` |

Artifact profil historis itu berisi `experimental-profile.json` beserta
`candidate/vendor/etc/fstab.qcom`. Workflow profil yang lebih baru memisahkan
artifact kandidat; builder ini sengaja memakai layout run historis yang dipatok.
Pergantian sumber memerlukan peninjauan dan pembaruan pin checksum manifest,
bukan menerima input run sembarang.

SHA-256 manifest asli dipatok dalam skrip. Versi/MD5 kedua ROM harus cocok dengan
`roms.json`; run, checksum/ukuran bundle dan hash fstab juga diperiksa terhadap
`port-plan.json`. Cache vendor diverifikasi lewat completion marker dan checksum
image, metadata ROM, serta hash image stock yang sama pada kedua manifest overlay.
Seluruh file cache termasuk metadata dicatat dan diperiksa kembali, juga bila
assembly gagal. Cache hanya direstore; hasil modifikasi tidak disimpan ke cache.

Allowlist gabungan tepat tujuh path relatif terhadap root vendor:

- `lib/libalRnBRT_GL_GBWRAPPER.so`
- `lib/libvayu_graphicbuffer_compat.so`
- `lib64/libalRnBRT_GL_GBWRAPPER.so`
- `lib64/libvayu_graphicbuffer_compat.so`
- `lib/vndk/libstagefright_omx.so`
- `lib/vndk/libvayu_media_compat.so`
- `etc/fstab.qcom`

Pembaca bundle memverifikasi checksum bundle, header tar dan setiap file. Isi
archive dibaca ke memori; path archive tidak diekstrak ke filesystem. Path di luar
allowlist, path traversal, duplikasi, symlink/hardlink, special file dan override
PAX ditolak. Parent path kandidat juga diperiksa agar tidak mengikuti symlink.
Ketiga bridge wajib belum ada pada image stock. Keempat file pengganti harus
memiliki hash, inode, owner/mode dan label stock yang sesuai provenance.

Image disalin dan diverifikasi sebelum dibuka untuk ditulis. `shared_blocks`
hanya diurai pada salinan tersebut. Mount loop memakai `noexec,nodev,nosuid` dan
`noatime,nodiratime`. Tidak ada executable ROM atau init yang dijalankan. Sebelum
penggantian file pertama, builder memeriksa ABI ELF32 ARM/ELF64 AArch64, seluruh
import/export termasuk versi simbol, urutan dependensi lama, tambahan bridge
yang tepat, segment LOAD tanpa W+X serta sepuluh nilai pointer MIME. Fstab kandidat
harus sama persis dengan hasil transformasi file stock oleh `unencryptedFstab`;
flag AVB/logical/first-stage dan opsi lain tetap dipertahankan.

File diganti pada inode yang sama, dengan mode/UID/GID/SELinux stock. Tiga bridge
baru memakai metadata target stock masing-masing. Sesudah unmount, `debugfs`
memulihkan nilai mentah `atime`, `mtime`, `ctime`, `crtime`, termasuk field extra
untuk epoch/nanodetik; bridge memakai timestamp target stock. Timestamp direktori
parent juga dipulihkan. Pembacaan inode dan dump file setelah `e2fsck -f -n`
wajib mengonfirmasi metadata, timestamp dan checksum seluruh tujuh file.

Ukuran image, geometri ext4, footer AVB jika ada dan seluruh tail di luar ext4
harus tetap sama. **AVB tetap stale** setelah isi vendor diubah: hashtree tidak
dibuat ulang, footer tidak dibuang, dan vbmeta/signature tidak diperbarui. Tidak
ada installer atau perintah untuk menulis partisi perangkat yang dibuat.

Output dipisahkan agar review di HP cukup mengunduh laporan kecil:

- `vayu-a10-vendor-assembly-reports`: `vendor-assembly.json`, manifest sumber
  asli, laporan filesystem/timestamp, integritas cache dan ringkasan; tanpa image
  atau payload ELF.
- `vayu-a10-vendor-assembly-image`: hanya `vendor.img`, diunggah setelah semua
  pemeriksaan builder berhasil. Artifact besar ini tetap di GitHub.

Kandidat ini menerapkan fstab vendor tanpa enkripsi. Permintaan SELinux permissive
tetap menjadi pekerjaan boot/init/kernel terpisah; policy vendor tidak diubah dan
16 kegagalan neverallow historis pada delapan allow tetap dicatat di laporan.
VNDK 30 dan provider runtime
libc++/Binder/logging belum ditempatkan oleh langkah ini. Namespace ROM lengkap,
SELinux mapping/policy, VINTF/HAL, IPC driver Binder, codec, recovery, alokasi
partisi akhir dan boot belum tervalidasi. `readyToPackage`, `readyToFlash`,
`safeBootPathValidated`, `permissiveBootValidated`, `unencryptedDataBootValidated`
dan `deviceBootTested` tetap false. Fstab tidak mengubah userdata terenkripsi HP
menjadi plaintext; tidak ada partisi HP yang dibaca/ditulis, format, erase atau
reboot oleh builder ini.

Skrip CLI menolak eksekusi di luar root runner Linux GitHub Actions untuk
repository ini. Fungsi parser/validator tetap dapat diimpor untuk unit test lokal
tanpa mount atau penulisan image. Jalankan `node --test tests/*.test.mjs` untuk
memeriksa penolakan input rusak; pemeriksaan image/ELF nyata wajib dilakukan di
workflow setelah perubahan ditinjau oleh sesi induk.
