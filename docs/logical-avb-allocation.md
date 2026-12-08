# Alokasi numerik AVB untuk lima image diagnostik

Status: **run 48045738217 lolos pengukuran reserve numerik AVB dan pelestarian
lima image; geometri liblp tetap belum terbukti**.
Input relokasi run `48037592728` sudah sukses; opsi relokasi tetap provisional
dan `optionSelected=false`. Pekerjaan ini menyusun lima salinan image yang
byte-identik serta rencana reserve AVB numerik. Tidak ada signing, pembuatan
hashtree baru, installer, init ROM atau operasi perangkat.

Empat file baru: `scripts/logical-avb-allocation.mjs`,
`tests/logical-avb-allocation.test.mjs`,
`.github/workflows/logical-avb-allocation.yml`, dan dokumen ini.
Builder AVB, partisi, relokasi dan plan bersama tidak diubah.

Run [48045738217](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48045738217)
pada commit `d85a2020329f762dea4c800ea932ad9ec13849d4` memverifikasi kedua
manifest sumber, sebelas input utuh, tail/range dan `e2fsck` sebelum/sesudah,
serta kelima output byte-identik. Kontrak pasangan memiliki SHA-256
`70cbde0d36c6dca37a775416c70095568272065ca4814442262dd967350bc86b`.
Alokasi total 7.488.376.832 byte, sisa group 1.634.234.368 byte. Tidak ada
signature, hashtree baru, native liblp atau boot yang diuji oleh run ini.

| Image | Payload byte | Alokasi byte | Reserve numerik byte |
| --- | ---: | ---: | ---: |
| system | 4429185024 | 4464414720 | 35229696 |
| system_ext | 185597952 | 187146240 | 1548288 |
| product | 1215299584 | 1225023488 | 9723904 |
| vendor | 1585115136 | 1610612736 | 25497600 |
| odm | 1073152 | 1179648 | 106496 |

## Provenance tetap

Input `partition-assembly.json` run `48017428758`:
`45ec0e49016b02d9da1b02875d903b5ebf08ccfb5f475c14f29ee0b79fd78c84`.
Input `system-ext-runtime-relocation.json` run `48037592728`, commit
`c63667a329592b33430b3c6e06a4d178f84534c7`:
`aa8387f0881237d77eb8802d4a229d7e8f9d262f65cc55986ad6aa6d81be153a`.
Kedua manifest sumber harus byte-identik dengan laporan masing-masing.

Laporan integritas parent dipatok ke
`d93693c129cc2c90e720f188042f41a3ed6b6ee730bdbbe3482d129730ae00e0`;
integritas relokasi ke
`540cc1f32261ac01fed3b537c0cf9a27b844e75c1cb490a06d5862c3ee69f52a`.
Keduanya harus membuktikan seluruh tujuh/delapan input utuh dan cleanup sukses.
Semua sebelas file yang dipakai oleh builder baru (enam laporan/manifest dan
lima image) diperiksa hash awal/akhir, termasuk sesudah gagal.

| Image | Run sumber | Byte | SHA-256 |
| --- | --- | ---: | --- |
| system | 48037592728 | 4429185024 | `1cff58fbf6e43b4aab8315baeabd3e8a01ffe1421c6b638d2e9e272f9e86689a` |
| system_ext | 48037592728 | 185597952 | `1e01d7c745929ea92f190f80ead9662f20a67bc0d1b03ea675c3147c280dee11` |
| product | 48017428758 | 1215299584 | `163c5e8bbe4da92048fa838fc615efefc7e6f14676d623c3dff4981ea123aa9e` |
| vendor | 48017428758 | 1610612736 | `848d81cf77f18d83e68bcab7ba9e48473c1ecf3d3943ff65c54cf23892cedba7` |
| odm | 48017428758 | 1179648 | `53ecb435c6d5894312577ff4ebfa073c94ada4230cefe189ed85a999a70a7924` |

Run relokasi membuktikan 586 provider persisted, 586 lookup host cocok, 5010 ELF
terlihat diaudit, dan 2344 perbandingan lookup statis tanpa perubahan. Itu tidak
membuktikan namespace, SELinux, VINTF, Binder IPC atau boot. Pengukuran lima
image sekarang berjumlah 7441874944 byte. Batas alignment konservatif sebelumnya
7442792448 dari group 9122611200 menyisakan 1679818752 byte; angka itu belum
memuat reserve AVB yang diperiksa tool.

## Payload dan tail yang diakui

Builder hanya berjalan pada workspace repository ini di GitHub-hosted Linux.
Ia tidak memerlukan root dan tidak membuat mount. Tiap input raw ext4 harus
lolos `e2fsck -f -n`, memiliki blok 4096 dan geometri yang seluruhnya tercakup
payload. Parser extent bersama dari builder AVB dipakai, lalu tail diperketat.

Tanpa footer, seluruh byte di luar filesystem harus nol. Dengan footer AVB
1.0 yang valid, payload harus cocok `original_image_size` dan mencakup seluruh
filesystem. Vbmeta diparse dengan parser bounded yang sudah ada. Satu descriptor
hashtree dengan nama partisi persis, dm-verity 1, hash SHA-1/SHA-256 sumber,
blok data/hash 4096 dan ukuran tree yang cocok geometri diperlukan. Range FEC
lama hanya diakui bila roots dua dan offset/size aligned, tidak overlap dengan
payload/tree/vbmeta/footer. Metadata lama boleh stale; signature, root digest
dan FEC tidak diklaim valid. Semua gap di luar range yang diakui harus nol.
Byte nonzero yang tidak dijelaskan menghentikan pekerjaan.

Salinan output mempertahankan **seluruh file image sumber**, termasuk tail AVB
lama atau padding nol, dengan ukuran dan SHA-256 sama. Prefix payload dihash
terpisah dan diperiksa lagi pada salinan independen. Tidak ada truncate, resize,
padding baru, perubahan deklarasi atau perbaikan filesystem. Workflow AVB
lengkap berikutnya tetap bertanggung jawab untuk mengganti tail lama pada
salinan miliknya sendiri, memakai `dataBytes` yang dipatok oleh kontrak ini.

## Sizing actual AOSP

Source `avbtool.py` dipatok revision
`386fb90492db3bd6bc484a579bcde5b43a2a0292`, SHA-256
`1f1fddd2764eba76dc659415406062251edcf2eb6b4e83b0f01d0224cd631281`.
Setiap kalkulasi harus mengeksekusi source aktual yang checksum-verified:

```text
add_hashtree_footer --partition_size BYTES --hash_algorithm sha256
  --block_size 4096 --do_not_generate_fec --calc_max_image_size
```

Parameter sama dengan query maksimum builder AVB lengkap. Tidak ada image,
key, signing helper atau opsi yang melemahkan hashtree dalam invocation ini.
Stdout harus satu integer tepat; exit nonzero, signal, diagnostic stderr atau
checksum berbeda ditolak. Setiap nilai dicocokkan pula dengan rumus source
tree + 65536-byte vbmeta reserve + 4096-byte footer reserve. Rumus bukan
pengganti eksekusi tool.

Ukuran partisi dimulai dari ukuran image sumber, sehingga tidak pernah
mengecilkan file/partisi terhadap input. Jika output maksimum tool `M(P)` belum
mencakup payload `D`, overhead `H(P)=P-M(P)` memberi lower bound berikutnya
`align4096(D+H(P))`. Tree overhead monoton naik; setiap ukuran yang dilewati
terbukti tidak cukup. Ini juga menangani diskontinuitas level Merkle tree,
di mana `M(P)` dapat turun sehingga binary search global tidak sah.

Ukuran yang diterima wajib lolos invocation ulang identik. Ukuran aligned
tepat sebelumnya juga diperiksa dan harus gagal bila tidak di bawah floor
ukuran sumber. `partitionSizeFinalized=true` hanya berarti reserve numerik
`partitionSizeBytes-dataBytes` telah diperiksa terhadap output tool aktual.
Jumlah kelima ukuran tidak boleh melebihi 9122611200, setelah reserve metadata
super 4194304 dari ukuran hardware 9126805504.

## Kontrak workflow AVB yang sudah ada

Artifact laporan menggunakan nama `vayu-a10-partition-assembly-reports`;
artifact komponen `vayu-a10-partition-components-not-flashable`. Isi
`partition-assembly.json` dan `partition-manifest.json` ditulis dari buffer byte
yang sama dan diperiksa ulang persisten. Masing-masing image mencantumkan
ukuran/hash aktual sumber, `dataBytes`, hash prefix, ukuran partisi numerik,
reserve, hasil maksimum aktual dan bukti minimum. Validator
`validatePartitionInput` milik workflow AVB lengkap dipanggil langsung sebelum
kontrak diterima; kelima image wajib hadir. SHA-256 pasangan kontrak hanya
dilaporkan sesudah build runner selesai.

Workflow mengunduh system/system_ext relokasi. Untuk menghemat disk, arsip
artifact parent disimpan sementara di runner dan hanya vendor/product/ODM serta
manifest diekstrak; system parent lama tidak dipertahankan sebagai input. Run
parent harus completed/success pada commit yang dipatok. Daftar anggota ZIP
harus persis dan hash tiap file hasil ekstrak wajib cocok. Tidak ada cache ROM
yang dipakai atau diubah. Image dan evidence lengkap tetap di GitHub; laporan
kecil dipisahkan untuk review.

Kegagalan integritas, geometri/tail, tool, kapasitas atau cleanup menghasilkan
laporan blocker tanpa kontrak/komponen yang diterima. Upload image memerlukan
job sukses serta `allocation_built=true`. Output yang dibersihkan dibatasi ke
file yang dibuat invokasi tersebut.

## Gate dan batas validasi

`liblpGeometryValidated=false`, `liblpControlBuilt=false` dan
`liblpControlExecuted=false`: implementasi ini belum membangun/menjalankan
control native liblp yang dipatok. Alignment, reserve numerik dan kapasitas
group tidak menggantikannya. `finalPartitionAllocationValidated=false`.

Opsi relokasi tetap belum dipilih. AVB-ready, signature/trust bootloader,
rollback, namespace, SELinux, first-stage, VINTF, Binder IPC, kompatibilitas
framework/hardware, packaging, flashing dan device boot tetap false. Stock Q
tidak membaca properti system_ext; DT versus ramdisk/Xiaomi mount dan file
context system_ext belum terbukti. Konflik 16 neverallow pada delapan allow
historis tetap tercatat. Tidak ada perubahan properti, versi, fstab, policy,
installer atau ROM untuk melewati gate.

Tes lokal menggunakan fixture kecil berisi geometri sintetis tanpa mount dan
mock stdout sizing. Workflow mewajibkan control CLI AOSP aktual, termasuk
boundary level tree dan floor ukuran kelima image; control itu diskip lokal
jika source tool tidak tersedia. Tes penuh tidak menjalankan ROM/perangkat.
