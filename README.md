# Persiapan port MIUI Android 10 ke vayu melalui GitHub Actions

Workflow ini mengunduh dan memeriksa vendor di server GitHub. Pengguna cukup membuka ringkasan atau mengunduh laporan teks/XML. ROM mentah tidak perlu diunduh ke HP.

**Status: arsip diagnostik sembilan image sudah dibuat dan lolos SHA-256
round-trip; belum ada ZIP ROM siap flash atau bukti boot.** Init/first-stage,
SELinux, integrasi VINTF/framework, namespace lengkap, geometri stock dan
recovery masih memiliki blocker. [Hasil assembly terverifikasi](docs/assembly-plan.md)
dan [batas arsip sembilan image](docs/integrity-zip.md) mencatat bukti aktual.

[Arsip run 48050055448](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48050055448/artifacts/16162986682)
tetap di GitHub, berlabel **DO NOT FLASH**, tanpa installer. Kelulusan integritas
offline belum menyediakan persentase peluang boot yang dapat dipercaya.

Target eksperimen terbaru sesuai pilihan pengguna: **tanpa enkripsi data dan
SELinux permissive**. [Profil kandidat](docs/experimental-profile.md) disiapkan
offline di Actions; data dan SELinux sistem HP tidak diubah.

## Bahan yang dipilih

| Peran | Perangkat | Versi | Android |
| --- | --- | --- | --- |
| Donor | Mi 9T Pro / Redmi K20 Pro, raphael | V12.0.6.0.QFKMIXM Global | 10 |
| Dasar hardware | POCO X3 Pro, vayu | V12.0.6.0.RJUMIXM Global | 11 |

Versi, nama ZIP, checksum, dan sumber ada di `roms.json`. Paket yang dibutuhkan adalah **full recovery ZIP**. MD5 yang diterbitkan diperiksa untuk memastikan berkas sesuai versi pilihan; SHA-256 hasil unduhan juga dicatat. Run pertama berhasil memeriksa donor raphael melalui mirror `bn.d.miui.com`, tetapi unduhan vayu lambat dan job mencapai batas waktu. Server `bigota` membalas HTTP 403.

## Pemakaian lewat browser HP

1. Buat atau gunakan repositori GitHub milikmu.
2. Tambahkan `roms.json`, folder `scripts/`, folder `tests/`, dan `.github/workflows/vendor-audit.yml` dengan struktur yang sama. Gunakan **Add file → Create new file** untuk menulis path `.github/workflows/vendor-audit.yml` lewat browser.
3. Buka tab **Actions → Inspect vayu and MIUI Android 10 vendors → Run workflow**. Jalankan dari branch default tempat workflow disimpan.
4. Biarkan `donor_url` dan `base_url` kosong untuk mencoba server Xiaomi. Jika 403, isi dengan tautan HTTPS langsung ke mirror ZIP **yang sama**. Tautan halaman unduhan bukan tautan ZIP.
5. Baca ringkasan job, lalu unduh hanya artifact `vayu-a10-vendor-reports` jika diperlukan. Retensinya 7 hari; simpan laporan jika ingin dibahas lagi setelah itu.

Workflow berjalan manual, memproses kedua ROM bergantian untuk menghemat disk, dan tidak memerlukan token pribadi. Runner standar Linux gratis untuk repositori publik menurut dokumentasi GitHub. Repositori privat memakai kuota menit dan penyimpanan akun; periksa paket akunmu.

## Cache agar tidak mengulang unduhan dan ekstraksi

Workflow memakai dua lapis cache yang terpisah untuk setiap ROM:

- **ZIP ROM asli:** kunci berdasarkan checksum ROM. Perubahan skrip tidak memaksa pengunduhan ulang dari Xiaomi.
- **Image vendor dan metadata:** kunci berdasarkan checksum ROM serta hash skrip ekstraktor. Jika cocok, proses langsung memeriksa image yang tersimpan, tanpa mengambil ZIP atau melakukan konversi ulang.

Cache ZIP diperiksa dengan MD5 versi yang dipilih. Image vendor diperiksa dengan SHA-256 dan penanda ekstraksi selesai. Berkas unduhan parsial tidak dimasukkan ke cache. ZIP yang sudah terverifikasi tetap disimpan meskipun tahap inspeksi berikutnya gagal. Semua berkas besar berada di `.rom-cache/` pada runner dan di Actions Cache; berkas itu tidak masuk ke Git atau artifact laporan.

Pengunduh memakai aria2 dengan hingga 8 koneksi dan melanjutkan bagian yang sudah diterima ketika mencoba ulang pada runner yang sama. Setiap sumber dibatasi 25 menit. Cache donor disimpan segera setelah langkah donor selesai, sebelum mengunduh vayu, sehingga unduhan vayu yang gagal tidak menghilangkan cache donor. Berkas parsial tidak dipertahankan antarrun.

Run pertama versi workflow ini perlu mengisi cache. Run yang sudah berjalan dengan workflow lama tidak mendapatkan cache baru secara otomatis. Restore cache tetap memindahkan data dari penyimpanan GitHub ke runner, tetapi menghindari unduhan ulang dari server ROM dan, pada cache vendor, ekstraksi ulang.

Cache bukan penyimpanan permanen: GitHub dapat menghapus cache setelah lebih dari 7 hari tidak diakses atau saat batas penyimpanan tercapai. Batas bawaan repo adalah 10 GB; workflow ini tidak menaikkan batas atau mengaktifkan penyimpanan berbayar. Jika cache hilang, skrip mengunduh atau mengekstrak ulang bagian yang diperlukan. Daftar cache ada di **Actions → Caches**. Lihat [dokumentasi cache GitHub](https://docs.github.com/en/actions/reference/dependency-caching-reference#usage-limits-and-eviction-policy).

## Isi laporan

- Properti vendor, termasuk versi VNDK jika tersedia.
- Manifest dan compatibility matrix VINTF dari vendor, jika tersedia.
- Daftar library HAL, layanan HAL, berkas init, dan berkas SELinux.
- Metadata OTA, susunan ZIP, checksum, dan sumber versi.
- Pesan kegagalan bila format ZIP atau tautan tidak didukung.

Extractor mendukung `vendor.new.dat.br` atau `vendor.new.dat` dengan transfer list full OTA versi 1–4, untuk vendor ext4 hingga 4 GiB. Format `payload.bin`, `super.img`, vendor sparse IMG, dan EROFS memerlukan extractor lain. Workflow menyimpan daftar isi ZIP agar format tersebut bisa ditindaklanjuti, dan menandai job gagal agar hasil parsial tidak disalahartikan sebagai inspeksi lengkap.

## Pekerjaan port yang masih diperlukan

Laporan vendor membantu memilih perubahan awal. Workflow native melanjutkannya dengan inventarisasi dependensi ELF dan VINTF framework donor. Pemeriksaan linker/VINTF penuh serta kecocokan antarmuka kernel masih diperlukan. Kernel/DTBO dan komponen hardware harus sesuai vayu. Source kernel resmi `vayu-r-oss` adalah referensi Android 11, bukan bukti dukungan Android 10. Temuan terverifikasi serta jalur vendor hybrid yang sedang dievaluasi ada di [docs/port-assessment.md](docs/port-assessment.md).

Setelah inspeksi, barulah ditentukan adaptasi VNDK, HAL, VINTF, SELinux, dan boot yang dibutuhkan. Mengubah properti versi Android atau menyalin vendor raphael utuh belum membuktikan kompatibilitas. Uji boot serta log dari vayu tetap diperlukan. Unduhan ROM hasil port ke HP nantinya tetap membutuhkan kuota, umumnya beberapa GB.

## Pemeriksaan native dan framework donor

Workflow **Inspect native vendor dependencies against Android 10** melanjutkan inspeksi awal memakai dua image vendor dan ZIP donor dari cache yang sudah terisi. Jika cache bahan sudah hilang, jalankan workflow vendor terlebih dahulu. Workflow native tidak mengunduh ROM dari Xiaomi.

System donor direkonstruksi langsung dari stream Brotli ke image, tanpa menyimpan DAT tambahan. Image dibaca melalui mount ext4 read-only; library tidak dieksekusi. Workflow menginventarisasi ELF vendor, library system dan payload APEX Android 10, lalu menyalin VINTF framework donor ke laporan kecil. Hasil inspeksi juga dicache agar pengulangan dengan skrip yang sama melewati proses berat. Image system besar tidak dicache untuk menjaga pemakaian ruang.

`dependency-screening.json` menggolongkan calon penyedia library berdasarkan ABI dan nama, serta mencatat import simbol kuat yang tidak terlihat dalam kumpulan export vendor vayu dan system donor. Ini penyaringan awal, belum simulasi linker Android: namespace, urutan pencarian, versi simbol, pewarisan antarmuka HAL, SELinux, dan antarmuka kernel belum divalidasi. Hasil yang ditandai harus dianalisis sebelum menentukan patch.

## Pemetaan penyedia library dari vayu

Workflow **Find vayu providers for Android 10 compatibility review** memakai artifact native yang berhasil sebagai daftar kebutuhan dan ZIP vayu yang sudah dicache sebagai sumber. `native_run` memilih run native dengan versi ROM yang sama; nilainya dapat diganti setelah artifact lama kedaluwarsa. Tidak ada unduhan ROM dari Xiaomi pada workflow ini.

Partisi system, system_ext, product, dan APEX dibaca bergantian untuk mencari penyedia library serta simbol ARM/ARM64. Dependensi DSP Hexagon tidak dicampur ke daftar Android. Hasil `provider-map.json` mencatat calon penyedia dan lokasi dependensi langsung, termasuk library inti yang perlu ditelaah khusus. Hasil kecil dicache dan diunggah sebagai artifact `vayu-a10-provider-reports`. Belum ada file yang disalin ke ROM port: kecocokan nama/simbol belum membuktikan kompatibilitas ABI, namespace, atau perilaku HAL.

## Pemeriksaan rantai dependensi dan versi simbol

Workflow native dan provider sekarang menyimpan `linker-inventory.json.gz`, berisi import/export beserta versi simbol, serta folder `configuration/` untuk VINTF, konfigurasi linker dan versi SELinux yang tersedia. Indeks lengkap berukuran puluhan MB dan ditujukan untuk pemrosesan di GitHub; pengguna tidak perlu mengunduhnya ke HP.

Workflow **Review Android 10 compatibility dependency closure** menerima `native_run` dan `provider_run` yang berhasil dengan format inventaris lengkap. Workflow ini hanya mengunduh artifact antarjob GitHub, tanpa mengambil ROM dari Xiaomi. Ia menelusuri `DT_NEEDED` sesuai ABI, memeriksa versi simbol, serta mencatat kebutuhan penggantian library dan library inti yang perlu ditelaah. Semua alternatif penyedia dimasukkan untuk penyaringan optimistis; urutan dan keterlihatan namespace belum disimulasikan.

Artifact `vayu-a10-compatibility-reports` memuat ringkasan, `candidate-copy-plan.json`, dan laporan detail terkompresi. Daftar kandidat belum merupakan patch yang diterapkan. Validasi namespace, VINTF, SELinux, kernel, susunan partisi, dan pengujian perangkat tetap diperlukan sebelum paket dinyatakan siap flash.

Workflow **Inspect cached OTA partition and boot layouts** membaca header boot, ramdisk CPIO dan updater stock dari dua ZIP cache. Workflow **Inspect Android 10 platform and vendor SELinux policy** memeriksa kebijakan asli donor sebagai kontrol dan mapping yang diperlukan vendor vayu. Hasil kecil tersedia sebagai artifact layout dan policy; tidak ada proses yang memuat policy atau menulis partisi HP.

Audit layout juga memeriksa risiko tulis dari fstab stock serta metadata/hash AVB terpilih tanpa boot. Pembuat paket ditutup oleh project gate dan bukti recovery yang cocok; SD card/dual boot/boot sementara belum merupakan jalur aman yang tervalidasi. [Batas keselamatan boot dan recovery](docs/boot-safety.md).

[Runner native userspace](docs/native-runner.md) menguji komponen kedua ABI tanpa reboot. Inspeksi read-only `node scripts/inspect-native-runner.mjs` menemukan KVM serta dukungan virtualisasi/PID/user namespace tidak tersedia pada kernel HP aktif; belum ada runner OS penuh yang terisolasi. Kelulusan program native tidak membuktikan ROM dapat boot.

Workflow **Build candidate GraphicBuffer lock compatibility bridge** membangun kandidat shim ARM32/ARM64 untuk overload grafis lama, menguji penerusan argumen pada host dan memeriksa ekspor target dari inventaris asli donor. Artifact `vayu-a10-shim-candidates` berisi library kandidat dan metadata. Kandidat sudah diterapkan pada salinan vendor melalui workflow overlay; pengujian perangkat belum dilakukan.

Workflow **Apply graphics bridge to an experimental vayu vendor copy** melanjutkan kandidat itu dengan menambahkan dependensi shim pada dua wrapper vendor asli. Workflow memodifikasi salinan image di runner, memeriksa ABI dan dependensi ELF, mempertahankan owner/izin/label SELinux file, lalu menjalankan `e2fsck` dan memverifikasi cache asli tidak berubah. Artifact `vayu-a10-vendor-graphics-overlay` menyimpan empat file hasil patch dalam `vendor-graphics-overlay.tar.gz`, manifest checksum, serta laporan pemeriksaan. Bundle ini merupakan input perakitan image; belum berupa ZIP recovery dan belum menyelesaikan adaptasi runtime atau kebijakan SELinux.

Workflow **Review patched vendor and isolated runtime candidates** memeriksa checksum bundle dan empat file ELF overlay asli, versi ROM, serta simbol wrapper sebelum memasukkannya ke inventaris dependensi. Tiga skenario membandingkan vendor stock dengan VNDK 30, overlay grafis dengan VNDK 30, serta overlay dengan VNDK 30 dan kandidat `liblog.so` asli vayu. Dependensi tambahan kandidat logging ikut diperiksa. Artifact `vayu-a10-runtime-reports` berisi `runtime-scenarios.json` dan ringkasan; pemilihan runtime masih simulasi inventaris dan belum merupakan konfigurasi namespace atau pemasangan library ke image.

[Run runtime 47881486224](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47881486224) berhasil: kebutuhan simbol dalam tiga skenario berturut-turut 54, 52, dan 32. Kebutuhan yang tersisa mencakup unwind, Binder dan konstanta media; [rincian serta kelanjutan adaptasi](docs/runtime-followup.md).

Audit gabungan grafis/media run 47914885796 memakai ELF yang sudah dipatch dan
menyisakan 22 kebutuhan simbol. Bundle 47920142659 kemudian lolos kontrol
namespace QEMU serta delapan tes userspace native kedua ABI, termasuk exception,
pemisahan provider logging dan 16 Parcel lokal dalam namespace terisolasi.
[Batas hasil namespace](docs/namespace-runtime.md): konfigurasi ROM penuh,
IPC driver, HAL dan boot belum tervalidasi.

Workflow **Execute original Android 10 VINTF parser against stock XML** memakai
libvintf dan dependensi asli donor. Run 47923272873 meloloskan kontrol dan
menemukan penolakan ketiga fragmen AIDL serta manifest/matrix utama vendor vayu.
[Rincian VINTF/HAL](docs/vintf-hal-followup.md). Pemeriksaan policy tanpa `-N`
pada run 47923346501 meloloskan stock vayu, tetapi kandidat gabungan gagal pada
16 neverallow/delapan allow tambahan. [Rincian konflik SELinux](docs/selinux-neverallow.md).

## Validasi skrip tanpa mengunduh ROM

```sh
node --test tests/*.test.mjs
```

Tes ini memakai berkas kecil buatan untuk memeriksa rekonstruksi blok OTA dan penolakan checksum yang salah. Unduhan dan pembacaan vendor asli harus diuji oleh workflow GitHub.

## Referensi

- [ROM donor raphael](https://xmfirmwareupdater.com/miui/raphael/stable/V12.0.6.0.QFKMIXM/)
- [ROM dasar vayu](https://xmfirmwareupdater.com/miui/vayu/stable/V12.0.6.0.RJUMIXM/)
- [Kernel resmi vayu Android 11](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/tree/vayu-r-oss)
- [Dokumentasi runner GitHub](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
