# Antrean integrasi dan bukti

Checkpoint 9 Desember 2026, integrator aktif mengikuti continuity registry.
Seluruh 23 worker terputus pada sesi sebelumnya; mereka tidak dianggap sedang
bekerja atau telah menyelesaikan tugas. File yang ditemukan dipreservasi sebelum
kelanjutan eksklusif. Semua pekerjaan di bawah offline; image besar hanya di
GitHub Actions. Gate paket, flash, boot dan pengujian perangkat tetap false.

| Lane | Status terverifikasi | Langkah berikutnya dan dependensi |
| --- | --- | --- |
| Power | Replay independen 47/47 dan delapan kontrol descriptor lulus; seleksi hanya exact source karena satu entri builder seal hilang | Suite snapshot terpilih, lalu satu build kedua ABI |
| Geometri stock | Run 48144010574 gagal pada tes Power sebelum download | Gunakan source transfer/short-write yang sudah direview; tunggu koreksi Power dan snapshot lulus |
| Routing framework | Run 48152313032 gagal tes Power; belum membaca image | Jalankan source routing terpublikasi setelah koreksi Power; baca closure dan laporan aktual |
| Vibrator | Run 48152312836 menolak GNU aux sebelum compile; V5 menambah diagnostik | Review delta V5 dan snapshot dengan Power terkoreksi; kumpulkan field ELF aktual sebelum memperbaiki parser |
| Consumer GNU/ELF | Run 48129366223 belum menyelesaikan scan; row 1, dynsym 280 dan pthread_once terpisah | Successor menutup evidence yang hilang/cap, menyegel satu revisi, lalu review dan audit runner |
| Init follow-up | Hasil statis 48127701380 belum membuktikan handoff/dataflow; koreksi provenance belum disegel | Successor menyelesaikan klaim input plan dan closure/helper; review sebelum pengumpulan window ELF berikutnya |
| Fstab native | Run 48129382363 hanya source-function mocks; reseal successor 14/14 tersedia | Review kedua parser path/marker output dan pilih satu set source; build parser asli di runner |
| DT/first-stage | Run 48108421719 membaca lima DTB dan 20 DTBO; pemilihan Xiaomi belum terbukti | Ikat pemilihan DT/overlay/fstab dan ekuivalensi binary ke hasil init/fstab; pertahankan gap /apex |
| SELinux Q build | Delapan file B1–B3 mendapat limited source approval, belum native | Pilih byte reviewed, build 44 unit/variant/ABI dan probe header init; baca failure apa pun |
| SELinux layanan/domain | Strict stock lolos; kandidat masih 5350/16/8 | Identifikasi implementasi/startup/protokol vps, perf, UCE, ashmem dan install_recovery sebelum migrasi domain |
| Ashmem | Freeze VvAVV1 memiliki source review terbatas; pin consumer null dan kontrol native 0/47 | Setelah consumer approved, segel transitive closure dan pin; selesaikan R1–R7/C1/C2 sebelum native |
| VINTF Q provider | Q0 membangun 22 unit/ABI dan 33 kontrol; exact export masih gagal 24/11 nama dan 627 baris tambahan/ABI | Selesaikan consumer coverage dan provenance ABI/compiler MIUI; pertahankan API static Q, layout dan semantik |
| VINTF/FCM | Parser Q menolak metadata/AIDL stock; subset R bukan provider framework | Adaptasi representable AIDL pada model Q setelah baseline diterima; FCM5/kernel metadata memerlukan kontrak terpisah |
| system_ext/ODM | Relokasi 586 provider provisional; target sepuluh symlink ODM donor belum tercatat | Implementasi audit underlay ODM baru sedang disiapkan; tidak membuat placeholder atau menebak target |
| Namespace/properti | Dua branch hipotetis lolos subset; SKU kandidat unknown, 258/293 gap dan 293/293 beda provider | Tunggu routing aktual dan audit ODM; buktikan urutan property/config pada layout final |
| Lights | Run 48061397603 lolos compile/link/provider statis kedua ABI | Registrasi HIDL/AIDL, IPC, perilaku framework serta namespace/SELinux menunggu runtime terintegrasi |
| Binder | Guest common 5.10 lolos 16 transaksi/ABI; driver stock vayu belum diuji | Siapkan integrasi framework/service-manager/HAL di runner; guest tidak menggantikan bukti vayu |
| Grafis/media | Bridge dan filesystem copy terverifikasi; codec/hardware belum dijalankan | Audit closure pada layout final, lalu uji perilaku setelah namespace/framework/HAL terintegrasi |
| Audio | 17 referensi source Q/R pulih; worker terkena rate limit sebelum collector/patch | Audit factory HIDL5/6, client, policy/mixer/effects dan library aktual di runner; suara belum diuji |
| HAL lain | Kamera, radio, sensor, GNSS, Bluetooth, NFC dan keamanan belum terbukti berfungsi | Consumer/provider/VINTF coverage harus memetakan setiap service; manifest/ELF bukan bukti hardware |
| Plaintext data | Flag enkripsi dihapus dari kandidat boot/vendor; data aktif tidak disentuh | Buktikan jalur vold/fs_mgr dan mount kandidat; userdata terenkripsi sekarang tidak didukung sebagai plaintext |
| Permissive | Cmdline kandidat terpasang; DEVELOP=y/BOOTPARAM=n belum membuktikan init menerapkan permissive | Lengkapi callback/dataflow dan penerimaan kernel/policy dari source/binary; 5350/16/8 tetap gagal |
| Recovery/installer | Kontrak statis menolak plan aktual; recovery aktif unknown | Setelah geometri/layout final, validasi model metadata/payload dan recovery Android10; updater tidak dijalankan pada HP |
| AVB dan ZIP akhir | Integritas sembilan image/round-trip ZIP lama lolos; trust/rollback/ROM belum | Rakit ulang hanya setelah seluruh input final terikat dan gate terpenuhi; ZIP lama tetap non-installable |

Mengganti suite penuh dengan suite khusus untuk melewati kegagalan Power bukan
koreksi yang dipilih. Setiap retry harus memakai perubahan reviewed, snapshot
tepat yang lulus suite penuh, pemeriksaan HEAD/run terbaru dan satu dispatch.
