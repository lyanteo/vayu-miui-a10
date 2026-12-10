# Serah terima aktif

Integrator: `ses_da30c08acffeQOZw3bX4YAZcZU`, sesuai continuity registry. Baseline HEAD `c5a003d60cabdc5711b944d560aaa3e296689457`. Semua status di bawah adalah checkpoint saat source dibekukan; receipt/run setelah checkpoint terdapat pada pointer lokal dan history integrasi.

## Batas pengguna

- Jangan flash, format, erase, reboot, menulis partisi, membuka driver, menjalankan init ROM, mengubah data/SELinux HP.
- ROM/image besar tetap di GitHub Actions; unduh hanya laporan kecil. Semua gate readiness tetap false.
- Kandidat offline meminta plaintext data/permissive; neverallow 5350/16/8 tetap unresolved. Audio framework draft tetap unselected.

## Hasil yang telah diverifikasi

- Publikasi c5: 348 record, suite 1050/1041/0/9; dua run c5 selesai failure, jangan ulang source lama.
- Snapshot `vayu-reviewed-batch-c5-2Ab6CZ`: 1085/1075/0/10; Python restore14/14, metadata0 mismatch, receipt SHA-256 `e87eaaf35db87d8ff1952e21599ee7846723baf96b507b0b44e5d5775de14d11`. Receipt dibuat sesudah mengambil alih; suite tidak diulang. Snapshot belum dipublish.
- VINTF48365909542: 3227 ELF ARM/11 Hexagon, lalu ET_REL audio_adsp_loader.ko; all ELF/provider/VINTF coverage false.
- SELinux48365901955: 861 input tetap, gagal GNU auxiliary sebelum native build.
- Dua file ET_REL direview approved: script `ae5aa63877f0b0ec34d42e8ccf3bc602befc543fca6ec80be0ab3d9b9e90ca0e`; relocatable module hanya exclusion non-runtime dengan header tervalidasi.
- Koreksi GNU SELinux punya handoff dan review independen di temporary. Lima lane routing/fstab/vibrator/Power/stock menggunakan koreksi source reviewed; penerimaan aktual belum ditetapkan.

## Pointer dan langkah lanjutan

- Pointer: `/data/data/com.termux/files/usr/tmp/opencode/vayu-active-da30c.json`. Helper: `/data/data/com.termux/files/usr/tmp/opencode/vayu-integrate-da30c.mjs`. Registry harus menunjuk integrator aktif sebelum mutasi/publish/dispatch.
- Metadata/source staging: `/data/data/com.termux/files/usr/tmp/opencode/vayu-integration-da30c-files-LQqDN1`; baseline manifest `/data/data/com.termux/files/usr/tmp/opencode/vayu-baseline-c5-da421.json`; manifest snapshot final ditulis ke nextManifest dalam pointer.
- Handoff GNU: `/data/data/com.termux/files/usr/tmp/opencode/vayu-selinux-gnu-fix-da30c/handoff.json`; review: `/data/data/com.termux/files/usr/tmp/opencode/vayu-selinux-gnu-review-da30c.json`; workflow audit: `/data/data/com.termux/files/usr/tmp/opencode/vayu-workflow-audit-da30c.json`.
- Jika suite tepat sudah completed, baca hasil lalu buat receipt; jangan memulai suite lagi. Jika selection berubah, buat snapshot baru dan satu suite tepat baru.
- Sesudah receipt PASS dan HEAD/run preflight: publish satu commit, dispatch hanya workflow changed/reviewed/passing sekali, discover ID, satu watcher per run. Periksa status/error report, bukan conclusion job saja.
- Terapkan hanya selected files sesudah membandingkan preservation hash. Unselected live draft tetap dipreservasi.
- Hasil terbaru dan run IDs harus dicatat di port-plan/assembly/handoff; jangan klaim ROM siap dari build ELF/inventory/e2fsck.

## Pekerjaan yang tetap terblokir

Q0 consumer pin lama dan ashmem helper closure tidak disetujui. Namespace ROM, liblp hardware geometry, AVB trust/rollback, first-stage, HAL/framework VINTF, Binder stock vayu, policy load dan boot belum terbukti. Audio draft `/data/data/com.termux/files/usr/tmp/opencode/vayu-audio-framework-da49b/handoff.json` tetap unselected. Init callback0x752c4/cleanup0x24210 belum membuka proof global.

Riwayat handoff lama disimpan byte-identik dalam snapshot `/data/data/com.termux/files/usr/tmp/opencode/vayu-reviewed-batch-c5-2Ab6CZ/docs/session-handoff.md` dan sejarah GitHub commit c5; rekonsiliasi source/review lengkap tetap dalam [integration history](integration-history-20261209.json).
