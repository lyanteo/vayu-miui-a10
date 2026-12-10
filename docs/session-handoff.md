# Serah terima aktif

Integrator: `ses_da24ee7d1ffeaWTE8nERtFns7T`, sesuai continuity registry. Baseline published `413ab4eaf329f9139013449fe365f61721c94de3`. Ini checkpoint sebelum suite/publikasi diagnostik baru; receipt/run setelah checkpoint ada pada pointer lokal.

- Dilarang flash, format, erase, reboot, menulis partisi, membuka driver, menjalankan init ROM, atau mengubah data/SELinux HP. ROM/image besar tetap di GitHub Actions.
- Publikasi 413ab4e: 348 record, suite 1097/1087/0/10; Python14/14. Empat run selesai failure: routing48437860535, fstab48437866555, VINTF48439966900, SELinux48439976531. Tidak ada retry source lama.
- VINTF: 5983 ELF ARM, 25 tree; missing import1/3 perABI dan type-size2/4; coverage/binding/ABI ROM false. Routing: provider unresolved, empat candidate texts/nol fixture; gap liblog unik belum terbukti.
- Fstab compile/link exit1 sebelum harness; compiler cause belum teramati. Empat file diagnostik compiler reviewed, fokus23/23, C++/flags/workflow tetap identik.
- SELinux build dimulai, kedua ABI belum tervalidasi, final report tidak selesai. Diagnosis read-only: `/data/data/com.termux/files/usr/tmp/opencode/vayu-selinux-failure-da24.json`; rincian dan hash di [ledger](integration-results-20261210.json).
- Pointer `/data/data/com.termux/files/usr/tmp/opencode/vayu-active-da24.json`; helper `/data/data/com.termux/files/usr/tmp/opencode/vayu-integrate-da24.mjs`. Periksa receipt/suite/run yang sudah ada sebelum memulai apa pun. Snapshot baru dan satu suite tepat hanya jika seleksi berubah.
- Setelah suite/review tepat serta HEAD/run preflight: publish sekali dan dispatch hanya fstab diagnostik sekali. Preserve selected live files sebelum apply; draft lain tetap unselected.
- Semua gate readyToPackage/readyToFlash/deviceBootTested false; neverallow5350/16/8 unresolved. Q0 pin dan ashmem closure tetap blocked. Tidak ada klaim peluang boot/persentase proyek.

Handoff historis tetap dalam snapshot 413ab4e dan sejarah GitHub; hasil terbaru pada [assembly plan](assembly-plan.md) dan [ledger](integration-results-20261210.json).
