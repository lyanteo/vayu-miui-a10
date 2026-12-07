# Pemeriksaan neverallow kandidat kebijakan

Run [`47923346501`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47923346501)
memeriksa kembali kandidat 76 tipe/702 pernyataan tanpa `secilc -N`. Kontrol stock
vayu berhasil; kandidat gagal 16 pemeriksaan dari 5.350 neverallow stock yang
masih tersedia dalam release CIL. Delapan allow kandidat yang bertabrakan:

| Aturan donor yang disalin | Kelompok konflik |
| --- | --- |
| `vpsservice -> vendor_vps_service:service_manager add` | Pembatasan domain registrasi layanan vayu |
| `perfservice -> vendor_perf_service:service_manager add` | Pembatasan domain registrasi layanan vayu |
| `dataservice_app -> uce_service:service_manager add` | Pembatasan domain registrasi layanan vayu |
| Atribut donor `base_typeattr_543 -> ashmemd:binder call` | Larangan pemanggilan dari installd/vold |
| `ashmemd -> ashmem_device:chr_file open` | Batas akses ashmem Android 11 |
| Atribut donor `base_typeattr_543 -> ashmem_device_service:service_manager find` | Batas akses isolated_app/app_zygote/webview_zygote |
| `install_recovery self:capability dac_override/dac_read_search` | Daftar domain yang diizinkan untuk kapabilitas DAC |
| `install_recovery self:cap_userns dac_override/dac_read_search` | Batas yang sama untuk namespace pengguna |

`base_typeattr_543` donor tetap diberi nama `vayu_a10_donor_base_typeattr_543`.
Tidak ada neverallow yang dihapus, pengecualian ditambahkan, domain dibuat
permissive atau policy dimuat pada HP. Konflik perlu diselesaikan bersama
implementasi layanan dan kebutuhan framework donor; meniadakan allow dapat
menghilangkan fungsi, sedangkan menambah pengecualian tanpa audit bukan bukti
kompatibilitas.

Kompilasi dengan `-N` tetap lolos dan cakupan 55 tipe konteks tetap lengkap,
tetapi kandidat **belum layak assembly**. Coverage label, izin domain bersama,
neverallow source yang tidak ada dalam release CIL, dan runtime masih perlu
divalidasi. `readyToPackage` serta `devicePolicyLoaded` tetap false.
