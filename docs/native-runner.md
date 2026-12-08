# Runner ROM di HP: kemampuan dan batas

Runner diagnostik userspace sudah tersedia di
`scripts/test-native-runtime.mjs`. Ia mengeksekusi linker/libc donor dan program
uji ARM32/ARM64 dari direktori berkas, dengan checksum/ABI/provenance input,
timeout dan log per tes. Bundle 47976240956 telah lolos delapan tes native:
kontrol, exception/unwind, Parcel lokal dan namespace pada kedua ABI.

Hasil tersebut membuktikan komponen yang diuji dapat berjalan pada kernel HP
yang sedang aktif. Ia tidak menyalakan kernel atau init donor, mengganti system,
menjalankan servicemanager ROM atau menggunakan seluruh HAL. Namespace linker
hanya membatasi pencarian library; itu bukan container filesystem atau batas
keamanan terhadap syscall. Hanya program diagnostik yang ditinjau yang boleh
dipakai, bukan init/binary ROM arbitrer.

## Inspeksi kemampuan pada HP ini

`node scripts/inspect-native-runner.mjs` hanya membaca metadata file `/dev`,
`/proc/config.gz` dan versi kernel. Ia tidak membuka Binder/KVM, membuat mount,
memuat module, menjalankan VM atau init ROM. Pemeriksaan pada kernel
`4.19.404R` menghasilkan:

| Kemampuan | Pengamatan |
| --- | --- |
| `/dev/kvm`, `/dev/vhost-vsock` | Tidak tersedia pada konteks proses ini (`ENOENT`) |
| `CONFIG_VIRTUALIZATION` | Nonaktif |
| `CONFIG_USER_NS`, `CONFIG_PID_NS` | Nonaktif |
| `CONFIG_NAMESPACES`, `CONFIG_ANDROID_BINDERFS` | Aktif; tidak cukup untuk isolasi OS penuh |
| Binder/vndbinder | Node character tersedia; keberadaan/izin bukan bukti IPC kompatibel |
| VM atau container ROM penuh | Belum dijalankan/tervalidasi |

Tidak ada jalur VM berakselerasi hardware yang teramati pada konfigurasi aktif.
Mengaktifkannya memerlukan dukungan kernel/hypervisor yang belum tersedia dan
bukan perubahan yang dicoba. Emulasi software QEMU dapat meniru mesin virtual
yang didukung, tetapi kernel/DTB dan HAL vayu mengharapkan hardware Qualcomm
asli. Boot Android pada mesin virtual pun tidak membuktikan port ini bisa boot
di vayu.

Chroot/proot memakai kernel yang sedang berjalan, bukan kernel port. Mengaitkan
`/dev`, `/proc`, `/sys`, Binder dan penyimpanan host lalu menjalankan init ROM
dapat mengakses sistem utama; tidak ada isolasi yang tervalidasi untuk langkah
itu pada HP ini. Karena itu tidak ada runner "bootable native" penuh yang dibuat
atau dijalankan. Jalur yang dilanjutkan adalah tes userspace yang terbatas dan
audit pra-boot dari ROM di Actions.

## Syarat sebelum hasil boot dapat diperoleh

Boot penuh membutuhkan image kandidat yang koheren, ramdisk/fstab/AVB dan
logical partitions yang benar, SELinux tanpa pelanggaran neverallow, VINTF/HAL,
namespace serta jalur recovery/pemulihan yang cocok. Semua itu masih memiliki
blocker dalam `port-plan.json`. Mengalihkan sumber ke SD atau memuat boot image
sementara tidak menghilangkan efek tulis init/vold terhadap data internal.
[Temuan stock fstab/AVB](boot-safety.md) menjelaskan alasan boot sementara belum
dapat dinyatakan aman. Tidak ada uji boot, reboot atau penulisan partisi.
