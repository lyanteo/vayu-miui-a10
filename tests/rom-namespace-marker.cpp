// Deliberately independent of libc and all Android services. A readable copy
// outside the actual namespace paths must still be rejected by the linker.
extern "C" int rom_namespace_marker() { return 7331; }
