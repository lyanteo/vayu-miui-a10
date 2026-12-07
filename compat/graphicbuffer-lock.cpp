// Candidate ABI bridge for the legacy two-argument GraphicBuffer::lock call.
// Forward the original this/usage/address arguments to Android 10's overload,
// with the two optional stride outputs disabled. No class fields are accessed.
// Reference: frameworks/native, Android 10, libs/ui/GraphicBuffer.cpp.

extern "C" int graphicbuffer_lock_modern(void*, unsigned int, void**, int*, int*)
    asm("_ZN7android13GraphicBuffer4lockEjPPvPiS3_");
extern "C" __attribute__((visibility("default")))
int graphicbuffer_lock_legacy(void*, unsigned int, void**)
    asm("_ZN7android13GraphicBuffer4lockEjPPv");

int graphicbuffer_lock_legacy(void* buffer, unsigned int usage, void** address) {
    return graphicbuffer_lock_modern(buffer, usage, address, nullptr, nullptr);
}
