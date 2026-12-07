#include <cassert>

extern "C" int legacy(void*, unsigned int, void**) asm("_ZN7android13GraphicBuffer4lockEjPPv");
extern "C" int modern(void*, unsigned int, void**, int*, int*)
    asm("_ZN7android13GraphicBuffer4lockEjPPvPiS3_");

static int object;
static int mapped_memory;
static int status;

int modern(void* self, unsigned int usage, void** address, int* bytes, int* stride) {
    assert(self == &object);
    assert(usage == 0x81234567u);
    assert(bytes == nullptr);
    assert(stride == nullptr);
    if (status == 0) *address = &mapped_memory;
    return status;
}

int main() {
    void* address = nullptr;
    assert(legacy(&object, 0x81234567u, &address) == 0);
    assert(address == &mapped_memory);
    status = -22;
    address = nullptr;
    assert(legacy(&object, 0x81234567u, &address) == -22);
    assert(address == nullptr);
}
