// Constructor-free synthetic SP-HAL root. Only addresses are relocated/read;
// no throwing, logging transport, Binder, driver or HAL API is invoked.
extern "C" void __cxa_throw();
extern "C" void __android_log_write();
extern "C" void* malloc(__SIZE_TYPE__);

#ifdef SPHAL_VERSIONED_REQUEST
extern "C" void vayu_versioned_request();
asm(SPHAL_VERSIONED_REQUEST);
#endif

extern "C" __attribute__((visibility("default"))) void* framework_sphal_routing_symbol(int index) {
    if (index == 0) return reinterpret_cast<void*>(&__cxa_throw);
    if (index == 1) return reinterpret_cast<void*>(&__android_log_write);
    if (index == 2) return reinterpret_cast<void*>(&malloc);
#ifdef SPHAL_VERSIONED_REQUEST
    if (index == 3) return reinterpret_cast<void*>(&vayu_versioned_request);
#endif
    return nullptr;
}
