#include <android/dlext.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <sys/system_properties.h>

// Uses only the exported sphal namespace created by the actual Q linker.
// The only vendor-path DSO is our constructor-free synthetic consumer.
static int fail(int code, const char* what) {
    const char* error = dlerror();
    printf("SPHAL_ROUTING_FAIL %s %s\n", what, error ? error : "identity mismatch");
    return code;
}
static bool identity(void* symbol, const char* expected, const char* label) {
    Dl_info info = {};
    if (!symbol || !dladdr(symbol, &info) || !info.dli_fname) return false;
    printf("SPHAL_ROUTING_IDENTITY %s %s\n", label, info.dli_fname);
    return !strcmp(info.dli_fname, expected);
}
int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    if (argc != 13) return fail(1, "arguments");
    printf("SPHAL_ROUTING_CONTROL %s %s\n", argv[10], argv[11]);
    printf("SPHAL_ROUTING_REQUEST %s %s\n", argv[1], argv[12]);
    const char* properties[] = {"ro.vndk.version", "ro.build.version.sdk", "ro.boot.product.hardware.sku"};
    for (const char* name : properties) {
        char value[PROP_VALUE_MAX] = {};
        __system_property_get(name, value);
        printf("SPHAL_ROUTING_PROPERTY %s=%s\n", name, value);
        printf("SPHAL_ROUTING_PRESENT %s=%d\n", name, __system_property_find(name) ? 1 : 0);
    }
    void* frameworkCxx = dlopen("libc++.so", RTLD_NOW | RTLD_LOCAL);
    void* frameworkLog = dlopen("liblog.so", RTLD_NOW | RTLD_LOCAL);
    if (!frameworkCxx || !frameworkLog) return fail(10, "framework-open");
    const bool mixing = !strcmp(argv[10], "framework-mixing-canary");
    if (!identity(dlsym(frameworkCxx, "__cxa_throw"), mixing ? argv[4] : argv[2], "framework-cxx")
        || !identity(dlsym(frameworkLog, "__android_log_write"), mixing ? argv[5] : argv[3], "framework-log")) return fail(11, "framework-identity");
    if (!identity(dlsym(RTLD_DEFAULT, "malloc"), argv[6], "framework-bionic")) return fail(14, "framework-bionic");
    puts("SPHAL_ROUTING_PREREQUISITE framework-identities");
    using GetNamespace = android_namespace_t* (*)(const char*);
    void* linkerPrivate = dlopen("libdl_android.so", RTLD_NOW | RTLD_LOCAL);
    auto getNamespace = linkerPrivate ? reinterpret_cast<GetNamespace>(dlsym(linkerPrivate, "android_get_exported_namespace")) : nullptr;
    android_namespace_t* sphal = getNamespace ? getNamespace("sphal") : nullptr;
    if (!sphal) return fail(2, "sphal-namespace");
    puts("SPHAL_ROUTING_PREREQUISITE exported-sphal");
    if (mixing) {
        printf("SPHAL_ROUTING_REJECTION framework-mixing-canary %s %s\n", argv[4], argv[5]);
        return 17;
    }
    android_dlextinfo ext = {};
    ext.flags = ANDROID_DLEXT_USE_NAMESPACE;
    ext.library_namespace = sphal;
    void* handle = android_dlopen_ext(argv[1], RTLD_NOW | RTLD_LOCAL, &ext);
    if (!handle) return fail(12, "synthetic-open");
    using Symbol = void* (*)(int);
    auto symbol = reinterpret_cast<Symbol>(dlsym(handle, "framework_sphal_routing_symbol"));
    if (!symbol) return fail(3, "synthetic-export");
    if (!identity(symbol(0), argv[4], "sphal-cxx") || !identity(symbol(1), argv[5], "sphal-log")) return fail(13, "sphal-identity");
    if (!identity(symbol(2), argv[6], "bionic") || symbol(2) != dlsym(RTLD_DEFAULT, "malloc")) return fail(14, "shared-bionic");
    if (strcmp(argv[8], "none") && !identity(symbol(3), argv[8], "observed-version-provider")) return fail(15, "versioned-provider");
    // The framework still resolves its own original symbols after SP-HAL load.
    if (!identity(dlsym(frameworkCxx, "__cxa_throw"), argv[2], "framework-cxx")
        || !identity(dlsym(frameworkLog, "__android_log_write"), argv[3], "framework-log")) return fail(11, "framework-after");
    if (dlopen(argv[7], RTLD_NOW | RTLD_LOCAL)) return fail(16, "framework-private-unexpected");
    const char* denial = dlerror();
    if (!denial || !strstr(denial, "not accessible")) return fail(4, "framework-private-wrong-denial");
    puts("SPHAL_ROUTING_DENIAL framework-private");
    printf("SPHAL_ROUTING_SYNTHETIC_SHA256 %s\n", argv[9]);
    puts("SPHAL_ROUTING_PASS synthetic-root-only");
    return 0;
}
