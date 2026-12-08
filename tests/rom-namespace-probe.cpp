#include <dlfcn.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/system_properties.h>
#include <unistd.h>

// No namespace creation or LD_* overrides: every dlopen uses the namespace
// initialized by the stock Android 10 linker for this executable's real path.
static int fail(int code, const char* operation, const char* detail = nullptr) {
  const char* error = detail ? detail : dlerror();
  printf("ROM_NAMESPACE_FAIL %s %s\n", operation, error ? error : "assertion failed");
  return code;
}

static bool provider(void* symbol, const char* expected, const char* label) {
  Dl_info info = {};
  if (!symbol || !dladdr(symbol, &info) || !info.dli_fname) return false;
  printf("ROM_NAMESPACE_PROVIDER %s %s\n", label, info.dli_fname);
  return !strcmp(info.dli_fname, expected);
}

static int library(struct dl_phdr_info* info, size_t, void*) {
  printf("ROM_NAMESPACE_LOADED %s\n", info->dlpi_name ? info->dlpi_name : "");
  return 0;
}

int main(int argc, char** argv) {
  setvbuf(stdout, nullptr, _IONBF, 0);
  if (argc != 9 || (strcmp(argv[1], "framework") && strcmp(argv[1], "vendor"))
      || (strcmp(argv[2], "lib") && strcmp(argv[2], "lib64"))
      || (strcmp(argv[8], "bridge") && strcmp(argv[8], "no-bridge"))) return fail(1, "arguments");
  const char* names[] = {"ro.vndk.version", "ro.vndk.lite", "ro.build.version.sdk"};
  for (int index = 0; index < 3; ++index) {
    char value[PROP_VALUE_MAX] = {};
    __system_property_get(names[index], value);
    printf("ROM_NAMESPACE_PROPERTY %s=%s\n", names[index], value);
    printf("ROM_NAMESPACE_PROPERTY_PRESENT %s=%d\n", names[index], __system_property_find(names[index]) ? 1 : 0);
    if (strcmp(value, argv[index + 3])) return fail(2, "property-fixture", "Property differs from the explicitly supplied file-derived or hypothetical fixture");
  }
  char sku[PROP_VALUE_MAX] = {};
  __system_property_get("ro.boot.product.hardware.sku", sku);
  printf("ROM_NAMESPACE_BOOT_PROPERTY ro.boot.product.hardware.sku=%s\n", sku);
  printf("ROM_NAMESPACE_BOOT_PROPERTY_PRESENT ro.boot.product.hardware.sku=%d\n",
      __system_property_find("ro.boot.product.hardware.sku") ? 1 : 0);
  const bool vendor = !strcmp(argv[1], "vendor");
  const char* expectedCxx = argv[6];
  const char* expectedLog = argv[7];
  const bool requireBridge = !strcmp(argv[8], "bridge");
  void* cxx = dlopen("libc++.so", RTLD_NOW | RTLD_LOCAL);
  if (!cxx) return fail(10, "provider-cxx-open");
  void* throwFunction = dlsym(cxx, "__cxa_throw");
  if (!provider(throwFunction, expectedCxx, "cxx")) return fail(11, "provider-cxx-path");
  if (requireBridge) {
    // The installed libc++ must bring in its real bridge dependency without
    // loading any diagnostic DSO that could inject the required symbols first.
    char bridge[200];
    snprintf(bridge, sizeof(bridge), "/system/%s/vayu-vendor-runtime/libvayu_unwind_compat.so", argv[2]);
    void* handle = dlopen(bridge, RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    if (!handle) return fail(12, "provider-transitive-unwind");
    printf("ROM_NAMESPACE_TRANSITIVE unwind-bridge-already-loaded\n");
  }
  void* log = dlopen("liblog.so", RTLD_NOW | RTLD_LOCAL);
  if (!log) return fail(13, "provider-log-open");
  if (!provider(dlsym(log, "__android_log_write"), expectedLog, "log")) return fail(14, "provider-log-path");
  // Resolve identity only. Never call a logging transport or Binder API.
  void* ownMalloc = dlsym(RTLD_DEFAULT, "malloc");
  void* cxxMalloc = dlsym(cxx, "malloc");
  void* logMalloc = dlsym(log, "malloc");
  Dl_info bionic = {};
  if (!ownMalloc || ownMalloc != cxxMalloc || ownMalloc != logMalloc
      || !dladdr(ownMalloc, &bionic) || !bionic.dli_fname
      || strstr(bionic.dli_fname, "vayu-vendor-runtime")
      || (strncmp(bionic.dli_fname, "/system/", 8) && strncmp(bionic.dli_fname, "/apex/", 6))) {
    return fail(15, "provider-donor-bionic-identity");
  }
  printf("ROM_NAMESPACE_PROVIDER shared-bionic %s\n", bionic.dli_fname);
  const char* outside = "/audit-outside/libvayu_namespace_marker.so";
  if (access(outside, R_OK)) return fail(20, "outside-control-fixture-missing");
  if (dlopen(outside, RTLD_NOW | RTLD_LOCAL)) return fail(21, "outside-control-unexpected-load");
  const char* rejection = dlerror();
  if (!rejection || !strstr(rejection, "not accessible")) return fail(22, "outside-control-wrong-rejection", rejection);
  puts("ROM_NAMESPACE_DENIAL outside-file namespace-accessibility");
  if (!vendor) {
    char privateCxx[200];
    snprintf(privateCxx, sizeof(privateCxx), "/system/%s/vayu-vendor-runtime/libc++.so", argv[2]);
    if (access(privateCxx, R_OK)) return fail(23, "private-control-fixture-missing");
    if (dlopen(privateCxx, RTLD_NOW | RTLD_LOCAL)) return fail(24, "framework-private-cxx-unexpected-load");
    rejection = dlerror();
    if (!rejection || !strstr(rejection, "not accessible")) return fail(25, "private-control-wrong-rejection", rejection);
    puts("ROM_NAMESPACE_DENIAL private-cxx namespace-accessibility");
  }
  dl_iterate_phdr(library, nullptr);
  puts("ROM_NAMESPACE_SUBSET_PASS");
  return 0;
}
