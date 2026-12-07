#include <android/dlext.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

using CreateNamespace = android_namespace_t* (*)(const char*, const char*, const char*, uint64_t, const char*, android_namespace_t*);
using LinkNamespaces = bool (*)(android_namespace_t*, android_namespace_t*, const char*);

static int failure(int code, const char* operation) {
  const char* error = dlerror();
  fprintf(stderr, "Namespace check %d (%s): %s\n", code, operation, error ? error : "assertion failed");
  return code;
}

int main(int argc, char** argv) {
  if (argc != 4) return failure(1, "arguments: isolated directory, framework log, mode");
  void* framework = dlopen(argv[2], RTLD_NOW | RTLD_GLOBAL);
  if (!framework) return failure(2, "load donor framework liblog");
  void* frameworkLog = dlsym(framework, "__android_log_write");
  if (!frameworkLog || dlsym(RTLD_DEFAULT, "__android_log_write") != frameworkLog) return failure(3, "framework log baseline");
  if (dlsym(RTLD_DEFAULT, "AIBinder_markVintfStability")) return failure(4, "Binder absent in framework namespace");
  dlerror();
  void* api = dlopen("libdl_android.so", RTLD_NOW | RTLD_LOCAL);
  if (!api) return failure(5, "load namespace API wrapper");
  auto create = reinterpret_cast<CreateNamespace>(dlsym(api, "android_create_namespace"));
  auto link = reinterpret_cast<LinkNamespaces>(dlsym(api, "android_link_namespaces"));
  if (!create || !link) return failure(6, "resolve namespace APIs");
  // Android 10 ANDROID_NAMESPACE_TYPE_ISOLATED = 1; no shared-parent flag.
  android_namespace_t* ns = create("vayu-vndk30-diagnostic", nullptr, argv[1], 1, nullptr, nullptr);
  if (!ns || !link(ns, nullptr, "libc.so:libdl.so:libm.so:ld-android.so")) return failure(7, "isolated namespace and donor bionic link");
  android_dlextinfo info = {};
  info.flags = ANDROID_DLEXT_USE_NAMESPACE;
  info.library_namespace = ns;
  void* denied = android_dlopen_ext(argv[2], RTLD_NOW | RTLD_LOCAL, &info);
  if (denied) return failure(8, "outside-directory negative control unexpectedly loaded");
  const char* rejection = dlerror();
  if (!rejection || !strstr(rejection, "not accessible")) return failure(9, "negative control must fail on namespace accessibility");
  printf("Outside namespace library correctly rejected: %s\n", rejection);
  const bool cxxProbe = !strcmp(argv[3], "negative-cxx") || !strcmp(argv[3], "link-only-cxx") || !strcmp(argv[3], "binder-cxx");
  if (cxxProbe) {
    void* cxx = android_dlopen_ext("libc++.so", RTLD_NOW | RTLD_LOCAL, &info);
    if (!strcmp(argv[3], "negative-cxx")) {
      if (cxx) return failure(18, "unpatched C++ runtime unexpectedly loaded");
      const char* error = dlerror();
      if (!error || !strstr(error, "cannot locate symbol") || !strstr(error, "Unwind")) return failure(19, "unpatched C++ runtime must fail on unwind symbol");
      printf("Unpatched C++ runtime correctly rejected before bridge load: %s\n", error);
      return 0;
    }
    if (!cxx) return failure(20, "load C++ runtime through transitive unwind dependency");
    puts("C++ runtime transitive unwind dependency loaded before diagnostics");
  }
  void* unwind = android_dlopen_ext("libvayu_namespace_unwind.so", RTLD_NOW | RTLD_LOCAL, &info);
  if (!unwind) return failure(10, "load isolated unwind diagnostics");
  auto unwindTest = reinterpret_cast<int (*)()>(dlsym(unwind, "vayu_namespace_unwind"));
  if (!unwindTest) return failure(11, "resolve isolated exception scenarios");
  const int unwindResult = unwindTest();
  if (unwindResult != 0) {
    fprintf(stderr, "Isolated exception diagnostic returned %d\n", unwindResult);
    return failure(11, "execute isolated exception scenarios");
  }
  void* binder = android_dlopen_ext("libvayu_namespace_binder.so", RTLD_NOW | RTLD_LOCAL, &info);
  if (!binder) return failure(12, "load isolated Binder diagnostics");
  void* vendorLog = dlsym(binder, "__android_log_write");
  Dl_info vendorInfo = {}, frameworkInfo = {};
  if (!vendorLog || vendorLog == frameworkLog || !dladdr(vendorLog, &vendorInfo)
    || !dladdr(frameworkLog, &frameworkInfo) || !vendorInfo.dli_fname || !frameworkInfo.dli_fname
    || !strstr(vendorInfo.dli_fname, argv[1]) || strcmp(frameworkInfo.dli_fname, argv[2])) return failure(13, "separate logging providers");
  printf("Framework logging provider: %s\nVendor logging provider: %s\n", frameworkInfo.dli_fname, vendorInfo.dli_fname);
  if (dlsym(binder, "malloc") != dlsym(RTLD_DEFAULT, "malloc")) return failure(14, "shared donor libc identity");
  if (dlsym(RTLD_DEFAULT, "__android_log_write") != frameworkLog
    || dlsym(RTLD_DEFAULT, "AIBinder_markVintfStability")) return failure(15, "framework symbols after vendor loading");
  dlerror();
  puts("Namespace isolation, negative controls and unwind passed");
  if (!strcmp(argv[3], "binder") || !strcmp(argv[3], "binder-cxx")) {
    auto binderTest = reinterpret_cast<int (*)()>(dlsym(binder, "vayu_namespace_binder"));
    if (!binderTest || binderTest() != 0) return failure(16, "isolated local Parcel tests");
    puts("Namespace Binder local Parcel passed");
  } else if (strcmp(argv[3], "link-only") && strcmp(argv[3], "link-only-cxx")) return failure(17, "unknown diagnostic mode");
  return 0;
}
