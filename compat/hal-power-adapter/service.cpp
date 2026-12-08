// SPDX-License-Identifier: Apache-2.0
// Offline diagnostic source: workflow compiles this service and never runs it.
#include "android.h"
#include <android/binder_process.h>
#include <hidl/HidlTransportSupport.h>
#include <cstdio>
#include <unistd.h>

int main() {
    // R libbinder_ndk is compiled for vendor Binder; guest verification of
    // /dev/vndbinder and both real Android service managers remains a gate.
    ABinderProcess_setThreadPoolMaxThreadCount(1);
    ABinderProcess_startThreadPool();
    ::android::hardware::configureRpcThreadpool(4, true);
    ::android::sp<vayu::power::HidlAdapter> service =
            new vayu::power::HidlAdapter(vayu::power::makeNdkConnector());
    uint64_t attempts = 0;
    for (;;) {
        const auto result = service->preflight();
        if (result.ok()) break;
        if (vayu::power::shouldLog(&attempts)) std::fprintf(stderr,
                "power adapter: remote AIDL V1 support preflight failed (%d/%d/%d/%d); not registered\n",
                int(result.failure), result.transport, result.exception, result.service);
        sleep(1);
    }
    if (service->registerAsService("default") != ::android::OK) return 2;
    ::android::hardware::joinRpcThreadpool();
    return 3;
}
