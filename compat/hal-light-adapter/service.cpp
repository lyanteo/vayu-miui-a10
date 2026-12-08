// SPDX-License-Identifier: Apache-2.0
// The GitHub workflow compiles this file but never runs this service.
#include "android.h"
#include <hidl/HidlTransportSupport.h>
#include <cstdio>
#include <unistd.h>

int main() {
    ::android::hardware::configureRpcThreadpool(4, true);
    ::android::sp<vayu::light::HidlAdapter> service =
            new vayu::light::HidlAdapter(vayu::light::makeNdkConnector());
    for (;;) {
        const auto discovery = service->getSupportedTypes([](const auto&) {});
        if (discovery.isOk()) break;
        std::fprintf(stderr, "light adapter: AIDL service discovery failed; retrying before HIDL registration\n");
        sleep(1);
    }
    if (service->registerAsService("default") != ::android::OK) return 2;
    ::android::hardware::joinRpcThreadpool();
    return 3;
}
