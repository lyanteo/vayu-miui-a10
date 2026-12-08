// SPDX-License-Identifier: Apache-2.0
// Offline source candidate. The diagnostic workflow never executes this file.
#include "android.h"
#include <binder/ProcessState.h>
#include <hidl/HidlTransportSupport.h>
#include <cstdio>
#include <cstring>
#include <unistd.h>

int main() {
    // This is the real R Binder client library, not a descriptor alias. The
    // selected library and all transitive imports require their own ELF audit.
    auto process = ::android::ProcessState::initWithDriver("/dev/vndbinder");
    if (!process || std::strcmp(process->getDriverName().c_str(), "/dev/vndbinder") != 0) return 1;
    ::android::hardware::configureRpcThreadpool(4, true);
    ::android::sp<vayu::vibrator::HidlAdapter> service =
        new vayu::vibrator::HidlAdapter(vayu::vibrator::makeNdkConnector());
    uint64_t attempts = 0;
    while (!service->preflight().ok()) {
        if (++attempts == 1 || (attempts & (attempts - 1)) == 0)
            std::fprintf(stderr, "vibrator bridge: waiting for remote AIDL V1 preflight; attempts=%llu\n",
                static_cast<unsigned long long>(attempts));
        sleep(1);
    }
    if (service->registerAsService("default") != ::android::OK) return 2;
    ::android::hardware::joinRpcThreadpool();
    return 3;
}
