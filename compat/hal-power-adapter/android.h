// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "core.h"
#include <android/hardware/power/1.3/IPower.h>

namespace vayu::power {
std::shared_ptr<Connector> makeNdkConnector();
class HidlAdapter final : public ::android::hardware::power::V1_3::IPower {
  public:
    explicit HidlAdapter(std::shared_ptr<Connector> connector);
    CallResult preflight();
    ::android::hardware::Return<void> setInteractive(bool interactive) override;
    ::android::hardware::Return<void> setFeature(
            ::android::hardware::power::V1_0::Feature feature, bool enabled) override;
    ::android::hardware::Return<void> powerHint(
            ::android::hardware::power::V1_0::PowerHint hint, int32_t data) override;
    ::android::hardware::Return<void> powerHintAsync(
            ::android::hardware::power::V1_0::PowerHint hint, int32_t data) override;
    ::android::hardware::Return<void> powerHintAsync_1_2(
            ::android::hardware::power::V1_2::PowerHint hint, int32_t data) override;
    ::android::hardware::Return<void> powerHintAsync_1_3(
            ::android::hardware::power::V1_3::PowerHint hint, int32_t data) override;
    ::android::hardware::Return<void> getPlatformLowPowerStats(getPlatformLowPowerStats_cb callback) override;
    ::android::hardware::Return<void> getSubsystemLowPowerStats(getSubsystemLowPowerStats_cb callback) override;
  private:
    ::android::hardware::Return<void> finish(const Outcome& outcome);
    Adapter adapter_;
    std::mutex logMutex_;
    // Each diagnostic channel has a fixed-size bounded logging counter.
    std::array<uint64_t, 16> logOccurrences_{};
};
}  // namespace vayu::power
