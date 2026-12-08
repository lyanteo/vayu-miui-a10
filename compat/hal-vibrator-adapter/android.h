// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "core.h"
#include <android/hardware/vibrator/1.3/IVibrator.h>
#include <atomic>

namespace vayu::vibrator {
namespace q10 = ::android::hardware::vibrator::V1_0;
namespace q11 = ::android::hardware::vibrator::V1_1;
namespace q12 = ::android::hardware::vibrator::V1_2;
namespace q13 = ::android::hardware::vibrator::V1_3;
std::shared_ptr<Connector> makeNdkConnector();

class HidlAdapter final : public q13::IVibrator {
  public:
    explicit HidlAdapter(std::shared_ptr<Connector> connector);
    CallResult preflight();
    ::android::hardware::Return<q10::Status> on(uint32_t timeoutMs) override;
    ::android::hardware::Return<q10::Status> off() override;
    ::android::hardware::Return<bool> supportsAmplitudeControl() override;
    ::android::hardware::Return<q10::Status> setAmplitude(uint8_t amplitude) override;
    ::android::hardware::Return<void> perform(q10::Effect effect, q10::EffectStrength strength, perform_cb callback) override;
    ::android::hardware::Return<void> perform_1_1(q11::Effect_1_1 effect, q10::EffectStrength strength, perform_1_1_cb callback) override;
    ::android::hardware::Return<void> perform_1_2(q12::Effect effect, q10::EffectStrength strength, perform_1_2_cb callback) override;
    ::android::hardware::Return<void> perform_1_3(q13::Effect effect, q10::EffectStrength strength, perform_1_3_cb callback) override;
    ::android::hardware::Return<bool> supportsExternalControl() override;
    ::android::hardware::Return<q10::Status> setExternalControl(bool enabled) override;
  private:
    void diagnostic(const CallResult& call);
    template<class Callback>
    ::android::hardware::Return<void> performVersion(Version version, uint32_t effect, uint32_t strength, Callback& callback);
    Adapter adapter_;
    std::atomic<uint64_t> errors_{0};
};
}  // namespace vayu::vibrator
