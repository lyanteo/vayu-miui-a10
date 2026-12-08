// SPDX-License-Identifier: Apache-2.0
#include "android.h"
#include <aidl/android/hardware/power/IPower.h>
#include <android/binder_manager.h>
#include <android/binder_status.h>
#include <hidl/Status.h>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <utility>

namespace vayu::power {
namespace h10 = ::android::hardware::power::V1_0;
namespace h12 = ::android::hardware::power::V1_2;
namespace h13 = ::android::hardware::power::V1_3;
namespace aidl = ::aidl::android::hardware::power;
namespace {
static_assert(STATUS_DEAD_OBJECT == -32 && STATUS_OK == 0);
static_assert(EX_TRANSACTION_FAILED == -129 && EX_UNSUPPORTED_OPERATION == -7 && EX_ILLEGAL_ARGUMENT == -3);
static_assert(::android::DEAD_OBJECT == -32 && ::android::FAILED_TRANSACTION == INT32_MIN + 2);
static_assert(aidl::IPower::version == 1);
#define CHECK_HINT(version, core, name) \
    static_assert(uint32_t(Hint::core) == uint32_t(version::PowerHint::name))
CHECK_HINT(h10, Vsync, VSYNC);
CHECK_HINT(h10, Interaction, INTERACTION);
CHECK_HINT(h10, VideoEncode, VIDEO_ENCODE);
CHECK_HINT(h10, VideoDecode, VIDEO_DECODE);
CHECK_HINT(h10, LowPower, LOW_POWER);
CHECK_HINT(h10, SustainedPerformance, SUSTAINED_PERFORMANCE);
CHECK_HINT(h10, VrMode, VR_MODE);
CHECK_HINT(h10, Launch, LAUNCH);
CHECK_HINT(h12, AudioStreaming, AUDIO_STREAMING);
CHECK_HINT(h12, AudioLowLatency, AUDIO_LOW_LATENCY);
CHECK_HINT(h12, CameraLaunch, CAMERA_LAUNCH);
CHECK_HINT(h12, CameraStreaming, CAMERA_STREAMING);
CHECK_HINT(h12, CameraShot, CAMERA_SHOT);
CHECK_HINT(h13, ExpensiveRendering, EXPENSIVE_RENDERING);
#undef CHECK_HINT
static_assert(doubleTapFeature == uint32_t(h10::Feature::POWER_FEATURE_DOUBLE_TAP_TO_WAKE));
#define MODE_CASE(core, native) \
    case Mode::core: return aidl::Mode::native
aidl::Mode nativeMode(Mode mode) {
    switch (mode) {
        MODE_CASE(DoubleTapToWake, DOUBLE_TAP_TO_WAKE);
        MODE_CASE(LowPower, LOW_POWER);
        MODE_CASE(SustainedPerformance, SUSTAINED_PERFORMANCE);
        MODE_CASE(Vr, VR);
        MODE_CASE(Launch, LAUNCH);
        MODE_CASE(ExpensiveRendering, EXPENSIVE_RENDERING);
        MODE_CASE(Interactive, INTERACTIVE);
        MODE_CASE(AudioStreamingLowLatency, AUDIO_STREAMING_LOW_LATENCY);
    }
    std::abort();
}
#undef MODE_CASE
#define CHECK_MODE(core, native) static_assert(int32_t(Mode::core) == int32_t(aidl::Mode::native))
CHECK_MODE(DoubleTapToWake, DOUBLE_TAP_TO_WAKE);
CHECK_MODE(LowPower, LOW_POWER);
CHECK_MODE(SustainedPerformance, SUSTAINED_PERFORMANCE);
CHECK_MODE(Vr, VR);
CHECK_MODE(Launch, LAUNCH);
CHECK_MODE(ExpensiveRendering, EXPENSIVE_RENDERING);
CHECK_MODE(Interactive, INTERACTIVE);
CHECK_MODE(AudioStreamingLowLatency, AUDIO_STREAMING_LOW_LATENCY);
#undef CHECK_MODE
aidl::Boost nativeBoost(Boost boost) {
    switch (boost) {
        case Boost::Interaction: return aidl::Boost::INTERACTION;
        case Boost::CameraLaunch: return aidl::Boost::CAMERA_LAUNCH;
        case Boost::CameraShot: return aidl::Boost::CAMERA_SHOT;
    }
    std::abort();
}
static_assert(int32_t(Boost::Interaction) == int32_t(aidl::Boost::INTERACTION));
static_assert(int32_t(Boost::CameraLaunch) == int32_t(aidl::Boost::CAMERA_LAUNCH));
static_assert(int32_t(Boost::CameraShot) == int32_t(aidl::Boost::CAMERA_SHOT));
CallResult translate(const ndk::ScopedAStatus& status) {
    return decodeStatus(status.getStatus(), status.getExceptionCode(), status.getServiceSpecificError());
}
class NdkBackend final : public Backend {
  public:
    explicit NdkBackend(std::shared_ptr<aidl::IPower> proxy) : proxy_(std::move(proxy)) {}
    bool alive() const override { return AIBinder_isAlive(proxy_->asBinder().get()); }
    CallResult contract() override {
        int32_t version = 0;
        std::string hash;
        auto result = translate(proxy_->getInterfaceVersion(&version));
        if (!result.ok()) return result;
        result = translate(proxy_->getInterfaceHash(&hash));
        if (!result.ok()) return result;
        return version == 1 && hash == interfaceHash ? CallResult{} : CallResult{Failure::Contract};
    }
    CallResult isModeSupported(Mode mode, bool* supported) override { return translate(proxy_->isModeSupported(nativeMode(mode), supported)); }
    CallResult isBoostSupported(Boost boost, bool* supported) override { return translate(proxy_->isBoostSupported(nativeBoost(boost), supported)); }
    CallResult setMode(Mode mode, bool enabled) override { return translate(proxy_->setMode(nativeMode(mode), enabled)); }
    CallResult setBoost(Boost boost, int32_t durationMs) override { return translate(proxy_->setBoost(nativeBoost(boost), durationMs)); }
  private:
    // Lazy death detection avoids raw death-cookie lifetime races. The core
    // serializes calls, clears support on death, and reconnects next request.
    std::shared_ptr<aidl::IPower> proxy_;
};
class NdkConnector final : public Connector {
  public:
    std::shared_ptr<Backend> connect() override {
        ndk::SpAIBinder binder(AServiceManager_getService("android.hardware.power.IPower/default"));
        if (!binder.get() || !AIBinder_isRemote(binder.get())) return nullptr;
        auto proxy = aidl::IPower::fromBinder(binder);
        if (!proxy || !proxy->isRemote()) return nullptr;
        return std::make_shared<NdkBackend>(std::move(proxy));
    }
};
}  // namespace
std::shared_ptr<Connector> makeNdkConnector() { return std::make_shared<NdkConnector>(); }
HidlAdapter::HidlAdapter(std::shared_ptr<Connector> connector) : adapter_(std::move(connector)) {}
CallResult HidlAdapter::preflight() { return adapter_.preflight(); }
::android::hardware::Return<void> HidlAdapter::finish(const Outcome& outcome) {
    if (!outcome.result.ok() || outcome.action.ignored != Ignore::None) {
        std::lock_guard<std::mutex> lock(logMutex_);
        const auto index = !outcome.result.ok() ? std::size_t(outcome.result.failure)
                : std::size_t{9} + std::size_t(outcome.action.ignored);
        if (shouldLog(&logOccurrences_[index])) std::fprintf(stderr,
                "power adapter: failure=%d transport=%d exception=%d service=%d ignored=%d oneway=%d dispatched=%d (dispatch is not hardware completion)\n",
                int(outcome.result.failure), outcome.result.transport, outcome.result.exception,
                outcome.result.service, int(outcome.action.ignored), !outcome.callerCanObserveFailure, outcome.dispatched);
    }
    const auto status = hidlFailureStatus(outcome);
    if (status != 0) return ::android::hardware::Status::fromStatusT(status);
    // HIDL oneway has no response channel. AIDL oneway OK only accepted dispatch.
    return ::android::hardware::Void();
}
::android::hardware::Return<void> HidlAdapter::setInteractive(bool value) { return finish(adapter_.setInteractive(value)); }
::android::hardware::Return<void> HidlAdapter::setFeature(h10::Feature feature, bool value) { return finish(adapter_.setFeature(uint32_t(feature), value)); }
::android::hardware::Return<void> HidlAdapter::powerHint(h10::PowerHint hint, int32_t data) { return finish(adapter_.powerHint(uint32_t(hint), data)); }
::android::hardware::Return<void> HidlAdapter::powerHintAsync(h10::PowerHint hint, int32_t data) { return finish(adapter_.powerHintAsync(uint32_t(hint), data)); }
::android::hardware::Return<void> HidlAdapter::powerHintAsync_1_2(h12::PowerHint hint, int32_t data) { return finish(adapter_.powerHintAsync_1_2(uint32_t(hint), data)); }
::android::hardware::Return<void> HidlAdapter::powerHintAsync_1_3(h13::PowerHint hint, int32_t data) { return finish(adapter_.powerHintAsync_1_3(uint32_t(hint), data)); }
::android::hardware::Return<void> HidlAdapter::getPlatformLowPowerStats(getPlatformLowPowerStats_cb callback) {
    emptyStats(StatsKind::Platform, [&](StatsKind, std::size_t, StatsStatus) {
        const ::android::hardware::hidl_vec<h10::PowerStatePlatformSleepState> states;
        callback(states, h10::Status::SUCCESS);
    });
    return ::android::hardware::Void();
}
::android::hardware::Return<void> HidlAdapter::getSubsystemLowPowerStats(getSubsystemLowPowerStats_cb callback) {
    emptyStats(StatsKind::Subsystem, [&](StatsKind, std::size_t, StatsStatus) {
        const ::android::hardware::hidl_vec<::android::hardware::power::V1_1::PowerStateSubsystem> states;
        callback(states, h10::Status::SUCCESS);
    });
    return ::android::hardware::Void();
}
}  // namespace vayu::power
