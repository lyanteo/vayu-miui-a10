// SPDX-License-Identifier: Apache-2.0
#include "android.h"
#include <aidl/android/hardware/vibrator/IVibrator.h>
#include <android/binder_manager.h>
#include <android/binder_status.h>
#include <hidl/Status.h>
#include <cstdio>
#include <utility>

namespace vayu::vibrator {
namespace r = ::aidl::android::hardware::vibrator;
namespace {
#define SHARED_EFFECT(q, name, value) \
    static_assert(static_cast<uint32_t>(q::name) == value); \
    static_assert(static_cast<int32_t>(r::Effect::name) == value); \
    static_assert(static_cast<int32_t>(Effect::name) == value)
SHARED_EFFECT(q10::Effect, CLICK, 0);
SHARED_EFFECT(q10::Effect, DOUBLE_CLICK, 1);
SHARED_EFFECT(q11::Effect_1_1, CLICK, 0);
SHARED_EFFECT(q11::Effect_1_1, DOUBLE_CLICK, 1);
SHARED_EFFECT(q11::Effect_1_1, TICK, 2);
#define Q12_EFFECT(name, value) SHARED_EFFECT(q12::Effect, name, value); SHARED_EFFECT(q13::Effect, name, value)
Q12_EFFECT(CLICK, 0); Q12_EFFECT(DOUBLE_CLICK, 1); Q12_EFFECT(TICK, 2);
Q12_EFFECT(THUD, 3); Q12_EFFECT(POP, 4); Q12_EFFECT(HEAVY_CLICK, 5);
Q12_EFFECT(RINGTONE_1, 6); Q12_EFFECT(RINGTONE_2, 7); Q12_EFFECT(RINGTONE_3, 8);
Q12_EFFECT(RINGTONE_4, 9); Q12_EFFECT(RINGTONE_5, 10); Q12_EFFECT(RINGTONE_6, 11);
Q12_EFFECT(RINGTONE_7, 12); Q12_EFFECT(RINGTONE_8, 13); Q12_EFFECT(RINGTONE_9, 14);
Q12_EFFECT(RINGTONE_10, 15); Q12_EFFECT(RINGTONE_11, 16); Q12_EFFECT(RINGTONE_12, 17);
Q12_EFFECT(RINGTONE_13, 18); Q12_EFFECT(RINGTONE_14, 19); Q12_EFFECT(RINGTONE_15, 20);
SHARED_EFFECT(q13::Effect, TEXTURE_TICK, 21);
#undef Q12_EFFECT
#undef SHARED_EFFECT
#define STRENGTH(name, value) \
    static_assert(static_cast<uint32_t>(q10::EffectStrength::name) == value); \
    static_assert(static_cast<int32_t>(r::EffectStrength::name) == value); \
    static_assert(static_cast<int32_t>(Strength::name) == value)
STRENGTH(LIGHT, 0); STRENGTH(MEDIUM, 1); STRENGTH(STRONG, 2);
#undef STRENGTH
static_assert(r::IVibrator::CAP_AMPLITUDE_CONTROL == CapAmplitude);
static_assert(r::IVibrator::CAP_EXTERNAL_CONTROL == CapExternal);
static_assert(r::IVibrator::CAP_EXTERNAL_AMPLITUDE_CONTROL == CapExternalAmplitude);
static_assert(r::IVibrator::version == 1);
static_assert(STATUS_OK == 0 && STATUS_DEAD_OBJECT == -32);
static_assert(EX_NONE == 0 && EX_UNSUPPORTED_OPERATION == -7 && EX_ILLEGAL_ARGUMENT == -3);
static_assert(static_cast<uint32_t>(q10::Status::OK) == static_cast<uint32_t>(Status::Ok));
static_assert(static_cast<uint32_t>(q10::Status::UNKNOWN_ERROR) == static_cast<uint32_t>(Status::UnknownError));
static_assert(static_cast<uint32_t>(q10::Status::BAD_VALUE) == static_cast<uint32_t>(Status::BadValue));
static_assert(static_cast<uint32_t>(q10::Status::UNSUPPORTED_OPERATION) == static_cast<uint32_t>(Status::Unsupported));

CallResult translate(const ndk::ScopedAStatus& status) {
    return decodeStatus(status.getStatus(), status.getExceptionCode(), status.getServiceSpecificError());
}
::android::hardware::Status hidlFailure(const CallResult& call) {
    const int32_t code = call.transport != 0 ? call.transport
        : call.failure == Failure::Unavailable || call.failure == Failure::DeadObject
            ? ::android::DEAD_OBJECT : ::android::UNKNOWN_ERROR;
    return ::android::hardware::Status::fromStatusT(code);
}
::android::hardware::Return<q10::Status> statusReturn(const Reply& reply) {
    if (reply.call.transportFailed()) return hidlFailure(reply.call);
    return static_cast<q10::Status>(reply.status);
}

// All conversions below switch on already validated production-core names.
r::Effect aidlEffect(Effect effect) {
#define NAMED(name) case Effect::name: return r::Effect::name
    switch (effect) {
        NAMED(CLICK); NAMED(DOUBLE_CLICK); NAMED(TICK); NAMED(THUD); NAMED(POP); NAMED(HEAVY_CLICK);
        NAMED(RINGTONE_1); NAMED(RINGTONE_2); NAMED(RINGTONE_3); NAMED(RINGTONE_4); NAMED(RINGTONE_5);
        NAMED(RINGTONE_6); NAMED(RINGTONE_7); NAMED(RINGTONE_8); NAMED(RINGTONE_9); NAMED(RINGTONE_10);
        NAMED(RINGTONE_11); NAMED(RINGTONE_12); NAMED(RINGTONE_13); NAMED(RINGTONE_14); NAMED(RINGTONE_15);
        NAMED(TEXTURE_TICK);
    }
#undef NAMED
    __builtin_trap();
}
r::EffectStrength aidlStrength(Strength strength) {
    switch (strength) {
        case Strength::LIGHT: return r::EffectStrength::LIGHT;
        case Strength::MEDIUM: return r::EffectStrength::MEDIUM;
        case Strength::STRONG: return r::EffectStrength::STRONG;
    }
    __builtin_trap();
}
class NdkBackend final : public Backend {
  public:
    explicit NdkBackend(std::shared_ptr<r::IVibrator> proxy) : proxy_(std::move(proxy)) {}
    bool alive() const override { return AIBinder_isAlive(proxy_->asBinder().get()); }
    CallResult contract(int32_t* version, std::string* hash) override {
        auto call = translate(proxy_->getInterfaceVersion(version));
        return call.ok() ? translate(proxy_->getInterfaceHash(hash)) : call;
    }
    CallResult capabilities(int32_t* bits) override { return translate(proxy_->getCapabilities(bits)); }
    CallResult supportedEffects(std::vector<int32_t>* effects) override {
        std::vector<r::Effect> native;
        auto call = translate(proxy_->getSupportedEffects(&native));
        if (call.ok()) for (const auto effect : native) effects->push_back(static_cast<int32_t>(effect));
        return call;
    }
    CallResult on(int32_t timeoutMs, std::nullptr_t) override { return translate(proxy_->on(timeoutMs, nullptr)); }
    CallResult off() override { return translate(proxy_->off()); }
    CallResult amplitude(float amplitude) override { return translate(proxy_->setAmplitude(amplitude)); }
    CallResult externalControl(bool enabled) override { return translate(proxy_->setExternalControl(enabled)); }
    CallResult perform(Effect effect, Strength strength, std::nullptr_t, int64_t* lengthMs) override {
        int32_t length = 0;
        const auto call = translate(proxy_->perform(aidlEffect(effect), aidlStrength(strength), nullptr, &length));
        if (call.ok()) *lengthMs = length;
        return call;
    }
  private:
    // Strong generated remote proxy across every call. No asynchronous AIDL
    // callback, raw death cookie, borrowed FD or HIDL reply closure is retained.
    std::shared_ptr<r::IVibrator> proxy_;
};
class NdkConnector final : public Connector {
  public:
    std::shared_ptr<Backend> connect() override {
        ndk::SpAIBinder binder(AServiceManager_getService("android.hardware.vibrator.IVibrator/default"));
        if (!binder.get() || !AIBinder_isRemote(binder.get()) || !AIBinder_isAlive(binder.get())) return nullptr;
        auto proxy = r::IVibrator::fromBinder(binder);
        if (!proxy || !proxy->isRemote()) return nullptr;
        return std::make_shared<NdkBackend>(std::move(proxy));
    }
};
}  // namespace

std::shared_ptr<Connector> makeNdkConnector() { return std::make_shared<NdkConnector>(); }
HidlAdapter::HidlAdapter(std::shared_ptr<Connector> connector) : adapter_(std::move(connector)) {}
void HidlAdapter::diagnostic(const CallResult& call) {
    if (call.ok()) return;
    const uint64_t count = errors_.fetch_add(1, std::memory_order_relaxed) + 1;
    if (count == 1 || (count & (count - 1)) == 0)
        std::fprintf(stderr, "vibrator bridge: count=%llu failure=%d transport=%d exception=%d service=%d\n",
            static_cast<unsigned long long>(count), static_cast<int>(call.failure), call.transport, call.exception, call.service);
}
CallResult HidlAdapter::preflight() { const auto call = adapter_.preflight(); diagnostic(call); return call; }
::android::hardware::Return<q10::Status> HidlAdapter::on(uint32_t timeoutMs) {
    const auto reply = adapter_.on(timeoutMs); diagnostic(reply.call); return statusReturn(reply);
}
::android::hardware::Return<q10::Status> HidlAdapter::off() {
    const auto reply = adapter_.off(); diagnostic(reply.call); return statusReturn(reply);
}
::android::hardware::Return<q10::Status> HidlAdapter::setAmplitude(uint8_t amplitude) {
    const auto reply = adapter_.setAmplitude(amplitude); diagnostic(reply.call); return statusReturn(reply);
}
::android::hardware::Return<q10::Status> HidlAdapter::setExternalControl(bool enabled) {
    const auto reply = adapter_.setExternalControl(enabled); diagnostic(reply.call); return statusReturn(reply);
}
::android::hardware::Return<bool> HidlAdapter::supportsAmplitudeControl() {
    const auto support = adapter_.supportsAmplitudeControl(); diagnostic(support.call);
    if (!support.call.ok()) return hidlFailure(support.call);
    return support.supported;
}
::android::hardware::Return<bool> HidlAdapter::supportsExternalControl() {
    const auto support = adapter_.supportsExternalControl(); diagnostic(support.call);
    if (!support.call.ok()) return hidlFailure(support.call);
    return support.supported;
}
template<class Callback>
::android::hardware::Return<void> HidlAdapter::performVersion(Version version, uint32_t effect, uint32_t strength, Callback& callback) {
    const auto reply = adapter_.performAndReply(version, effect, strength, [&](Status status, uint32_t length) {
        callback(static_cast<q10::Status>(status), length);
    });
    diagnostic(reply.call);
    if (reply.call.transportFailed()) return hidlFailure(reply.call);
    return ::android::hardware::Void();
}
::android::hardware::Return<void> HidlAdapter::perform(q10::Effect effect, q10::EffectStrength strength, perform_cb callback) {
    return performVersion(Version::V1_0, static_cast<uint32_t>(effect), static_cast<uint32_t>(strength), callback);
}
::android::hardware::Return<void> HidlAdapter::perform_1_1(q11::Effect_1_1 effect, q10::EffectStrength strength, perform_1_1_cb callback) {
    return performVersion(Version::V1_1, static_cast<uint32_t>(effect), static_cast<uint32_t>(strength), callback);
}
::android::hardware::Return<void> HidlAdapter::perform_1_2(q12::Effect effect, q10::EffectStrength strength, perform_1_2_cb callback) {
    return performVersion(Version::V1_2, static_cast<uint32_t>(effect), static_cast<uint32_t>(strength), callback);
}
::android::hardware::Return<void> HidlAdapter::perform_1_3(q13::Effect effect, q10::EffectStrength strength, perform_1_3_cb callback) {
    return performVersion(Version::V1_3, static_cast<uint32_t>(effect), static_cast<uint32_t>(strength), callback);
}
}  // namespace vayu::vibrator
