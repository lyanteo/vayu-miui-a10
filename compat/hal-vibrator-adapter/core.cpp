// SPDX-License-Identifier: Apache-2.0
#include "core.h"

#include <algorithm>
#include <limits>
#include <utility>

namespace vayu::vibrator {
namespace {
CallResult failure(Failure value) { return {value, 0, 0, 0}; }
Reply invalid() { return {Status::BadValue, 0, failure(Failure::IllegalArgument)}; }
Reply unsupported() { return {Status::Unsupported, 0, failure(Failure::Unsupported)}; }
}

bool CallResult::transportFailed() const {
    return failure == Failure::DeadObject || failure == Failure::Transport || failure == Failure::Unavailable;
}

bool mapEffect(Version version, uint32_t input, Effect* effect) {
    // Explicit names and version membership; never cast untrusted Q integers.
    const bool v11 = version == Version::V1_1 || version == Version::V1_2 || version == Version::V1_3;
    const bool v12 = version == Version::V1_2 || version == Version::V1_3;
    if (version != Version::V1_0 && !v11) return false;
#define EFFECT(name, allowed) case static_cast<uint32_t>(Effect::name): if (!(allowed)) return false; *effect = Effect::name; return true
    switch (input) {
        EFFECT(CLICK, true); EFFECT(DOUBLE_CLICK, true); EFFECT(TICK, v11);
        EFFECT(THUD, v12); EFFECT(POP, v12); EFFECT(HEAVY_CLICK, v12);
        EFFECT(RINGTONE_1, v12); EFFECT(RINGTONE_2, v12); EFFECT(RINGTONE_3, v12);
        EFFECT(RINGTONE_4, v12); EFFECT(RINGTONE_5, v12); EFFECT(RINGTONE_6, v12);
        EFFECT(RINGTONE_7, v12); EFFECT(RINGTONE_8, v12); EFFECT(RINGTONE_9, v12);
        EFFECT(RINGTONE_10, v12); EFFECT(RINGTONE_11, v12); EFFECT(RINGTONE_12, v12);
        EFFECT(RINGTONE_13, v12); EFFECT(RINGTONE_14, v12); EFFECT(RINGTONE_15, v12);
        EFFECT(TEXTURE_TICK, version == Version::V1_3);
        default: return false;
    }
#undef EFFECT
}
bool mapStrength(uint32_t input, Strength* strength) {
    switch (input) {
        case 0: *strength = Strength::LIGHT; return true;
        case 1: *strength = Strength::MEDIUM; return true;
        case 2: *strength = Strength::STRONG; return true;
        default: return false;
    }
}
bool mapTimeout(uint32_t input, int32_t* timeout) {
    if (input > static_cast<uint32_t>(std::numeric_limits<int32_t>::max())) return false;
    *timeout = static_cast<int32_t>(input);
    return true;
}
bool mapAmplitude(uint32_t input, float* amplitude) {
    if (input < 1 || input > 255) return false;
    *amplitude = static_cast<float>(input) / 255.0f;
    return true;
}
CallResult decodeStatus(int32_t transport, int32_t exception, int32_t service) {
    // Pinned Binder status values are asserted against the real headers in the
    // Android boundary. Transport takes precedence over an exception payload.
    const Failure kind = transport == -32 ? Failure::DeadObject
        : transport != 0 ? Failure::Transport
        : exception == -7 ? Failure::Unsupported
        : exception == -3 ? Failure::IllegalArgument
        : exception != 0 ? Failure::Service : Failure::None;
    return {kind, transport, exception, service};
}
Status statusOf(const CallResult& call) {
    switch (call.failure) {
        case Failure::None: return Status::Ok;
        case Failure::Unsupported: return Status::Unsupported;
        case Failure::IllegalArgument: return Status::BadValue;
        default: return Status::UnknownError;
    }
}
Reply performReply(const CallResult& call, int64_t lengthMs) {
    if (!call.ok()) return {statusOf(call), 0, call};
    if (lengthMs <= 0 || lengthMs > std::numeric_limits<uint32_t>::max())
        return {Status::UnknownError, 0, {Failure::Service, 0, 0, 0}};
    return {Status::Ok, static_cast<uint32_t>(lengthMs), call};
}

Adapter::Adapter(std::shared_ptr<Connector> connector) : connector_(std::move(connector)) {}
void Adapter::invalidate() {
    backend_.reset();
    capabilities_ = 0;
    effects_.clear();
    external_ = ExternalState::Unknown;
}
CallResult Adapter::ensureSession() {
    if (backend_) {
        if (backend_->alive()) return {};
        // The current request observes failure; only a later request reconnects.
        invalidate();
        return failure(Failure::DeadObject);
    }
    auto candidate = connector_ ? connector_->connect() : nullptr;
    if (!candidate) return failure(Failure::Unavailable);
    if (!candidate->alive()) return failure(Failure::DeadObject);
    int32_t version = 0, capabilities = 0;
    std::string hash;
    std::vector<int32_t> effects;
    auto call = candidate->contract(&version, &hash);
    if (!call.ok()) return call;
    if (version != 1 || hash != ContractHash) return failure(Failure::InvalidContract);
    call = candidate->capabilities(&capabilities);
    if (!call.ok()) return call;
    call = candidate->supportedEffects(&effects);
    if (!call.ok()) return call;
    // Empty is legitimate for a timed-only vibrator. Unknown returned effects
    // remain unexposed; they can never validate an unknown incoming Q enum.
    if (effects.size() > 256) return failure(Failure::InvalidContract);
    std::sort(effects.begin(), effects.end());
    effects.erase(std::unique(effects.begin(), effects.end()), effects.end());
    if (!candidate->alive()) return failure(Failure::DeadObject);
    backend_ = std::move(candidate);
    capabilities_ = capabilities;
    effects_ = std::move(effects);
    return {};
}
CallResult Adapter::preflight() {
    const std::lock_guard<std::mutex> lock(mutex_);
    return ensureSession();
}
Reply Adapter::finish(const CallResult& call) {
    if (call.transportFailed()) invalidate();
    return {statusOf(call), 0, call};
}
Reply Adapter::on(uint32_t timeoutMs) {
    int32_t timeout = 0;
    if (!mapTimeout(timeoutMs, &timeout)) return invalid();
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto call = ensureSession();
    if (!call.ok()) return finish(call);
    return finish(backend_->on(timeout, nullptr));
}
Reply Adapter::off() {
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto call = ensureSession();
    if (!call.ok()) return finish(call);
    return finish(backend_->off());
}
bool Adapter::amplitudeSupported() const {
    // Q 1.3 asks about the current external-control state. At initial lookup or
    // after an uncertain transaction, do not assume an external mode reset.
    if ((capabilities_ & CapExternal) == 0 || external_ == ExternalState::Normal)
        return (capabilities_ & CapAmplitude) != 0;
    if (external_ == ExternalState::Enabled)
        return (capabilities_ & CapExternalAmplitude) != 0;
    // Unknown means either mode may be active. Neither capability alone proves
    // amplitude support in both modes; querying must not change vendor state.
    return (capabilities_ & CapAmplitude) != 0 && (capabilities_ & CapExternalAmplitude) != 0;
}
Support Adapter::supportsAmplitudeControl() {
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto call = ensureSession();
    if (!call.ok()) { finish(call); return {false, call}; }
    return {amplitudeSupported(), {}};
}
Support Adapter::supportsExternalControl() {
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto call = ensureSession();
    if (!call.ok()) { finish(call); return {false, call}; }
    return {(capabilities_ & CapExternal) != 0, {}};
}
Reply Adapter::setAmplitude(uint32_t amplitude) {
    float native = 0;
    if (!mapAmplitude(amplitude, &native)) return invalid();
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto call = ensureSession();
    if (!call.ok()) return finish(call);
    if (!amplitudeSupported()) return unsupported();
    return finish(backend_->amplitude(native));
}
Reply Adapter::setExternalControl(bool enabled) {
    const std::lock_guard<std::mutex> lock(mutex_);
    auto call = ensureSession();
    if (!call.ok()) return finish(call);
    if ((capabilities_ & CapExternal) == 0) return unsupported();
    call = backend_->externalControl(enabled);
    if (call.ok()) external_ = enabled ? ExternalState::Enabled : ExternalState::Normal;
    else external_ = ExternalState::Unknown;
    return finish(call);
}
Reply Adapter::perform(Version version, uint32_t effect, uint32_t strength) {
    Effect nativeEffect = Effect::CLICK;
    Strength nativeStrength = Strength::LIGHT;
    if (!mapEffect(version, effect, &nativeEffect) || !mapStrength(strength, &nativeStrength)) return invalid();
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto call = ensureSession();
    if (!call.ok()) return finish(call);
    if (!std::binary_search(effects_.begin(), effects_.end(), static_cast<int32_t>(nativeEffect))) return unsupported();
    int64_t length = 0;
    const auto result = backend_->perform(nativeEffect, nativeStrength, nullptr, &length);
    if (result.transportFailed()) invalidate();
    return performReply(result, length);
}
}  // namespace vayu::vibrator
