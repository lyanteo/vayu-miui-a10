// SPDX-License-Identifier: Apache-2.0
#include "core.h"
#include <limits>
#include <utility>

namespace vayu::power {
namespace {
Action modeAction(Mode mode, bool enabled) {
    Action result;
    result.kind = Kind::Mode;
    result.mode = mode;
    result.enabled = enabled;
    result.ignored = Ignore::None;
    return result;
}
Action boostAction(Boost boost, int32_t durationMs) {
    Action result;
    result.kind = Kind::Boost;
    result.boost = boost;
    result.durationMs = durationMs;
    result.ignored = Ignore::None;
    return result;
}
Action ignoreAction(Ignore reason) { Action result; result.ignored = reason; return result; }
}  // namespace

CallResult decodeStatus(int32_t transport, int32_t exception, int32_t service) {
    const Failure failure = transport == -32 ? Failure::DeadObject
            : transport != 0 || exception == -129 ? Failure::Transport
            : exception == -7 ? Failure::Unsupported
            : exception == -3 ? Failure::IllegalArgument
            : exception != 0 ? Failure::Service : Failure::None;
    return {failure, transport, exception, service};
}
bool invalidates(const CallResult& result) {
    return result.failure == Failure::DeadObject || result.failure == Failure::Transport
            || result.failure == Failure::Unavailable || result.failure == Failure::Contract;
}
int32_t hidlFailureStatus(const Outcome& outcome) {
    if (outcome.result.ok() || !outcome.callerCanObserveFailure) return 0;
    if (outcome.result.transport != 0) return outcome.result.transport;
    return outcome.result.failure == Failure::Unavailable ? -32 : std::numeric_limits<int32_t>::min() + 2;
}
bool oneway(Entry entry) { return entry != Entry::PowerHint10; }
Action translateHint(Entry entry, uint32_t raw, int32_t data) {
    // Reject values introduced by later contracts before interpreting a hint.
    switch (entry) {
        case Entry::PowerHint10:
        case Entry::PowerHintAsync11:
            if (raw > 8) return ignoreAction(Ignore::UnknownForVersion);
            break;
        case Entry::PowerHintAsync12:
            if (raw > 13) return ignoreAction(Ignore::UnknownForVersion);
            break;
        case Entry::PowerHintAsync13: break;
        default: return ignoreAction(Ignore::UnknownForVersion);
    }
    // Named cases, never an ordinal cast to the AIDL enum.
    switch (raw) {
        case uint32_t(Hint::Interaction):
            return data < 0 ? ignoreAction(Ignore::NegativeInteraction)
                            : boostAction(Boost::Interaction, data);
        case uint32_t(Hint::LowPower): return modeAction(Mode::LowPower, data != 0);
        case uint32_t(Hint::SustainedPerformance): return modeAction(Mode::SustainedPerformance, data != 0);
        case uint32_t(Hint::VrMode): return modeAction(Mode::Vr, data != 0);
        case uint32_t(Hint::Launch): return modeAction(Mode::Launch, data != 0);
        case uint32_t(Hint::AudioLowLatency): return modeAction(Mode::AudioStreamingLowLatency, data != 0);
        // Q has start/end state. R defines zero as unknown duration, negative
        // as cancellation. A negative Q camera state is still nonzero/start.
        case uint32_t(Hint::CameraLaunch): return boostAction(Boost::CameraLaunch, data != 0 ? 0 : -1);
        case uint32_t(Hint::CameraShot): return boostAction(Boost::CameraShot, data != 0 ? 0 : -1);
        case uint32_t(Hint::ExpensiveRendering): return modeAction(Mode::ExpensiveRendering, data != 0);
        case uint32_t(Hint::Vsync):
        case uint32_t(Hint::VideoEncode):
        case uint32_t(Hint::VideoDecode):
        case uint32_t(Hint::AudioStreaming):
        case uint32_t(Hint::CameraStreaming): return ignoreAction(Ignore::NoEquivalent);
        default: return ignoreAction(Ignore::UnknownForVersion);
    }
}
Action translateInteractive(bool interactive) { return modeAction(Mode::Interactive, interactive); }
Action translateFeature(uint32_t feature, bool enabled) {
    return feature == doubleTapFeature ? modeAction(Mode::DoubleTapToWake, enabled)
                                      : ignoreAction(Ignore::UnknownForVersion);
}

Adapter::Adapter(std::shared_ptr<Connector> connector) : connector_(std::move(connector)) {}
void Adapter::invalidateLocked() { backend_.reset(); modes_.fill(false); boosts_.fill(false); }
CallResult Adapter::ensureLocked() {
    if (backend_) {
        if (backend_->alive()) return {};
        // This call observes death. Do not reconnect/replay within it.
        invalidateLocked();
        return {Failure::DeadObject, -32};
    }
    const auto remote = connector_ ? connector_->connect() : nullptr;
    if (!remote) return {Failure::Unavailable};
    if (!remote->alive()) return {Failure::DeadObject, -32};
    auto result = remote->contract();
    if (!result.ok()) return result;
    std::array<bool, mappedModes.size()> modes{};
    std::array<bool, mappedBoosts.size()> boosts{};
    for (std::size_t i = 0; i < mappedModes.size(); ++i) {
        result = remote->isModeSupported(mappedModes[i], &modes[i]);
        if (!result.ok()) return result; // Failed query is not false support.
    }
    for (std::size_t i = 0; i < mappedBoosts.size(); ++i) {
        result = remote->isBoostSupported(mappedBoosts[i], &boosts[i]);
        if (!result.ok()) return result;
    }
    if (!remote->alive()) return {Failure::DeadObject, -32};
    backend_ = remote;
    modes_ = modes;
    boosts_ = boosts;
    return {};
}
CallResult Adapter::preflight() { std::lock_guard<std::mutex> lock(mutex_); return ensureLocked(); }
Outcome Adapter::dispatch(Action action, bool async) {
    Outcome outcome{action, {}, false, !async};
    if (action.kind == Kind::Ignore) return outcome;
    std::lock_guard<std::mutex> lock(mutex_);
    outcome.result = ensureLocked();
    if (!outcome.result.ok()) return outcome;
    bool supported = false;
    if (action.kind == Kind::Mode) {
        for (std::size_t i = 0; i < mappedModes.size(); ++i) if (action.mode == mappedModes[i]) supported = modes_[i];
    } else {
        for (std::size_t i = 0; i < mappedBoosts.size(); ++i) if (action.boost == mappedBoosts[i]) supported = boosts_[i];
    }
    if (!supported) { outcome.action.ignored = Ignore::Unsupported; return outcome; }
    // One attempt under a strong proxy. A failed/possibly-applied side effect
    // is never replayed, even when its transport reports DEAD_OBJECT.
    const auto remote = backend_;
    outcome.result = action.kind == Kind::Mode ? remote->setMode(action.mode, action.enabled)
                                               : remote->setBoost(action.boost, action.durationMs);
    outcome.dispatched = outcome.result.ok();
    if (invalidates(outcome.result)) invalidateLocked();
    return outcome;
}
Outcome Adapter::setInteractive(bool interactive) { return dispatch(translateInteractive(interactive), false); }
Outcome Adapter::setFeature(uint32_t feature, bool enabled) { return dispatch(translateFeature(feature, enabled), false); }
Outcome Adapter::powerHint(uint32_t hint, int32_t data) { return dispatch(translateHint(Entry::PowerHint10, hint, data), false); }
Outcome Adapter::powerHintAsync(uint32_t hint, int32_t data) { return dispatch(translateHint(Entry::PowerHintAsync11, hint, data), true); }
Outcome Adapter::powerHintAsync_1_2(uint32_t hint, int32_t data) { return dispatch(translateHint(Entry::PowerHintAsync12, hint, data), true); }
Outcome Adapter::powerHintAsync_1_3(uint32_t hint, int32_t data) { return dispatch(translateHint(Entry::PowerHintAsync13, hint, data), true); }
bool shouldLog(uint64_t* occurrences) {
    if (*occurrences == std::numeric_limits<uint64_t>::max()) return false;
    const auto value = ++*occurrences;
    return value <= 4 || (value & (value - 1)) == 0;
}
}  // namespace vayu::power
