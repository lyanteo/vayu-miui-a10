// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>

namespace vayu::power {

// Numbers mirror the pinned contracts. Conversion to platform enums is named
// in android.cpp; arbitrary Q integers never become AIDL enum values.
enum class Hint : uint32_t {
    Vsync = 1, Interaction = 2, VideoEncode = 3, VideoDecode = 4,
    LowPower = 5, SustainedPerformance = 6, VrMode = 7, Launch = 8,
    AudioStreaming = 9, AudioLowLatency = 10, CameraLaunch = 11,
    CameraStreaming = 12, CameraShot = 13, ExpensiveRendering = 14,
};
enum class Entry { PowerHint10, PowerHintAsync11, PowerHintAsync12, PowerHintAsync13 };
enum class Mode : int32_t {
    DoubleTapToWake = 0, LowPower = 1, SustainedPerformance = 2, Vr = 4,
    Launch = 5, ExpensiveRendering = 6, Interactive = 7, AudioStreamingLowLatency = 10,
};
enum class Boost : int32_t { Interaction = 0, CameraLaunch = 4, CameraShot = 5 };
inline constexpr std::array<Mode, 8> mappedModes = {
    Mode::DoubleTapToWake, Mode::LowPower, Mode::SustainedPerformance, Mode::Vr,
    Mode::Launch, Mode::ExpensiveRendering, Mode::Interactive, Mode::AudioStreamingLowLatency,
};
inline constexpr std::array<Boost, 3> mappedBoosts = {
    Boost::Interaction, Boost::CameraLaunch, Boost::CameraShot,
};
inline constexpr const char* interfaceHash = "d5bbe80a8c4df49931e8453f3138820e82dc525c";
inline constexpr uint32_t doubleTapFeature = 1;

enum class Failure { None, Unavailable, DeadObject, Transport, Unsupported, IllegalArgument, Service, Contract };
struct CallResult {
    Failure failure = Failure::None;
    int32_t transport = 0;
    int32_t exception = 0;
    int32_t service = 0;
    bool ok() const { return failure == Failure::None; }
};
// NDK exception and transport are separate channels. These constants are
// compile-time checked against official binder_status.h by android.cpp.
CallResult decodeStatus(int32_t transport, int32_t exception, int32_t service);
bool invalidates(const CallResult& result);
enum class Kind { Ignore, Mode, Boost };
enum class Ignore { None, UnknownForVersion, NoEquivalent, NegativeInteraction, Unsupported };
struct Action {
    Kind kind = Kind::Ignore;
    Mode mode = Mode::Interactive;
    Boost boost = Boost::Interaction;
    bool enabled = false;
    int32_t durationMs = 0;
    Ignore ignored = Ignore::UnknownForVersion;
};
Action translateHint(Entry entry, uint32_t hint, int32_t data);
Action translateInteractive(bool interactive);
Action translateFeature(uint32_t feature, bool enabled);
bool oneway(Entry entry);

class Backend {
  public:
    virtual ~Backend() = default;
    virtual bool alive() const = 0;
    // Verifies stable AIDL version 1 and its exact frozen hash, not just lookup.
    virtual CallResult contract() = 0;
    virtual CallResult isModeSupported(Mode mode, bool* supported) = 0;
    virtual CallResult isBoostSupported(Boost boost, bool* supported) = 0;
    virtual CallResult setMode(Mode mode, bool enabled) = 0;
    virtual CallResult setBoost(Boost boost, int32_t durationMs) = 0;
};
class Connector {
  public:
    virtual ~Connector() = default;
    virtual std::shared_ptr<Backend> connect() = 0;
};
struct Outcome {
    Action action;
    CallResult result;
    bool dispatched = false; // AIDL oneway accepted, never hardware completion.
    bool callerCanObserveFailure = true;
};
// Zero means no HIDL response failure. AIDL oneway acceptance and HIDL
// oneway's absent response channel remain distinct in Outcome diagnostics.
int32_t hidlFailureStatus(const Outcome& outcome);
class Adapter {
  public:
    explicit Adapter(std::shared_ptr<Connector> connector);
    CallResult preflight();
    Outcome setInteractive(bool interactive);
    Outcome setFeature(uint32_t feature, bool enabled);
    Outcome powerHint(uint32_t hint, int32_t data);
    Outcome powerHintAsync(uint32_t hint, int32_t data);
    Outcome powerHintAsync_1_2(uint32_t hint, int32_t data);
    Outcome powerHintAsync_1_3(uint32_t hint, int32_t data);

  private:
    CallResult ensureLocked();
    void invalidateLocked();
    Outcome dispatch(Action action, bool async);
    std::shared_ptr<Connector> connector_;
    std::shared_ptr<Backend> backend_;
    std::array<bool, mappedModes.size()> modes_{};
    std::array<bool, mappedBoosts.size()> boosts_{};
    std::mutex mutex_;
};

enum class StatsKind { Platform, Subsystem };
enum class StatsStatus { Success = 0 };
// Shared callback lifetime control: no stored callback, counters or invented
// sleep states. The wrapper constructs an empty official HIDL vector.
template <typename Callback>
void emptyStats(StatsKind kind, Callback&& callback) {
    callback(kind, std::size_t{0}, StatsStatus::Success);
}

// Bounded logarithmic logging (first four, then powers of two), used while
// holding the wrapper's log mutex. Saturation cannot restart a logging flood.
bool shouldLog(uint64_t* occurrences);
}  // namespace vayu::power
