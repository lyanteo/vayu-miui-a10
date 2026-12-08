// SPDX-License-Identifier: Apache-2.0
// Compiled/executed only on GitHub's Linux host. No Android or Binder APIs.
#include "../compat/hal-power-adapter/core.h"
#include <cstdlib>
#include <iostream>
#include <limits>
#include <utility>
#include <vector>

using namespace vayu::power;
namespace {
std::size_t checks = 0;
void check(bool value, int line) {
    ++checks;
    if (!value) { std::cerr << "control failed at line " << line << '\n'; std::exit(1); }
}
#define REQUIRE(...) check((__VA_ARGS__), __LINE__)
struct FakeBackend final : Backend {
    bool live = true;
    bool allSupported = true;
    int contracts = 0;
    int queries = 0;
    int failQuery = 0;
    int dieAfterQuery = 0;
    CallResult contractResult;
    CallResult queryResult{Failure::Transport, -5};
    CallResult sideEffectResult;
    std::vector<Mode> modeQueries;
    std::vector<Boost> boostQueries;
    std::vector<std::pair<Mode, bool>> modes;
    std::vector<std::pair<Boost, int32_t>> boosts;
    bool alive() const override { return live; }
    CallResult contract() override { ++contracts; return contractResult; }
    CallResult isModeSupported(Mode mode, bool* supported) override {
        modeQueries.push_back(mode); *supported = allSupported;
        ++queries; if (queries == dieAfterQuery) live = false;
        return queries == failQuery ? queryResult : CallResult{};
    }
    CallResult isBoostSupported(Boost boost, bool* supported) override {
        boostQueries.push_back(boost); *supported = allSupported;
        ++queries; if (queries == dieAfterQuery) live = false;
        return queries == failQuery ? queryResult : CallResult{};
    }
    CallResult setMode(Mode mode, bool enabled) override {
        modes.emplace_back(mode, enabled); return sideEffectResult;
    }
    CallResult setBoost(Boost boost, int32_t duration) override {
        boosts.emplace_back(boost, duration); return sideEffectResult;
    }
};
struct FakeConnector final : Connector {
    std::vector<std::shared_ptr<Backend>> remotes;
    std::size_t connections = 0;
    std::shared_ptr<Backend> connect() override {
        const auto index = connections++;
        return index < remotes.size() ? remotes[index] : nullptr;
    }
};
auto connectTo(std::initializer_list<std::shared_ptr<Backend>> remotes) {
    auto connector = std::make_shared<FakeConnector>(); connector->remotes = remotes; return connector;
}
void translation() {
    const std::array<Entry, 4> entries = {Entry::PowerHint10, Entry::PowerHintAsync11, Entry::PowerHintAsync12, Entry::PowerHintAsync13};
    const std::array<std::pair<Hint, Mode>, 4> modes = {{{Hint::LowPower, Mode::LowPower},
        {Hint::SustainedPerformance, Mode::SustainedPerformance}, {Hint::VrMode, Mode::Vr}, {Hint::Launch, Mode::Launch}}};
    for (auto entry : entries) {
        REQUIRE(oneway(entry) == (entry != Entry::PowerHint10));
        for (const auto& [hint, mode] : modes) for (int32_t data : {0, 1, -1, INT32_MIN, INT32_MAX}) {
            const auto action = translateHint(entry, uint32_t(hint), data);
            REQUIRE(action.kind == Kind::Mode && action.mode == mode && action.enabled == (data != 0));
        }
        for (int32_t duration : {0, 1, INT32_MAX}) {
            const auto action = translateHint(entry, uint32_t(Hint::Interaction), duration);
            REQUIRE(action.kind == Kind::Boost && action.boost == Boost::Interaction && action.durationMs == duration);
        }
        for (int32_t duration : {-1, INT32_MIN}) REQUIRE(translateHint(entry, uint32_t(Hint::Interaction), duration).ignored == Ignore::NegativeInteraction);
        for (Hint hint : {Hint::Vsync, Hint::VideoEncode, Hint::VideoDecode}) REQUIRE(translateHint(entry, uint32_t(hint), 1).ignored == Ignore::NoEquivalent);
        for (uint32_t raw : {0u, 15u, 0xffffffffu}) REQUIRE(translateHint(entry, raw, 1).ignored == Ignore::UnknownForVersion);
        for (uint32_t raw = 9; raw <= 14; ++raw) {
            if (entry == Entry::PowerHint10 || entry == Entry::PowerHintAsync11 || (entry == Entry::PowerHintAsync12 && raw == 14)) {
                REQUIRE(translateHint(entry, raw, 1).ignored == Ignore::UnknownForVersion);
            }
        }
    }
    for (auto entry : {Entry::PowerHintAsync12, Entry::PowerHintAsync13}) {
        for (int32_t data : {0, 1, -1, INT32_MIN, INT32_MAX}) {
            const auto audio = translateHint(entry, uint32_t(Hint::AudioLowLatency), data);
            REQUIRE(audio.kind == Kind::Mode && audio.mode == Mode::AudioStreamingLowLatency && audio.enabled == (data != 0));
            for (const auto& [hint, boost] : {std::pair{Hint::CameraLaunch, Boost::CameraLaunch}, std::pair{Hint::CameraShot, Boost::CameraShot}}) {
                const auto action = translateHint(entry, uint32_t(hint), data);
                REQUIRE(action.kind == Kind::Boost && action.boost == boost && action.durationMs == (data != 0 ? 0 : -1));
            }
        }
        for (Hint hint : {Hint::AudioStreaming, Hint::CameraStreaming}) REQUIRE(translateHint(entry, uint32_t(hint), 1).ignored == Ignore::NoEquivalent);
    }
    for (int32_t data : {0, 1, -1}) {
        const auto action = translateHint(Entry::PowerHintAsync13, uint32_t(Hint::ExpensiveRendering), data);
        REQUIRE(action.kind == Kind::Mode && action.mode == Mode::ExpensiveRendering && action.enabled == (data != 0));
    }
    for (bool enabled : {false, true}) {
        REQUIRE(translateInteractive(enabled).mode == Mode::Interactive && translateInteractive(enabled).enabled == enabled);
        REQUIRE(translateFeature(1, enabled).mode == Mode::DoubleTapToWake && translateFeature(1, enabled).enabled == enabled);
        for (uint32_t raw : {0u, 2u, 0xffffffffu}) REQUIRE(translateFeature(raw, enabled).kind == Kind::Ignore);
    }
}
void cachedCalls() {
    auto backend = std::make_shared<FakeBackend>(); auto connector = connectTo({backend}); Adapter adapter(connector);
    REQUIRE(adapter.preflight().ok());
    REQUIRE(backend->contracts == 1 && backend->queries == 11 && connector->connections == 1);
    REQUIRE(backend->modeQueries == std::vector<Mode>(mappedModes.begin(), mappedModes.end()));
    REQUIRE(backend->boostQueries == std::vector<Boost>(mappedBoosts.begin(), mappedBoosts.end()));
    REQUIRE(adapter.setInteractive(false).dispatched);
    REQUIRE(adapter.setFeature(1, true).dispatched);
    REQUIRE(adapter.powerHint(uint32_t(Hint::LowPower), 1).dispatched);
    REQUIRE(adapter.powerHintAsync(uint32_t(Hint::Launch), 0).dispatched);
    REQUIRE(adapter.powerHintAsync_1_2(uint32_t(Hint::AudioLowLatency), -1).dispatched);
    REQUIRE(adapter.powerHintAsync_1_3(uint32_t(Hint::ExpensiveRendering), 1).dispatched);
    REQUIRE((backend->modes == std::vector<std::pair<Mode, bool>>{{Mode::Interactive, false}, {Mode::DoubleTapToWake, true},
        {Mode::LowPower, true}, {Mode::Launch, false}, {Mode::AudioStreamingLowLatency, true}, {Mode::ExpensiveRendering, true}}));
    for (int32_t duration : {0, 1, INT32_MAX}) REQUIRE(adapter.powerHintAsync(uint32_t(Hint::Interaction), duration).dispatched);
    for (const auto hint : {Hint::CameraLaunch, Hint::CameraShot}) {
        REQUIRE(adapter.powerHintAsync_1_2(uint32_t(hint), 1).dispatched);
        REQUIRE(adapter.powerHintAsync_1_3(uint32_t(hint), 0).dispatched);
    }
    REQUIRE((backend->boosts == std::vector<std::pair<Boost, int32_t>>{{Boost::Interaction, 0}, {Boost::Interaction, 1},
        {Boost::Interaction, INT32_MAX}, {Boost::CameraLaunch, 0}, {Boost::CameraLaunch, -1}, {Boost::CameraShot, 0}, {Boost::CameraShot, -1}}));
    REQUIRE(!adapter.powerHintAsync(uint32_t(Hint::CameraLaunch), 1).dispatched);
    REQUIRE(!adapter.powerHint(uint32_t(Hint::ExpensiveRendering), 1).dispatched);
    REQUIRE(!adapter.powerHintAsync_1_2(uint32_t(Hint::ExpensiveRendering), 1).dispatched);
    REQUIRE(!adapter.powerHint(uint32_t(Hint::Interaction), -1).dispatched);
    REQUIRE(!adapter.setFeature(2, true).dispatched);
    REQUIRE(adapter.preflight().ok() && backend->queries == 11 && connector->connections == 1);
}
void supportFailures() {
    auto unsupported = std::make_shared<FakeBackend>(); unsupported->allSupported = false;
    auto connector = connectTo({unsupported}); Adapter adapter(connector);
    REQUIRE(adapter.preflight().ok()); // A false reply is valid and cached.
    REQUIRE(adapter.setInteractive(true).action.ignored == Ignore::Unsupported);
    REQUIRE(adapter.powerHint(2, 100).action.ignored == Ignore::Unsupported);
    REQUIRE(unsupported->queries == 11 && unsupported->modes.empty() && unsupported->boosts.empty());
    for (int failed = 1; failed <= 11; ++failed) {
        auto bad = std::make_shared<FakeBackend>(); bad->failQuery = failed;
        auto good = std::make_shared<FakeBackend>(); auto c = connectTo({bad, good}); Adapter a(c);
        REQUIRE(!a.preflight().ok() && bad->queries == failed);
        REQUIRE(a.setInteractive(true).dispatched && c->connections == 2);
        REQUIRE(good->queries == 11 && bad->modes.empty()); // No partial support cache.
    }
    auto badContract = std::make_shared<FakeBackend>(); badContract->contractResult = {Failure::Contract};
    auto c = connectTo({badContract}); Adapter a(c);
    REQUIRE(a.preflight().failure == Failure::Contract && badContract->queries == 0);
    Adapter noRemote(connectTo({nullptr})); REQUIRE(noRemote.preflight().failure == Failure::Unavailable);
    for (const auto result : {decodeStatus(0, -7, 0), decodeStatus(0, -3, 0), decodeStatus(0, -8, 42)}) {
        auto bad = std::make_shared<FakeBackend>(); bad->failQuery = 1; bad->queryResult = result;
        Adapter failure(connectTo({bad}));
        const auto preflight = failure.preflight();
        REQUIRE(preflight.failure == result.failure && preflight.service == result.service && bad->queries == 1);
    }
    auto dying = std::make_shared<FakeBackend>(); dying->dieAfterQuery = 11;
    auto replacement = std::make_shared<FakeBackend>(); auto reconnect = connectTo({dying, replacement}); Adapter death(reconnect);
    REQUIRE(death.preflight().failure == Failure::DeadObject && dying->queries == 11);
    REQUIRE(death.setInteractive(true).dispatched && replacement->queries == 11 && reconnect->connections == 2);
}
void failureAndReconnect() {
    for (const auto result : {decodeStatus(-32, -129, 0), decodeStatus(-5, -129, 0)}) {
        for (bool async : {false, true}) {
            auto first = std::make_shared<FakeBackend>(); first->sideEffectResult = result;
            auto next = std::make_shared<FakeBackend>(); next->allSupported = false;
            auto connector = connectTo({first, next}); Adapter adapter(connector);
            REQUIRE(adapter.preflight().ok());
            const auto outcome = async ? adapter.powerHintAsync(2, 90) : adapter.powerHint(2, 90);
            REQUIRE(!outcome.dispatched && outcome.result.failure == result.failure && outcome.callerCanObserveFailure == !async);
            REQUIRE(hidlFailureStatus(outcome) == (async ? 0 : result.transport));
            REQUIRE(first->boosts.size() == 1 && connector->connections == 1 && next->boosts.empty());
            // Next independent request reconnects and observes the new support.
            const auto after = adapter.powerHint(2, 17);
            REQUIRE(!after.dispatched && after.action.ignored == Ignore::Unsupported);
            REQUIRE(connector->connections == 2 && next->queries == 11 && next->boosts.empty());
        }
    }
    auto dead = std::make_shared<FakeBackend>(); auto next = std::make_shared<FakeBackend>();
    auto connector = connectTo({dead, next}); Adapter adapter(connector); REQUIRE(adapter.preflight().ok());
    dead->live = false;
    REQUIRE(adapter.setInteractive(true).result.failure == Failure::DeadObject);
    REQUIRE(connector->connections == 1 && dead->modes.empty());
    REQUIRE(adapter.setInteractive(false).dispatched && connector->connections == 2);
    REQUIRE((next->modes == std::vector<std::pair<Mode, bool>>{{Mode::Interactive, false}}));
    for (const auto result : {decodeStatus(0, -7, 0), decodeStatus(0, -3, 0), decodeStatus(0, -8, 42)}) {
        auto backend = std::make_shared<FakeBackend>(); backend->sideEffectResult = result;
        auto c = connectTo({backend}); Adapter a(c);
        const auto failed = a.setInteractive(true);
        REQUIRE(!failed.result.ok() && failed.result.service == result.service && !failed.dispatched);
        REQUIRE(hidlFailureStatus(failed) == INT32_MIN + 2);
        REQUIRE(!invalidates(result));
        backend->sideEffectResult = {}; REQUIRE(a.setInteractive(false).dispatched);
        REQUIRE(c->connections == 1 && backend->queries == 11 && backend->modes.size() == 2);
    }
    REQUIRE(decodeStatus(0, 0, 0).ok());
    REQUIRE(decodeStatus(0, -129, 0).failure == Failure::Transport);
    REQUIRE(decodeStatus(-5, -7, 42).failure == Failure::Transport); // Transport wins.
    Outcome unavailable; unavailable.result = {Failure::Unavailable}; REQUIRE(hidlFailureStatus(unavailable) == -32);
    unavailable.callerCanObserveFailure = false; REQUIRE(hidlFailureStatus(unavailable) == 0);
}
void callbacksAndLogs() {
    for (StatsKind kind : {StatsKind::Platform, StatsKind::Subsystem}) {
        int callbacks = 0; bool returned = false;
        emptyStats(kind, [&](StatsKind actual, std::size_t states, StatsStatus status) {
            REQUIRE(!returned && actual == kind && states == 0 && status == StatsStatus::Success); ++callbacks;
        });
        returned = true; REQUIRE(callbacks == 1);
    }
    uint64_t count = 0; int messages = 0;
    for (int i = 0; i < 1024; ++i) if (shouldLog(&count)) ++messages;
    REQUIRE(messages == 12 && count == 1024);
    count = std::numeric_limits<uint64_t>::max(); REQUIRE(!shouldLog(&count));
}
}  // namespace
int main() {
    translation(); cachedCalls(); supportFailures(); failureAndReconnect(); callbacksAndLogs();
    std::cout << "power-core-controls-passed checks=" << checks << "\n";
    return 0;
}
