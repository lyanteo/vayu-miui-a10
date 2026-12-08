// SPDX-License-Identifier: Apache-2.0
// Host-only controls for the production core; no Android transport emulation.
#include "../compat/hal-vibrator-adapter/core.h"
#include <cassert>
#include <cmath>
#include <limits>
#include <utility>

using namespace vayu::vibrator;
namespace {
struct Event {
    enum Kind { On, Off, Amplitude, External, Perform } kind;
    int32_t first = 0, second = 0;
    float amplitude = 0;
};
struct FakeBackend final : Backend {
    bool live = true;
    int32_t version = 1, bits = CapAmplitude;
    std::string hash = ContractHash;
    std::vector<int32_t> effects;
    std::vector<Event> events;
    int queries = 0, callbackNullChecks = 0;
    int64_t length = 20;
    CallResult queryResult, nextResult;
    FakeBackend() { for (int32_t i = 0; i <= 21; ++i) effects.push_back(i); }
    bool alive() const override { return live; }
    CallResult contract(int32_t* v, std::string* h) override { ++queries; *v = version; *h = hash; return queryResult; }
    CallResult capabilities(int32_t* value) override { ++queries; *value = bits; return queryResult; }
    CallResult supportedEffects(std::vector<int32_t>* value) override { ++queries; *value = effects; return queryResult; }
    CallResult result() { auto result = nextResult; nextResult = {}; return result; }
    CallResult on(int32_t timeoutMs, std::nullptr_t callback) override {
        assert(callback == nullptr); ++callbackNullChecks; events.push_back({Event::On, timeoutMs}); return result();
    }
    CallResult off() override { events.push_back({Event::Off}); return result(); }
    CallResult amplitude(float value) override { events.push_back({Event::Amplitude, 0, 0, value}); return result(); }
    CallResult externalControl(bool enabled) override { events.push_back({Event::External, enabled}); return result(); }
    CallResult perform(Effect effect, Strength strength, std::nullptr_t callback, int64_t* output) override {
        assert(callback == nullptr); ++callbackNullChecks;
        events.push_back({Event::Perform, static_cast<int32_t>(effect), static_cast<int32_t>(strength)});
        *output = length; return result();
    }
};
struct FakeConnector final : Connector {
    std::vector<std::shared_ptr<FakeBackend>> sessions;
    size_t calls = 0;
    std::shared_ptr<Backend> connect() override { return calls < sessions.size() ? sessions[calls++] : (++calls, nullptr); }
};
struct Fixture {
    std::shared_ptr<FakeBackend> backend = std::make_shared<FakeBackend>();
    std::shared_ptr<FakeConnector> connector = std::make_shared<FakeConnector>();
    Adapter adapter{connector};
    Fixture() { connector->sessions.push_back(backend); }
};
void exactMappings() {
    const Version versions[] = {Version::V1_0, Version::V1_1, Version::V1_2, Version::V1_3};
    const uint32_t maximum[] = {1, 2, 20, 21};
    for (size_t v = 0; v < 4; ++v) {
        Fixture f;
        for (uint32_t effect = 0; effect <= 22; ++effect) for (uint32_t strength = 0; strength <= 3; ++strength) {
            const auto before = f.backend->events.size();
            const auto reply = f.adapter.perform(versions[v], effect, strength);
            if (effect <= maximum[v] && strength <= 2) {
                assert(reply.status == Status::Ok && reply.lengthMs == 20);
                const auto event = f.backend->events.back();
                assert(event.kind == Event::Perform && event.first == static_cast<int32_t>(effect)
                    && event.second == static_cast<int32_t>(strength));
                assert(f.backend->events.size() == before + 1);
            } else {
                assert(reply.status == Status::BadValue && reply.lengthMs == 0);
                assert(f.backend->events.size() == before);
            }
        }
        assert(f.backend->queries == 3); // cached per strong proxy
        for (const uint32_t invalid : {255u, 256u, 65536u, std::numeric_limits<uint32_t>::max()}) {
            assert(f.adapter.perform(versions[v], invalid, 0).status == Status::BadValue);
            assert(f.adapter.perform(versions[v], 0, invalid).status == Status::BadValue);
        }
    }
    Effect effect{};
    assert(!mapEffect(static_cast<Version>(99), 0, &effect));
}
void boundaries() {
    Fixture f;
    assert(f.adapter.on(0).status == Status::Ok && f.backend->events.back().first == 0);
    assert(f.adapter.on(INT32_MAX).status == Status::Ok && f.backend->events.back().first == INT32_MAX);
    const auto before = f.backend->events.size();
    assert(f.adapter.on(static_cast<uint32_t>(INT32_MAX) + 1).status == Status::BadValue);
    assert(f.adapter.on(UINT32_MAX).status == Status::BadValue);
    assert(f.backend->events.size() == before);
    assert(f.adapter.off().status == Status::Ok && f.backend->events.back().kind == Event::Off);
    for (uint32_t input = 1; input <= 255; ++input) {
        assert(f.adapter.setAmplitude(input).status == Status::Ok);
        const auto event = f.backend->events.back();
        assert(event.kind == Event::Amplitude && event.amplitude == input / 255.0f);
        assert(event.amplitude > 0 && event.amplitude <= 1);
    }
    const auto amplitudes = f.backend->events.size();
    for (const uint32_t input : {0u, 256u, 65537u, UINT32_MAX}) assert(f.adapter.setAmplitude(input).status == Status::BadValue);
    assert(f.backend->events.size() == amplitudes);
    for (const int64_t length : {-1LL, 0LL, 1LL, static_cast<long long>(INT32_MAX),
            static_cast<long long>(UINT32_MAX), static_cast<long long>(UINT32_MAX) + 1}) {
        const auto reply = performReply({}, length);
        if (length > 0 && length <= UINT32_MAX) assert(reply.status == Status::Ok && reply.lengthMs == length);
        else assert(reply.status == Status::UnknownError && reply.lengthMs == 0);
    }
    assert(f.backend->callbackNullChecks == 2);
}
void capabilities() {
    // Expectations describe the two independent modes, including a vibrator
    // which supports amplitude ONLY while under external control (mask 24).
    const struct { int32_t bits; bool initial, normal, enabled; } cases[] = {
        {0, false, false, false}, {4, true, true, false}, {8, false, false, false},
        {16, false, false, true}, {12, false, true, false}, {24, false, false, true},
        {28, true, true, true}, {-1, true, true, true},
    };
    for (const auto& item : cases) {
        const int32_t bits = item.bits;
        Fixture f; f.backend->bits = bits;
        const bool external = (bits & CapExternal) != 0;
        assert(f.adapter.supportsExternalControl().supported == external);
        assert(f.adapter.supportsAmplitudeControl().supported == item.initial);
        assert(f.adapter.setAmplitude(255).status == (item.initial ? Status::Ok : Status::Unsupported));
        if (external) {
            assert(f.adapter.setExternalControl(false).status == Status::Ok);
            assert(f.adapter.supportsAmplitudeControl().supported == item.normal);
            assert(f.backend->events.back().kind == Event::External && f.backend->events.back().first == 0);
            assert(f.adapter.setExternalControl(true).status == Status::Ok);
            assert(f.adapter.supportsAmplitudeControl().supported == item.enabled);
        } else {
            const auto count = f.backend->events.size();
            assert(f.adapter.setExternalControl(true).status == Status::Unsupported);
            assert(f.backend->events.size() == count);
        }
    }
    Fixture externalOnly;
    externalOnly.backend->bits = 24;
    assert(!externalOnly.adapter.supportsAmplitudeControl().supported);
    assert(externalOnly.backend->events.empty()); // initial lookup sends no mode change
    assert(externalOnly.adapter.setExternalControl(true).status == Status::Ok);
    assert(externalOnly.adapter.supportsAmplitudeControl().supported);
    for (uint32_t value = 1; value <= 255; ++value) {
        assert(externalOnly.adapter.setAmplitude(value).status == Status::Ok);
        assert(externalOnly.backend->events.back().amplitude == value / 255.0f);
    }
    assert(externalOnly.adapter.setExternalControl(false).status == Status::Ok);
    assert(!externalOnly.adapter.supportsAmplitudeControl().supported);
    const auto disabledCount = externalOnly.backend->events.size();
    assert(externalOnly.adapter.setAmplitude(1).status == Status::Unsupported);
    assert(externalOnly.backend->events.size() == disabledCount);
    externalOnly.backend->nextResult = {Failure::Service, 0, -8, 731};
    assert(externalOnly.adapter.setExternalControl(true).status == Status::UnknownError);
    assert(!externalOnly.adapter.supportsAmplitudeControl().supported); // failure leaves mode unknown
    assert(externalOnly.adapter.setExternalControl(true).status == Status::Ok);
    assert(externalOnly.adapter.supportsAmplitudeControl().supported);
    auto replacement = std::make_shared<FakeBackend>(); replacement->bits = 24;
    externalOnly.connector->sessions.push_back(replacement);
    externalOnly.backend->nextResult = {Failure::Transport, -22, 0, 0};
    assert(externalOnly.adapter.setExternalControl(false).call.transportFailed());
    assert(externalOnly.connector->calls == 1); // failed side effect is not replayed
    assert(!externalOnly.adapter.supportsAmplitudeControl().supported);
    assert(externalOnly.connector->calls == 2 && replacement->events.empty());
    assert(externalOnly.adapter.setExternalControl(true).status == Status::Ok);
    assert(externalOnly.adapter.supportsAmplitudeControl().supported);
    assert(replacement->events.size() == 1 && replacement->events[0].kind == Event::External && replacement->events[0].first == 1);
}
void supportedVsInvalid() {
    Fixture f; f.backend->effects = {0, 0, 2, 21, 99, -1};
    assert(f.adapter.perform(Version::V1_3, 1, 1).status == Status::Unsupported);
    assert(f.adapter.perform(Version::V1_0, 2, 1).status == Status::BadValue);
    assert(f.adapter.perform(Version::V1_3, 99, 1).status == Status::BadValue);
    assert(f.backend->events.empty());
    assert(f.adapter.perform(Version::V1_1, 2, 1).status == Status::Ok);
    f.backend->nextResult = {Failure::Unsupported, 0, -7, 0};
    const auto unsupported = f.adapter.perform(Version::V1_3, 0, 0);
    assert(unsupported.status == Status::Unsupported && unsupported.lengthMs == 0);
    Fixture timed; timed.backend->effects.clear();
    assert(timed.adapter.preflight().ok());
    assert(timed.adapter.perform(Version::V1_3, 0, 0).status == Status::Unsupported);
    assert(timed.adapter.on(50).status == Status::Ok);
}
void errorsAndLifetime() {
    for (const int32_t transport : {0, -32, -22, -2147483647}) for (const int32_t exception : {0, -7, -3, -8, -1}) {
        const auto call = decodeStatus(transport, exception, 431);
        assert(call.failure == (transport == -32 ? Failure::DeadObject : transport != 0 ? Failure::Transport
            : exception == -7 ? Failure::Unsupported : exception == -3 ? Failure::IllegalArgument
            : exception != 0 ? Failure::Service : Failure::None));
        assert(call.transport == transport && call.exception == exception && call.service == 431);
    }
    for (const auto failure : {Failure::None, Failure::Unsupported, Failure::IllegalArgument,
            Failure::Service, Failure::Transport, Failure::DeadObject}) {
        Fixture f;
        auto replacement = std::make_shared<FakeBackend>();
        f.connector->sessions.push_back(replacement);
        assert(f.adapter.preflight().ok());
        f.backend->nextResult = {failure, failure == Failure::DeadObject ? -32 : failure == Failure::Transport ? -22 : 0,
            failure == Failure::Service ? -8 : 0, 417};
        bool returned = false; int callbacks = 0;
        const auto reply = f.adapter.performAndReply(Version::V1_3, 0, 2, [&](Status status, uint32_t length) {
            assert(!returned && ++callbacks == 1);
            assert(status == (failure == Failure::None ? Status::Ok : failure == Failure::Unsupported ? Status::Unsupported
                : failure == Failure::IllegalArgument ? Status::BadValue : Status::UnknownError));
            assert(length == (failure == Failure::None ? 20u : 0u));
            // Reply is outside the lock, including failures; reentry is safe.
            if (!CallResult{failure}.transportFailed()) assert(f.adapter.supportsAmplitudeControl().call.ok());
        });
        returned = true;
        assert(callbacks == 1 && reply.call.failure == failure);
        assert(f.backend->events.size() == 1 && f.connector->calls == 1);
        assert(reply.call.service == 417);
        assert(f.adapter.on(72).status == Status::Ok);
        assert(callbacks == 1); // no retained response closure or completion event
        if (reply.call.transportFailed()) {
            assert(f.connector->calls == 2 && replacement->queries == 3);
            assert(replacement->events.size() == 1 && replacement->events[0].kind == Event::On);
            assert(f.backend->events.size() == 1); // uncertain perform never replayed
        } else assert(f.connector->calls == 1);
    }
    Fixture dead;
    auto old = dead.backend;
    auto replacement = std::make_shared<FakeBackend>();
    dead.connector->sessions.push_back(replacement);
    assert(dead.adapter.preflight().ok());
    old->live = false;
    assert(dead.adapter.off().call.failure == Failure::DeadObject);
    assert(dead.connector->calls == 1 && old->events.empty());
    assert(dead.adapter.off().status == Status::Ok && dead.connector->calls == 2);
    // Once the core discarded it, only our fixture owns the obsolete backend.
    assert(old.use_count() == 3); // fixture backend, old, connector session list
}
void preflightFailuresAndCallbacks() {
    for (const int variant : {0, 1, 2, 3}) {
        Fixture f;
        if (variant == 0) f.backend->version = 2;
        if (variant == 1) f.backend->hash = "wrong";
        if (variant == 2) f.backend->queryResult = {Failure::Service, 0, -8, 13};
        if (variant == 3) f.backend->effects.resize(257);
        bool returned = false; int callbacks = 0;
        f.adapter.performAndReply(Version::V1_3, 0, 0, [&](Status status, uint32_t length) {
            assert(!returned && ++callbacks == 1 && status == Status::UnknownError && length == 0);
        });
        returned = true;
        assert(callbacks == 1 && f.backend->events.empty());
    }
    Fixture unavailable; unavailable.connector->sessions.clear();
    assert(unavailable.adapter.preflight().failure == Failure::Unavailable);
    int callbacks = 0;
    unavailable.adapter.performAndReply(Version::V1_3, UINT32_MAX, 0, [&](Status status, uint32_t length) {
        assert(++callbacks == 1 && status == Status::BadValue && length == 0);
    });
    assert(unavailable.connector->calls == 1); // invalid input cannot initiate lookup
}
}  // namespace
int main() {
    exactMappings(); boundaries(); capabilities(); supportedVsInvalid();
    errorsAndLifetime(); preflightFailuresAndCallbacks();
    return 0;
}
