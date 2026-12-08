#include "../compat/hal-light-adapter/core.h"

#include <cassert>
#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

using namespace vayu::light;

struct FakeBackend final : Backend {
    bool isAlive = true;
    CallResult nextEnumeration;
    std::vector<Light> inventory;
    std::vector<int32_t> writes;
    std::vector<State> states;
    int32_t failId = INT32_MIN;
    CallResult failure{Failure::Transaction, -22, 0, 91};
    bool alive() const override { return isAlive; }
    CallResult getLights(std::vector<Light>* lights) override {
        if (!nextEnumeration.ok()) return nextEnumeration;
        *lights = inventory;
        return {};
    }
    CallResult setLightState(int32_t id, const State& state) override {
        writes.push_back(id);
        states.push_back(state);
        if (id == failId && failure.failure == Failure::DeadObject) isAlive = false;
        return id == failId ? failure : CallResult{};
    }
};
struct FakeConnector final : Connector {
    std::vector<std::shared_ptr<FakeBackend>> sequence;
    size_t calls = 0;
    std::shared_ptr<Backend> connect() override {
        if (calls >= sequence.size()) return nullptr;
        return sequence[calls++];
    }
};

static State white{0xffffffffu, 1, 120, 380, 0};
static void multipleLightsPreserveIdsAndOrdinalOrder() {
    auto backend = std::make_shared<FakeBackend>();
    backend->inventory = {{17, 2, 4}, {10, 1, 4}, {44, 0, 0}, {91, 0, 8}};
    auto connector = std::make_shared<FakeConnector>(); connector->sequence = {backend};
    Adapter adapter(connector);
    auto supported = adapter.getSupportedTypes();
    assert(supported.result.ok() && supported.types.size() == 2);
    assert(supported.types[0] == Type::Backlight && supported.types[1] == Type::Notifications);
    auto update = adapter.setLight(4, white);
    assert(update.status == Status::Success && update.targets == 2 && update.applied == 2);
    assert((backend->writes == std::vector<int32_t>{10, 17}));
    assert(backend->states[0].color == white.color && backend->states[1].flashOnMs == 120);
    update = adapter.setLight(8, white);
    assert(update.status == Status::LightNotSupported && backend->writes.size() == 2);
    update = adapter.setLight(8, white); // Android-11-only MICROPHONE must not become HIDL COUNT.
    assert(update.status == Status::LightNotSupported);
}

static void partialWriteIsExplicitAndNeverReplayedOnReconnect() {
    auto first = std::make_shared<FakeBackend>();
    first->inventory = {{5, 0, 4}, {6, 1, 4}};
    first->failId = 6; first->failure = {Failure::DeadObject, -32, 0, 0};
    auto second = std::make_shared<FakeBackend>(); second->inventory = first->inventory;
    auto connector = std::make_shared<FakeConnector>(); connector->sequence = {first, second};
    Adapter adapter(connector);
    auto partial = adapter.setLight(4, white);
    assert(partial.status == Status::Unknown && partial.applied == 1 && partial.hasFailedId && partial.failedId == 6);
    assert(connector->calls == 1 && first->writes.size() == 2);
    auto recovered = adapter.setLight(4, white);
    assert(recovered.status == Status::Success && recovered.applied == 2 && connector->calls == 2);
    assert(second->writes.size() == 2); // only the caller's fresh request was retried.
}

static void failedEnumerationDoesNotBecomeAnEmptyHealthyService() {
    auto first = std::make_shared<FakeBackend>(); first->nextEnumeration = {Failure::DeadObject, -32, 0, 0};
    auto second = std::make_shared<FakeBackend>(); second->inventory = {{17, 0, 4}};
    auto connector = std::make_shared<FakeConnector>(); connector->sequence = {first, second};
    Adapter adapter(connector);
    auto failed = adapter.getSupportedTypes();
    assert(!failed.result.ok() && failed.types.empty() && connector->calls == 1);
    auto recovered = adapter.getSupportedTypes();
    assert(recovered.result.ok() && recovered.types.size() == 1 && recovered.types[0] == Type::Notifications);
}

static void duplicateIdsInvalidateCatalogBeforeAnyWrite() {
    auto backend = std::make_shared<FakeBackend>(); backend->inventory = {{5, 0, 4}, {5, 1, 4}};
    auto connector = std::make_shared<FakeConnector>(); connector->sequence = {backend};
    Adapter adapter(connector);
    auto result = adapter.setLight(4, white);
    assert(result.result.failure == Failure::InvalidInventory && backend->writes.empty());
}

static void unsupportedOperationIsNotBrightnessUnsupported() {
    auto backend = std::make_shared<FakeBackend>(); backend->inventory = {{5, 0, 4}, {6, 1, 4}};
    backend->failId = 6; backend->failure = {Failure::Unsupported, 0, -7, 0};
    auto connector = std::make_shared<FakeConnector>(); connector->sequence = {backend};
    Adapter adapter(connector);
    auto result = adapter.setLight(4, white);
    assert(result.status == Status::LightNotSupported && result.applied == 1 && result.failedId == 6);
}

static void invalidAndUnrepresentableLegacyValuesAreRejected() {
    auto backend = std::make_shared<FakeBackend>(); backend->inventory = {{4, 0, 4}};
    auto connector = std::make_shared<FakeConnector>(); connector->sequence = {backend};
    Adapter adapter(connector);
    assert(adapter.setLight(8, white).status == Status::LightNotSupported);
    State bad = white; bad.flashMode = 9;
    const auto invalid = adapter.setLight(4, bad);
    assert(invalid.status == Status::Unknown && invalid.result.failure == Failure::InvalidState && connector->calls == 0);
    assert(aidlColor(0x7fffffffu) == INT32_MAX);
    assert(aidlColor(0x80000000u) == INT32_MIN);
    assert(aidlColor(0xffffffffu) == -1);
}

static void everyLegacyTypeAndModePreservesTheActualState() {
    auto backend = std::make_shared<FakeBackend>();
    for (int32_t type = 0; type != 8; ++type) backend->inventory.push_back({type + 100, 0, type});
    auto connector = std::make_shared<FakeConnector>(); connector->sequence = {backend};
    Adapter adapter(connector);
    const auto discovery = adapter.getSupportedTypes();
    assert(discovery.result.ok() && discovery.types.size() == 8);
    for (int32_t type = 0; type != 8; ++type) for (int32_t mode = 0; mode != 3; ++mode) {
        const State state{0xa180f923u, mode, 127, 319, mode};
        const auto update = adapter.setLight(type, state);
        assert(update.status == Status::Success && update.targets == 1 && update.applied == 1);
        assert(backend->writes.back() == type + 100);
        const auto& received = backend->states.back();
        assert(received.color == state.color && received.flashMode == mode && received.brightnessMode == mode);
        assert(received.flashOnMs == 127 && received.flashOffMs == 319);
    }
    assert(backend->writes.size() == 24);
}

static void successfulEmptyInventoryAndUnavailableServiceStayDistinct() {
    auto empty = std::make_shared<FakeBackend>();
    auto connector = std::make_shared<FakeConnector>(); connector->sequence = {empty};
    Adapter adapter(connector);
    const auto discovery = adapter.getSupportedTypes();
    assert(discovery.result.ok() && discovery.types.empty());
    assert(adapter.setLight(0, white).status == Status::LightNotSupported);
    auto missingConnector = std::make_shared<FakeConnector>();
    Adapter missing(missingConnector);
    assert(missing.getSupportedTypes().result.failure == Failure::Unavailable);
    assert(missing.setLight(0, white).status == Status::Unknown);
}

static void rawServiceErrorsSurviveWithoutReconnectingOrReplaying() {
    auto backend = std::make_shared<FakeBackend>(); backend->inventory = {{18, 0, 4}};
    backend->failId = 18; backend->failure = {Failure::Service, 0, -8, 923};
    auto connector = std::make_shared<FakeConnector>(); connector->sequence = {backend};
    Adapter adapter(connector);
    const auto failed = adapter.setLight(4, white);
    assert(failed.status == Status::Unknown && failed.applied == 0 && failed.targets == 1);
    assert(failed.result.exception == -8 && failed.result.service == 923 && connector->calls == 1);
    assert(backend->writes.size() == 1);
}

static void sessionOwnsAndReleasesItsStrongBackendReference() {
    auto backend = std::make_shared<FakeBackend>(); backend->inventory = {{18, 0, 4}};
    backend->failId = 18; backend->failure = {Failure::DeadObject, -32, 0, 0};
    std::weak_ptr<Backend> weak = backend;
    auto connector = std::make_shared<FakeConnector>(); connector->sequence = {backend};
    Adapter adapter(connector);
    assert(adapter.getSupportedTypes().result.ok());
    connector->sequence[0].reset(); backend.reset();
    assert(!weak.expired());
    const auto failed = adapter.setLight(4, white);
    assert(failed.status == Status::Unknown && failed.result.failure == Failure::DeadObject);
    assert(weak.expired());
}

int main() {
    multipleLightsPreserveIdsAndOrdinalOrder();
    partialWriteIsExplicitAndNeverReplayedOnReconnect();
    failedEnumerationDoesNotBecomeAnEmptyHealthyService();
    duplicateIdsInvalidateCatalogBeforeAnyWrite();
    unsupportedOperationIsNotBrightnessUnsupported();
    invalidAndUnrepresentableLegacyValuesAreRejected();
    everyLegacyTypeAndModePreservesTheActualState();
    successfulEmptyInventoryAndUnavailableServiceStayDistinct();
    rawServiceErrorsSurviveWithoutReconnectingOrReplaying();
    sessionOwnsAndReleasesItsStrongBackendReference();
}
