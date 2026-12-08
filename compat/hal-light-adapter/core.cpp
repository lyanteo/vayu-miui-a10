// SPDX-License-Identifier: Apache-2.0
#include "core.h"

#include <algorithm>
#include <limits>
#include <set>
#include <tuple>
#include <utility>

namespace vayu::light {
namespace {
bool legacyType(int32_t type) { return type >= 0 && type < 8; }
bool validState(const State& state) {
    return state.flashMode >= 0 && state.flashMode <= 2 &&
           state.brightnessMode >= 0 && state.brightnessMode <= 2;
}
}  // namespace

int32_t aidlColor(uint32_t color) {
    return static_cast<int32_t>(color <= static_cast<uint32_t>(INT32_MAX)
            ? static_cast<int64_t>(color) : static_cast<int64_t>(color) - (INT64_C(1) << 32));
}

Adapter::Adapter(std::shared_ptr<Connector> connector) : connector_(std::move(connector)) {}

void Adapter::invalidate() {
    lights_.clear();
    enumerated_ = false;
    backend_.reset();
}

CallResult Adapter::ensureSession() {
    if (backend_ && !backend_->alive()) invalidate();
    if (!backend_) {
        backend_ = connector_ ? connector_->connect() : nullptr;
        if (!backend_) return {Failure::Unavailable};
        if (!backend_->alive()) {
            invalidate();
            return {Failure::DeadObject};
        }
    }
    if (enumerated_) return {};
    std::vector<Light> lights;
    const CallResult result = backend_->getLights(&lights);
    if (!result.ok()) {
        invalidate();
        return result;
    }
    // IDs, including IDs of types HIDL cannot expose, must identify one light.
    // Neither ID == Type nor ordinal == ID is part of the AIDL contract.
    std::set<int32_t> ids;
    for (const auto& light : lights) {
        if (!ids.insert(light.id).second) {
            invalidate();
            return {Failure::InvalidInventory};
        }
    }
    if (!backend_->alive()) {
        invalidate();
        return {Failure::DeadObject};
    }
    lights.erase(std::remove_if(lights.begin(), lights.end(), [](const auto& light) {
        return !legacyType(light.type);
    }), lights.end());
    std::sort(lights.begin(), lights.end(), [](const auto& a, const auto& b) {
        return std::tie(a.type, a.ordinal, a.id) < std::tie(b.type, b.ordinal, b.id);
    });
    lights_ = std::move(lights);
    enumerated_ = true;
    return {};
}

Discovery Adapter::getSupportedTypes() {
    std::lock_guard<std::mutex> lock(mutex_);
    Discovery discovery{ensureSession(), {}};
    if (!discovery.result.ok()) return discovery;
    for (const auto& light : lights_) {
        const Type type = static_cast<Type>(light.type);
        if (discovery.types.empty() || discovery.types.back() != type) discovery.types.push_back(type);
    }
    return discovery;
}

Update Adapter::setLight(int32_t type, const State& state) {
    std::lock_guard<std::mutex> lock(mutex_);
    Update update;
    if (!legacyType(type)) {
        update.status = Status::LightNotSupported;
        return update;
    }
    if (!validState(state)) {
        update.result.failure = Failure::InvalidState;
        return update;
    }
    update.result = ensureSession();
    if (!update.result.ok()) return update;
    for (const auto& light : lights_) if (light.type == type) ++update.targets;
    if (!update.targets) {
        update.status = Status::LightNotSupported;
        return update;
    }
    // HIDL cannot select individual AIDL IDs. This adapter's explicit policy is
    // to fan out to ALL IDs of the requested logical type, ordered by ordinal
    // then ID. It never writes another type or invents physical LED priority.
    for (const auto& light : lights_) {
        if (light.type != type) continue;
        update.result = backend_->setLightState(light.id, state);
        if (!update.result.ok()) {
            update.hasFailedId = true;
            update.failedId = light.id;
            update.status = update.result.failure == Failure::Unsupported
                    ? Status::LightNotSupported : Status::Unknown;
            // AIDL EX_UNSUPPORTED_OPERATION means the ID is invalid, not that
            // brightness was rejected. Drop the catalog so the next explicit
            // caller request refreshes it. Never retry an uncertain write here.
            if (update.result.failure == Failure::DeadObject ||
                update.result.failure == Failure::Transaction ||
                update.result.failure == Failure::Unsupported) invalidate();
            return update;
        }
        ++update.applied;
    }
    update.status = Status::Success;
    return update;
}
}  // namespace vayu::light
