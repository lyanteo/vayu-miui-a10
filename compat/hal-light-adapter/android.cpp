// SPDX-License-Identifier: Apache-2.0
#include "android.h"

#include <aidl/android/hardware/light/ILights.h>
#include <android/binder_manager.h>
#include <android/binder_status.h>
#include <hidl/Status.h>
#include <cstdio>
#include <utility>

namespace vayu::light {
namespace hidl = ::android::hardware::light::V2_0;
namespace aidl = ::aidl::android::hardware::light;
namespace {

#define CHECK_TYPE(core, name) \
    static_assert(static_cast<int32_t>(Type::core) == static_cast<int32_t>(hidl::Type::name)); \
    static_assert(static_cast<int32_t>(Type::core) == static_cast<int32_t>(aidl::LightType::name))
CHECK_TYPE(Backlight, BACKLIGHT);
CHECK_TYPE(Keyboard, KEYBOARD);
CHECK_TYPE(Buttons, BUTTONS);
CHECK_TYPE(Battery, BATTERY);
CHECK_TYPE(Notifications, NOTIFICATIONS);
CHECK_TYPE(Attention, ATTENTION);
CHECK_TYPE(Bluetooth, BLUETOOTH);
CHECK_TYPE(Wifi, WIFI);
#undef CHECK_TYPE
#define CHECK_MODE(hidlEnum, aidlEnum, name, value) \
    static_assert(static_cast<int32_t>(hidl::hidlEnum::name) == value); \
    static_assert(static_cast<int32_t>(aidl::aidlEnum::name) == value)
CHECK_MODE(Flash, FlashMode, NONE, 0);
CHECK_MODE(Flash, FlashMode, TIMED, 1);
CHECK_MODE(Flash, FlashMode, HARDWARE, 2);
CHECK_MODE(Brightness, BrightnessMode, USER, 0);
CHECK_MODE(Brightness, BrightnessMode, SENSOR, 1);
CHECK_MODE(Brightness, BrightnessMode, LOW_PERSISTENCE, 2);
#undef CHECK_MODE
static_assert(static_cast<int32_t>(hidl::Type::COUNT) == 8);
static_assert(static_cast<int32_t>(aidl::LightType::MICROPHONE) == 8);
static_assert(static_cast<int32_t>(hidl::Status::SUCCESS) == static_cast<int32_t>(Status::Success));
static_assert(static_cast<int32_t>(hidl::Status::LIGHT_NOT_SUPPORTED) == static_cast<int32_t>(Status::LightNotSupported));
static_assert(static_cast<int32_t>(hidl::Status::BRIGHTNESS_NOT_SUPPORTED) == static_cast<int32_t>(Status::BrightnessNotSupported));
static_assert(static_cast<int32_t>(hidl::Status::UNKNOWN) == static_cast<int32_t>(Status::Unknown));

CallResult translate(const ndk::ScopedAStatus& status) {
    if (status.isOk()) return {};
    const int32_t transport = status.getStatus();
    const int32_t exception = static_cast<int32_t>(status.getExceptionCode());
    const Failure failure = transport == STATUS_DEAD_OBJECT ? Failure::DeadObject
            : transport != STATUS_OK ? Failure::Transaction
            : exception == EX_UNSUPPORTED_OPERATION ? Failure::Unsupported : Failure::Service;
    return {failure, transport, exception, status.getServiceSpecificError()};
}

class NdkBackend final : public Backend {
  public:
    explicit NdkBackend(std::shared_ptr<aidl::ILights> proxy) : proxy_(std::move(proxy)) {}
    bool alive() const override { return AIBinder_isAlive(proxy_->asBinder().get()); }
    CallResult getLights(std::vector<Light>* lights) override {
        std::vector<aidl::HwLight> native;
        const auto status = proxy_->getLights(&native);
        const auto result = translate(status);
        if (result.ok()) for (const auto& light : native) {
            lights->push_back({light.id, light.ordinal, static_cast<int32_t>(light.type)});
        }
        return result;
    }
    CallResult setLightState(int32_t id, const State& state) override {
        aidl::HwLightState native;
        native.color = aidlColor(state.color);
        native.flashMode = static_cast<aidl::FlashMode>(state.flashMode);
        native.flashOnMs = state.flashOnMs;
        native.flashOffMs = state.flashOffMs;
        native.brightnessMode = static_cast<aidl::BrightnessMode>(state.brightnessMode);
        return translate(proxy_->setLightState(id, native));
    }
  private:
    // The strong generated proxy owns its Binder reference for every in-flight
    // call. No raw death-recipient cookie can outlive this object. Death is
    // detected lazily by isAlive()/transaction status; reconnect is next call.
    std::shared_ptr<aidl::ILights> proxy_;
};

class NdkConnector final : public Connector {
  public:
    std::shared_ptr<Backend> connect() override {
        // Init may start this HIDL service before the AIDL lights service
        // becomes available. The manager lookup waits briefly; service main
        // retries registration on a failed discovery. Never register an empty
        // or local-only replacement HAL.
        ndk::SpAIBinder binder(AServiceManager_getService("android.hardware.light.ILights/default"));
        if (!binder.get() || !AIBinder_isRemote(binder.get())) return nullptr;
        auto proxy = aidl::ILights::fromBinder(binder);
        if (!proxy) return nullptr;
        return std::make_shared<NdkBackend>(std::move(proxy));
    }
};
}  // namespace

std::shared_ptr<Connector> makeNdkConnector() { return std::make_shared<NdkConnector>(); }
HidlAdapter::HidlAdapter(std::shared_ptr<Connector> connector) : adapter_(std::move(connector)) {}

::android::hardware::Return<hidl::Status> HidlAdapter::setLight(
        hidl::Type type, const hidl::LightState& state) {
    const auto update = adapter_.setLight(static_cast<int32_t>(type),
            {state.color, static_cast<int32_t>(state.flashMode), state.flashOnMs,
             state.flashOffMs, static_cast<int32_t>(state.brightnessMode)});
    if (update.status != Status::Success) {
        std::fprintf(stderr, "light adapter: status=%d applied=%zu/%zu failure=%d transport=%d exception=%d service=%d failedId=%d hasFailedId=%d\n",
                static_cast<int>(update.status), update.applied, update.targets,
                static_cast<int>(update.result.failure), update.result.transport,
                update.result.exception, update.result.service, update.failedId, update.hasFailedId);
    }
    return static_cast<hidl::Status>(update.status);
}

::android::hardware::Return<void> HidlAdapter::getSupportedTypes(getSupportedTypes_cb callback) {
    const auto discovery = adapter_.getSupportedTypes();
    if (!discovery.result.ok()) {
        // A failed discovery is a failed HIDL transaction, never a successful
        // empty catalog. Empty is returned only after successful AIDL getLights.
        std::fprintf(stderr, "light adapter discovery: failure=%d transport=%d exception=%d service=%d\n",
                static_cast<int>(discovery.result.failure), discovery.result.transport,
                discovery.result.exception, discovery.result.service);
        return ::android::hardware::Status::fromStatusT(::android::DEAD_OBJECT);
    }
    ::android::hardware::hidl_vec<hidl::Type> types;
    types.resize(discovery.types.size());
    for (size_t i = 0; i < discovery.types.size(); ++i) types[i] = static_cast<hidl::Type>(discovery.types[i]);
    callback(types);
    return ::android::hardware::Void();
}
}  // namespace vayu::light
