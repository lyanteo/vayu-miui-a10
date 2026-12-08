// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

namespace vayu::light {

// Values are checked against the pinned, real generated interfaces in android.cpp.
enum class Type : int32_t {
    Backlight = 0, Keyboard = 1, Buttons = 2, Battery = 3,
    Notifications = 4, Attention = 5, Bluetooth = 6, Wifi = 7,
};
enum class Status : int32_t {
    Success = 0, LightNotSupported = 1, BrightnessNotSupported = 2, Unknown = 3,
};
enum class Failure { None, Unavailable, DeadObject, Unsupported, Transaction, Service, InvalidInventory, InvalidState };

struct State {
    uint32_t color;
    int32_t flashMode;
    int32_t flashOnMs;
    int32_t flashOffMs;
    int32_t brightnessMode;
};
struct Light {
    int32_t id;
    int32_t ordinal;
    int32_t type;
};
struct CallResult {
    Failure failure = Failure::None;
    int32_t transport = 0;
    int32_t exception = 0;
    int32_t service = 0;
    bool ok() const { return failure == Failure::None; }
};

// The production backend holds a strong, generated NDK ILights proxy. Host
// controls implement only this boundary; they do not implement or claim IPC.
class Backend {
  public:
    virtual ~Backend() = default;
    virtual bool alive() const = 0;
    virtual CallResult getLights(std::vector<Light>* lights) = 0;
    virtual CallResult setLightState(int32_t id, const State& state) = 0;
};
class Connector {
  public:
    virtual ~Connector() = default;
    virtual std::shared_ptr<Backend> connect() = 0;
};

struct Discovery {
    CallResult result;
    std::vector<Type> types;
};
struct Update {
    Status status = Status::Unknown;
    CallResult result;
    size_t targets = 0;
    size_t applied = 0;
    bool hasFailedId = false;
    int32_t failedId = 0;
};

class Adapter {
  public:
    explicit Adapter(std::shared_ptr<Connector> connector);
    Discovery getSupportedTypes();
    Update setLight(int32_t type, const State& state);

  private:
    CallResult ensureSession();
    void invalidate();
    std::shared_ptr<Connector> connector_;
    std::shared_ptr<Backend> backend_;
    std::vector<Light> lights_;
    bool enumerated_ = false;
    std::mutex mutex_;
};

// AIDL color is signed int32; preserve all ARGB bits without an out-of-range
// unsigned-to-signed cast or silently discarding alpha/color information.
int32_t aidlColor(uint32_t color);

}  // namespace vayu::light
