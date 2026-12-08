// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace vayu::vibrator {

enum class Version { V1_0, V1_1, V1_2, V1_3 };
enum class Effect : int32_t {
    CLICK = 0, DOUBLE_CLICK = 1, TICK = 2, THUD = 3, POP = 4, HEAVY_CLICK = 5,
    RINGTONE_1 = 6, RINGTONE_2 = 7, RINGTONE_3 = 8, RINGTONE_4 = 9,
    RINGTONE_5 = 10, RINGTONE_6 = 11, RINGTONE_7 = 12, RINGTONE_8 = 13,
    RINGTONE_9 = 14, RINGTONE_10 = 15, RINGTONE_11 = 16, RINGTONE_12 = 17,
    RINGTONE_13 = 18, RINGTONE_14 = 19, RINGTONE_15 = 20, TEXTURE_TICK = 21,
};
enum class Strength : int32_t { LIGHT = 0, MEDIUM = 1, STRONG = 2 };
enum class Status : uint32_t { Ok = 0, UnknownError = 1, BadValue = 2, Unsupported = 3 };
enum class Failure { None, Unavailable, DeadObject, Transport, Unsupported, IllegalArgument, Service, InvalidContract };
constexpr int32_t CapAmplitude = 1 << 2;
constexpr int32_t CapExternal = 1 << 3;
constexpr int32_t CapExternalAmplitude = 1 << 4;
constexpr const char* ContractHash = "eeab78b6096b029f424ab5ce9c2c4ef1249a5cb0";

struct CallResult {
    Failure failure = Failure::None;
    int32_t transport = 0;
    int32_t exception = 0;
    int32_t service = 0;
    bool ok() const { return failure == Failure::None; }
    bool transportFailed() const;
};
struct Reply {
    Status status = Status::UnknownError;
    uint32_t lengthMs = 0;
    CallResult call;
};
struct Support { bool supported = false; CallResult call; };

// These are the production proxy boundary, not Binder interfaces. There is no
// asynchronous callback type to retain. Android passes literal nullptr too.
class Backend {
  public:
    virtual ~Backend() = default;
    virtual bool alive() const = 0;
    virtual CallResult contract(int32_t* version, std::string* hash) = 0;
    virtual CallResult capabilities(int32_t* bits) = 0;
    virtual CallResult supportedEffects(std::vector<int32_t>* effects) = 0;
    virtual CallResult on(int32_t timeoutMs, std::nullptr_t callback) = 0;
    virtual CallResult off() = 0;
    virtual CallResult amplitude(float amplitude) = 0;
    virtual CallResult externalControl(bool enabled) = 0;
    virtual CallResult perform(Effect effect, Strength strength, std::nullptr_t callback, int64_t* lengthMs) = 0;
};
class Connector {
  public:
    virtual ~Connector() = default;
    virtual std::shared_ptr<Backend> connect() = 0;
};

bool mapEffect(Version version, uint32_t input, Effect* effect);
bool mapStrength(uint32_t input, Strength* strength);
bool mapTimeout(uint32_t input, int32_t* timeout);
bool mapAmplitude(uint32_t input, float* amplitude);
CallResult decodeStatus(int32_t transport, int32_t exception, int32_t service);
Status statusOf(const CallResult& call);
Reply performReply(const CallResult& call, int64_t lengthMs);

class Adapter {
  public:
    explicit Adapter(std::shared_ptr<Connector> connector);
    CallResult preflight();
    Reply on(uint32_t timeoutMs);
    Reply off();
    Reply setAmplitude(uint32_t amplitude);
    Reply setExternalControl(bool enabled);
    Support supportsAmplitudeControl();
    Support supportsExternalControl();
    Reply perform(Version version, uint32_t effect, uint32_t strength);
    template<class Callback>
    Reply performAndReply(Version version, uint32_t effect, uint32_t strength, Callback&& callback) {
        const auto reply = perform(version, effect, strength);
        // Called exactly once, on this stack, outside the mutex, before return.
        // Even transport errors produce zero length and UNKNOWN_ERROR locally.
        callback(reply.status, reply.lengthMs);
        return reply;
    }
  private:
    enum class ExternalState { Normal, Enabled, Unknown };
    CallResult ensureSession();
    void invalidate();
    Reply finish(const CallResult& call);
    bool amplitudeSupported() const;
    std::shared_ptr<Connector> connector_;
    std::shared_ptr<Backend> backend_;
    int32_t capabilities_ = 0;
    std::vector<int32_t> effects_;
    ExternalState external_ = ExternalState::Unknown;
    std::mutex mutex_;
};
}  // namespace vayu::vibrator
