// Memory adapters for a bounded host source projection, not Android libraries.
#pragma once
#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace apex_probe {
struct Config {
    std::string mode, apex;
    bool root_fail = false, apex_fail = false, recovery = false;
    bool unshare_fail = false, setns_fail = false, recursive = false;
    int property = 0, open_fail = 0, link_fail = 0;
};
struct State {
    Config config;
    int current_namespace = 3101, open_calls = 0, link_calls = 0, fd_slots = 0;
    std::vector<std::string> events;
};
inline State state;
inline void record(const std::string& event) {
    if (state.events.size() >= 64 || event.size() > 256) throw std::runtime_error("event budget exhausted");
    state.events.push_back(event);
}
struct Fatal {};
class Log {
    std::string level_;
    std::ostringstream text_;
  public:
    explicit Log(std::string level) : level_(std::move(level)) {}
    template <typename T> Log& operator<<(const T& value) { text_ << value; return *this; }
    ~Log() noexcept(false) {
        record("log:" + level_ + ":" + text_.str());
        if (level_ == "FATAL") throw Fatal{};
    }
};

inline int mount(const char* source, const char* target, const char* type,
                 unsigned long flags, const void* data) {
    const std::string path = target ? target : "";
    const bool shared = (flags & MS_SHARED) != 0, recursive = (flags & MS_REC) != 0;
    const unsigned long expected = static_cast<unsigned long>(shared ? MS_SHARED : MS_PRIVATE)
        | (recursive ? static_cast<unsigned long>(MS_REC) : 0UL);
    if (source || type || data || flags != expected
        || (path != "/" && path != "/apex" && path != "/probe")) throw std::runtime_error("unexpected propagation arguments");
    // Explicit model assumption: a directory alone is not an independent mountpoint.
    const bool failed = (path == "/" && state.config.root_fail)
        || (path == "/apex" && (state.config.apex_fail || state.config.apex != "mount"));
    record("mount:" + path + ":" + (shared ? "shared" : "private") + ":"
        + std::to_string(recursive) + ":" + (failed ? "-1" : "0"));
    return failed ? -1 : 0;
}
inline int open(const char* path, int flags) {
    if (std::string(path) != "/proc/self/ns/mnt" || flags != (O_RDONLY | O_CLOEXEC)) throw std::runtime_error("unexpected open arguments");
    const int call = ++state.open_calls;
    const int fd = call == state.config.open_fail ? -1 : 10 + call - 1;
    record("open:" + std::string(path) + ":" + std::to_string(flags) + ":" + std::to_string(fd));
    return fd;
}
inline bool readlink(const char* path, std::string* result) {
    if (std::string(path) != "/proc/self/ns/mnt" || result == nullptr) throw std::runtime_error("unexpected readlink arguments");
    const bool failed = ++state.link_calls == state.config.link_fail;
    *result = failed ? "" : "mnt:[" + std::to_string(state.current_namespace) + "]";
    record("readlink:" + std::string(path) + ":" + *result);
    return !failed;
}
inline int unshare(int flags) {
    if (flags != CLONE_NEWNS) throw std::runtime_error("unexpected unshare flags");
    record("unshare:" + std::to_string(flags) + ":" + (state.config.unshare_fail ? "-1" : "0"));
    if (state.config.unshare_fail) return -1;
    state.current_namespace = 3102;
    return 0;
}
inline int setns(int fd, int flags) {
    if (flags != CLONE_NEWNS) throw std::runtime_error("unexpected setns flags");
    const bool failed = state.config.setns_fail || fd != 10;
    record("setns:" + std::to_string(fd) + ":" + std::to_string(flags) + ":" + (failed ? "-1" : "0"));
    if (failed) return -1;
    state.current_namespace = 3101;
    return 0;
}
}  // namespace apex_probe

// Only the log call sites in the original source use these macros.
#define PLOG(level) apex_probe::Log(#level)
#define LOG(level) apex_probe::Log(#level)

namespace android::base {
class unique_fd {
    int value_ = -1;
    int slot_ = apex_probe::state.fd_slots++;
  public:
    // No host FD is ever owned, closed, duplicated, or opened by this class.
    void reset(int value) {
        apex_probe::record("fd.reset:" + std::to_string(slot_) + ":" + std::to_string(value_) + ":" + std::to_string(value));
        value_ = value;
    }
    int get() const {
        apex_probe::record("fd.get:" + std::to_string(slot_) + ":" + std::to_string(value_));
        return value_;
    }
    int peek() const { return value_; }
};
inline bool Readlink(const char* path, std::string* result) { return apex_probe::readlink(path, result); }
}
namespace android::sysprop {
struct ApexProperties {
    static std::optional<bool> updatable() {
        apex_probe::record("property:updatable:" + std::to_string(apex_probe::state.config.property));
        if (apex_probe::state.config.property < 0) return std::nullopt;
        return apex_probe::state.config.property != 0;
    }
};
}
namespace android::init {
inline bool IsRecoveryMode() {
    apex_probe::record("recovery:" + std::to_string(apex_probe::state.config.recovery));
    return apex_probe::state.config.recovery;
}
inline int subcontexts = 0;
inline int InitializeSubcontexts() { apex_probe::record("InitializeSubcontexts"); return 1; }
struct ActionManager {
    static ActionManager& GetInstance() {
        static ActionManager value;
        apex_probe::record("ActionManager::GetInstance"); return value;
    }
};
struct ServiceList {
    static ServiceList& GetInstance() {
        static ServiceList value;
        apex_probe::record("ServiceList::GetInstance"); return value;
    }
};
inline void LoadBootScripts(ActionManager&, ServiceList&) { apex_probe::record("LoadBootScripts"); }
}
