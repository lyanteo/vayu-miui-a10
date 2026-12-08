// Host fixture driver. This is not init and contains no mount/exec/recovery backend.
#include "projected.inc"
#include <cstddef>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

namespace {
constexpr size_t kMaxInput = 262144, kMaxRows = 1024, kMaxTrace = 4096;
std::map<std::string, std::string> files, properties, post_files;
std::map<std::string, std::vector<std::string>> directories;
std::vector<std::string> io_trace, dt_texts;
bool post_view = false;
struct Directory { std::vector<std::string> names; size_t next = 0; dirent row = {}; };
std::set<Directory*> open_directories;
struct Function { void* address; const char* name; };
Function functions[16];
size_t function_count = 0, call_count = 0;
const char* calls[kMaxTrace];
enum class EventKind { Enter, Exit, DtStream };
struct Event { EventKind kind; size_t call; size_t stream; };
Event events[kMaxTrace];
size_t event_count = 0, depth = 0, active_calls[64];
bool recording = false, exhausted = false;

__attribute__((no_instrument_function)) void event(EventKind kind, size_t call, size_t stream = 0) {
    if (event_count == kMaxTrace) exhausted = true;
    else events[event_count++] = {kind, call, stream};
}

void io(const std::string& event) {
    if (io_trace.size() >= kMaxTrace) throw std::runtime_error("I/O trace budget");
    io_trace.push_back(event);
}
std::string unhex(const std::string& value) {
    if (value.size() % 2 || value.size() > 131072) throw std::runtime_error("invalid hex length");
    std::string result;
    for (size_t i = 0; i < value.size(); i += 2) {
        auto digit = [](char c) -> unsigned {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            throw std::runtime_error("invalid hex digit");
        };
        result += static_cast<char>((digit(value[i]) << 4) | digit(value[i + 1]));
    }
    return result;
}
bool safe_path(const std::string& s) {
    if (s.empty() || s[0] != '/' || s.size() >= 512 || s.back() == '/') return false;
    const auto parts = android::base::Split(s.substr(1), "/");
    for (const auto& part : parts) {
        if (part.empty() || part == "." || part == "..") return false;
        for (unsigned char c : part) {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                  || std::strchr("_@#,+.:-", c))) return false;
            if (!c) return false;
        }
    }
    return true;
}
std::string quote(const std::string& s) {
    std::string r = "\"";
    constexpr char hex[] = "0123456789abcdef";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { r += '\\'; r += static_cast<char>(c); }
        else if (c < 32 || c > 126) { r += "\\u00"; r += hex[c >> 4]; r += hex[c & 15]; }
        else r += static_cast<char>(c);
    }
    return r + "\"";
}
void entries(const android::fs_mgr::Fstab& fstab) {
    std::cout << '[';
    bool first = true;
    for (const auto& e : fstab) {
        if (!first) std::cout << ',';
        first = false;
        std::cout << "{\"source\":" << quote(e.blk_device) << ",\"mountPoint\":" << quote(e.mount_point)
            << ",\"fsType\":" << quote(e.fs_type) << ",\"mountFlags\":" << e.flags
            << ",\"fsOptions\":" << quote(e.fs_options) << ",\"logicalName\":" << quote(e.logical_partition_name)
            << ",\"vbmetaPartition\":" << quote(e.vbmeta_partition) << ",\"avbKeys\":" << quote(e.avb_keys)
            << ",\"firstStage\":" << e.fs_mgr_flags.first_stage_mount
            << ",\"wait\":" << e.fs_mgr_flags.wait << ",\"avb\":" << e.fs_mgr_flags.avb
            << ",\"logical\":" << e.fs_mgr_flags.logical << ",\"formattable\":" << e.fs_mgr_flags.formattable << '}';
    }
    std::cout << ']';
}

// Default kill: actual filesystem/device/network/process/kernel-control calls are unavailable.
void sandbox() {
    const sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
#define ALLOW(n) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##n, 0, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
        ALLOW(read), ALLOW(write), ALLOW(close), ALLOW(brk), ALLOW(mmap), ALLOW(mprotect),
        ALLOW(munmap), ALLOW(mremap), ALLOW(madvise), ALLOW(futex), ALLOW(rt_sigaction),
        ALLOW(rt_sigprocmask), ALLOW(rt_sigreturn), ALLOW(exit), ALLOW(exit_group),
#undef ALLOW
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    };
    sock_fprog program = {static_cast<unsigned short>(sizeof(filter) / sizeof(filter[0])),
                          const_cast<sock_filter*>(filter)};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program)) {
        throw std::runtime_error("required host syscall filter unavailable");
    }
}
}

extern "C" __attribute__((no_instrument_function)) void __cyg_profile_func_enter(void* fn, void*) {
    if (!recording || exhausted) return;
    for (size_t i = 0; i < function_count; ++i) {
        if (functions[i].address == fn) {
            if (call_count == kMaxTrace || depth == 64) exhausted = true;
            else {
                calls[call_count] = functions[i].name;
                event(EventKind::Enter, call_count);
                active_calls[depth++] = call_count++;
            }
            break;
        }
    }
}
extern "C" __attribute__((no_instrument_function)) void __cyg_profile_func_exit(void* fn, void*) {
    if (!recording || exhausted) return;
    for (size_t i = 0; i < function_count; ++i) {
        if (functions[i].address == fn) {
            if (!depth || calls[active_calls[depth - 1]] != functions[i].name) exhausted = true;
            else event(EventKind::Exit, active_calls[--depth]);
            break;
        }
    }
}

namespace android::base {
bool ReadFileToString(const std::string& path, std::string* out) {
    io("read|" + path);
    auto& view = post_view ? post_files : files;
    const auto row = view.find(path);
    if (row == view.end()) { errno = ENOENT; return false; }
    *out = row->second;
    return true;
}
std::string GetProperty(const std::string& key, const std::string& fallback) {
    io("property|" + key);
    const auto row = properties.find(key);
    return row == properties.end() || row->second.empty() ? fallback : row->second;
}
}
namespace android::fs_mgr {
// A deliberate failing boundary. DSU is excluded, never simulated as successful.
void TransformFstabForDsu(Fstab*, const std::vector<std::string>&) {
    throw std::runtime_error("DSU transformation outside bounded replay");
}
}
int replay_access(const char* name, int mode) {
    if (mode != F_OK) throw std::runtime_error("unexpected access mode");
    io(std::string("access|") + name);
    auto& view = post_view ? post_files : files;
    if (view.count(name) || (!post_view && directories.count(name))) return 0;
    errno = ENOENT; return -1;
}
FILE* replay_fopen(const char* name, const char* mode) {
    if (std::string(mode) != "re") throw std::runtime_error("unexpected fopen mode");
    io(std::string("fopen|") + name);
    auto& view = post_view ? post_files : files;
    auto row = view.find(name);
    if (row == view.end()) { errno = ENOENT; return nullptr; }
    return ::fmemopen(row->second.data(), row->second.size(), "r");
}
FILE* replay_fmemopen(void* bytes, size_t length, const char* mode) {
    if (length > 65536 || std::string(mode) != "r" || dt_texts.size() >= 4) {
        throw std::runtime_error("memory parser stream bound");
    }
    dt_texts.emplace_back(static_cast<const char*>(bytes), length);
    if (!recording || !depth) throw std::runtime_error("unbound DT stream event");
    event(EventKind::DtStream, active_calls[depth - 1], dt_texts.size() - 1);
    io("memory-parser-stream");
    return ::fmemopen(bytes, length, mode);
}
DIR* replay_opendir(const char* name) {
    io(std::string("opendir|") + name);
    auto row = directories.find(name);
    if (row == directories.end()) { errno = ENOENT; return nullptr; }
    auto* d = new Directory{row->second};
    open_directories.insert(d);
    return reinterpret_cast<DIR*>(d);
}
dirent* replay_readdir(DIR* handle) {
    auto* d = reinterpret_cast<Directory*>(handle);
    if (!open_directories.count(d)) throw std::runtime_error("unknown mock directory");
    if (d->next == d->names.size()) return nullptr;
    const std::string& name = d->names[d->next++];
    d->row.d_type = DT_DIR;
    std::memcpy(d->row.d_name, name.c_str(), name.size() + 1);
    return &d->row;
}
int replay_closedir(DIR* handle) {
    auto* d = reinterpret_cast<Directory*>(handle);
    if (!open_directories.erase(d)) throw std::runtime_error("unknown mock close");
    delete d; return 0;
}
long replay_sysconf(int) { throw std::runtime_error("zram host memory query outside bounded replay"); }

int main(int argc, char** argv) {
    try {
        // Initialize stdio buffering before sandboxing; all fixtures arrive on this pipe.
        setvbuf(stdout, nullptr, _IONBF, 0);
        setvbuf(stderr, nullptr, _IONBF, 0);
        std::cout.setf(std::ios::unitbuf);
        std::cerr.setf(std::ios::unitbuf);
        std::string input, line, mode;
        bool post = false;
        size_t rows = 0;
        char byte;
        while (std::cin.get(byte)) {
            if (input.size() == kMaxInput) throw std::runtime_error("fixture byte budget");
            input.push_back(byte);
        }
        std::istringstream fixture_stream(input);
        while (std::getline(fixture_stream, line)) {
            if (++rows > kMaxRows) throw std::runtime_error("fixture row budget");
            auto fields = android::base::Split(line, "\t");
            if (fields.size() != 3) throw std::runtime_error("fixture fields");
            auto key = unhex(fields[1]), value = unhex(fields[2]);
            if (fields[0] == "M") {
                if (!mode.empty() || key != "entry" || (value != "first" && value != "default")) {
                    throw std::runtime_error("fixture entry point");
                }
                mode = value;
            } else if (fields[0] == "S") {
                if (post || key != "post" || value != "1") throw std::runtime_error("fixture post view");
                post = true;
            } else if (fields[0] == "P") {
                if (key.rfind("ro.", 0) != 0 || key.find('\0') != key.npos || value.find('\0') != value.npos
                    || !properties.emplace(key, value).second) throw std::runtime_error("fixture property");
            } else if (fields[0] == "D") {
                if (!safe_path(key) || files.count(key) || directories.count(key)) throw std::runtime_error("fixture directory");
                auto names = value.empty() ? std::vector<std::string>{} : android::base::Split(value, ",");
                std::set<std::string> unique;
                for (const auto& name : names) {
                    if (name.empty() || name.size() > 200 || name[0] == '.' || name.find('/') != name.npos
                        || !safe_path("/" + name) || !unique.insert(name).second) throw std::runtime_error("fixture child");
                }
                directories.emplace(key, std::move(names));
            } else if (fields[0] == "F" || fields[0] == "V") {
                auto& view = fields[0] == "F" ? files : post_files;
                if (!safe_path(key) || directories.count(key) || !view.emplace(key, value).second) {
                    throw std::runtime_error("fixture file");
                }
            } else throw std::runtime_error("unknown fixture record");
        }
        if (argc > 2 || (argc == 2 && std::string(argv[1]) != "--blocked-open-control")) {
            throw std::runtime_error("unknown native argument");
        }
        if (mode.empty() || !files.count("/proc/cmdline")) throw std::runtime_error("explicit cmdline fixture required");
        sandbox();
        if (argc == 2) {
            // Must die with SIGSYS before the host can open this ordinary path.
            syscall(SYS_openat, -100, "/first-stage-fstab-replay-forbidden-host-open", 0, 0);
            return 90;
        }
        auto add = [](auto fn, const char* name) { functions[function_count++] = {reinterpret_cast<void*>(fn), name}; };
        using namespace android::fs_mgr;
        add(&android::init::ReadFirstStageFstab, "ReadFirstStageFstab");
        add(&ReadDefaultFstab, "ReadDefaultFstab");
        add(static_cast<bool (*)(Fstab*, bool)>(&ReadFstabFromDt), "ReadFstabFromDt(parsed)");
        add(static_cast<std::string (*)()>(&ReadFstabFromDt), "ReadFstabFromDt(text)");
        add(&ReadFstabFile, "ReadFstabFile");
        add(&ReadFstabFromFile, "ReadFstabFromFile");
        add(&GetFstabPath, "GetFstabPath");
        add(&fs_mgr_get_boot_config, "fs_mgr_get_boot_config");
        add(&fs_mgr_update_for_slotselect, "fs_mgr_update_for_slotselect");
#ifndef NO_SKIP_MOUNT
        add(&SkipMountingPartitions, "SkipMountingPartitions");
#endif
        Fstab result;
        recording = true;
        bool ok = true;
        if (mode == "first") result = android::init::ReadFirstStageFstab();
        else ok = ReadDefaultFstab(&result);
        const Fstab before = result;
        if (post) {
            io("hypothetical-post-view-no-switch-root-executed");
            post_view = true;
#ifndef NO_SKIP_MOUNT
            ok = SkipMountingPartitions(&result) && ok;
#endif
        }
        recording = false;
        if (exhausted || depth || !open_directories.empty()) throw std::runtime_error("native exhaustion or unclosed source/mock directory");
        std::cout << "{\"schema\":1,\"sandbox\":true,\"ok\":" << (ok ? "true" : "false")
            << ",\"entries\":";
        entries(result);
        std::cout << ",\"beforePost\":"; entries(before);
        std::cout << ",\"calls\":[";
        for (size_t i = 0; i < call_count; ++i) { if (i) std::cout << ','; std::cout << quote(calls[i]); }
        std::cout << "],\"io\":[";
        for (size_t i = 0; i < io_trace.size(); ++i) { if (i) std::cout << ','; std::cout << quote(io_trace[i]); }
        std::cout << "],\"dtTextStreams\":[";
        for (size_t i = 0; i < dt_texts.size(); ++i) { if (i) std::cout << ','; std::cout << quote(dt_texts[i]); }
        std::cout << "],\"events\":[";
        for (size_t i = 0; i < event_count; ++i) {
            if (i) std::cout << ',';
            const auto& e = events[i];
            std::cout << "{\"kind\":" << quote(e.kind == EventKind::Enter ? "enter" : e.kind == EventKind::Exit ? "exit" : "dt-stream")
                << ",\"call\":" << e.call;
            if (e.kind == EventKind::DtStream) std::cout << ",\"stream\":" << e.stream;
            std::cout << '}';
        }
        std::cout << "]}\n";
        return 0;
    } catch (const std::exception& e) {
        recording = false;
        std::cerr << "fstab replay rejected: " << e.what() << '\n';
        return 2;
    }
}
