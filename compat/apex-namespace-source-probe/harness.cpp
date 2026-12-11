// Host x86-64 only. Native compilation/execution belongs exclusively to the runner workflow.
#include "backend.h"
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <cstddef>
#include <cstdio>
#include <iostream>

#if !defined(__linux__) || !defined(__x86_64__) || defined(__ANDROID__)
#error This source projection is exclusively for a Linux x86-64 host runner.
#endif

#include "projection.inc"

namespace {
void sandbox() {
    const sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
        // Allow output only to the process's existing stdout/stderr pipes.
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_write, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 2, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
#define ALLOW(n) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##n, 0, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
        ALLOW(brk), ALLOW(mmap), ALLOW(mprotect), ALLOW(munmap), ALLOW(mremap), ALLOW(madvise),
        ALLOW(futex), ALLOW(rt_sigaction), ALLOW(rt_sigprocmask), ALLOW(rt_sigreturn),
        ALLOW(exit), ALLOW(exit_group),
#undef ALLOW
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    };
    sock_fprog program = {static_cast<unsigned short>(sizeof(filter) / sizeof(filter[0])), const_cast<sock_filter*>(filter)};
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
        || ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0) throw std::runtime_error("required sandbox unavailable");
}
int number(const char* text, int minimum, int maximum) {
    const std::string value(text);
    if (value != "-1" && value != "0" && value != "1" && value != "2") throw std::runtime_error("bounded numeric argument required");
    const int result = value == "-1" ? -1 : value[0] - '0';
    if (result < minimum || result > maximum) throw std::runtime_error("argument outside range");
    return result;
}
std::string quote(const std::string& value) {
    std::string result = "\"";
    for (const unsigned char c : value) {
        if (c < 32 || c > 126) throw std::runtime_error("ASCII output required");
        if (c == '\\' || c == '"') result += '\\';
        result += static_cast<char>(c);
    }
    return result + '"';
}
}

int main(int argc, char** argv) {
    try {
        std::setvbuf(stdout, nullptr, _IONBF, 0);
        std::setvbuf(stderr, nullptr, _IONBF, 0);
        std::cout.setf(std::ios::unitbuf);
        std::cerr.setf(std::ios::unitbuf);
        // Warm standard streams before rejecting every filesystem syscall.
        std::cout << ""; std::cerr << "";
        if (argc == 2 && std::string(argv[1]) == "--blocked-getpid-control") {
            sandbox();
            ::syscall(SYS_getpid);  // No file/device/namespace operation, killed by the allowlist.
            return 90;
        }
        if (argc != 12) throw std::runtime_error("exact bounded fixture arguments required");
        auto& config = apex_probe::state.config;
        config.mode = argv[1]; config.apex = argv[2];
        if ((config.mode != "setup" && config.mode != "shared" && config.mode != "private")
            || (config.apex != "absent" && config.apex != "directory" && config.apex != "mount")) throw std::runtime_error("unknown fixture mode");
        config.root_fail = number(argv[3], 0, 1); config.apex_fail = number(argv[4], 0, 1);
        config.property = number(argv[5], -1, 1); config.recovery = number(argv[6], 0, 1);
        config.open_fail = number(argv[7], 0, 2); config.link_fail = number(argv[8], 0, 2);
        config.unshare_fail = number(argv[9], 0, 1); config.setns_fail = number(argv[10], 0, 1);
        config.recursive = number(argv[11], 0, 1);
        sandbox();
        bool result = true, fatal = false;
        try {
            if (config.mode == "setup") android::init::ProbeSecondStageOrdering();
            else if (config.mode == "shared") result = android::init::MakeShared("/probe", config.recursive);
            else result = android::init::MakePrivate("/probe", config.recursive);
        } catch (const apex_probe::Fatal&) { fatal = true; result = false; }
        using namespace android::init;
        std::cout << "{\"schema\":1,\"sandbox\":true,\"result\":" << (result ? "true" : "false")
            << ",\"fatal\":" << (fatal ? "true" : "false")
            << ",\"fds\":[" << bootstrap_ns_fd.peek() << ',' << default_ns_fd.peek() << ']'
            << ",\"ids\":[" << quote(bootstrap_ns_id) << ',' << quote(default_ns_id) << ']'
            << ",\"currentNamespace\":" << apex_probe::state.current_namespace << ",\"events\":[";
        bool first = true;
        for (const auto& event : apex_probe::state.events) {
            if (!first) std::cout << ',';
            first = false; std::cout << quote(event);
        }
        std::cout << "]}\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "apex namespace source probe rejected: " << error.what() << '\n';
        return 2;
    }
}
