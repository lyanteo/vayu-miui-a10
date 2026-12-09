// Executes the pinned AOSP parser projection against one bounded memory fixture.
#include "backend.h"

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstddef>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <vector>

#define sysconf replay_sysconf
namespace android::fs_mgr {
namespace {
// Exact source bytes from fs_mgr_fstab.cpp, lines 52-296 and 425-509, are
// inserted here by the hosted builder after their full-file/range hashes pass.
#include "parser-projection.inc"
}

bool native_audit_parse(const std::string& input, Fstab* output) {
    FILE* stream = ::fmemopen(const_cast<char*>(input.data()), input.size(), "r");
    if (stream == nullptr) return false;
    const bool parsed = ReadFstabFile(stream, false, output);
    const int close_result = ::fclose(stream);
    return parsed && close_result == 0;
}

}

bool fs_mgr_update_for_slotselect(android::fs_mgr::Fstab* fstab) {
    // Slot resolution is outside this parser-only lane. Reject any fixture that
    // requests it; ordinary parser fixtures see a successful no-op boundary.
    for (const auto& entry : *fstab) {
        if (entry.fs_mgr_flags.slot_select || entry.fs_mgr_flags.slot_select_other) return false;
    }
    return true;
}
#undef sysconf

namespace {
constexpr size_t kMaximumInput = 65536;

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
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
        || ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0) {
        throw std::runtime_error("required syscall sandbox unavailable");
    }
}

std::string quote(const std::string& value) {
    constexpr char hex[] = "0123456789abcdef";
    std::string result = "\"";
    for (unsigned char c : value) {
        if (c == '"' || c == '\\') { result += '\\'; result += static_cast<char>(c); }
        else if (c < 32 || c > 126) {
            result += "\\u00"; result += hex[c >> 4]; result += hex[c & 15];
        } else result += static_cast<char>(c);
    }
    return result + '"';
}

const char* json_bool(bool value) {
    return value ? "true" : "false";
}

void write_entries(const android::fs_mgr::Fstab& entries) {
    std::cout << '[';
    bool first = true;
    for (const auto& entry : entries) {
        if (!first) std::cout << ',';
        first = false;
        const auto& flags = entry.fs_mgr_flags;
        std::cout << "{\"source\":" << quote(entry.blk_device)
                  << ",\"mountPoint\":" << quote(entry.mount_point)
                  << ",\"fsType\":" << quote(entry.fs_type)
                  << ",\"mountFlags\":" << entry.flags
                  << ",\"fsOptions\":" << quote(entry.fs_options)
                  << ",\"logicalName\":" << quote(entry.logical_partition_name)
                  << ",\"keyLoc\":" << quote(entry.key_loc)
                  << ",\"metadataKeyDir\":" << quote(entry.metadata_key_dir)
                  << ",\"metadataEncryption\":" << quote(entry.metadata_encryption)
                  << ",\"encryptionOptions\":" << quote(entry.encryption_options)
                  << ",\"vbmetaPartition\":" << quote(entry.vbmeta_partition)
                  << ",\"avbKeys\":" << quote(entry.avb_keys)
                  << ",\"length\":" << entry.length
                  << ",\"reservedSize\":" << entry.reserved_size
                  << ",\"zramSize\":" << entry.zram_size
                  << ",\"flags\":{"
                   << "\"wait\":" << json_bool(flags.wait)
                   << ",\"check\":" << json_bool(flags.check)
                   << ",\"firstStageMount\":" << json_bool(flags.first_stage_mount)
                   << ",\"logical\":" << json_bool(flags.logical)
                   << ",\"avb\":" << json_bool(flags.avb)
                   << ",\"formattable\":" << json_bool(flags.formattable)
                   << ",\"crypt\":" << json_bool(flags.crypt)
                   << ",\"forceCrypt\":" << json_bool(flags.force_crypt)
                   << ",\"forceFdeOrFbe\":" << json_bool(flags.force_fde_or_fbe)
                   << ",\"fileEncryption\":" << json_bool(flags.file_encryption)
                   << ",\"slotSelect\":" << json_bool(flags.slot_select)
                   << ",\"slotSelectOther\":" << json_bool(flags.slot_select_other)
                   << ",\"quota\":" << json_bool(flags.quota)
                   << ",\"lateMount\":" << json_bool(flags.late_mount)
                   << ",\"noFail\":" << json_bool(flags.no_fail)
                  << "}}";
    }
    std::cout << ']';
}
}

long replay_sysconf(int) {
    // Percentage-zram parsing would consult host memory. This lane forbids it.
    throw std::runtime_error("host sysconf is outside the parser audit boundary");
}

int main(int argc, char** argv) {
    try {
        std::setvbuf(stdout, nullptr, _IONBF, 0);
        std::setvbuf(stderr, nullptr, _IONBF, 0);
        std::cout.setf(std::ios::unitbuf);
        std::cerr.setf(std::ios::unitbuf);

        if (argc > 2 || (argc == 2 && std::string(argv[1]) != "--blocked-open-control")) {
            throw std::runtime_error("unsupported native argument");
        }
        std::string input;
        char byte;
        while (std::cin.get(byte)) {
            if (input.size() == kMaximumInput || byte == '\0') throw std::runtime_error("bounded text fixture required");
            input.push_back(byte);
        }
        if (input.empty()) throw std::runtime_error("nonempty text fixture required");
        sandbox();
        if (argc == 2) {
            ::syscall(SYS_openat, AT_FDCWD, "/first-stage-fstab-native-audit-forbidden", 0, 0);
            return 90;
        }

        android::fs_mgr::Fstab entries;
        const bool ok = android::fs_mgr::native_audit_parse(input, &entries);
        std::cout << "{\"schema\":1,\"sandbox\":true,\"ok\":" << (ok ? "true" : "false")
                  << ",\"entryCount\":" << entries.size() << ",\"entries\":";
        write_entries(entries);
        std::cout << "}\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "native parser harness rejected: " << error.what() << '\n';
        return 2;
    }
}
