// Host-only parser harness boundary. No Android filesystem or device backend.
#pragma once

#include <algorithm>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <sys/mount.h>

#include <fstab/fstab.h>
#include <android-base/file.h>
#include <android-base/parseint.h>
#include <android-base/strings.h>

// AOSP logging ends a statement with a newline. Keep that boundary even when
// the unchanged parser expression itself has no trailing '\n'.
class NativeAuditLogLine {
  public:
    std::ostream& stream() { return std::cerr; }
    ~NativeAuditLogLine() { std::cerr << '\n'; }
};

#define LWARNING ::NativeAuditLogLine().stream()
#define LERROR ::NativeAuditLogLine().stream()
#define PERROR ::NativeAuditLogLine().stream()

long replay_sysconf(int);

namespace android::fs_mgr {
bool native_audit_parse(const std::string&, Fstab*);
}
bool fs_mgr_update_for_slotselect(android::fs_mgr::Fstab*);
