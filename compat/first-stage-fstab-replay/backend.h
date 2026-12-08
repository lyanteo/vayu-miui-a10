// Diagnostic mock boundary, not an Android compatibility implementation.
// Source function bodies are generated separately from authenticated AOSP bytes.
#pragma once
#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <sys/mount.h>
#include <unistd.h>
#include <utility>
#include <vector>
#include <android-base/parseint.h>
#include <android-base/properties.h>
#include <android-base/stringprintf.h>
#include <android-base/strings.h>
#include <fstab/fstab.h>
#include <libgsi/libgsi.h>

// Logging is recorded on stderr; no Android logger/property area is linked.
#define LINFO std::cerr
#define LWARNING std::cerr
#define LERROR std::cerr
#define PERROR std::cerr
#define LOG(level) std::cerr
#define FS_MGR_CHECK(condition) do { if (!(condition)) throw std::runtime_error("source check failed"); } while (0)

namespace android::base {
bool ReadFileToString(const std::string&, std::string*);
}
bool fs_mgr_get_boot_config(const std::string&, std::string*);
bool fs_mgr_get_boot_config_from_kernel_cmdline(const std::string&, std::string*);
bool fs_mgr_update_for_slotselect(android::fs_mgr::Fstab*);
const std::string& get_android_dt_dir();
bool is_dt_compatible();
int replay_access(const char*, int);
FILE* replay_fopen(const char*, const char*);
FILE* replay_fmemopen(void*, size_t, const char*);
DIR* replay_opendir(const char*);
dirent* replay_readdir(DIR*);
int replay_closedir(DIR*);
long replay_sysconf(int);

using android::base::ParseByteCount;
using android::base::ParseInt;
using android::base::ReadFileToString;
using android::base::Split;
using android::base::StartsWith;
