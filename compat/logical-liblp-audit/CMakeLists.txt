cmake_minimum_required(VERSION 3.22)
project(logical_liblp_audit LANGUAGES C CXX ASM)

# This builds every Linux-host source listed by the pinned Android.bp files.
# There is no substitute allocator, generated Android provider or ROM payload.
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT DEFINED AOSP_ROOT)
  message(FATAL_ERROR "GitHub-hosted Linux and an authenticated AOSP_ROOT are required")
endif()
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
add_compile_definitions(_GNU_SOURCE _FILE_OFFSET_BITS=64 _LARGEFILE64_SOURCE)
add_compile_options(-Wall -Wextra -Wno-unused-parameter -Wno-deprecated-declarations)
find_package(ZLIB REQUIRED)
find_package(Threads REQUIRED)

set(core "${AOSP_ROOT}/core")
set(extras "${AOSP_ROOT}/extras")
set(fmtlib "${AOSP_ROOT}/fmtlib")
set(boringssl "${AOSP_ROOT}/boringssl")
include_directories(
  "${core}/base/include" "${core}/liblog/include" "${core}/libcutils/include"
  "${core}/libutils/include" "${core}/include" "${core}/libsystem/include"
  "${core}/libsparse/include" "${core}/libcrypto_utils/include"
  "${core}/fs_mgr/liblp/include" "${core}/fs_mgr/liblp"
  "${extras}/ext4_utils/include" "${fmtlib}/include" "${boringssl}/src/include")

# AOSP's generated Android source manifest supplies the real libcrypto C and
# matching Linux x86_64 assembly files for this Ubuntu-hosted control. It avoids
# the upstream all-target test build while keeping the implementation and
# compile unit list on the exact Android R source tree.
set(BORINGSSL_ROOT "${boringssl}/")
include("${boringssl}/android-sources.cmake")
add_library(aosp_boringssl_crypto STATIC ${crypto_sources} ${crypto_sources_linux_x86_64})
target_include_directories(aosp_boringssl_crypto PRIVATE "${boringssl}/src/crypto")
target_compile_definitions(aosp_boringssl_crypto PRIVATE BORINGSSL_IMPLEMENTATION
  BORINGSSL_SHARED_LIBRARY BORINGSSL_ANDROID_SYSTEM OPENSSL_SMALL _XOPEN_SOURCE=700)
# Android R's pinned Soong toolchain is Clang 11.0.2 (clang-r383902b), which
# predates Clang 15's -Warray-parameter diagnostic. The pinned private
# bn/internal.h declaration says a[4], while both implementations say a[8]; C
# adjusts these non-static array parameters to the same pointer type, and every
# pinned caller passes eight words. Keep newer Clang's warning visible without
# making this pre-existing annotation mismatch fatal; retain all other -Werror
# checks and leave the upstream provider sources unchanged.
target_compile_options(aosp_boringssl_crypto PRIVATE -fvisibility=hidden -Werror
  -Wno-unused-parameter)
if(CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 15)
  target_compile_options(aosp_boringssl_crypto PRIVATE
    "$<$<COMPILE_LANGUAGE:C>:-Wno-error=array-parameter>")
endif()
# The pinned t_x509.c X509_NAME_print assigns/decrements l but never reads it.
# Clang 13 introduced -Wunused-but-set-variable after Android R's Clang 11.
# Keep that warning visible only in this unchanged C translation unit; all
# other sources and diagnostics retain the target's -Werror policy.
if(CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 13)
  set_property(SOURCE "${boringssl}/src/crypto/x509/t_x509.c" APPEND PROPERTY
    COMPILE_OPTIONS "$<$<COMPILE_LANGUAGE:C>:-Wno-error=unused-but-set-variable>")
endif()
set_target_properties(aosp_boringssl_crypto PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON)
target_link_libraries(aosp_boringssl_crypto PUBLIC Threads::Threads)

add_library(aosp_fmt STATIC "${fmtlib}/src/format.cc")
target_compile_options(aosp_fmt PRIVATE -fno-exceptions -UNDEBUG)
add_library(aosp_log STATIC
  "${core}/liblog/log_event_list.cpp" "${core}/liblog/log_event_write.cpp"
  "${core}/liblog/logger_name.cpp" "${core}/liblog/logger_read.cpp"
  "${core}/liblog/logger_write.cpp" "${core}/liblog/logprint.cpp"
  "${core}/liblog/properties.cpp" "${core}/liblog/event_tag_map.cpp")
target_compile_definitions(aosp_log PRIVATE LIBLOG_LOG_TAG=1006 SNET_EVENT_LOG_TAG=1397638484)
target_link_libraries(aosp_log PUBLIC Threads::Threads)
add_library(aosp_base STATIC
  "${core}/base/abi_compatibility.cpp" "${core}/base/chrono_utils.cpp"
  "${core}/base/cmsg.cpp" "${core}/base/file.cpp" "${core}/base/liblog_symbols.cpp"
  "${core}/base/logging.cpp" "${core}/base/mapped_file.cpp"
  "${core}/base/parsebool.cpp" "${core}/base/parsenetaddress.cpp"
  "${core}/base/process.cpp" "${core}/base/properties.cpp"
  "${core}/base/stringprintf.cpp" "${core}/base/strings.cpp"
  "${core}/base/threads.cpp" "${core}/base/test_utils.cpp" "${core}/base/errors_unix.cpp")
target_link_libraries(aosp_base PUBLIC aosp_log aosp_fmt Threads::Threads ${CMAKE_DL_LIBS})
add_library(aosp_sparse STATIC
  "${core}/libsparse/backed_block.cpp" "${core}/libsparse/output_file.cpp"
  "${core}/libsparse/sparse.cpp" "${core}/libsparse/sparse_crc32.cpp"
  "${core}/libsparse/sparse_err.cpp" "${core}/libsparse/sparse_read.cpp")
target_link_libraries(aosp_sparse PUBLIC aosp_base ZLIB::ZLIB)
add_library(aosp_ext4_utils STATIC
  "${extras}/ext4_utils/ext4_utils.cpp" "${extras}/ext4_utils/wipe.cpp"
  "${extras}/ext4_utils/ext4_sb.cpp")
target_compile_options(aosp_ext4_utils PRIVATE -fno-strict-aliasing)
target_link_libraries(aosp_ext4_utils PUBLIC aosp_base ZLIB::ZLIB)
add_library(aosp_crypto_utils STATIC "${core}/libcrypto_utils/android_pubkey.c")
target_link_libraries(aosp_crypto_utils PUBLIC aosp_boringssl_crypto)
add_library(aosp_lp STATIC
  "${core}/fs_mgr/liblp/builder.cpp" "${core}/fs_mgr/liblp/images.cpp"
  "${core}/fs_mgr/liblp/partition_opener.cpp" "${core}/fs_mgr/liblp/property_fetcher.cpp"
  "${core}/fs_mgr/liblp/reader.cpp" "${core}/fs_mgr/liblp/utility.cpp"
  "${core}/fs_mgr/liblp/writer.cpp")
# utility.cpp uses std::find without including <algorithm>. Android R's libc++
# <vector> supplies it transitively; the Linux host STL need not. Supply only
# the standard header to this translation unit, keeping its source unchanged.
set_property(SOURCE "${core}/fs_mgr/liblp/utility.cpp" APPEND PROPERTY
  COMPILE_OPTIONS -include algorithm)
target_link_libraries(aosp_lp PUBLIC aosp_base aosp_log aosp_crypto_utils aosp_sparse
  aosp_ext4_utils aosp_boringssl_crypto ZLIB::ZLIB)
add_executable(logical-liblp-audit harness.cpp)
target_link_libraries(logical-liblp-audit PRIVATE aosp_lp)
target_link_options(logical-liblp-audit PRIVATE "-Wl,-Map=${CMAKE_BINARY_DIR}/native-link.map")
