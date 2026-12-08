cmake_minimum_required(VERSION 3.22)
project(stock_liblp_geometry_audit LANGUAGES C CXX ASM)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT DEFINED AOSP_ROOT)
  message(FATAL_ERROR "Hosted Linux and an authenticated AOSP_ROOT are required")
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
set(BORINGSSL_ROOT "${boringssl}/")
include("${boringssl}/android-sources.cmake")
add_library(stock_aosp_crypto STATIC ${crypto_sources} ${crypto_sources_linux_x86_64})
target_include_directories(stock_aosp_crypto PRIVATE "${boringssl}/src/crypto")
target_compile_definitions(stock_aosp_crypto PRIVATE BORINGSSL_IMPLEMENTATION
  BORINGSSL_SHARED_LIBRARY BORINGSSL_ANDROID_SYSTEM OPENSSL_SMALL _XOPEN_SOURCE=700)
target_compile_options(stock_aosp_crypto PRIVATE -fvisibility=hidden -Werror -Wno-unused-parameter)
# Preserve the visible R BoringSSL annotation warning with current host Clang;
# no upstream source is patched, and other diagnostics remain errors.
if(CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 15)
  target_compile_options(stock_aosp_crypto PRIVATE "$<$<COMPILE_LANGUAGE:C>:-Wno-error=array-parameter>")
endif()
# The pinned X509_NAME_print assigns/decrements l without reading it. Clang 13
# diagnoses this after Android R's Clang 11. Keep that warning visible only in
# the unchanged C translation unit; other sources and errors retain -Werror.
if(CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 13)
  set_property(SOURCE "${boringssl}/src/crypto/x509/t_x509.c" APPEND PROPERTY
    COMPILE_OPTIONS "$<$<COMPILE_LANGUAGE:C>:-Wno-error=unused-but-set-variable>")
endif()
set_target_properties(stock_aosp_crypto PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON)
target_link_libraries(stock_aosp_crypto PUBLIC Threads::Threads)
add_library(stock_aosp_fmt STATIC "${fmtlib}/src/format.cc")
target_compile_options(stock_aosp_fmt PRIVATE -fno-exceptions -UNDEBUG)
add_library(stock_aosp_log STATIC
  "${core}/liblog/log_event_list.cpp" "${core}/liblog/log_event_write.cpp"
  "${core}/liblog/logger_name.cpp" "${core}/liblog/logger_read.cpp"
  "${core}/liblog/logger_write.cpp" "${core}/liblog/logprint.cpp"
  "${core}/liblog/properties.cpp" "${core}/liblog/event_tag_map.cpp")
target_compile_definitions(stock_aosp_log PRIVATE LIBLOG_LOG_TAG=1006 SNET_EVENT_LOG_TAG=1397638484)
target_link_libraries(stock_aosp_log PUBLIC Threads::Threads)
add_library(stock_aosp_base STATIC
  "${core}/base/abi_compatibility.cpp" "${core}/base/chrono_utils.cpp"
  "${core}/base/cmsg.cpp" "${core}/base/file.cpp" "${core}/base/liblog_symbols.cpp"
  "${core}/base/logging.cpp" "${core}/base/mapped_file.cpp"
  "${core}/base/parsebool.cpp" "${core}/base/parsenetaddress.cpp"
  "${core}/base/process.cpp" "${core}/base/properties.cpp"
  "${core}/base/stringprintf.cpp" "${core}/base/strings.cpp"
  "${core}/base/threads.cpp" "${core}/base/test_utils.cpp" "${core}/base/errors_unix.cpp")
target_link_libraries(stock_aosp_base PUBLIC stock_aosp_log stock_aosp_fmt Threads::Threads ${CMAKE_DL_LIBS})
add_library(stock_aosp_sparse STATIC
  "${core}/libsparse/backed_block.cpp" "${core}/libsparse/output_file.cpp"
  "${core}/libsparse/sparse.cpp" "${core}/libsparse/sparse_crc32.cpp"
  "${core}/libsparse/sparse_err.cpp" "${core}/libsparse/sparse_read.cpp")
target_link_libraries(stock_aosp_sparse PUBLIC stock_aosp_base ZLIB::ZLIB)
add_library(stock_aosp_ext4 STATIC "${extras}/ext4_utils/ext4_utils.cpp"
  "${extras}/ext4_utils/wipe.cpp" "${extras}/ext4_utils/ext4_sb.cpp")
target_compile_options(stock_aosp_ext4 PRIVATE -fno-strict-aliasing)
target_link_libraries(stock_aosp_ext4 PUBLIC stock_aosp_base ZLIB::ZLIB)
add_library(stock_aosp_crypto_utils STATIC "${core}/libcrypto_utils/android_pubkey.c")
target_link_libraries(stock_aosp_crypto_utils PUBLIC stock_aosp_crypto)
add_library(stock_aosp_lp STATIC
  "${core}/fs_mgr/liblp/builder.cpp" "${core}/fs_mgr/liblp/images.cpp"
  "${core}/fs_mgr/liblp/partition_opener.cpp" "${core}/fs_mgr/liblp/property_fetcher.cpp"
  "${core}/fs_mgr/liblp/reader.cpp" "${core}/fs_mgr/liblp/utility.cpp" "${core}/fs_mgr/liblp/writer.cpp")
# The unchanged R utility.cpp uses std::find without including <algorithm>.
# Supply its standard declaration for this C++ source only; newer host headers
# need not preserve the transitive include from the original Android toolchain.
set_property(SOURCE "${core}/fs_mgr/liblp/utility.cpp" APPEND PROPERTY
  COMPILE_OPTIONS "$<$<COMPILE_LANGUAGE:CXX>:-include>" "$<$<COMPILE_LANGUAGE:CXX>:algorithm>")
# PartitionOpener is compiled only as an unchanged dependency. The harness
# passes retained ordinary read-only FDs through its denying adapter exclusively.
target_link_libraries(stock_aosp_lp PUBLIC stock_aosp_base stock_aosp_log stock_aosp_crypto_utils
  stock_aosp_sparse stock_aosp_ext4 stock_aosp_crypto ZLIB::ZLIB)
add_executable(stock-liblp-geometry-audit harness.cpp)
target_link_libraries(stock-liblp-geometry-audit PRIVATE stock_aosp_lp)
target_link_options(stock-liblp-geometry-audit PRIVATE "-Wl,-Map=${CMAKE_BINARY_DIR}/native-link.map")
