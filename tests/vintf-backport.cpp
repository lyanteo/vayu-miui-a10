#include <stdint.h>
#include <stdio.h>

#include <string>
#include <vector>

#if defined(VINTF_LOCALE_HEADER_CONTROL)

#include <ctype.h>
#include <locale.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <locale>
#include <sstream>

#if !defined(__ANDROID__) || __ANDROID_API__ != 29
#error The locale header control requires Android API 29
#endif
#ifndef _LIBCPP_SUPPORT_XLOCALE_POSIX_L_FALLBACK_H
#error The old Q POSIX fallback must be skipped in this NDK header configuration
#endif

// Require every function formerly provided by the Q fallback to be declared by
// the real sysroot. These assertions provide no implementation or replacement.
#define REQUIRE_POSIX_LOCALE(name) static_assert(sizeof(&::name) > 0, #name " must be provided by bionic headers")
REQUIRE_POSIX_LOCALE(isalnum_l); REQUIRE_POSIX_LOCALE(isalpha_l); REQUIRE_POSIX_LOCALE(isblank_l);
REQUIRE_POSIX_LOCALE(iscntrl_l); REQUIRE_POSIX_LOCALE(isdigit_l); REQUIRE_POSIX_LOCALE(isgraph_l);
REQUIRE_POSIX_LOCALE(islower_l); REQUIRE_POSIX_LOCALE(isprint_l); REQUIRE_POSIX_LOCALE(ispunct_l);
REQUIRE_POSIX_LOCALE(isspace_l); REQUIRE_POSIX_LOCALE(isupper_l); REQUIRE_POSIX_LOCALE(isxdigit_l);
REQUIRE_POSIX_LOCALE(iswalnum_l); REQUIRE_POSIX_LOCALE(iswalpha_l); REQUIRE_POSIX_LOCALE(iswblank_l);
REQUIRE_POSIX_LOCALE(iswcntrl_l); REQUIRE_POSIX_LOCALE(iswdigit_l); REQUIRE_POSIX_LOCALE(iswgraph_l);
REQUIRE_POSIX_LOCALE(iswlower_l); REQUIRE_POSIX_LOCALE(iswprint_l); REQUIRE_POSIX_LOCALE(iswpunct_l);
REQUIRE_POSIX_LOCALE(iswspace_l); REQUIRE_POSIX_LOCALE(iswupper_l); REQUIRE_POSIX_LOCALE(iswxdigit_l);
REQUIRE_POSIX_LOCALE(toupper_l); REQUIRE_POSIX_LOCALE(tolower_l);
REQUIRE_POSIX_LOCALE(towupper_l); REQUIRE_POSIX_LOCALE(towlower_l);
REQUIRE_POSIX_LOCALE(strcoll_l); REQUIRE_POSIX_LOCALE(strxfrm_l); REQUIRE_POSIX_LOCALE(strftime_l);
REQUIRE_POSIX_LOCALE(wcscoll_l); REQUIRE_POSIX_LOCALE(wcsxfrm_l);
#undef REQUIRE_POSIX_LOCALE

int main() {
    // Naming __1 explicitly also makes an accidental NDK libc++ ABI a compile
    // failure. The executable is linked to the original donor libc++.so.
    std::__1::istringstream input("17 42");
    const std::__1::locale classic = std::__1::locale::classic();
    input.imbue(classic);
    int first = 0, second = 0;
    if (!(input >> first >> second) || first != 17 || second != 42) return 10;
    if (!std::__1::use_facet<std::__1::ctype<char>>(classic).is(std::__1::ctype_base::alpha, 'A')) return 11;
    locale_t locale = newlocale(LC_ALL_MASK, "C", nullptr);
    if (!locale) return 12;
    const bool classified = isalpha_l('A', locale) && isdigit_l('9', locale) && !isdigit_l('A', locale)
        && iswalpha_l(L'A', locale) && !iswalpha_l(L'9', locale)
        && tolower_l('A', locale) == 'a' && toupper_l('a', locale) == 'A'
        && towlower_l(L'A', locale) == L'a' && towupper_l(L'a', locale) == L'A';
    char narrow[16] = {};
    wchar_t wide[16] = {};
    const bool collated = strcoll_l("a", "b", locale) < 0 && wcscoll_l(L"a", L"b", locale) < 0
        && strxfrm_l(narrow, "abc", sizeof(narrow), locale) == 3 && strcmp(narrow, "abc") == 0
        && wcsxfrm_l(wide, L"abc", sizeof(wide) / sizeof(wide[0]), locale) == 3 && wcscmp(wide, L"abc") == 0;
    struct tm date = {};
    date.tm_year = 70; date.tm_mon = 0; date.tm_mday = 1;
    char year[16] = {};
    const bool formatted = strftime_l(year, sizeof(year), "%Y", &date, locale) == 4 && strcmp(year, "1970") == 0;
    freelocale(locale);
    if (!classified || !collated || !formatted) return 13;
    puts("VINTF_LOCALE_HEADER_CONTROL=ok");
    return 0;
}

#elif defined(VINTF_FQINSTANCE_Q_CONTROL)

#include <hidl-util/FqInstance.h>

// This translation unit deliberately uses the Q headers and original donor
// methods. Only opaque pointers and scalar values cross into the R control.
extern "C" size_t vintf_fqinstance_q_layout(unsigned index) {
    const size_t layout[] = {sizeof(android::FQName), alignof(android::FQName),
                             sizeof(android::FqInstance), alignof(android::FqInstance)};
    return index < 4 ? layout[index] : 0;
}

extern "C" void* vintf_fqinstance_q_create() {
    auto* object = new android::FqInstance;
    if (object->setTo("android.hardware.light@2.0::ILight/default")) return object;
    delete object;
    return nullptr;
}

extern "C" bool vintf_fqinstance_q_matches(const void* object, const char* expected) {
    return static_cast<const android::FqInstance*>(object)->string() == expected;
}

extern "C" void vintf_fqinstance_q_destroy(void* object) {
    delete static_cast<android::FqInstance*>(object);
}

#elif defined(VINTF_FQINSTANCE_R_CONTROL)

#include <hidl-util/FqInstance.h>

extern "C" size_t vintf_fqinstance_q_layout(unsigned index);
extern "C" void* vintf_fqinstance_q_create();
extern "C" bool vintf_fqinstance_q_matches(const void* object, const char* expected);
extern "C" void vintf_fqinstance_q_destroy(void* object);

int main() {
    const size_t rLayout[] = {sizeof(android::FQName), alignof(android::FQName),
                              sizeof(android::FqInstance), alignof(android::FqInstance)};
    size_t qLayout[4];
    for (unsigned i = 0; i < 4; ++i) {
        qLayout[i] = vintf_fqinstance_q_layout(i);
        if (qLayout[i] != rLayout[i]) {
            fprintf(stderr, "Q/R FqInstance layout differs at %u: %zu != %zu\n", i, qLayout[i], rLayout[i]);
            return 20;
        }
    }
    auto* object = static_cast<android::FqInstance*>(vintf_fqinstance_q_create());
    if (!object) return 21;
    const bool qRead = object->getFqName().string() == "android.hardware.light@2.0::ILight"
        && object->getInstance() == "default";
    android::FQName power;
    const bool rSet = power.setTo("android.hardware.power@1.3::IPower")
        && object->setTo(power, "secondary")
        && vintf_fqinstance_q_matches(object, "android.hardware.power@1.3::IPower/secondary");
    bool copied = false;
    if (rSet) {
        const android::FqInstance copy(*object);
        copied = copy.getFqName().string() == power.string()
            && vintf_fqinstance_q_matches(&copy, "android.hardware.power@1.3::IPower/secondary");
    }
    android::FQName nonInterface;
    const bool rejected = nonInterface.setTo("Type") && !object->setTo(nonInterface, "default");
    vintf_fqinstance_q_destroy(object);
    struct Control { const char* name; bool passed; };
    const Control controls[] = {{"layout", true}, {"q-object-r-read", qRead},
        {"r-set-q-read", rSet}, {"copy-round-trip", copied},
        {"invalid-instance-pair", rejected}, {"q-destroy", true}};
    printf("VINTF_FQINSTANCE_CONTROL={\"schema\":1,\"qLayout\":[%zu,%zu,%zu,%zu],"
           "\"rLayout\":[%zu,%zu,%zu,%zu],\"controls\":[",
           qLayout[0], qLayout[1], qLayout[2], qLayout[3],
           rLayout[0], rLayout[1], rLayout[2], rLayout[3]);
    bool passed = true;
    for (unsigned i = 0; i < sizeof(controls) / sizeof(controls[0]); ++i) {
        if (i) putchar(',');
        printf("{\"name\":\"%s\",\"passed\":%s}", controls[i].name, controls[i].passed ? "true" : "false");
        passed = passed && controls[i].passed;
    }
    printf("]}\n");
    return passed ? 0 : 22;
}

#else

#include <vintf/CompatibilityMatrix.h>
#include <vintf/HalManifest.h>
#include <vintf/parse_xml.h>

using namespace android::vintf;

// This harness uses the actual pinned R headers and typed objects. It neither
// calls VintfObject nor reads the runner's Android configuration or properties.
static void quoted(const std::string& text) {
    putchar('"');
    for (unsigned char c : text) {
        if (c == '"' || c == '\\') printf("\\%c", c);
        else if (c < 0x20) printf("\\u%04x", c);
        else putchar(c);
    }
    putchar('"');
}

static const char* formatName(HalFormat format) {
    switch (format) {
        case HalFormat::HIDL: return "hidl";
        case HalFormat::AIDL: return "aidl";
        case HalFormat::NATIVE: return "native";
    }
    return "unknown";
}

static void identity(HalFormat format, const std::string& package,
                     const std::string& interface, const std::string& instance,
                     bool regex, bool* first) {
    if (!*first) putchar(',');
    *first = false;
    printf("{\"format\":"); quoted(formatName(format));
    printf(",\"package\":"); quoted(package);
    printf(",\"interface\":"); quoted(interface);
    printf(",\"instance\":"); quoted(instance);
    printf(",\"regex\":%s}", regex ? "true" : "false");
}

static std::string manifest(const std::string& hal) {
    return "<manifest version=\"2.0\" type=\"device\">" + hal +
           "<sepolicy><version>30.0</version></sepolicy></manifest>";
}

static std::string aidl(const std::string& interface, const std::string& instance) {
    return "<hal format=\"aidl\"><name>android.hardware.light</name><interface><name>" +
           interface + "</name><instance>" + instance + "</instance></interface></hal>";
}

static int modelControls() {
    const std::string matrixXml =
        "<compatibility-matrix version=\"2.0\" type=\"framework\">" +
        aidl("ILights", "default") +
        "<sepolicy><kernel-sepolicy-version>0</kernel-sepolicy-version>"
        "<sepolicy-version>30.0</sepolicy-version></sepolicy></compatibility-matrix>";
    CompatibilityMatrix matrix;
    std::string error;
    if (!gCompatibilityMatrixConverter(&matrix, matrixXml, &error)) {
        fprintf(stderr, "Synthetic matrix parse failed: %s\n", error.c_str());
        return 6;
    }
    struct Control { const char* name; std::string xml; bool expected; };
    const std::vector<Control> controls{
        {"matching-aidl", manifest(aidl("ILights", "default")), true},
        {"different-instance", manifest(aidl("ILights", "other")), false},
        {"different-interface", manifest(aidl("ILight", "default")), false},
        {"missing-aidl", manifest(""), false},
        {"hidl-does-not-satisfy-aidl", manifest(
            "<hal format=\"hidl\"><name>android.hardware.light</name>"
            "<transport>hwbinder</transport><version>2.0</version><interface>"
            "<name>ILights</name><instance>default</instance></interface></hal>"), false},
    };
    bool passed = true;
    bool first = true;
    printf("VINTF_AIDL_MODEL_CONTROLS=[");
    for (const auto& control : controls) {
        HalManifest parsed;
        const bool accepted = gHalManifestConverter(&parsed, control.xml, &error);
        const bool compatible = accepted && parsed.checkCompatibility(matrix, &error);
        const bool instanceFound = accepted && parsed.hasAidlInstance(
            "android.hardware.light", "ILights", "default");
        const bool matches = accepted && compatible == control.expected
            && instanceFound == (std::string(control.name) == "matching-aidl");
        passed = passed && matches;
        if (!first) putchar(',');
        first = false;
        printf("{\"name\":"); quoted(control.name);
        printf(",\"passed\":%s,\"compatible\":%s,\"instanceFound\":%s}",
               matches ? "true" : "false", compatible ? "true" : "false", instanceFound ? "true" : "false");
    }
    printf("]\n");
    return passed ? 0 : 7;
}

int main(int argc, char** argv) {
    if (argc == 2 && std::string(argv[1]) == "--model-controls") return modelControls();
    if (argc != 4) return 1;
    FILE* input = fopen(argv[1], "rb");
    if (!input) return 2;
    std::string xml;
    char buffer[4096];
    size_t size;
    while ((size = fread(buffer, 1, sizeof(buffer), input))) xml.append(buffer, size);
    const bool failed = ferror(input);
    fclose(input);
    if (failed) return 3;
    const std::string root = argv[2];
    const std::string type = argv[3];
    if ((root != "manifest" && root != "compatibility-matrix") ||
        (type != "device" && type != "framework")) return 4;
    const SchemaType expectedType = type == "device" ? SchemaType::DEVICE : SchemaType::FRAMEWORK;
    HalManifest manifest;
    CompatibilityMatrix matrix;
    std::string error;
    const bool parsed = root == "manifest" ? gHalManifestConverter(&manifest, xml, &error)
                                          : gCompatibilityMatrixConverter(&matrix, xml, &error);
    const bool typeMatches = !parsed || (root == "manifest" ? manifest.type() : matrix.type()) == expectedType;
    printf("VINTF_BACKPORT_RESULT={\"schema\":1,\"parsed\":%s,\"typeMatches\":%s,\"instances\":[",
           parsed ? "true" : "false", typeMatches ? "true" : "false");
    bool first = true;
    if (parsed && root == "manifest") {
        manifest.forEachInstance([&](const ManifestInstance& item) {
            identity(item.format(), item.package(), item.interface(), item.instance(), false, &first);
            return true;
        });
    } else if (parsed) {
        matrix.forEachInstance([&](const MatrixInstance& item) {
            identity(item.format(), item.package(), item.interface(),
                     item.isRegex() ? item.regexPattern() : item.exactInstance(), item.isRegex(), &first);
            return true;
        });
    }
    printf("],\"error\":"); quoted(error);
    printf("}\n");
    return typeMatches ? 0 : 5;
}

#endif
