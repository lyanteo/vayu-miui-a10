#include <stdint.h>
#include <stdio.h>

#include <string>
#include <vector>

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
