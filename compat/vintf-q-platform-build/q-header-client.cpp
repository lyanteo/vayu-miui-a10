// Q0: compiled independently with a frozen copy of original AOSP Q headers.
// The library is unchanged. Only Q's existing test friends inject dependencies.
#include <stdint.h>
#include <stdio.h>

#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include <hidl-util/FqInstance.h>
#include <vintf/VintfObject.h>
#include <vintf/parse_xml.h>

using namespace android;
using namespace android::vintf;

namespace {
const char* kPackage = "android.hardware.light";
const char* kInterface = "ILight";
const std::string kDeviceManifest =
    "<manifest version=\"1.0\" type=\"device\" target-level=\"4\">"
    "<hal format=\"hidl\"><name>android.hardware.light</name><transport>hwbinder</transport>"
    "<version>2.0</version><interface><name>ILight</name><instance>default</instance></interface></hal>"
    "<sepolicy><version>29.0</version></sepolicy></manifest>";
const std::string kFrameworkManifest =
    "<manifest version=\"1.0\" type=\"framework\">"
    "<hal format=\"hidl\"><name>android.frameworks.q0</name><transport>hwbinder</transport>"
    "<version>1.0</version><interface><name>IQ0</name><instance>default</instance></interface></hal></manifest>";
const std::string kDeviceMatrix =
    "<compatibility-matrix version=\"1.0\" type=\"device\">"
    "<hal format=\"hidl\" optional=\"false\"><name>android.frameworks.q0</name><version>1.0</version>"
    "<interface><name>IQ0</name><instance>default</instance></interface></hal></compatibility-matrix>";
const std::string kFrameworkMatrix =
    "<compatibility-matrix version=\"1.0\" type=\"framework\" level=\"4\">"
    "<hal format=\"hidl\" optional=\"false\"><name>android.hardware.light</name><version>2.0</version>"
    "<interface><name>ILight</name><instance>default</instance></interface></hal>"
    "<kernel version=\"4.14.0\"><config><key>CONFIG_Q0</key><value type=\"tristate\">y</value></config></kernel>"
    "<sepolicy><kernel-sepolicy-version>30</kernel-sepolicy-version><sepolicy-version>29.0</sepolicy-version></sepolicy>"
    "<avb><vbmeta-version>1.0</vbmeta-version></avb></compatibility-matrix>";

std::vector<std::string> package() {
    return {kDeviceManifest, kFrameworkManifest, kDeviceMatrix, kFrameworkMatrix};
}

std::string replace(std::string text, const std::string& from, const std::string& to) {
    auto at = text.find(from);
    if (at == std::string::npos) return "<replacement-target-missing>";
    text.replace(at, from.size(), to);
    return text;
}

void quoted(const std::string& text) {
    putchar('"');
    for (unsigned char c : text) {
        if (c == '"' || c == '\\') printf("\\%c", c);
        else if (c < 32 || c >= 127) printf("\\u%04x", c);
        else putchar(c);
    }
    putchar('"');
}

struct Subcase {
    std::string name;
    bool passed;
    std::string detail;
};
struct Observation {
    std::string name;
    bool passed;
    int32_t status;
    std::string error;
    std::vector<std::string> reads;
    std::vector<std::string> properties;
    std::vector<uint32_t> runtimeFlags;
    unsigned factories = 0;
    std::vector<Subcase> subcases;
};
std::vector<Observation> observations;

void simple(const char* name, bool passed) {
    observations.push_back({name, passed, passed ? 0 : 1, "", {}, {}, {}, 0});
}

void subcase(Observation& row, const char* name, bool passed, const std::string& detail = "") {
    row.subcases.push_back({name, passed, detail});
    row.passed &= passed;
}

// This remains an unresolved public-layout control for MIUI; these are compiled
// AOSP Q sizes/alignments, not measurements of the donor's private fields.
void layouts() {
#define Q0_LAYOUT(T) printf("VINTF_Q_PLATFORM_LAYOUT=%s:%zu:%zu\n", #T, sizeof(T), alignof(T))
    Q0_LAYOUT(HalManifest); Q0_LAYOUT(CompatibilityMatrix); Q0_LAYOUT(ManifestInstance);
    Q0_LAYOUT(MatrixInstance); Q0_LAYOUT(KernelInfo); Q0_LAYOUT(MatrixKernel);
    Q0_LAYOUT(RuntimeInfo); Q0_LAYOUT(VintfObject); Q0_LAYOUT(CheckFlags::Type);
    Q0_LAYOUT(HalGroup<ManifestHal>); Q0_LAYOUT(HalGroup<MatrixHal>);
#undef Q0_LAYOUT
}
}  // namespace

#ifndef VINTF_Q_PUBLIC_ONLY
namespace android::vintf::testing {
class VintfObjectTestBase {
 public:
    static void install(std::unique_ptr<VintfObject> object) {
        std::lock_guard<std::mutex> lock(VintfObject::sInstance.mutex);
        VintfObject::sInstance.object = std::shared_ptr<VintfObject>(std::move(object));
    }
};
}  // namespace android::vintf::testing

namespace {
struct Calls {
    std::vector<std::string> reads;
    std::vector<std::string> properties;
    std::vector<uint32_t> runtimeFlags;
    unsigned factories = 0;
    unsigned runtimeDestructors = 0;
};
struct RuntimeInput {
    bool badAvb = false;
    bool badKernel = false;
    bool badPolicy = false;
    bool fetchFailure = false;
};

// Own immutable XML/property snapshots. No host or device filesystem fallback.
class ImmutableFiles final : public FileSystem {
 public:
    ImmutableFiles(std::shared_ptr<Calls> calls, bool missing, bool conflictingFramework)
        : calls_(std::move(calls)), files_(missing ? std::map<std::string, std::string>{}
            : std::map<std::string, std::string>{{"/vendor/etc/vintf/manifest.xml", kDeviceManifest},
                {"/system/etc/vintf/manifest.xml", conflictingFramework
                    ? replace(kFrameworkManifest, "<instance>default</instance>", "<instance>fromFilesystem</instance>") : kFrameworkManifest},
                {"/vendor/etc/vintf/compatibility_matrix.xml", kDeviceMatrix},
                {"/system/etc/vintf/compatibility_matrix.4.xml", kFrameworkMatrix}}) {}
    status_t fetch(const std::string& name, std::string* out, std::string* error) const override {
        calls_->reads.push_back("fetch:" + name);
        auto found = files_.find(name);
        if (found == files_.end()) {
            if (error) *error = "immutable input absent: " + name;
            return NAME_NOT_FOUND;
        }
        *out = found->second;
        return OK;
    }
    status_t listFiles(const std::string& name, std::vector<std::string>* out, std::string* error) const override {
        calls_->reads.push_back("list:" + name);
        if (name == "/system/etc/vintf/" && !files_.empty()) {
            *out = {"manifest.xml", "compatibility_matrix.4.xml"};
            return OK;
        }
        if (error) *error = "immutable directory absent: " + name;
        return NAME_NOT_FOUND;
    }
 private:
    const std::shared_ptr<Calls> calls_;
    const std::map<std::string, std::string> files_;
};

class ImmutableProperties final : public PropertyFetcher {
 public:
    explicit ImmutableProperties(std::shared_ptr<Calls> calls) : calls_(std::move(calls)) {}
    std::string getProperty(const std::string& name, const std::string& fallback) const override {
        calls_->properties.push_back(name);
        return fallback;  // Immutable absent SKU, with the original default behavior.
    }
    uint64_t getUintProperty(const std::string& name, uint64_t fallback, uint64_t max) const override {
        calls_->properties.push_back(name);
        return name == "ro.product.first_api_level" && max >= 29 ? 29 : fallback;
    }
    bool getBoolProperty(const std::string& name, bool fallback) const override {
        calls_->properties.push_back(name);
        return fallback;
    }
 private:
    const std::shared_ptr<Calls> calls_;
};
}  // namespace

// KernelInfo already friends this exact upstream test class name. Populate
// real Q runtime data; inherited checkCompatibility does all actual checks.
namespace android::vintf::details {
class MockRuntimeInfo final : public RuntimeInfo {
 public:
    MockRuntimeInfo(std::shared_ptr<Calls> calls, RuntimeInput input) : calls_(std::move(calls)), input_(input) {
        mKernel.mVersion = KernelVersion{4, 14, 123};
        mKernel.mConfigs = {{"CONFIG_Q0", input.badKernel ? "n" : "y"}};
        mOsName = "Linux"; mNodeName = "immutable-q0"; mOsRelease = "4.14.123";
        mOsVersion = "Q0 fixture"; mHardwareId = "mock-arm"; mCpuInfo = "immutable mock cpu";
        mKernelSepolicyVersion = input.badPolicy ? 29 : 30;
        mBootAvbVersion = Version{input.badAvb ? 0u : 1u, 0};
        mBootVbmetaAvbVersion = mBootAvbVersion;
    }
    ~MockRuntimeInfo() override { ++calls_->runtimeDestructors; }
 protected:
    status_t fetchAllInformation(FetchFlags flags) override {
        calls_->runtimeFlags.push_back(flags);
        return input_.fetchFailure ? NO_INIT : OK;
    }
 private:
    const std::shared_ptr<Calls> calls_;
    const RuntimeInput input_;
};
}  // namespace android::vintf::details

namespace {
class ImmutableRuntimeFactory final : public ObjectFactory<RuntimeInfo> {
 public:
    ImmutableRuntimeFactory(std::shared_ptr<Calls> calls, RuntimeInput input) : calls_(std::move(calls)), input_(input) {}
    std::shared_ptr<RuntimeInfo> make_shared() const override {
        ++calls_->factories;
        return std::make_shared<android::vintf::details::MockRuntimeInfo>(calls_, input_);
    }
 private:
    const std::shared_ptr<Calls> calls_;
    const RuntimeInput input_;
};

std::shared_ptr<Calls> install(bool missing = false, RuntimeInput runtime = {}, bool conflictingFramework = false) {
    auto calls = std::make_shared<Calls>();
    testing::VintfObjectTestBase::install(VintfObject::Builder()
        .setFileSystem(std::make_unique<ImmutableFiles>(calls, missing, conflictingFramework))
        .setPropertyFetcher(std::make_unique<ImmutableProperties>(calls))
        .setRuntimeInfoFactory(std::make_unique<ImmutableRuntimeFactory>(calls, runtime)).build());
    return calls;
}
}  // namespace
#endif

namespace {
void check(const char* name, const std::vector<std::string>& xmls, CheckFlags::Type flags,
           int32_t expected, const std::string& errorPart = "", bool missing = false,
#ifndef VINTF_Q_PUBLIC_ONLY
           RuntimeInput runtime = {},
#endif
           int expectedReads = -1, bool nullError = false, const std::string& initialError = "", bool conflictingFramework = false) {
#ifndef VINTF_Q_PUBLIC_ONLY
    auto calls = install(missing, runtime, conflictingFramework);
#else
    (void)missing;
    (void)conflictingFramework;
#endif
    std::string error = initialError;
    // This is the original static vector<string> signature used by Q JNI.
    const int32_t status = VintfObject::CheckCompatibility(xmls, nullError ? nullptr : &error, flags);
    bool passed = status == expected && (nullError || errorPart.empty() || error.find(errorPart) != std::string::npos);
    Observation observation{name, passed, status, error, {}, {}, {}, 0};
#ifndef VINTF_Q_PUBLIC_ONLY
    observation.reads = calls->reads;
    observation.properties = calls->properties;
    observation.runtimeFlags = calls->runtimeFlags;
    observation.factories = calls->factories;
    if (expectedReads >= 0) observation.passed &= calls->reads.size() == static_cast<size_t>(expectedReads);
    if (!flags.isRuntimeInfoEnabled()) observation.passed &= calls->factories == 0 && calls->runtimeFlags.empty();
#else
    (void)expectedReads;
#endif
    observations.push_back(std::move(observation));
}

void publicControls() {
    auto all = package();
    const auto flags = CheckFlags::DISABLE_RUNTIME_INFO;
    check("all-four-compatible", all, flags, COMPATIBLE, "", false,
#ifndef VINTF_Q_PUBLIC_ONLY
          {},
#endif
          0);
    const char* duplicates[] = {"duplicate-device-manifest", "duplicate-framework-manifest", "duplicate-device-matrix", "duplicate-framework-matrix"};
    const char* duplicateErrors[] = {"duplicated device manifest", "duplicated framework manifest", "duplicated device matrix", "duplicated framework matrix"};
    for (unsigned i = 0; i < 4; ++i) {
        check(duplicates[i], {all[i], all[i]}, flags, ALREADY_EXISTS, duplicateErrors[i]);
    }
    check("malformed-first", {"<manifest>", all[0]}, flags, BAD_VALUE, "parse error");
    check("malformed-later", {all[0], "<manifest>"}, flags, BAD_VALUE, "parse error");
    check("wrong-schema", {"<other version=\"1.0\" type=\"device\"/>"}, flags, BAD_VALUE, "parse error");
    check("wrong-type", {"<manifest version=\"1.0\" type=\"unknown\"/>"}, flags, BAD_VALUE, "parse error");
    check("null-error", all, flags, COMPATIBLE, "", false,
#ifndef VINTF_Q_PUBLIC_ONLY
          {},
#endif
          0, true);
    check("prefilled-error", {all[0], all[0]}, flags, ALREADY_EXISTS, "prefilled\nduplicated device manifest", false,
#ifndef VINTF_Q_PUBLIC_ONLY
          {},
#endif
          0, false, "prefilled");
    all[0] = replace(all[0], "<instance>default</instance>", "<instance>missing</instance>");
    check("incompatible-device-hal", all, flags, INCOMPATIBLE, "Device manifest and framework compatibility matrix are incompatible: ");
    all = package();
    all[1] = replace(all[1], "<instance>default</instance>", "<instance>missing</instance>");
    check("incompatible-framework-hal", all, flags, INCOMPATIBLE, "Framework manifest and device compatibility matrix are incompatible: ");
}

#ifndef VINTF_Q_PUBLIC_ONLY
void injectedControls() {
    check("empty-vector-fallback", {}, CheckFlags::DEFAULT, COMPATIBLE);
    auto& fallback = observations.back();
    fallback.passed &= !fallback.reads.empty() && !fallback.properties.empty() && fallback.factories == 1
        && fallback.runtimeFlags.size() >= 1 && fallback.runtimeFlags[0] == RuntimeInfo::FetchFlag::ALL;
    const char* names[] = {"replace-device-manifest", "replace-framework-manifest", "replace-device-matrix", "replace-framework-matrix"};
    const char* replacedPaths[] = {"fetch:/vendor/etc/vintf/manifest.xml", "fetch:/system/etc/vintf/manifest.xml",
        "fetch:/vendor/etc/vintf/compatibility_matrix.xml", "fetch:/system/etc/vintf/compatibility_matrix.4.xml"};
    auto all = package();
    for (unsigned i = 0; i < 4; ++i) {
        check(names[i], {all[i]}, CheckFlags::DEFAULT, COMPATIBLE, "", false, {}, -1, false, "", i == 1);
        auto& row = observations.back();
        subcase(row, "fallback-reads-present", !row.reads.empty());
        unsigned replacedReads = 0;
        for (const auto& path : row.reads) if (path == replacedPaths[i]) ++replacedReads;
        if (i == 1) {
            // Q getAllFrameworkMatrixLevels probes every entry in this shared
            // directory, then ignores manifest.xml when the matrix parse fails.
            bool listedSystem = false, manifestProbe = false, matrixAfterProbe = false, manifestFragments = false;
            for (const auto& path : row.reads) {
                if (path == "list:/system/etc/vintf/") listedSystem = true;
                if (path == replacedPaths[i] && listedSystem) manifestProbe = true;
                if (path == "fetch:/system/etc/vintf/compatibility_matrix.4.xml" && manifestProbe) matrixAfterProbe = true;
                if (path == "list:/system/etc/vintf/manifest/") manifestFragments = true;
            }
            subcase(row, "matrix-enumeration-manifest-probe", replacedReads == 1 && matrixAfterProbe && !manifestFragments,
                "Q matrix discovery shares the directory; role selection is checked with conflicting immutable XML");
            subcase(row, "package-framework-overrides-conflicting-filesystem", row.status == COMPATIBLE);
            // Omit the replacement on the identical immutable snapshot. Real Q
            // fallback must now reject the on-disk framework's wrong instance.
            std::string fallbackError;
            const int32_t fallbackStatus = VintfObject::CheckCompatibility({all[0], all[2], all[3]}, &fallbackError, CheckFlags::DEFAULT);
            subcase(row, "omitted-framework-selects-conflicting-filesystem", fallbackStatus == INCOMPATIBLE
                && fallbackError.find("Framework manifest and device compatibility matrix are incompatible: ") == 0,
                "status=" + std::to_string(fallbackStatus) + "; " + fallbackError);
        } else subcase(row, "replaced-role-file-not-fetched", replacedReads == 0);
    }
    check("missing-files", {}, CheckFlags::DISABLE_RUNTIME_INFO, NO_INIT,
          "No framework manifest file from device or from update package", true);
    check("default-flags", all, CheckFlags::DEFAULT, COMPATIBLE);
    check("all-flags", all, CheckFlags::ENABLE_ALL_CHECKS, COMPATIBLE);
    check("zero-flags", all, CheckFlags::DISABLE_ALL_CHECKS, COMPATIBLE);
    check("disabled-runtime", all, CheckFlags::DISABLE_RUNTIME_INFO, COMPATIBLE, "", false, {true, true, true, true});
    check("disabled-avb", all, CheckFlags::DISABLE_AVB_CHECK, COMPATIBLE, "", false, {true, false, false, false});
    check("bad-avb", all, CheckFlags::ENABLE_ALL_CHECKS, INCOMPATIBLE, "AVB version", false, {true, false, false, false});
    check("bad-kernel", all, CheckFlags::DEFAULT, INCOMPATIBLE, "CONFIG_Q0", false, {false, true, false, false});
    check("disabled-kernel", all, CheckFlags::DEFAULT.disableKernel(), COMPATIBLE, "", false, {false, true, false, false});
    check("bad-policy", all, CheckFlags::DEFAULT, INCOMPATIBLE, "kernelSepolicyVersion", false, {false, false, true, false});
    check("runtime-fetch-failure", all, CheckFlags::DEFAULT, NO_INIT, "No runtime info from device", false, {false, false, false, true});

    auto calls = install();
    auto first = VintfObject::GetRuntimeInfo(false, RuntimeInfo::CPU_VERSION);
    auto second = VintfObject::GetRuntimeInfo(false, RuntimeInfo::CPU_VERSION);
    auto third = VintfObject::GetRuntimeInfo(false, RuntimeInfo::CONFIG_GZ);
    auto fourth = VintfObject::GetRuntimeInfo(true, RuntimeInfo::CPU_VERSION);
    bool runtime = first && first == second && second == third && third == fourth
        && first->osName() == "Linux" && first->kernelVersion() == KernelVersion{4, 14, 123}
        && first->kernelConfigs().at("CONFIG_Q0") == "y" && first->cpuInfo() == "immutable mock cpu"
        && first->kernelSepolicyVersion() == 30 && calls->factories == 1
        && calls->runtimeFlags == std::vector<uint32_t>{RuntimeInfo::CPU_VERSION, 0, RuntimeInfo::CONFIG_GZ, RuntimeInfo::CPU_VERSION};
    testing::VintfObjectTestBase::install(nullptr);
    first.reset(); second.reset(); third.reset(); fourth.reset();
    runtime &= calls->runtimeDestructors == 1;
    simple("runtime-virtual-and-cache", runtime);

    install();
    auto old = VintfObject::GetDeviceHalManifest();
    auto refreshed = VintfObject::GetDeviceHalManifest(true);
    std::weak_ptr<const HalManifest> weak = old;
    bool lifetime = old && refreshed && old != refreshed && old->hasInstance(kPackage, Version{2, 0}, kInterface, "default")
        && refreshed->hasInstance(kPackage, Version{2, 0}, kInterface, "default");
    testing::VintfObjectTestBase::install(nullptr);
    lifetime &= old.use_count() == 1 && refreshed.use_count() == 1;
    old.reset(); refreshed.reset();
    simple("snapshot-lifetime", lifetime && weak.expired());
}

void modelControls() {
    Observation model{"models-converters-halgroup", true, 0, "", {}, {}, {}, 0};
    HalManifest manifest;
    CompatibilityMatrix matrix;
    std::string error;
    const std::string suppliedKernel = replace(kDeviceManifest, "</manifest>",
        "<kernel version=\"4.14.123\"><config><key>CONFIG_Q0</key><value>y</value></config></kernel></manifest>");
    const bool parsedManifest = gHalManifestConverter(&manifest, suppliedKernel, &error);
    subcase(model, "initial-manifest-parse", parsedManifest, error);
    error.clear();
    const bool parsedMatrix = gCompatibilityMatrixConverter(&matrix, kFrameworkMatrix, &error);
    subcase(model, "initial-matrix-parse", parsedMatrix, error);
    // Heap, stack, container stride, copy/move/assignment, inline Q destruction.
    std::vector<HalManifest> manifests{manifest, manifest};
    auto owned = std::make_unique<HalManifest>(manifest);
    HalManifest moved(std::move(*owned));
    *owned = manifests[1];
    moved = std::move(*owned);
    std::vector<CompatibilityMatrix> matrices{matrix, matrix};
    CompatibilityMatrix movedMatrix(std::move(matrices[1]));
    matrices[1] = movedMatrix;
    movedMatrix = std::move(matrices[1]);
    const HalGroup<ManifestHal>& manifestGroup = moved;
    const HalGroup<MatrixHal>& matrixGroup = movedMatrix;
    std::vector<ManifestInstance> copiedInstances;
    unsigned count = 0;
    const bool completed = manifestGroup.forEachInstanceOfVersion(kPackage, Version{2, 0}, [&](const ManifestInstance& instance) {
        copiedInstances.push_back(instance);
        ++count;
        return false;
    });
    std::vector<MatrixInstance> copiedRequirements;
    const bool matrixCompleted = matrixGroup.forEachInstanceOfVersion(kPackage, Version{2, 0}, [&](const MatrixInstance& instance) {
        copiedRequirements.push_back(instance);
        return false;
    });
    subcase(model, "manifest-virtual-callback-copy-and-stop", !completed && count == 1 && copiedInstances.size() == 1);
    subcase(model, "matrix-virtual-callback-copy-and-stop", !matrixCompleted && copiedRequirements.size() == 1);
    if (!copiedInstances.empty() && !copiedRequirements.empty()) {
        ManifestInstance assigned;
        assigned = copiedInstances.front();
        ManifestInstance movedInstance(std::move(assigned));
        assigned = std::move(movedInstance);
        MatrixInstance assignedMatrix;
        assignedMatrix = copiedRequirements.front();
        MatrixInstance movedRequirement(std::move(assignedMatrix));
        assignedMatrix = std::move(movedRequirement);
        subcase(model, "manifest-instance-copy-move-assignment", assigned.package() == kPackage && assigned.interface() == kInterface
            && assigned.instance() == "default" && assigned.format() == HalFormat::HIDL);
        subcase(model, "legacy-fqinstance-without-package", assigned.getFqInstanceNoPackage().getInstance() == "default");
        subcase(model, "matrix-instance-copy-move-assignment", assignedMatrix.package() == kPackage && assignedMatrix.matchInstance("default")
            && !assignedMatrix.matchInstance("wrong"));
        subcase(model, "matrix-instance-satisfied-by", assignedMatrix.isSatisfiedBy(assigned.getFqInstance()));
    } else {
        for (const char* name : {"manifest-instance-copy-move-assignment", "legacy-fqinstance-without-package",
                               "matrix-instance-copy-move-assignment", "matrix-instance-satisfied-by"}) {
            subcase(model, name, false, "required callback values missing");
        }
    }
    HalManifest reparsed;
    CompatibilityMatrix reparsedMatrix;
    const XmlConverter<HalManifest>& manifestConverter = gHalManifestConverter;
    const XmlConverter<CompatibilityMatrix>& matrixConverter = gCompatibilityMatrixConverter;
    const std::string manifestXml = manifestConverter(moved);
    const std::string matrixXml = matrixConverter(movedMatrix);
    error.clear();
    const bool manifestRoundTrip = manifestConverter(&reparsed, manifestXml, &error);
    subcase(model, "const-manifest-roundtrip", manifestRoundTrip, error);
    error.clear();
    const bool matrixRoundTrip = matrixConverter(&reparsedMatrix, matrixXml, &error);
    subcase(model, "const-matrix-roundtrip", matrixRoundTrip, error);
    subcase(model, "manifest-metadata-retained", manifestRoundTrip && reparsed.getMetaVersion() == Version{1, 0});
    error.clear();
    const bool compatible = manifestRoundTrip && matrixRoundTrip && reparsed.checkCompatibility(reparsedMatrix, &error);
    subcase(model, "roundtrip-model-compatibility", compatible, error);
    const bool kernelVersion = reparsed.kernel() && reparsed.kernel()->version() == KernelVersion{4, 14, 123};
    bool kernelConfig = false;
    if (reparsed.kernel()) {
        auto config = reparsed.kernel()->configs().find("CONFIG_Q0");
        kernelConfig = config != reparsed.kernel()->configs().end() && config->second == "y";
    }
    subcase(model, "nested-kernel-copy-and-roundtrip", manifestRoundTrip && kernelVersion && kernelConfig);
    subcase(model, "legacy-transport-and-instances", manifestRoundTrip
        && reparsed.getTransport(kPackage, Version{2, 0}, kInterface, "default") == Transport::HWBINDER
        && reparsed.getInstances(kPackage, Version{2, 0}, kInterface).count("default") == 1);
    // Exercise every old Q converter virtual entry point, including the legacy
    // mutable error APIs, through the actual exported converter references.
    // Q buildObject adds HALs to its destination; these positive entry-point
    // controls must each own a fresh output, rather than duplicate the same HAL.
    HalManifest legacyManifest, mutableManifest;
    CompatibilityMatrix legacyMatrix, mutableMatrix;
    const bool legacyManifestOk = gHalManifestConverter.deserialize(&legacyManifest, manifestConverter.serialize(moved));
    const std::string legacyManifestError = gHalManifestConverter.lastError();
    subcase(model, "legacy-manifest-deserialize-fresh", legacyManifestOk
        && legacyManifest.hasInstance(kPackage, Version{2, 0}, kInterface, "default"), legacyManifestError);
    const bool mutableManifestOk = gHalManifestConverter(&mutableManifest, manifestXml);
    const std::string mutableManifestError = gHalManifestConverter.lastError();
    subcase(model, "mutable-manifest-parse-fresh", mutableManifestOk
        && mutableManifest.hasInstance(kPackage, Version{2, 0}, kInterface, "default"), mutableManifestError);
    const bool legacyMatrixOk = gCompatibilityMatrixConverter.deserialize(&legacyMatrix, matrixConverter.serialize(movedMatrix));
    const std::string legacyMatrixError = gCompatibilityMatrixConverter.lastError();
    subcase(model, "legacy-matrix-deserialize-fresh", legacyMatrixOk
        && legacyMatrix.getFqInstances(kPackage, Version{2, 0}).size() == 1, legacyMatrixError);
    const bool mutableMatrixOk = gCompatibilityMatrixConverter(&mutableMatrix, matrixXml);
    const std::string mutableMatrixError = gCompatibilityMatrixConverter.lastError();
    subcase(model, "mutable-matrix-parse-fresh", mutableMatrixOk
        && mutableMatrix.getFqInstances(kPackage, Version{2, 0}).size() == 1, mutableMatrixError);
    // Preserve the former reparse path as an explicit negative control. Do not
    // reset a populated model to hide the original harness's bad assumption.
    const bool duplicateManifest = gHalManifestConverter.deserialize(&reparsed, manifestConverter.serialize(moved));
    const std::string duplicateError = gHalManifestConverter.lastError();
    subcase(model, "populated-manifest-reparse-rejected", manifestRoundTrip && !duplicateManifest
        && duplicateError == "Duplicated manifest.hal entry android.hardware.light", duplicateError);
    HalManifest invalidManifestOutput;
    CompatibilityMatrix invalidMatrixOutput;
    const bool invalidManifest = gHalManifestConverter.deserialize(&invalidManifestOutput, "<manifest>");
    const std::string invalidManifestError = gHalManifestConverter.lastError();
    subcase(model, "invalid-manifest-and-last-error", !invalidManifest && !invalidManifestError.empty(), invalidManifestError);
    const bool invalidMatrix = gCompatibilityMatrixConverter(&invalidMatrixOutput, "<compatibility-matrix>");
    const std::string invalidMatrixError = gCompatibilityMatrixConverter.lastError();
    subcase(model, "invalid-matrix-and-last-error", !invalidMatrix && !invalidMatrixError.empty(), invalidMatrixError);
    model.status = model.passed ? 0 : 1;
    observations.push_back(std::move(model));
    FqInstance sentinel;
    const size_t maximum = SIZE_MAX;
    simple("fqinstance-size-max", sentinel.setTo(kPackage, maximum, maximum, kInterface, "default")
        && sentinel.getMajorVersion() == maximum && sentinel.getMinorVersion() == maximum
        && sentinel.getInstance() == "default");
}
#endif

bool emit() {
    bool passed = true;
    printf("VINTF_Q_PLATFORM_BUILD_CONTROLS={\"schema\":2,\"headers\":\"original-aosp-q\",\"controls\":[");
    for (size_t i = 0; i < observations.size(); ++i) {
        const auto& row = observations[i];
        if (i) putchar(',');
        printf("{\"name\":"); quoted(row.name);
        printf(",\"passed\":%s,\"status\":%d,\"error\":", row.passed ? "true" : "false", row.status); quoted(row.error);
        printf(",\"reads\":[");
        for (size_t j = 0; j < row.reads.size(); ++j) { if (j) putchar(','); quoted(row.reads[j]); }
        printf("],\"properties\":[");
        for (size_t j = 0; j < row.properties.size(); ++j) { if (j) putchar(','); quoted(row.properties[j]); }
        printf("],\"runtimeFlags\":[");
        for (size_t j = 0; j < row.runtimeFlags.size(); ++j) { if (j) putchar(','); printf("%u", row.runtimeFlags[j]); }
        printf("],\"runtimeFactories\":%u,\"subcases\":[", row.factories);
        for (size_t j = 0; j < row.subcases.size(); ++j) {
            const auto& item = row.subcases[j];
            if (j) putchar(',');
            printf("{\"name\":"); quoted(item.name);
            printf(",\"passed\":%s,\"detail\":", item.passed ? "true" : "false"); quoted(item.detail);
            putchar('}');
        }
        printf("]}");
        passed &= row.passed;
    }
    puts("]}");
    return passed;
}
}  // namespace

int main() {
    layouts();
    publicControls();
#ifndef VINTF_Q_PUBLIC_ONLY
    injectedControls();
    modelControls();
#endif
    return emit() ? 0 : 1;
}
