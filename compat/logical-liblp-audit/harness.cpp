// Diagnostic control of unchanged AOSP liblp. Only ordinary hosted-runner files
// receive metadata; no payload, default device opener or flash API is executed.
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

#include <android-base/file.h>
#include <android-base/unique_fd.h>
#include <liblp/builder.h>
#include <liblp/liblp.h>
#include "reader.h"
#include "utility.h"
#include "writer.h"

namespace lp = android::fs_mgr;
using android::base::unique_fd;
namespace fs = std::filesystem;

namespace {
// The pinned C geometry typedef is global; the C++ aggregate and APIs use it.
// Compile these interface checks against the genuine headers on the runner.
static_assert(std::is_same_v<decltype(lp::LpMetadata::geometry), ::LpMetadataGeometry>);
static_assert(std::is_same_v<decltype(&lp::ReadPrimaryGeometry), bool (*)(int, ::LpMetadataGeometry*)>);
static_assert(std::is_same_v<decltype(&lp::ReadBackupGeometry), bool (*)(int, ::LpMetadataGeometry*)>);
static_assert(std::is_same_v<decltype(&lp::ParseGeometry), bool (*)(const void*, ::LpMetadataGeometry*)>);
static_assert(std::is_same_v<decltype(&lp::SerializeGeometry), std::string (*)(const ::LpMetadataGeometry&)>);

constexpr uint64_t kSuperBytes = 9126805504;
constexpr uint64_t kGroupBytes = 9122611200;
constexpr uint64_t kReserveBytes = 4194304;
constexpr uint64_t kUsedBytes = 7488376832;
constexpr uint64_t kGroupSlack = 1634234368;
constexpr char kGroup[] = "qti_dynamic_partitions";
constexpr char kRun[] = "48045738217";
constexpr char kReport[] = "70cbde0d36c6dca37a775416c70095568272065ca4814442262dd967350bc86b";
constexpr char kCommit[] = "d85a2020329f762dea4c800ea932ad9ec13849d4";
constexpr char kAllocator[] = "6072de17cd812daf238092695f26a552d3122f8c";
// Pinned ReadMetadata always calls SlotSuffixForSlotNumber, even with no
// slot-suffixed flags. That A/B helper only accepts 0 and 1. Raw metadata
// readers separately support every copy declared by metadata_slot_count.
constexpr uint32_t kPublicMetadataSlots = 2;

void Require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}
std::string Env(const char* name) {
    const char* value = std::getenv(name);
    return value ? value : "";
}
bool Hex(const std::string& text, size_t length) {
    return text.size() == length && text.find_first_not_of("0123456789abcdef") == text.npos;
}
bool Digits(const std::string& text) {
    return !text.empty() && text.find_first_not_of("0123456789") == text.npos;
}
void Guard(int argc) {
#if !defined(__linux__) || defined(__ANDROID__)
    throw std::runtime_error("Native controls require GitHub-hosted glibc Linux");
#endif
    Require(argc == 1 && Env("GITHUB_ACTIONS") == "true" && Env("RUNNER_OS") == "Linux" &&
            Env("RUNNER_ENVIRONMENT") == "github-hosted" &&
            Env("GITHUB_REPOSITORY") == "lyanteo/vayu-miui-a10" &&
            Env("LIBLP_ALLOCATION_RUN") == kRun && Env("LIBLP_ALLOCATION_REPORT_SHA256") == kReport &&
            Digits(Env("GITHUB_RUN_ID")) && Hex(Env("GITHUB_SHA"), 40), "Hosted selected-repository/input guard failed");
    const fs::path temp(Env("RUNNER_TEMP"));
    Require(temp.is_absolute() && fs::canonical(temp) == temp, "Canonical runner temporary root required");
    const auto cwd = fs::current_path();
    const auto relative = cwd.lexically_relative(temp);
    Require(!relative.empty() && *relative.begin() != ".." &&
            relative.begin()->string().rfind("vayu-logical-liblp-audit-", 0) == 0 &&
            cwd.filename() == "fixture" && fs::canonical(cwd) == cwd,
            "Native fixture must be inside its exclusive hosted scratch directory");
}
struct Image {
    std::string name;
    uint64_t source_bytes, data_bytes, partition_bytes;
    std::string source_sha256, prefix_sha256;
};
struct Scenario {
    uint32_t max_metadata, slots, alignment, alignment_offset, block;
};
struct Contract {
    std::vector<Image> images;
    std::vector<Scenario> scenarios;
};
struct stat Ordinary(int fd) {
    struct stat st {};
    Require(fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1,
            "Independent ordinary file with one link required");
    return st;
}
unique_fd NewFile(const std::string& name, uint64_t size = 0) {
    Require(name.find('/') == name.npos && name.find("..") == name.npos,
            "Fixed local fixture filename required");
    unique_fd fd(open(name.c_str(), O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_RDWR, 0600));
    Ordinary(fd);
    Require(size <= kSuperBytes && ftruncate(fd, static_cast<off_t>(size)) == 0,
            "Bounded ordinary sparse-file creation failed");
    return fd;
}
void WriteAt(int fd, uint64_t offset, const std::string& bytes) {
    const auto st = Ordinary(fd);
    Require(offset <= static_cast<uint64_t>(st.st_size) &&
            bytes.size() <= static_cast<uint64_t>(st.st_size) - offset,
            "Metadata write exceeds an ordinary fixture");
    size_t written = 0;
    while (written < bytes.size()) {
        const ssize_t n = pwrite(fd, bytes.data() + written, bytes.size() - written,
                                 static_cast<off_t>(offset + written));
        Require(n > 0, "Ordinary metadata pwrite failed");
        written += static_cast<size_t>(n);
    }
}
std::string ReadAt(int fd, uint64_t offset, size_t size) {
    const auto st = Ordinary(fd);
    Require(size <= kReserveBytes && offset <= static_cast<uint64_t>(st.st_size) &&
            size <= static_cast<uint64_t>(st.st_size) - offset, "Bounded ordinary metadata read required");
    std::string bytes(size, '\0');
    size_t count = 0;
    while (count < size) {
        const ssize_t n = pread(fd, bytes.data() + count, size - count,
                               static_cast<off_t>(offset + count));
        Require(n > 0, "Ordinary metadata pread failed");
        count += static_cast<size_t>(n);
    }
    return bytes;
}
uint64_t Number(std::istream& input) {
    std::string token;
    Require(static_cast<bool>(input >> token) && Digits(token), "Unsigned contract integer required");
    uint64_t value = 0;
    const auto result = std::from_chars(token.data(), token.data() + token.size(), value);
    Require(result.ec == std::errc() && result.ptr == token.data() + token.size(), "Contract integer overflow");
    return value;
}
Contract ReadContract() {
    unique_fd fd(open("contract.txt", O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    const auto st = Ordinary(fd);
    Require(st.st_size > 0 && st.st_size <= 8192, "Small authenticated numeric contract required");
    std::istringstream input(ReadAt(fd, 0, st.st_size));
    std::string magic, run, commit, report;
    input >> magic >> run >> commit >> report;
    Require(magic == "logical-liblp-audit-v1" && run == kRun && commit == kCommit && report == kReport,
            "Actual pinned allocation provenance required");
    Require(Number(input) == kSuperBytes && Number(input) == kGroupBytes && Number(input) == kReserveBytes,
            "Reviewed numeric hardware/group constraints required");
    const std::array<const char*, 5> names = {"system", "system_ext", "product", "vendor", "odm"};
    const std::array<uint64_t, 5> source = {4429185024, 185597952, 1215299584, 1610612736, 1179648};
    const std::array<uint64_t, 5> data = {4429185024, 185597952, 1215299584, 1585115136, 1073152};
    const std::array<uint64_t, 5> sizes = {4464414720, 187146240, 1225023488, 1610612736, 1179648};
    const std::array<const char*, 5> hashes = {
        "1cff58fbf6e43b4aab8315baeabd3e8a01ffe1421c6b638d2e9e272f9e86689a",
        "1e01d7c745929ea92f190f80ead9662f20a67bc0d1b03ea675c3147c280dee11",
        "163c5e8bbe4da92048fa838fc615efefc7e6f14676d623c3dff4981ea123aa9e",
        "848d81cf77f18d83e68bcab7ba9e48473c1ecf3d3943ff65c54cf23892cedba7",
        "53ecb435c6d5894312577ff4ebfa073c94ada4230cefe189ed85a999a70a7924"};
    Contract contract;
    for (size_t i = 0; i < names.size(); i++) {
        Image image;
        input >> image.name;
        image.source_bytes = Number(input); image.data_bytes = Number(input); image.partition_bytes = Number(input);
        input >> image.source_sha256 >> image.prefix_sha256;
        Require(image.name == names[i] && image.source_bytes == source[i] && image.data_bytes == data[i] &&
                image.partition_bytes == sizes[i] && image.source_sha256 == hashes[i] && Hex(image.prefix_sha256, 64),
                "Actual measured five-image numeric contract differs");
        contract.images.push_back(image);
    }
    Require(Number(input) == 4, "Four explicitly assumed metadata scenarios required");
    for (uint32_t maximum : {65536u, 262144u}) {
        for (uint32_t slots : {2u, 3u}) {
            const auto max = Number(input), count = Number(input), alignment = Number(input);
            const auto offset = Number(input), block = Number(input);
            Require(max == maximum && count == slots && alignment == 1048576 && offset == 0 && block == 4096,
                    "Explicit diagnostic scenario assumptions differ");
            contract.scenarios.push_back({maximum, slots, 1048576, 0, 4096});
        }
    }
    std::string extra;
    Require(!(input >> extra), "Unexpected contract fields");
    return contract;
}

// This is a read-only ordinary-file adapter to the real liblp reader interface.
// It does not implement metadata parsing, allocation, serialization or geometry.
class OrdinaryFileOpener final : public lp::IPartitionOpener {
  public:
    explicit OrdinaryFileOpener(std::string filename) : filename_(std::move(filename)) {}
    unique_fd Open(const std::string& name, int flags) const override {
        Require(name == "super" && flags == O_RDONLY, "Only read-only local metadata fixtures can be opened");
        unique_fd fd(open(filename_.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
        Require(Ordinary(fd).st_size == static_cast<off_t>(kSuperBytes), "Ordinary sparse fixture size differs");
        return fd;
    }
    bool GetInfo(const std::string&, lp::BlockDeviceInfo*) const override { return false; }
    std::string GetDeviceString(const std::string&) const override {
        throw std::runtime_error("No device-mapper path exists in this control");
    }
  private:
    const std::string filename_;
};
struct Region {
    uint64_t start, end;
    std::string name;
};
void Nonoverlap(std::vector<Region> regions) {
    std::sort(regions.begin(), regions.end(), [](const auto& a, const auto& b) { return a.start < b.start; });
    uint64_t previous = 0;
    for (const auto& region : regions) {
        Require(region.start >= previous && region.end > region.start, "Overlapping or empty metadata/partition region");
        previous = region.end;
    }
}
uint64_t Validate(const lp::LpMetadata& metadata, const Contract& contract, const Scenario& scenario) {
    Require(metadata.geometry.metadata_max_size == scenario.max_metadata &&
            metadata.geometry.metadata_slot_count == scenario.slots &&
            metadata.geometry.logical_block_size == scenario.block && metadata.block_devices.size() == 1 &&
            metadata.partitions.size() == 5 && metadata.groups.size() == 2,
            "Native metadata geometry/table inventory differs");
    const auto& device = metadata.block_devices[0];
    Require(lp::GetBlockDevicePartitionName(device) == "super" && device.size == kSuperBytes &&
            device.alignment == scenario.alignment && device.alignment_offset == scenario.alignment_offset &&
            device.flags == 0 && device.first_logical_sector <= kSuperBytes / LP_SECTOR_SIZE,
            "Native backing-device assumption differs");
    const uint64_t first = device.first_logical_sector * LP_SECTOR_SIZE;
    Require(first >= lp::GetTotalMetadataSize(scenario.max_metadata, scenario.slots) && first <= kReserveBytes &&
            (first - scenario.alignment_offset) % scenario.alignment == 0,
            "Actual liblp metadata reservation/alignment exceeds the reviewed bound");
    size_t group_index = metadata.groups.size();
    for (size_t i = 0; i < metadata.groups.size(); i++) {
        const auto& group = metadata.groups[i];
        if (lp::GetPartitionGroupName(group) == kGroup) {
            Require(group.maximum_size == kGroupBytes && group.flags == 0, "Actual group maximum/flags differ");
            group_index = i;
        } else Require(lp::GetPartitionGroupName(group) == "default" && group.maximum_size == 0 && group.flags == 0,
                       "Unexpected native metadata group");
    }
    Require(group_index < metadata.groups.size(), "Native limited group missing");
    std::set<std::string> names;
    std::set<size_t> extent_indices;
    std::vector<Region> extents;
    uint64_t used = 0;
    for (const auto& part : metadata.partitions) {
        const auto name = lp::GetPartitionName(part);
        auto expected = std::find_if(contract.images.begin(), contract.images.end(),
                                     [&](const auto& image) { return image.name == name; });
        Require(expected != contract.images.end() && names.insert(name).second && part.group_index == group_index &&
                part.attributes == LP_PARTITION_ATTR_READONLY && part.num_extents > 0 &&
                part.first_extent_index <= metadata.extents.size() &&
                part.num_extents <= metadata.extents.size() - part.first_extent_index,
                "Actual partition name/group/attributes/extent indices differ");
        uint64_t partition_sectors = 0;
        for (size_t i = part.first_extent_index; i < part.first_extent_index + part.num_extents; i++) {
            const auto& extent = metadata.extents[i];
            Require(extent_indices.insert(i).second && extent.target_type == LP_TARGET_TYPE_LINEAR &&
                    extent.target_source == 0 && extent.num_sectors > 0 &&
                    extent.target_data >= device.first_logical_sector &&
                    extent.target_data < device.size / LP_SECTOR_SIZE &&
                    extent.num_sectors <= device.size / LP_SECTOR_SIZE - extent.target_data &&
                    extent.num_sectors % (scenario.block / LP_SECTOR_SIZE) == 0 &&
                    (extent.target_data * LP_SECTOR_SIZE - scenario.alignment_offset) % scenario.alignment == 0,
                    "Native extent bounds/type/alignment differ");
            Require(partition_sectors <= kSuperBytes / LP_SECTOR_SIZE - extent.num_sectors,
                    "Native partition sector sum overflows the device bound");
            partition_sectors += extent.num_sectors;
            extents.push_back({extent.target_data * LP_SECTOR_SIZE,
                               (extent.target_data + extent.num_sectors) * LP_SECTOR_SIZE, name});
        }
        Require(partition_sectors * LP_SECTOR_SIZE == expected->partition_bytes &&
                lp::GetPartitionSize(metadata, part) == expected->partition_bytes,
                "Real liblp partition size differs from the numeric AVB contract");
        Require(used <= kGroupBytes - expected->partition_bytes, "Actual group usage overflows its limit");
        used += expected->partition_bytes;
    }
    Nonoverlap(extents);
    Require(extent_indices.size() == metadata.extents.size() && used == kUsedBytes &&
            kGroupBytes - used == kGroupSlack, "Native extent/group/slack completeness failed");
    Require(lp::SerializeMetadata(metadata).size() <= scenario.max_metadata, "Native serialized tables exceed their metadata slot");
    return first;
}
std::unique_ptr<lp::MetadataBuilder> NewBuilder(const Scenario& scenario) {
    const lp::BlockDeviceInfo info("super", kSuperBytes, scenario.alignment, scenario.alignment_offset, scenario.block);
    return lp::MetadataBuilder::New(info, scenario.max_metadata, scenario.slots);
}
void EqualMetadata(const lp::LpMetadata* actual, const lp::LpMetadata& expected) {
    Require(actual && lp::SerializeGeometry(actual->geometry) == lp::SerializeGeometry(expected.geometry) &&
            lp::SerializeMetadata(*actual) == lp::SerializeMetadata(expected), "Actual liblp readback differs from exported metadata");
}
void Flip(int fd, uint64_t offset) {
    auto byte = ReadAt(fd, offset, 1); byte[0] ^= 0x40; WriteAt(fd, offset, byte);
    Require(fsync(fd) == 0, "Corruption-control fsync failed");
}

std::string RunScenario(const Contract& contract, const Scenario& scenario, size_t index) {
    auto builder = NewBuilder(scenario);
    Require(builder && builder->AddGroup(kGroup, kGroupBytes), "Actual MetadataBuilder/AddGroup failed");
    for (const auto& image : contract.images) {
        auto part = builder->AddPartition(image.name, kGroup, LP_PARTITION_ATTR_READONLY);
        Require(part && builder->ResizePartition(part, image.partition_bytes) && part->size() == image.partition_bytes,
                "Actual AddPartition/ResizePartition failed for " + image.name);
    }
    auto metadata = builder->Export();
    Require(metadata != nullptr, "Actual native Export failed");
    const uint64_t first = Validate(*metadata, contract, scenario);
    Require(builder->UsedSpace() == kUsedBytes && builder->AllocatableSpace() == kSuperBytes - first,
            "Real builder allocatable/used space disagrees with its actual extents");
    uint64_t free_bytes = 0;
    for (const auto& region : builder->GetFreeRegions()) {
        Require(region.device_index == 0 && region.start <= region.end &&
                region.end <= kSuperBytes / LP_SECTOR_SIZE &&
                free_bytes <= kSuperBytes - region.length() * LP_SECTOR_SIZE,
                "Actual liblp free-region bounds differ");
        free_bytes += region.length() * LP_SECTOR_SIZE;
    }
    const uint64_t raw_slack = builder->AllocatableSpace() - builder->UsedSpace();
    Require(free_bytes <= raw_slack, "Allocatable aligned free regions exceed raw physical slack");
    const auto geometry_blob = lp::SerializeGeometry(metadata->geometry);
    const auto metadata_blob = lp::SerializeMetadata(*metadata);

    const std::string fixture_name = "slots-" + std::to_string(index) + ".bin";
    auto fixture = NewFile(fixture_name, kSuperBytes);
    OrdinaryFileOpener opener(fixture_name);
    std::vector<Region> metadata_regions;
    auto place = [&](uint64_t offset, const std::string& blob, const std::string& name) {
        Require(offset < first && blob.size() < first - offset, "Native metadata slot overlaps logical contents");
        metadata_regions.push_back({offset, offset + blob.size(), name}); WriteAt(fixture, offset, blob);
    };
    place(lp::GetPrimaryGeometryOffset(), geometry_blob, "primary-geometry");
    place(lp::GetBackupGeometryOffset(), geometry_blob, "backup-geometry");
    for (uint32_t slot = 0; slot < scenario.slots; slot++) {
        place(lp::GetPrimaryMetadataOffset(metadata->geometry, slot), metadata_blob, "primary-slot");
        place(lp::GetBackupMetadataOffset(metadata->geometry, slot), metadata_blob, "backup-slot");
    }
    Nonoverlap(metadata_regions);
    Require(fsync(fixture) == 0, "Ordinary slot fixture fsync failed");
    ::LpMetadataGeometry read_geometry {};
    Require(lp::ReadPrimaryGeometry(fixture, &read_geometry) &&
            lp::SerializeGeometry(read_geometry) == geometry_blob && lp::ReadBackupGeometry(fixture, &read_geometry) &&
            lp::SerializeGeometry(read_geometry) == geometry_blob, "Real liblp geometry readback failed");
    std::vector<uint32_t> raw_readback_slots, public_readback_slots;
    auto roundtrip = [&](const lp::LpMetadata* recovered) {
        EqualMetadata(recovered, *metadata);
        Validate(*recovered, contract, scenario);
        auto imported = lp::MetadataBuilder::New(*recovered);
        Require(imported != nullptr, "Real MetadataBuilder readback import failed");
        auto exported = imported->Export(); EqualMetadata(exported.get(), *metadata);
    };
    for (uint32_t slot = 0; slot < scenario.slots; slot++) {
        auto primary = lp::ReadPrimaryMetadata(fixture, metadata->geometry, slot);
        auto backup = lp::ReadBackupMetadata(fixture, metadata->geometry, slot);
        roundtrip(primary.get()); roundtrip(backup.get());
        raw_readback_slots.push_back(slot);
        if (slot < kPublicMetadataSlots) {
            auto normal = lp::ReadMetadata(opener, "super", slot);
            roundtrip(normal.get());
            public_readback_slots.push_back(slot);
        }
    }
    Require(raw_readback_slots.size() == scenario.slots &&
            public_readback_slots.size() == std::min(scenario.slots, kPublicMetadataSlots),
            "Raw metadata/public A-B reader coverage differs");
    const std::string compact_name = "compact-" + std::to_string(index) + ".bin";
    auto compact = NewFile(compact_name);
    Require(lp::WriteToImageFile(compact, *metadata) && fsync(compact) == 0,
            "Actual supported liblp metadata-only image serializer failed");
    auto compact_metadata = lp::ReadFromImageFile(compact_name); EqualMetadata(compact_metadata.get(), *metadata);
    const auto fixture_stat = Ordinary(fixture), compact_stat = Ordinary(compact);
    Require(!(fixture_stat.st_dev == compact_stat.st_dev && fixture_stat.st_ino == compact_stat.st_ino) &&
            fixture_stat.st_size == static_cast<off_t>(kSuperBytes) && fixture_stat.st_blocks * 512 < 16 * 1024 * 1024,
            "Independent sparse ordinary-file proof failed");
    auto prefix = NewFile("metadata-prefix-" + std::to_string(index) + ".bin", first);
    WriteAt(prefix, 0, ReadAt(fixture, 0, first)); Require(fsync(prefix) == 0, "Metadata evidence prefix fsync failed");

    // Native capacity controls call the same genuine allocator as the positive case.
    auto group_overflow = NewBuilder(scenario);
    Require(group_overflow && group_overflow->AddGroup("overflow", 4096), "Native overflow setup failed");
    auto group_part = group_overflow->AddPartition("overflow", "overflow", LP_PARTITION_ATTR_READONLY);
    Require(group_part && !group_overflow->ResizePartition(group_part, 8192) && group_part->size() == 0,
            "Native liblp failed to reject group-capacity overflow");
    auto physical_overflow = NewBuilder(scenario);
    Require(physical_overflow != nullptr, "Native physical-overflow setup failed");
    auto physical_part = physical_overflow->AddPartition("overflow", LP_PARTITION_ATTR_READONLY);
    Require(physical_part && !physical_overflow->ResizePartition(physical_part, kSuperBytes) && physical_part->size() == 0,
            "Native liblp failed to reject physical-capacity overflow");
    Require(!lp::ReadMetadata(opener, "super", scenario.slots), "Real liblp accepted an out-of-range metadata slot");
    auto corrupt_blob = metadata_blob; corrupt_blob.back() ^= 0x40;
    Require(!lp::ParseMetadata(metadata->geometry, corrupt_blob.data(), corrupt_blob.size()) &&
            !lp::ParseMetadata(metadata->geometry, metadata_blob.data(), metadata_blob.size() - 1),
            "Real liblp parser accepted corrupt or truncated metadata");
    auto corrupt_geometry = geometry_blob; corrupt_geometry[0] ^= 0x40;
    Require(!lp::ParseGeometry(corrupt_geometry.data(), &read_geometry), "Real liblp parser accepted corrupt geometry");

    const auto primary_offset = lp::GetPrimaryMetadataOffset(metadata->geometry, 0);
    const auto backup_offset = lp::GetBackupMetadataOffset(metadata->geometry, 0);
    Flip(fixture, primary_offset);
    Require(!lp::ReadPrimaryMetadata(fixture, metadata->geometry, 0), "Corrupt primary metadata was accepted");
    auto fallback = lp::ReadMetadata(opener, "super", 0); EqualMetadata(fallback.get(), *metadata);
    Flip(fixture, backup_offset);
    Require(!lp::ReadMetadata(opener, "super", 0), "Both corrupt metadata copies were accepted");
    WriteAt(fixture, primary_offset, metadata_blob); WriteAt(fixture, backup_offset, metadata_blob);
    Flip(fixture, lp::GetPrimaryGeometryOffset());
    Require(!lp::ReadPrimaryGeometry(fixture, &read_geometry), "Corrupt primary geometry was accepted");
    fallback = lp::ReadMetadata(opener, "super", 0); EqualMetadata(fallback.get(), *metadata);
    Flip(fixture, lp::GetBackupGeometryOffset());
    Require(!lp::ReadMetadata(opener, "super", 0), "Both corrupt geometry copies were accepted");
    WriteAt(fixture, lp::GetPrimaryGeometryOffset(), geometry_blob);
    WriteAt(fixture, lp::GetBackupGeometryOffset(), geometry_blob);
    Require(fsync(fixture) == 0, "Restored ordinary metadata fixture fsync failed");

    std::ostringstream out;
    out << "{\"assumptions\":{\"metadataMaxBytes\":" << scenario.max_metadata
        << ",\"metadataSlots\":" << scenario.slots << ",\"alignmentBytes\":" << scenario.alignment
        << ",\"alignmentOffsetBytes\":" << scenario.alignment_offset << ",\"logicalBlockBytes\":" << scenario.block << "},"
        << "\"usedBytes\":" << kUsedBytes << ",\"groupSlackBytes\":" << kGroupSlack
        << ",\"firstLogicalByte\":" << first << ",\"rawPhysicalSlackBytes\":" << raw_slack
        << ",\"allocatableFreeRegionBytes\":" << free_bytes << ",\"alignmentGapBytes\":" << raw_slack - free_bytes
        << ",\"logicalFileBytes\":" << fixture_stat.st_size << ",\"allocatedFileBytes\":" << fixture_stat.st_blocks * 512
        << ",\"serializedMetadataBytes\":" << metadata_blob.size() << ",\"metadataCopies\":[";
    for (uint32_t slot = 0; slot < scenario.slots; slot++) {
        for (uint32_t copy = 0; copy < 2; copy++) {
            if (slot || copy) out << ',';
            out << "{\"slot\":" << slot << ",\"copy\":\"" << (copy ? "backup" : "primary")
                << "\",\"offsetBytes\":" << (copy ? lp::GetBackupMetadataOffset(metadata->geometry, slot)
                                                    : lp::GetPrimaryMetadataOffset(metadata->geometry, slot))
                << ",\"serializedBytes\":" << metadata_blob.size() << ",\"reservedBytes\":" << scenario.max_metadata
                << ",\"readbackVerified\":true}";
        }
    }
    out << "],\"extents\":[";
    bool comma = false;
    for (const auto& part : metadata->partitions) {
        for (size_t i = part.first_extent_index; i < part.first_extent_index + part.num_extents; i++) {
            if (comma) out << ','; comma = true;
            const auto& extent = metadata->extents[i];
            out << "{\"name\":\"" << lp::GetPartitionName(part) << "\",\"deviceIndex\":" << extent.target_source
                << ",\"startSector\":" << extent.target_data << ",\"numSectors\":" << extent.num_sectors << '}';
        }
    }
    out << "],\"rawMetadataReadbackSlots\":[";
    for (size_t i = 0; i < raw_readback_slots.size(); i++) out << (i ? "," : "") << raw_readback_slots[i];
    out << "],\"publicReadMetadataSlots\":[";
    for (size_t i = 0; i < public_readback_slots.size(); i++) out << (i ? "," : "") << public_readback_slots[i];
    out << "],\"publicReadMetadataUnsupportedSlots\":[";
    for (uint32_t slot = kPublicMetadataSlots; slot < scenario.slots; slot++) out << (slot == kPublicMetadataSlots ? "" : ",") << slot;
    out << "],\"publicReadMetadataSlotLimit\":" << kPublicMetadataSlots
        << ",\"publicReadMetadataReadbackVerified\":true,\"builderAllocated\":true,\"groupLimitVerified\":true,\"extentsVerified\":true,"
        << "\"alignmentVerified\":true,\"nonoverlapVerified\":true,\"slackVerified\":true,"
        << "\"compactReadbackVerified\":true,\"allSlotsReadbackVerified\":true,\"importExportVerified\":true,"
        << "\"groupOverflowRejected\":true,\"physicalOverflowRejected\":true,\"invalidSlotRejected\":true,"
        << "\"corruptMetadataRejected\":true,\"corruptGeometryRejected\":true,\"primaryMetadataFallbackVerified\":true,"
        << "\"primaryGeometryFallbackVerified\":true,\"independentRegularFilesVerified\":true}";
    return out.str();
}
}  // namespace

int main(int argc, char**) {
    try {
        Guard(argc);  // Before reading or writing any fixture, or calling liblp.
        const auto contract = ReadContract();
        std::vector<std::string> results;
        for (size_t i = 0; i < contract.scenarios.size(); i++) results.push_back(RunScenario(contract, contract.scenarios[i], i));
        std::cout << "{\"schema\":1,\"allocatorRevision\":\"" << kAllocator << "\",\"allocationRun\":\"" << kRun
                  << "\",\"allocationReportSha256\":\"" << kReport << "\",\"logicalImagePayloadsRead\":false,"
                  << "\"hardwareGeometryValidated\":false,\"finalPartitionAllocationValidated\":false,\"scenarios\":[";
        for (size_t i = 0; i < results.size(); i++) std::cout << (i ? "," : "") << results[i];
        std::cout << "]}\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "native audit error: " << error.what() << '\n';
        return 1;
    }
}
