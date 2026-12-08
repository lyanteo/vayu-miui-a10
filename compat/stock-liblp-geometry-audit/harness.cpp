// Read original serialized archive metadata with unchanged pinned AOSP R APIs.
// No allocator, default device opener, updater, mount or flash API is called.
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <android-base/unique_fd.h>
#include <liblp/liblp.h>
#include <sparse/sparse.h>
#include "images.h"
#include "reader.h"
#include "utility.h"

namespace lp = android::fs_mgr;
namespace fs = std::filesystem;
using android::base::unique_fd;
namespace {
constexpr uint64_t kImage = 16ull << 30, kMetadata = 16ull << 20, kMaximum = 1ull << 20;
constexpr char kRevision[] = "6072de17cd812daf238092695f26a552d3122f8c";
void Require(bool ok, const std::string& why) { if (!ok) throw std::runtime_error(why); }
std::string Env(const char* key) { const char* v = std::getenv(key); return v ? v : ""; }
bool Digits(const std::string& s) { return !s.empty() && s.find_first_not_of("0123456789") == s.npos; }
uint32_t Number(const std::string& s) {
    uint32_t value = 0; auto r = std::from_chars(s.data(), s.data() + s.size(), value);
    Require(Digits(s) && r.ec == std::errc() && r.ptr == s.data() + s.size(), "Invalid uint32 slot"); return value;
}
std::string Q(const std::string& s) {
    std::ostringstream o; o << '"';
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') o << '\\' << c;
        else if (c < 32 || c > 126) { constexpr char h[] = "0123456789abcdef"; o << "\\u00" << h[c >> 4] << h[c & 15]; }
        else o << c;
    }
    o << '"'; return o.str();
}
std::string Hex(const void* ptr, size_t length) {
    constexpr char h[] = "0123456789abcdef"; const auto* p = static_cast<const uint8_t*>(ptr); std::string out;
    for (size_t i = 0; i < length; i++) { out += h[p[i] >> 4]; out += h[p[i] & 15]; } return out;
}
std::string Hash(const std::string& s) { uint8_t out[32]; lp::SHA256(s.data(), s.size(), out); return Hex(out, sizeof(out)); }
struct stat Ordinary(int fd, bool read_only = true) {
    struct stat st {};
    Require(fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 && st.st_size >= 0 &&
            static_cast<uint64_t>(st.st_size) <= kImage, "Bounded single-link ordinary file required");
    if (read_only) Require((fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY, "Input FD must remain read-only");
    return st;
}
fs::path Guard(int argc) {
#if !defined(__linux__) || defined(__ANDROID__) || !defined(__x86_64__)
    throw std::runtime_error("Hosted glibc x86_64 Linux only");
#endif
    const std::string sha = Env("GITHUB_SHA"), run = Env("GITHUB_RUN_ID"), attempt = Env("GITHUB_RUN_ATTEMPT");
    Require((argc == 3 || argc == 4) && Env("GITHUB_ACTIONS") == "true" && Env("RUNNER_OS") == "Linux" &&
            Env("RUNNER_ENVIRONMENT") == "github-hosted" && Env("GITHUB_REPOSITORY") == "lyanteo/vayu-miui-a10" &&
            Digits(run) && Digits(attempt) && sha.size() == 40 && sha.find_first_not_of("0123456789abcdef") == sha.npos,
            "Exact hosted repository guard failed");
    const fs::path temp(Env("RUNNER_TEMP")), root(Env("STOCK_LIBLP_AUDIT_ROOT"));
    Require(temp.is_absolute() && fs::canonical(temp) == temp && root == temp / ("stock-liblp-geometry-audit-" + run + "-" + attempt) &&
            fs::canonical(root) == root && fs::current_path() == root, "Exclusive canonical runner scratch root required");
    return root;
}
void Confined(const fs::path& file, const fs::path& root, bool exists = true) {
    Require(file.is_absolute() && file.parent_path() == root / "inputs" && fs::canonical(file.parent_path()) == file.parent_path() &&
            (!exists || fs::canonical(file) == file), "Only fixed ordinary input files within exclusive scratch are accepted");
}
std::string ReadAt(int fd, uint64_t start, size_t size) {
    const auto st = Ordinary(fd);
    Require(size <= kMetadata && start <= static_cast<uint64_t>(st.st_size) && size <= static_cast<uint64_t>(st.st_size) - start,
            "Truncated or unbounded metadata read");
    std::string out(size, '\0'); size_t done = 0;
    while (done < size) { const ssize_t n = pread(fd, out.data() + done, size - done, static_cast<off_t>(start + done)); Require(n > 0, "Metadata short read"); done += static_cast<size_t>(n); }
    return out;
}
// The normal reader sees only a duplicate of the retained read-only ordinary
// FD. All device information/path requests and write flags are denied.
class RetainedOpener final : public lp::IPartitionOpener {
  public:
    explicit RetainedOpener(int fd) : fd_(fd) { Ordinary(fd_); }
    unique_fd Open(const std::string& name, int flags) const override {
        Require(name == "archive-super" && flags == O_RDONLY, "Unmapped name or write flags denied");
        Ordinary(fd_); return unique_fd(fcntl(fd_, F_DUPFD_CLOEXEC, 0));
    }
    bool GetInfo(const std::string&, lp::BlockDeviceInfo*) const override { return false; }
    std::string GetDeviceString(const std::string&) const override { throw std::runtime_error("Device path resolution denied"); }
  private:
    const int fd_;
};
std::string GeometryJson(const LpMetadataGeometry& g) {
    std::ostringstream o;
    o << "{\"magic\":" << g.magic << ",\"structBytes\":" << g.struct_size << ",\"checksum\":" << Q(Hex(g.checksum, 32))
      << ",\"metadataMaxBytes\":" << g.metadata_max_size << ",\"metadataSlots\":" << g.metadata_slot_count
      << ",\"logicalBlockBytes\":" << g.logical_block_size << '}'; return o.str();
}
bool Bounds(const LpMetadataGeometry& g, uint64_t bytes, bool compact) {
    const uint64_t end = 12288 + 2ull * g.metadata_max_size * g.metadata_slot_count;
    return g.metadata_max_size >= 512 && g.metadata_max_size <= kMaximum && g.metadata_max_size % 512 == 0 &&
           g.metadata_slot_count > 0 && g.metadata_slot_count <= 8 && end <= kMetadata &&
           g.logical_block_size >= 512 && g.logical_block_size <= kMaximum && g.logical_block_size % 512 == 0 && (compact || end <= bytes);
}
struct Geo {
    std::string copy, block; uint64_t offset; LpMetadataGeometry geometry {}; bool accepted = false, bounded = false;
};
Geo ReadGeo(int fd, const std::string& copy, uint64_t offset, bool compact) {
    Geo g; g.copy = copy; g.offset = offset;
    if (offset + 4096 > static_cast<uint64_t>(Ordinary(fd).st_size)) return g;
    g.block = ReadAt(fd, offset, 4096);
    if (compact) g.accepted = lp::ParseGeometry(g.block.data(), &g.geometry);
    else if (copy == "primary") g.accepted = lp::ReadPrimaryGeometry(fd, &g.geometry);
    else g.accepted = lp::ReadBackupGeometry(fd, &g.geometry);
    g.bounded = g.accepted && Bounds(g.geometry, Ordinary(fd).st_size, compact); return g;
}
// This is an additional memory-safety/resource preflight, not a replacement
// liblp parser or checksum validator. R omits block_devices.entry_size checks.
bool SafeTables(const std::string& blob, const LpMetadataGeometry& g) {
    if (blob.size() < 128) return true; // The real reader rejects a short header.
    LpMetadataHeader h {}; std::memcpy(&h, blob.data(), 128);
    if (h.magic != LP_METADATA_HEADER_MAGIC || h.major_version != LP_METADATA_MAJOR_VERSION || h.minor_version > 2) return true;
    const uint32_t expected = h.minor_version < 2 ? 128 : 256;
    if (h.header_size != expected) return true; // Rejected before table reads.
    if (h.tables_size > g.metadata_max_size) return true; // Native explicit bound.
    if (uint64_t(h.header_size) + h.tables_size > g.metadata_max_size || uint64_t(h.header_size) + h.tables_size > blob.size()) return false;
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    const std::array<std::pair<LpMetadataTableDescriptor, uint32_t>, 4> descriptors = {{
        {h.partitions, sizeof(LpMetadataPartition)}, {h.extents, sizeof(LpMetadataExtent)},
        {h.groups, sizeof(LpMetadataPartitionGroup)}, {h.block_devices, sizeof(LpMetadataBlockDevice)}}};
    uint64_t count = 0;
    for (const auto& [d, stride] : descriptors) {
        if (d.entry_size != stride || d.num_entries > 1024 || (count += d.num_entries) > 1024 ||
            uint64_t(d.offset) + uint64_t(d.num_entries) * d.entry_size > h.tables_size) return false;
        if (d.num_entries) ranges.push_back({d.offset, uint64_t(d.offset) + uint64_t(d.num_entries) * d.entry_size});
    }
    std::sort(ranges.begin(), ranges.end());
    for (size_t i = 1; i < ranges.size(); i++) if (ranges[i].first < ranges[i - 1].second) return false;
    return true;
}
std::string Descriptor(const LpMetadataTableDescriptor& d) {
    return "{\"offset\":" + std::to_string(d.offset) + ",\"entries\":" + std::to_string(d.num_entries) + ",\"entryBytes\":" + std::to_string(d.entry_size) + '}';
}
std::string MetadataJson(const lp::LpMetadata& m) {
    const auto& h = m.header; std::ostringstream o;
    o << "{\"geometry\":" << GeometryJson(m.geometry) << ",\"header\":{\"magic\":" << h.magic << ",\"major\":" << h.major_version
      << ",\"minor\":" << h.minor_version << ",\"headerBytes\":" << h.header_size << ",\"tablesBytes\":" << h.tables_size
      << ",\"headerChecksum\":" << Q(Hex(h.header_checksum, 32)) << ",\"tablesChecksum\":" << Q(Hex(h.tables_checksum, 32))
      << ",\"flags\":" << h.flags << ",\"reservedHex\":" << Q(Hex(h.reserved, sizeof(h.reserved)))
      << ",\"partitions\":" << Descriptor(h.partitions) << ",\"extents\":" << Descriptor(h.extents)
      << ",\"groups\":" << Descriptor(h.groups) << ",\"blockDevices\":" << Descriptor(h.block_devices) << "},\"blockDevices\":[";
    for (size_t i = 0; i < m.block_devices.size(); i++) {
        const auto& d = m.block_devices[i]; if (i) o << ',';
        o << "{\"name\":" << Q(lp::GetBlockDevicePartitionName(d)) << ",\"nameHex\":" << Q(Hex(d.partition_name, sizeof(d.partition_name)))
          << ",\"firstLogicalSector\":" << Q(std::to_string(d.first_logical_sector)) << ",\"sizeBytes\":" << Q(std::to_string(d.size))
          << ",\"alignmentBytes\":" << d.alignment << ",\"alignmentOffsetBytes\":" << d.alignment_offset << ",\"flags\":" << d.flags << '}';
    }
    o << "],\"groups\":[";
    for (size_t i = 0; i < m.groups.size(); i++) {
        const auto& g = m.groups[i]; if (i) o << ',';
        o << "{\"name\":" << Q(lp::GetPartitionGroupName(g)) << ",\"nameHex\":" << Q(Hex(g.name, sizeof(g.name)))
          << ",\"flags\":" << g.flags << ",\"maximumBytes\":" << Q(std::to_string(g.maximum_size)) << '}';
    }
    o << "],\"partitions\":[";
    for (size_t i = 0; i < m.partitions.size(); i++) {
        const auto& p = m.partitions[i]; if (i) o << ',';
        o << "{\"name\":" << Q(lp::GetPartitionName(p)) << ",\"nameHex\":" << Q(Hex(p.name, sizeof(p.name))) << ",\"attributes\":" << p.attributes
          << ",\"firstExtentIndex\":" << p.first_extent_index << ",\"numExtents\":" << p.num_extents << ",\"groupIndex\":" << p.group_index << '}';
    }
    o << "],\"extents\":[";
    for (size_t i = 0; i < m.extents.size(); i++) {
        const auto& e = m.extents[i]; if (i) o << ',';
        o << "{\"numSectors\":" << Q(std::to_string(e.num_sectors)) << ",\"targetType\":" << e.target_type
          << ",\"targetData\":" << Q(std::to_string(e.target_data)) << ",\"targetSource\":" << e.target_source << '}';
    }
    o << "]}"; return o.str();
}
struct Copy {
    std::string copy, blob; uint32_t slot = 0; uint64_t offset = 0; bool safe = false, called = false;
    std::unique_ptr<lp::LpMetadata> metadata;
};
Copy ReadCopy(int fd, const Geo& g, uint32_t slot, bool backup, bool compact) {
    Copy c; c.copy = compact ? "compact" : backup ? "backup" : "primary"; c.slot = slot;
    c.offset = compact ? 4096 : backup ? lp::GetBackupMetadataOffset(g.geometry, slot) : lp::GetPrimaryMetadataOffset(g.geometry, slot);
    const uint64_t size = Ordinary(fd).st_size;
    if (c.offset >= size) return c;
    c.blob = ReadAt(fd, c.offset, std::min<uint64_t>(g.geometry.metadata_max_size, size - c.offset));
    c.safe = SafeTables(c.blob, g.geometry);
    if (!c.safe) return c;
    c.called = true;
    if (compact) c.metadata = lp::ReadFromImageFile(fd);
    else if (backup) c.metadata = lp::ReadBackupMetadata(fd, g.geometry, slot);
    else c.metadata = lp::ReadPrimaryMetadata(fd, g.geometry, slot);
    return c;
}
std::string CopyJson(const Copy& c, bool compact) {
    std::ostringstream o;
    o << "{\"copy\":" << Q(c.copy) << ",\"slot\":" << (compact ? "null" : std::to_string(c.slot)) << ",\"offsetBytes\":" << c.offset
      << ",\"safetyPreflightPassed\":" << (c.safe ? "true" : "false") << ",\"liblpCalled\":" << (c.called ? "true" : "false")
      << ",\"liblpAccepted\":" << (c.metadata ? "true" : "false") << ",\"reservedRegionSha256\":" << Q(Hash(c.blob));
    if (c.metadata) {
        const size_t bytes = c.metadata->header.header_size + c.metadata->header.tables_size;
        Require(bytes <= c.blob.size(), "Accepted metadata exceeds bounded evidence span");
        o << ",\"serializedSha256\":" << Q(Hash(c.blob.substr(0, bytes))) << ",\"metadata\":" << MetadataJson(*c.metadata);
    }
    o << '}'; return o.str();
}
std::string MemoryControls(const Geo& g, const Copy& c) {
    if (!c.metadata) return "null";
    std::string original = c.blob.substr(0, c.metadata->header.header_size + c.metadata->header.tables_size);
    Require(original.size() > c.metadata->header.header_size, "Nonempty original block-device tables required for corruption control");
    auto header = original, table = original, geometry = g.block;
    header[12] ^= 0x40; table.back() ^= 0x40; geometry[8] ^= 0x40;
    LpMetadataGeometry invalid {};
    const bool h = !lp::ParseMetadata(g.geometry, header.data(), header.size());
    const bool t = !lp::ParseMetadata(g.geometry, table.data(), table.size());
    const bool trunc = !lp::ParseMetadata(g.geometry, original.data(), original.size() - 1);
    const bool geo = !lp::ParseGeometry(geometry.data(), &invalid);
    Require(h && t && trunc && geo, "Actual liblp corruption/truncation controls failed");
    return "{\"corruptHeaderChecksumRejected\":true,\"corruptTablesChecksumRejected\":true,\"truncatedMetadataRejected\":true,\"corruptGeometryChecksumRejected\":true}";
}
std::string Common() {
    return "\"schema\":1,\"readerRevision\":" + Q(kRevision) + ",\"defaultPartitionOpenerUsed\":false,\"inputDescriptorsReadOnly\":true";
}
std::string Inspect(int fd) {
    const uint64_t size = Ordinary(fd).st_size;
    const auto prefix = ReadAt(fd, 0, std::min<uint64_t>(size, 4)); uint32_t magic = 0;
    if (prefix.size() == 4) std::memcpy(&magic, prefix.data(), 4);
    const bool compact = magic == LP_METADATA_GEOMETRY_MAGIC;
    std::vector<Geo> geometries;
    if (compact) geometries.push_back(ReadGeo(fd, "compact", 0, true));
    else { geometries.push_back(ReadGeo(fd, "primary", lp::GetPrimaryGeometryOffset(), false)); geometries.push_back(ReadGeo(fd, "backup", lp::GetBackupGeometryOffset(), false)); }
    const bool agree = !compact && geometries[0].accepted && geometries[1].accepted && geometries[0].bounded && geometries[1].bounded &&
                       std::memcmp(&geometries[0].geometry, &geometries[1].geometry, sizeof(LpMetadataGeometry)) == 0;
    std::ostringstream o; o << '{' << Common() << ",\"format\":" << Q(compact ? "compact-liblp" : "raw-super")
      << ",\"inputBytes\":" << Q(std::to_string(size)) << ",\"geometryCopiesAgree\":" << (compact ? "null" : agree ? "true" : "false") << ",\"geometryCopies\":[";
    for (size_t i = 0; i < geometries.size(); i++) {
        const auto& g = geometries[i]; if (i) o << ',';
        o << "{\"copy\":" << Q(g.copy) << ",\"offsetBytes\":" << g.offset << ",\"rawSha256\":" << Q(Hash(g.block))
          << ",\"liblpAccepted\":" << (g.accepted ? "true" : "false") << ",\"auditBoundsSupported\":" << (g.bounded ? "true" : "false");
        if (g.accepted) o << ",\"geometry\":" << GeometryJson(g.geometry); o << '}';
    }
    o << "],\"geometryViews\":["; bool comma = false, read = false, length_match = true, compact_length_match = true; std::string controls = "null";
    for (const auto& g : geometries) {
        if (!g.bounded) continue;
        if (comma) o << ','; comma = true;
        o << "{\"copy\":" << Q(g.copy) << ",\"geometry\":" << GeometryJson(g.geometry)
          << ",\"metadataEndBytes\":" << 12288 + 2ull * g.geometry.metadata_max_size * g.geometry.metadata_slot_count << ",\"copies\":[";
        const uint32_t slots = compact ? 1 : g.geometry.metadata_slot_count;
        for (uint32_t slot = 0; slot < slots; slot++) for (uint32_t backup = 0; backup < (compact ? 1u : 2u); backup++) {
            if (slot || backup) o << ',';
            auto c = ReadCopy(fd, g, slot, backup != 0, compact); o << CopyJson(c, compact);
            if (c.metadata) {
                read = true;
                if (compact && 4096ull + c.metadata->header.header_size + c.metadata->header.tables_size != size) compact_length_match = false;
                if (controls == "null") controls = MemoryControls(g, c);
                if (!compact && (c.metadata->block_devices.empty() || c.metadata->block_devices[0].size != size)) length_match = false;
            }
        }
        o << "]}";
    }
    o << "],\"serializedMetadataRead\":" << (read ? "true" : "false") << ",\"memoryControls\":" << controls
      << ",\"rawImageLengthMatchesBackingDevice\":" << (!compact && read && length_match ? "true" : "false")
      << ",\"compactImageLengthMatchesSerialized\":" << (compact && read && compact_length_match ? "true" : "false") << '}'; return o.str();
}
std::string ReadSlot(int fd, uint32_t slot) {
    auto primary = ReadGeo(fd, "primary", 4096, false), backup = ReadGeo(fd, "backup", 8192, false);
    const Geo* selected = primary.accepted ? &primary : backup.accepted ? &backup : nullptr;
    bool safe = true;
    if (selected && slot < selected->geometry.metadata_slot_count) {
        safe = selected->bounded;
        if (safe) {
            auto a = ReadCopy(fd, *selected, slot, false, false), b = ReadCopy(fd, *selected, slot, true, false);
            safe = a.safe && b.safe;
        }
        // The pinned reader always calls SlotSuffixForSlotNumber, which CHECKs
        // slot < 2 even when no names are suffixed. Do not call it for slot 2+.
        if (slot >= 2) safe = false;
    }
    std::unique_ptr<lp::LpMetadata> result;
    if (safe) { RetainedOpener opener(fd); result = lp::ReadMetadata(opener, "archive-super", slot); }
    return '{' + Common() + ",\"slot\":" + std::to_string(slot) + ",\"readerCalled\":" + (safe ? "true" : "false") +
           ",\"safetyBlocked\":" + (safe ? "false" : "true") + ",\"readSucceeded\":" + (result ? "true" : "false") + '}';
}
std::string Decode(int input, const fs::path& output, const fs::path& root) {
    const auto header = ReadAt(input, 0, 28); uint32_t magic, block, blocks, chunks; uint16_t major, minor, file_size, chunk_size;
    std::memcpy(&magic, header.data(), 4); std::memcpy(&major, header.data() + 4, 2); std::memcpy(&minor, header.data() + 6, 2);
    std::memcpy(&file_size, header.data() + 8, 2); std::memcpy(&chunk_size, header.data() + 10, 2);
    std::memcpy(&block, header.data() + 12, 4); std::memcpy(&blocks, header.data() + 16, 4); std::memcpy(&chunks, header.data() + 20, 4);
    Require(magic == 0xed26ff3a && major == 1 && minor == 0 && file_size == 28 && chunk_size == 12 && block >= 512 && block <= kMaximum &&
            block % 512 == 0 && blocks && chunks && chunks <= 100000 && uint64_t(block) * blocks <= kImage, "Sparse resource preflight failed");
    Require(lseek(input, 0, SEEK_SET) == 0, "Sparse input rewind failed");
    std::unique_ptr<sparse_file, decltype(&sparse_file_destroy)> sparse(sparse_file_import(input, true, true), sparse_file_destroy);
    Require(sparse && sparse_file_len(sparse.get(), false, false) == static_cast<int64_t>(uint64_t(block) * blocks), "Actual pinned libsparse import/CRC/length failed");
    Confined(output, root, false);
    unique_fd out(open(output.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)); Ordinary(out, false);
    Require(sparse_file_write(sparse.get(), out, false, false, false) == 0 && fsync(out) == 0 && fchmod(out, 0400) == 0, "Pinned libsparse ordinary-file decode failed");
    Require(Ordinary(out, false).st_size == static_cast<off_t>(uint64_t(block) * blocks), "Sparse decoded file length differs");
    return '{' + Common() + ",\"decoded\":true,\"normalizationOutputIsOrdinaryRunnerFile\":true}";
}
}  // namespace
int main(int argc, char** argv) {
    try {
        const auto root = Guard(argc); // Before any input/output or liblp call.
        const std::string mode(argv[1]); const fs::path input(argv[2]); Confined(input, root);
        unique_fd fd(open(input.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)); Ordinary(fd);
        std::string output;
        if (mode == "inspect" && argc == 3) output = Inspect(fd);
        else if (mode == "read-slot" && argc == 4) output = ReadSlot(fd, Number(argv[3]));
        else if (mode == "decode" && argc == 4) output = Decode(fd, argv[3], root);
        else throw std::runtime_error("Only inspect, read-slot and bounded ordinary-file decode are supported");
        Require(output.size() <= (8u << 20), "Native output ceiling exceeded"); std::cout << output << '\n'; return 0;
    } catch (const std::exception& error) { std::cerr << "stock geometry reader: " << error.what() << '\n'; return 1; }
}
