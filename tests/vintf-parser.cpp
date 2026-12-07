#include <stdint.h>
#include <stdio.h>
#include <string>
#include <vector>

// Exact static API and flag representation from Android 10 libvintf's
// include/vintf/{VintfObject,CheckFlags}.h. No opaque object is constructed.
namespace android { namespace vintf {
namespace CheckFlags {
class Type {
 public:
  explicit constexpr Type(int32_t value) : mValue(value) {}
 private:
  int32_t mValue;
};
}
class VintfObject {
 public:
  static int32_t CheckCompatibility(const std::vector<std::string>&, std::string*, CheckFlags::Type);
};
}}

int main(int argc, char** argv) {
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
  // A second document of the same schema/type makes libvintf stop with
  // ALREADY_EXISTS (-17) after successful parsing, before filesystem/runtime
  // checks. A rejected first document returns BAD_VALUE (-22). This tests XML
  // parsing only; neither value reports VINTF compatibility.
  std::string duplicate = "<" + std::string(argv[2]) + " version=\"1.0\" type=\"" + argv[3] + "\"></" + argv[2] + ">";
  std::vector<std::string> documents{xml, duplicate};
  std::string error;
  int32_t result = android::vintf::VintfObject::CheckCompatibility(
      documents, &error, android::vintf::CheckFlags::Type(0));
  printf("VINTF_PARSER_RESULT=%d\n%s\n", result, error.c_str());
  return result == -17 || result == -22 ? 0 : 4;
}
