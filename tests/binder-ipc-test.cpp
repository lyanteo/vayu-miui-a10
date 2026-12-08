// Diagnostic Binder endpoints. Run only in the RAM-only guest built by
// binder-ipc-runner.mjs; this does not start a ROM service or HAL.
#include <android/binder_ibinder.h>
#include <android/binder_parcel.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

// Platform exports from the selected, unmodified Android R Binder NDK DSO.
// These are deliberately not replaced with host/NDK implementations.
extern "C" void AIBinder_markVintfStability(AIBinder*);
extern "C" binder_status_t AServiceManager_addService(AIBinder*, const char*);
extern "C" AIBinder* AServiceManager_checkService(const char*);
extern "C" bool ABinderProcess_setThreadPoolMaxThreadCount(uint32_t);
extern "C" void ABinderProcess_startThreadPool();
extern "C" void ABinderProcess_joinThreadPool();

static const char* role;
static const char* abi;
static const char* nonce;
static const char* service = "vayu.compat.ipc/diagnostic";
static const char* descriptor = "vayu.compat.RealDriverIpc";
static int deathSeen;

static void event(const char* details) {
  printf("BINDER_IPC_EVENT {\"role\":\"%s\",\"abi\":\"%s\",\"nonce\":\"%s\",\"pid\":%d,%s}\n",
         role, abi, nonce, getpid(), details);
  fflush(stdout);
}

static int fail(const char* stage, int status = 1) {
  char text[256];
  snprintf(text, sizeof(text), "\"event\":\"failure\",\"stage\":\"%s\",\"status\":%d", stage, status);
  event(text);
  return 1;
}

static int loaded(struct dl_phdr_info* info, size_t, void*) {
  if (!info->dlpi_name || !info->dlpi_name[0]) return 0;
  // Expected paths contain no JSON metacharacters. Reject unexpected ones.
  if (strpbrk(info->dlpi_name, "\"\\\n\r")) _exit(92);
  char text[1024];
  snprintf(text, sizeof(text), "\"event\":\"loaded\",\"path\":\"%s\"", info->dlpi_name);
  event(text);
  return 0;
}

struct Text { char bytes[256]; bool null = false; };
static bool allocateText(void* opaque, int32_t length, char** output) {
  Text* text = static_cast<Text*>(opaque);
  // R passes a null output argument for a null string.
  if (length == -1) { text->null = true; if (output) *output = nullptr; return true; }
  if (length <= 0 || static_cast<size_t>(length) > sizeof(text->bytes)) return false;
  text->null = false;
  *output = text->bytes;
  return true;
}

static bool sameText(const Text& text, const char* value) {
  return value ? !text.null && strcmp(text.bytes, value) == 0 : text.null;
}

static bool transfer(int fd, char* data, size_t size, bool writing) {
  size_t done = 0;
  while (done < size) {
    ssize_t amount = writing ? write(fd, data + done, size - done) : read(fd, data + done, size - done);
    if (amount < 0 && errno == EINTR) continue;
    if (amount <= 0) return false;
    done += static_cast<size_t>(amount);
  }
  return true;
}

static void fdPayload(char* text, size_t size, int index, int serverPid, const char* direction) {
  snprintf(text, size, "%s:%d:%d:%s", nonce, index, serverPid, direction);
}

struct State { int destroyed = 0; int accepted = 0; int rejected = 0; int unknown = 0; };
static void* create(void* argument) { return argument; }
static void destroy(void* argument) { ++static_cast<State*>(argument)->destroyed; }

static binder_status_t transaction(AIBinder* binder, transaction_code_t code,
                                   const AParcel* input, AParcel* output) {
  State* state = static_cast<State*>(AIBinder_getUserData(binder));
  const int caller = AIBinder_getCallingPid();
  if (caller <= 1 || caller == getpid()) return STATUS_BAD_VALUE;
  char log[512];
  if (code == 2) {
    if (AParcel_writeInt32(output, state->accepted) != STATUS_OK
        || AParcel_writeInt32(output, state->rejected) != STATUS_OK
        || AParcel_writeInt32(output, state->unknown) != STATUS_OK
        || AParcel_writeInt32(output, getpid()) != STATUS_OK
        || AParcel_writeInt32(output, caller) != STATUS_OK) return STATUS_BAD_VALUE;
    return STATUS_OK;
  }
  if (code != 1) {
    ++state->unknown;
    snprintf(log, sizeof(log), "\"event\":\"unknown\",\"code\":%u,\"caller\":%d,\"status\":%d",
             code, caller, STATUS_UNKNOWN_TRANSACTION);
    event(log);
    return STATUS_UNKNOWN_TRANSACTION;
  }
  int32_t index = -1, small = 0;
  int64_t large = 0;
  bool flag = false;
  Text token{}, text{};
  int fd = -1;
  binder_status_t status = AParcel_readInt32(input, &index);
  const int variant = status == STATUS_OK ? 1 : 0;
  if (status == STATUS_OK) status = AParcel_readInt32(input, &small);
  if (status == STATUS_OK) status = AParcel_readInt64(input, &large);
  if (status == STATUS_OK) status = AParcel_readBool(input, &flag);
  if (status == STATUS_OK) status = AParcel_readString(input, &token, allocateText);
  if (status == STATUS_OK) status = AParcel_readString(input, &text, allocateText);
  if (status == STATUS_OK) status = AParcel_readParcelFileDescriptor(input, &fd);
  if (status != STATUS_OK) {
    if (fd >= 0) close(fd);
    ++state->rejected;
    snprintf(log, sizeof(log), "\"event\":\"malformed\",\"variant\":%d,\"status\":%d,\"caller\":%d",
             variant, status, caller);
    event(log);
    return status;
  }
  if (index < 0 || index >= 16 || small != index - 8 || !sameText(token, nonce) || fd < 0) {
    if (fd >= 0) close(fd);
    return STATUS_BAD_VALUE;
  }
  char payload[128];
  fdPayload(payload, sizeof(payload), index, getpid(), "client-to-server");
  const bool written = transfer(fd, payload, strlen(payload) + 1, true);
  close(fd);
  if (!written) return STATUS_BAD_VALUE;
  int replyPipe[2];
  if (pipe2(replyPipe, O_CLOEXEC) != 0) return STATUS_NO_MEMORY;
  fdPayload(payload, sizeof(payload), index, getpid(), "server-to-client");
  const bool replyWritten = transfer(replyPipe[1], payload, strlen(payload) + 1, true);
  close(replyPipe[1]);
  if (!replyWritten) { close(replyPipe[0]); return STATUS_BAD_VALUE; }
  status = AParcel_writeInt32(output, getpid());
  if (status == STATUS_OK) status = AParcel_writeInt32(output, caller);
  if (status == STATUS_OK) status = AParcel_writeInt32(output, small + 1);
  if (status == STATUS_OK) status = AParcel_writeInt64(output, large);
  if (status == STATUS_OK) status = AParcel_writeBool(output, !flag);
  if (status == STATUS_OK) status = AParcel_writeString(output, text.null ? nullptr : text.bytes,
                                                      text.null ? -1 : static_cast<int32_t>(strlen(text.bytes)));
  if (status == STATUS_OK) status = AParcel_writeParcelFileDescriptor(output, replyPipe[0]);
  close(replyPipe[0]);
  if (status != STATUS_OK) return status;
  ++state->accepted;
  snprintf(log, sizeof(log), "\"event\":\"transaction\",\"index\":%d,\"caller\":%d,\"valid\":true", index, caller);
  event(log);
  return STATUS_OK;
}

static int serverMain(AIBinder_Class* type) {
  State state;
  AIBinder* binder = AIBinder_new(type, &state);
  if (!binder || AIBinder_isRemote(binder)) return fail("server-local-object");
  AIBinder_markVintfStability(binder);
  if (!ABinderProcess_setThreadPoolMaxThreadCount(1)) return fail("server-thread-count");
  ABinderProcess_startThreadPool();
  const binder_status_t status = AServiceManager_addService(binder, service);
  if (status != STATUS_OK) return fail("register", status);
  event("\"event\":\"ready\",\"local\":true,\"markedVintf\":true");
  ABinderProcess_joinThreadPool();
  return fail("server-thread-pool-returned");
}

static void died(void*) { __atomic_store_n(&deathSeen, 1, __ATOMIC_RELEASE); }

static int clientMain(AIBinder_Class* type, int serverPid) {
  AIBinder* binder = AServiceManager_checkService(service);
  if (!binder || !AIBinder_isRemote(binder) || !AIBinder_associateClass(binder, type)) return fail("remote-proxy");
  if (AIBinder_ping(binder) != STATUS_OK || serverPid <= 1 || serverPid == getpid()) return fail("ping");
  char log[512];
  snprintf(log, sizeof(log), "\"event\":\"proxy\",\"remote\":true,\"server\":%d", serverPid);
  event(log);
  if (!ABinderProcess_setThreadPoolMaxThreadCount(1)) return fail("client-thread-count");
  ABinderProcess_startThreadPool();
  AIBinder_DeathRecipient* recipient = AIBinder_DeathRecipient_new(died);
  if (!recipient || AIBinder_linkToDeath(binder, recipient, nullptr) != STATUS_OK) return fail("death-link");
  AIBinder_Weak* weak = AIBinder_Weak_new(binder);
  AIBinder* promoted = AIBinder_Weak_promote(weak);
  if (promoted != binder) return fail("remote-weak-promotion");
  AIBinder_decStrong(promoted);
  for (int32_t index = 0; index < 16; ++index) {
    AParcel *input = nullptr, *output = nullptr;
    const int64_t large = INT64_C(0x1234567800000000) + index;
    const bool flag = (index % 2) != 0;
    const char* text = index % 4 == 0 ? nullptr : index % 4 == 1 ? "" : index % 4 == 2 ? "Binder IPC" : "vayu \xe9\x9b\xaa \xf0\x9f\x99\x82";
    int fdPipe[2];
    if (pipe2(fdPipe, O_CLOEXEC) != 0 || AIBinder_prepareTransaction(binder, &input) != STATUS_OK) return fail("prepare");
    if (AParcel_writeInt32(input, index) != STATUS_OK || AParcel_writeInt32(input, index - 8) != STATUS_OK
        || AParcel_writeInt64(input, large) != STATUS_OK || AParcel_writeBool(input, flag) != STATUS_OK
        || AParcel_writeString(input, nonce, strlen(nonce)) != STATUS_OK
        || AParcel_writeString(input, text, text ? static_cast<int32_t>(strlen(text)) : -1) != STATUS_OK
        || AParcel_writeParcelFileDescriptor(input, fdPipe[1]) != STATUS_OK) return fail("write-input");
    // The Parcel owns a duplicate. Only the other process writes to the pipe.
    close(fdPipe[1]);
    const binder_status_t status = AIBinder_transact(binder, 1, &input, &output, 0);
    if (status != STATUS_OK || input || !output) return fail("transact", status);
    int32_t actualServer = 0, actualCaller = 0, small = 0;
    int64_t actualLarge = 0;
    bool actualFlag = false;
    Text actualText{};
    int replyFd = -1;
    if (AParcel_readInt32(output, &actualServer) != STATUS_OK
        || AParcel_readInt32(output, &actualCaller) != STATUS_OK
        || AParcel_readInt32(output, &small) != STATUS_OK || AParcel_readInt64(output, &actualLarge) != STATUS_OK
        || AParcel_readBool(output, &actualFlag) != STATUS_OK || AParcel_readString(output, &actualText, allocateText) != STATUS_OK
        || AParcel_readParcelFileDescriptor(output, &replyFd) != STATUS_OK || replyFd < 0
        || actualServer != serverPid || actualCaller != getpid() || small != index - 7 || actualLarge != large
        || actualFlag == flag || !sameText(actualText, text)) return fail("reply-values");
    AParcel_delete(output);
    char expected[128], actual[128]{};
    fdPayload(expected, sizeof(expected), index, serverPid, "client-to-server");
    const bool toServer = transfer(fdPipe[0], actual, strlen(expected) + 1, false) && strcmp(actual, expected) == 0;
    close(fdPipe[0]);
    fdPayload(expected, sizeof(expected), index, serverPid, "server-to-client");
    const bool toClient = transfer(replyFd, actual, strlen(expected) + 1, false) && strcmp(actual, expected) == 0;
    close(replyFd);
    if (!toServer || !toClient) return fail("fd-transfer");
    snprintf(log, sizeof(log), "\"event\":\"roundtrip\",\"index\":%d,\"server\":%d,\"caller\":%d,"
             "\"ints\":true,\"bool\":true,\"string\":true,\"fdToServer\":true,\"fdToClient\":true", index, serverPid, getpid());
    event(log);
  }
  for (int variant = 0; variant < 2; ++variant) {
    AParcel *input = nullptr, *output = nullptr;
    if (AIBinder_prepareTransaction(binder, &input) != STATUS_OK) return fail("malformed-prepare");
    if (variant == 1 && AParcel_writeInt32(input, 0) != STATUS_OK) return fail("malformed-write");
    const binder_status_t status = AIBinder_transact(binder, 1, &input, &output, 0);
    if (status == STATUS_OK || input || output || status == STATUS_UNKNOWN_TRANSACTION) return fail("malformed-accepted", status);
    snprintf(log, sizeof(log), "\"event\":\"malformed\",\"variant\":%d,\"status\":%d", variant, status);
    event(log);
  }
  AParcel *input = nullptr, *output = nullptr;
  if (AIBinder_prepareTransaction(binder, &input) != STATUS_OK) return fail("unknown-prepare");
  binder_status_t status = AIBinder_transact(binder, 99, &input, &output, 0);
  if (status != STATUS_UNKNOWN_TRANSACTION || input || output) return fail("unknown-result", status);
  snprintf(log, sizeof(log), "\"event\":\"unknown\",\"code\":99,\"status\":%d", status);
  event(log);
  if (AIBinder_prepareTransaction(binder, &input) != STATUS_OK
      || AIBinder_transact(binder, 2, &input, &output, 0) != STATUS_OK || input || !output) return fail("stats");
  int32_t counts[5]{};
  for (int& count : counts) if (AParcel_readInt32(output, &count) != STATUS_OK) return fail("stats-read");
  AParcel_delete(output);
  if (counts[0] != 16 || counts[1] != 2 || counts[2] != 1 || counts[3] != serverPid || counts[4] != getpid()) return fail("stats-values");
  snprintf(log, sizeof(log), "\"event\":\"stats\",\"accepted\":16,\"rejected\":2,\"unknown\":1,\"server\":%d,\"caller\":%d", serverPid, getpid());
  event(log);
  State localState;
  AIBinder* local = AIBinder_new(type, &localState);
  if (!local) return fail("local-lifetime-new");
  AIBinder_Weak* localWeak = AIBinder_Weak_new(local);
  AIBinder_decStrong(local);
  promoted = AIBinder_Weak_promote(localWeak);
  if (localState.destroyed != 1 || promoted) return fail("local-lifetime-destroy");
  AIBinder_Weak_delete(localWeak);
  event("\"event\":\"lifetime\",\"remoteWeakPromoted\":true,\"localDestroyed\":true");
  // serverPid is supplied by the guest PID 1 supervisor and was also checked in
  // every driver reply. There are no host PIDs or host resources in this guest.
  if (kill(serverPid, SIGKILL) != 0) return fail("server-termination");
  for (int attempt = 0; attempt < 500 && !__atomic_load_n(&deathSeen, __ATOMIC_ACQUIRE); ++attempt) usleep(10000);
  status = AIBinder_ping(binder);
  if (!__atomic_load_n(&deathSeen, __ATOMIC_ACQUIRE) || status != STATUS_DEAD_OBJECT || AIBinder_isAlive(binder)) return fail("death-notification", status);
  snprintf(log, sizeof(log), "\"event\":\"death\",\"callback\":true,\"pingStatus\":%d,\"server\":%d", status, serverPid);
  event(log);
  AIBinder_DeathRecipient_delete(recipient);
  AIBinder_decStrong(binder);
  AIBinder_Weak_delete(weak);
  event("\"event\":\"complete\",\"roundTrips\":16,\"passed\":true");
  return 0;
}

int main(int argc, char** argv) {
  if (argc != 5 || access("/etc/vayu-binder-ipc-guest", R_OK) != 0) return 90;
  role = argv[1]; abi = argv[2]; nonce = argv[3];
  if ((strcmp(abi, "lib") && strcmp(abi, "lib64")) || strlen(nonce) != 32
      || strspn(nonce, "0123456789abcdef") != 32) return 91;
  event("\"event\":\"entered\"");
  dl_iterate_phdr(loaded, nullptr);
  if (strcmp(role, "negative") == 0) {
    // Check the actual open result in this process immediately before the
    // selected Binder runtime tries discovery. No abort alone is evidence.
    int fd = open("/dev/binder", O_RDWR | O_CLOEXEC);
    const int binderError = fd < 0 ? errno : 0;
    if (fd >= 0) close(fd);
    fd = open("/dev/vndbinder", O_RDWR | O_CLOEXEC);
    const int vendorError = fd < 0 ? errno : 0;
    if (fd >= 0) close(fd);
    if (binderError != ENOENT || vendorError != ENOENT) return fail("negative-driver-not-absent");
    event("\"event\":\"driver-absence\",\"operation\":\"open\",\"binderErrno\":2,\"vndbinderErrno\":2");
    event("\"event\":\"lookup-started\",\"api\":\"AServiceManager_checkService\"");
    AIBinder* unexpected = AServiceManager_checkService(service);
    if (unexpected) return fail("negative-obtained-proxy");
    event("\"event\":\"driver-rejected\",\"reason\":\"null-after-enoent\"");
    return 77;
  }
  AIBinder_Class* type = AIBinder_Class_define(descriptor, create, destroy, transaction);
  if (!type) return fail("class");
  if (strcmp(role, "server") == 0) return serverMain(type);
  if (strcmp(role, "client") == 0) {
    char* end = nullptr;
    const long serverPid = strtol(argv[4], &end, 10);
    if (!end || *end || serverPid <= 1 || serverPid > INT32_MAX) return fail("expected-server-pid");
    return clientMain(type, static_cast<int>(serverPid));
  }
  return fail("role");
}
