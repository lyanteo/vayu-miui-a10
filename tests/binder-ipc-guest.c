// RAM-only diagnostic guest PID 1 and one-name Binder handle broker.
// No shell, ROM init, ROM servicemanager, network, block disk, or host mount.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
// Pinned Binder UAPI uses the userspace uid_t typedef.
#include <sys/types.h>
#include <linux/android/binder.h>
#include <linux/android/binderfs.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

_Static_assert(sizeof(binder_size_t) == 8 && sizeof(binder_uintptr_t) == 8, "Diagnostic broker requires Binder protocol 8");
_Static_assert(sizeof(struct flat_binder_object) == 24, "Unexpected flat Binder wire layout");

static const char* role = "supervisor";
static char abi[8], nonce[33];
static const char* driver = "/dev/binderfs/vayu-ipc";
static const char* service = "vayu.compat.ipc/diagnostic";
static int pipeRead = -1, pipeWrite = -1;
static int negativeEntered, negativeAbsence, negativeLookupStarted, negativeRejected, negativeFatalCount, brokerReady, serverReady;
static pid_t negativePid;
static char pending[8192];
static size_t pendingSize;

static void event(const char* format, ...) {
  char detail[1536], line[2048];
  va_list arguments;
  va_start(arguments, format);
  vsnprintf(detail, sizeof(detail), format, arguments);
  va_end(arguments);
  int size = snprintf(line, sizeof(line), "BINDER_IPC_EVENT {\"role\":\"%s\",\"abi\":\"%s\",\"nonce\":\"%s\",\"pid\":%d,%s}\n",
                      role, abi, nonce, getpid(), detail);
  if (size <= 0 || (size_t)size >= sizeof(line) || write(STDOUT_FILENO, line, size) != size) _exit(96);
}

static void fatal(const char* stage) {
  event("\"event\":\"failure\",\"stage\":\"%s\",\"errno\":%d", stage, errno);
  if (getpid() == 1) { reboot(RB_POWER_OFF); for (;;) pause(); }
  _exit(1);
}

static int64_t milliseconds(void) {
  struct timespec now;
  if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) fatal("clock");
  return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int writeCommand(int fd, uint32_t command, const void* data, size_t size) {
  uint8_t packet[512];
  if (size > sizeof(packet) - 4) return -1;
  memcpy(packet, &command, 4);
  if (size) memcpy(packet + 4, data, size);
  struct binder_write_read request = { .write_size = size + 4, .write_buffer = (uintptr_t)packet };
  while (request.write_consumed < request.write_size) {
    if (ioctl(fd, BINDER_WRITE_READ, &request) == -1 && errno != EINTR) return -1;
  }
  return 0;
}

static int inMapping(uint64_t pointer, uint64_t size, const uint8_t* mapping, size_t length) {
  return pointer >= (uintptr_t)mapping && size <= length && pointer - (uintptr_t)mapping <= length - size;
}

static int readInt(const uint8_t* bytes, size_t length, size_t* cursor, int32_t* value) {
  if (*cursor > length || length - *cursor < 4) return 0;
  memcpy(value, bytes + *cursor, 4);
  *cursor += 4;
  return 1;
}

static int readAscii16(const uint8_t* bytes, size_t length, size_t* cursor, const char* expected) {
  int32_t count;
  if (!readInt(bytes, length, cursor, &count) || count < 0 || count > 127 || (size_t)count != strlen(expected)) return 0;
  const size_t size = ((size_t)count + 1) * 2;
  if (*cursor > length || size > length - *cursor) return 0;
  for (int32_t index = 0; index <= count; ++index) {
    if (bytes[*cursor + index * 2] != (uint8_t)expected[index] || bytes[*cursor + index * 2 + 1] != 0) return 0;
  }
  *cursor = (*cursor + size + 3) & ~(size_t)3;
  return *cursor <= length;
}

// Android R Parcel::writeInterfaceToken emits strict policy, work source and
// VNDR/SYST headers, then UTF-16 descriptor/name. No permissive wire guessing.
static int requestHeader(const uint8_t* bytes, size_t length, size_t* cursor) {
  int32_t ignored, header;
  return readInt(bytes, length, cursor, &ignored) && readInt(bytes, length, cursor, &ignored)
      && readInt(bytes, length, cursor, &header) && (header == 0x564e4452 || header == 0x53595354)
      && readAscii16(bytes, length, cursor, "android.os.IServiceManager")
      && readAscii16(bytes, length, cursor, service);
}

static void broker(void) {
  role = "broker";
  int fd = open(driver, O_RDWR | O_CLOEXEC);
  if (fd < 0) fatal("broker-driver-open");
  const size_t mapLength = 1024 * 1024;
  uint8_t* mapping = mmap(NULL, mapLength, PROT_READ, MAP_PRIVATE | MAP_NORESERVE, fd, 0);
  if (mapping == MAP_FAILED) fatal("broker-mmap");
  uint32_t maxThreads = 0;
  struct flat_binder_object context = { .hdr.type = BINDER_TYPE_BINDER, .flags = FLAT_BINDER_FLAG_ACCEPTS_FDS };
  if (ioctl(fd, BINDER_SET_MAX_THREADS, &maxThreads) != 0
      || ioctl(fd, BINDER_SET_CONTEXT_MGR_EXT, &context) != 0
      || writeCommand(fd, BC_ENTER_LOOPER, NULL, 0) != 0) fatal("broker-context-manager");
  event("\"event\":\"ready\",\"driver\":\"%s\"", driver);
  uint32_t serviceHandle = 0;
  int32_t stability = 0;
  for (;;) {
    uint8_t received[4096];
    struct binder_write_read request = { .read_size = sizeof(received), .read_buffer = (uintptr_t)received };
    if (ioctl(fd, BINDER_WRITE_READ, &request) != 0) {
      if (errno == EINTR) continue;
      fatal("broker-read");
    }
    size_t cursor = 0;
    while (cursor < request.read_consumed) {
      uint32_t command;
      if (request.read_consumed - cursor < 4) fatal("broker-short-command");
      memcpy(&command, received + cursor, 4);
      cursor += 4;
      size_t size = _IOC_SIZE(command);
      if (size > request.read_consumed - cursor) fatal("broker-short-command-data");
      const void* value = received + cursor;
      cursor += size;
      if (command == BR_NOOP || command == BR_OK || command == BR_TRANSACTION_COMPLETE) continue;
      if (command == BR_INCREFS || command == BR_ACQUIRE) {
        if (size != sizeof(struct binder_ptr_cookie)
            || writeCommand(fd, command == BR_INCREFS ? BC_INCREFS_DONE : BC_ACQUIRE_DONE, value, size) != 0) fatal("broker-reference-ack");
        continue;
      }
      if (command == BR_RELEASE || command == BR_DECREFS || command == BR_SPAWN_LOOPER) continue;
      if (command != BR_TRANSACTION || size != sizeof(struct binder_transaction_data)) fatal("broker-unexpected-command");
      struct binder_transaction_data transaction;
      memcpy(&transaction, value, sizeof(transaction));
      if (transaction.data_size > 4096 || transaction.offsets_size > sizeof(binder_size_t)
          || !inMapping(transaction.data.ptr.buffer, transaction.data_size, mapping, mapLength)
          || (transaction.offsets_size && !inMapping(transaction.data.ptr.offsets, transaction.offsets_size, mapping, mapLength))
          || transaction.sender_pid <= 1 || transaction.flags & TF_ONE_WAY) fatal("broker-bad-transaction");
      const uint8_t* input = (const uint8_t*)(uintptr_t)transaction.data.ptr.buffer;
      uint8_t reply[256] = {0};
      size_t replySize = 0;
      binder_size_t replyOffset = 4;
      int replyObject = 0;
      int32_t error = 0;
      if (transaction.code == 0x5f504e47) { // PING_TRANSACTION
        if (transaction.offsets_size) fatal("broker-ping-objects");
      } else if (transaction.code == 0x5f4e5446) { // INTERFACE_TRANSACTION
        const char* text = "android.os.IServiceManager";
        int32_t length = strlen(text);
        memcpy(reply, &length, 4);
        for (int32_t index = 0; index < length; ++index) reply[4 + index * 2] = text[index];
        replySize = (4 + (length + 1) * 2 + 3) & ~(size_t)3;
      } else {
        size_t position = 0;
        if (!requestHeader(input, transaction.data_size, &position)) fatal("broker-interface-or-name");
        if (transaction.code == 3) { // addService, one diagnostic name only.
          binder_size_t objectOffset;
          struct flat_binder_object object;
          int32_t allowIsolated, priority;
          if (serviceHandle || transaction.offsets_size != sizeof(objectOffset)) fatal("broker-registration-count");
          memcpy(&objectOffset, (void*)(uintptr_t)transaction.data.ptr.offsets, sizeof(objectOffset));
          if (objectOffset != position || sizeof(object) + 12 > transaction.data_size - position) fatal("broker-object-offset");
          memcpy(&object, input + position, sizeof(object));
          position += sizeof(object);
          if (!readInt(input, transaction.data_size, &position, &stability)
              || !readInt(input, transaction.data_size, &position, &allowIsolated)
              || !readInt(input, transaction.data_size, &position, &priority)
              || position != transaction.data_size || stability != 63
              || object.hdr.type != BINDER_TYPE_HANDLE || object.handle == 0 || object.cookie != 0
              || !(object.flags & FLAT_BINDER_FLAG_ACCEPTS_FDS) || (allowIsolated != 0 && allowIsolated != 1)
              || priority < 0 || priority > 31) fatal("broker-registration-wire");
          serviceHandle = object.handle;
          if (writeCommand(fd, BC_INCREFS, &serviceHandle, sizeof(serviceHandle)) != 0
              || writeCommand(fd, BC_ACQUIRE, &serviceHandle, sizeof(serviceHandle)) != 0) fatal("broker-retain-service");
          event("\"event\":\"registered\",\"handle\":%u,\"stability\":%d,\"senderPid\":%d,\"name\":\"%s\"",
                serviceHandle, stability, transaction.sender_pid, service);
          replySize = 4; // AIDL Status: EX_NONE.
        } else if (transaction.code == 2) { // checkService
          if (!serviceHandle || position != transaction.data_size || transaction.offsets_size) fatal("broker-lookup-wire");
          struct flat_binder_object object = { .hdr.type = BINDER_TYPE_HANDLE,
              .flags = FLAT_BINDER_FLAG_ACCEPTS_FDS, .handle = serviceHandle };
          memcpy(reply + 4, &object, sizeof(object));
          memcpy(reply + 4 + sizeof(object), &stability, 4);
          replySize = 4 + sizeof(object) + 4;
          replyObject = 1;
          event("\"event\":\"discovered\",\"handle\":%u,\"stability\":%d,\"senderPid\":%d,\"name\":\"%s\"",
                serviceHandle, stability, transaction.sender_pid, service);
        } else {
          error = -74; // UNKNOWN_TRANSACTION. Never report a synthetic success.
          memcpy(reply, &error, sizeof(error));
          replySize = sizeof(error);
        }
      }
      struct binder_transaction_data response = { .flags = error ? TF_STATUS_CODE : 0,
          .data_size = replySize, .offsets_size = replyObject ? sizeof(replyOffset) : 0,
          .data.ptr.buffer = (uintptr_t)reply, .data.ptr.offsets = replyObject ? (uintptr_t)&replyOffset : 0 };
      if (writeCommand(fd, BC_REPLY, &response, sizeof(response)) != 0
          || writeCommand(fd, BC_FREE_BUFFER, &transaction.data.ptr.buffer, sizeof(binder_uintptr_t)) != 0) fatal("broker-reply");
    }
  }
}

static void probe(const char* phase) {
  struct stat metadata;
  struct binder_version version = {0};
  if (stat(driver, &metadata) != 0 || !S_ISCHR(metadata.st_mode)) fatal("driver-not-character-device");
  int fd = open(driver, O_RDWR | O_CLOEXEC);
  if (fd < 0 || ioctl(fd, BINDER_VERSION, &version) != 0 || version.protocol_version != 8) fatal("driver-version");
  void* mapping = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
  if (mapping == MAP_FAILED) fatal("driver-mmap");
  munmap(mapping, 4096);
  close(fd);
  event("\"event\":\"driver\",\"phase\":\"%s\",\"device\":\"%s\",\"character\":true,\"version\":%d,\"mapped\":true,\"major\":%u,\"minor\":%u",
        phase, driver, version.protocol_version, major(metadata.st_rdev), minor(metadata.st_rdev));
}

static void forwardOutput(void) {
  char bytes[4096];
  ssize_t count;
  while ((count = read(pipeRead, bytes, sizeof(bytes))) > 0) {
    if (write(STDOUT_FILENO, bytes, count) != count) fatal("serial-write");
    for (ssize_t index = 0; index < count; ++index) {
      if (pendingSize == sizeof(pending) - 1) fatal("child-line-too-long");
      pending[pendingSize++] = bytes[index];
      if (bytes[index] != '\n') continue;
      pending[pendingSize] = 0;
      if (strstr(pending, "\"role\":\"negative\"") && strstr(pending, "\"event\":\"entered\"")) negativeEntered = 1;
      if (strstr(pending, "\"role\":\"negative\"") && strstr(pending, "\"event\":\"driver-absence\"")) negativeAbsence = 1;
      if (strstr(pending, "\"role\":\"negative\"") && strstr(pending, "\"event\":\"lookup-started\"")) negativeLookupStarted = 1;
      if (strstr(pending, "\"role\":\"negative\"") && strstr(pending, "\"event\":\"driver-rejected\"")) negativeRejected = 1;
      // Before any broker/server/client is forked this pipe has exactly one
      // child writer: negativePid. liblog's __android_log_assert writes this
      // exact ProcessState fatal to stderr before aborting. Attribute the
      // captured bytes to that PID; generic abort text is never accepted.
      if (negativePid > 1 && negativeLookupStarted) {
        const char* failedDriver = NULL;
        if (strcmp(pending, "Binder driver '/dev/binder' could not be opened.  Terminating.\n") == 0) failedDriver = "/dev/binder";
        if (strcmp(pending, "Binder driver '/dev/vndbinder' could not be opened.  Terminating.\n") == 0) failedDriver = "/dev/vndbinder";
        if (failedDriver) {
          ++negativeFatalCount;
          event("\"event\":\"negative-driver-fatal\",\"child\":%d,\"capture\":\"exclusive-negative-child-pipe\","
                "\"device\":\"%s\",\"message\":\"Binder driver '%s' could not be opened.  Terminating.\"",
                negativePid, failedDriver, failedDriver);
        }
      }
      if (strstr(pending, "\"role\":\"broker\"") && strstr(pending, "\"event\":\"ready\"")) brokerReady = 1;
      if (strstr(pending, "\"role\":\"server\"") && strstr(pending, "\"event\":\"ready\"")) serverReady = 1;
      pendingSize = 0;
    }
  }
  if (count < 0 && errno != EAGAIN && errno != EINTR) fatal("child-output");
}

static void tick(void) {
  struct pollfd poller = { .fd = pipeRead, .events = POLLIN };
  if (poll(&poller, 1, 25) < 0 && errno != EINTR) fatal("poll");
  forwardOutput();
}

static int waitChild(pid_t pid, int seconds) {
  const int64_t deadline = milliseconds() + seconds * 1000;
  for (;;) {
    int status;
    pid_t result = waitpid(pid, &status, WNOHANG);
    if (result == pid) { forwardOutput(); return status; }
    if (result == -1) fatal("waitpid");
    if (milliseconds() >= deadline) { kill(pid, SIGKILL); fatal("child-timeout"); }
    tick();
  }
}

static void waitReady(int* ready, pid_t pid) {
  const int64_t deadline = milliseconds() + 20000;
  while (!*ready) {
    int status;
    if (waitpid(pid, &status, WNOHANG) != 0) fatal("child-exited-before-ready");
    if (milliseconds() >= deadline) { kill(pid, SIGKILL); fatal("ready-timeout"); }
    tick();
  }
}

static void childOutput(void) {
  close(pipeRead);
  if (dup2(pipeWrite, STDOUT_FILENO) < 0 || dup2(pipeWrite, STDERR_FILENO) < 0) _exit(97);
  close(pipeWrite);
}

static pid_t endpoint(const char* name, pid_t expectedServer) {
  pid_t child = fork();
  if (child < 0) fatal("fork-endpoint");
  if (child == 0) {
    childOutput();
    char linker[128], program[128], search[160], expected[32];
    snprintf(linker, sizeof(linker), "/runtime/%s/%s", abi, strcmp(abi, "lib64") == 0 ? "linker64" : "linker");
    snprintf(program, sizeof(program), "/runtime/%s/binder-ipc-test", abi);
    snprintf(search, sizeof(search), "LD_LIBRARY_PATH=/runtime/%s", abi);
    snprintf(expected, sizeof(expected), "%d", expectedServer);
    char* arguments[] = { linker, program, (char*)name, abi, nonce, expected, NULL };
    char* environment[] = { search, "PATH=/nonexistent", "TZ=UTC", NULL };
    execve(linker, arguments, environment);
    _exit(98);
  }
  return child;
}

int main(void) {
  // This executable must never open a host/phone Binder driver. All driver,
  // mount, signal and poweroff operations are behind both guest-only checks.
  if (getpid() != 1 || access("/etc/vayu-binder-ipc-guest", R_OK) != 0) return 93;
  FILE* config = fopen("/etc/binder-ipc-config", "r");
  if (!config || fscanf(config, "%7s %32s", abi, nonce) != 2) return 94;
  fclose(config);
  if ((strcmp(abi, "lib") && strcmp(abi, "lib64")) || strlen(nonce) != 32 || strspn(nonce, "0123456789abcdef") != 32) return 95;
  struct rlimit core = {0, 0};
  if (setrlimit(RLIMIT_CORE, &core) != 0
      || mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0
      || mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755") != 0
      || mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0700,size=8m") != 0) fatal("guest-mounts");
  int console = open("/dev/console", O_RDWR);
  if (console < 0 || dup2(console, STDOUT_FILENO) < 0 || dup2(console, STDERR_FILENO) < 0) fatal("console");
  if (console > STDERR_FILENO) close(console);
  struct utsname kernel;
  if (uname(&kernel) != 0 || strpbrk(kernel.release, "\"\\\n\r")) fatal("uname");
  event("\"event\":\"boot\",\"kernel\":\"%s\",\"diagnostic\":true", kernel.release);
  if (mkdir("/dev/binderfs", 0755) != 0 || mount("binder", "/dev/binderfs", "binder", MS_NOSUID, "max=4") != 0) fatal("binderfs");
  int control = open("/dev/binderfs/binder-control", O_RDONLY | O_CLOEXEC);
  struct binderfs_device device = {0};
  strcpy(device.name, "vayu-ipc");
  if (control < 0 || ioctl(control, BINDER_CTL_ADD, &device) != 0) fatal("binderfs-add");
  close(control);
  // These aliases refer to the SAME dedicated diagnostic Binder context.
  if (symlink(driver, "/dev/binder") != 0 || symlink(driver, "/dev/vndbinder") != 0) fatal("driver-aliases");
  probe("initial");
  int output[2];
  if (pipe2(output, O_CLOEXEC) != 0) fatal("output-pipe");
  pipeRead = output[0]; pipeWrite = output[1];
  if (fcntl(pipeRead, F_SETFL, O_NONBLOCK) != 0) fatal("nonblocking-pipe");
  if (unlink("/dev/binder") != 0 || unlink("/dev/vndbinder") != 0) fatal("hide-driver");
  struct stat metadata;
  const int binderMissing = lstat("/dev/binder", &metadata) == -1 && errno == ENOENT;
  const int vndbinderMissing = lstat("/dev/vndbinder", &metadata) == -1 && errno == ENOENT;
  if (!binderMissing || !vndbinderMissing) fatal("negative-driver-still-present");
  event("\"event\":\"driver-hidden\",\"binderMissing\":true,\"vndbinderMissing\":true");
  pid_t negative = endpoint("negative", 0);
  negativePid = negative;
  const int negativeStatus = waitChild(negative, 15);
  negativePid = 0; // The pipe is shared with other endpoints only after this.
  const int negativePassed = negativeEntered && negativeAbsence && negativeLookupStarted
      && ((WIFSIGNALED(negativeStatus) && WTERMSIG(negativeStatus) == SIGABRT && negativeFatalCount == 1 && !negativeRejected)
          || (WIFEXITED(negativeStatus) && WEXITSTATUS(negativeStatus) == 77 && negativeRejected && !negativeFatalCount));
  event("\"event\":\"negative-result\",\"child\":%d,\"entered\":%s,\"exit\":%d,\"signal\":%d,\"timedOut\":false,\"passed\":%s",
        negative, negativeEntered ? "true" : "false", WIFEXITED(negativeStatus) ? WEXITSTATUS(negativeStatus) : -1,
        WIFSIGNALED(negativeStatus) ? WTERMSIG(negativeStatus) : 0, negativePassed ? "true" : "false");
  if (!negativePassed) fatal("negative-control");
  if (symlink(driver, "/dev/binder") != 0 || symlink(driver, "/dev/vndbinder") != 0) fatal("restore-driver");
  probe("restored");
  pid_t brokerPid = fork();
  if (brokerPid < 0) fatal("fork-broker");
  if (brokerPid == 0) { childOutput(); broker(); _exit(1); }
  waitReady(&brokerReady, brokerPid);
  pid_t serverPid = endpoint("server", 0);
  waitReady(&serverReady, serverPid);
  pid_t clientPid = endpoint("client", serverPid);
  event("\"event\":\"processes\",\"broker\":%d,\"server\":%d,\"client\":%d", brokerPid, serverPid, clientPid);
  int clientStatus = waitChild(clientPid, 35);
  if (!WIFEXITED(clientStatus) || WEXITSTATUS(clientStatus) != 0) fatal("client-failed");
  int serverStatus = waitChild(serverPid, 5);
  if (!WIFSIGNALED(serverStatus) || WTERMSIG(serverStatus) != SIGKILL) fatal("server-death-control");
  if (kill(brokerPid, SIGTERM) != 0) fatal("broker-stop");
  waitChild(brokerPid, 5);
  event("\"event\":\"complete\",\"passed\":true,\"clientExit\":0,\"serverSignal\":9,\"negativePassed\":true");
  reboot(RB_POWER_OFF);
  fatal("poweroff-returned");
}
