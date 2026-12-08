/* Offline host libfdt reader. No Android code or mount/exec/device backend. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <libfdt.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DT_AUDIT_MAX_INPUT (16U * 1024U * 1024U)
#define MAX_OUTPUT (48U * 1024U * 1024U)
static size_t emitted;
static void fail(const char *message) {
    fprintf(stderr, "libfdt inventory rejected: %s\n", message);
    exit(1);
}
static void out(const char *format, ...) {
    va_list args;
    va_start(args, format);
    int n = vfprintf(stdout, format, args);
    va_end(args);
    if (n < 0 || (emitted += (size_t)n) > MAX_OUTPUT) fail("output budget");
}
static void quoted(const char *text) {
    out("\"");
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        if (*p == '"' || *p == '\\') out("\\%c", *p);
        else if (*p < 32 || *p > 126) out("\\u%04x", (unsigned)*p);
        else out("%c", *p);
    }
    out("\"");
}
int main(int argc, char **argv) {
    if (argc != 2) fail("one ordinary FDT file required");
    int fd = open(argv[1], O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) fail("open");
    struct stat before, after;
    if (fstat(fd, &before) || !S_ISREG(before.st_mode) || before.st_nlink != 1 ||
        before.st_size < 40 || before.st_size > DT_AUDIT_MAX_INPUT) fail("file type or size");
    size_t size = (size_t)before.st_size, at = 0;
    unsigned char *blob = malloc(size);
    if (!blob) fail("allocation");
    while (at < size) {
        ssize_t n = read(fd, blob + at, size - at);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) fail("short read");
        at += (size_t)n;
    }
    if (fstat(fd, &after) || before.st_size != after.st_size ||
        before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
        before.st_mtim.tv_nsec != after.st_mtim.tv_nsec) fail("input changed");
    if (close(fd)) fail("close");
    int check = fdt_check_full(blob, size);
    if (check) fail(fdt_strerror(check));
    if (fdt_totalsize(blob) != size) fail("bytes outside totalsize");
    out("{\"schema\":1,\"validator\":\"libfdt:fdt_check_full\",\"valid\":true,\"totalsize\":%u,\"nodes\":[", fdt_totalsize(blob));
    int offset = -1, nodes = 0, properties = 0;
    char node_path[8192];
    while ((offset = fdt_next_node(blob, offset, NULL)) >= 0) {
        if (++nodes > 65536) fail("node budget");
        if (fdt_get_path(blob, offset, node_path, sizeof(node_path))) fail("node path");
        if (nodes > 1) out(",");
        out("{\"offset\":%d,\"path\":", offset);
        quoted(node_path);
        out(",\"properties\":[");
        int property = fdt_first_property_offset(blob, offset), count = 0;
        for (; property >= 0; property = fdt_next_property_offset(blob, property)) {
            if (++properties > 262144) fail("property budget");
            int length;
            const struct fdt_property *p = fdt_get_property_by_offset(blob, property, &length);
            if (!p || length < 0 || (size_t)length > size) fail("property bounds");
            int name_length;
            const char *name = fdt_get_string(blob, fdt32_to_cpu(p->nameoff), &name_length);
            if (!name || name_length < 0 || name_length > 4096) fail("property name");
            if (count++) out(",");
            out("{\"offset\":%d,\"name\":", property);
            quoted(name);
            out(",\"bytes\":%d,\"hex\":\"", length);
            const unsigned char *data = (const unsigned char *)p->data;
            for (int i = 0; i < length; ++i) out("%02x", (unsigned)data[i]);
            out("\"}");
        }
        if (property != -FDT_ERR_NOTFOUND) fail(fdt_strerror(property));
        out("]}");
    }
    if (offset != -FDT_ERR_NOTFOUND) fail(fdt_strerror(offset));
    out("],\"nodeCount\":%d,\"propertyCount\":%d}\n", nodes, properties);
    free(blob);
    if (fflush(stdout) || ferror(stdout)) fail("stdout");
    return 0;
}
