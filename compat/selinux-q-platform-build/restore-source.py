"""Bound the retained source artifact transport; source pins remain authoritative."""

import contextlib
import datetime
import io
import json
import os
import pathlib
import platform
import re
import shutil
import signal
import stat
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

REPOSITORY = "lyanteo/vayu-miui-a10"
ARTIFACT_NAME = "vayu-a10-selinux-q-platform-build-evidence"
API = "https://api.github.com/repos/" + REPOSITORY
MAX_COMPRESSED = 16 * 1024 * 1024
MAX_EXPANDED = 32 * 1024 * 1024
MAX_ENTRIES = 2000
MAX_FILE = 4 * 1024 * 1024
MAX_METADATA = 256 * 1024
DEADLINE_SECONDS = 300
CHUNK = 64 * 1024
MAX_SAFE_INTEGER = 9007199254740991


class RestoreError(Exception):
    pass


def source_run(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,15}", value) or int(value) > MAX_SAFE_INTEGER:
        raise RestoreError("source_run must be a positive safe integer")
    return int(value)


def canonical_directory(value):
    if not isinstance(value, str) or not os.path.isabs(value) or os.path.normpath(value) != value:
        raise RestoreError("Noncanonical restore directory")
    current = pathlib.Path(value).anchor
    for part in pathlib.Path(value).parts[1:]:
        current = os.path.join(current, part)
        entry = os.lstat(current)
        if stat.S_ISLNK(entry.st_mode) or not stat.S_ISDIR(entry.st_mode):
            raise RestoreError("Restore directory alias or type differs")
    return value


def destination_path(value, approved_root):
    canonical_directory(approved_root)
    if not isinstance(value, str) or os.path.normpath(value) != value or os.path.dirname(value) != approved_root:
        raise RestoreError("Restore destination must be a canonical direct child of RUNNER_TEMP")
    if os.path.lexists(value):
        raise RestoreError("Foreign restore output already exists")
    return value


def require_hosted(env):
    project = str(pathlib.Path(__file__).absolute().parents[2])
    if (sys.platform != "linux" or platform.machine() != "x86_64" or env.get("RUNNER_OS") != "Linux"
            or env.get("GITHUB_ACTIONS") != "true" or env.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or env.get("GITHUB_REPOSITORY") != REPOSITORY or env.get("GITHUB_WORKSPACE") != project
            or os.getcwd() != project):
        raise RestoreError("Source restore requires the selected GitHub-hosted Linux x64 workspace")
    canonical_directory(project)


class Deadline:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.end = clock() + DEADLINE_SECONDS

    def remaining(self):
        left = self.end - self.clock()
        if left <= 0:
            raise RestoreError("Source restore deadline exceeded")
        return left


@contextlib.contextmanager
def restore_alarm():
    def expired(_signum, _frame):
        raise RestoreError("Source restore deadline exceeded")

    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, DEADLINE_SECONDS)
    try:
        yield Deadline()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(opener, url, headers, deadline):
    try:
        return opener.open(urllib.request.Request(url, headers=headers), timeout=min(30, deadline.remaining()))
    except urllib.error.HTTPError as response:
        return response
    except (OSError, urllib.error.URLError) as error:
        raise RestoreError("Source artifact HTTP request failed") from error


def content_length(response, cap, expected=None):
    encoding = response.headers.get("Content-Encoding", "identity")
    if encoding != "identity":
        raise RestoreError("Unexpected source artifact HTTP encoding")
    value = response.headers.get("Content-Length")
    if value is not None and (not re.fullmatch(r"[0-9]{1,16}", value) or int(value) > cap
                              or expected is not None and int(value) != expected):
        raise RestoreError("Source artifact HTTP length exceeds bound or differs")


def copy_bounded(response, target, cap, deadline, expected=None):
    content_length(response, cap, expected)
    total = 0
    while True:
        deadline.remaining()
        chunk = response.read(min(CHUNK, cap + 1 - total))
        deadline.remaining()
        if not chunk:
            break
        total += len(chunk)
        if total > cap or expected is not None and total > expected:
            raise RestoreError("Source artifact stream byte bound exceeded")
        target.write(chunk)
    if expected is not None and total != expected:
        raise RestoreError("Source artifact stream length differs")
    return total


def select_artifact(metadata, run, now):
    artifacts = metadata.get("artifacts") if isinstance(metadata, dict) else None
    if (not isinstance(artifacts, list) or type(metadata.get("total_count")) is not int
            or metadata["total_count"] != len(artifacts) or not 0 < len(artifacts) <= 100
            or any(not isinstance(artifact, dict) for artifact in artifacts)):
        raise RestoreError("Source artifact metadata is missing, ambiguous or paginated")
    selected = [artifact for artifact in artifacts if artifact.get("name") == ARTIFACT_NAME]
    if len(selected) != 1:
        raise RestoreError("Source artifact metadata is missing or ambiguous")
    artifact = selected[0]
    identity, size = artifact.get("id"), artifact.get("size_in_bytes")
    if (type(identity) is not int or not 0 < identity <= MAX_SAFE_INTEGER or artifact.get("name") != ARTIFACT_NAME
            or type(size) is not int or not 0 < size <= MAX_COMPRESSED or artifact.get("expired") is not False
            or not isinstance(artifact.get("workflow_run"), dict) or type(artifact["workflow_run"].get("id")) is not int
            or artifact["workflow_run"]["id"] != run
            or artifact.get("archive_download_url") != f"{API}/actions/artifacts/{identity}/zip"):
        raise RestoreError("Source artifact metadata identity, size or expiry differs")
    try:
        expires = artifact["expires_at"]
        if not isinstance(expires, str) or not expires.endswith("Z"):
            raise ValueError()
        expiry = datetime.datetime.fromisoformat(expires[:-1] + "+00:00").timestamp()
    except (KeyError, ValueError, OverflowError):
        raise RestoreError("Invalid source artifact expiry") from None
    if expiry <= now:
        raise RestoreError("Source artifact expired")
    return artifact


def archive_redirect(value):
    if not isinstance(value, str) or any(ord(c) < 33 for c in value):
        raise RestoreError("Invalid source artifact redirect")
    try:
        url = urllib.parse.urlsplit(value)
        host, port = url.hostname or "", url.port
    except ValueError:
        raise RestoreError("Invalid source artifact redirect") from None
    if (url.scheme != "https" or url.username or url.password or port not in (None, 443) or url.fragment
            or not any(host.endswith(suffix) for suffix in (".blob.core.windows.net", ".actions.githubusercontent.com", ".githubusercontent.com"))):
        raise RestoreError("Unexpected source artifact redirect")
    return value


def zip_entry_count(archive):
    # Check the bounded archive's EOCD before ZipFile allocates its entry list.
    archive.seek(0, os.SEEK_END)
    length = archive.tell()
    archive.seek(max(0, length - 65557))
    tail = archive.read(65557)
    position = tail.rfind(b"PK\x05\x06")
    if position < 0 or len(tail) - position < 22:
        raise RestoreError("Source archive end record absent")
    _, disk, cd_disk, disk_count, count, cd_size, cd_offset, comment = struct.unpack_from("<4s4H2IH", tail, position)
    if (disk or cd_disk or disk_count != count or not 0 < count <= MAX_ENTRIES or len(tail) - position != 22 + comment
            or cd_offset + cd_size != length - len(tail) + position or cd_size < count * 46):
        raise RestoreError("Source archive entry bound or directory layout differs; ZIP64 is unsupported")
    return count


def archive_members(zipped, count, deadline):
    members = zipped.infolist()
    if len(members) != count:
        raise RestoreError("Source archive entry count differs")
    seen, expanded, compressed = {}, 0, 0
    for info in members:
        deadline.remaining()
        name = info.filename
        member = name[:-1] if info.is_dir() else name
        mode = stat.S_IFMT(info.external_attr >> 16)
        if (info.orig_filename != name or not re.fullmatch(r"[A-Za-z0-9_.+@/-]{1,512}", member)
                or any(part in ("", ".", "..") for part in member.split("/")) or member in seen):
            raise RestoreError("Unsafe or duplicate source archive path")
        if (mode not in (0, stat.S_IFREG, stat.S_IFDIR) or mode == stat.S_IFDIR and not info.is_dir()
                or mode == stat.S_IFREG and info.is_dir() or info.flag_bits & 1
                or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
            raise RestoreError("Source archive alias, type, encryption or compression differs")
        if info.file_size > MAX_FILE or info.is_dir() and info.file_size or info.compress_size > MAX_COMPRESSED:
            raise RestoreError("Source archive per-file byte bound exceeded")
        expanded += info.file_size
        compressed += info.compress_size
        if expanded > MAX_EXPANDED or compressed > MAX_COMPRESSED:
            raise RestoreError("Source archive aggregate byte bound exceeded")
        seen[member] = info.is_dir()
    for member in seen:
        parts = member.split("/")
        if any(seen.get("/".join(parts[:end])) is False for end in range(1, len(parts))):
            raise RestoreError("Source archive file/directory collision")
    return members


def make_directories(directory, destination):
    current = destination
    canonical_directory(current)
    for part in pathlib.Path(os.path.relpath(directory, destination)).parts:
        canonical_directory(current)
        current = os.path.join(current, part)
        try:
            os.mkdir(current, 0o700)
        except FileExistsError:
            pass
        canonical_directory(current)


def extract_archive(archive, destination, approved_root, deadline):
    count = zip_entry_count(archive)
    archive.seek(0)
    with zipfile.ZipFile(archive) as zipped:
        members = archive_members(zipped, count, deadline)
        destination_path(destination, approved_root)
        deadline.remaining()
        os.mkdir(destination, 0o700)  # Exclusive reservation, never an overwrite.
        owned = os.lstat(destination)
        completed, total = False, 0
        try:
            for info in members:
                deadline.remaining()
                filename = os.path.join(destination, info.filename)
                directory = filename.rstrip("/") if info.is_dir() else os.path.dirname(filename)
                make_directories(directory, destination)
                if info.is_dir():
                    continue
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                with zipped.open(info) as incoming, os.fdopen(os.open(filename, flags, 0o600), "wb") as outgoing:
                    size = 0
                    while True:
                        deadline.remaining()
                        chunk = incoming.read(min(CHUNK, MAX_FILE + 1 - size))
                        deadline.remaining()
                        if not chunk:
                            break
                        size += len(chunk)
                        total += len(chunk)
                        if size > MAX_FILE or size > info.file_size or total > MAX_EXPANDED:
                            raise RestoreError("Expanded source archive stream byte bound exceeded")
                        outgoing.write(chunk)
                    if size != info.file_size:
                        raise RestoreError("Expanded source archive file length differs")
            deadline.remaining()
            completed = True
            return {"entries": count, "expandedBytes": total}
        finally:
            if not completed and os.path.lexists(destination):
                actual = os.lstat(destination)
                if stat.S_ISDIR(actual.st_mode) and (actual.st_dev, actual.st_ino) == (owned.st_dev, owned.st_ino):
                    canonical_directory(approved_root)
                    shutil.rmtree(destination)


def restore(run_value, destination, approved_root, token, *, opener=None, deadline=None, now=time.time):
    run = source_run(run_value)
    destination_path(destination, approved_root)
    if not isinstance(token, str) or not token or any(ord(c) < 33 or ord(c) > 126 for c in token):
        raise RestoreError("Source artifact token absent or invalid")
    opener = opener or urllib.request.build_opener(NoRedirect())
    deadline = deadline or Deadline()
    headers = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28", "Accept-Encoding": "identity", "User-Agent": "vayu-selinux-source-restore"}
    query = urllib.parse.urlencode({"name": ARTIFACT_NAME, "per_page": 100})
    with contextlib.closing(request(opener, f"{API}/actions/runs/{run}/artifacts?{query}", headers, deadline)) as response:
        if response.status != 200:
            raise RestoreError("Source artifact metadata HTTP status differs")
        body = io.BytesIO()
        copy_bounded(response, body, MAX_METADATA, deadline)
        try:
            metadata = json.loads(body.getvalue())
        except (ValueError, UnicodeError):
            raise RestoreError("Invalid source artifact metadata JSON") from None
    artifact = select_artifact(metadata, run, now())
    with contextlib.closing(request(opener, artifact["archive_download_url"], headers, deadline)) as response:
        if response.status != 302:
            raise RestoreError("Source artifact download must return one HTTPS storage redirect")
        location = archive_redirect(response.headers.get("Location"))
    # The GitHub token is never forwarded to the signed storage URL.
    with tempfile.TemporaryDirectory(prefix="selinux-q-source-archive-", dir=approved_root) as temporary:
        with open(os.path.join(temporary, "source.zip"), "x+b") as archive:
            with contextlib.closing(request(opener, location, {"Accept-Encoding": "identity"}, deadline)) as response:
                if response.status != 200:
                    raise RestoreError("Source artifact storage HTTP status differs")
                compressed = copy_bounded(response, archive, MAX_COMPRESSED, deadline, artifact["size_in_bytes"])
            select_artifact(metadata, run, now())
            result = extract_archive(archive, destination, approved_root, deadline)
    return {"artifactId": artifact["id"], "compressedBytes": compressed, **result}


def main():
    require_hosted(os.environ)
    with restore_alarm() as deadline:
        result = restore(os.environ.get("SOURCE_RUN"), os.environ.get("SOURCE_CACHE_DIR"),
                         os.environ.get("RUNNER_TEMP"), os.environ.get("GITHUB_TOKEN"), deadline=deadline)
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Standard network/ZIP exceptions can contain a signed URL or member name.
        message = str(error) if isinstance(error, RestoreError) else type(error).__name__
        print("Source artifact restore failed: " + message, file=sys.stderr)
        sys.exit(1)
